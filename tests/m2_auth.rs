#![allow(clippy::type_complexity)]

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Extension;
use tower::ServiceExt;

use fubaku::{router, AppState, KdfParams, Peer, Store};

fn tmp() -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "fubaku-m2-{}-{}-{}",
        std::process::id(),
        n,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn weak() -> KdfParams {
    KdfParams {
        m_kib: 8,
        t: 1,
        p: 1,
    }
}

fn setup() -> (AppState, std::path::PathBuf, i64) {
    let dir = tmp();
    let init = Store::init_with_kdf(&dir, b"host", weak()).unwrap();
    let mut store = init.store;
    let user_id = store.create_user("alice", "correct horse battery").unwrap();
    let state = AppState::new(store, false);
    (state, dir, user_id)
}

async fn send(
    state: &AppState,
    peer: Peer,
    req: Request<Body>,
) -> (StatusCode, String, Option<String>) {
    let app = router(state.clone()).layer(Extension(peer));
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let cookie = resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&body).to_string(), cookie)
}

fn cookie_value(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("yc_session=")
        .to_string()
}

fn post_json(uri: &str, body: serde_json::Value, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(c) = cookie {
        b = b.header("cookie", format!("yc_session={c}"));
    }
    b.body(Body::from(body.to_string())).unwrap()
}

fn get_req(uri: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().method("GET").uri(uri);
    if let Some(c) = cookie {
        b = b.header("cookie", format!("yc_session={c}"));
    }
    b.body(Body::empty()).unwrap()
}

#[tokio::test]
async fn password_alone_fails_after_mfa_and_totp_completes_login() {
    let (state, dir, user_id) = setup();
    let secret = fubaku::totp::new_secret();
    {
        let mut store = state.store.lock().unwrap();
        store.set_user_mfa(user_id, &secret, true).unwrap();
    }

    let (st, body, cookie) = send(
        &state,
        Peer::Unix,
        post_json(
            "/api/v1/login",
            serde_json::json!({"username":"alice","password":"correct horse battery"}),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(cookie.is_none(), "password alone must not set a session cookie");
    assert!(body.contains("mfa_required"), "{body}");
    let challenge = serde_json::from_str::<serde_json::Value>(&body).unwrap()["challenge"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _, _) = send(
        &state,
        Peer::Unix,
        post_json(
            "/api/v1/login/totp",
            serde_json::json!({"challenge": challenge, "code": "000000"}),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // The bad attempt consumed the challenge. Ask for a fresh one.
    let (_, body, _) = send(
        &state,
        Peer::Unix,
        post_json(
            "/api/v1/login",
            serde_json::json!({"username":"alice","password":"correct horse battery"}),
            None,
        ),
    )
    .await;
    let challenge = serde_json::from_str::<serde_json::Value>(&body).unwrap()["challenge"]
        .as_str()
        .unwrap()
        .to_string();
    let code = format!("{:06}", fubaku::totp::code_now(&secret));
    let (st, body, cookie) = send(
        &state,
        Peer::Unix,
        post_json(
            "/api/v1/login/totp",
            serde_json::json!({"challenge": challenge, "code": code}),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let token = cookie_value(&cookie.expect("session cookie"));
    let (st, body, _) = send(&state, Peer::Unix, get_req("/api/v1/me", Some(&token))).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("alice"), "{body}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn app_password_is_scoped_and_cannot_use_account_endpoints() {
    let (state, dir, _) = setup();
    let (st, _, cookie) = send(
        &state,
        Peer::Unix,
        post_json(
            "/api/v1/login",
            serde_json::json!({"username":"alice","password":"correct horse battery"}),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let token = cookie_value(&cookie.unwrap());

    let (st, body, _) = send(
        &state,
        Peer::Unix,
        post_json("/api/v1/app-passwords", serde_json::json!({"name":"phone"}), Some(&token)),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let app_token = serde_json::from_str::<serde_json::Value>(&body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/me")
        .header("authorization", format!("Bearer {app_token}"))
        .body(Body::empty())
        .unwrap();
    let (st, body, _) = send(&state, Peer::Unix, req).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("\"kind\":\"app\""), "{body}");

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/app-passwords")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {app_token}"))
        .body(Body::from(r#"{"name":"second"}"#))
        .unwrap();
    let (st, _, _) = send(&state, Peer::Unix, req).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, body, _) = send(&state, Peer::Unix, get_req("/api/v1/app-passwords", Some(&token))).await;
    assert_eq!(st, StatusCode::OK);
    let id = serde_json::from_str::<serde_json::Value>(&body).unwrap()["items"][0]["id"]
        .as_i64()
        .unwrap();
    let req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/app-passwords/{id}"))
        .header("cookie", format!("yc_session={token}"))
        .body(Body::empty())
        .unwrap();
    let (st, _, _) = send(&state, Peer::Unix, req).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn forwarded_headers_are_ignored_on_tcp_and_trusted_on_unix() {
    let (state, dir, _) = setup();
    let (st, _, cookie) = send(
        &state,
        Peer::Unix,
        post_json(
            "/api/v1/login",
            serde_json::json!({"username":"alice","password":"correct horse battery"}),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let token = cookie_value(&cookie.unwrap());

    let build = |peer: Peer| {
        let req = Request::builder()
            .method("GET")
            .uri("/api/v1/whoami")
            .header("x-forwarded-for", "203.0.113.9")
            .header("cookie", format!("yc_session={token}"))
            .body(Body::empty())
            .unwrap();
        (peer, req)
    };

    let (peer, req) = build(Peer::Tcp("127.0.0.1".parse().unwrap()));
    let (st, body, _) = send(&state, peer, req).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        body.contains("\"client_ip\":\"127.0.0.1\""),
        "tcp must ignore forwarded header: {body}"
    );

    let (peer, req) = build(Peer::Unix);
    let (st, body, _) = send(&state, peer, req).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("203.0.113.9"), "unix must trust forwarded header: {body}");
    let _ = std::fs::remove_dir_all(&dir);
}

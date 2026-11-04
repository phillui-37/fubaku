#![allow(clippy::type_complexity)]

use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::Extension;
use tower::ServiceExt;

use fubaku::{router, AppState, KdfParams, Peer, Store};

fn tmp() -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "fubaku-m4-{}-{}-{}",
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
    KdfParams { m_kib: 8, t: 1, p: 1 }
}

fn setup() -> (AppState, std::path::PathBuf, i64) {
    let dir = tmp();
    let init = Store::init_with_kdf(&dir, b"host", weak()).unwrap();
    let mut store = init.store;
    let user_id = store.create_user("alice", "correct horse battery").unwrap();
    let state = AppState::new(store, false);
    (state, dir, user_id)
}

async fn call(state: &AppState, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let app = router(state.clone()).layer(Extension(Peer::Unix));
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, headers, body.to_vec())
}

fn with_cookie(mut b: axum::http::request::Builder, token: Option<&str>, vault: Option<&str>) -> axum::http::request::Builder {
    if let Some(t) = token {
        b = b.header("cookie", format!("yc_session={t}"));
    }
    if let Some(v) = vault {
        b = b.header("x-vault-token", v);
    }
    b
}

async fn login(state: &AppState) -> String {
    let body = Body::from(serde_json::json!({"username":"alice","password":"correct horse battery"}).to_string());
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/login")
        .header("content-type", "application/json")
        .body(body)
        .unwrap();
    let (st, headers, _) = call(state, req).await;
    assert_eq!(st, StatusCode::OK);
    headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("yc_session=")
        .to_string()
}

async fn unlock(state: &AppState, token: &str, password: &str, code: Option<&str>) -> (StatusCode, Vec<u8>) {
    let mut input = serde_json::json!({"password": password});
    if let Some(c) = code {
        input["code"] = serde_json::Value::String(c.to_string());
    }
    let req = with_cookie(
        Request::builder()
            .method("POST")
            .uri("/api/v1/vault/unlock")
            .header("content-type", "application/json"),
        Some(token),
        None,
    )
    .body(Body::from(input.to_string()))
    .unwrap();
    let (st, _, body) = call(state, req).await;
    (st, body)
}

#[tokio::test]
async fn vault_gate_and_namespace() {
    let (state, dir, _) = setup();
    let token = login(&state).await;

    // Normal API refuses the reserved namespace.
    let req = with_cookie(
        Request::builder().method("PUT").uri("/api/v1/files?path=/_vault/x"),
        Some(&token),
        None,
    )
    .body(Body::from("nope"))
    .unwrap();
    let (st, _, _) = call(&state, req).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Vault file access before unlock.
    let req = with_cookie(
        Request::builder().method("GET").uri("/api/v1/vault/files?path=/a.txt"),
        Some(&token),
        None,
    )
    .body(Body::empty())
    .unwrap();
    let (st, _, _) = call(&state, req).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, body) = unlock(&state, &token, "correct horse battery", None).await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let vault = v["token"].as_str().unwrap().to_string();

    // Put, get, list, delete.
    let req = with_cookie(
        Request::builder().method("PUT").uri("/api/v1/vault/files?path=/a.txt"),
        Some(&token),
        Some(&vault),
    )
    .body(Body::from("vault secret"))
    .unwrap();
    let (st, _, _) = call(&state, req).await;
    assert_eq!(st, StatusCode::CREATED);

    let req = with_cookie(
        Request::builder().method("GET").uri("/api/v1/vault/files?path=/a.txt"),
        Some(&token),
        Some(&vault),
    )
    .body(Body::empty())
    .unwrap();
    let (st, _, body) = call(&state, req).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"vault secret");

    // The normal API cannot see it.
    let req = with_cookie(
        Request::builder().method("GET").uri("/api/v1/files?path=/_vault/a.txt"),
        Some(&token),
        None,
    )
    .body(Body::empty())
    .unwrap();
    let (st, _, _) = call(&state, req).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Lock and retry.
    let req = with_cookie(
        Request::builder().method("POST").uri("/api/v1/vault/lock"),
        Some(&token),
        Some(&vault),
    )
    .body(Body::empty())
    .unwrap();
    let (st, _, _) = call(&state, req).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let req = with_cookie(
        Request::builder().method("GET").uri("/api/v1/vault/files?path=/a.txt"),
        Some(&token),
        Some(&vault),
    )
    .body(Body::empty())
    .unwrap();
    let (st, _, _) = call(&state, req).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn unlock_needs_web_session_and_mfa() {
    let (state, dir, user_id) = setup();
    let token = login(&state).await;

    // App token cannot unlock.
    let req = with_cookie(
        Request::builder()
            .method("POST")
            .uri("/api/v1/app-passwords")
            .header("content-type", "application/json"),
        Some(&token),
        None,
    )
    .body(Body::from(r#"{"name":"phone"}"#))
    .unwrap();
    let (st, _, body) = call(&state, req).await;
    assert_eq!(st, StatusCode::OK);
    let app = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/vault/unlock")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {app}"))
        .body(Body::from(r#"{"password":"correct horse battery"}"#))
        .unwrap();
    let (st, _, _) = call(&state, req).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Enable MFA.
    let secret = fubaku::totp::new_secret();
    state.store.lock().unwrap().set_user_mfa(user_id, &secret, true).unwrap();

    let (st, _) = unlock(&state, &token, "correct horse battery", None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = unlock(&state, &token, "wrong password", Some("000000")).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let code = format!("{:06}", fubaku::totp::code_now(&secret));
    let (st, body) = unlock(&state, &token, "correct horse battery", Some(&code)).await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn vault_idle_expires() {
    let (mut state, dir, _) = setup();
    state = state.with_vault_idle(1);
    let token = login(&state).await;
    let (st, body) = unlock(&state, &token, "correct horse battery", None).await;
    assert_eq!(st, StatusCode::OK);
    let vault = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let req = with_cookie(
        Request::builder().method("GET").uri("/api/v1/vault/files/list?path=/"),
        Some(&token),
        Some(&vault),
    )
    .body(Body::empty())
    .unwrap();
    let (st, _, _) = call(&state, req).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let _ = std::fs::remove_dir_all(&dir);
}

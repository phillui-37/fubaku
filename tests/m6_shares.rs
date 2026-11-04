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
        "fubaku-m6-{}-{}-{}",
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

fn setup() -> (AppState, std::path::PathBuf) {
    let dir = tmp();
    let init = Store::init_with_kdf(&dir, b"host", weak()).unwrap();
    let mut store = init.store;
    store.create_user("alice", "correct horse battery").unwrap();
    store.create_user("bob", "correct horse battery").unwrap();
    (AppState::new(store, false), dir)
}

async fn call(state: &AppState, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let app = router(state.clone()).layer(Extension(Peer::Unix));
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, headers, body.to_vec())
}

async fn login(state: &AppState, user: &str) -> String {
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/login")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"username":user,"password":"correct horse battery"}).to_string(),
        ))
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

fn with_cookie(mut b: axum::http::request::Builder, cookie: Option<&str>) -> axum::http::request::Builder {
    if let Some(c) = cookie {
        b = b.header("cookie", format!("yc_session={c}"));
    }
    b
}

async fn put_file(state: &AppState, cookie: &str, path: &str, data: &str) {
    let req = with_cookie(
        Request::builder()
            .method("PUT")
            .uri(format!("/api/v1/files?path={path}")),
        Some(cookie),
    )
    .body(Body::from(data.to_string()))
    .unwrap();
    let (st, _, _) = call(state, req).await;
    assert_eq!(st, StatusCode::CREATED);
}

async fn create_share(state: &AppState, cookie: &str, body: serde_json::Value) -> (StatusCode, Vec<u8>) {
    let req = with_cookie(
        Request::builder()
            .method("POST")
            .uri("/api/v1/shares")
            .header("content-type", "application/json"),
        Some(cookie),
    )
    .body(Body::from(body.to_string()))
    .unwrap();
    let (st, _, body) = call(state, req).await;
    (st, body)
}

#[tokio::test]
async fn public_link_password_range_and_revoke() {
    let (state, dir) = setup();
    let alice = login(&state, "alice").await;
    put_file(&state, &alice, "/docs/a.txt", "hello share").await;

    // Expiry is required.
    let (st, _) = create_share(
        &state,
        &alice,
        serde_json::json!({"path":"/docs/a.txt","kind":"public","expires_in_secs":0}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, body) = create_share(
        &state,
        &alice,
        serde_json::json!({"path":"/docs/a.txt","kind":"public","expires_in_secs":60}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let token = v["token"].as_str().unwrap().to_string();
    let id = v["id"].as_i64().unwrap();

    let (st, _, body) = call(&state, Request::builder().method("GET").uri(format!("/s/{token}")).body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"hello share");

    let req = Request::builder()
        .method("GET")
        .uri(format!("/s/{token}"))
        .header("range", "bytes=6-10")
        .body(Body::empty())
        .unwrap();
    let (st, headers, body) = call(&state, req).await;
    assert_eq!(st, StatusCode::PARTIAL_CONTENT);
    assert_eq!(body, b"share");
    assert_eq!(headers.get("content-range").unwrap(), "bytes 6-10/11");

    let (st, _, _) = call(&state, Request::builder().method("GET").uri("/s/nope").body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Password protection.
    let (st, body) = create_share(
        &state,
        &alice,
        serde_json::json!({"path":"/docs/a.txt","kind":"public","expires_in_secs":60,"password":"supersecret"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let token2 = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, _, _) = call(&state, Request::builder().method("GET").uri(format!("/s/{token2}")).body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = call(
        &state,
        Request::builder()
            .method("GET")
            .uri(format!("/s/{token2}"))
            .header("x-share-password", "wrong")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, body) = call(
        &state,
        Request::builder()
            .method("GET")
            .uri(format!("/s/{token2}"))
            .header("x-share-password", "supersecret")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"hello share");

    // Revoke stops future access.
    let req = with_cookie(
        Request::builder()
            .method("DELETE")
            .uri(format!("/api/v1/shares/{id}")),
        Some(&alice),
    )
    .body(Body::empty())
    .unwrap();
    let (st, _, _) = call(&state, req).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, _) = call(&state, Request::builder().method("GET").uri(format!("/s/{token}")).body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn user_share_read_only_and_scope() {
    let (state, dir) = setup();
    let alice = login(&state, "alice").await;
    let bob = login(&state, "bob").await;
    put_file(&state, &alice, "/docs/a.txt", "for bob").await;

    let (st, body) = create_share(
        &state,
        &alice,
        serde_json::json!({"path":"/docs/a.txt","kind":"user","recipient":"bob","expires_in_secs":60}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let id = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["id"]
        .as_i64()
        .unwrap();

    // Bob reads it.
    let req = with_cookie(
        Request::builder()
            .method("GET")
            .uri(format!("/api/v1/shared/{id}")),
        Some(&bob),
    )
    .body(Body::empty())
    .unwrap();
    let (st, _, body) = call(&state, req).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"for bob");

    // Alice is not the recipient.
    let req = with_cookie(
        Request::builder()
            .method("GET")
            .uri(format!("/api/v1/shared/{id}")),
        Some(&alice),
    )
    .body(Body::empty())
    .unwrap();
    let (st, _, _) = call(&state, req).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Bob cannot revoke it.
    let req = with_cookie(
        Request::builder()
            .method("DELETE")
            .uri(format!("/api/v1/shares/{id}")),
        Some(&bob),
    )
    .body(Body::empty())
    .unwrap();
    let (st, _, _) = call(&state, req).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Incoming list.
    let req = with_cookie(
        Request::builder()
            .method("GET")
            .uri("/api/v1/shares/incoming"),
        Some(&bob),
    )
    .body(Body::empty())
    .unwrap();
    let (st, _, body) = call(&state, req).await;
    assert_eq!(st, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).contains("alice"));

    // Vault paths are not shareable.
    let (st, _) = create_share(
        &state,
        &alice,
        serde_json::json!({"path":"/_vault/x","kind":"public","expires_in_secs":60}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn expiry_is_enforced() {
    let (state, dir) = setup();
    let alice = login(&state, "alice").await;
    put_file(&state, &alice, "/a.txt", "short").await;
    let (st, body) = create_share(
        &state,
        &alice,
        serde_json::json!({"path":"/a.txt","kind":"public","expires_in_secs":1}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let token = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    let (st, _, _) = call(&state, Request::builder().method("GET").uri(format!("/s/{token}")).body(Body::empty()).unwrap()).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(&dir);
}

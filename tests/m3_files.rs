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
        "fubaku-m3-{}-{}-{}",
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

async fn call(
    state: &AppState,
    req: Request<Body>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let app = router(state.clone()).layer(Extension(Peer::Unix));
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    (status, headers, body.to_vec())
}

fn req(method: &str, uri: &str, body: Body, token: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("cookie", format!("yc_session={t}"));
    }
    b.body(body).unwrap()
}

async fn login(state: &AppState) -> String {
    let body = Body::from(
        serde_json::json!({"username":"alice","password":"correct horse battery"}).to_string(),
    );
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

fn put_req(path: &str, bytes: &[u8], token: &str, lock: Option<&str>, if_match: Option<&str>) -> Request<Body> {
    let mut b = Request::builder()
        .method("PUT")
        .uri(format!("/api/v1/files?path={path}"))
        .header("cookie", format!("yc_session={token}"));
    if let Some(l) = lock {
        b = b.header("x-lock-token", l);
    }
    if let Some(m) = if_match {
        b = b.header("if-match", m);
    }
    b.body(Body::from(bytes.to_vec())).unwrap()
}

#[tokio::test]
async fn put_download_range_list_delete() {
    let (state, dir, _) = setup();
    let token = login(&state).await;
    let payload = b"hello fubaku";
    let (st, headers, _) = call(&state, put_req("/docs/a.txt", payload, &token, None, None)).await;
    assert_eq!(st, StatusCode::CREATED);
    let etag = headers.get("etag").unwrap().to_str().unwrap().trim_matches('"').to_string();

    let (st, headers, body) = call(
        &state,
        req("GET", "/api/v1/files?path=/docs/a.txt", Body::empty(), Some(&token)),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, payload);
    assert_eq!(headers.get("accept-ranges").unwrap(), "bytes");

    let mut r = Request::builder()
        .method("GET")
        .uri("/api/v1/files?path=/docs/a.txt")
        .header("cookie", format!("yc_session={token}"))
        .header("range", "bytes=6-11")
        .body(Body::empty())
        .unwrap();
    let (st, headers, body) = call(&state, r).await;
    assert_eq!(st, StatusCode::PARTIAL_CONTENT);
    assert_eq!(&body, b"fubaku");
    assert_eq!(headers.get("content-range").unwrap(), "bytes 6-11/12");

    r = Request::builder()
        .method("HEAD")
        .uri("/api/v1/files?path=/docs/a.txt")
        .header("cookie", format!("yc_session={token}"))
        .body(Body::empty())
        .unwrap();
    let (st, headers, body) = call(&state, r).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(headers.get("content-length").unwrap(), "12");
    assert!(body.is_empty());

    let (st, _, body) = call(
        &state,
        req("GET", "/api/v1/files/list?path=/docs", Body::empty(), Some(&token)),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["items"][0]["name"], "a.txt");

    let (st, _, body) = call(
        &state,
        req("GET", "/api/v1/files/list?path=/", Body::empty(), Some(&token)),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["items"][0]["type"], "dir");

    let mut d = Request::builder()
        .method("DELETE")
        .uri("/api/v1/files?path=/docs/a.txt")
        .header("cookie", format!("yc_session={token}"))
        .header("if-match", format!("\"{etag}\""))
        .body(Body::empty())
        .unwrap();
    let (st, _, _) = call(&state, d).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    d = Request::builder()
        .method("GET")
        .uri("/api/v1/files?path=/docs/a.txt")
        .header("cookie", format!("yc_session={token}"))
        .body(Body::empty())
        .unwrap();
    let (st, _, _) = call(&state, d).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn if_match_and_lock_and_quota() {
    let (state, dir, user_id) = setup();
    let token = login(&state).await;
    let (_, headers, _) = call(&state, put_req("/a.txt", b"one", &token, None, None)).await;
    let etag = headers.get("etag").unwrap().to_str().unwrap().trim_matches('"').to_string();

    // Stale If-Match.
    let (st, _, _) = call(
        &state,
        put_req("/a.txt", b"two", &token, None, Some("\"deadbeef\"")),
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);

    // Lock blocks another writer that lacks the token.
    let body = Body::from(serde_json::json!({"path":"/locked.txt","timeout_sec":60}).to_string());
    let (st, _, body) = call(
        &state,
        Request::builder()
            .method("POST")
            .uri("/api/v1/locks")
            .header("content-type", "application/json")
            .header("cookie", format!("yc_session={token}"))
            .body(body)
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let lock = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _, _) = call(&state, put_req("/locked.txt", b"nope", &token, None, None)).await;
    assert_eq!(st, StatusCode::LOCKED);
    let (st, _, _) = call(
        &state,
        put_req("/locked.txt", b"ok", &token, Some(&lock), None),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Quota.
    state.store.lock().unwrap().set_user_quota(user_id, 4).unwrap();
    let (st, _, _) = call(&state, put_req("/big.bin", b"12345", &token, None, None)).await;
    assert_eq!(st, StatusCode::INSUFFICIENT_STORAGE);

    // Clean etag use.
    let _ = etag;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn resumable_upload_two_patches() {
    let (state, dir, _) = setup();
    let token = login(&state).await;
    let size = 64 * 1024 + 10;
    let body = Body::from(serde_json::json!({"path":"/big.bin","size":size}).to_string());
    let (st, _, body) = call(
        &state,
        Request::builder()
            .method("POST")
            .uri("/api/v1/uploads")
            .header("content-type", "application/json")
            .header("cookie", format!("yc_session={token}"))
            .body(body)
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let id = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut payload = vec![7u8; size];
    payload[0] = 1;
    payload[size - 1] = 9;
    let first = &payload[..64 * 1024];
    let second = &payload[64 * 1024..];

    let (st, _, _) = call(
        &state,
        Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/uploads/{id}"))
            .header("content-type", "application/octet-stream")
            .header("content-range", format!("bytes 0-{}/*", 64 * 1024 - 1))
            .header("cookie", format!("yc_session={token}"))
            .body(Body::from(first.to_vec()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, body) = call(
        &state,
        Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/uploads/{id}"))
            .header("content-type", "application/octet-stream")
            .header("content-range", format!("bytes {}-{}/*", 64 * 1024, size - 1))
            .header("cookie", format!("yc_session={token}"))
            .body(Body::from(second.to_vec()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["offset"], size);

    let (st, _, _) = call(
        &state,
        Request::builder()
            .method("POST")
            .uri(format!("/api/v1/uploads/{id}/commit"))
            .header("cookie", format!("yc_session={token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, body) = call(
        &state,
        req("GET", "/api/v1/files?path=/big.bin", Body::empty(), Some(&token)),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, payload);
    let _ = std::fs::remove_dir_all(&dir);
}

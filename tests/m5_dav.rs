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
        "fubaku-m5-{}-{}-{}",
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
    (AppState::new(store, false), dir)
}

async fn call(state: &AppState, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let app = router(state.clone()).layer(Extension(Peer::Unix));
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = axum::body::to_bytes(resp.into_body(), 4 << 20).await.unwrap();
    (status, headers, body.to_vec())
}

fn basic(user: &str, token: &str) -> String {
    let raw = format!("{user}:{token}");
    format!("Basic {}", data_encoding::BASE64.encode(raw.as_bytes()))
}

async fn login(state: &AppState) -> String {
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/login")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"username":"alice","password":"correct horse battery"}).to_string(),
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

async fn app_token(state: &AppState, session: &str) -> String {
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/app-passwords")
        .header("content-type", "application/json")
        .header("cookie", format!("yc_session={session}"))
        .body(Body::from(r#"{"name":"dav"}"#))
        .unwrap();
    let (st, _, body) = call(state, req).await;
    assert_eq!(st, StatusCode::OK);
    serde_json::from_slice::<serde_json::Value>(&body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string()
}

fn dav_req(method: &str, uri: &str, auth: Option<&str>, body: Body) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(a) = auth {
        b = b.header("authorization", a);
    }
    b.body(body).unwrap()
}

const PROPFIND_BODY: &str = r#"<?xml version="1.0"?>
<d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getcontentlength/><d:getetag/></d:prop></d:propfind>"#;

#[tokio::test]
async fn dav_auth_put_get_propfind_mkcol_move() {
    let (state, dir) = setup();
    let session = login(&state).await;
    let token = app_token(&state, &session).await;
    let auth = basic("alice", &token);

    // No auth.
    let (st, headers, _) = call(&state, dav_req("GET", "/dav/x", None, Body::empty())).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(headers.get("www-authenticate").is_some());

    // A browser session token is not a DAV credential.
    let (st, _, _) = call(&state, dav_req("GET", "/dav/x", Some(&basic("alice", &session)), Body::empty())).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // PUT.
    let (st, _, _) = call(&state, dav_req("PUT", "/dav/test.txt", Some(&auth), Body::from("hello dav"))).await;
    assert_eq!(st, StatusCode::CREATED);

    // GET.
    let (st, _, body) = call(&state, dav_req("GET", "/dav/test.txt", Some(&auth), Body::empty())).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"hello dav");

    // PROPFIND depth 1 on the collection.
    let req = Request::builder()
        .method("PROPFIND")
        .uri("/dav/")
        .header("authorization", &auth)
        .header("depth", "1")
        .header("content-type", "application/xml")
        .body(Body::from(PROPFIND_BODY))
        .unwrap();
    let (st, _, body) = call(&state, req).await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("test.txt"), "{text}");

    // PROPFIND file properties.
    let req = Request::builder()
        .method("PROPFIND")
        .uri("/dav/test.txt")
        .header("authorization", &auth)
        .header("depth", "0")
        .header("content-type", "application/xml")
        .body(Body::from(PROPFIND_BODY))
        .unwrap();
    let (st, _, body) = call(&state, req).await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert!(String::from_utf8_lossy(&body).contains('9'));

    // MKCOL and a file inside it.
    let (st, _, _) = call(&state, dav_req("MKCOL", "/dav/dir/", Some(&auth), Body::empty())).await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _, _) = call(&state, dav_req("PUT", "/dav/dir/a.txt", Some(&auth), Body::from("a"))).await;
    assert_eq!(st, StatusCode::CREATED);
    let req = Request::builder()
        .method("PROPFIND")
        .uri("/dav/dir/")
        .header("authorization", &auth)
        .header("depth", "1")
        .header("content-type", "application/xml")
        .body(Body::from(PROPFIND_BODY))
        .unwrap();
    let (st, _, body) = call(&state, req).await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert!(String::from_utf8_lossy(&body).contains("a.txt"));

    // MOVE.
    let req = Request::builder()
        .method("MOVE")
        .uri("/dav/test.txt")
        .header("authorization", &auth)
        .header("destination", "http://localhost/dav/moved.txt")
        .body(Body::empty())
        .unwrap();
    let (st, _, _) = call(&state, req).await;
    assert!(st == StatusCode::CREATED || st == StatusCode::NO_CONTENT, "{st}");
    let (st, _, body) = call(&state, dav_req("GET", "/dav/moved.txt", Some(&auth), Body::empty())).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"hello dav");
    let (st, _, _) = call(&state, dav_req("GET", "/dav/test.txt", Some(&auth), Body::empty())).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Vault namespace stays out of DAV.
    let (st, _, _) = call(&state, dav_req("PUT", "/dav/_vault/x", Some(&auth), Body::from("no"))).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // DELETE.
    let (st, _, _) = call(&state, dav_req("DELETE", "/dav/moved.txt", Some(&auth), Body::empty())).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn dav_if_match_and_lock() {
    let (state, dir) = setup();
    let session = login(&state).await;
    let token = app_token(&state, &session).await;
    let auth = basic("alice", &token);

    let (st, _, _) = call(&state, dav_req("PUT", "/dav/f.txt", Some(&auth), Body::from("v1"))).await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, headers, _) = call(&state, dav_req("GET", "/dav/f.txt", Some(&auth), Body::empty())).await;
    assert_eq!(st, StatusCode::OK);
    let etag = headers.get("etag").unwrap().to_str().unwrap().to_string();

    // Stale If-Match.
    let req = Request::builder()
        .method("PUT")
        .uri("/dav/f.txt")
        .header("authorization", &auth)
        .header("if-match", "\"deadbeef\"")
        .body(Body::from("v2"))
        .unwrap();
    let (st, _, _) = call(&state, req).await;
    assert_eq!(st, StatusCode::PRECONDITION_FAILED);

    // Correct If-Match.
    let req = Request::builder()
        .method("PUT")
        .uri("/dav/f.txt")
        .header("authorization", &auth)
        .header("if-match", etag)
        .body(Body::from("v2"))
        .unwrap();
    let (st, _, _) = call(&state, req).await;
    assert!(st == StatusCode::NO_CONTENT || st == StatusCode::OK, "{st}");

    // LOCK and UNLOCK.
    let lock_body = r#"<?xml version="1.0"?>
<d:lockinfo xmlns:d="DAV:"><d:lockscope><d:exclusive/></d:lockscope><d:locktype><d:write/></d:locktype><d:owner><d:href>alice</d:href></d:owner></d:lockinfo>"#;
    let req = Request::builder()
        .method("LOCK")
        .uri("/dav/f.txt")
        .header("authorization", &auth)
        .header("content-type", "application/xml")
        .header("timeout", "Second-3600")
        .body(Body::from(lock_body))
        .unwrap();
    let (st, headers, body) = call(&state, req).await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let lock_token = headers
        .get("lock-token")
        .map(|v| v.to_str().unwrap().to_string())
        .expect("lock token");

    let req = Request::builder()
        .method("UNLOCK")
        .uri("/dav/f.txt")
        .header("authorization", &auth)
        .header("lock-token", &lock_token)
        .body(Body::empty())
        .unwrap();
    let (st, _, _) = call(&state, req).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let _ = std::fs::remove_dir_all(&dir);
}

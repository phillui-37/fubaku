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
        "fubaku-m7-{}-{}-{}",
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
        .body(Body::from(r#"{"name":"caldav"}"#))
        .unwrap();
    let (st, _, body) = call(state, req).await;
    assert_eq!(st, StatusCode::OK);
    serde_json::from_slice::<serde_json::Value>(&body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string()
}

fn basic(token: &str) -> String {
    format!(
        "Basic {}",
        data_encoding::BASE64.encode(format!("alice:{token}").as_bytes())
    )
}

fn req(method: &str, uri: &str, auth: &str, body: Body) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", auth)
        .body(body)
        .unwrap()
}

const EVENT_2026: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:e1@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260101T100000Z\r\nDTEND:20260101T110000Z\r\nSUMMARY:Test event\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
const EVENT_2027: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:e2@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20270101T100000Z\r\nDTEND:20270101T110000Z\r\nSUMMARY:Later event\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

#[tokio::test]
async fn mkcalendar_put_and_calendar_query() {
    let (state, dir) = setup();
    let session = login(&state).await;
    let token = app_token(&state, &session).await;
    let auth = basic(&token);

    // MKCALENDAR.
    let (st, _, body) = call(&state, req("MKCALENDAR", "/dav/calendars/alice/work/", &auth, Body::empty())).await;
    assert_eq!(st, StatusCode::CREATED, "{}", String::from_utf8_lossy(&body));

    // PROPFIND shows a calendar collection.
    let propfind = r#"<?xml version="1.0"?>
<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
<D:prop><D:resourcetype/><C:supported-calendar-component-set/><D:displayname/></D:prop></D:propfind>"#;
    let r = Request::builder()
        .method("PROPFIND")
        .uri("/dav/calendars/alice/work/")
        .header("authorization", &auth)
        .header("depth", "0")
        .header("content-type", "application/xml")
        .body(Body::from(propfind))
        .unwrap();
    let (st, _, body) = call(&state, r).await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("calendar"), "resourcetype: {text}");
    assert!(text.contains("supported-calendar-component-set"), "{text}");

    // PUT two events.
    let (st, _, _) = call(&state, req("PUT", "/dav/calendars/alice/work/e1.ics", &auth, Body::from(EVENT_2026))).await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _, _) = call(&state, req("PUT", "/dav/calendars/alice/work/e2.ics", &auth, Body::from(EVENT_2027))).await;
    assert_eq!(st, StatusCode::CREATED);

    // calendar-query time range only matches the 2026 event.
    let query = r#"<?xml version="1.0"?>
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
<D:prop><D:getetag/><C:calendar-data/></D:prop>
<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">
<C:time-range start="20260101T000000Z" end="20260102T000000Z"/>
</C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"#;
    let r = Request::builder()
        .method("REPORT")
        .uri("/dav/calendars/alice/work/")
        .header("authorization", &auth)
        .header("depth", "1")
        .header("content-type", "application/xml")
        .body(Body::from(query))
        .unwrap();
    let (st, _, body) = call(&state, r).await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("e1.ics"), "{text}");
    assert!(!text.contains("e2.ics"), "{text}");
    assert!(text.contains("Test event"), "{text}");
    assert!(text.contains("calendar-data"), "{text}");

    // multiget returns the body.
    let multiget = r#"<?xml version="1.0"?>
<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
<D:prop><D:getetag/><C:calendar-data/></D:prop>
<D:href>/dav/calendars/alice/work/e1.ics</D:href></C:calendar-multiget>"#;
    let r = Request::builder()
        .method("REPORT")
        .uri("/dav/calendars/alice/work/")
        .header("authorization", &auth)
        .header("depth", "1")
        .header("content-type", "application/xml")
        .body(Body::from(multiget))
        .unwrap();
    let (st, _, body) = call(&state, r).await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert!(String::from_utf8_lossy(&body).contains("Test event"));

    // Plain GET still works.
    let (st, _, body) = call(&state, req("GET", "/dav/calendars/alice/work/e1.ics", &auth, Body::empty())).await;
    assert_eq!(st, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).contains("Test event"));

    // A plain MKCOL is not a calendar.
    let (st, _, _) = call(&state, req("MKCOL", "/dav/plain/", &auth, Body::empty())).await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _, body) = call(
        &state,
        Request::builder()
            .method("PROPFIND")
            .uri("/dav/plain/")
            .header("authorization", &auth)
            .header("depth", "0")
            .header("content-type", "application/xml")
            .body(Body::from(propfind))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    let text = String::from_utf8_lossy(&body);
    assert!(!text.contains("<C:calendar"), "plain MKCOL must not be a calendar: {text}");

    let _ = std::fs::remove_dir_all(&dir);
}

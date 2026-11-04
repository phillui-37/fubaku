//! RFC 6578 sync-collection. Recurrence stays in tests/m7b_recurrence.rs.

use axum::body::{Body, HttpBody};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::Extension;
use tower::ServiceExt;

use fubaku::{router, AppState, KdfParams, Peer, Store};

fn tmp() -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let p = std::env::temp_dir().join(format!(
        "fubaku-m7b-sync-{}-{}-{}",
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

fn setup() -> (AppState, std::path::PathBuf) {
    let dir = tmp();
    let init = Store::init_with_kdf(&dir, b"host", weak()).unwrap();
    let mut store = init.store;
    store.create_user("alice", "correct horse battery").unwrap();
    store.create_user("bob", "other horse battery").unwrap();
    (AppState::new(store, false), dir)
}

async fn call(state: &AppState, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let app = router(state.clone()).layer(Extension(Peer::Unix));
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = axum::body::to_bytes(resp.into_body(), 4 << 20)
        .await
        .unwrap();
    (status, headers, body.to_vec())
}

async fn login(state: &AppState, username: &str, password: &str) -> String {
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/login")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"username": username, "password": password}).to_string(),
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

async fn app_token(state: &AppState, session: &str, name: &str) -> String {
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/app-passwords")
        .header("content-type", "application/json")
        .header("cookie", format!("yc_session={session}"))
        .body(Body::from(format!(r#"{{"name":"{name}"}}"#)))
        .unwrap();
    let (st, _, body) = call(state, req).await;
    assert_eq!(st, StatusCode::OK);
    serde_json::from_slice::<serde_json::Value>(&body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string()
}

fn basic(user: &str, token: &str) -> String {
    format!(
        "Basic {}",
        data_encoding::BASE64.encode(format!("{user}:{token}").as_bytes())
    )
}

fn req(method: &str, uri: &str, auth: &str, body: Body) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", auth)
        .header("content-length", body.size_hint().exact().unwrap())
        .body(body)
        .unwrap()
}

fn event(uid: &str, summary: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260101T100000Z\r\nDTEND:20260101T110000Z\r\nSUMMARY:{summary}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

fn sync_report(token: Option<&str>) -> String {
    let token_xml = match token {
        Some(t) => format!("<D:sync-token>{t}</D:sync-token>"),
        None => "<D:sync-token/>".to_string(),
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<D:sync-collection xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
{token_xml}<D:sync-level>1</D:sync-level>\
<D:prop><D:getetag/><C:calendar-data/></D:prop></D:sync-collection>"
    )
}

async fn report(state: &AppState, auth: &str, uri: &str, body: &str) -> (StatusCode, String) {
    let r = Request::builder()
        .method("REPORT")
        .uri(uri)
        .header("authorization", auth)
        .header("content-type", "application/xml")
        .header("depth", "1")
        .body(Body::from(body.to_string()))
        .unwrap();
    let (st, _, body) = call(state, r).await;
    (st, String::from_utf8_lossy(&body).into_owned())
}

fn sync_token(xml: &str) -> String {
    let start = xml.find("<D:sync-token>").expect("sync-token") + "<D:sync-token>".len();
    let end = xml[start..].find("</D:sync-token>").expect("close") + start;
    xml[start..end].to_string()
}

async fn mkcalendar(state: &AppState, auth: &str, uri: &str) {
    let (st, _, body) = call(state, req("MKCALENDAR", uri, auth, Body::empty())).await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
}

async fn put(state: &AppState, auth: &str, uri: &str, body: &str) -> StatusCode {
    let (st, _, _) = call(state, req("PUT", uri, auth, Body::from(body.to_string()))).await;
    st
}

#[tokio::test]
async fn initial_sync_then_add_and_delete_delta() {
    let (state, dir) = setup();
    let session = login(&state, "alice", "correct horse battery").await;
    let token = app_token(&state, &session, "caldav").await;
    let auth = basic("alice", &token);
    mkcalendar(&state, &auth, "/dav/calendars/alice/work/").await;

    let (st, xml) = report(
        &state,
        &auth,
        "/dav/calendars/alice/work/",
        &sync_report(None),
    )
    .await;
    assert_eq!(st, StatusCode::MULTI_STATUS, "{xml}");
    assert!(
        !xml.contains("e1.ics"),
        "empty collection leaked a member: {xml}"
    );
    let t0 = sync_token(&xml);
    assert!(
        t0.starts_with("http://fubaku/ns/sync/"),
        "initial sync must issue a token URI: {t0}"
    );

    assert_eq!(
        put(
            &state,
            &auth,
            "/dav/calendars/alice/work/e1.ics",
            &event("e1", "One")
        )
        .await,
        StatusCode::CREATED
    );
    assert_eq!(
        put(
            &state,
            &auth,
            "/dav/calendars/alice/work/e2.ics",
            &event("e2", "Two")
        )
        .await,
        StatusCode::CREATED
    );

    let (st, xml) = report(
        &state,
        &auth,
        "/dav/calendars/alice/work/",
        &sync_report(Some(&t0)),
    )
    .await;
    assert_eq!(st, StatusCode::MULTI_STATUS, "{xml}");
    assert!(xml.contains("e1.ics"), "{xml}");
    assert!(xml.contains("e2.ics"), "{xml}");
    assert!(xml.contains("One"), "calendar-data missing: {xml}");
    assert!(xml.contains("<D:getetag>"), "{xml}");
    assert!(!xml.contains("404"), "add must not be a tombstone: {xml}");
    let t1 = sync_token(&xml);
    assert_ne!(t0, t1);

    let (st, _, _) = call(
        &state,
        req(
            "DELETE",
            "/dav/calendars/alice/work/e1.ics",
            &auth,
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, xml) = report(
        &state,
        &auth,
        "/dav/calendars/alice/work/",
        &sync_report(Some(&t1)),
    )
    .await;
    assert_eq!(st, StatusCode::MULTI_STATUS, "{xml}");
    assert!(xml.contains("e1.ics"), "{xml}");
    assert!(xml.contains("404"), "delete must be a 404 tombstone: {xml}");
    assert!(
        !xml.contains("e2.ics"),
        "unchanged member leaked into the delta: {xml}"
    );
    assert!(
        !xml.contains("One"),
        "tombstone must not carry calendar-data: {xml}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn move_emits_tombstone_and_add() {
    let (state, dir) = setup();
    let session = login(&state, "alice", "correct horse battery").await;
    let token = app_token(&state, &session, "caldav").await;
    let auth = basic("alice", &token);
    mkcalendar(&state, &auth, "/dav/calendars/alice/work/").await;
    assert_eq!(
        put(
            &state,
            &auth,
            "/dav/calendars/alice/work/e1.ics",
            &event("e1", "Moved")
        )
        .await,
        StatusCode::CREATED
    );
    let (st, xml) = report(
        &state,
        &auth,
        "/dav/calendars/alice/work/",
        &sync_report(None),
    )
    .await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    let t0 = sync_token(&xml);

    let r = Request::builder()
        .method("MOVE")
        .uri("/dav/calendars/alice/work/e1.ics")
        .header("authorization", &auth)
        .header("destination", "/dav/calendars/alice/work/e1-renamed.ics")
        .body(Body::empty())
        .unwrap();
    let (st, _, body) = call(&state, r).await;
    assert!(
        st == StatusCode::CREATED || st == StatusCode::NO_CONTENT,
        "MOVE {}: {}",
        st,
        String::from_utf8_lossy(&body)
    );

    let (st, xml) = report(
        &state,
        &auth,
        "/dav/calendars/alice/work/",
        &sync_report(Some(&t0)),
    )
    .await;
    assert_eq!(st, StatusCode::MULTI_STATUS, "{xml}");
    assert!(xml.contains("e1.ics"), "old href missing: {xml}");
    assert!(xml.contains("404"), "old href must be a tombstone: {xml}");
    assert!(xml.contains("e1-renamed.ics"), "new href missing: {xml}");
    assert!(
        xml.contains("Moved"),
        "new href must carry calendar-data: {xml}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rejects_malformed_foreign_and_future_tokens() {
    let (state, dir) = setup();
    let alice_session = login(&state, "alice", "correct horse battery").await;
    let bob_session = login(&state, "bob", "other horse battery").await;
    let alice = basic("alice", &app_token(&state, &alice_session, "a").await);
    let bob = basic("bob", &app_token(&state, &bob_session, "b").await);
    mkcalendar(&state, &alice, "/dav/calendars/alice/work/").await;
    mkcalendar(&state, &bob, "/dav/calendars/bob/work/").await;
    mkcalendar(&state, &alice, "/dav/calendars/alice/home/").await;

    assert_eq!(
        put(
            &state,
            &alice,
            "/dav/calendars/alice/work/e1.ics",
            &event("e1", "One")
        )
        .await,
        StatusCode::CREATED
    );
    let (st, xml) = report(
        &state,
        &alice,
        "/dav/calendars/alice/work/",
        &sync_report(None),
    )
    .await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    let alice_token = sync_token(&xml);

    let (st, xml) = report(
        &state,
        &alice,
        "/dav/calendars/alice/work/",
        &sync_report(Some("not-a-token")),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "malformed: {xml}");

    let (st, xml) = report(
        &state,
        &alice,
        "/dav/calendars/alice/home/",
        &sync_report(Some(&alice_token)),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "foreign calendar: {xml}");

    let (st, xml) = report(
        &state,
        &bob,
        "/dav/calendars/bob/work/",
        &sync_report(Some(&alice_token)),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "foreign owner: {xml}");

    let future = format!("{}9", alice_token.rsplit_once('/').unwrap().0);
    // seq 9 was never issued. The real token ends in the current high water.
    let (st, xml) = report(
        &state,
        &alice,
        "/dav/calendars/alice/work/",
        &sync_report(Some(&format!("{future}"))),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "future token: {xml}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn collections_are_isolated_and_plain_mkcol_is_not_a_calendar() {
    let (state, dir) = setup();
    let session = login(&state, "alice", "correct horse battery").await;
    let auth = basic("alice", &app_token(&state, &session, "caldav").await);
    mkcalendar(&state, &auth, "/dav/calendars/alice/work/").await;
    mkcalendar(&state, &auth, "/dav/calendars/alice/home/").await;
    let (st, _, _) = call(&state, req("MKCOL", "/dav/plain/", &auth, Body::empty())).await;
    assert_eq!(st, StatusCode::CREATED);

    assert_eq!(
        put(
            &state,
            &auth,
            "/dav/calendars/alice/work/e1.ics",
            &event("e1", "Work")
        )
        .await,
        StatusCode::CREATED
    );
    assert_eq!(
        put(
            &state,
            &auth,
            "/dav/calendars/alice/home/e9.ics",
            &event("e9", "Home")
        )
        .await,
        StatusCode::CREATED
    );
    assert_eq!(
        put(
            &state,
            &auth,
            "/dav/plain/note.ics",
            &event("n", "Not a calendar")
        )
        .await,
        StatusCode::CREATED
    );

    let (st, work) = report(
        &state,
        &auth,
        "/dav/calendars/alice/work/",
        &sync_report(None),
    )
    .await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert!(work.contains("e1.ics"), "{work}");
    assert!(!work.contains("e9.ics"), "home leaked into work: {work}");
    assert!(
        !work.contains("note.ics"),
        "plain dir leaked into work: {work}"
    );

    let (st, home) = report(
        &state,
        &auth,
        "/dav/calendars/alice/home/",
        &sync_report(None),
    )
    .await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert!(home.contains("e9.ics"), "{home}");
    assert!(!home.contains("e1.ics"), "work leaked into home: {home}");

    let (st, plain) = report(&state, &auth, "/dav/plain/", &sync_report(None)).await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "plain MKCOL must not sync: {plain}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn changes_and_token_survive_restart() {
    let dir = tmp();
    let init = Store::init_with_kdf(&dir, b"host", weak()).unwrap();
    let mut store = init.store;
    store.create_user("alice", "correct horse battery").unwrap();
    let state = AppState::new(store, false);
    let session = login(&state, "alice", "correct horse battery").await;
    let auth = basic("alice", &app_token(&state, &session, "caldav").await);
    mkcalendar(&state, &auth, "/dav/calendars/alice/work/").await;
    let (st, xml) = report(
        &state,
        &auth,
        "/dav/calendars/alice/work/",
        &sync_report(None),
    )
    .await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    let t0 = sync_token(&xml);
    assert_eq!(
        put(
            &state,
            &auth,
            "/dav/calendars/alice/work/e1.ics",
            &event("e1", "Durable")
        )
        .await,
        StatusCode::CREATED
    );
    drop(state);

    let store = Store::open(&dir, b"host").unwrap();
    let state = AppState::new(store, false);
    let session = login(&state, "alice", "correct horse battery").await;
    let auth = basic("alice", &app_token(&state, &session, "caldav-2").await);
    let (st, xml) = report(
        &state,
        &auth,
        "/dav/calendars/alice/work/",
        &sync_report(Some(&t0)),
    )
    .await;
    assert_eq!(st, StatusCode::MULTI_STATUS, "{xml}");
    assert!(xml.contains("e1.ics"), "change lost across restart: {xml}");
    assert!(xml.contains("Durable"), "{xml}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn propfind_returns_sync_token_and_getctag() {
    let (state, dir) = setup();
    let session = login(&state, "alice", "correct horse battery").await;
    let auth = basic("alice", &app_token(&state, &session, "caldav").await);
    mkcalendar(&state, &auth, "/dav/calendars/alice/work/").await;
    assert_eq!(
        put(
            &state,
            &auth,
            "/dav/calendars/alice/work/e1.ics",
            &event("e1", "One")
        )
        .await,
        StatusCode::CREATED
    );

    let propfind = r#"<?xml version="1.0"?>
<D:propfind xmlns:D="DAV:" xmlns:CS="http://calendarserver.org/ns/">
<D:prop><D:sync-token/><CS:getctag/></D:prop></D:propfind>"#;
    let r = Request::builder()
        .method("PROPFIND")
        .uri("/dav/calendars/alice/work/")
        .header("authorization", &auth)
        .header("depth", "0")
        .header("content-type", "application/xml")
        .header("content-length", propfind.len())
        .body(Body::from(propfind))
        .unwrap();
    let (st, _, body) = call(&state, r).await;
    let text = String::from_utf8_lossy(&body).into_owned();
    assert_eq!(st, StatusCode::MULTI_STATUS, "{text}");
    assert!(text.contains("sync-token"), "{text}");
    assert!(text.contains("getctag"), "{text}");
    assert!(
        text.contains("/calendars/alice/work/"),
        "token path: {text}"
    );
    assert!(
        !text.contains(">0<"),
        "ctag must advance after a put: {text}"
    );

    let (st, _, _) = call(&state, req("MKCOL", "/dav/plain/", &auth, Body::empty())).await;
    assert_eq!(st, StatusCode::CREATED);
    let r = Request::builder()
        .method("PROPFIND")
        .uri("/dav/plain/")
        .header("authorization", &auth)
        .header("depth", "0")
        .header("content-type", "application/xml")
        .header("content-length", propfind.len())
        .body(Body::from(propfind))
        .unwrap();
    let (st, _, body) = call(&state, r).await;
    assert_eq!(
        st,
        StatusCode::MULTI_STATUS,
        "plain MKCOL PROPFIND remains a multistatus: {}",
        String::from_utf8_lossy(&body)
    );
    let text = std::str::from_utf8(&body).unwrap();
    let doc = roxmltree::Document::parse(text).unwrap();
    assert!(
        doc.descendants()
            .any(|n| n.has_tag_name(("DAV:", "status"))
                && n.text().is_some_and(|s| s.contains("404")))
    );
    assert!(!doc
        .descendants()
        .any(|n| n.has_tag_name(("DAV:", "sync-token")) && n.text().is_some()));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn calendar_multiget_still_reaches_dav_server() {
    let (state, dir) = setup();
    let session = login(&state, "alice", "correct horse battery").await;
    let auth = basic("alice", &app_token(&state, &session, "caldav").await);
    mkcalendar(&state, &auth, "/dav/calendars/alice/work/").await;
    assert_eq!(
        put(
            &state,
            &auth,
            "/dav/calendars/alice/work/e1.ics",
            &event("e1", "Kept")
        )
        .await,
        StatusCode::CREATED
    );
    let multiget = r#"<?xml version="1.0"?>
<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
<D:prop><D:getetag/><C:calendar-data/></D:prop>
<D:href>/dav/calendars/alice/work/e1.ics</D:href></C:calendar-multiget>"#;
    let (st, xml) = report(&state, &auth, "/dav/calendars/alice/work/", multiget).await;
    assert_eq!(st, StatusCode::MULTI_STATUS, "{xml}");
    assert!(
        xml.contains("Kept"),
        "multiget must still return the body: {xml}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

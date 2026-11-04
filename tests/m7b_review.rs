//! Independent checks for the M7b handoff, added during Lead review.
use axum::{
    body::Body,
    http::{Request, StatusCode},
    Extension,
};
use tower::ServiceExt;
use fubaku::{router, AppState, KdfParams, Peer, Store};

struct Fixture {
    state: AppState,
    dir: std::path::PathBuf,
    auth: String,
}
impl Fixture {
    async fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("fubaku-m7b-review-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = Store::init_with_kdf(
            &dir,
            b"host",
            KdfParams {
                m_kib: 8,
                t: 1,
                p: 1,
            },
        )
        .unwrap()
        .store;
        store.create_user("alice", "correct horse battery").unwrap();
        let state = AppState::new(store, false);
        let app = router(state.clone()).layer(Extension(Peer::Unix));
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"username":"alice","password":"correct horse battery"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let response = router(state.clone())
            .layer(Extension(Peer::Unix))
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/app-passwords")
                    .header("cookie", cookie)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"name":"review"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let auth = format!(
            "Basic {}",
            data_encoding::BASE64
                .encode(format!("alice:{}", json["token"].as_str().unwrap()).as_bytes())
        );
        let f = Self { state, dir, auth };
        assert_eq!(
            f.call("MKCALENDAR", "/dav/review/", "").await.0,
            StatusCode::CREATED
        );
        f
    }
    async fn call(&self, method: &str, path: &str, body: &str) -> (StatusCode, String) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", &self.auth)
            .header("content-length", body.len());
        if method == "PROPFIND" {
            request = request
                .header("depth", "1")
                .header("content-type", "application/xml");
        }
        let response = router(self.state.clone())
            .layer(Extension(Peer::Unix))
            .oneshot(request.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 4 << 20)
            .await
            .unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }
    async fn put(&self, name: &str, events: &str) {
        let ics = format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//review//EN\r\n{events}END:VCALENDAR\r\n"
        );
        let (status, body) = self
            .call("PUT", &format!("/dav/review/{name}.ics"), &ics)
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    async fn query(&self, start: &str, end: &str) -> String {
        let xml = format!(
            r#"<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:D="DAV:"><D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="{start}" end="{end}"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"#
        );
        let (status, body) = self.call("REPORT", "/dav/review/", &xml).await;
        assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");
        body
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
fn event(uid: &str, fields: &str) -> String {
    format!("BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20260101T000000Z\r\n{fields}END:VEVENT\r\n")
}

#[tokio::test]
async fn recurrence_skips_dst_gap_without_consuming_count() {
    let f = Fixture::new().await;
    f.put("gap", &event("gap", "DTSTART;TZID=America/New_York:20260307T023000\r\nDURATION:PT30M\r\nRRULE:FREQ=DAILY;COUNT=3\r\n")).await;
    let gap = f.query("20260308T070000Z", "20260308T090000Z").await;
    assert!(
        !gap.contains("gap.ics"),
        "nonexistent 02:30 must be skipped: {gap}"
    );
    let third = f.query("20260310T060000Z", "20260310T070000Z").await;
    assert!(
        third.contains("gap.ics"),
        "the skipped time must not consume COUNT: {third}"
    );
}

#[tokio::test]
async fn last_weekday_of_year_uses_the_last_week() {
    let f = Fixture::new().await;
    f.put(
        "last-sunday",
        &event(
            "last",
            "DTSTART:20251228T090000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=YEARLY;BYDAY=-1SU;COUNT=2\r\n",
        ),
    )
    .await;
    assert!(f
        .query("20261227T090000Z", "20261227T100000Z")
        .await
        .contains("last-sunday.ics"));
    assert!(!f
        .query("20261220T090000Z", "20261220T100000Z")
        .await
        .contains("last-sunday.ics"));
}

#[tokio::test]
async fn propfind_keeps_other_namespaces_and_allprop_includes() {
    let f = Fixture::new().await;
    for request in [
        r#"<D:propfind xmlns:D="DAV:" xmlns:A="http://apache.org/dav/props/"><D:prop><D:resourcetype/><D:sync-token/><A:executable/></D:prop></D:propfind>"#,
        r#"<D:propfind xmlns:D="DAV:"><D:allprop/><D:include><D:sync-token/><D:supported-report-set/></D:include></D:propfind>"#,
    ] {
        let (status, body) = f.call("PROPFIND", "/dav/review/", request).await;
        assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");
        let doc = roxmltree::Document::parse(&body).unwrap();
        assert!(
            doc.descendants()
                .any(|n| n.has_tag_name(("DAV:", "sync-token"))
                    && n.text().is_some_and(|t| !t.is_empty())),
            "{body}"
        );
        assert!(
            doc.descendants()
                .any(|n| n.has_tag_name(("DAV:", "collection"))),
            "{body}"
        );
    }
}

#[tokio::test]
async fn embedded_timezone_outside_expansion_range_fails_closed() {
    let f = Fixture::new().await;
    let zone = "BEGIN:VTIMEZONE\r\nTZID:Review/Fixed\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0200\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n";
    f.put(
        "far-future",
        &format!(
            "{zone}{}",
            event(
                "future",
                "DTSTART;TZID=Review/Fixed:21020720T090000\r\nDURATION:PT1H\r\n"
            )
        ),
    )
    .await;
    let body = f.query("21020720T000000Z", "21020721T000000Z").await;
    assert!(
        body.contains("403 Forbidden"),
        "unsupported zone years must not use a guessed offset: {body}"
    );
}

#[tokio::test]
async fn override_moves_an_instance_and_exdate_does_not_extend_count() {
    let f = Fixture::new().await;
    let mut events = event("move", "DTSTART:20260101T100000Z\r\nDTEND:20260101T110000Z\r\nRRULE:FREQ=DAILY;COUNT=3\r\nEXDATE:20260103T100000Z\r\n");
    events.push_str(&event(
        "move",
        "RECURRENCE-ID:20260102T100000Z\r\nDTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\n",
    ));
    f.put("override", &events).await;
    assert!(!f
        .query("20260102T000000Z", "20260103T000000Z")
        .await
        .contains("override.ics"));
    assert!(!f
        .query("20260103T000000Z", "20260105T000000Z")
        .await
        .contains("override.ics"));
    assert!(f
        .query("20260105T000000Z", "20260106T000000Z")
        .await
        .contains("override.ics"));
}

#[tokio::test]
async fn monthly_31st_skips_short_month_and_yearly_leap_day_survives() {
    let f = Fixture::new().await;
    f.put("monthly", &event("monthly", "DTSTART:20260131T100000Z\r\nDTEND:20260131T110000Z\r\nRRULE:FREQ=MONTHLY;COUNT=3;BYMONTHDAY=31\r\n")).await;
    assert!(!f
        .query("20260201T000000Z", "20260301T000000Z")
        .await
        .contains("monthly.ics"));
    assert!(f
        .query("20260531T000000Z", "20260601T000000Z")
        .await
        .contains("monthly.ics"));
    assert!(!f
        .query("20260731T000000Z", "20260801T000000Z")
        .await
        .contains("monthly.ics"));
    f.put("leap", &event("leap", "DTSTART:20240229T100000Z\r\nDTEND:20240229T110000Z\r\nRRULE:FREQ=YEARLY;COUNT=2;BYMONTH=2;BYMONTHDAY=29\r\n")).await;
    assert!(f
        .query("20280229T000000Z", "20280301T000000Z")
        .await
        .contains("leap.ics"));
    assert!(!f
        .query("20320229T000000Z", "20320301T000000Z")
        .await
        .contains("leap.ics"));
}

#[tokio::test]
async fn iana_recurrence_keeps_wall_time_across_spring_dst() {
    let f = Fixture::new().await;
    f.put("dst", &event("dst", "DTSTART;TZID=America/New_York:20260301T090000\r\nDTEND;TZID=America/New_York:20260301T100000\r\nRRULE:FREQ=WEEKLY;COUNT=3\r\n")).await;
    assert!(f
        .query("20260308T130000Z", "20260308T140000Z")
        .await
        .contains("dst.ics"));
    assert!(!f
        .query("20260308T140000Z", "20260308T150000Z")
        .await
        .contains("dst.ics"));
}

#[tokio::test]
async fn sync_is_discoverable_and_requires_a_valid_request() {
    let f = Fixture::new().await;
    let (status, body) = f.call("PROPFIND", "/dav/review/", r#"<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/><D:supported-report-set/><D:sync-token/></D:prop></D:propfind>"#).await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");
    let doc = roxmltree::Document::parse(&body).unwrap();
    assert!(
        doc.descendants()
            .any(|n| n.has_tag_name(("DAV:", "collection"))),
        "normal PROPFIND properties must be preserved: {body}"
    );
    assert!(
        doc.descendants()
            .any(|n| n.has_tag_name(("DAV:", "sync-collection"))),
        "sync REPORT must be discoverable: {body}"
    );
    assert!(
        doc.descendants()
            .any(|n| n.has_tag_name(("DAV:", "sync-token"))
                && n.text().is_some_and(|t| !t.is_empty())),
        "sync-token must be readable: {body}"
    );
    // Lead-owned assertion: RFC 6578 section 6.1 requires sync-token.
    // Initial sync uses an empty element; an absent element is malformed.
    let (status, body) = f.call("REPORT", "/dav/review/", r#"<D:sync-collection xmlns:D="DAV:"><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>"#).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "missing sync-token must fail: {body}"
    );
    let (status, body) = f.call("REPORT", "/dav/review/", r#"<D:sync-collection xmlns:D="DAV:"><D:sync-token>not-a-token</D:sync-token><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>"#).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a token that was never issued must fail: {body}"
    );
}

#[tokio::test]
async fn deleting_calendar_then_mkcol_does_not_keep_calendar_state() {
    let f = Fixture::new().await;
    assert_eq!(
        f.call("DELETE", "/dav/review/", "").await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        f.call("MKCOL", "/dav/review/", "").await.0,
        StatusCode::CREATED
    );
    let (status, body) = f.call("REPORT", "/dav/review/", r#"<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>"#).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "plain MKCOL must not inherit the deleted calendar: {body}"
    );
}

#[tokio::test]
async fn sync_limit_does_not_skip_members_and_hrefs_are_encoded() {
    let f = Fixture::new().await;
    let event = "BEGIN:VEVENT\r\nUID:limit\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260101T090000Z\r\nEND:VEVENT\r\n";
    f.put("a%20b%26%C3%A9", event).await;
    f.put("second", event).await;
    let report = r#"<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:limit><D:nresults>1</D:nresults></D:limit><D:prop><D:getetag/></D:prop></D:sync-collection>"#;
    let (status, body) = f.call("REPORT", "/dav/review", report).await;
    assert_eq!(status, StatusCode::INSUFFICIENT_STORAGE, "{body}");
    assert!(body.contains("number-of-matches-within-limits"));
    assert!(
        !body.contains("sync-token"),
        "an incomplete response must not advance the token"
    );
    let report = r#"<D:sync-collection xmlns:D="DAV:"><D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/><unknown/></D:prop></D:sync-collection>"#;
    let (status, body) = f.call("REPORT", "/dav/review", report).await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");
    let doc = roxmltree::Document::parse(&body).unwrap();
    let hrefs: Vec<_> = doc
        .descendants()
        .filter(|n| n.has_tag_name(("DAV:", "href")))
        .filter_map(|n| n.text())
        .collect();
    assert_eq!(
        hrefs,
        ["/dav/review/a%20b%26%C3%A9.ics", "/dav/review/second.ics"]
    );
    assert!(body.contains("404 Not Found"));
}

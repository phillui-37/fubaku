//! M7b: CalDAV recurrence and time-zone correctness.
//!
//! These tests go through the HTTP REPORT route, so they exercise the same
//! path a client uses: MKCALENDAR, PUT, then `calendar-query`.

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
        "fubaku-m7b-recur-{}-{}-{}",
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

fn weak() -> KdfParams {
    KdfParams {
        m_kib: 8,
        t: 1,
        p: 1,
    }
}

struct Ctx {
    state: AppState,
    auth: String,
    dir: std::path::PathBuf,
}

impl Drop for Ctx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A ready calendar at `/dav/calendars/alice/work/`.
async fn ctx() -> Ctx {
    let dir = tmp();
    let init = Store::init_with_kdf(&dir, b"host", weak()).unwrap();
    let mut store = init.store;
    store.create_user("alice", "correct horse battery").unwrap();
    let state = AppState::new(store, false);

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/login")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"username":"alice","password":"correct horse battery"}).to_string(),
        ))
        .unwrap();
    let (st, headers, _) = call(&state, req).await;
    assert_eq!(st, StatusCode::OK);
    let session = headers
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .trim_start_matches("yc_session=")
        .to_string();

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/app-passwords")
        .header("content-type", "application/json")
        .header("cookie", format!("yc_session={session}"))
        .body(Body::from(r#"{"name":"caldav"}"#))
        .unwrap();
    let (st, _, body) = call(&state, req).await;
    assert_eq!(st, StatusCode::OK);
    let token = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let auth = format!(
        "Basic {}",
        data_encoding::BASE64.encode(format!("alice:{token}").as_bytes())
    );

    let (st, _, body) = call(
        &state,
        req_builder(
            "MKCALENDAR",
            "/dav/calendars/alice/work/",
            &auth,
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );

    Ctx { state, auth, dir }
}

fn req_builder(method: &str, uri: &str, auth: &str, body: Body) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", auth)
        .body(body)
        .unwrap()
}

impl Ctx {
    async fn put(&self, name: &str, ics: &str) -> StatusCode {
        let uri = format!("/dav/calendars/alice/work/{name}");
        let (st, _, body) = call(
            &self.state,
            req_builder("PUT", &uri, &self.auth, Body::from(ics.to_string())),
        )
        .await;
        assert!(
            st == StatusCode::CREATED || st == StatusCode::NO_CONTENT,
            "PUT {name} -> {st}: {}",
            String::from_utf8_lossy(&body)
        );
        st
    }

    async fn query(&self, start: &str, end: &str) -> (StatusCode, String) {
        let body = format!(
            r#"<?xml version="1.0"?>
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
<D:prop><D:getetag/><C:calendar-data/></D:prop>
<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">
<C:time-range start="{start}" end="{end}"/>
</C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"#
        );
        let r = Request::builder()
            .method("REPORT")
            .uri("/dav/calendars/alice/work/")
            .header("authorization", &self.auth)
            .header("depth", "1")
            .header("content-type", "application/xml")
            .body(Body::from(body))
            .unwrap();
        let (st, _, body) = call(&self.state, r).await;
        (st, String::from_utf8_lossy(&body).to_string())
    }
}

fn ics(inner: &str) -> String {
    format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n{inner}END:VCALENDAR\r\n")
}

/// Assert exactly the named resources are in the multistatus, and no others.
fn assert_only(body: &str, want: &[&str], not_want: &[&str]) {
    for name in want {
        assert!(body.contains(name), "expected {name} in response: {body}");
    }
    for name in not_want {
        assert!(
            !body.contains(name),
            "unexpected {name} in response: {body}"
        );
    }
}

// ---------------------------------------------------------------- recurrence

const WEEKLY_WITH_EXDATE: &str = "BEGIN:VEVENT\r\nUID:weekly@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260105T090000Z\r\nDTEND:20260105T100000Z\r\nRRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=10\r\nEXDATE:20260119T090000Z\r\nSUMMARY:Weekly standup\r\nEND:VEVENT\r\n";

#[tokio::test]
async fn weekly_rrule_expands_and_exdate_is_honoured() {
    let c = ctx().await;
    c.put("weekly.ics", &ics(WEEKLY_WITH_EXDATE)).await;

    // Week 1 contains the first instance.
    let (st, body) = c.query("20260105T000000Z", "20260106T000000Z").await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert_only(&body, &["weekly.ics"], &[]);

    // Two weeks later: the rule must expand, not stay at its first instance.
    // This is the M7 gap: a recurring event used to appear once, at DTSTART.
    let (_, body) = c.query("20260112T000000Z", "20260113T000000Z").await;
    assert_only(&body, &["weekly.ics"], &[]);

    // A later instance again.
    let (_, body) = c.query("20260202T000000Z", "20260203T000000Z").await;
    assert_only(&body, &["weekly.ics"], &[]);
}

#[tokio::test]
async fn exdate_removes_only_that_instance() {
    let c = ctx().await;
    c.put("weekly.ics", &ics(WEEKLY_WITH_EXDATE)).await;

    // 2026-01-19 is EXDATEd. The window covers only that day.
    let (st, body) = c.query("20260119T000000Z", "20260120T000000Z").await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert_only(&body, &[], &["weekly.ics"]);

    // The neighbouring weeks are still there, so EXDATE is per instance.
    let (_, body) = c.query("20260126T000000Z", "20260127T000000Z").await;
    assert_only(&body, &["weekly.ics"], &[]);
    let (_, body) = c.query("20260112T000000Z", "20260113T000000Z").await;
    assert_only(&body, &["weekly.ics"], &[]);
}

#[tokio::test]
async fn rdate_adds_an_instance() {
    let c = ctx().await;
    let body = ics("BEGIN:VEVENT\r\nUID:rdate@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260105T090000Z\r\nDTEND:20260105T100000Z\r\nRRULE:FREQ=WEEKLY;COUNT=2\r\nRDATE:20260401T090000Z\r\nSUMMARY:With rdate\r\nEND:VEVENT\r\n");
    c.put("rdate.ics", &body).await;

    // COUNT=2 covers 01-05 and 01-12 only.
    let (_, got) = c.query("20260119T000000Z", "20260120T000000Z").await;
    assert_only(&got, &[], &["rdate.ics"]);

    // The RDATE instance is present even though the rule itself ended.
    let (_, got) = c.query("20260401T000000Z", "20260402T000000Z").await;
    assert_only(&got, &["rdate.ics"], &[]);
}

#[tokio::test]
async fn monthly_until_bounds_the_rule() {
    let c = ctx().await;
    let body = ics("BEGIN:VEVENT\r\nUID:monthly@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260115T140000Z\r\nDTEND:20260115T150000Z\r\nRRULE:FREQ=MONTHLY;BYMONTHDAY=15;UNTIL=20260415T140000Z\r\nSUMMARY:Monthly review\r\nEND:VEVENT\r\n");
    c.put("monthly.ics", &body).await;

    // Inside the UNTIL: present.
    let (st, got) = c.query("20260315T000000Z", "20260316T000000Z").await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert_only(&got, &["monthly.ics"], &[]);

    // UNTIL is inclusive: 2026-04-15 14:00Z still matches.
    let (_, got) = c.query("20260415T000000Z", "20260416T000000Z").await;
    assert_only(&got, &["monthly.ics"], &[]);

    // Past UNTIL: nothing.
    let (_, got) = c.query("20260515T000000Z", "20260516T000000Z").await;
    assert_only(&got, &[], &["monthly.ics"]);
    let (_, got) = c.query("20261215T000000Z", "20261216T000000Z").await;
    assert_only(&got, &[], &["monthly.ics"]);
}

#[tokio::test]
async fn monthly_byday_ordinal_and_yearly() {
    let c = ctx().await;
    // Second Tuesday of every month.
    c.put(
        "second-tuesday.ics",
        &ics("BEGIN:VEVENT\r\nUID:tu2@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260113T100000Z\r\nDTEND:20260113T110000Z\r\nRRULE:FREQ=MONTHLY;BYDAY=2TU;COUNT=6\r\nSUMMARY:Second Tuesday\r\nEND:VEVENT\r\n"),
    )
    .await;
    // Yearly on March 10.
    c.put(
        "yearly.ics",
        &ics("BEGIN:VEVENT\r\nUID:yearly@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260310T120000Z\r\nDTEND:20260310T130000Z\r\nRRULE:FREQ=YEARLY;BYMONTH=3;BYMONTHDAY=10;COUNT=3\r\nSUMMARY:Yearly\r\nEND:VEVENT\r\n"),
    )
    .await;

    // 2026-02-10 is the second Tuesday of February.
    let (_, got) = c.query("20260210T000000Z", "20260211T000000Z").await;
    assert_only(&got, &["second-tuesday.ics"], &["yearly.ics"]);

    // 2027-03-10 exists in both: yearly 2027 and second Tuesday of March 2027
    // is 03-09, so only the yearly event is on 03-10.
    let (_, got) = c.query("20270310T000000Z", "20270311T000000Z").await;
    assert_only(&got, &["yearly.ics"], &["second-tuesday.ics"]);

    // 2028-03-10: yearly COUNT=3 allows 2026, 2027, 2028.
    let (_, got) = c.query("20280310T000000Z", "20280311T000000Z").await;
    assert_only(&got, &["yearly.ics"], &[]);

    // 2029 is past COUNT=3.
    let (_, got) = c.query("20290310T000000Z", "20290311T000000Z").await;
    assert_only(&got, &[], &["yearly.ics"]);
}

#[tokio::test]
async fn recurrence_id_override_replaces_the_instance() {
    let c = ctx().await;
    let body = ics(concat!(
        "BEGIN:VEVENT\r\nUID:ovr@example\r\nDTSTAMP:20260101T000000Z\r\n",
        "DTSTART:20260105T090000Z\r\nDTEND:20260105T100000Z\r\n",
        "RRULE:FREQ=WEEKLY;COUNT=4\r\nSUMMARY:Master\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:ovr@example\r\nDTSTAMP:20260101T000000Z\r\n",
        "RECURRENCE-ID:20260112T090000Z\r\n",
        "DTSTART:20260113T150000Z\r\nDTEND:20260113T160000Z\r\n",
        "SUMMARY:Moved to Tuesday\r\nEND:VEVENT\r\n"
    ));
    c.put("ovr.ics", &body).await;

    // The original Monday 01-12 slot is gone.
    let (_, got) = c.query("20260112T000000Z", "20260113T000000Z").await;
    assert_only(&got, &[], &["ovr.ics"]);

    // It now lives on Tuesday 01-13.
    let (_, got) = c.query("20260113T000000Z", "20260114T000000Z").await;
    assert_only(&got, &["ovr.ics"], &[]);

    // Untouched instances still match their own slots.
    let (_, got) = c.query("20260105T000000Z", "20260106T000000Z").await;
    assert_only(&got, &["ovr.ics"], &[]);
    let (_, got) = c.query("20260119T000000Z", "20260120T000000Z").await;
    assert_only(&got, &["ovr.ics"], &[]);
}

// ---------------------------------------------------------------- time zones

/// TZID event: 2026-01-15 23:30 in New York is 2026-01-16 04:30 UTC. A query
/// window on 01-16 UTC must match, and a window on 01-15 UTC must not.
const TZID_MIDNIGHT: &str = "BEGIN:VEVENT\r\nUID:tz@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=America/New_York:20260115T233000\r\nDTEND;TZID=America/New_York:20260116T003000\r\nSUMMARY:Late night NY\r\nEND:VEVENT\r\n";

#[tokio::test]
async fn tzid_event_crossing_utc_midnight() {
    let c = ctx().await;
    c.put("tz.ics", &ics(TZID_MIDNIGHT)).await;

    // 23:30 EST on 01-15 == 04:30Z on 01-16.
    let (st, got) = c.query("20260116T040000Z", "20260116T050000Z").await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert_only(&got, &["tz.ics"], &[]);

    // The UTC day before the local date must not match: treating TZID as UTC
    // (the M7 behaviour) would put it on 01-15 and produce a false match here.
    let (_, got) = c.query("20260115T233000Z", "20260116T000000Z").await;
    assert_only(&got, &[], &["tz.ics"]);

    // And the local day boundary in UTC terms.
    let (_, got) = c.query("20260116T000000Z", "20260116T010000Z").await;
    assert_only(&got, &[], &["tz.ics"]);
}

#[tokio::test]
async fn tzid_summer_dst_offset_differs_from_winter() {
    let c = ctx().await;
    // 09:00-10:00 local. In July this is EDT (UTC-4) -> 13:00-14:00Z.
    let body = ics("BEGIN:VEVENT\r\nUID:dst@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=America/New_York:20260715T090000\r\nDTEND;TZID=America/New_York:20260715T100000\r\nSUMMARY:Summer morning\r\nEND:VEVENT\r\n");
    c.put("dst.ics", &body).await;

    // EDT: 09:00 local == 13:00Z.
    let (_, got) = c.query("20260715T125900Z", "20260715T130100Z").await;
    assert_only(&got, &["dst.ics"], &[]);

    // The winter offset (EST, UTC-5) would put it at 14:00Z. That must not
    // match: the DST transition is being applied, not a fixed offset.
    let (_, got) = c.query("20260715T140100Z", "20260715T150000Z").await;
    assert_only(&got, &[], &["dst.ics"]);
}

/// A non-IANA TZID backed by an embedded VTIMEZONE with a STANDARD and a
/// DAYLIGHT observance: fixed +02:00 / +03:00, no IANA entry of this name.
const CUSTOM_VTZ: &str = concat!(
    "BEGIN:VTIMEZONE\r\nTZID:Custom/TestZone\r\n",
    "BEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nTZOFFSETFROM:+0300\r\nTZOFFSETTO:+0200\r\nRRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\nEND:STANDARD\r\n",
    "BEGIN:DAYLIGHT\r\nDTSTART:19700329T020000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0300\r\nRRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\nEND:DAYLIGHT\r\n",
    "END:VTIMEZONE\r\n"
);

#[tokio::test]
async fn embedded_vtimezone_is_used_when_tzid_is_not_iana() {
    let c = ctx().await;
    // January: STANDARD +02:00. 10:00 local == 08:00Z.
    let body = ics(&format!(
        "{CUSTOM_VTZ}BEGIN:VEVENT\r\nUID:vtz@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=Custom/TestZone:20260120T100000\r\nDTEND;TZID=Custom/TestZone:20260120T110000\r\nSUMMARY:Custom zone\r\nEND:VEVENT\r\n"
    ));
    c.put("vtz.ics", &body).await;

    let (st, got) = c.query("20260120T075900Z", "20260120T080100Z").await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert_only(&got, &["vtz.ics"], &[]);

    // The naive-UTC reading would be 10:00-11:00Z; that range must not match.
    let (_, got) = c.query("20260120T100000Z", "20260120T103000Z").await;
    assert_only(&got, &[], &["vtz.ics"]);
}

#[tokio::test]
async fn embedded_vtimezone_daylight_transition_is_applied() {
    let c = ctx().await;
    // July: DAYLIGHT +03:00. 10:00 local == 07:00Z.
    let body = ics(&format!(
        "{CUSTOM_VTZ}BEGIN:VEVENT\r\nUID:vtzs@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=Custom/TestZone:20260720T100000\r\nDTEND;TZID=Custom/TestZone:20260720T110000\r\nSUMMARY:Custom summer\r\nEND:VEVENT\r\n"
    ));
    c.put("vtzs.ics", &body).await;

    let (st, got) = c.query("20260720T065900Z", "20260720T070100Z").await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert_only(&got, &["vtzs.ics"], &[]);

    // The winter offset (+02:00) would put 10:00 local at 08:00Z, i.e. a
    // 08:00-09:00Z span. In July the event is over by then, so a window that
    // only the winter offset could explain must not match.
    let (_, got) = c.query("20260720T083000Z", "20260720T093000Z").await;
    assert_only(&got, &[], &["vtzs.ics"]);

    // And the +03:00 reading is the whole story: the event ends at 08:00Z.
    let (_, got) = c.query("20260720T075900Z", "20260720T080100Z").await;
    assert_only(&got, &["vtzs.ics"], &[]);
}

#[tokio::test]
async fn unknown_tzid_fails_closed() {
    let c = ctx().await;
    // No VTIMEZONE for this TZID, and it is not an IANA name. There must be no
    // silent UTC fallback, so the resource is reported as invalid and never as
    // a match.
    let body = ics("BEGIN:VEVENT\r\nUID:bad-tz@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=Mars/Olympus:20260120T100000\r\nDTEND;TZID=Mars/Olympus:20260120T110000\r\nSUMMARY:Bad zone\r\nEND:VEVENT\r\n");
    c.put("badtz.ics", &body).await;

    for (start, end) in [
        ("20260120T095900Z", "20260120T100100Z"),
        ("20260120T000000Z", "20260121T000000Z"),
    ] {
        let (st, got) = c.query(start, end).await;
        assert_eq!(st, StatusCode::MULTI_STATUS);
        // Reported, but not as a match: 403 + valid-calendar-object-resource.
        assert!(
            got.contains("badtz.ics"),
            "invalid resource must be reported: {got}"
        );
        assert!(
            got.contains("403 Forbidden"),
            "invalid resource must not claim a 200 match: {got}"
        );
        assert!(!got.contains("200 OK"), "must not report a match: {got}");
    }
}

// ------------------------------------------------------- non-recurring, edges

#[tokio::test]
async fn non_recurring_still_filters_correctly() {
    let c = ctx().await;
    c.put(
        "plain.ics",
        &ics("BEGIN:VEVENT\r\nUID:plain@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260110T120000Z\r\nDTEND:20260110T130000Z\r\nSUMMARY:Plain\r\nEND:VEVENT\r\n"),
    )
    .await;

    let (st, got) = c.query("20260110T000000Z", "20260111T000000Z").await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert_only(&got, &["plain.ics"], &[]);

    let (_, got) = c.query("20260111T000000Z", "20260112T000000Z").await;
    assert_only(&got, &[], &["plain.ics"]);
    let (_, got) = c.query("20260109T000000Z", "20260110T000000Z").await;
    assert_only(&got, &[], &["plain.ics"]);

    // An event straddling the window start still overlaps it (half-open).
    let (_, got) = c.query("20260110T123000Z", "20260110T133000Z").await;
    assert_only(&got, &["plain.ics"], &[]);
}

#[tokio::test]
async fn unbounded_rrule_does_not_hang_and_is_bounded() {
    let c = ctx().await;
    // No COUNT, no UNTIL: an infinite daily rule. Must terminate.
    c.put(
        "forever.ics",
        &ics("BEGIN:VEVENT\r\nUID:forever@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260101T060000Z\r\nDTEND:20260101T070000Z\r\nRRULE:FREQ=DAILY\r\nSUMMARY:Forever\r\nEND:VEVENT\r\n"),
    )
    .await;

    let (st, got) = c.query("20261231T000000Z", "20270101T000000Z").await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert_only(&got, &["forever.ics"], &[]);

    // With an open start bound the walk still stops at the window end.
    let body = r#"<?xml version="1.0"?>
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
<D:prop><D:getetag/></D:prop>
<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">
<C:time-range end="20260105T000000Z"/>
</C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"#;
    let r = Request::builder()
        .method("REPORT")
        .uri("/dav/calendars/alice/work/")
        .header("authorization", &c.auth)
        .header("depth", "1")
        .header("content-type", "application/xml")
        .body(Body::from(body))
        .unwrap();
    let (st, _, out) = call(&c.state, r).await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert!(String::from_utf8_lossy(&out).contains("forever.ics"));
}

#[tokio::test]
async fn malformed_and_unsupported_inputs_fail_closed() {
    let c = ctx().await;
    // Not an iCalendar body at all.
    c.put("garbage.ics", "this is not an ics file\r\n").await;
    // Unsupported FREQ.
    c.put(
        "hourly.ics",
        &ics("BEGIN:VEVENT\r\nUID:h@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260110T120000Z\r\nDTEND:20260110T130000Z\r\nRRULE:FREQ=HOURLY\r\nSUMMARY:Hourly\r\nEND:VEVENT\r\n"),
    )
    .await;
    // Truncated component: no END:VEVENT.
    c.put(
        "trunc.ics",
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:t@example\r\nDTSTART:20260110T120000Z\r\n",
    )
    .await;
    // A good event, to prove the bad ones do not poison the collection.
    c.put(
        "good.ics",
        &ics("BEGIN:VEVENT\r\nUID:good@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260110T120000Z\r\nDTEND:20260110T130000Z\r\nSUMMARY:Good\r\nEND:VEVENT\r\n"),
    )
    .await;

    let (st, got) = c.query("20260110T000000Z", "20260111T000000Z").await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    // The valid event matches.
    assert!(got.contains("good.ics"), "{got}");
    assert!(got.contains("200 OK"), "{got}");
    // The invalid ones are reported as invalid, never as matches.
    for name in ["garbage.ics", "hourly.ics", "trunc.ics"] {
        assert!(got.contains(name), "{name} must be reported: {got}");
        assert!(
            got.contains("403 Forbidden"),
            "{name} must not match: {got}"
        );
    }
}

#[tokio::test]
async fn empty_window_bounds_return_everything_valid() {
    let c = ctx().await;
    c.put(
        "e1.ics",
        &ics("BEGIN:VEVENT\r\nUID:e1@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260110T120000Z\r\nDTEND:20260110T130000Z\r\nSUMMARY:E1\r\nEND:VEVENT\r\n"),
    )
    .await;
    c.put(
        "e2.ics",
        &ics("BEGIN:VEVENT\r\nUID:e2@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20270110T120000Z\r\nDTEND:20270110T130000Z\r\nSUMMARY:E2\r\nEND:VEVENT\r\n"),
    )
    .await;

    let body = r#"<?xml version="1.0"?>
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
<D:prop><D:getetag/></D:prop>
<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"/>
</C:comp-filter></C:filter></C:calendar-query>"#;
    let r = Request::builder()
        .method("REPORT")
        .uri("/dav/calendars/alice/work/")
        .header("authorization", &c.auth)
        .header("depth", "1")
        .header("content-type", "application/xml")
        .body(Body::from(body))
        .unwrap();
    let (st, _, out) = call(&c.state, r).await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    let got = String::from_utf8_lossy(&out);
    assert!(got.contains("e1.ics") && got.contains("e2.ics"), "{got}");
}

#[tokio::test]
async fn recurring_event_starting_before_window_is_found_inside_it() {
    // The M7 gap in one test: the event starts in 2020, the query is 2026.
    // The old code only ever looked at DTSTART, so this returned nothing.
    let c = ctx().await;
    c.put(
        "long.ics",
        &ics("BEGIN:VEVENT\r\nUID:long@example\r\nDTSTAMP:20200101T000000Z\r\nDTSTART:20200106T080000Z\r\nDTEND:20200106T090000Z\r\nRRULE:FREQ=WEEKLY;BYDAY=MO\r\nSUMMARY:Since 2020\r\nEND:VEVENT\r\n"),
    )
    .await;

    // 2026-03-02 is a Monday.
    let (st, got) = c.query("20260302T000000Z", "20260303T000000Z").await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert_only(&got, &["long.ics"], &[]);

    // A Tuesday must not match.
    let (_, got) = c.query("20260303T000000Z", "20260304T000000Z").await;
    assert_only(&got, &[], &["long.ics"]);
}

#[tokio::test]
async fn vtodo_only_resource_is_not_a_vevent_match() {
    let c = ctx().await;
    c.put(
        "todo.ics",
        &ics("BEGIN:VTODO\r\nUID:todo@example\r\nDTSTAMP:20260101T000000Z\r\nDUE:20260120T120000Z\r\nSUMMARY:Task\r\nEND:VTODO\r\n"),
    )
    .await;
    c.put(
        "real.ics",
        &ics("BEGIN:VEVENT\r\nUID:real@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260120T120000Z\r\nDTEND:20260120T130000Z\r\nSUMMARY:Real\r\nEND:VEVENT\r\n"),
    )
    .await;

    // A VEVENT filter must not pick up the VTODO.
    let (st, got) = c.query("20260120T000000Z", "20260121T000000Z").await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert_only(&got, &["real.ics"], &["todo.ics"]);
}

// ------------------------------------------------- review defect regressions

#[tokio::test]
async fn byday_with_non_ascii_does_not_panic() {
    // `BYDAY=€` is a 3-byte character. Slicing at len-2 would panic on a
    // non-char-boundary. It must be rejected as invalid instead: the resource
    // is reported as 403, and the handler survives.
    let c = ctx().await;
    c.put(
        "euro.ics",
        &ics("BEGIN:VEVENT\r\nUID:euro@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260105T090000Z\r\nDTEND:20260105T100000Z\r\nRRULE:FREQ=WEEKLY;BYDAY=\u{20ac}\r\nSUMMARY:Bad byday\r\nEND:VEVENT\r\n"),
    )
    .await;
    // A second probe with a 2-byte non-ASCII char and a valid neighbouring
    // event, to prove the collection still serves other resources.
    c.put(
        "accent.ics",
        &ics("BEGIN:VEVENT\r\nUID:accent@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260105T090000Z\r\nDTEND:20260105T100000Z\r\nRRULE:FREQ=WEEKLY;BYDAY=\u{ff21}\r\nSUMMARY:Fullwidth A\r\nEND:VEVENT\r\n"),
    )
    .await;
    c.put(
        "ok.ics",
        &ics("BEGIN:VEVENT\r\nUID:ok@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260105T090000Z\r\nDTEND:20260105T100000Z\r\nSUMMARY:Ok\r\nEND:VEVENT\r\n"),
    )
    .await;

    let (st, got) = c.query("20260105T000000Z", "20260106T000000Z").await;
    assert_eq!(st, StatusCode::MULTI_STATUS, "{got}");
    assert!(
        got.contains("403 Forbidden"),
        "invalid BYDAY must be 403: {got}"
    );
    for name in ["euro.ics", "accent.ics"] {
        assert!(got.contains(name), "{name} must be reported: {got}");
    }
    assert!(got.contains("ok.ics"));
    assert!(got.contains("200 OK"));
}

#[tokio::test]
async fn small_count_with_open_window_matches_instead_of_failing() {
    // FREQ=DAILY;COUNT=2 with a start bound and no end: generation must stop
    // at COUNT, not run to the instance cap and be reported invalid.
    let c = ctx().await;
    c.put(
        "tiny.ics",
        &ics("BEGIN:VEVENT\r\nUID:tiny@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260101T090000Z\r\nDTEND:20260101T100000Z\r\nRRULE:FREQ=DAILY;COUNT=2\r\nSUMMARY:Two days\r\nEND:VEVENT\r\n"),
    )
    .await;

    let body = r#"<?xml version="1.0"?>
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
<D:prop><D:getetag/></D:prop>
<C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT">
<C:time-range start="20260101T000000Z"/>
</C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"#;
    let r = Request::builder()
        .method("REPORT")
        .uri("/dav/calendars/alice/work/")
        .header("authorization", &c.auth)
        .header("depth", "1")
        .header("content-type", "application/xml")
        .body(Body::from(body))
        .unwrap();
    let (st, _, out) = call(&c.state, r).await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    let got = String::from_utf8_lossy(&out);
    assert!(
        got.contains("200 OK"),
        "COUNT=2 must match, not fail: {got}"
    );
    assert!(!got.contains("403"), "COUNT=2 must not be invalid: {got}");
}

#[tokio::test]
async fn zoned_exdate_rdate_and_recurrence_id_share_the_master_domain() {
    // Master is 09:00 America/New_York. A zoned EXDATE naming 09:00 local must
    // identify that instance, not a 04:00 one.
    let c = ctx().await;
    let body = ics(concat!(
        "BEGIN:VEVENT\r\nUID:zoned@example\r\nDTSTAMP:20260101T000000Z\r\n",
        "DTSTART;TZID=America/New_York:20260102T090000\r\n",
        "DTEND;TZID=America/New_York:20260102T100000\r\n",
        "RRULE:FREQ=DAILY;COUNT=3\r\n",
        "EXDATE;TZID=America/New_York:20260103T090000\r\n",
        "SUMMARY:Zoned\r\nEND:VEVENT\r\n"
    ));
    c.put("zoned.ics", &body).await;

    // 09:00 EST == 14:00Z. Day 1 matches.
    let (_, got) = c.query("20260102T140000Z", "20260102T150000Z").await;
    assert_only(&got, &["zoned.ics"], &[]);
    // Day 2 is EXDATEd by a zoned value: must not match.
    let (_, got) = c.query("20260103T140000Z", "20260103T150000Z").await;
    assert_only(&got, &[], &["zoned.ics"]);
    // Day 3 still matches, so only the named instance was removed.
    let (_, got) = c.query("20260104T140000Z", "20260104T150000Z").await;
    assert_only(&got, &["zoned.ics"], &[]);

    // A zoned RECURRENCE-ID must identify the same 09:00 instance.
    let c2 = ctx().await;
    let body2 = ics(concat!(
        "BEGIN:VEVENT\r\nUID:zovr@example\r\nDTSTAMP:20260101T000000Z\r\n",
        "DTSTART;TZID=America/New_York:20260102T090000\r\n",
        "DTEND;TZID=America/New_York:20260102T100000\r\n",
        "RRULE:FREQ=DAILY;COUNT=3\r\nSUMMARY:Master\r\nEND:VEVENT\r\n",
        "BEGIN:VEVENT\r\nUID:zovr@example\r\nDTSTAMP:20260101T000000Z\r\n",
        "RECURRENCE-ID;TZID=America/New_York:20260103T090000\r\n",
        "DTSTART:20260105T160000Z\r\nDTEND:20260105T170000Z\r\n",
        "SUMMARY:Moved\r\nEND:VEVENT\r\n"
    ));
    c2.put("zovr.ics", &body2).await;

    // The named instance (day 2) is gone from its original slot.
    let (_, got) = c2.query("20260103T140000Z", "20260103T150000Z").await;
    assert_only(&got, &[], &["zovr.ics"]);
    // It now lives on 2026-01-05 16:00Z.
    let (_, got) = c2.query("20260105T160000Z", "20260105T170000Z").await;
    assert_only(&got, &["zovr.ics"], &[]);

    // A zoned RDATE adds an instance in the master's domain.
    let c3 = ctx().await;
    let body3 = ics(concat!(
        "BEGIN:VEVENT\r\nUID:zrd@example\r\nDTSTAMP:20260101T000000Z\r\n",
        "DTSTART;TZID=America/New_York:20260102T090000\r\n",
        "DTEND;TZID=America/New_York:20260102T100000\r\n",
        "RRULE:FREQ=DAILY;COUNT=1\r\n",
        "RDATE;TZID=America/New_York:20260401T090000\r\n",
        "SUMMARY:With zoned rdate\r\nEND:VEVENT\r\n"
    ));
    c3.put("zrd.ics", &body3).await;
    // 2026-04-01 is EDT (UTC-4): 09:00 local == 13:00Z.
    let (_, got) = c3.query("20260401T130000Z", "20260401T140000Z").await;
    assert_only(&got, &["zrd.ics"], &[]);
    // The winter-offset reading (14:00Z) must not match.
    let (_, got) = c3.query("20260401T140000Z", "20260401T150000Z").await;
    assert_only(&got, &[], &["zrd.ics"]);
}

#[tokio::test]
async fn dtend_zone_is_used_for_the_end() {
    // DTSTART 09:00Z, DTEND 05:00 America/New_York == 10:00Z. The event is
    // 09:00-10:00Z. Using DTSTART's zone for the end would make it 09:00-09:00
    // (or 09:00-14:00 depending on the mix-up), both wrong.
    let c = ctx().await;
    let body = ics("BEGIN:VEVENT\r\nUID:endzone@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260101T090000Z\r\nDTEND;TZID=America/New_York:20260101T050000\r\nSUMMARY:Mixed zones\r\nEND:VEVENT\r\n");
    c.put("endzone.ics", &body).await;

    // 09:30Z is inside.
    let (_, got) = c.query("20260101T093000Z", "20260101T094000Z").await;
    assert_only(&got, &["endzone.ics"], &[]);
    // 10:30Z is outside: the end is 10:00Z.
    let (_, got) = c.query("20260101T103000Z", "20260101T104000Z").await;
    assert_only(&got, &[], &["endzone.ics"]);
    // 08:30Z is before the start.
    let (_, got) = c.query("20260101T083000Z", "20260101T084000Z").await;
    assert_only(&got, &[], &["endzone.ics"]);
}

#[tokio::test]
async fn unknown_dtend_tzid_fails_closed() {
    // DTSTART has no zone; DTEND names an unknown TZID. It must not silently
    // inherit DTSTART's zone: the resource is invalid.
    let c = ctx().await;
    let body = ics("BEGIN:VEVENT\r\nUID:badend@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260101T090000Z\r\nDTEND;TZID=Mars/Olympus:20260101T100000\r\nSUMMARY:Bad end zone\r\nEND:VEVENT\r\n");
    c.put("badend.ics", &body).await;

    let (st, got) = c.query("20260101T000000Z", "20260102T000000Z").await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert!(got.contains("badend.ics"), "{got}");
    assert!(
        got.contains("403 Forbidden"),
        "unknown DTEND TZID must fail closed: {got}"
    );
    assert!(!got.contains("200 OK"), "{got}");
}

/// Same shape as CUSTOM_VTZ but every observance RRULE ends at
/// UNTIL=20251231T235959Z, so no transition happens after 2025. July 2026 must
/// therefore stay on the final October 2025 offset (+02:00), not invent +03:00.
const CUSTOM_VTZ_BOUNDED: &str = concat!(
    "BEGIN:VTIMEZONE\r\nTZID:Custom/BoundedZone\r\n",
    "BEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nTZOFFSETFROM:+0300\r\nTZOFFSETTO:+0200\r\nRRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU;UNTIL=20251231T235959Z\r\nEND:STANDARD\r\n",
    "BEGIN:DAYLIGHT\r\nDTSTART:19700329T020000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0300\r\nRRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU;UNTIL=20251231T235959Z\r\nEND:DAYLIGHT\r\n",
    "END:VTIMEZONE\r\n"
);

#[tokio::test]
async fn observance_until_stops_dst_invention() {
    let c = ctx().await;
    // July 2026, 10:00 local. The last transition is 2025-10-25 -> +02:00, so
    // the offset in July 2026 is +02:00 and 10:00 local == 08:00Z.
    let body = ics(&format!(
        "{CUSTOM_VTZ_BOUNDED}BEGIN:VEVENT\r\nUID:bounded@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=Custom/BoundedZone:20260720T100000\r\nDTEND;TZID=Custom/BoundedZone:20260720T110000\r\nSUMMARY:Bounded zone summer\r\nEND:VEVENT\r\n"
    ));
    c.put("bounded.ics", &body).await;

    // +02:00 is the correct reading.
    let (st, got) = c.query("20260720T075900Z", "20260720T080100Z").await;
    assert_eq!(st, StatusCode::MULTI_STATUS);
    assert_only(&got, &["bounded.ics"], &[]);

    // An invented +03:00 would put it at 07:00Z. That must not match.
    let (_, got) = c.query("20260720T065900Z", "20260720T070100Z").await;
    assert_only(&got, &[], &["bounded.ics"]);

    // Sanity: a real pre-UNTIL transition still works. 2025-06-20 (summer,
    // before UNTIL) is +03:00, so 10:00 local == 07:00Z.
    let c2 = ctx().await;
    let body2 = ics(&format!(
        "{CUSTOM_VTZ_BOUNDED}BEGIN:VEVENT\r\nUID:bounded25@example\r\nDTSTAMP:20250101T000000Z\r\nDTSTART;TZID=Custom/BoundedZone:20250620T100000\r\nDTEND;TZID=Custom/BoundedZone:20250620T110000\r\nSUMMARY:Before until\r\nEND:VEVENT\r\n"
    ));
    c2.put("bounded25.ics", &body2).await;
    let (_, got) = c2.query("20250620T065900Z", "20250620T070100Z").await;
    assert_only(&got, &["bounded25.ics"], &[]);
}

#[tokio::test]
async fn yearly_bymonthday_without_bymonth_expands_every_month() {
    // RFC 5545: FREQ=YEARLY with BYMONTHDAY and no BYMONTH means every month.
    // The bug collapsed this to DTSTART's month, giving Jan 15 in three years.
    let c = ctx().await;
    c.put(
        "monthly15.ics",
        &ics("BEGIN:VEVENT\r\nUID:m15@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260115T090000Z\r\nDTEND:20260115T100000Z\r\nRRULE:FREQ=YEARLY;BYMONTHDAY=15;COUNT=3\r\nSUMMARY:15th\r\nEND:VEVENT\r\n"),
    )
    .await;

    // Jan 15, Feb 15, Mar 15 2026 -- not Jan 2026/2027/2028.
    for (m, label) in [(1, "Jan"), (2, "Feb"), (3, "Mar")] {
        let (start, end) = match m {
            1 => ("20260115T000000Z", "20260116T000000Z"),
            2 => ("20260215T000000Z", "20260216T000000Z"),
            _ => ("20260315T000000Z", "20260316T000000Z"),
        };
        let (st, got) = c.query(start, end).await;
        assert_eq!(st, StatusCode::MULTI_STATUS);
        assert!(
            got.contains("monthly15.ics"),
            "{label} 15 must match COUNT=3: {got}"
        );
    }

    // COUNT=3 is exhausted by March, so April must not match.
    let (_, got) = c.query("20260415T000000Z", "20260416T000000Z").await;
    assert_only(&got, &[], &["monthly15.ics"]);

    // BYMONTH still restricts: the same rule with BYMONTH=3 fires in March only.
    let c2 = ctx().await;
    c2.put(
        "march15.ics",
        &ics("BEGIN:VEVENT\r\nUID:mr15@example\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260315T090000Z\r\nDTEND:20260315T100000Z\r\nRRULE:FREQ=YEARLY;BYMONTH=3;BYMONTHDAY=15;COUNT=2\r\nSUMMARY:March 15\r\nEND:VEVENT\r\n"),
    )
    .await;
    let (_, got) = c2.query("20260315T000000Z", "20260316T000000Z").await;
    assert_only(&got, &["march15.ics"], &[]);
    let (_, got) = c2.query("20260415T000000Z", "20260416T000000Z").await;
    assert_only(&got, &[], &["march15.ics"]);
    let (_, got) = c2.query("20270315T000000Z", "20270316T000000Z").await;
    assert_only(&got, &["march15.ics"], &[]);
}

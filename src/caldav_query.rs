//! Minimal CalDAV `calendar-query` REPORT.
//!
//! `dav-server` 0.11 parses the report but does not apply the time-range
//! filter, so the filter is applied here. Recurrence is expanded and time
//! zones are resolved; see [`expand`].
//!
//! Resource selection is fail-closed: a resource that cannot be evaluated is
//! reported as `403 valid-calendar-object-resource` in the response propstat
//! rather than being silently included or silently dropped.

mod expand;
mod ical;
mod rrule;
mod tz;

use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::NaiveDateTime;

use crate::http::{db, ApiError, AppState};
use expand::{Outcome, Window};

/// True when the request body is a `calendar-query` REPORT.
pub fn wants(body: &[u8]) -> bool {
    let text = match std::str::from_utf8(body) {
        Ok(t) => t,
        Err(_) => return false,
    };
    let doc = match roxmltree::Document::parse(text) {
        Ok(d) => d,
        Err(_) => return false,
    };
    doc.root_element().tag_name().name() == "calendar-query"
}

struct Query {
    window: Window,
    want_etag: bool,
    want_data: bool,
}

fn parse_query(body: &[u8]) -> Option<Query> {
    let text = std::str::from_utf8(body).ok()?;
    let doc = roxmltree::Document::parse(text).ok()?;
    let root = doc.root_element();
    let mut window = Window::default();
    let mut want_etag = false;
    let mut want_data = false;
    for node in root.descendants() {
        match node.tag_name().name() {
            "time-range" => {
                if window.start.is_none() {
                    if let Some(v) = node.attribute("start") {
                        window.start = Some(parse_ics_stamp(v)?);
                    }
                }
                if window.end.is_none() {
                    if let Some(v) = node.attribute("end") {
                        window.end = Some(parse_ics_stamp(v)?);
                    }
                }
            }
            "getetag" => want_etag = true,
            "calendar-data" => want_data = true,
            _ => {}
        }
    }
    // A reversed window matches nothing; refuse it instead of guessing.
    if let (Some(start), Some(end)) = (window.start, window.end) {
        if start >= end {
            return None;
        }
    }
    if !want_etag && !want_data {
        want_etag = true;
        want_data = true;
    }
    Some(Query {
        window,
        want_etag,
        want_data,
    })
}

fn parse_ics_stamp(value: &str) -> Option<i64> {
    let s = value.trim().trim_end_matches('Z');
    if s.len() == 15 && s.as_bytes()[8] == b'T' {
        let dt = NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%S").ok()?;
        return Some(dt.and_utc().timestamp());
    }
    if s.len() == 14 {
        let dt = NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%S").ok()?;
        return Some(dt.and_utc().timestamp());
    }
    if s.len() == 8 {
        let d = chrono::NaiveDate::parse_from_str(s, "%Y%m%d").ok()?;
        return Some(d.and_hms_opt(0, 0, 0)?.and_utc().timestamp());
    }
    None
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub async fn handle(
    state: &AppState,
    owner: i64,
    uri_path: &str,
    body: &[u8],
) -> Result<Response, ApiError> {
    let Some(query) = parse_query(body) else {
        return Ok((StatusCode::BAD_REQUEST, "bad calendar-query").into_response());
    };
    let path = uri_path.strip_prefix("/dav").unwrap_or(uri_path);
    let dir = crate::files::normalize_path(path)?;
    let dir_for_db = dir.clone();
    let entries = db(state, move |store| {
        let entries = crate::files::list_dir(store.conn(), owner, &dir_for_db)?;
        Ok(entries)
    })
    .await?;

    let mut responses = String::new();
    for entry in entries {
        if entry.is_dir {
            continue;
        }
        let stat = db(state, {
            let p = entry.path.clone();
            move |store| {
                let row = crate::files::stat(store.conn(), owner, &p)?;
                Ok(row)
            }
        })
        .await?;
        let Some(row) = stat else { continue };
        let id = row.obj;
        let size = row.size as u64;
        let data = db(state, move |store| {
            store
                .read_range(&id, 0, size)
                .map_err(|_| ApiError::internal("read"))
        })
        .await?;
        let text = String::from_utf8_lossy(&data).to_string();
        let outcome = match ical::parse(&text) {
            Some(calendar) => expand::evaluate(&calendar, query.window),
            None => Outcome::Invalid,
        };
        let href = format!("{}/{}", dir.trim_end_matches('/'), entry.name);
        match outcome {
            Outcome::Match => {}
            Outcome::NoMatch | Outcome::NoEvents => continue,
            Outcome::Invalid => {
                // Fail closed: report the resource, do not claim it matches.
                responses.push_str(&format!(
                    "<D:response><D:href>{}</D:href><D:propstat><D:prop/><D:status>HTTP/1.1 403 Forbidden</D:status><D:error><C:valid-calendar-object-resource/></D:error></D:propstat></D:response>",
                    xml_escape(&href)
                ));
                continue;
            }
        }
        let mut prop = String::new();
        if query.want_etag {
            prop.push_str(&format!(
                "<D:getetag>\"{}\"</D:getetag>",
                xml_escape(&row.etag)
            ));
        }
        if query.want_data {
            prop.push_str(&format!(
                "<C:calendar-data>{}</C:calendar-data>",
                xml_escape(&text)
            ));
        }
        responses.push_str(&format!(
            "<D:response><D:href>{}</D:href><D:propstat><D:prop>{}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
            xml_escape(&href),
            prop
        ));
    }

    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">{responses}</D:multistatus>"
    );
    let mut resp = Response::new(Body::from(xml));
    *resp.status_mut() = StatusCode::MULTI_STATUS;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    Ok(resp)
}

//! Add live sync properties to dav-server's normal PROPFIND response.
//! dav-server 0.11 does not ask the filesystem for unknown DAV properties.
use crate::http::{db, ApiError, AppState};
use axum::{
    body::{to_bytes, Body},
    http::StatusCode,
    response::Response,
};

fn property_xml(name: &str, token: &str) -> String {
    match name {
        "sync-token" => format!("<Y:sync-token xmlns:Y=\"DAV:\">{}</Y:sync-token>", escape(token)),
        "getctag" => format!("<Y:getctag xmlns:Y=\"http://calendarserver.org/ns/\">{}</Y:getctag>", escape(token)),
        "supported-report-set" => "<Y:supported-report-set xmlns:Y=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><Y:supported-report><Y:report><Y:sync-collection/></Y:report></Y:supported-report><Y:supported-report><Y:report><C:calendar-query/></Y:report></Y:supported-report><Y:supported-report><Y:report><C:calendar-multiget/></Y:report></Y:supported-report></Y:supported-report-set>".into(),
        _ => unreachable!("only selected live properties are passed"),
    }
}
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn requested(body: &[u8]) -> Vec<String> {
    let Ok(text) = std::str::from_utf8(body) else {
        return Vec::new();
    };
    if text.trim().is_empty() {
        return Vec::new();
    }
    let Ok(doc) = roxmltree::Document::parse(text) else {
        return Vec::new();
    };
    let root = doc.root_element();
    if !root.has_tag_name(("DAV:", "propfind")) {
        return Vec::new();
    }
    root.children()
        .filter(|n| n.has_tag_name(("DAV:", "prop")) || n.has_tag_name(("DAV:", "include")))
        .flat_map(|n| n.children())
        .filter(|n| {
            matches!(
                (n.tag_name().namespace(), n.tag_name().name()),
                (Some("DAV:"), "sync-token" | "supported-report-set")
                    | (Some("http://calendarserver.org/ns/"), "getctag")
            )
        })
        .map(|n| n.tag_name().name().to_owned())
        .collect()
}

pub async fn augment(
    state: &AppState,
    owner: i64,
    response: Response,
    requested: &[String],
) -> Result<Response, ApiError> {
    if response.status() != StatusCode::MULTI_STATUS {
        return Ok(response);
    }
    let (mut parts, body) = response.into_parts();
    let bytes = to_bytes(body, usize::MAX)
        .await
        .map_err(|_| ApiError::bad("invalid DAV response"))?;
    let text = std::str::from_utf8(&bytes).map_err(|_| ApiError::bad("invalid DAV response"))?;
    // dav-server 0.11 emits C:calendar in resourcetype without declaring C.
    let mut text = text.to_owned();
    const ROOT: &str = "<D:multistatus";
    if let Some(start) = text.find(ROOT) {
        if let Some(end) = text[start..].find('>') {
            if !text[start..start + end].contains("xmlns:C=") {
                text.insert_str(
                    start + ROOT.len(),
                    " xmlns:C=\"urn:ietf:params:xml:ns:caldav\"",
                );
            }
        }
    }
    let doc = roxmltree::Document::parse(&text)
        .map_err(|_| ApiError::internal("invalid DAV response"))?;
    let mut edits: Vec<(std::ops::Range<usize>, String)> = Vec::new();
    for response in doc
        .root_element()
        .children()
        .filter(|n| n.has_tag_name(("DAV:", "response")))
    {
        let Some(href) = response
            .children()
            .find(|n| n.has_tag_name(("DAV:", "href")))
            .and_then(|n| n.text())
        else {
            continue;
        };
        let Ok(path) = dav_server::davpath::DavPath::new(href) else {
            continue;
        };
        let Ok(path) = std::str::from_utf8(path.as_bytes()) else {
            continue;
        };
        let Some(path) = path
            .strip_prefix("/dav/")
            .or_else(|| (path == "/dav").then_some(""))
        else {
            continue;
        };
        let calendar = path.trim_end_matches('/').to_owned();
        let token = db(state, move |store| {
            if !crate::files::is_calendar_path(store.conn(), owner, &format!("/{calendar}"))? {
                return Ok(None);
            }
            Ok(Some(crate::caldav_sync::collection_token(
                store.conn(),
                owner,
                &calendar,
            )?))
        })
        .await?;
        let status = if token.is_some() {
            "200 OK"
        } else {
            "404 Not Found"
        };
        let extra: String = requested
            .iter()
            .map(|name| {
                if let Some(token) = &token {
                    property_xml(name, token)
                } else {
                    let ns = if name == "getctag" {
                        "http://calendarserver.org/ns/"
                    } else {
                        "DAV:"
                    };
                    format!("<Y:{name} xmlns:Y=\"{ns}\"/>")
                }
            })
            .collect();
        for stat in response
            .children()
            .filter(|n| n.has_tag_name(("DAV:", "propstat")))
        {
            let Some(props) = stat.children().find(|n| n.has_tag_name(("DAV:", "prop"))) else {
                continue;
            };
            let mut removed = Vec::new();
            let mut count = 0;
            for prop in props.children().filter(|n| n.is_element()) {
                count += 1;
                let tag = prop.tag_name();
                let live = matches!(
                    (tag.namespace(), tag.name()),
                    (Some("DAV:"), "sync-token" | "supported-report-set")
                        | (Some("http://calendarserver.org/ns/"), "getctag")
                );
                if live && requested.iter().any(|name| name == tag.name()) {
                    removed.push(prop.range());
                }
            }
            if !removed.is_empty() && removed.len() == count {
                edits.push((stat.range(), String::new()));
            } else {
                edits.extend(removed.into_iter().map(|range| (range, String::new())));
            }
        }
        if !extra.is_empty() {
            let range = response.range();
            let close = range.start
                + text[range.clone()]
                    .rfind("</")
                    .ok_or_else(|| ApiError::bad("invalid DAV response"))?;
            edits.push((close..close, format!("<Y:propstat xmlns:Y=\"DAV:\"><Y:prop>{extra}</Y:prop><Y:status>HTTP/1.1 {status}</Y:status></Y:propstat>")));
        }
    }
    let mut output = text.to_owned();
    edits.sort_by_key(|(range, _)| std::cmp::Reverse(range.start));
    for (range, replacement) in edits {
        output.replace_range(range, &replacement);
    }
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    Ok(Response::from_parts(parts, Body::from(output)))
}

//! Calendar sync with persistent change records and one database snapshot per REPORT.
use crate::{
    files::{self, FileError},
    http::{db, ApiError, AppState},
};
use axum::{
    body::Body,
    http::{header, HeaderValue, StatusCode},
    response::Response,
};
use rusqlite::params;

const PREFIX: &str = "http://fubaku/ns/sync/";

pub fn wants(body: &[u8]) -> bool {
    std::str::from_utf8(body)
        .ok()
        .and_then(|s| roxmltree::Document::parse(s).ok())
        .is_some_and(|doc| doc.root_element().has_tag_name(("DAV:", "sync-collection")))
}

struct Query {
    token: String,
    limit: Option<usize>,
    properties: Vec<(String, String)>,
}
fn parse(body: &[u8]) -> Result<Query, ApiError> {
    let text = std::str::from_utf8(body).map_err(|_| ApiError::bad("invalid sync XML"))?;
    let doc = roxmltree::Document::parse(text).map_err(|_| ApiError::bad("invalid sync XML"))?;
    let root = doc.root_element();
    let children: Vec<_> = root.children().filter(|n| n.is_element()).collect();
    let one = |name: &str| {
        let nodes: Vec<_> = children
            .iter()
            .copied()
            .filter(|n| n.has_tag_name(("DAV:", name)))
            .collect();
        if nodes.len() == 1 {
            Ok(nodes[0])
        } else {
            Err(ApiError::bad("missing or duplicate sync element"))
        }
    };
    let token = one("sync-token")?.text().unwrap_or("").trim().to_owned();
    let level = one("sync-level")?;
    if level.text().unwrap_or("").trim() != "1" {
        return Err(ApiError::forbidden("sync-level must be 1"));
    }
    let prop = one("prop")?;
    let properties = prop
        .children()
        .filter(|n| n.is_element())
        .map(|n| {
            (
                n.tag_name().namespace().unwrap_or("").to_owned(),
                n.tag_name().name().to_owned(),
            )
        })
        .collect();
    let mut limit = None;
    for node in children
        .iter()
        .filter(|n| n.has_tag_name(("DAV:", "limit")))
    {
        if limit.is_some() {
            return Err(ApiError::bad("duplicate limit"));
        }
        let value = node
            .children()
            .find(|n| n.has_tag_name(("DAV:", "nresults")))
            .and_then(|n| n.text())
            .ok_or_else(|| ApiError::bad("missing nresults"))?;
        let n = value
            .trim()
            .parse::<usize>()
            .map_err(|_| ApiError::bad("invalid nresults"))?;
        if n == 0 {
            return Err(ApiError::bad("invalid nresults"));
        }
        limit = Some(n);
    }
    Ok(Query {
        token,
        limit,
        properties,
    })
}

pub fn collection_token(
    conn: &rusqlite::Connection,
    owner: i64,
    calendar: &str,
) -> Result<String, FileError> {
    let seq: i64 = conn.query_row(
        "SELECT COALESCE(MAX(seq),0) FROM dav_changes WHERE owner=?1 AND calendar=?2",
        params![owner, calendar],
        |r| r.get(0),
    )?;
    Ok(format!(
        "{PREFIX}{owner}/{}/{seq}",
        hex::encode(calendar.as_bytes())
    ))
}
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
fn response(status: StatusCode, xml: String) -> Response {
    let mut response = Response::new(Body::from(xml));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    response
}
fn precondition(name: &str, status: StatusCode) -> Response {
    response(
        status,
        format!("<D:error xmlns:D=\"DAV:\"><D:{name}/></D:error>"),
    )
}
fn href(calendar: &str, name: &str) -> String {
    let raw = format!("/dav/{calendar}/{name}");
    let mut out = String::new();
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub async fn handle(
    state: &AppState,
    owner: i64,
    uri: &str,
    body: &[u8],
) -> Result<Response, ApiError> {
    let query = match parse(body) {
        Ok(q) => q,
        Err(ApiError::Status(StatusCode::FORBIDDEN, _)) => {
            return Ok(precondition(
                "sync-traversal-supported",
                StatusCode::FORBIDDEN,
            ))
        }
        Err(e) => return Err(e),
    };
    let path =
        dav_server::davpath::DavPath::new(uri).map_err(|_| ApiError::bad("invalid DAV path"))?;
    let decoded =
        std::str::from_utf8(path.as_bytes()).map_err(|_| ApiError::bad("invalid DAV path"))?;
    let raw = decoded
        .strip_prefix("/dav/")
        .or_else(|| (decoded == "/dav").then_some(""))
        .ok_or_else(|| ApiError::bad("invalid DAV path"))?;
    let path = files::normalize_path(&format!("/{raw}"))?;
    if path == "/_vault" || path.starts_with("/_vault/") {
        return Err(ApiError::forbidden("vault not exposed through DAV"));
    }
    let calendar = path.trim_start_matches('/').to_owned();
    db(state, move |store| {
        let conn = store.conn();
        if !files::dir_exists(conn, owner, &path)? { return Err(ApiError::Status(StatusCode::NOT_FOUND, "collection not found".into())); }
        if !files::is_calendar_path(conn, owner, &path)? { return Err(ApiError::forbidden("not a calendar")); }
        let token = collection_token(conn, owner, &calendar)?;
        let since = if query.token.is_empty() { None } else {
            let prefix = format!("{PREFIX}{owner}/{}/", hex::encode(calendar.as_bytes()));
            let seq = query.token.strip_prefix(&prefix).and_then(|s| s.parse::<i64>().ok());
            let valid = if let Some(seq) = seq {
                seq > 0 && conn.query_row("SELECT EXISTS(SELECT 1 FROM dav_changes WHERE owner=?1 AND calendar=?2 AND seq=?3)", params![owner, calendar, seq], |r| r.get::<_, bool>(0)).map_err(FileError::from)?
            } else { false };
            if !valid { return Ok(precondition("valid-sync-token", StatusCode::FORBIDDEN)); }
            seq
        };
        let mut members = Vec::new();
        if let Some(since) = since {
            let mut stmt = conn.prepare("SELECT href, deleted FROM dav_changes WHERE owner=?1 AND calendar=?2 AND seq>?3 AND href<>'' AND seq IN (SELECT MAX(seq) FROM dav_changes WHERE owner=?1 AND calendar=?2 AND seq>?3 GROUP BY href) ORDER BY seq").map_err(FileError::from)?;
            let rows = stmt.query_map(params![owner, calendar, since], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0))).map_err(FileError::from)?;
            for row in rows { members.push(row.map_err(FileError::from)?); }
        } else {
            let prefix = format!("/{calendar}/");
            let mut stmt = conn.prepare("SELECT path FROM files WHERE owner=?1 AND substr(path,1,length(?2))=?2 AND instr(substr(path,length(?2)+1),'/')=0 ORDER BY path").map_err(FileError::from)?;
            let rows = stmt.query_map(params![owner, prefix], |r| r.get::<_, String>(0)).map_err(FileError::from)?;
            for row in rows { let path = row.map_err(FileError::from)?; members.push((path[prefix.len()..].to_owned(), false)); }
        }
        // Refuse an incomplete response instead of issuing a token that skips members.
        // RFC 6578 permits failing an over-limit request with this precondition.
        if query.limit.is_some_and(|n| members.len() > n) { return Ok(precondition("number-of-matches-within-limits", StatusCode::INSUFFICIENT_STORAGE)); }
        let mut xml = String::from("<D:multistatus xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">");
        for (name, deleted) in members {
            xml.push_str(&format!("<D:response><D:href>{}</D:href>", escape(&href(&calendar, &name))));
            let row = files::stat(conn, owner, &format!("/{calendar}/{name}"))?;
            if deleted || row.is_none() { xml.push_str("<D:status>HTTP/1.1 404 Not Found</D:status></D:response>"); continue; }
            let row = row.ok_or_else(|| ApiError::bad("missing sync member"))?;
            let mut good = String::new();
            let mut missing = String::new();
            for (ns, name) in &query.properties {
                match (ns.as_str(), name.as_str()) {
                    ("DAV:", "getetag") => good.push_str(&format!("<D:getetag>\"{}\"</D:getetag>", escape(&row.etag))),
                    ("urn:ietf:params:xml:ns:caldav", "calendar-data") => {
                        let bytes = store.read_range(&row.obj, 0, row.size as u64).map_err(|_| ApiError::internal("read"))?;
                        let text = std::str::from_utf8(&bytes).map_err(|_| ApiError::bad("invalid calendar data"))?;
                        good.push_str(&format!("<C:calendar-data>{}</C:calendar-data>", escape(text)));
                    }
                    _ if ns.is_empty() => missing.push_str(&format!("<{name}/>")),
                    _ => missing.push_str(&format!("<P:{name} xmlns:P=\"{}\"/>", escape(ns))),
                }
            }
            if !good.is_empty() || query.properties.is_empty() { xml.push_str(&format!("<D:propstat><D:prop>{good}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>")); }
            if !missing.is_empty() { xml.push_str(&format!("<D:propstat><D:prop>{missing}</D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>")); }
            xml.push_str("</D:response>");
        }
        xml.push_str(&format!("<D:sync-token>{}</D:sync-token></D:multistatus>", escape(&token)));
        Ok(response(StatusCode::MULTI_STATUS, xml))
    }).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KdfParams, ObjectId, Store};

    #[test]
    fn sync_log_failure_rolls_back_file_metadata() {
        let dir =
            std::env::temp_dir().join(format!("fubaku-sync-atomic-{}", uuid::Uuid::new_v4()));
        let mut store = Store::init_with_kdf(
            &dir,
            b"test",
            KdfParams {
                m_kib: 8,
                t: 1,
                p: 1,
            },
        )
        .unwrap()
        .store;
        let owner = store.create_user("alice", "test password").unwrap();
        let conn = store.conn();
        conn.execute(
            "INSERT INTO dirs(owner,path,updated_at) VALUES (?1,'/calendar',0)",
            [owner],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO calendars(owner,path,created_at) VALUES (?1,'/calendar',0)",
            [owner],
        )
        .unwrap();
        let before = collection_token(conn, owner, "calendar").unwrap();
        conn.execute_batch("CREATE TRIGGER fail_sync BEFORE INSERT ON dav_changes WHEN NEW.href='e.ics' BEGIN SELECT RAISE(ABORT, 'injected sync failure'); END;").unwrap();
        assert!(files::upsert_file(conn, owner, "/calendar/e.ics", &ObjectId::new(), 1).is_err());
        assert!(files::stat(conn, owner, "/calendar/e.ics")
            .unwrap()
            .is_none());
        assert_eq!(collection_token(conn, owner, "calendar").unwrap(), before);
        conn.execute_batch("DROP TRIGGER fail_sync;").unwrap();
        files::upsert_file(conn, owner, "/calendar/e.ics", &ObjectId::new(), 1).unwrap();
        let before = collection_token(conn, owner, "calendar").unwrap();
        conn.execute_batch("CREATE TRIGGER fail_sync BEFORE INSERT ON dav_changes WHEN NEW.href='e.ics' BEGIN SELECT RAISE(ABORT, 'injected sync failure'); END;").unwrap();
        assert!(conn
            .execute(
                "DELETE FROM files WHERE owner=?1 AND path='/calendar/e.ics'",
                [owner]
            )
            .is_err());
        assert!(files::stat(conn, owner, "/calendar/e.ics")
            .unwrap()
            .is_some());
        assert_eq!(collection_token(conn, owner, "calendar").unwrap(), before);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

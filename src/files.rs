use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::crypto::random_bytes;
use crate::store::{ObjectId, StoreError};
use crate::totp;

#[derive(Debug, Error)]
pub enum FileError {
    #[error("not found")]
    NotFound,
    #[error("bad path: {0}")]
    BadPath(String),
    #[error("precondition failed")]
    Precondition,
    #[error("locked")]
    Locked,
    #[error("quota exceeded")]
    Quota,
    #[error("{0}")]
    Conflict(String),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

pub const DEFAULT_QUOTA: i64 = 1 << 30;

pub fn normalize_path(raw: &str) -> Result<String, FileError> {
    if !raw.starts_with('/') {
        return Err(FileError::BadPath("must start with /".into()));
    }
    if raw.len() > 4096 {
        return Err(FileError::BadPath("too long".into()));
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if segs.pop().is_none() {
                return Err(FileError::BadPath("escapes root".into()));
            }
            continue;
        }
        if seg.len() > 255 {
            return Err(FileError::BadPath("segment too long".into()));
        }
        if seg.contains('\0') {
            return Err(FileError::BadPath("nul byte".into()));
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        Ok("/".into())
    } else {
        Ok(format!("/{}", segs.join("/")))
    }
}

pub fn etag(id: &ObjectId, version: i64) -> String {
    let mut h = Sha256::new();
    h.update(id.0);
    h.update(version.to_le_bytes());
    let digest = h.finalize();
    hex::encode(&digest[..16])
}

#[allow(dead_code)]
#[derive(Clone)]
pub struct FileRow {
    pub path: String,
    pub size: i64,
    pub version: i64,
    pub obj: ObjectId,
    pub etag: String,
    pub updated_at: i64,
}

fn row_from(r: &rusqlite::Row) -> rusqlite::Result<FileRow> {
    let path: String = r.get(0)?;
    let size: i64 = r.get(1)?;
    let version: i64 = r.get(2)?;
    let obj: Vec<u8> = r.get(3)?;
    let updated_at: i64 = r.get(4)?;
    let mut id = [0u8; 16];
    if obj.len() == 16 {
        id.copy_from_slice(&obj);
    }
    let obj = ObjectId(id);
    Ok(FileRow {
        etag: etag(&obj, version),
        path,
        size,
        version,
        obj,
        updated_at,
    })
}

pub fn stat(conn: &Connection, owner: i64, path: &str) -> Result<Option<FileRow>, FileError> {
    let row = conn
        .query_row(
            "SELECT path, size, version, obj_id, updated_at FROM files WHERE owner = ?1 AND path = ?2",
            params![owner, path],
            row_from,
        )
        .optional()?;
    Ok(row)
}

#[derive(Clone)]
pub struct ListEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: i64,
    pub version: i64,
    pub etag: String,
}

pub fn list_dir(conn: &Connection, owner: i64, dir: &str) -> Result<Vec<ListEntry>, FileError> {
    let prefix = if dir == "/" { "/".to_string() } else { format!("{dir}/") };
    let mut stmt = conn.prepare(
        "SELECT path, size, version, obj_id FROM files WHERE owner = ?1 AND path LIKE ?2",
    )?;
    let mut rows = stmt.query(params![owner, format!("{prefix}%")])?;
    let mut out: std::collections::BTreeMap<String, ListEntry> = std::collections::BTreeMap::new();
    while let Some(r) = rows.next()? {
        let path: String = r.get(0)?;
        let size: i64 = r.get(1)?;
        let version: i64 = r.get(2)?;
        let obj: Vec<u8> = r.get(3)?;
        let rest = &path[prefix.len()..];
        if rest.is_empty() {
            continue;
        }
        match rest.split_once('/') {
            Some((name, _)) => {
                out.entry(name.to_string()).or_insert(ListEntry {
                    name: name.to_string(),
                    path: format!("{prefix}{name}"),
                    is_dir: true,
                    size: 0,
                    version: 0,
                    etag: String::new(),
                });
            }
            None => {
                let mut id = [0u8; 16];
                if obj.len() == 16 {
                    id.copy_from_slice(&obj);
                }
                let id = ObjectId(id);
                out.insert(
                    rest.to_string(),
                    ListEntry {
                        name: rest.to_string(),
                        path: path.clone(),
                        is_dir: false,
                        size,
                        version,
                        etag: etag(&id, version),
                    },
                );
            }
        }
    }
    // Explicit directories, including empty ones created by MKCOL.
    for name in list_subdirs(conn, owner, dir)? {
        out.entry(name.clone()).or_insert(ListEntry {
            name: name.clone(),
            path: if dir == "/" { format!("/{name}") } else { format!("{dir}/{name}") },
            is_dir: true,
            size: 0,
            version: 0,
            etag: String::new(),
        });
    }
    Ok(out.into_values().collect())
}

pub fn props_set(
    conn: &Connection,
    owner: i64,
    path: &str,
    name: &str,
    prefix: Option<&str>,
    namespace: Option<&str>,
    xml: Option<&[u8]>,
) -> Result<(), FileError> {
    conn.execute(
        "INSERT OR REPLACE INTO dav_props (owner, path, name, prefix, namespace, xml) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![owner, path, name, prefix, namespace, xml],
    )?;
    Ok(())
}

pub fn props_get(conn: &Connection, owner: i64, path: &str) -> Result<Vec<(String, Option<String>, Option<String>, Option<Vec<u8>>)>, FileError> {
    let mut stmt = conn.prepare(
        "SELECT name, prefix, namespace, xml FROM dav_props WHERE owner = ?1 AND path = ?2 ORDER BY name",
    )?;
    let rows = stmt.query_map(params![owner, path], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn props_get_one(conn: &Connection, owner: i64, path: &str, name: &str) -> Result<Option<Vec<u8>>, FileError> {
    use rusqlite::OptionalExtension;
    Ok(conn
        .query_row(
            "SELECT xml FROM dav_props WHERE owner = ?1 AND path = ?2 AND name = ?3",
            params![owner, path, name],
            |r| r.get(0),
        )
        .optional()?
        .flatten())
}

pub fn props_delete(conn: &Connection, owner: i64, path: &str, name: &str) -> Result<(), FileError> {
    conn.execute(
        "DELETE FROM dav_props WHERE owner = ?1 AND path = ?2 AND name = ?3",
        params![owner, path, name],
    )?;
    Ok(())
}

pub fn mark_calendar(conn: &Connection, owner: i64, path: &str) -> Result<(), FileError> {
    conn.execute(
        "INSERT OR IGNORE INTO calendars (owner, path, created_at) VALUES (?1, ?2, ?3)",
        params![owner, path, totp::now_secs() as i64],
    )?;
    Ok(())
}

pub fn is_calendar_path(conn: &Connection, owner: i64, path: &str) -> Result<bool, FileError> {
    let n: i64 = conn.query_row(
        "SELECT count(*) FROM calendars WHERE owner = ?1 AND path = ?2",
        params![owner, path],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

pub fn dir_exists(conn: &Connection, owner: i64, path: &str) -> Result<bool, FileError> {
    let n: i64 = conn.query_row(
        "SELECT count(*) FROM dirs WHERE owner = ?1 AND path = ?2",
        params![owner, path],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

pub fn create_dir_row(conn: &Connection, owner: i64, path: &str) -> Result<(), FileError> {
    conn.execute(
        "INSERT OR IGNORE INTO dirs (owner, path, updated_at) VALUES (?1, ?2, ?3)",
        params![owner, path, totp::now_secs() as i64],
    )?;
    Ok(())
}

pub fn remove_dir_row(conn: &Connection, owner: i64, path: &str) -> Result<bool, FileError> {
    let n = conn.execute("DELETE FROM dirs WHERE owner = ?1 AND path = ?2", params![owner, path])?;
    Ok(n > 0)
}

pub fn dir_has_children(conn: &Connection, owner: i64, path: &str) -> Result<bool, FileError> {
    let prefix = if path == "/" { "/".to_string() } else { format!("{path}/") };
    let n: i64 = conn.query_row(
        "SELECT (SELECT count(*) FROM files WHERE owner = ?1 AND path LIKE ?2)
              + (SELECT count(*) FROM dirs WHERE owner = ?1 AND path LIKE ?2)",
        params![owner, format!("{prefix}%")],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

pub fn list_subdirs(conn: &Connection, owner: i64, dir: &str) -> Result<Vec<String>, FileError> {
    let prefix = if dir == "/" { "/".to_string() } else { format!("{dir}/") };
    let mut stmt = conn.prepare("SELECT path FROM dirs WHERE owner = ?1 AND path LIKE ?2")?;
    let mut rows = stmt.query(params![owner, format!("{prefix}%")])?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let path: String = r.get(0)?;
        let rest = &path[prefix.len()..];
        if rest.is_empty() {
            continue;
        }
        if let Some((name, _)) = rest.split_once('/') {
            out.push(name.to_string());
        } else {
            out.push(rest.to_string());
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

pub fn used_bytes(conn: &Connection, owner: i64) -> Result<i64, FileError> {
    Ok(conn.query_row(
        "SELECT (SELECT COALESCE(SUM(size), 0) FROM files WHERE owner = ?1)
              + (SELECT COALESCE(SUM(size), 0) FROM vault_files WHERE owner = ?1)",
        [owner],
        |r| r.get(0),
    )?)
}

pub fn quota_bytes(conn: &Connection, owner: i64) -> Result<i64, FileError> {
    Ok(conn.query_row(
        "SELECT COALESCE(quota_bytes, ?2) FROM users WHERE id = ?1",
        params![owner, DEFAULT_QUOTA],
        |r| r.get(0),
    )?)
}

#[allow(dead_code)]
pub fn set_quota(conn: &Connection, owner: i64, bytes: i64) -> Result<(), FileError> {
    conn.execute("UPDATE users SET quota_bytes = ?1 WHERE id = ?2", params![bytes, owner])?;
    Ok(())
}

pub fn check_if_match(
    conn: &Connection,
    owner: i64,
    path: &str,
    if_match: Option<&str>,
) -> Result<(), FileError> {
    let Some(want) = if_match else { return Ok(()) };
    let want = want.trim().trim_matches('"');
    let existing = stat(conn, owner, path)?;
    match (want, existing) {
        ("*", Some(_)) => Ok(()),
        ("*", None) => Err(FileError::Precondition),
        (tag, Some(row)) if row.etag == tag => Ok(()),
        _ => Err(FileError::Precondition),
    }
}

/// Inserts or replaces a file row. Returns (version, etag).
pub fn upsert_file(
    conn: &Connection,
    owner: i64,
    path: &str,
    obj: &ObjectId,
    size: i64,
) -> Result<(i64, String), FileError> {
    let prev: Option<i64> = conn
        .query_row(
            "SELECT version FROM files WHERE owner = ?1 AND path = ?2",
            params![owner, path],
            |r| r.get(0),
        )
        .optional()?;
    let version = prev.unwrap_or(0) + 1;
    conn.execute(
        "INSERT OR REPLACE INTO files (owner, path, obj_id, size, version, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![owner, path, obj.0.as_slice(), size, version, totp::now_secs() as i64],
    )?;
    Ok((version, etag(obj, version)))
}

pub fn delete_file(conn: &Connection, owner: i64, path: &str) -> Result<Option<ObjectId>, FileError> {
    let row = stat(conn, owner, path)?;
    conn.execute(
        "DELETE FROM files WHERE owner = ?1 AND path = ?2",
        params![owner, path],
    )?;
    Ok(row.map(|r| r.obj))
}

// ---- locks ----

pub fn create_lock(conn: &Connection, owner: i64, path: &str, ttl_secs: i64) -> Result<String, FileError> {
    let token = data_encoding::BASE64URL_NOPAD.encode(&random_bytes::<24>());
    let now = totp::now_secs() as i64;
    conn.execute("DELETE FROM locks WHERE path = ?1 AND expires_at <= ?2", params![path, now])?;
    conn.execute(
        "INSERT INTO locks (token, owner, path, expires_at) VALUES (?1, ?2, ?3, ?4)",
        params![token, owner, path, now + ttl_secs.clamp(1, 3600)],
    )?;
    Ok(token)
}

pub fn delete_lock(conn: &Connection, owner: i64, token: &str) -> Result<bool, FileError> {
    let n = conn.execute("DELETE FROM locks WHERE token = ?1 AND owner = ?2", params![token, owner])?;
    Ok(n > 0)
}

pub fn check_lock(conn: &Connection, path: &str, provided: Option<&str>) -> Result<(), FileError> {
    let now = totp::now_secs() as i64;
    let token: Option<String> = conn
        .query_row(
            "SELECT token FROM locks WHERE path = ?1 AND expires_at > ?2",
            params![path, now],
            |r| r.get(0),
        )
        .optional()?;
    match token {
        None => Ok(()),
        Some(t) if Some(t.as_str()) == provided => Ok(()),
        Some(_) => Err(FileError::Locked),
    }
}

// ---- resumable uploads ----

#[allow(dead_code)]
pub struct UploadRow {
    pub id: String,
    pub owner: i64,
    pub path: String,
    pub size: i64,
    pub offset: i64,
    pub obj: ObjectId,
    pub obj_key: [u8; 32],
    pub if_match: Option<String>,
}

pub fn create_upload(
    conn: &Connection,
    owner: i64,
    path: &str,
    size: i64,
    if_match: Option<&str>,
) -> Result<UploadRow, FileError> {
    let id = data_encoding::BASE64URL_NOPAD.encode(&random_bytes::<24>());
    let obj = ObjectId::new();
    let key = random_bytes::<32>();
    conn.execute(
        "INSERT INTO uploads (id, owner, path, size, offset, obj_id, obj_key, if_match, created_at)
         VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?7, ?8)",
        params![id, owner, path, size, obj.0.as_slice(), key.as_slice(), if_match, totp::now_secs() as i64],
    )?;
    Ok(UploadRow {
        id,
        owner,
        path: path.to_string(),
        size,
        offset: 0,
        obj,
        obj_key: key,
        if_match: if_match.map(|s| s.to_string()),
    })
}

pub fn get_upload(conn: &Connection, owner: i64, id: &str) -> Result<UploadRow, FileError> {
    let row = conn
        .query_row(
            "SELECT id, owner, path, size, offset, obj_id, obj_key, if_match FROM uploads WHERE id = ?1 AND owner = ?2",
            params![id, owner],
            |r| {
                let obj: Vec<u8> = r.get(5)?;
                let key: Vec<u8> = r.get(6)?;
                let mut oid = [0u8; 16];
                if obj.len() == 16 {
                    oid.copy_from_slice(&obj);
                }
                let mut k = [0u8; 32];
                if key.len() == 32 {
                    k.copy_from_slice(&key);
                }
                Ok(UploadRow {
                    id: r.get(0)?,
                    owner: r.get(1)?,
                    path: r.get(2)?,
                    size: r.get(3)?,
                    offset: r.get(4)?,
                    obj: ObjectId(oid),
                    obj_key: k,
                    if_match: r.get(7)?,
                })
            },
        )
        .optional()?;
    row.ok_or(FileError::NotFound)
}

pub fn set_upload_offset(conn: &Connection, id: &str, offset: i64) -> Result<(), FileError> {
    conn.execute("UPDATE uploads SET offset = ?1 WHERE id = ?2", params![offset, id])?;
    Ok(())
}

pub fn delete_upload(conn: &Connection, owner: i64, id: &str) -> Result<(), FileError> {
    conn.execute("DELETE FROM uploads WHERE id = ?1 AND owner = ?2", params![id, owner])?;
    Ok(())
}

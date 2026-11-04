use std::collections::HashMap;

use hmac::{Hmac, Mac};
use rusqlite::{params, Connection, OptionalExtension};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::files::{self, FileError};
use crate::store::ObjectId;
use crate::totp;

pub const VAULT_IDLE_SECS: i64 = 20 * 60;

pub struct Session {
    pub user_id: i64,
    pub key: Zeroizing<[u8; 32]>,
    pub last_seen: i64,
}

pub struct VaultCache {
    map: HashMap<String, Session>,
    pub idle: i64,
}

impl VaultCache {
    pub fn new(idle: i64) -> Self {
        Self {
            map: HashMap::new(),
            idle,
        }
    }

    pub fn add(&mut self, token: String, user_id: i64, key: Zeroizing<[u8; 32]>) {
        self.purge();
        self.map.insert(
            token,
            Session {
                user_id,
                key,
                last_seen: totp::now_secs() as i64,
            },
        );
    }

    pub fn touch(&mut self, token: &str, user_id: i64) -> Option<Zeroizing<[u8; 32]>> {
        self.purge();
        let now = totp::now_secs() as i64;
        let s = self.map.get_mut(token)?;
        if s.user_id != user_id {
            return None;
        }
        s.last_seen = now;
        Some(s.key.clone())
    }

    pub fn lock(&mut self, token: &str) {
        self.map.remove(token);
    }

    pub fn remaining(&mut self, token: &str, user_id: i64) -> Option<i64> {
        self.purge();
        let now = totp::now_secs() as i64;
        let s = self.map.get(token)?;
        if s.user_id != user_id {
            return None;
        }
        Some((s.last_seen + self.idle - now).max(0))
    }

    pub fn purge(&mut self) {
        let now = totp::now_secs() as i64;
        let idle = self.idle;
        self.map.retain(|_, s| now - s.last_seen < idle);
    }
}

/// Per-object key derived from the user's vault key. No object key is stored in the
/// database for vault files.
pub fn object_key(vault_key: &[u8; 32], id: &ObjectId) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(vault_key).expect("hmac key");
    mac.update(b"fubaku-vault-object-v1");
    mac.update(&id.0);
    mac.update(&1u64.to_le_bytes());
    let out = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    key.copy_from_slice(&out);
    key
}

#[allow(dead_code)]
#[derive(Clone)]
pub struct VaultRow {
    pub path: String,
    pub size: i64,
    pub version: i64,
    pub obj: ObjectId,
    pub etag: String,
    pub updated_at: i64,
}

fn row_from(r: &rusqlite::Row) -> rusqlite::Result<VaultRow> {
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
    Ok(VaultRow {
        etag: files::etag(&obj, version),
        path,
        size,
        version,
        obj,
        updated_at,
    })
}

pub fn stat(conn: &Connection, owner: i64, path: &str) -> Result<Option<VaultRow>, FileError> {
    Ok(conn
        .query_row(
            "SELECT path, size, version, obj_id, updated_at FROM vault_files WHERE owner = ?1 AND path = ?2",
            params![owner, path],
            row_from,
        )
        .optional()?)
}

#[derive(Clone)]
pub struct Entry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: i64,
    pub etag: String,
}

pub fn list_dir(conn: &Connection, owner: i64, dir: &str) -> Result<Vec<Entry>, FileError> {
    let prefix = if dir == "/" { "/".to_string() } else { format!("{dir}/") };
    let mut stmt = conn.prepare(
        "SELECT path, size, version, obj_id FROM vault_files WHERE owner = ?1 AND path LIKE ?2",
    )?;
    let mut rows = stmt.query(params![owner, format!("{prefix}%")])?;
    let mut out: std::collections::BTreeMap<String, Entry> = std::collections::BTreeMap::new();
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
                out.entry(name.to_string()).or_insert(Entry {
                    name: name.to_string(),
                    path: format!("{prefix}{name}"),
                    is_dir: true,
                    size: 0,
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
                    Entry {
                        name: rest.to_string(),
                        path: path.clone(),
                        is_dir: false,
                        size,
                        etag: files::etag(&id, version),
                    },
                );
            }
        }
    }
    Ok(out.into_values().collect())
}

pub fn upsert(
    conn: &Connection,
    owner: i64,
    path: &str,
    obj: &ObjectId,
    size: i64,
) -> Result<(i64, String), FileError> {
    let prev: Option<i64> = conn
        .query_row(
            "SELECT version FROM vault_files WHERE owner = ?1 AND path = ?2",
            params![owner, path],
            |r| r.get(0),
        )
        .optional()?;
    let version = prev.unwrap_or(0) + 1;
    conn.execute(
        "INSERT OR REPLACE INTO vault_files (owner, path, obj_id, size, version, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![owner, path, obj.0.as_slice(), size, version, totp::now_secs() as i64],
    )?;
    Ok((version, files::etag(obj, version)))
}

pub fn delete(conn: &Connection, owner: i64, path: &str) -> Result<Option<ObjectId>, FileError> {
    let row = stat(conn, owner, path)?;
    conn.execute(
        "DELETE FROM vault_files WHERE owner = ?1 AND path = ?2",
        params![owner, path],
    )?;
    Ok(row.map(|r| r.obj))
}

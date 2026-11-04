use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::files::FileError;
use crate::totp;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    User,
    Public,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::User => "user",
            Kind::Public => "public",
        }
    }
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "user" => Some(Kind::User),
            "public" => Some(Kind::Public),
            _ => None,
        }
    }
}

#[allow(dead_code)]
pub struct ShareRow {
    pub id: i64,
    pub owner: i64,
    pub path: String,
    pub kind: Kind,
    pub recipient: Option<i64>,
    pub token_hash: Option<Vec<u8>>,
    pub password_hash: Option<String>,
    pub expires_at: i64,
    pub created_at: i64,
}

pub fn hash_token(token: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"fubaku-share-v1:");
    h.update(token.as_bytes());
    h.finalize().into()
}

pub fn new_token() -> String {
    data_encoding::BASE64URL_NOPAD.encode(&crate::crypto::random_bytes::<32>())
}

fn row_from(r: &rusqlite::Row) -> rusqlite::Result<ShareRow> {
    let kind: String = r.get(3)?;
    Ok(ShareRow {
        id: r.get(0)?,
        owner: r.get(1)?,
        path: r.get(2)?,
        kind: Kind::from_str(&kind).unwrap_or(Kind::Public),
        recipient: r.get(4)?,
        token_hash: r.get(5)?,
        password_hash: r.get(6)?,
        expires_at: r.get(7)?,
        created_at: r.get(8)?,
    })
}

pub fn create(
    conn: &Connection,
    owner: i64,
    path: &str,
    kind: Kind,
    recipient: Option<i64>,
    password_hash: Option<&str>,
    expires_at: i64,
    token_hash: Option<&[u8]>,
) -> Result<i64, FileError> {
    conn.execute(
        "INSERT INTO shares (owner, path, kind, recipient, token_hash, password_hash, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            owner,
            path,
            kind.as_str(),
            recipient,
            token_hash,
            password_hash,
            expires_at,
            totp::now_secs() as i64
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn get(conn: &Connection, id: i64) -> Result<Option<ShareRow>, FileError> {
    Ok(conn
        .query_row(
            "SELECT id, owner, path, kind, recipient, token_hash, password_hash, expires_at, created_at FROM shares WHERE id = ?1",
            [id],
            row_from,
        )
        .optional()?)
}

pub fn find_by_token_hash(conn: &Connection, hash: &[u8]) -> Result<Option<ShareRow>, FileError> {
    Ok(conn
        .query_row(
            "SELECT id, owner, path, kind, recipient, token_hash, password_hash, expires_at, created_at FROM shares WHERE token_hash = ?1 AND kind = 'public'",
            [hash],
            row_from,
        )
        .optional()?)
}

pub fn list_owned(conn: &Connection, owner: i64) -> Result<Vec<ShareRow>, FileError> {
    let mut stmt = conn.prepare(
        "SELECT id, owner, path, kind, recipient, token_hash, password_hash, expires_at, created_at FROM shares WHERE owner = ?1 ORDER BY id DESC",
    )?;
    let rows = stmt.query_map([owner], row_from)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn list_incoming(conn: &Connection, recipient: i64) -> Result<Vec<ShareRow>, FileError> {
    let mut stmt = conn.prepare(
        "SELECT id, owner, path, kind, recipient, token_hash, password_hash, expires_at, created_at FROM shares WHERE recipient = ?1 AND kind = 'user' AND expires_at > ?2 ORDER BY id DESC",
    )?;
    let now = totp::now_secs() as i64;
    let rows = stmt.query_map(params![recipient, now], row_from)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn delete(conn: &Connection, owner: i64, id: i64) -> Result<bool, FileError> {
    let n = conn.execute("DELETE FROM shares WHERE id = ?1 AND owner = ?2", params![id, owner])?;
    Ok(n > 0)
}

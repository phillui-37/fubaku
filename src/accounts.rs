use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::store::StoreError;
use crate::totp;

pub const SESSION_TTL_SECS: i64 = 7 * 24 * 3600;
pub const CHALLENGE_TTL_SECS: i64 = 300;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SessionKind {
    Web,
    App,
}

impl SessionKind {
    fn as_str(self) -> &'static str {
        match self {
            SessionKind::Web => "web",
            SessionKind::App => "app",
        }
    }
}

#[derive(Clone)]
pub struct Principal {
    pub user_id: i64,
    pub username: String,
    pub kind: SessionKind,
    pub scope: String,
    /// Raw token, needed to revoke the session on logout. Never serialised.
    pub token: String,
}

fn random_token() -> String {
    data_encoding::BASE64URL_NOPAD.encode(&crate::crypto::random_bytes::<32>())
}

fn hash_token(token: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"fubaku-token-v1:");
    h.update(token.as_bytes());
    h.finalize().into()
}

pub fn hash_password(password: &str) -> Result<String, StoreError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| StoreError::Corrupt)
}

pub fn verify_password(hash: &str, password: &str) -> bool {
    let parsed = match PasswordHash::new(hash) {
        Ok(p) => p,
        Err(_) => return false,
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn create_user(conn: &Connection, username: &str, password: &str) -> Result<i64, StoreError> {
    let hash = hash_password(password)?;
    conn.execute(
        "INSERT INTO users (username, pw_hash, mfa_enabled, totp_secret, created_at) VALUES (?1, ?2, 0, NULL, ?3)",
        params![username, hash, totp::now_secs() as i64],
    )?;
    Ok(conn.last_insert_rowid())
}

pub struct UserRow {
    pub id: i64,
    pub username: String,
    pub pw_hash: String,
    pub mfa_enabled: bool,
    pub totp_secret: Option<Vec<u8>>,
}

pub fn find_user(conn: &Connection, username: &str) -> Result<Option<UserRow>, StoreError> {
    let row = conn
        .query_row(
            "SELECT id, username, pw_hash, mfa_enabled, totp_secret FROM users WHERE username = ?1",
            [username],
            |r| {
                Ok(UserRow {
                    id: r.get(0)?,
                    username: r.get(1)?,
                    pw_hash: r.get(2)?,
                    mfa_enabled: r.get::<_, i64>(3)? != 0,
                    totp_secret: r.get(4)?,
                })
            },
        )
        .optional()?;
    Ok(row)
}

pub fn find_user_by_id(conn: &Connection, user_id: i64) -> Result<Option<UserRow>, StoreError> {
    let row = conn
        .query_row(
            "SELECT id, username, pw_hash, mfa_enabled, totp_secret FROM users WHERE id = ?1",
            [user_id],
            |r| {
                Ok(UserRow {
                    id: r.get(0)?,
                    username: r.get(1)?,
                    pw_hash: r.get(2)?,
                    mfa_enabled: r.get::<_, i64>(3)? != 0,
                    totp_secret: r.get(4)?,
                })
            },
        )
        .optional()?;
    Ok(row)
}

pub fn set_totp_secret(conn: &Connection, user_id: i64, secret: &[u8]) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE users SET totp_secret = ?1 WHERE id = ?2",
        params![secret, user_id],
    )?;
    Ok(())
}

pub fn set_mfa_enabled(conn: &Connection, user_id: i64, enabled: bool) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE users SET mfa_enabled = ?1 WHERE id = ?2",
        params![enabled as i64, user_id],
    )?;
    Ok(())
}

fn insert_session(conn: &Connection, user_id: i64, kind: SessionKind, ttl: i64) -> Result<String, StoreError> {
    let token = random_token();
    let now = totp::now_secs() as i64;
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, kind, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![hash_token(&token).as_slice(), user_id, kind.as_str(), now, now + ttl],
    )?;
    Ok(token)
}

pub fn create_web_session(conn: &Connection, user_id: i64) -> Result<String, StoreError> {
    insert_session(conn, user_id, SessionKind::Web, SESSION_TTL_SECS)
}

pub fn create_app_password(conn: &Connection, user_id: i64, name: &str) -> Result<String, StoreError> {
    let token = format!("yc_{}", random_token());
    let now = totp::now_secs() as i64;
    conn.execute(
        "INSERT INTO app_passwords (user_id, name, token_hash, created_at, last_used) VALUES (?1, ?2, ?3, ?4, NULL)",
        params![user_id, name, hash_token(&token).as_slice(), now],
    )?;
    // Keep the token shape distinct from sessions even if it leaks into a cookie.
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, kind, created_at, expires_at) VALUES (?1, ?2, 'app', ?3, ?4)",
        params![hash_token(&token).as_slice(), user_id, now, now + 10 * 365 * 24 * 3600],
    )?;
    Ok(token)
}

pub fn revoke_app_password(conn: &Connection, user_id: i64, id: i64) -> Result<bool, StoreError> {
    let token_hash: Option<Vec<u8>> = conn
        .query_row(
            "SELECT token_hash FROM app_passwords WHERE id = ?1 AND user_id = ?2",
            params![id, user_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(hash) = token_hash else { return Ok(false) };
    conn.execute("DELETE FROM sessions WHERE token_hash = ?1", [hash.as_slice()])?;
    conn.execute("DELETE FROM app_passwords WHERE id = ?1 AND user_id = ?2", params![id, user_id])?;
    Ok(true)
}

pub fn list_app_passwords(conn: &Connection, user_id: i64) -> Result<Vec<(i64, String, i64, Option<i64>)>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, name, created_at, last_used FROM app_passwords WHERE user_id = ?1 ORDER BY id",
    )?;
    let rows = stmt.query_map([user_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub fn create_challenge(conn: &Connection, user_id: i64) -> Result<String, StoreError> {
    let token = random_token();
    let now = totp::now_secs() as i64;
    conn.execute(
        "INSERT INTO login_challenges (token_hash, user_id, expires_at) VALUES (?1, ?2, ?3)",
        params![hash_token(&token).as_slice(), user_id, now + CHALLENGE_TTL_SECS],
    )?;
    Ok(token)
}

pub fn take_challenge(conn: &Connection, token: &str) -> Result<Option<i64>, StoreError> {
    let now = totp::now_secs() as i64;
    let hash = hash_token(token);
    let user_id: Option<i64> = conn
        .query_row(
            "SELECT user_id FROM login_challenges WHERE token_hash = ?1 AND expires_at > ?2",
            params![hash.as_slice(), now],
            |r| r.get(0),
        )
        .optional()?;
    conn.execute("DELETE FROM login_challenges WHERE token_hash = ?1", [hash.as_slice()])?;
    Ok(user_id)
}

pub fn lookup_session(conn: &Connection, token: &str) -> Result<Option<Principal>, StoreError> {
    let now = totp::now_secs() as i64;
    let hash = hash_token(token);
    let row = conn
        .query_row(
            "SELECT s.user_id, s.kind, u.username FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = ?1 AND s.expires_at > ?2",
            params![hash.as_slice(), now],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)),
        )
        .optional()?;
    let Some((user_id, kind, username)) = row else {
        return Ok(None);
    };
    let kind = if kind == "app" { SessionKind::App } else { SessionKind::Web };
    conn.execute(
        "UPDATE sessions SET last_seen = ?1 WHERE token_hash = ?2",
        params![now, hash.as_slice()],
    )
    .ok();
    Ok(Some(Principal {
        user_id,
        username,
        kind,
        scope: if kind == SessionKind::App { "files".into() } else { "web".into() },
        token: token.to_string(),
    }))
}

pub fn delete_session(conn: &Connection, token: &str) -> Result<(), StoreError> {
    conn.execute("DELETE FROM sessions WHERE token_hash = ?1", [hash_token(token).as_slice()])?;
    Ok(())
}

#[allow(dead_code)]
pub fn touch_app_password(conn: &Connection, token: &str) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE app_passwords SET last_used = ?1 WHERE token_hash = ?2",
        params![totp::now_secs() as i64, hash_token(token).as_slice()],
    )?;
    Ok(())
}

#[allow(dead_code)]
pub fn user_count(conn: &Connection) -> Result<i64, StoreError> {
    Ok(conn.query_row("SELECT count(*) FROM users", [], |r| r.get(0))?)
}

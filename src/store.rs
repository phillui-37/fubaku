use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{chunk_aad, chunk_count, chunk_nonce, open, random_bytes, seal};
use crate::header::{decode_recovery, encode_recovery, Header, KdfParams, ROOT_LEN};
use crate::CHUNK_SIZE;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("bad password or recovery key")]
    BadPassword,
    #[error("keyring header missing or damaged")]
    BadHeader,
    #[error("object not found")]
    NotFound,
    #[error("ciphertext failed to open")]
    Corrupt,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ObjectId(pub [u8; 16]);

impl ObjectId {
    pub fn new() -> Self {
        Self(Uuid::new_v4().into_bytes())
    }

    pub fn parse(text: &str) -> Result<Self, ()> {
        let id = Uuid::parse_str(text).map_err(|_| ())?;
        Ok(Self(id.into_bytes()))
    }

    pub fn to_string(&self) -> String {
        Uuid::from_bytes(self.0).to_string()
    }
}

pub struct InitResult {
    pub store: Store,
    /// Shown once. Not written anywhere else.
    pub recovery_key: String,
}

pub struct Store {
    root: PathBuf,
    conn: Connection,
    /// Root key. Kept for vault-key wrapping in M4.
    #[allow(dead_code)]
    db_key: Zeroizing<[u8; ROOT_LEN]>,
}

impl Store {
    pub fn init(dir: &Path, password: &[u8]) -> Result<InitResult, StoreError> {
        Self::init_with_kdf(dir, password, KdfParams::production())
    }

    pub fn init_with_kdf(dir: &Path, password: &[u8], params: KdfParams) -> Result<InitResult, StoreError> {
        fs::create_dir_all(dir.join("blobs"))?;
        let (header, root, recovery) = Header::create(password, params).map_err(|_| StoreError::BadPassword)?;
        header.save(&dir.join("keyring.hdr"))?;
        let conn = open_db(&dir.join("meta.db"), &root)?;
        migrate(&conn)?;
        Ok(InitResult {
            store: Store {
                root: dir.to_path_buf(),
                conn,
                db_key: root,
            },
            recovery_key: encode_recovery(&recovery),
        })
    }

    pub fn open(dir: &Path, password: &[u8]) -> Result<Self, StoreError> {
        let header = Header::load(&dir.join("keyring.hdr")).map_err(|_| StoreError::BadHeader)?;
        let root = header.unlock_password(password).map_err(|_| StoreError::BadPassword)?;
        Self::from_root(dir, root)
    }

    pub fn open_with_recovery(dir: &Path, recovery_text: &str) -> Result<Self, StoreError> {
        let header = Header::load(&dir.join("keyring.hdr")).map_err(|_| StoreError::BadHeader)?;
        let recovery = decode_recovery(recovery_text).map_err(|_| StoreError::BadPassword)?;
        let root = header.unlock_recovery(&recovery).map_err(|_| StoreError::BadPassword)?;
        Self::from_root(dir, root)
    }

    fn from_root(dir: &Path, root: Zeroizing<[u8; ROOT_LEN]>) -> Result<Self, StoreError> {
        let conn = open_db(&dir.join("meta.db"), &root)?;
        migrate(&conn)?;
        let store = Store {
            root: dir.to_path_buf(),
            conn,
            db_key: root,
        };
        store.gc_orphans()?;
        Ok(store)
    }

    pub fn put(&mut self, bytes: &[u8]) -> Result<ObjectId, StoreError> {
        self.put_inner(ObjectId::new(), bytes, false)
    }

    /// Test hook. Writes the blob, then SIGKILL before the SQL commit.
    #[cfg(feature = "test-faults")]
    pub fn put_crash_before_commit(&mut self, id: ObjectId, bytes: &[u8]) -> Result<ObjectId, StoreError> {
        self.put_inner(id, bytes, true)
    }

    fn put_inner(&mut self, id: ObjectId, bytes: &[u8], crash: bool) -> Result<ObjectId, StoreError> {
        let version: u64 = 1;
        let obj_key = Zeroizing::new(random_bytes::<ROOT_LEN>());
        let blob_name = format!("{}-{}.bin", id.to_string(), version);
        let final_path = self.root.join("blobs").join(&blob_name);
        let tmp_path = self.root.join("blobs").join(format!("{blob_name}.partial"));
        write_blob(&tmp_path, &id, version, &obj_key, bytes)?;
        fsync_file(&tmp_path)?;
        fs::rename(&tmp_path, &final_path)?;
        fsync_dir(&self.root.join("blobs"))?;
        if crash {
            // Test only. The parent checks that the previous object still reads.
            unsafe {
                libc::kill(std::process::id() as i32, libc::SIGKILL);
            }
        }
        self.conn.execute(
            "INSERT INTO objects (id, version, size, chunk_size, obj_key) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![id.0.as_slice(), version as i64, bytes.len() as i64, CHUNK_SIZE as i64, obj_key.as_slice()],
        )?;
        Ok(id)
    }

    pub fn get(&self, id: &ObjectId) -> Result<Vec<u8>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT version, size, obj_key FROM objects WHERE id = ?1",
                [id.0.as_slice()],
                |row| {
                    let version: i64 = row.get(0)?;
                    let size: i64 = row.get(1)?;
                    let key: Vec<u8> = row.get(2)?;
                    Ok((version, size, key))
                },
            )
            .optional()?
            .ok_or(StoreError::NotFound)?;
        let version = row.0 as u64;
        let size = row.1 as usize;
        if row.2.len() != ROOT_LEN {
            return Err(StoreError::Corrupt);
        }
        let mut obj_key = Zeroizing::new([0u8; ROOT_LEN]);
        obj_key.copy_from_slice(&row.2);
        let path = self.root.join("blobs").join(format!("{}-{version}.bin", id.to_string()));
        read_blob(&path, id, version, &obj_key, size)
    }

    fn gc_orphans(&self) -> Result<(), StoreError> {
        let blobs = self.root.join("blobs");
        let mut keep = std::collections::HashSet::new();
        let mut stmt = self.conn.prepare(
            "SELECT id, version FROM objects UNION ALL SELECT obj_id, 1 FROM vault_files",
        )?;
        let rows = stmt.query_map([], |row| {
            let id: Vec<u8> = row.get(0)?;
            let version: i64 = row.get(1)?;
            Ok((id, version))
        })?;
        for row in rows {
            let (id, version) = row?;
            if id.len() == 16 {
                let mut raw = [0u8; 16];
                raw.copy_from_slice(&id);
                keep.insert(format!("{}-{version}.bin", ObjectId(raw).to_string()));
            }
        }
        if !blobs.exists() {
            return Ok(());
        }
        for ent in fs::read_dir(&blobs)? {
            let ent = ent?;
            let name = ent.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".partial") || !keep.contains(name.as_ref()) {
                let _ = fs::remove_file(ent.path());
            }
        }
        Ok(())
    }
}

impl Store {
    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn create_user(&mut self, username: &str, password: &str) -> Result<i64, StoreError> {
        crate::accounts::create_user(&self.conn, username, password)
    }

    /// Test and admin bootstrap path. Sets the TOTP secret and the MFA flag together.
    pub fn set_user_mfa(&mut self, user_id: i64, secret: &[u8], enabled: bool) -> Result<(), StoreError> {
        crate::accounts::set_totp_secret(&self.conn, user_id, secret)?;
        crate::accounts::set_mfa_enabled(&self.conn, user_id, enabled)
    }

    pub fn set_user_quota(&mut self, user_id: i64, bytes: i64) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE users SET quota_bytes = ?1 WHERE id = ?2",
            rusqlite::params![bytes, user_id],
        )?;
        Ok(())
    }
}

fn write_blob(path: &Path, id: &ObjectId, version: u64, key: &[u8; ROOT_LEN], bytes: &[u8]) -> Result<(), StoreError> {
    let mut f = File::create(path)?;
    let n = chunk_count(bytes.len());
    for i in 0..n {
        let start = i * CHUNK_SIZE;
        let end = (start + CHUNK_SIZE).min(bytes.len());
        let nonce = chunk_nonce(version, i as u64);
        let aad = chunk_aad(&id.0, version, i as u64);
        let ct = seal(key, &nonce, &aad, &bytes[start..end]).map_err(|_| StoreError::Corrupt)?;
        let len = ct.len() as u32;
        f.write_all(&len.to_le_bytes())?;
        f.write_all(&ct)?;
    }
    Ok(())
}

fn read_blob(path: &Path, id: &ObjectId, version: u64, key: &[u8; ROOT_LEN], size: usize) -> Result<Vec<u8>, StoreError> {
    let mut f = File::open(path)?;
    let mut out = Vec::with_capacity(size);
    let n = chunk_count(size);
    for i in 0..n {
        let mut len_buf = [0u8; 4];
        f.read_exact(&mut len_buf)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > CHUNK_SIZE + 16 + 64 {
            return Err(StoreError::Corrupt);
        }
        let mut ct = vec![0u8; len];
        f.read_exact(&mut ct)?;
        let nonce = chunk_nonce(version, i as u64);
        let aad = chunk_aad(&id.0, version, i as u64);
        let pt = open(key, &nonce, &aad, &ct).map_err(|_| StoreError::Corrupt)?;
        out.extend_from_slice(&pt);
    }
    if out.len() != size {
        return Err(StoreError::Corrupt);
    }
    let mut extra = [0u8; 1];
    if f.read(&mut extra)? != 0 {
        return Err(StoreError::Corrupt);
    }
    Ok(out)
}

fn fsync_file(path: &Path) -> std::io::Result<()> {
    OpenOptions::new().write(true).open(path)?.sync_all()
}

fn fsync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

fn open_db(path: &Path, key: &[u8; ROOT_LEN]) -> Result<Connection, StoreError> {
    let conn = Connection::open(path)?;
    let hex_key = hex::encode(key);
    // Parameters before the key. SQLCipher derives on PRAGMA key.
    conn.execute_batch(&format!(
        "PRAGMA cipher_kdf_iter = 1; PRAGMA cipher_memory_security = OFF; PRAGMA key = \"x'{hex_key}'\";"
    ))?;
    conn.query_row("SELECT 1", [], |_| Ok(()))
        .map_err(|_| StoreError::Corrupt)?;
    conn.execute_batch(
        "PRAGMA temp_store = MEMORY;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA cache_size = -4096;
         PRAGMA mmap_size = 0;",
    )?;
    Ok(conn)
}

fn migrate(conn: &Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS objects (
            id BLOB PRIMARY KEY,
            version INTEGER NOT NULL,
            size INTEGER NOT NULL,
            chunk_size INTEGER NOT NULL,
            obj_key BLOB NOT NULL
         );
         CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            pw_hash TEXT NOT NULL,
            mfa_enabled INTEGER NOT NULL DEFAULT 0,
            totp_secret BLOB,
            created_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS sessions (
            token_hash BLOB PRIMARY KEY,
            user_id INTEGER NOT NULL,
            kind TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            last_seen INTEGER
         );
         CREATE TABLE IF NOT EXISTS login_challenges (
            token_hash BLOB PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS app_passwords (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            token_hash BLOB NOT NULL UNIQUE,
            created_at INTEGER NOT NULL,
            last_used INTEGER
         );
         CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
         CREATE INDEX IF NOT EXISTS app_passwords_user ON app_passwords(user_id);
         CREATE TABLE IF NOT EXISTS files (
            owner INTEGER NOT NULL,
            path TEXT NOT NULL,
            obj_id BLOB NOT NULL,
            size INTEGER NOT NULL,
            version INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (owner, path)
         );
         CREATE TABLE IF NOT EXISTS uploads (
            id TEXT PRIMARY KEY,
            owner INTEGER NOT NULL,
            path TEXT NOT NULL,
            size INTEGER NOT NULL,
            offset INTEGER NOT NULL,
            obj_id BLOB NOT NULL,
            obj_key BLOB NOT NULL,
            if_match TEXT,
            created_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS locks (
            token TEXT PRIMARY KEY,
            owner INTEGER NOT NULL,
            path TEXT NOT NULL,
            expires_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS vault_keys (
            user_id INTEGER PRIMARY KEY,
            nonce BLOB NOT NULL,
            ct BLOB NOT NULL,
            created_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS dav_props (
            owner INTEGER NOT NULL,
            path TEXT NOT NULL,
            name TEXT NOT NULL,
            prefix TEXT,
            namespace TEXT,
            xml BLOB,
            PRIMARY KEY (owner, path, name)
         );
         CREATE TABLE IF NOT EXISTS calendars (
            owner INTEGER NOT NULL,
            path TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            PRIMARY KEY (owner, path)
         );
         CREATE TABLE IF NOT EXISTS shares (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner INTEGER NOT NULL,
            path TEXT NOT NULL,
            kind TEXT NOT NULL,
            recipient INTEGER,
            token_hash BLOB UNIQUE,
            password_hash TEXT,
            expires_at INTEGER NOT NULL,
            created_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS shares_owner ON shares(owner);
         CREATE INDEX IF NOT EXISTS shares_recipient ON shares(recipient);
         CREATE TABLE IF NOT EXISTS dirs (
            owner INTEGER NOT NULL,
            path TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (owner, path)
         );
         CREATE TABLE IF NOT EXISTS vault_files (
            owner INTEGER NOT NULL,
            path TEXT NOT NULL,
            obj_id BLOB NOT NULL,
            size INTEGER NOT NULL,
            version INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (owner, path)
         );",
    )?;
    conn.execute_batch(include_str!("caldav_sync.sql"))?;
    let _ = conn.execute(
        "ALTER TABLE users ADD COLUMN quota_bytes INTEGER NOT NULL DEFAULT 1073741824",
        [],
    );
    Ok(())
}

impl Store {
    #[allow(dead_code)]
    pub(crate) fn data_root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn blob_path(&self, id: &ObjectId) -> PathBuf {
        self.root
            .join("blobs")
            .join(format!("{}-1.bin", id.to_string()))
    }

    pub(crate) fn upload_temp(&self, upload_id: &str) -> PathBuf {
        self.root.join("blobs").join(".uploads").join(format!("{upload_id}.part"))
    }

    pub(crate) fn put_blob_exact(&mut self, id: &ObjectId, bytes: &[u8]) -> Result<(), StoreError> {
        self.put_inner(*id, bytes, false).map(|_| ())
    }

    pub(crate) fn object_material(&self, id: &ObjectId) -> Result<(usize, [u8; ROOT_LEN]), StoreError> {
        let row: Option<(i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT size, obj_key FROM objects WHERE id = ?1",
                [id.0.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((size, key)) = row else {
            return Err(StoreError::NotFound);
        };
        if key.len() != ROOT_LEN {
            return Err(StoreError::Corrupt);
        }
        let mut k = [0u8; ROOT_LEN];
        k.copy_from_slice(&key);
        Ok((size as usize, k))
    }

    pub(crate) fn remove_object(&mut self, id: &ObjectId) -> Result<(), StoreError> {
        let _ = fs::remove_file(self.blob_path(id));
        self.conn
            .execute("DELETE FROM objects WHERE id = ?1", [id.0.as_slice()])?;
        Ok(())
    }

    /// Appends one sealed chunk record to the upload's temporary ciphertext file.
    /// The caller guarantees `index == plaintext_offset / CHUNK_SIZE`.
    pub(crate) fn append_upload(
        &self,
        upload_id: &str,
        id: &ObjectId,
        key: &[u8; ROOT_LEN],
        index: u64,
        plaintext: &[u8],
    ) -> Result<(), StoreError> {
        let path = self.upload_temp(upload_id);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        let nonce = chunk_nonce(1, index);
        let aad = chunk_aad(&id.0, 1, index);
        let ct = seal(key, &nonce, &aad, plaintext).map_err(|_| StoreError::Corrupt)?;
        f.write_all(&(ct.len() as u32).to_le_bytes())?;
        f.write_all(&ct)?;
        f.sync_all()?;
        Ok(())
    }

    /// Makes the upload's ciphertext file durable as the object blob, then records the object.
    pub(crate) fn finalize_upload(
        &mut self,
        upload_id: &str,
        id: &ObjectId,
        size: usize,
        key: &[u8; ROOT_LEN],
    ) -> Result<(), StoreError> {
        let tmp = self.upload_temp(upload_id);
        let final_path = self.blob_path(id);
        fs::rename(&tmp, &final_path)?;
        if let Some(dir) = final_path.parent() {
            fsync_dir(dir)?;
        }
        self.conn.execute(
            "INSERT INTO objects (id, version, size, chunk_size, obj_key) VALUES (?1, 1, ?2, ?3, ?4)",
            rusqlite::params![id.0.as_slice(), size as i64, CHUNK_SIZE as i64, key.as_slice()],
        )?;
        Ok(())
    }

    pub fn ensure_vault_key(&mut self, user_id: i64) -> Result<Zeroizing<[u8; ROOT_LEN]>, StoreError> {
        let aad = b"fubaku-vault-key-v1";
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT nonce, ct FROM vault_keys WHERE user_id = ?1",
                [user_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((nonce, ct)) = row {
            if nonce.len() != 24 {
                return Err(StoreError::Corrupt);
            }
            let mut n = [0u8; 24];
            n.copy_from_slice(&nonce);
            let pt = open(&self.db_key, &n, aad, &ct).map_err(|_| StoreError::Corrupt)?;
            if pt.len() != ROOT_LEN {
                return Err(StoreError::Corrupt);
            }
            let mut key = Zeroizing::new([0u8; ROOT_LEN]);
            key.copy_from_slice(&pt);
            return Ok(key);
        }
        let key = Zeroizing::new(random_bytes::<ROOT_LEN>());
        let nonce = random_bytes::<24>();
        let ct = seal(&self.db_key, &nonce, aad, &key[..]).map_err(|_| StoreError::Corrupt)?;
        self.conn.execute(
            "INSERT INTO vault_keys (user_id, nonce, ct, created_at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![user_id, nonce.as_slice(), ct, crate::totp::now_secs() as i64],
        )?;
        Ok(key)
    }

    pub(crate) fn put_blob_external(&mut self, id: &ObjectId, bytes: &[u8], key: &[u8; ROOT_LEN]) -> Result<(), StoreError> {
        let final_path = self.blob_path(id);
        let tmp_path = self.root.join("blobs").join(format!("{}.{}.partial", id.to_string(), "vault"));
        write_blob(&tmp_path, id, 1, key, bytes)?;
        fsync_file(&tmp_path)?;
        fs::rename(&tmp_path, &final_path)?;
        fsync_dir(&self.root.join("blobs"))?;
        Ok(())
    }

    pub(crate) fn delete_blob(&self, id: &ObjectId) {
        let _ = fs::remove_file(self.blob_path(id));
    }

    #[allow(dead_code)]
    pub(crate) fn read_range(&self, id: &ObjectId, start: u64, end_excl: u64) -> Result<Vec<u8>, StoreError> {
        let (size, key) = self.object_material(id)?;
        if start > end_excl || end_excl > size as u64 {
            return Err(StoreError::Corrupt);
        }
        let mut f = File::open(self.blob_path(id))?;
        let mut out = Vec::with_capacity((end_excl - start) as usize);
        // Every chunk except the last is exactly 4 + CHUNK_SIZE + 16 bytes on disk,
        // so the start chunk can be reached directly.
        let record = (4 + CHUNK_SIZE + 16) as u64;
        let mut index = start / CHUNK_SIZE as u64;
        f.seek(SeekFrom::Start(index * record))?;
        loop {
            let mut len_buf = [0u8; 4];
            match f.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(StoreError::Io(e)),
            }
            let len = u32::from_le_bytes(len_buf) as usize;
            if len > CHUNK_SIZE + 16 {
                return Err(StoreError::Corrupt);
            }
            let mut ct = vec![0u8; len];
            f.read_exact(&mut ct)?;
            let chunk_start = index * CHUNK_SIZE as u64;
            let chunk_end = chunk_start + CHUNK_SIZE as u64;
            if chunk_end > start && chunk_start < end_excl {
                let nonce = chunk_nonce(1, index);
                let aad = chunk_aad(&id.0, 1, index);
                let pt = open(&key, &nonce, &aad, &ct).map_err(|_| StoreError::Corrupt)?;
                let base = chunk_start.max(start);
                let stop = chunk_end.min(end_excl);
                let from = (base - chunk_start) as usize;
                let to = (stop - chunk_start) as usize;
                out.extend_from_slice(&pt[from..to]);
            }
            index += 1;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn weak() -> KdfParams {
        KdfParams {
            m_kib: 8,
            t: 1,
            p: 1,
        }
    }

    fn tmp() -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!(
            "fubaku-m1-{}-{}-{}",
            std::process::id(),
            n,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn wrong_password_fails() {
        let dir = tmp();
        Store::init_with_kdf(&dir, b"correct horse", weak()).unwrap();
        let err = Store::open(&dir, b"nope").err().unwrap();
        assert!(matches!(err, StoreError::BadPassword), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn copied_database_is_unreadable_without_the_key() {
        let dir = tmp();
        let init = Store::init_with_kdf(&dir, b"pw", weak()).unwrap();
        let mut store = init.store;
        let id = store.put(b"secret bytes").unwrap();
        drop(store);

        let copy = dir.join("copied.db");
        fs::copy(dir.join("meta.db"), &copy).unwrap();
        let conn = Connection::open(&copy).unwrap();
        let err = conn.query_row("SELECT count(*) FROM objects", [], |r| r.get::<_, i64>(0));
        assert!(err.is_err(), "copied db opened without the key: {err:?}");

        let only_db = tmp();
        fs::copy(dir.join("meta.db"), only_db.join("meta.db")).unwrap();
        let err = Store::open(&only_db, b"pw").err().unwrap();
        assert!(matches!(err, StoreError::BadHeader), "{err}");

        let again = Store::open(&dir, b"pw").unwrap();
        assert_eq!(again.get(&id).unwrap(), b"secret bytes");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&only_db);
    }

    #[test]
    fn recovery_key_opens_and_roundtrips_chunks() {
        let dir = tmp();
        let init = Store::init_with_kdf(&dir, b"pw", weak()).unwrap();
        let recovery = init.recovery_key.clone();
        let mut store = init.store;
        let mut payload = vec![0x5au8; CHUNK_SIZE + 100];
        payload[0] = 1;
        payload[CHUNK_SIZE] = 2;
        let id = store.put(&payload).unwrap();
        drop(store);
        let store = Store::open_with_recovery(&dir, &recovery).unwrap();
        assert_eq!(store.get(&id).unwrap(), payload);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_chunk_fails_closed() {
        let dir = tmp();
        let init = Store::init_with_kdf(&dir, b"pw", weak()).unwrap();
        let mut store = init.store;
        let id = store.put(b"abcdefghij").unwrap();
        drop(store);
        let blob = dir.join("blobs").join(format!("{}-1.bin", id.to_string()));
        let mut bytes = fs::read(&blob).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&blob, bytes).unwrap();
        let store = Store::open(&dir, b"pw").unwrap();
        assert!(matches!(store.get(&id).unwrap_err(), StoreError::Corrupt));
        let _ = fs::remove_dir_all(&dir);
    }
}

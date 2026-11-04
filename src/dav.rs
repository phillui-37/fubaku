use std::fmt;
use std::io::SeekFrom;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Buf, Bytes};
use dav_server::davpath::DavPath;
use dav_server::fs::{
    DavDirEntry, DavFile, DavMetaData, DavProp, FsError, FsFuture, FsStream, GuardedFileSystem,
    OpenOptions, ReadDirMeta,
};
use axum::http::StatusCode;

use crate::accounts::Principal;
use crate::files::{self, FileError};
use crate::store::{ObjectId, Store, StoreError};

const WRITE_CAP: usize = 64 * 1024 * 1024;

#[derive(Clone)]
pub struct CoreDav {
    pub store: Arc<Mutex<Store>>,
}

fn map_file_error(e: FileError) -> FsError {
    match e {
        FileError::NotFound => FsError::NotFound,
        FileError::Precondition => FsError::Forbidden,
        FileError::Locked => FsError::Forbidden,
        FileError::Quota => FsError::InsufficientStorage,
        FileError::BadPath(_) => FsError::Forbidden,
        FileError::Conflict(_) => FsError::GeneralFailure,
        FileError::Store(StoreError::NotFound) => FsError::NotFound,
        FileError::Store(_) => FsError::GeneralFailure,
        FileError::Sqlite(_) => FsError::GeneralFailure,
    }
}

fn rel_path(path: &DavPath) -> Result<String, FsError> {
    let raw = String::from_utf8_lossy(path.as_bytes()).to_string();
    let p = files::normalize_path(&raw).map_err(|_| FsError::Forbidden)?;
    if p == "/_vault" || p.starts_with("/_vault/") {
        return Err(FsError::Forbidden);
    }
    Ok(p)
}

fn fs_time(secs: i64) -> SystemTime {
    if secs <= 0 {
        UNIX_EPOCH
    } else {
        UNIX_EPOCH + Duration::from_secs(secs as u64)
    }
}

async fn with_store<T, F>(store: Arc<Mutex<Store>>, f: F) -> Result<T, FsError>
where
    T: Send + 'static,
    F: FnOnce(&mut Store) -> Result<T, FsError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let mut guard = store.lock().map_err(|_| FsError::GeneralFailure)?;
        f(&mut guard)
    })
    .await
    .map_err(|_| FsError::GeneralFailure)?
}

#[derive(Debug, Clone)]
struct Meta {
    is_dir: bool,
    is_calendar: bool,
    len: u64,
    modified: SystemTime,
    etag: Option<String>,
}

impl DavMetaData for Meta {
    fn len(&self) -> u64 {
        self.len
    }
    fn modified(&self) -> Result<SystemTime, FsError> {
        Ok(self.modified)
    }
    fn is_dir(&self) -> bool {
        self.is_dir
    }
    fn etag(&self) -> Option<String> {
        self.etag.clone()
    }
    fn is_calendar(&self, _path: &DavPath) -> bool {
        self.is_calendar
    }
}

fn dir_meta(path: &str, is_calendar: bool) -> Meta {
    Meta {
        is_dir: true,
        is_calendar,
        len: 0,
        modified: UNIX_EPOCH,
        etag: Some(format!("{:x}", hash64(path.as_bytes()))),
    }
}

fn hash64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    h
}

struct Entry {
    name: Vec<u8>,
    meta: Meta,
}

impl DavDirEntry for Entry {
    fn name(&self) -> Vec<u8> {
        self.name.clone()
    }
    fn metadata(&self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        let meta = self.meta.clone();
        Box::pin(async move { Ok(Box::new(meta) as Box<dyn DavMetaData>) })
    }
}

struct DavFileImpl {
    store: Arc<Mutex<Store>>,
    owner: i64,
    path: String,
    id: Option<ObjectId>,
    size: u64,
    etag: Option<String>,
    modified: SystemTime,
    pos: u64,
    write_buf: Option<Vec<u8>>,
}

impl fmt::Debug for DavFileImpl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DavFileImpl")
            .field("path", &self.path)
            .field("size", &self.size)
            .field("pos", &self.pos)
            .field("writing", &self.write_buf.is_some())
            .finish()
    }
}

impl DavFile for DavFileImpl {
    fn metadata(&mut self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        let meta = Meta {
            is_dir: false,
            is_calendar: false,
            len: self.size,
            modified: self.modified,
            etag: self.etag.clone(),
        };
        Box::pin(async move { Ok(Box::new(meta) as Box<dyn DavMetaData>) })
    }

    fn write_buf(&mut self, mut buf: Box<dyn Buf + Send>) -> FsFuture<'_, ()> {
        let mut v = vec![0u8; buf.remaining()];
        buf.copy_to_slice(&mut v);
        self.append(&v)
    }

    fn write_bytes(&mut self, buf: Bytes) -> FsFuture<'_, ()> {
        self.append(buf.as_ref())
    }

    fn read_bytes(&mut self, count: usize) -> FsFuture<'_, Bytes> {
        let store = self.store.clone();
        let id = match self.id {
            Some(id) => id,
            None => return Box::pin(async move { Ok(Bytes::new()) }),
        };
        let size = self.size;
        let start = self.pos;
        let end = (start + count as u64).min(size);
        let result = async move {
            if start >= end {
                return Ok(Bytes::new());
            }
            let data = with_store(store, move |s| {
                s.read_range(&id, start, end).map_err(|_| FsError::GeneralFailure)
            })
            .await?;
            Ok(Bytes::from(data))
        };
        Box::pin(async move {
            let bytes = result.await?;
            self.pos += bytes.len() as u64;
            Ok(bytes)
        })
    }

    fn seek(&mut self, pos: SeekFrom) -> FsFuture<'_, u64> {
        let new = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
            SeekFrom::End(n) => self.size.checked_add_signed(n),
        };
        match new {
            Some(p) => {
                self.pos = p;
                Box::pin(async move { Ok(p) })
            }
            None => Box::pin(async move { Err(FsError::GeneralFailure) }),
        }
    }

    fn flush(&mut self) -> FsFuture<'_, ()> {
        let Some(buf) = self.write_buf.take() else {
            return Box::pin(async move { Ok(()) });
        };
        let store = self.store.clone();
        let owner = self.owner;
        let path = self.path.clone();
        let len = buf.len() as i64;
        Box::pin(async move {
            let (id, version, etag) = with_store(store.clone(), move |s| {
                let existing = files::stat(s.conn(), owner, &path).map_err(map_file_error)?;
                let used = files::used_bytes(s.conn(), owner).map_err(map_file_error)?;
                let quota = files::quota_bytes(s.conn(), owner).map_err(map_file_error)?;
                let old_size = existing.as_ref().map(|r| r.size).unwrap_or(0);
                if used - old_size + len > quota {
                    return Err(FsError::InsufficientStorage);
                }
                let id = ObjectId::new();
                s.put_blob_exact(&id, &buf).map_err(|_| FsError::GeneralFailure)?;
                let (version, etag) =
                    files::upsert_file(s.conn(), owner, &path, &id, len).map_err(map_file_error)?;
                if let Some(old) = existing {
                    s.remove_object(&old.obj).map_err(|_| FsError::GeneralFailure)?;
                }
                Ok((id, version, etag))
            })
            .await?;
            self.id = Some(id);
            self.size = len as u64;
            self.etag = Some(etag);
            self.modified = SystemTime::now();
            let _ = version;
            Ok(())
        })
    }
}

impl DavFileImpl {
    fn append(&mut self, bytes: &[u8]) -> FsFuture<'_, ()> {
        match &mut self.write_buf {
            Some(buf) => {
                if buf.len() + bytes.len() > WRITE_CAP {
                    return Box::pin(async move { Err(FsError::TooLarge) });
                }
                buf.extend_from_slice(bytes);
                Box::pin(async move { Ok(()) })
            }
            None => Box::pin(async move { Err(FsError::Forbidden) }),
        }
    }
}

fn meta_from_row(row: &files::FileRow) -> Meta {
    Meta {
        is_dir: false,
        is_calendar: false,
        len: row.size as u64,
        modified: fs_time(row.updated_at),
        etag: Some(row.etag.clone()),
    }
}

fn is_dir_entry(s: &mut Store, owner: i64, path: &str) -> Result<bool, FsError> {
    let conn = s.conn();
    if path == "/" {
        return Ok(true);
    }
    let explicit = files::dir_exists(conn, owner, path).map_err(map_file_error)?;
    if explicit {
        return Ok(true);
    }
    files::dir_has_children(conn, owner, path).map_err(map_file_error)
}

impl GuardedFileSystem<Principal> for CoreDav {
    fn open<'a>(
        &'a self,
        path: &'a DavPath,
        options: OpenOptions,
        credentials: &'a Principal,
    ) -> FsFuture<'a, Box<dyn DavFile>> {
        let store = self.store.clone();
        let owner = credentials.user_id;
        let path = match rel_path(path) {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        Box::pin(async move {
            let path_for_db = path.clone();
            let existing = with_store(store.clone(), move |s| {
                files::stat(s.conn(), owner, &path_for_db).map_err(map_file_error)
            })
            .await?;
            if options.write {
                if options.create_new && existing.is_some() {
                    return Err(FsError::Exists);
                }
                let dir = with_store(store.clone(), {
                    let p = path.clone();
                    move |s| is_dir_entry(s, owner, &p)
                })
                .await?;
                if dir && existing.is_none() {
                    return Err(FsError::Forbidden);
                }
                let mut buf = Vec::new();
                if options.append {
                    if let Some(row) = &existing {
                        let id = row.obj;
                        let size = row.size as u64;
                        buf = with_store(store.clone(), move |s| {
                            s.read_range(&id, 0, size).map_err(|_| FsError::GeneralFailure)
                        })
                        .await?;
                    }
                }
                if let Some(total) = options.size {
                    if total as usize > WRITE_CAP {
                        return Err(FsError::TooLarge);
                    }
                }
                let meta = existing.as_ref().map(meta_from_row);
                Ok(Box::new(DavFileImpl {
                    store,
                    owner,
                    path,
                    id: existing.as_ref().map(|r| r.obj),
                    size: meta.as_ref().map(|m| m.len).unwrap_or(0),
                    etag: meta.as_ref().and_then(|m| m.etag.clone()),
                    modified: meta.as_ref().map(|m| m.modified).unwrap_or(UNIX_EPOCH),
                    pos: 0,
                    write_buf: Some(buf),
                }) as Box<dyn DavFile>)
            } else {
                let Some(row) = existing else {
                    let dir = with_store(store.clone(), {
                        let p = path.clone();
                        move |s| is_dir_entry(s, owner, &p)
                    })
                    .await?;
                    return Err(if dir { FsError::Forbidden } else { FsError::NotFound });
                };
                Ok(Box::new(DavFileImpl {
                    store,
                    owner,
                    path,
                    id: Some(row.obj),
                    size: row.size as u64,
                    etag: Some(row.etag.clone()),
                    modified: fs_time(row.updated_at),
                    pos: 0,
                    write_buf: None,
                }) as Box<dyn DavFile>)
            }
        })
    }

    fn read_dir<'a>(
        &'a self,
        path: &'a DavPath,
        _meta: ReadDirMeta,
        credentials: &'a Principal,
    ) -> FsFuture<'a, FsStream<Box<dyn DavDirEntry>>> {
        let store = self.store.clone();
        let owner = credentials.user_id;
        let path = match rel_path(path) {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        Box::pin(async move {
            let entries = with_store(store, move |s| {
                let list = files::list_dir(s.conn(), owner, &path).map_err(map_file_error)?;
                let mut out: Vec<Box<dyn DavDirEntry>> = Vec::new();
                for e in list {
                    let meta = if e.is_dir {
                        let cal = files::is_calendar_path(s.conn(), owner, &e.path).map_err(map_file_error)?;
                        dir_meta(&e.path, cal)
                    } else {
                        let row = files::stat(s.conn(), owner, &e.path).map_err(map_file_error)?;
                        match row {
                            Some(row) => meta_from_row(&row),
                            None => continue,
                        }
                    };
                    out.push(Box::new(Entry {
                        name: e.name.into_bytes(),
                        meta,
                    }));
                }
                Ok(out)
            })
            .await?;
            Ok(Box::pin(futures_util::stream::iter(
                entries.into_iter().map(Ok),
            )) as FsStream<Box<dyn DavDirEntry>>)
        })
    }

    fn metadata<'a>(
        &'a self,
        path: &'a DavPath,
        credentials: &'a Principal,
    ) -> FsFuture<'a, Box<dyn DavMetaData>> {
        let store = self.store.clone();
        let owner = credentials.user_id;
        let path = match rel_path(path) {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        Box::pin(async move {
            let meta = with_store(store, move |s| {
                if let Some(row) = files::stat(s.conn(), owner, &path).map_err(map_file_error)? {
                    return Ok(meta_from_row(&row));
                }
                if is_dir_entry(s, owner, &path)? {
                    let cal = files::is_calendar_path(s.conn(), owner, &path).map_err(map_file_error)?;
                    return Ok(dir_meta(&path, cal));
                }
                Err(FsError::NotFound)
            })
            .await?;
            Ok(Box::new(meta) as Box<dyn DavMetaData>)
        })
    }

    fn create_dir<'a>(
        &'a self,
        path: &'a DavPath,
        credentials: &'a Principal,
    ) -> FsFuture<'a, ()> {
        let store = self.store.clone();
        let owner = credentials.user_id;
        let path = match rel_path(path) {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        Box::pin(async move {
            with_store(store, move |s| {
                if files::stat(s.conn(), owner, &path).map_err(map_file_error)?.is_some()
                    || is_dir_entry(s, owner, &path)?
                {
                    return Err(FsError::Exists);
                }
                files::create_dir_row(s.conn(), owner, &path).map_err(map_file_error)?;
                Ok(())
            })
            .await
        })
    }

    fn remove_dir<'a>(
        &'a self,
        path: &'a DavPath,
        credentials: &'a Principal,
    ) -> FsFuture<'a, ()> {
        let store = self.store.clone();
        let owner = credentials.user_id;
        let path = match rel_path(path) {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        Box::pin(async move {
            with_store(store, move |s| {
                if files::dir_has_children(s.conn(), owner, &path).map_err(map_file_error)? {
                    return Err(FsError::Exists);
                }
                let removed = files::remove_dir_row(s.conn(), owner, &path).map_err(map_file_error)?;
                if removed {
                    Ok(())
                } else {
                    Err(FsError::NotFound)
                }
            })
            .await
        })
    }

    fn remove_file<'a>(
        &'a self,
        path: &'a DavPath,
        credentials: &'a Principal,
    ) -> FsFuture<'a, ()> {
        let store = self.store.clone();
        let owner = credentials.user_id;
        let path = match rel_path(path) {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        Box::pin(async move {
            with_store(store, move |s| {
                let old = files::delete_file(s.conn(), owner, &path)
                    .map_err(map_file_error)?
                    .ok_or(FsError::NotFound)?;
                s.remove_object(&old).map_err(|_| FsError::GeneralFailure)?;
                Ok(())
            })
            .await
        })
    }

    fn rename<'a>(
        &'a self,
        from: &'a DavPath,
        to: &'a DavPath,
        credentials: &'a Principal,
    ) -> FsFuture<'a, ()> {
        let store = self.store.clone();
        let owner = credentials.user_id;
        let from = match rel_path(from) {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        let to = match rel_path(to) {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        Box::pin(async move {
            with_store(store, move |s| rename_inner(s, owner, &from, &to)).await
        })
    }

    fn copy<'a>(
        &'a self,
        from: &'a DavPath,
        to: &'a DavPath,
        credentials: &'a Principal,
    ) -> FsFuture<'a, ()> {
        let store = self.store.clone();
        let owner = credentials.user_id;
        let from = match rel_path(from) {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        let to = match rel_path(to) {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        Box::pin(async move {
            with_store(store, move |s| {
                let row = files::stat(s.conn(), owner, &from)
                    .map_err(map_file_error)?
                    .ok_or(FsError::NotFound)?;
                let size = row.size as u64;
                let data = s.read_range(&row.obj, 0, size).map_err(|_| FsError::GeneralFailure)?;
                let used = files::used_bytes(s.conn(), owner).map_err(map_file_error)?;
                let quota = files::quota_bytes(s.conn(), owner).map_err(map_file_error)?;
                let existing = files::stat(s.conn(), owner, &to).map_err(map_file_error)?;
                let old_size = existing.as_ref().map(|r| r.size).unwrap_or(0);
                if used - old_size + data.len() as i64 > quota {
                    return Err(FsError::InsufficientStorage);
                }
                let id = ObjectId::new();
                s.put_blob_exact(&id, &data).map_err(|_| FsError::GeneralFailure)?;
                files::upsert_file(s.conn(), owner, &to, &id, data.len() as i64).map_err(map_file_error)?;
                if let Some(old) = existing {
                    s.remove_object(&old.obj).map_err(|_| FsError::GeneralFailure)?;
                }
                Ok(())
            })
            .await
        })
    }

    fn have_props<'a>(&'a self, _path: &'a DavPath, _credentials: &'a Principal) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async move { true })
    }

    fn patch_props<'a>(
        &'a self,
        path: &'a DavPath,
        patch: Vec<(bool, DavProp)>,
        credentials: &'a Principal,
    ) -> FsFuture<'a, Vec<(StatusCode, DavProp)>> {
        let store = self.store.clone();
        let owner = credentials.user_id;
        let path = match rel_path(path) {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        Box::pin(async move {
            with_store(store, move |s| {
                let mut out = Vec::new();
                for (set, prop) in patch {
                    if set {
                        files::props_set(
                            s.conn(),
                            owner,
                            &path,
                            &prop.name,
                            prop.prefix.as_deref(),
                            prop.namespace.as_deref(),
                            prop.xml.as_deref(),
                        )
                        .map_err(map_file_error)?;
                        if prop.name == "supported-calendar-component-set" {
                            files::mark_calendar(s.conn(), owner, &path).map_err(map_file_error)?;
                        }
                    } else {
                        files::props_delete(s.conn(), owner, &path, &prop.name).map_err(map_file_error)?;
                    }
                    out.push((StatusCode::OK, prop));
                }
                Ok(out)
            })
            .await
        })
    }

    fn get_props<'a>(
        &'a self,
        path: &'a DavPath,
        _do_content: bool,
        credentials: &'a Principal,
    ) -> FsFuture<'a, Vec<DavProp>> {
        let store = self.store.clone();
        let owner = credentials.user_id;
        let path = match rel_path(path) {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        Box::pin(async move {
            with_store(store, move |s| {
                let rows = files::props_get(s.conn(), owner, &path).map_err(map_file_error)?;
                Ok(rows
                    .into_iter()
                    .map(|(name, prefix, namespace, xml)| DavProp {
                        name,
                        prefix,
                        namespace,
                        xml,
                    })
                    .collect())
            })
            .await
        })
    }

    fn get_prop<'a>(
        &'a self,
        path: &'a DavPath,
        prop: DavProp,
        credentials: &'a Principal,
    ) -> FsFuture<'a, Vec<u8>> {
        let store = self.store.clone();
        let owner = credentials.user_id;
        let path = match rel_path(path) {
            Ok(p) => p,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        Box::pin(async move {
            with_store(store, move |s| {
                match files::props_get_one(s.conn(), owner, &path, &prop.name).map_err(map_file_error)? {
                    Some(xml) => Ok(xml),
                    None => Err(FsError::NotImplemented),
                }
            })
            .await
        })
    }

    fn get_quota<'a>(&'a self, credentials: &'a Principal) -> FsFuture<'a, (u64, Option<u64>)> {
        let store = self.store.clone();
        let owner = credentials.user_id;
        Box::pin(async move {
            with_store(store, move |s| {
                let used = files::used_bytes(s.conn(), owner).map_err(map_file_error)?;
                let quota = files::quota_bytes(s.conn(), owner).map_err(map_file_error)?;
                Ok((used.max(0) as u64, Some(quota.max(0) as u64)))
            })
            .await
        })
    }
}

fn rename_inner(s: &mut Store, owner: i64, from: &str, to: &str) -> Result<(), FsError> {
    let now = crate::totp::now_secs() as i64;
    let is_file = {
        let conn = s.conn();
        files::stat(conn, owner, from).map_err(map_file_error)?.is_some()
    };
    if is_file {
        let dest_obj = {
            let conn = s.conn();
            let dest = files::stat(conn, owner, to).map_err(map_file_error)?;
            conn.execute(
                "UPDATE files SET path = ?1, updated_at = ?2 WHERE owner = ?3 AND path = ?4",
                rusqlite::params![to, now, owner, from],
            )
            .map_err(|_| FsError::GeneralFailure)?;
            conn.execute(
                "DELETE FROM dirs WHERE owner = ?1 AND path = ?2",
                rusqlite::params![owner, to],
            )
            .map_err(|_| FsError::GeneralFailure)?;
            dest.map(|d| d.obj)
        };
        if let Some(obj) = dest_obj {
            s.remove_object(&obj).map_err(|_| FsError::GeneralFailure)?;
        }
        return Ok(());
    }
    {
        let conn = s.conn();
        if !files::dir_exists(conn, owner, from).map_err(map_file_error)? {
            return Err(FsError::NotFound);
        }
        if files::dir_exists(conn, owner, to).map_err(map_file_error)?
            || files::stat(conn, owner, to).map_err(map_file_error)?.is_some()
        {
            return Err(FsError::Exists);
        }
        let from_prefix = format!("{from}/");
        let to_prefix = format!("{to}/");
        let offset = (from_prefix.len() + 1) as i64;
        conn.execute(
            "UPDATE files SET path = ?1 || substr(path, ?2) WHERE owner = ?3 AND path LIKE ?4",
            rusqlite::params![to_prefix, offset, owner, format!("{from_prefix}%")],
        )
        .map_err(|_| FsError::GeneralFailure)?;
        conn.execute(
            "UPDATE dirs SET path = ?1 || substr(path, ?2) WHERE owner = ?3 AND path LIKE ?4",
            rusqlite::params![to_prefix, offset, owner, format!("{from_prefix}%")],
        )
        .map_err(|_| FsError::GeneralFailure)?;
        conn.execute(
            "UPDATE dirs SET path = ?1 WHERE owner = ?2 AND path = ?3",
            rusqlite::params![to, owner, from],
        )
        .map_err(|_| FsError::GeneralFailure)?;
    }
    Ok(())
}

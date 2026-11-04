use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;

use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::crypto::{chunk_aad, chunk_nonce, open};
use crate::files::{self, FileError};
use crate::accounts::Principal;
use crate::http::{db, ApiError, AppState};
use crate::store::ObjectId;
use crate::CHUNK_SIZE;

const SINGLE_SHOT_LIMIT: usize = 64 * 1024 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/files", put(put_file).get(download).head(head_file).delete(delete_file))
        .route("/api/v1/files/list", get(list_files))
        .route("/api/v1/uploads", post(create_upload))
        .route("/api/v1/uploads/{id}", get(upload_info).patch(patch_upload).delete(cancel_upload))
        .route("/api/v1/uploads/{id}/commit", post(commit_upload))
        .route("/api/v1/locks", post(create_lock))
        .route("/api/v1/locks/{token}", delete(release_lock))
}

#[derive(Deserialize)]
struct PathQ {
    path: String,
}

pub(crate) fn reject_reserved(path: &str) -> Result<(), ApiError> {
    if path == "/_vault" || path.starts_with("/_vault/") {
        return Err(ApiError::bad("reserved path"));
    }
    Ok(())
}

fn no_root(path: &str) -> Result<(), ApiError> {
    if path == "/" {
        Err(ApiError::bad("path must name a file"))
    } else {
        Ok(())
    }
}

fn lock_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-lock-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
}

fn if_match(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

async fn put_file(
    State(state): State<AppState>,
    Query(q): Query<PathQ>,
    headers: HeaderMap,
    principal: Principal,
    body: Bytes,
) -> Result<Response, ApiError> {
    let path = files::normalize_path(&q.path)?;
    no_root(&path)?;
    reject_reserved(&path)?;
    if body.len() > SINGLE_SHOT_LIMIT {
        return Err(ApiError::Status(
            StatusCode::PAYLOAD_TOO_LARGE,
            "use /api/v1/uploads for files above 64 MiB".into(),
        ));
    }
    let tag = if_match(&headers);
    let token = lock_token(&headers);
    let owner = principal.user_id;
    let size = body.len() as i64;
    let path_for_db = path.clone();

    let (version, etag, created) = db(&state, move |store| {
        files::check_lock(store.conn(), &path_for_db, token.as_deref())?;
        let existing = files::stat(store.conn(), owner, &path_for_db)?;
        files::check_if_match(store.conn(), owner, &path_for_db, tag.as_deref())?;
        let used = files::used_bytes(store.conn(), owner)?;
        let quota = files::quota_bytes(store.conn(), owner)?;
        let old_size = existing.as_ref().map(|r| r.size).unwrap_or(0);
        if used - old_size + size > quota {
            return Err(FileError::Quota.into());
        }
        let created = existing.is_none();
        let id = ObjectId::new();
        store.put_blob_exact(&id, &body)?;
        let (version, etag) = files::upsert_file(store.conn(), owner, &path_for_db, &id, size)?;
        if let Some(old) = existing {
            store.remove_object(&old.obj)?;
        }
        Ok((version, etag, created))
    })
    .await?;

    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let mut resp = Json(json!({
        "path": path,
        "size": size,
        "version": version,
        "etag": etag,
        "created": created,
    }))
    .into_response();
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(header::ETAG, HeaderValue::from_str(&format!("\"{etag}\"")).map_err(|_| ApiError::internal("etag"))?);
    Ok(resp)
}

async fn list_files(
    State(state): State<AppState>,
    Query(q): Query<PathQ>,
    principal: Principal,
) -> Result<Json<serde_json::Value>, ApiError> {
    let dir = files::normalize_path(&q.path)?;
    reject_reserved(&dir)?;
    let owner = principal.user_id;
    let dir_for_db = dir.clone();
    let entries = db(&state, move |store| {
        let entries = files::list_dir(store.conn(), owner, &dir_for_db)?;
        Ok(entries)
    })
    .await?;
    let items: Vec<_> = entries
        .into_iter()
        .map(|e| {
            if e.is_dir {
                json!({"name": e.name, "path": e.path, "type": "dir"})
            } else {
                json!({"name": e.name, "path": e.path, "type": "file", "size": e.size, "version": e.version, "etag": e.etag})
            }
        })
        .collect();
    Ok(Json(json!({ "path": dir, "items": items })))
}

#[derive(Default)]
pub(crate) struct RangeSpec {
    pub(crate) start: u64,
    pub(crate) end_incl: u64,
}

pub(crate) fn parse_range(value: &str, size: u64) -> Result<RangeSpec, ()> {
    let value = value.trim();
    let rest = value.strip_prefix("bytes=").ok_or(())?;
    let (a, b) = rest.split_once('-').ok_or(())?;
    if a.is_empty() {
        let n: u64 = b.parse().map_err(|_| ())?;
        if n == 0 || size == 0 {
            return Err(());
        }
        let start = size.saturating_sub(n);
        return Ok(RangeSpec { start, end_incl: size - 1 });
    }
    let start: u64 = a.parse().map_err(|_| ())?;
    let end_incl = if b.is_empty() {
        size.saturating_sub(1)
    } else {
        b.parse::<u64>().map_err(|_| ())?.min(size.saturating_sub(1))
    };
    if start >= size || start > end_incl {
        return Err(());
    }
    Ok(RangeSpec { start, end_incl })
}

pub(crate) async fn file_response(
    state: &AppState,
    owner: i64,
    path: String,
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let row = db(state, move |store| {
        let row = files::stat(store.conn(), owner, &path)?.ok_or(FileError::NotFound)?;
        let (_, key) = store.object_material(&row.obj)?;
        let blob = store.blob_path(&row.obj);
        Ok((row, key, blob))
    })
    .await?;
    let (row, key, blob) = row;
    let size = row.size as u64;
    let range = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_range(v, size).ok());
    let (start, end_incl, partial) = match range {
        Some(r) => (r.start, r.end_incl, true),
        None => {
            if size == 0 {
                (0, 0, false)
            } else {
                (0, size - 1, false)
            }
        }
    };
    let len = if size == 0 { 0 } else { end_incl - start + 1 };
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let id = row.obj;
    let end_excl = end_incl + 1;
    tokio::task::spawn_blocking(move || stream_blob(blob, id, key, start, end_excl, tx));
    let body = Body::from_stream(ReceiverStream::new(rx));
    let mut resp = Response::new(body);
    *resp.status_mut() = if partial {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&len.to_string()).map_err(|_| ApiError::internal("length"))?,
    );
    h.insert(
        header::ETAG,
        HeaderValue::from_str(&format!("\"{}\"", row.etag)).map_err(|_| ApiError::internal("etag"))?,
    );
    if partial {
        let cr = format!("bytes {start}-{end_incl}/{size}");
        h.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&cr).map_err(|_| ApiError::internal("range"))?,
        );
    }
    Ok(resp)
}

async fn download(
    State(state): State<AppState>,
    Query(q): Query<PathQ>,
    headers: HeaderMap,
    principal: Principal,
) -> Result<Response, ApiError> {
    let path = files::normalize_path(&q.path)?;
    no_root(&path)?;
    reject_reserved(&path)?;
    file_response(&state, principal.user_id, path, &headers).await
}

async fn head_file(
    State(state): State<AppState>,
    Query(q): Query<PathQ>,
    principal: Principal,
) -> Result<Response, ApiError> {
    let path = files::normalize_path(&q.path)?;
    no_root(&path)?;
    reject_reserved(&path)?;
    let owner = principal.user_id;
    let row = db(&state, move |store| {
        let row = files::stat(store.conn(), owner, &path)?.ok_or(FileError::NotFound)?;
        Ok(row)
    })
    .await?;
    let mut resp = Response::new(Body::empty());
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from_str(&row.size.to_string()).map_err(|_| ApiError::internal("length"))?);
    h.insert(
        header::ETAG,
        HeaderValue::from_str(&format!("\"{}\"", row.etag)).map_err(|_| ApiError::internal("etag"))?,
    );
    Ok(resp)
}

pub(crate) fn stream_blob(
    path: PathBuf,
    id: ObjectId,
    key: [u8; 32],
    start: u64,
    end_excl: u64,
    tx: mpsc::Sender<Result<Bytes, std::io::Error>>,
) {
    let mut f = match File::open(&path) {
        Ok(f) => f,
        Err(e) => {
            let _ = tx.blocking_send(Err(e));
            return;
        }
    };
    let record = (4 + CHUNK_SIZE + 16) as u64;
    let mut index = start / CHUNK_SIZE as u64;
    let mut sent_from = start;
    if f.seek(SeekFrom::Start(index * record)).is_err() {
        return;
    }
    loop {
        let mut len_buf = [0u8; 4];
        match f.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => {
                let _ = tx.blocking_send(Err(e));
                return;
            }
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        if len > CHUNK_SIZE + 16 {
            let _ = tx.blocking_send(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bad chunk length",
            )));
            return;
        }
        let mut ct = vec![0u8; len];
        if let Err(e) = f.read_exact(&mut ct) {
            let _ = tx.blocking_send(Err(e));
            return;
        }
        let chunk_start = index * CHUNK_SIZE as u64;
        let chunk_end = chunk_start + CHUNK_SIZE as u64;
        if chunk_end > sent_from && chunk_start < end_excl {
            let nonce = chunk_nonce(1, index);
            let aad = chunk_aad(&id.0, 1, index);
            let pt = match open(&key, &nonce, &aad, &ct) {
                Ok(p) => p,
                Err(_) => {
                    let _ = tx.blocking_send(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "chunk failed to open",
                    )));
                    return;
                }
            };
            let base = chunk_start.max(sent_from);
            let stop = chunk_end.min(end_excl);
            let from = (base - chunk_start) as usize;
            let to = (stop - chunk_start) as usize;
            if tx
                .blocking_send(Ok(Bytes::copy_from_slice(&pt[from..to])))
                .is_err()
            {
                return;
            }
            sent_from = stop;
        }
        if sent_from >= end_excl {
            return;
        }
        index += 1;
    }
}

async fn delete_file(
    State(state): State<AppState>,
    Query(q): Query<PathQ>,
    headers: HeaderMap,
    principal: Principal,
) -> Result<StatusCode, ApiError> {
    let path = files::normalize_path(&q.path)?;
    no_root(&path)?;
    reject_reserved(&path)?;
    let owner = principal.user_id;
    let token = lock_token(&headers);
    let tag = if_match(&headers);
    db(&state, move |store| {
        files::check_lock(store.conn(), &path, token.as_deref())?;
        files::check_if_match(store.conn(), owner, &path, tag.as_deref())?;
        let old = files::delete_file(store.conn(), owner, &path)?.ok_or(FileError::NotFound)?;
        store.remove_object(&old)?;
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- resumable uploads ----

#[derive(Deserialize)]
struct CreateUpload {
    path: String,
    size: i64,
    if_match: Option<String>,
}

async fn create_upload(
    State(state): State<AppState>,
    principal: Principal,
    Json(input): Json<CreateUpload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let path = files::normalize_path(&input.path)?;
    no_root(&path)?;
    reject_reserved(&path)?;
    if input.size < 0 {
        return Err(ApiError::bad("size must be >= 0"));
    }
    let owner = principal.user_id;
    let row = db(&state, move |store| {
        let existing = files::stat(store.conn(), owner, &path)?;
        files::check_if_match(store.conn(), owner, &path, input.if_match.as_deref())?;
        let used = files::used_bytes(store.conn(), owner)?;
        let quota = files::quota_bytes(store.conn(), owner)?;
        let old_size = existing.as_ref().map(|r| r.size).unwrap_or(0);
        if used - old_size + input.size > quota {
            return Err(FileError::Quota.into());
        }
        let row = files::create_upload(store.conn(), owner, &path, input.size, input.if_match.as_deref())?;
        Ok(row)
    })
    .await?;
    Ok(Json(json!({
        "id": row.id,
        "offset": row.offset,
        "size": row.size,
        "path": row.path,
    })))
}

async fn upload_info(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    principal: Principal,
) -> Result<Json<serde_json::Value>, ApiError> {
    let owner = principal.user_id;
    let id2 = id.clone();
    let row = db(&state, move |store| {
        let row = files::get_upload(store.conn(), owner, &id2)?;
        Ok(row)
    })
    .await?;
    Ok(Json(json!({"id": id, "offset": row.offset, "size": row.size, "path": row.path})))
}

fn parse_content_range(value: &str) -> Result<(u64, u64), ApiError> {
    let rest = value.strip_prefix("bytes ").ok_or_else(|| ApiError::bad("bad Content-Range"))?;
    let (a, b) = rest.split_once('-').ok_or_else(|| ApiError::bad("bad Content-Range"))?;
    let start: u64 = a.parse().map_err(|_| ApiError::bad("bad Content-Range"))?;
    let end: u64 = b.split('/').next().unwrap_or("").parse().map_err(|_| ApiError::bad("bad Content-Range"))?;
    Ok((start, end))
}

async fn patch_upload(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    principal: Principal,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    let cr = headers
        .get(header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::bad("Content-Range required"))?;
    let (start, end) = parse_content_range(cr)?;
    let owner = principal.user_id;
    let len = body.len() as u64;
    if end + 1 != start + len {
        return Err(ApiError::bad("Content-Range does not match body length"));
    }
    let new_offset = end + 1;
    let id2 = id.clone();
    let row = db(&state, move |store| {
        let row = files::get_upload(store.conn(), owner, &id2)?;
        if start as i64 != row.offset {
            return Err(FileError::Conflict("offset mismatch".into()).into());
        }
        if new_offset > row.size as u64 {
            return Err(FileError::Conflict("past declared size".into()).into());
        }
        let aligned = new_offset % CHUNK_SIZE as u64 == 0;
        if !aligned && new_offset != row.size as u64 {
            return Err(FileError::Conflict(
                "chunk must be 64 KiB aligned unless it is the final chunk".into(),
            )
            .into());
        }
        store.append_upload(&row.id, &row.obj, &row.obj_key, start / CHUNK_SIZE as u64, &body)?;
        files::set_upload_offset(store.conn(), &row.id, new_offset as i64)?;
        Ok((row, new_offset))
    })
    .await?;
    let (_row, offset) = row;
    Ok(Json(json!({"id": id, "offset": offset})))
}

async fn commit_upload(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    principal: Principal,
) -> Result<Json<serde_json::Value>, ApiError> {
    let owner = principal.user_id;
    let id2 = id.clone();
    let (version, etag, path, size) = db(&state, move |store| {
        let row = files::get_upload(store.conn(), owner, &id2)?;
        if row.offset != row.size {
            return Err(FileError::Conflict("upload incomplete".into()).into());
        }
        files::check_if_match(store.conn(), owner, &row.path, row.if_match.as_deref())?;
        let existing = files::stat(store.conn(), owner, &row.path)?;
        let used = files::used_bytes(store.conn(), owner)?;
        let quota = files::quota_bytes(store.conn(), owner)?;
        let old_size = existing.as_ref().map(|r| r.size).unwrap_or(0);
        if used - old_size + row.size > quota {
            return Err(FileError::Quota.into());
        }
        store.finalize_upload(&row.id, &row.obj, row.size as usize, &row.obj_key)?;
        let (version, etag) = files::upsert_file(store.conn(), owner, &row.path, &row.obj, row.size)?;
        files::delete_upload(store.conn(), owner, &row.id)?;
        if let Some(old) = existing {
            store.remove_object(&old.obj)?;
        }
        Ok((version, etag, row.path, row.size))
    })
    .await?;
    Ok(Json(json!({"path": path, "size": size, "version": version, "etag": etag})))
}

async fn cancel_upload(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    principal: Principal,
) -> Result<StatusCode, ApiError> {
    let owner = principal.user_id;
    let id2 = id.clone();
    db(&state, move |store| {
        files::delete_upload(store.conn(), owner, &id2)?;
        let _ = std::fs::remove_file(store.upload_temp(&id2));
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- locks ----

#[derive(Deserialize)]
struct LockIn {
    path: String,
    timeout_sec: Option<i64>,
}

async fn create_lock(
    State(state): State<AppState>,
    principal: Principal,
    Json(input): Json<LockIn>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let path = files::normalize_path(&input.path)?;
    reject_reserved(&path)?;
    let owner = principal.user_id;
    let ttl = input.timeout_sec.unwrap_or(600);
    let path_for_db = path.clone();
    let token = db(&state, move |store| {
        let token = files::create_lock(store.conn(), owner, &path_for_db, ttl)?;
        Ok(token)
    })
    .await?;
    Ok(Json(json!({"token": token, "path": path})))
}

async fn release_lock(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    principal: Principal,
) -> Result<StatusCode, ApiError> {
    let owner = principal.user_id;
    let ok = db(&state, move |store| {
        let ok = files::delete_lock(store.conn(), owner, &token)?;
        Ok(ok)
    })
    .await?;
    if ok {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::Status(StatusCode::NOT_FOUND, "no such lock".into()))
    }
}

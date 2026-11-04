use axum::body::{Body, Bytes};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use zeroize::Zeroizing;

use crate::accounts::{self, Principal, SessionKind};
use crate::crypto::random_bytes;
use crate::files::{self, FileError};
use crate::files_api::{parse_range, stream_blob};
use crate::http::{db, ApiError, AppState};
use crate::store::ObjectId;
use crate::totp;
use crate::vault;

const SINGLE_SHOT_LIMIT: usize = 64 * 1024 * 1024;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/vault/unlock", post(unlock))
        .route("/api/v1/vault/lock", post(lock))
        .route("/api/v1/vault/status", get(status))
        .route(
            "/api/v1/vault/files",
            put(put_file).get(download).head(head_file).delete(delete_file),
        )
        .route("/api/v1/vault/files/list", get(list_files))
}

fn vault_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-vault-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
}

fn require_vault(
    state: &AppState,
    headers: &HeaderMap,
    user_id: i64,
) -> Result<Zeroizing<[u8; 32]>, ApiError> {
    let token = vault_token(headers).ok_or_else(|| ApiError::Status(StatusCode::UNAUTHORIZED, "vault locked".into()))?;
    let mut cache = state.vault.lock().map_err(|_| ApiError::internal("vault cache"))?;
    cache
        .touch(&token, user_id)
        .ok_or_else(|| ApiError::Status(StatusCode::UNAUTHORIZED, "vault locked".into()))
}

fn require_web(principal: &Principal) -> Result<(), ApiError> {
    if principal.kind == SessionKind::Web {
        Ok(())
    } else {
        Err(ApiError::forbidden("vault unlock needs a browser session"))
    }
}

#[derive(Deserialize)]
struct UnlockIn {
    password: String,
    code: Option<String>,
}

async fn unlock(
    State(state): State<AppState>,
    principal: Principal,
    Json(input): Json<UnlockIn>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_web(&principal)?;
    let user_id = principal.user_id;
    let code = input.code.clone();
    let password = input.password.clone();
    let key = db(&state, move |store| {
        let user = accounts::find_user_by_id(store.conn(), user_id)?.ok_or_else(ApiError::unauthorized)?;
        if !accounts::verify_password(&user.pw_hash, &password) {
            return Err(ApiError::unauthorized());
        }
        if user.mfa_enabled {
            let secret = user.totp_secret.ok_or_else(|| ApiError::bad("MFA not enrolled"))?;
            let code = code.ok_or_else(|| ApiError::bad("totp code required"))?;
            if !totp::verify(&secret, &code, totp::now_secs()) {
                return Err(ApiError::unauthorized());
            }
        }
        let key = store.ensure_vault_key(user_id)?;
        Ok(key)
    })
    .await?;
    let token = data_encoding::BASE64URL_NOPAD.encode(&random_bytes::<32>());
    {
        let mut cache = state.vault.lock().map_err(|_| ApiError::internal("vault cache"))?;
        cache.add(token.clone(), principal.user_id, key);
    }
    Ok(Json(json!({
        "token": token,
        "idle_secs": state.vault.lock().map(|c| c.idle).unwrap_or(vault::VAULT_IDLE_SECS),
    })))
}

async fn lock(
    State(state): State<AppState>,
    headers: HeaderMap,
    principal: Principal,
) -> Result<StatusCode, ApiError> {
    require_web(&principal)?;
    let token = vault_token(&headers).ok_or_else(|| ApiError::bad("missing x-vault-token"))?;
    let mut cache = state.vault.lock().map_err(|_| ApiError::internal("vault cache"))?;
    cache.lock(&token);
    Ok(StatusCode::NO_CONTENT)
}

async fn status(
    State(state): State<AppState>,
    headers: HeaderMap,
    principal: Principal,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_web(&principal)?;
    let token = vault_token(&headers);
    let mut cache = state.vault.lock().map_err(|_| ApiError::internal("vault cache"))?;
    match token.and_then(|t| cache.remaining(&t, principal.user_id)) {
        Some(left) => Ok(Json(json!({"state": "unlocked", "idle_secs_left": left}))),
        None => Ok(Json(json!({"state": "locked"}))),
    }
}

#[derive(Deserialize)]
struct PathQ {
    path: String,
}

fn vault_path(raw: &str) -> Result<String, ApiError> {
    let path = files::normalize_path(&format!("/{raw}"))?;
    if path == "/" {
        return Err(ApiError::bad("path must name a file"));
    }
    Ok(path)
}

fn object_key(vault_key: &[u8; 32], id: &ObjectId) -> [u8; 32] {
    vault::object_key(vault_key, id)
}

async fn put_file(
    State(state): State<AppState>,
    Query(q): Query<PathQ>,
    headers: HeaderMap,
    principal: Principal,
    body: Bytes,
) -> Result<Response, ApiError> {
    let path = vault_path(&q.path)?;
    if body.len() > SINGLE_SHOT_LIMIT {
        return Err(ApiError::Status(StatusCode::PAYLOAD_TOO_LARGE, "64 MiB limit".into()));
    }
    let key = require_vault(&state, &headers, principal.user_id)?;
    let key_bytes = *key;
    let owner = principal.user_id;
    let size = body.len() as i64;
    let path_for_db = path.clone();

    let (version, etag, created) = db(&state, move |store| {
        let existing = vault::stat(store.conn(), owner, &path_for_db)?;
        let used = files::used_bytes(store.conn(), owner)?;
        let quota = files::quota_bytes(store.conn(), owner)?;
        let old_size = existing.as_ref().map(|r| r.size).unwrap_or(0);
        if used - old_size + size > quota {
            return Err(FileError::Quota.into());
        }
        let created = existing.is_none();
        let id = ObjectId::new();
        let obj_key = object_key(&key_bytes, &id);
        store.put_blob_external(&id, &body, &obj_key)?;
        let (version, etag) = vault::upsert(store.conn(), owner, &path_for_db, &id, size)?;
        if let Some(old) = existing {
            store.delete_blob(&old.obj);
        }
        Ok((version, etag, created))
    })
    .await?;

    let status = if created { StatusCode::CREATED } else { StatusCode::OK };
    let mut resp = Json(json!({"path": path, "size": size, "version": version, "etag": etag, "created": created})).into_response();
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&format!("\"{etag}\"")).map_err(|_| ApiError::internal("etag"))?,
    );
    Ok(resp)
}

async fn list_files(
    State(state): State<AppState>,
    Query(q): Query<PathQ>,
    headers: HeaderMap,
    principal: Principal,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _key = require_vault(&state, &headers, principal.user_id)?;
    let dir = if q.path.trim().is_empty() || q.path == "/" {
        "/".to_string()
    } else {
        vault_path(&q.path)?
    };
    let owner = principal.user_id;
    let dir_for_db = dir.clone();
    let entries = db(&state, move |store| {
        let entries = vault::list_dir(store.conn(), owner, &dir_for_db)?;
        Ok(entries)
    })
    .await?;
    let items: Vec<_> = entries
        .into_iter()
        .map(|e| {
            if e.is_dir {
                json!({"name": e.name, "path": e.path, "type": "dir"})
            } else {
                json!({"name": e.name, "path": e.path, "type": "file", "size": e.size, "etag": e.etag})
            }
        })
        .collect();
    Ok(Json(json!({"path": dir, "items": items})))
}

async fn download(
    State(state): State<AppState>,
    Query(q): Query<PathQ>,
    headers: HeaderMap,
    principal: Principal,
) -> Result<Response, ApiError> {
    let path = vault_path(&q.path)?;
    let key = require_vault(&state, &headers, principal.user_id)?;
    let key_bytes = *key;
    let owner = principal.user_id;
    let (row, blob) = db(&state, move |store| {
        let row = vault::stat(store.conn(), owner, &path)?.ok_or(FileError::NotFound)?;
        let blob = store.blob_path(&row.obj);
        Ok((row, blob))
    })
    .await?;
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
    let obj_key = object_key(&key_bytes, &row.obj);
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let end_excl = end_incl + 1;
    tokio::task::spawn_blocking(move || stream_blob(blob, row.obj, obj_key, start, end_excl, tx));
    let mut resp = Response::new(Body::from_stream(ReceiverStream::new(rx)));
    *resp.status_mut() = if partial { StatusCode::PARTIAL_CONTENT } else { StatusCode::OK };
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

async fn head_file(
    State(state): State<AppState>,
    Query(q): Query<PathQ>,
    headers: HeaderMap,
    principal: Principal,
) -> Result<Response, ApiError> {
    let path = vault_path(&q.path)?;
    let _key = require_vault(&state, &headers, principal.user_id)?;
    let owner = principal.user_id;
    let row = db(&state, move |store| {
        let row = vault::stat(store.conn(), owner, &path)?.ok_or(FileError::NotFound)?;
        Ok(row)
    })
    .await?;
    let mut resp = Response::new(Body::empty());
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&row.size.to_string()).map_err(|_| ApiError::internal("length"))?,
    );
    h.insert(
        header::ETAG,
        HeaderValue::from_str(&format!("\"{}\"", row.etag)).map_err(|_| ApiError::internal("etag"))?,
    );
    Ok(resp)
}

async fn delete_file(
    State(state): State<AppState>,
    Query(q): Query<PathQ>,
    headers: HeaderMap,
    principal: Principal,
) -> Result<StatusCode, ApiError> {
    let path = vault_path(&q.path)?;
    let _key = require_vault(&state, &headers, principal.user_id)?;
    let owner = principal.user_id;
    db(&state, move |store| {
        let old = vault::delete(store.conn(), owner, &path)?.ok_or(FileError::NotFound)?;
        store.delete_blob(&old);
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

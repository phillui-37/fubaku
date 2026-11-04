use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::accounts::{self, Principal, SessionKind};
use crate::files;
use crate::http::{db, ApiError, AppState};
use crate::shares::{self, Kind};
use crate::totp;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/shares", post(create_share).get(list_owned))
        .route("/api/v1/shares/incoming", get(list_incoming))
        .route("/api/v1/shares/{id}", delete(revoke))
        .route("/api/v1/shared/{id}", get(shared_get))
        .route("/s/{token}", get(public_get))
}

fn require_web(principal: &Principal) -> Result<(), ApiError> {
    if principal.kind == SessionKind::Web {
        Ok(())
    } else {
        Err(ApiError::forbidden("account endpoints need a browser session"))
    }
}

fn not_found() -> ApiError {
    ApiError::Status(StatusCode::NOT_FOUND, "not found".into())
}

#[derive(Deserialize)]
struct CreateShare {
    path: String,
    kind: String,
    recipient: Option<String>,
    password: Option<String>,
    expires_in_secs: i64,
}

async fn create_share(
    State(state): State<AppState>,
    principal: Principal,
    Json(input): Json<CreateShare>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_web(&principal)?;
    let path = files::normalize_path(&input.path)?;
    if path == "/" || path == "/_vault" || path.starts_with("/_vault/") {
        return Err(ApiError::bad("cannot share this path"));
    }
    let kind = Kind::from_str(&input.kind).ok_or_else(|| ApiError::bad("kind must be user or public"))?;
    if input.expires_in_secs < 1 || input.expires_in_secs > 365 * 24 * 3600 {
        return Err(ApiError::bad("expires_in_secs must be 1..31536000"));
    }
    if let Some(pw) = &input.password {
        if pw.len() < 8 {
            return Err(ApiError::bad("share password must be at least 8 characters"));
        }
    }
    let owner = principal.user_id;
    let receiver_name = input.recipient.clone();
    let password = input.password.clone();
    let expires_at = totp::now_secs() as i64 + input.expires_in_secs;
    let token = if kind == Kind::Public { Some(shares::new_token()) } else { None };
    let token_hash = token.as_ref().map(|t| shares::hash_token(t).to_vec());

    let path_for_db = path.clone();
    let (id, recipient_name) = db(&state, move |store| {
        files::stat(store.conn(), owner, &path_for_db)?.ok_or_else(not_found)?;
        let mut recipient = None;
        if kind == Kind::User {
            let name = receiver_name.clone().ok_or_else(|| ApiError::bad("recipient required"))?;
            let user = accounts::find_user(store.conn(), &name)?
                .ok_or_else(|| ApiError::bad("unknown recipient"))?;
            if user.id == owner {
                return Err(ApiError::bad("cannot share with yourself"));
            }
            recipient = Some(user.id);
        }
        let pw_hash = match password {
            Some(pw) => Some(accounts::hash_password(&pw)?),
            None => None,
        };
        let id = shares::create(
            store.conn(),
            owner,
            &path_for_db,
            kind,
            recipient,
            pw_hash.as_deref(),
            expires_at,
            token_hash.as_deref(),
        )?;
        Ok((id, receiver_name))
    })
    .await?;

    Ok(Json(json!({
        "id": id,
        "kind": kind.as_str(),
        "path": path,
        "recipient": recipient_name,
        "expires_at": expires_at,
        "token": token,
        "note": "the token is shown once",
    })))
}

async fn list_owned(State(state): State<AppState>, principal: Principal) -> Result<Json<serde_json::Value>, ApiError> {
    require_web(&principal)?;
    let owner = principal.user_id;
    let rows = db(&state, move |store| {
        let rows = shares::list_owned(store.conn(), owner)?;
        Ok(rows)
    })
    .await?;
    let items: Vec<_> = rows
        .into_iter()
        .map(|s| {
            json!({
                "id": s.id,
                "kind": s.kind.as_str(),
                "path": s.path,
                "recipient": s.recipient,
                "expires_at": s.expires_at,
                "has_password": s.password_hash.is_some(),
            })
        })
        .collect();
    Ok(Json(json!({"items": items})))
}

async fn list_incoming(State(state): State<AppState>, principal: Principal) -> Result<Json<serde_json::Value>, ApiError> {
    require_web(&principal)?;
    let me = principal.user_id;
    let rows = db(&state, move |store| {
        let rows = shares::list_incoming(store.conn(), me)?;
        let mut out = Vec::new();
        for s in rows {
            let owner_name = accounts::find_user_by_id(store.conn(), s.owner)?
                .map(|u| u.username)
                .unwrap_or_default();
            out.push((s, owner_name));
        }
        Ok(out)
    })
    .await?;
    let items: Vec<_> = rows
        .into_iter()
        .map(|(s, owner_name)| {
            json!({
                "id": s.id,
                "owner": owner_name,
                "path": s.path,
                "expires_at": s.expires_at,
            })
        })
        .collect();
    Ok(Json(json!({"items": items})))
}

async fn revoke(
    State(state): State<AppState>,
    principal: Principal,
    AxumPath(id): AxumPath<i64>,
) -> Result<StatusCode, ApiError> {
    require_web(&principal)?;
    let owner = principal.user_id;
    let ok = db(&state, move |store| {
        let ok = shares::delete(store.conn(), owner, id)?;
        Ok(ok)
    })
    .await?;
    if ok {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(not_found())
    }
}

async fn shared_get(
    State(state): State<AppState>,
    principal: Principal,
    AxumPath(id): AxumPath<i64>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let me = principal.user_id;
    let share = db(&state, move |store| {
        let share = shares::get(store.conn(), id)?.ok_or_else(not_found)?;
        Ok(share)
    })
    .await?;
    if share.recipient != Some(me) || share.kind != Kind::User {
        return Err(not_found());
    }
    if share.expires_at <= totp::now_secs() as i64 {
        return Err(not_found());
    }
    crate::files_api::file_response(&state, share.owner, share.path.clone(), &headers).await
}

async fn public_get(
    State(state): State<AppState>,
    AxumPath(token): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let hash = shares::hash_token(&token);
    let share = db(&state, move |store| {
        let share = shares::find_by_token_hash(store.conn(), &hash)?.ok_or_else(not_found)?;
        Ok(share)
    })
    .await?;
    if share.expires_at <= totp::now_secs() as i64 {
        return Err(not_found());
    }
    if let Some(expected) = &share.password_hash {
        let supplied = headers
            .get("x-share-password")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::Status(StatusCode::UNAUTHORIZED, "share password required".into()))?;
        if !accounts::verify_password(expected, supplied) {
            return Err(ApiError::Status(StatusCode::UNAUTHORIZED, "bad share password".into()));
        }
    }
    crate::files_api::file_response(&state, share.owner, share.path.clone(), &headers).await
}

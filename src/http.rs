use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::extract::{FromRequestParts, Path as AxumPath, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, post};
use axum::{Extension, Json, Router};
use serde::{Deserialize, Serialize};

use crate::accounts::{self, Principal, SessionKind};
use crate::files::FileError;
use crate::store::{Store, StoreError};
use crate::totp;

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Mutex<Store>>,
    pub secure_cookie: bool,
    pub vault: Arc<Mutex<crate::vault::VaultCache>>,
    pub dav: dav_server::DavHandler<Principal>,
}

impl AppState {
    pub fn new(store: Store, secure_cookie: bool) -> Self {
        let store = Arc::new(Mutex::new(store));
        let dav: dav_server::DavHandler<Principal> = dav_server::DavHandler::builder()
            .strip_prefix("/dav")
            .filesystem(Box::new(crate::dav::CoreDav { store: store.clone() }))
            .locksystem(dav_server::memls::MemLs::new())
            .build_handler();
        Self {
            store,
            secure_cookie,
            vault: Arc::new(Mutex::new(crate::vault::VaultCache::new(crate::vault::VAULT_IDLE_SECS))),
            dav,
        }
    }

    pub fn with_vault_idle(mut self, idle_secs: i64) -> Self {
        self.vault = Arc::new(Mutex::new(crate::vault::VaultCache::new(idle_secs)));
        self
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Peer {
    /// Request arrived on the nginx-owned Unix socket. Forwarded headers are trusted.
    Unix,
    /// Direct TCP. Forwarded headers are ignored.
    Tcp(IpAddr),
}

#[derive(Debug)]
pub enum ApiError {
    Status(StatusCode, String),
    Store(StoreError),
}

impl ApiError {
    pub(crate) fn unauthorized() -> Self {
        Self::Status(StatusCode::UNAUTHORIZED, "invalid credentials".into())
    }
    pub(crate) fn forbidden(msg: &str) -> Self {
        Self::Status(StatusCode::FORBIDDEN, msg.into())
    }
    pub(crate) fn bad(msg: &str) -> Self {
        Self::Status(StatusCode::BAD_REQUEST, msg.into())
    }
    pub(crate) fn internal(msg: &str) -> Self {
        Self::Status(StatusCode::INTERNAL_SERVER_ERROR, msg.into())
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        ApiError::Store(e)
    }
}

impl From<FileError> for ApiError {
    fn from(e: FileError) -> Self {
        match e {
            FileError::NotFound => ApiError::Status(StatusCode::NOT_FOUND, "not found".into()),
            FileError::BadPath(m) => ApiError::bad(&m),
            FileError::Precondition => ApiError::Status(StatusCode::PRECONDITION_FAILED, "precondition failed".into()),
            FileError::Locked => ApiError::Status(StatusCode::LOCKED, "locked".into()),
            FileError::Quota => ApiError::Status(StatusCode::INSUFFICIENT_STORAGE, "quota exceeded".into()),
            FileError::Conflict(m) => ApiError::Status(StatusCode::CONFLICT, m),
            FileError::Store(e) => ApiError::Store(e),
            FileError::Sqlite(e) => ApiError::Store(StoreError::Sqlite(e)),
        }
    }
}

impl From<axum::extract::rejection::JsonRejection> for ApiError {
    fn from(e: axum::extract::rejection::JsonRejection) -> Self {
        ApiError::bad(&e.body_text())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::Status(code, msg) => (code, msg).into_response(),
            ApiError::Store(e) => {
                eprintln!("store error: {e}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
            }
        }
    }
}

pub(crate) async fn db<T, F>(state: &AppState, f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&mut Store) -> Result<T, ApiError> + Send + 'static,
{
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || {
        let mut guard = store.lock().map_err(|_| ApiError::internal("store poisoned"))?;
        f(&mut guard)
    })
    .await
    .map_err(|_| ApiError::internal("task join"))?
}

impl FromRequestParts<AppState> for Principal {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let token = bearer(&parts.headers).or_else(|| cookie(&parts.headers, "yc_session"));
        let Some(token) = token else {
            return Err(ApiError::unauthorized());
        };
        let store = state.store.clone();
        let principal = tokio::task::spawn_blocking(move || {
            let conn = store.lock().map_err(|_| ApiError::internal("store poisoned"))?;
            accounts::lookup_session(conn.conn(), &token).map_err(ApiError::Store)
        })
        .await
        .map_err(|_| ApiError::internal("task join"))??;
        principal.ok_or_else(ApiError::unauthorized)
    }
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    value.strip_prefix("Bearer ").map(|s| s.trim().to_string())
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn session_cookie(token: &str, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "yc_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}{secure}",
        accounts::SESSION_TTL_SECS
    )
}

fn clear_cookie(secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("yc_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}")
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/login", post(login))
        .route("/api/v1/login/totp", post(login_totp))
        .route("/api/v1/logout", post(logout))
        .route("/api/v1/me", get(me))
        .route("/api/v1/whoami", get(whoami))
        .route("/api/v1/mfa/totp/enroll", post(totp_enroll))
        .route("/api/v1/mfa/totp/activate", post(totp_activate))
        .route("/api/v1/app-passwords", post(app_password_create))
        .route("/api/v1/app-passwords", get(app_password_list))
        .route("/api/v1/app-passwords/{id}", delete(app_password_revoke))
        .merge(crate::files_api::router())
        .merge(crate::vault_api::router())
        .merge(crate::share_api::router())
        .route("/dav", any(dav_route))
        .route("/dav/", any(dav_route))
        .route("/dav/{*rest}", any(dav_route))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024))
        .with_state(state)
}

#[derive(Deserialize)]
struct LoginIn {
    username: String,
    password: String,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum LoginOut {
    Mfa { challenge: String },
    Session { token: String, username: String },
}

async fn login(State(state): State<AppState>, Json(input): Json<LoginIn>) -> Result<Response, ApiError> {
    let out = db(&state, move |store| {
        let user = accounts::find_user(store.conn(), &input.username)?.ok_or_else(ApiError::unauthorized)?;
        if !accounts::verify_password(&user.pw_hash, &input.password) {
            return Err(ApiError::unauthorized());
        }
        if user.mfa_enabled {
            let challenge = accounts::create_challenge(store.conn(), user.id)?;
            Ok(LoginOut::Mfa { challenge })
        } else {
            let token = accounts::create_web_session(store.conn(), user.id)?;
            Ok(LoginOut::Session { token, username: user.username })
        }
    })
    .await?;
    match out {
        LoginOut::Mfa { challenge } => Ok(Json(serde_json::json!({
            "status": "mfa_required",
            "challenge": challenge,
        }))
        .into_response()),
        LoginOut::Session { token, username } => {
            let mut resp = Json(serde_json::json!({ "status": "ok", "username": username })).into_response();
            resp.headers_mut().insert(
                header::SET_COOKIE,
                session_cookie(&token, state.secure_cookie).parse().map_err(|_| ApiError::internal("cookie"))?,
            );
            Ok(resp)
        }
    }
}

#[derive(Deserialize)]
struct TotpIn {
    challenge: String,
    code: String,
}

async fn login_totp(State(state): State<AppState>, Json(input): Json<TotpIn>) -> Result<Response, ApiError> {
    let (token, username) = db(&state, move |store| {
        let user_id = accounts::take_challenge(store.conn(), &input.challenge)?
            .ok_or_else(ApiError::unauthorized)?;
        let user = accounts::find_user_by_id(store.conn(), user_id)?.ok_or_else(ApiError::unauthorized)?;
        let secret = user.totp_secret.ok_or_else(ApiError::unauthorized)?;
        if !totp::verify(&secret, &input.code, totp::now_secs()) {
            return Err(ApiError::unauthorized());
        }
        let token = accounts::create_web_session(store.conn(), user.id)?;
        Ok((token, user.username))
    })
    .await?;
    let mut resp = Json(serde_json::json!({ "status": "ok", "username": username })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        session_cookie(&token, state.secure_cookie).parse().map_err(|_| ApiError::internal("cookie"))?,
    );
    Ok(resp)
}

async fn dav_route(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut req: axum::http::Request<axum::body::Body>,
) -> Response {
    let Some((_user, token)) = basic_auth(&headers) else {
        return dav_unauthorized();
    };
    let store = state.store.clone();
    let principal = tokio::task::spawn_blocking(move || {
        let conn = store.lock().ok()?;
        accounts::lookup_session(conn.conn(), &token).ok().flatten()
    })
    .await
    .ok()
    .flatten();
    let Some(principal) = principal else {
        return dav_unauthorized();
    };
    if principal.kind != SessionKind::App {
        return dav_unauthorized();
    }
    let user = principal.username.clone();
    if req.method().as_str() == "REPORT" {
        let (parts, body) = req.into_parts();
        let bytes = match axum::body::to_bytes(body, 4 << 20).await {
            Ok(b) => b,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad report body").into_response(),
        };
        if crate::caldav_query::wants(&bytes) {
            return match crate::caldav_query::handle(&state, principal.user_id, parts.uri.path(), &bytes).await {
                Ok(resp) => resp,
                Err(e) => e.into_response(),
            };
        }
        if crate::caldav_sync::wants(&bytes) {
            return match crate::caldav_sync::handle(&state, principal.user_id, parts.uri.path(), &bytes).await {
                Ok(resp) => resp,
                Err(e) => e.into_response(),
            };
        }
        req = axum::http::Request::from_parts(parts, axum::body::Body::from(bytes));
    }
    let is_propfind = req.method().as_str() == "PROPFIND";
    let requested = if is_propfind {
        let (parts, body) = req.into_parts();
        let bytes = match axum::body::to_bytes(body, 4 << 20).await {
            Ok(bytes) => bytes,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad PROPFIND body").into_response(),
        };
        let requested = crate::caldav_propfind::requested(&bytes);
        req = axum::http::Request::from_parts(parts, axum::body::Body::from(bytes));
        requested
    } else { Vec::new() };
    let owner = principal.user_id;
    let resp = state.dav.handle_guarded(req, user, principal).await;
    let (parts, body) = resp.into_parts();
    let resp = Response::from_parts(parts, axum::body::Body::new(body));
    if is_propfind {
        match crate::caldav_propfind::augment(&state, owner, resp, &requested).await {
            Ok(resp) => resp,
            Err(e) => e.into_response(),
        }
    } else {
        resp
    }
}

fn basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = value.strip_prefix("Basic ")?;
    let decoded = data_encoding::BASE64.decode(encoded.trim().as_bytes()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

fn dav_unauthorized() -> Response {
    let mut resp = (StatusCode::UNAUTHORIZED, "authentication required").into_response();
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        header::HeaderValue::from_static("Basic realm=\"fubaku\""),
    );
    resp
}

async fn logout(State(state): State<AppState>, principal: Principal) -> Result<Response, ApiError> {
    db(&state, move |store| {
        accounts::delete_session(store.conn(), &principal.token)?;
        Ok(())
    })
    .await?;
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        clear_cookie(state.secure_cookie).parse().map_err(|_| ApiError::internal("cookie"))?,
    );
    Ok(resp)
}

async fn me(principal: Principal) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "username": principal.username,
        "kind": match principal.kind { SessionKind::Web => "web", SessionKind::App => "app" },
        "scope": principal.scope,
    }))
}

#[derive(Serialize)]
struct Who {
    peer: &'static str,
    client_ip: String,
    kind: String,
}

async fn whoami(
    State(_state): State<AppState>,
    Extension(peer): Extension<Peer>,
    headers: HeaderMap,
    principal: Principal,
) -> Json<Who> {
    Json(Who {
        peer: match peer {
            Peer::Unix => "unix",
            Peer::Tcp(_) => "tcp",
        },
        client_ip: client_ip(peer, &headers),
        kind: match principal.kind {
            SessionKind::Web => "web".into(),
            SessionKind::App => "app".into(),
        },
    })
}

fn client_ip(peer: Peer, headers: &HeaderMap) -> String {
    match peer {
        Peer::Tcp(ip) => ip.to_string(),
        Peer::Unix => headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "unknown".into()),
    }
}

fn require_web(principal: &Principal) -> Result<(), ApiError> {
    if principal.kind == SessionKind::Web {
        Ok(())
    } else {
        Err(ApiError::forbidden("app tokens cannot use account endpoints"))
    }
}

async fn totp_enroll(State(state): State<AppState>, principal: Principal) -> Result<Json<serde_json::Value>, ApiError> {
    require_web(&principal)?;
    let secret = totp::new_secret();
    let issuer = "YourCloud".to_string();
    let account = principal.username.clone();
    let url = totp::otpauth_url(&secret, &issuer, &account);
    db(&state, {
        let secret = secret.to_vec();
        move |store| {
            accounts::set_totp_secret(store.conn(), principal.user_id, &secret)?;
            Ok(())
        }
    })
    .await?;
    Ok(Json(serde_json::json!({
        "secret": totp::base32(&secret),
        "otpauth_url": url,
    })))
}

#[derive(Deserialize)]
struct CodeIn {
    code: String,
}

async fn totp_activate(
    State(state): State<AppState>,
    principal: Principal,
    Json(input): Json<CodeIn>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_web(&principal)?;
    db(&state, move |store| {
        let user = accounts::find_user_by_id(store.conn(), principal.user_id)?.ok_or_else(ApiError::unauthorized)?;
        let secret = user.totp_secret.ok_or_else(|| ApiError::bad("enroll first"))?;
        if !totp::verify(&secret, &input.code, totp::now_secs()) {
            return Err(ApiError::bad("invalid code"));
        }
        accounts::set_mfa_enabled(store.conn(), user.id, true)?;
        Ok(())
    })
    .await?;
    Ok(Json(serde_json::json!({ "status": "enabled" })))
}

#[derive(Deserialize)]
struct AppPasswordIn {
    name: String,
}

async fn app_password_create(
    State(state): State<AppState>,
    principal: Principal,
    Json(input): Json<AppPasswordIn>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_web(&principal)?;
    if input.name.trim().is_empty() || input.name.len() > 64 {
        return Err(ApiError::bad("name must be 1..64 chars"));
    }
    let token = db(&state, move |store| {
        let token = accounts::create_app_password(store.conn(), principal.user_id, input.name.trim())?;
        Ok(token)
    })
    .await?;
    Ok(Json(serde_json::json!({ "token": token, "note": "shown once" })))
}

async fn app_password_list(State(state): State<AppState>, principal: Principal) -> Result<Json<serde_json::Value>, ApiError> {
    require_web(&principal)?;
    let rows = db(&state, move |store| {
        let rows = accounts::list_app_passwords(store.conn(), principal.user_id)?;
        Ok(rows)
    })
    .await?;
    let items: Vec<_> = rows
        .into_iter()
        .map(|(id, name, created, last)| serde_json::json!({ "id": id, "name": name, "created_at": created, "last_used": last }))
        .collect();
    Ok(Json(serde_json::json!({ "items": items })))
}

async fn app_password_revoke(
    State(state): State<AppState>,
    principal: Principal,
    AxumPath(id): AxumPath<i64>,
) -> Result<StatusCode, ApiError> {
    require_web(&principal)?;
    let ok = db(&state, move |store| {
        let ok = accounts::revoke_app_password(store.conn(), principal.user_id, id)?;
        Ok(ok)
    })
    .await?;
    if ok {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::Status(StatusCode::NOT_FOUND, "no such app password".into()))
    }
}

pub async fn serve_unix(state: AppState, path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let listener = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    let app = router(state).layer(Extension(Peer::Unix));
    loop {
        let (stream, _) = listener.accept().await?;
        let app = app.clone();
        tokio::spawn(async move {
            let svc = hyper_util::service::TowerToHyperService::new(app);
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                .await;
        });
    }
}

pub async fn serve_tcp(state: AppState, addr: SocketAddr) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let base = router(state);
    loop {
        let (stream, peer) = listener.accept().await?;
        let app = base.clone().layer(Extension(Peer::Tcp(peer.ip())));
        tokio::spawn(async move {
            let svc = hyper_util::service::TowerToHyperService::new(app);
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                .await;
        });
    }
}

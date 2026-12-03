//! Wires Bytewharf's HTTP API, Git endpoints and web UI together.

mod api;
mod git;
mod pulls;
mod ui;

use std::sync::LazyLock;

use axum::extract::{FromRequest, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use axum::{Json, Router};
use regex::Regex;
use serde::de::DeserializeOwned;
use serde_json::json;
use tower_http::trace::TraceLayer;

use crate::auth::{Auth, AuthError, SESSION_COOKIE, SESSION_TTL_MS};
use crate::config::Config;
use crate::gitrepo::{GitError, GitManager};
use crate::store::{Store, StoreError, User};

/// Everything handlers need. Cheap to clone.
#[derive(Clone)]
pub struct AppState {
    pub config: Config,
    pub store: Store,
    pub auth: Auth,
    pub git: GitManager,
}

impl AppState {
    pub fn new(config: Config, store: Store) -> Self {
        let git = GitManager {
            root: config.repos_dir(),
            git: config.git_binary.clone(),
        };
        Self {
            auth: Auth {
                store: store.clone(),
            },
            config,
            store,
            git,
        }
    }
}

/// The signed-in user, or `None` for an anonymous request, as worked out by [`authenticate`].
#[derive(Clone)]
pub struct CurrentUser(pub Option<User>);

pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/setup", get(api::setup_status))
        .route("/auth/signup", post(api::signup))
        .route("/auth/login", post(api::login))
        .route("/auth/logout", post(api::logout))
        .route("/user", get(api::current_user))
        .route(
            "/user/tokens",
            get(api::list_tokens).post(api::create_token),
        )
        .route(
            "/user/tokens/{id}",
            axum::routing::delete(api::delete_token),
        )
        .route(
            "/projects",
            get(api::list_projects).post(api::create_project),
        )
        .route("/projects/{project}", get(api::get_project))
        .route("/projects/{project}/members", get(api::list_members))
        .route(
            "/projects/{project}/members/{username}",
            put(api::set_member).delete(api::remove_member),
        )
        .route(
            "/projects/{project}/repos",
            get(api::list_repos).post(api::create_repo),
        )
        .route(
            "/projects/{project}/repos/{repo}",
            get(api::get_repo).delete(api::delete_repo),
        )
        .route(
            "/projects/{project}/repos/{repo}/branches",
            get(api::branches),
        )
        .route("/projects/{project}/repos/{repo}/tree", get(api::tree))
        .route("/projects/{project}/repos/{repo}/file", get(api::file))
        .route(
            "/projects/{project}/repos/{repo}/commits",
            get(api::commits),
        )
        .route(
            "/projects/{project}/repos/{repo}/compare",
            get(pulls::compare),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls",
            get(pulls::list).post(pulls::create),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}",
            get(pulls::get).patch(pulls::edit),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/events",
            get(pulls::events),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/diff",
            get(pulls::diff),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/comments",
            post(pulls::comment),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/reviews",
            post(pulls::review),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/merge",
            post(pulls::merge),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/close",
            post(pulls::close),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/reopen",
            post(pulls::reopen),
        )
        .fallback(|| async { ApiError::new(StatusCode::NOT_FOUND, "no such API endpoint") })
        .layer(middleware::from_fn(require_json_for_writes));

    Router::new()
        .nest("/api/v1", api)
        .route("/git/{project}/{repo}/{*rest}", any(git::handle))
        .fallback(ui::serve)
        .layer(middleware::from_fn_with_state(state.clone(), authenticate))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Resolves the request's user. Invalid credentials are rejected here, so no handler ever sees
/// a request whose credentials failed.
async fn authenticate(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    match state.auth.authenticate(req.headers()).await {
        Ok(user) => {
            req.extensions_mut().insert(CurrentUser(user));
            next.run(req).await
        }
        Err(AuthError::Invalid) => {
            let path = req.uri().path().to_string();
            // An expired cookie must not lock the browser out of signing in again, so routes
            // that need no identity (the UI's files, login, sign-up) continue signed out.
            // Everything else is rejected rather than treated as anonymous.
            let mut res = if signed_out_route(&path) {
                req.extensions_mut().insert(CurrentUser(None));
                next.run(req).await
            } else if path.starts_with("/git/") {
                (
                    StatusCode::UNAUTHORIZED,
                    [(header::WWW_AUTHENTICATE, r#"Basic realm="Bytewharf""#)],
                    "invalid credentials",
                )
                    .into_response()
            } else {
                ApiError::new(StatusCode::UNAUTHORIZED, "invalid credentials").into_response()
            };
            if crate::auth::session_cookie(res.headers()).is_none() {
                res.headers_mut()
                    .append(header::SET_COOKIE, clear_session_cookie().parse().unwrap());
            }
            res
        }
        Err(e) => ApiError::internal(e).into_response(),
    }
}

fn signed_out_route(path: &str) -> bool {
    matches!(
        path,
        "/api/v1/setup" | "/api/v1/auth/login" | "/api/v1/auth/signup" | "/api/v1/auth/logout"
    ) || !(path.starts_with("/api/") || path.starts_with("/git/"))
}

/// Blocks cross-site form posts: a request that changes data must be JSON (which browsers cannot
/// send cross-site without a CORS preflight) or carry the custom X-Bytewharf-Request header.
async fn require_json_for_writes(req: Request, next: Next) -> Response {
    let safe = matches!(req.method().as_str(), "GET" | "HEAD" | "OPTIONS");
    let json = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    if safe || json || req.headers().contains_key("x-bytewharf-request") {
        next.run(req).await
    } else {
        ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "requests that change data must send Content-Type: application/json",
        )
        .into_response()
    }
}

pub(crate) fn session_cookie_header(token: &str, secure: bool) -> String {
    format!(
        "{SESSION_COOKIE}={token}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{}",
        SESSION_TTL_MS / 1000,
        if secure { "; Secure" } else { "" }
    )
}

pub(crate) fn clear_session_cookie() -> String {
    format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
}

/// An error response: `{"error": "..."}` with a status code. Internal errors are logged and
/// reported without detail.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn internal(err: impl std::fmt::Display) -> Self {
        tracing::error!("internal error: {err}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => Self::new(StatusCode::NOT_FOUND, "not found"),
            StoreError::Conflict => Self::new(StatusCode::CONFLICT, "already exists"),
            StoreError::LastAdmin => {
                Self::new(StatusCode::CONFLICT, "a project needs at least one admin")
            }
            other => Self::internal(other),
        }
    }
}

impl From<GitError> for ApiError {
    fn from(e: GitError) -> Self {
        match e {
            GitError::NotFound => Self::new(StatusCode::NOT_FOUND, "not found at that ref"),
            GitError::Invalid(_) => Self::bad_request(e.to_string()),
            other => Self::internal(other),
        }
    }
}

impl From<AuthError> for ApiError {
    fn from(e: AuthError) -> Self {
        match e {
            AuthError::Invalid => Self::new(StatusCode::UNAUTHORIZED, "invalid credentials"),
            other => Self::internal(other),
        }
    }
}

/// A JSON request body, capped at 1 MiB, with rejections reported as JSON errors.
pub struct JsonBody<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for JsonBody<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = axum::body::Bytes::from_request(req, state)
            .await
            .map_err(|e| ApiError::bad_request(format!("could not read body: {e}")))?;
        if bytes.len() > 1 << 20 {
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body too large",
            ));
        }
        serde_json::from_slice(&bytes)
            .map(JsonBody)
            .map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))
    }
}

/// What project and repository names may look like.
static SLUG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9._-]{0,62}$").unwrap());

pub(crate) fn valid_slug(s: &str) -> bool {
    SLUG.is_match(s) && !s.ends_with(".git") && !s.contains("..")
}

pub(crate) fn valid_branch(b: &str) -> bool {
    !b.is_empty()
        && b.len() <= 200
        && !b.starts_with('-')
        && !b.contains([' ', '~', '^', ':', '?', '*', '[', '\\', '\0'])
        && !b.contains("..")
        && !b.ends_with(".lock")
        && !b.ends_with('/')
}

//! Wires Bytewharf's HTTP API, Git endpoints and web UI together.

mod api;
mod branch_rules;
mod builds;
mod ci;
mod events;
mod git;
mod lfs;
mod pulls;
mod registry;
mod review;
mod sources;
mod ssh;
mod ui;
mod workspaces;

pub use ci::maintenance as pipeline_maintenance;
pub use events::maintenance as webhook_maintenance;
pub use registry::maintenance as registry_maintenance;
pub use review::init_signing;
pub use review::maintenance as merge_queue_maintenance;
pub use sources::maintenance as remote_maintenance;
pub use ssh::serve_ssh;
pub use workspaces::maintenance as workspace_maintenance;

use std::sync::{Arc, LazyLock};

use tokio::sync::Notify;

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
use crate::crypto::SecretBox;
use crate::gitrepo::{GitError, GitManager};
use crate::registry::BlobStore;
use crate::store::{Store, StoreError, User};
use crate::workspace::{Docker, instance_id};

/// Everything handlers need. Cheap to clone.
#[derive(Clone)]
pub struct AppState {
    pub config: Config,
    pub store: Store,
    pub auth: Auth,
    pub git: GitManager,
    pub secrets: SecretBox,
    pub blobs: BlobStore,
    /// Wakes runners waiting for work when a run is queued.
    pub run_queued: Arc<Notify>,
    /// Runs workspace containers.
    pub docker: Docker,
    pub activity: workspaces::Activity,
    /// Remote syncs in progress.
    pub syncs: sources::Syncs,
    /// Wakes the webhook delivery worker.
    pub deliveries: events::Deliveries,
    pub queue_lock: review::QueueLock,
    pub run_lock: ci::RunLock,
}

impl AppState {
    pub fn new(config: Config, store: Store) -> anyhow::Result<Self> {
        let git = GitManager {
            root: config.repos_dir(),
            git: config.git_binary.clone(),
        };
        git.install_hooks()?;
        git.install_signing()?;
        let blobs = BlobStore {
            root: config.data_dir.join("registry"),
        };
        let secrets = SecretBox::load(config.secret_key.as_deref(), &config.secret_key_file())?;
        let docker = Docker {
            bin: config.docker.clone(),
            instance: instance_id(&config.data_dir)?,
        };
        Ok(Self {
            docker,
            activity: Default::default(),
            syncs: Default::default(),
            deliveries: Default::default(),
            queue_lock: Default::default(),
            run_lock: Default::default(),
            auth: Auth {
                store: store.clone(),
            },
            config,
            store,
            git,
            secrets,
            blobs,
            run_queued: Arc::new(Notify::new()),
        })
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
        .route("/user/keys", get(sources::list_keys).post(sources::add_key))
        .route(
            "/user/keys/{id}",
            axum::routing::delete(sources::delete_key),
        )
        .route(
            "/user/gpg-keys",
            get(review::list_gpg_keys).post(review::add_gpg_key),
        )
        .route(
            "/user/gpg-keys/{id}",
            axum::routing::delete(review::delete_gpg_key),
        )
        .route(
            "/projects/{project}/webhooks",
            get(events::list_webhooks).post(events::create_webhook),
        )
        .route(
            "/projects/{project}/webhooks/{id}",
            put(events::update_webhook).delete(events::delete_webhook),
        )
        .route(
            "/projects/{project}/webhooks/{id}/deliveries",
            get(events::list_deliveries),
        )
        .route(
            "/projects/{project}/webhooks/{id}/deliveries/{delivery}/redeliver",
            post(events::redeliver),
        )
        .route("/projects/{project}/webhooks/{id}/ping", post(events::ping))
        .route(
            "/projects/{project}/repos/{repo}/triggers",
            get(events::list_triggers).post(events::create_trigger),
        )
        .route(
            "/projects/{project}/repos/{repo}/triggers/{id}",
            axum::routing::delete(events::delete_trigger),
        )
        .route(
            "/projects/{project}/repos/{repo}/queue",
            get(review::list_queue),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/queue",
            post(review::enqueue).delete(review::dequeue),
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
            "/projects/{project}/repos/{repo}/branch-rules",
            get(branch_rules::list).post(branch_rules::create),
        )
        .route(
            "/projects/{project}/repos/{repo}/branch-rules/{id}",
            put(branch_rules::update).delete(branch_rules::delete),
        )
        .route(
            "/projects/{project}/repos/{repo}/remotes",
            get(sources::list_remotes).post(sources::add_remote),
        )
        .route(
            "/projects/{project}/repos/{repo}/remotes/{id}",
            axum::routing::delete(sources::delete_remote),
        )
        .route(
            "/projects/{project}/repos/{repo}/remotes/{id}/sync",
            post(sources::sync_remote),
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
        .route(
            "/projects/{project}/repos/{repo}/runs",
            get(ci::list_runs).post(ci::start_run),
        )
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}",
            get(ci::get_run),
        )
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}/cancel",
            post(ci::cancel_run),
        )
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}/retry",
            post(ci::retry_run),
        )
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}/jobs/{job}/approve",
            post(ci::approve_job),
        )
        .route(
            "/projects/{project}/repos/{repo}/schedules",
            get(ci::list_schedules).post(ci::create_schedule),
        )
        .route(
            "/projects/{project}/repos/{repo}/schedules/{id}",
            put(ci::update_schedule).delete(ci::delete_schedule),
        )
        .route(
            "/projects/{project}/repos/{repo}/schedules/{id}/run",
            post(ci::run_schedule),
        )
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}/steps/{idx}/log",
            get(ci::step_log),
        )
        .route("/projects/{project}/secrets", get(ci::list_secrets))
        .route(
            "/projects/{project}/secrets/{name}",
            put(ci::set_secret).delete(ci::delete_secret),
        )
        .route(
            "/admin/runners",
            get(builds::list_runners).post(ci::create_runner),
        )
        .route("/admin/runners/queue", get(builds::admin_queue))
        .route(
            "/admin/runners/{id}",
            axum::routing::delete(ci::delete_runner).put(builds::update_runner),
        )
        .route("/user/notifications", get(builds::notifications))
        .route("/user/notifications/read", post(builds::read_notifications))
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}/artifacts",
            get(builds::run_artifacts),
        )
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}/artifacts/{id}",
            get(builds::artifact_download),
        )
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}/tests",
            get(builds::run_tests),
        )
        .route(
            "/projects/{project}/repos/{repo}/tests",
            get(builds::repo_tests),
        )
        .route(
            "/projects/{project}/repos/{repo}/tests/history",
            get(builds::test_history),
        )
        .route(
            "/projects/{project}/repos/{repo}/caches",
            get(builds::list_caches),
        )
        .route(
            "/projects/{project}/repos/{repo}/caches/{id}",
            axum::routing::delete(builds::delete_cache),
        )
        .route(
            "/projects/{project}/repos/{repo}/pipeline/validate",
            post(builds::validate_pipeline),
        )
        .route(
            "/projects/{project}/repos/{repo}/files",
            axum::routing::put(builds::commit_file),
        )
        .route(
            "/projects/{project}/images",
            get(registry::list_images).delete(registry::delete_image),
        )
        .route("/projects/{project}/images/tags", get(registry::image_tags))
        .route(
            "/projects/{project}/images/tags/{tag}",
            axum::routing::delete(registry::delete_tag),
        )
        .route(
            "/workspaces",
            get(workspaces::list).post(workspaces::create),
        )
        .route(
            "/workspaces/{id}",
            get(workspaces::get).delete(workspaces::delete),
        )
        .route("/workspaces/{id}/start", post(workspaces::start))
        .route("/workspaces/{id}/stop", post(workspaces::stop))
        .route("/workspaces/{id}/open", post(workspaces::open))
        .route("/runner/claim", post(ci::claim))
        .route("/runner/job/source", get(ci::job_source))
        .route("/runner/job/heartbeat", post(ci::job_heartbeat))
        .route("/runner/job/steps/{idx}/start", post(ci::job_step_start))
        .route("/runner/job/steps/{idx}/log", post(ci::job_step_log))
        .route("/runner/job/steps/{idx}/finish", post(ci::job_step_finish))
        .route("/runner/job/finish", post(ci::job_finish))
        .route("/runner/job/generated", post(ci::job_generated))
        .route(
            "/runner/job/artifacts/{index}",
            axum::routing::put(builds::upload_artifact),
        )
        .route(
            "/runner/job/reports/{index}",
            axum::routing::put(builds::upload_report),
        )
        .route("/runner/job/cache", post(builds::begin_cache))
        .route("/runner/job/cache/done", post(builds::finish_cache))
        .route(
            "/runner/job/cache/{index}",
            axum::routing::put(builds::upload_cache),
        )
        .route("/runner/job/files/{id}", get(builds::download))
        .route("/runner/queue", get(builds::runner_queue))
        .fallback(|| async { ApiError::new(StatusCode::NOT_FOUND, "no such API endpoint") })
        .layer(middleware::from_fn(require_json_for_writes));

    Router::new()
        .nest("/api/v1", api)
        .route("/git/{project}/{repo}/{*rest}", any(git::handle))
        .route("/hooks/{token}", post(events::call_trigger))
        .route("/v2", get(registry::root))
        .route("/v2/", get(registry::root))
        .route("/v2/{*rest}", any(registry::handle))
        .fallback(ui::serve)
        .layer(middleware::from_fn_with_state(state.clone(), authenticate))
        // Workspace hosts are a separate site: they never reach the main site's routes or its
        // cookie authentication.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            workspaces::dispatch,
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Resolves the request's user. Invalid credentials are rejected here, so no handler ever sees
/// a request whose credentials failed.
async fn authenticate(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    // The registry authenticates its own requests, without cookies (see registry.rs).
    let path = req.uri().path();
    if path == "/v2" || path.starts_with("/v2/") {
        return next.run(req).await;
    }
    // A workspace's Git token works for Git, on its own repository only.
    if path.starts_with("/git/")
        && let Some((username, secret)) = crate::auth::basic_credentials(req.headers())
        && secret.starts_with(workspaces::GIT_TOKEN_PREFIX)
    {
        return match state
            .store
            .workspace_git_token(crate::auth::hash_token(&secret))
            .await
        {
            Ok((user, repo_id)) if user.username.eq_ignore_ascii_case(&username) => {
                req.extensions_mut().insert(CurrentUser(Some(user)));
                req.extensions_mut().insert(workspaces::RepoScope(repo_id));
                next.run(req).await
            }
            Ok(_) | Err(StoreError::NotFound) => (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, r#"Basic realm="Bytewharf""#)],
                "invalid credentials",
            )
                .into_response(),
            Err(e) => ApiError::internal(e).into_response(),
        };
    }
    // Git LFS transfers carry a short-lived token for one repository.
    if path.starts_with("/git/")
        && path.contains("/info/lfs/")
        && let Some(token) = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .filter(|t| t.starts_with(lfs::LFS_TOKEN_PREFIX))
            .map(str::to_string)
    {
        return match lfs::token_grant(&state, &token).await {
            Some((user, repo_id, write)) => {
                req.extensions_mut().insert(CurrentUser(Some(user)));
                req.extensions_mut().insert(workspaces::RepoScope(repo_id));
                req.extensions_mut().insert(lfs::LfsWrite(write));
                next.run(req).await
            }
            None => (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, r#"Basic realm="Bytewharf""#)],
                "invalid or expired token",
            )
                .into_response(),
        };
    }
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
    path.starts_with("/api/v1/runner/")
        || matches!(
            path,
            "/api/v1/setup" | "/api/v1/auth/login" | "/api/v1/auth/signup" | "/api/v1/auth/logout"
        )
        || !(path.starts_with("/api/") || path.starts_with("/git/"))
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

    pub fn message(&self) -> &str {
        &self.message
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

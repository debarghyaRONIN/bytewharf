//! Workspaces: code-server containers for working on a repository in the browser.
//!
//! Each workspace is served at its own origin, `<label>.<workspace domain>`, never on the main
//! site's origin: code-server runs code from the repository and serves pages from inside the
//! container, which must not be able to act as the user on Bytewharf, nor reach another
//! workspace. The main site's session cookie is not sent to workspace origins; instead the UI
//! asks for a one-time ticket, which the workspace origin exchanges for a cookie of its own,
//! valid for that workspace only.
//!
//! Inside the container a workspace Git token (`bwk_…`) lets Git fetch and push the workspace's
//! repository as its owner, and nothing else.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};

use super::api::{
    ApiResult, char_len, load_project, load_repo, load_repo_access, require, require_user,
};
use super::identity::require_org;
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_branch, valid_slug};
use crate::access::Perm;
use crate::auth::{hash_token, new_token};
use crate::store::{
    NewWorkspace, StoreError, User, Workspace, WorkspaceSnapshot, WorkspaceStatus,
    WorkspaceTemplate, WorkspaceTemplateInput, now_millis,
};
use crate::workspace::{ContainerSpec, ContainerState, ContainerStats};

pub const GIT_TOKEN_PREFIX: &str = "bwk_";
const TICKET_PREFIX: &str = "bwo_";
/// A ticket must be used this soon after it is issued.
const TICKET_TTL_MS: i64 = 60 * 1000;
const SESSION_TTL_MS: i64 = 12 * 60 * 60 * 1000;
/// Workspaces one user may have at a time.
const MAX_PER_USER: i64 = 5;
const AUTH_PATH: &str = "/_bytewharf/auth";

/// The repository a workspace Git token may reach. Requests carrying one get this extension
/// alongside their user, and Git refuses any other repository.
#[derive(Clone, Copy)]
pub struct RepoScope(pub i64);

// ---------------------------------------------------------------------------------------------
// Activity, for idle shutdown

#[derive(Default)]
struct Seen {
    open: usize,
    last: i64,
}

/// When each workspace was last used through the proxy, and how many connections are open.
#[derive(Clone, Default)]
pub struct Activity(Arc<Mutex<HashMap<i64, Seen>>>);

impl Activity {
    pub(super) fn enter(&self, id: i64) -> ActivityGuard {
        let mut map = self.0.lock().unwrap();
        let seen = map.entry(id).or_default();
        seen.open += 1;
        seen.last = now_millis();
        ActivityGuard {
            activity: self.clone(),
            id,
        }
    }

    /// `None` while a connection is open; otherwise when the workspace was last used.
    fn last_used(&self, id: i64) -> Option<i64> {
        let map = self.0.lock().unwrap();
        match map.get(&id) {
            Some(s) if s.open > 0 => None,
            Some(s) => Some(s.last),
            None => Some(0),
        }
    }

    fn forget(&self, id: i64) {
        self.0.lock().unwrap().remove(&id);
    }
}

pub(super) struct ActivityGuard {
    activity: Activity,
    id: i64,
}

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        if let Some(s) = self.activity.0.lock().unwrap().get_mut(&self.id) {
            s.open = s.open.saturating_sub(1);
            s.last = now_millis();
        }
    }
}

// ---------------------------------------------------------------------------------------------
// API

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ForwardedPort {
    pub port: u16,
    pub url: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceView {
    #[serde(flatten)]
    pub ws: Workspace,
    pub forwarded_ports: Vec<ForwardedPort>,
    pub ssh_command: Option<String>,
}

fn view_workspace(state: &AppState, ws: Workspace) -> WorkspaceView {
    let forwarded_ports = ws
        .ports
        .iter()
        .map(|&port| {
            let url =
                (ws.status == WorkspaceStatus::Running && ws.port_bindings.contains_key(&port))
                    .then(|| {
                        state.config.workspace_url.as_ref().map(|base| {
                            format!("{}/_bytewharf/port/{port}/", base.for_label(&ws.label))
                        })
                    })
                    .flatten();
            ForwardedPort { port, url }
        })
        .collect();
    let ssh_command = state.config.ssh_public.as_deref().map(|addr| {
        if let Some((host, port)) = addr.rsplit_once(':')
            && port != "22"
        {
            format!("ssh -p {port} ws-{}@{host}", ws.label)
        } else {
            let host = addr.split(':').next().unwrap_or(addr);
            format!("ssh ws-{}@{host}", ws.label)
        }
    });
    WorkspaceView {
        ws,
        forwarded_ports,
        ssh_command,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceList {
    /// Whether this server is set up to run workspaces at all.
    enabled: bool,
    idle_minutes: u64,
    workspaces: Vec<WorkspaceView>,
}

#[derive(Deserialize)]
pub struct ListQuery {
    all: Option<bool>,
}

fn workspaces_enabled(state: &AppState) -> ApiResult<()> {
    if state.config.workspace_url.is_none() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "workspaces are not set up on this server (BYTEWHARF_WORKSPACE_URL)",
        ));
    }
    Ok(())
}

pub async fn list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<WorkspaceList>> {
    let user = require_user(&user)?;
    let all = q.all == Some(true);
    if all && !user.is_admin {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "site admins only"));
    }
    let workspaces = state
        .store
        .list_workspaces((!all).then_some(user.id))
        .await?
        .into_iter()
        .map(|w| view_workspace(&state, w))
        .collect();
    Ok(Json(WorkspaceList {
        enabled: state.config.workspace_url.is_some(),
        idle_minutes: state.config.workspace_idle_minutes,
        workspaces,
    }))
}

fn valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.starts_with("BYTEWHARF_")
        && name != "HOME"
}

fn check_env(env: &BTreeMap<String, String>) -> ApiResult<()> {
    if env.len() > 64 {
        return Err(ApiError::bad_request("at most 64 environment variables"));
    }
    for (k, v) in env {
        if !valid_env_name(k) {
            return Err(ApiError::bad_request(format!(
                "invalid environment variable name {k:?}"
            )));
        }
        if v.len() > 16 * 1024 {
            return Err(ApiError::bad_request(format!(
                "environment variable {k:?} is too large"
            )));
        }
    }
    Ok(())
}

fn check_ports(ports: &[u16]) -> ApiResult<Vec<u16>> {
    let mut out = Vec::new();
    for &p in ports {
        if p == 0 || p == 8080 {
            return Err(ApiError::bad_request(
                "forwarded ports must be 1-65535 (excluding 8080)",
            ));
        }
        if !out.contains(&p) {
            out.push(p);
        }
    }
    if out.len() > 16 {
        return Err(ApiError::bad_request("at most 16 forwarded ports"));
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CreateInput {
    project: String,
    repo: String,
    branch: Option<String>,
    #[serde(default)]
    template: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    secret_names: Vec<String>,
    #[serde(default)]
    ports: Vec<u16>,
    #[serde(default)]
    snapshot_id: Option<i64>,
}

pub async fn create(
    State(state): State<AppState>,
    Extension(current): Extension<CurrentUser>,
    JsonBody(input): JsonBody<CreateInput>,
) -> ApiResult<(StatusCode, Json<WorkspaceView>)> {
    let user = require_user(&current)?.clone();
    super::operations::check_not_maintenance(&state).await?;
    workspaces_enabled(&state)?;
    let (project, repo, access) =
        load_repo_access(&state, &current, &input.project, &input.repo, Perm::Read).await?;
    // Secrets go into the container's environment, where the owner can read them: only people
    // who may manage the project's secrets can ask for them.
    if !input.secret_names.is_empty() {
        require(&access, Perm::SecretsManage)?;
    }
    super::operations::check_workspace_quota(&state, project.id).await?;
    let branch = input
        .branch
        .filter(|b| !b.is_empty())
        .unwrap_or_else(|| repo.default_branch.clone());
    if !valid_branch(&branch) {
        return Err(ApiError::bad_request("invalid branch name"));
    }
    let branches = state.git.branches(repo.id).await?;
    if !branches.is_empty() && !branches.iter().any(|b| b.name == branch) {
        return Err(ApiError::bad_request(format!("no branch named {branch:?}")));
    }
    check_env(&input.env)?;
    let mut ports = check_ports(&input.ports)?;

    let tpl = match input.template.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(slug) => Some(
            state
                .store
                .workspace_template_for_project(project.id, slug.trim().to_string())
                .await
                .map_err(|_| ApiError::bad_request(format!("no workspace template {slug:?}")))?,
        ),
        None => None,
    };

    if let Some(snap_id) = input.snapshot_id {
        let snap = state
            .store
            .workspace_snapshot(snap_id)
            .await
            .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "snapshot not found"))?;
        if snap.user_id != user.id && !user.is_admin {
            return Err(ApiError::new(StatusCode::NOT_FOUND, "snapshot not found"));
        }
        if snap.repo_id != repo.id {
            return Err(ApiError::bad_request(
                "snapshot belongs to another repository",
            ));
        }
    }

    if !state.docker.available().await {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Docker is not available on the server",
        ));
    }

    let mut env = tpl.as_ref().map(|t| t.env.clone()).unwrap_or_default();
    env.extend(input.env);
    if let Some(t) = &tpl {
        for &p in &t.ports {
            if !ports.contains(&p) {
                ports.push(p);
            }
        }
    }
    let ports = check_ports(&ports)?;

    let quota = super::operations::effective_quota(&state, project.id).await?;
    let ws_cpus = tpl
        .as_ref()
        .map(|t| t.cpus.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or(quota.default_job_cpus);
    let ws_memory = tpl
        .as_ref()
        .map(|t| t.memory.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or(quota.default_job_memory);
    let mut bytes = [0u8; 8];
    rand::fill(&mut bytes);
    // Replaced with a token the container is given when it is created.
    let (_, placeholder) = new_token(GIT_TOKEN_PREFIX);
    let ws = state
        .store
        .create_workspace(
            NewWorkspace {
                user_id: user.id,
                repo_id: repo.id,
                label: format!("w{}", hex::encode(bytes)),
                branch,
                git_token_hash: placeholder,
                template_id: tpl.as_ref().map(|t| t.id),
                template_name: tpl.as_ref().map(|t| t.name.clone()).unwrap_or_default(),
                image: tpl.as_ref().map(|t| t.image.clone()).unwrap_or_default(),
                home_dir: tpl.as_ref().map(|t| t.home_dir.clone()).unwrap_or_default(),
                cpus: ws_cpus,
                memory: ws_memory,
                env,
                secret_names: input.secret_names,
                ports,
                setup_script: tpl
                    .as_ref()
                    .map(|t| t.setup_script.clone())
                    .unwrap_or_default(),
                snapshot_id: input.snapshot_id,
            },
            MAX_PER_USER,
        )
        .await?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                format!("you can have at most {MAX_PER_USER} workspaces; delete one first"),
            )
        })?;
    tokio::spawn(bring_up(state.clone(), ws.id));
    Ok((StatusCode::CREATED, Json(view_workspace(&state, ws))))
}

/// Loads a workspace its owner or a site admin is asking about. Others are told it does not
/// exist.
async fn load(state: &AppState, user: &User, id: i64) -> ApiResult<Workspace> {
    let not_found = || ApiError::new(StatusCode::NOT_FOUND, "workspace not found");
    let ws = state.store.workspace(id).await.map_err(|e| match e {
        StoreError::NotFound => not_found(),
        other => other.into(),
    })?;
    if ws.user_id != user.id && !user.is_admin {
        return Err(not_found());
    }
    Ok(ws)
}

pub async fn get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<WorkspaceView>> {
    let user = require_user(&user)?;
    let ws = load(&state, user, id).await?;
    Ok(Json(view_workspace(&state, ws)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct WorkspaceConfigInput {
    env: Option<BTreeMap<String, String>>,
    secret_names: Option<Vec<String>>,
    ports: Option<Vec<u16>>,
}

pub async fn update_config(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    JsonBody(input): JsonBody<WorkspaceConfigInput>,
) -> ApiResult<Json<WorkspaceView>> {
    let user = require_user(&user)?;
    let ws = load(&state, user, id).await?;
    if ws.user_id != user.id && !user.is_admin {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    if let Some(env) = &input.env {
        check_env(env)?;
    }
    if input.secret_names.as_ref().is_some_and(|n| !n.is_empty()) {
        let project_id = state.store.repo_project_id(ws.repo_id).await?;
        let project = state.store.project_by_id(project_id).await?;
        let access = state
            .auth
            .access(Some(user), &project, Some(ws.repo_id))
            .await?;
        require(&access, Perm::SecretsManage)?;
    }
    let ports = match input.ports {
        Some(p) => Some(check_ports(&p)?),
        None => None,
    };
    let updated = state
        .store
        .update_workspace_config(id, input.env, input.secret_names, ports)
        .await?;
    Ok(Json(view_workspace(&state, updated)))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceMetrics {
    pub running: bool,
    pub stats: Option<ContainerStats>,
    pub uptime_seconds: Option<i64>,
    pub host_port: Option<i64>,
    pub forwarded_ports: Vec<ForwardedPort>,
}

pub async fn metrics(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<WorkspaceMetrics>> {
    let user = require_user(&user)?;
    let ws = load(&state, user, id).await?;
    let view = view_workspace(&state, ws.clone());
    if ws.status != WorkspaceStatus::Running {
        return Ok(Json(WorkspaceMetrics {
            running: false,
            stats: None,
            uptime_seconds: None,
            host_port: None,
            forwarded_ports: view.forwarded_ports,
        }));
    }
    let stats = state.docker.stats(id).await.ok();
    let uptime_seconds = Some(((now_millis() - ws.updated_at) / 1000).max(0));
    Ok(Json(WorkspaceMetrics {
        running: true,
        stats,
        uptime_seconds,
        host_port: ws.host_port,
        forwarded_ports: view.forwarded_ports,
    }))
}

pub async fn start(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<WorkspaceView>> {
    let user = require_user(&user)?;
    workspaces_enabled(&state)?;
    let ws = load(&state, user, id).await?;
    if ws.user_id != user.id {
        // Starting gives the container the owner's Git access, so only the owner may.
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only the workspace's owner can start it",
        ));
    }
    let moved = state
        .store
        .transition_workspace(
            id,
            &[WorkspaceStatus::Stopped, WorkspaceStatus::Failed],
            WorkspaceStatus::Starting,
            None,
            None,
        )
        .await?;
    if !moved {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("the workspace is {}", ws.status.as_str()),
        ));
    }
    tokio::spawn(bring_up(state.clone(), id));
    Ok(Json(view_workspace(
        &state,
        state.store.workspace(id).await?,
    )))
}

pub async fn stop(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<WorkspaceView>> {
    let user = require_user(&user)?;
    let ws = load(&state, user, id).await?;
    let moved = state
        .store
        .transition_workspace(
            id,
            &[WorkspaceStatus::Running],
            WorkspaceStatus::Stopping,
            None,
            None,
        )
        .await?;
    if !moved {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("the workspace is {}", ws.status.as_str()),
        ));
    }
    tokio::spawn(shut_down(state.clone(), id));
    Ok(Json(view_workspace(
        &state,
        state.store.workspace(id).await?,
    )))
}

pub async fn delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let user = require_user(&user)?;
    load(&state, user, id).await?;
    // Deleting the record revokes the Git token and every session at once; the container goes
    // after. If removing it fails, the periodic sweep removes it later.
    state.store.delete_workspace(id).await?;
    state.activity.forget(id);
    let docker = state.docker.clone();
    tokio::spawn(async move {
        if let Err(e) = docker.remove(id).await {
            tracing::warn!(workspace = id, "remove workspace container: {e:#}");
        }
    });
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub struct OpenResponse {
    url: String,
}

/// Issues a one-time link that signs the owner in to the workspace's origin.
pub async fn open(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<OpenResponse>> {
    let user = require_user(&user)?;
    let ws = load(&state, user, id).await?;
    if ws.user_id != user.id {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only the workspace's owner can open it",
        ));
    }
    let Some(base) = &state.config.workspace_url else {
        return Err(workspaces_enabled(&state).unwrap_err());
    };
    if ws.status != WorkspaceStatus::Running {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("the workspace is {}", ws.status.as_str()),
        ));
    }
    // Checked here as well as on every request at the workspace's origin.
    load_repo(
        &state,
        &CurrentUser(Some(user.clone())),
        &ws.project,
        &ws.repo,
        Perm::Read,
    )
    .await?;
    let (ticket, hash) = new_token(TICKET_PREFIX);
    state
        .store
        .create_workspace_ticket(id, hash, now_millis() + TICKET_TTL_MS)
        .await?;
    Ok(Json(OpenResponse {
        url: format!("{}{AUTH_PATH}?ticket={ticket}", base.for_label(&ws.label)),
    }))
}

// ---------------------------------------------------------------------------------------------
// Templates

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TemplateBody {
    slug: String,
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    image: String,
    #[serde(default)]
    home_dir: String,
    #[serde(default)]
    cpus: String,
    #[serde(default)]
    memory: String,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    ports: Vec<u16>,
    #[serde(default)]
    setup_script: String,
}

fn template_input(project_id: Option<i64>, b: TemplateBody) -> ApiResult<WorkspaceTemplateInput> {
    let slug = b.slug.trim().to_lowercase();
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request(
            "template ids are 1-63 lowercase letters, digits, '.', '-' or '_'",
        ));
    }
    let name = b.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request("names are 1-100 characters"));
    }
    if char_len(&b.description) > 500 || char_len(&b.setup_script) > 8192 {
        return Err(ApiError::bad_request(
            "description or setup script is too long",
        ));
    }
    check_env(&b.env)?;
    let ports = check_ports(&b.ports)?;
    Ok(WorkspaceTemplateInput {
        project_id,
        slug,
        name,
        description: b.description,
        image: b.image.trim().to_string(),
        home_dir: b.home_dir.trim().to_string(),
        cpus: b.cpus.trim().to_string(),
        memory: b.memory.trim().to_string(),
        env: b.env,
        ports,
        setup_script: b.setup_script,
    })
}

fn template_error(e: StoreError) -> ApiError {
    match e {
        StoreError::Conflict => {
            ApiError::new(StatusCode::CONFLICT, "a template with that id exists")
        }
        StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "template not found"),
        other => other.into(),
    }
}

pub async fn list_org_templates(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<WorkspaceTemplate>>> {
    require_user(&user)?;
    Ok(Json(state.store.list_workspace_templates(None).await?))
}

pub async fn create_org_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(body): JsonBody<TemplateBody>,
) -> ApiResult<(StatusCode, Json<WorkspaceTemplate>)> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let input = template_input(None, body)?;
    let t = state
        .store
        .save_workspace_template(None, None, input)
        .await
        .map_err(template_error)?;
    Ok((StatusCode::CREATED, Json(t)))
}

pub async fn update_org_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    JsonBody(body): JsonBody<TemplateBody>,
) -> ApiResult<Json<WorkspaceTemplate>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let input = template_input(None, body)?;
    Ok(Json(
        state
            .store
            .save_workspace_template(Some(id), None, input)
            .await
            .map_err(template_error)?,
    ))
}

pub async fn delete_org_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    state
        .store
        .delete_workspace_template(id, None)
        .await
        .map_err(template_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_project_templates(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<WorkspaceTemplate>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .list_workspace_templates(Some(project.id))
            .await?,
    ))
}

pub async fn create_project_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(body): JsonBody<TemplateBody>,
) -> ApiResult<(StatusCode, Json<WorkspaceTemplate>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    let input = template_input(Some(project.id), body)?;
    let t = state
        .store
        .save_workspace_template(None, Some(project.id), input)
        .await
        .map_err(template_error)?;
    Ok((StatusCode::CREATED, Json(t)))
}

pub async fn update_project_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(body): JsonBody<TemplateBody>,
) -> ApiResult<Json<WorkspaceTemplate>> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    let input = template_input(Some(project.id), body)?;
    Ok(Json(
        state
            .store
            .save_workspace_template(Some(id), Some(project.id), input)
            .await
            .map_err(template_error)?,
    ))
}

pub async fn delete_project_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    state
        .store
        .delete_workspace_template(id, Some(project.id))
        .await
        .map_err(template_error)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Snapshots

fn snapshot_archive_path(state: &AppState, snap_id: i64) -> std::path::PathBuf {
    state
        .config
        .data_dir
        .join("workspace-snapshots")
        .join(format!("{snap_id}.tar"))
}

pub async fn list_snapshots(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Vec<WorkspaceSnapshot>>> {
    let user = require_user(&user)?;
    let all = q.all == Some(true);
    if all && !user.is_admin {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "site admins only"));
    }
    Ok(Json(
        state
            .store
            .list_workspace_snapshots((!all).then_some(user.id))
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotInput {
    name: String,
    #[serde(default)]
    description: String,
}

pub async fn create_snapshot(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    JsonBody(input): JsonBody<SnapshotInput>,
) -> ApiResult<(StatusCode, Json<WorkspaceSnapshot>)> {
    let user = require_user(&user)?;
    workspaces_enabled(&state)?;
    let ws = load(&state, user, id).await?;
    if ws.user_id != user.id && !user.is_admin {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only the workspace's owner can snapshot it",
        ));
    }
    let project_id = state.store.repo_project_id(ws.repo_id).await?;
    super::operations::check_storage_quota(&state, project_id, 0).await?;
    let name = input.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request(
            "snapshot name must be 1-100 characters",
        ));
    }
    if char_len(&input.description) > 500 {
        return Err(ApiError::bad_request("description is too long"));
    }
    if state
        .docker
        .state(id)
        .await
        .unwrap_or(ContainerState::Missing)
        == ContainerState::Missing
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "workspace has no container to snapshot yet",
        ));
    }
    let home = if ws.home_dir.is_empty() {
        state.config.workspace_home.clone()
    } else {
        ws.home_dir.clone()
    };
    let rec = state
        .store
        .create_snapshot_record(Some(ws.id), ws.user_id, ws.repo_id, name, input.description)
        .await?;
    let archive = snapshot_archive_path(&state, rec.id);
    match state
        .docker
        .save_snapshot(ws.id, rec.id, &home, &archive)
        .await
    {
        Ok((tag, size)) => {
            let done = state
                .store
                .finish_snapshot_record(rec.id, tag, size)
                .await?;
            Ok((StatusCode::CREATED, Json(done)))
        }
        Err(e) => {
            let _ = state.store.delete_workspace_snapshot(rec.id).await;
            Err(ApiError::internal(e))
        }
    }
}

pub async fn delete_snapshot(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(snap_id): Path<i64>,
) -> ApiResult<StatusCode> {
    let user = require_user(&user)?;
    let snap = state
        .store
        .workspace_snapshot(snap_id)
        .await
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "snapshot not found"))?;
    if snap.user_id != user.id && !user.is_admin {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "snapshot not found"));
    }
    state.store.delete_workspace_snapshot(snap_id).await?;
    let _ = tokio::fs::remove_file(snapshot_archive_path(&state, snap_id)).await;
    state.docker.remove_snapshot_image(&snap.image_tag).await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Container lifecycle

/// Starts a workspace in `starting`, creating its container if it has none, and records the
/// outcome.
pub async fn bring_up(state: AppState, id: i64) {
    let result = start_container(&state, id).await;
    let (to, error, port, forwarded) = match result {
        Ok((port, forwarded)) => (WorkspaceStatus::Running, None, Some(port), forwarded),
        Err(e) => {
            tracing::warn!(workspace = id, "workspace failed to start: {e:#}");
            let _ = state.docker.stop(id).await;
            (
                WorkspaceStatus::Failed,
                Some(format!("{e:#}")),
                None,
                BTreeMap::new(),
            )
        }
    };
    match state
        .store
        .transition_workspace_ports(id, &[WorkspaceStatus::Starting], to, error, port, forwarded)
        .await
    {
        Ok(true) => {
            if to == WorkspaceStatus::Running {
                // Counts as use, so a workspace nobody opens still gets the full idle time.
                drop(state.activity.enter(id));
            }
        }
        Ok(false) => {
            // Deleted while starting: nothing may keep running for it.
            if matches!(state.store.workspace(id).await, Err(StoreError::NotFound)) {
                let _ = state.docker.remove(id).await;
            }
        }
        Err(e) => tracing::error!(workspace = id, "record workspace start: {e}"),
    }
}

async fn start_container(state: &AppState, id: i64) -> anyhow::Result<(u16, BTreeMap<u16, u16>)> {
    let docker = &state.docker;
    let ws = state.store.workspace(id).await?;
    if docker.state(id).await? == ContainerState::Missing {
        let owner = state.store.user_by_username(ws.username.clone()).await?;
        let project_id = state.store.repo_project_id(ws.repo_id).await?;
        // Resolve any project secrets bound to this workspace (enforcing access policies and
        // fetching external connectors on demand).
        let secrets_map = if ws.secret_names.is_empty() {
            BTreeMap::new()
        } else {
            let project = state.store.project_by_id(project_id).await?;
            let access = state
                .auth
                .access(Some(&owner), &project, Some(ws.repo_id))
                .await?;
            if !access.has(Perm::SecretsManage) {
                anyhow::bail!("the workspace owner may no longer use this project's secrets");
            }
            let resolved = super::connectors::resolve_job_secrets(
                state,
                project_id,
                &ws.repo,
                &ws.branch,
                "workspace",
                ws.secret_names.clone(),
            )
            .await
            .map_err(|e| anyhow::anyhow!("{}", e.message()))?;
            let mut missing = Vec::new();
            for name in &ws.secret_names {
                if !resolved.contains_key(name) {
                    missing.push(name.as_str());
                }
            }
            if !missing.is_empty() {
                anyhow::bail!("missing project secret(s): {}", missing.join(", "));
            }
            resolved.into_iter().collect()
        };

        // A new container gets a new token; any earlier one stops working.
        let (token, hash) = new_token(GIT_TOKEN_PREFIX);
        state.store.set_workspace_git_token(id, hash).await?;

        let snap = match ws.snapshot_id {
            Some(sid) => state.store.workspace_snapshot(sid).await.ok(),
            None => None,
        };
        let snapshot_archive = snap
            .as_ref()
            .map(|s| snapshot_archive_path(state, s.id))
            .filter(|p| p.exists());

        let image = snap
            .as_ref()
            .filter(|s| !s.image_tag.is_empty())
            .map(|s| s.image_tag.clone())
            .or_else(|| (!ws.image.is_empty()).then(|| ws.image.clone()))
            .unwrap_or_else(|| state.config.workspace_image.clone());
        let home = if ws.home_dir.is_empty() {
            state.config.workspace_home.clone()
        } else {
            ws.home_dir.clone()
        };
        let memory = (!ws.memory.is_empty())
            .then_some(ws.memory.as_str())
            .or(state.config.workspace_memory.as_deref());
        let cpus = (!ws.cpus.is_empty())
            .then_some(ws.cpus.as_str())
            .or(state.config.workspace_cpus.as_deref());

        let tmp = state.config.data_dir.join("tmp");
        tokio::fs::create_dir_all(&tmp).await?;
        let bundle_path = tmp.join(format!("workspace-{id}.bundle"));
        let has_commits = if snapshot_archive.is_some() {
            false
        } else {
            state.git.bundle(ws.repo_id, &bundle_path).await?
        };
        let git_base = &state.config.workspace_git_url;
        let git_url = format!("{git_base}/git/{}/{}.git", ws.project, ws.repo);
        let git_origin = origin_of(git_base);
        let spec = ContainerSpec {
            image: &image,
            home: &home,
            memory,
            cpus,
            username: &owner.username,
            email: &owner.email,
            repo: &ws.repo,
            branch: &ws.branch,
            git_url: &git_url,
            git_origin: &git_origin,
            git_token: &token,
            bundle: has_commits.then_some(bundle_path.as_path()),
            env: &ws.env,
            secrets: &secrets_map,
            ports: &ws.ports,
            setup_script: (!ws.setup_script.is_empty()).then_some(ws.setup_script.as_str()),
            snapshot_archive: snapshot_archive.as_deref(),
        };
        let created = docker.create(id, &spec).await;
        let _ = tokio::fs::remove_file(&bundle_path).await;
        if let Err(e) = created {
            let _ = docker.remove(id).await;
            return Err(e);
        }
    }
    docker.start_with_ports(id, &ws.ports).await
}

/// `scheme://authority` of a URL.
fn origin_of(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let authority = rest.split('/').next().unwrap_or(rest);
            format!("{scheme}://{authority}")
        }
        None => url.to_string(),
    }
}

/// Stops a workspace in `stopping`.
async fn shut_down(state: AppState, id: i64) {
    let (to, error) = match state.docker.stop(id).await {
        Ok(()) => (WorkspaceStatus::Stopped, None),
        Err(e) => (
            WorkspaceStatus::Failed,
            Some(format!("could not stop: {e:#}")),
        ),
    };
    if let Err(e) = state
        .store
        .transition_workspace(id, &[WorkspaceStatus::Stopping], to, error, None)
        .await
    {
        tracing::error!(workspace = id, "record workspace stop: {e}");
    }
}

/// Settles workspaces left mid-change by a restart, then every minute stops idle and crashed
/// workspaces, and every ten minutes removes containers whose workspace is gone.
pub async fn maintenance(state: AppState) {
    if state.config.workspace_url.is_none() {
        return;
    }
    if let Err(e) = reconcile(&state).await {
        tracing::warn!("check workspaces after start-up: {e:#}");
    }
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    tick.tick().await;
    let mut n = 0u64;
    loop {
        n += 1;
        tick.tick().await;
        if let Err(e) = check_running(&state).await {
            tracing::warn!("check running workspaces: {e:#}");
        }
        if n.is_multiple_of(10) {
            if let Err(e) = state
                .store
                .delete_expired_workspace_auth(now_millis())
                .await
            {
                tracing::warn!("delete expired workspace sessions: {e}");
            }
            if let Err(e) = sweep(&state).await {
                tracing::warn!("remove leftover workspace containers: {e:#}");
            }
        }
    }
}

async fn reconcile(state: &AppState) -> anyhow::Result<()> {
    use WorkspaceStatus::*;
    for ws in state
        .store
        .workspaces_with_status(&[Starting, Running, Stopping])
        .await?
    {
        match ws.status {
            Starting => {
                tokio::spawn(bring_up(state.clone(), ws.id));
            }
            Stopping => {
                tokio::spawn(shut_down(state.clone(), ws.id));
            }
            _ => {
                if state.docker.state(ws.id).await? != ContainerState::Running {
                    state
                        .store
                        .transition_workspace(ws.id, &[Running], Stopped, None, None)
                        .await?;
                }
            }
        }
    }
    sweep(state).await
}

async fn check_running(state: &AppState) -> anyhow::Result<()> {
    use WorkspaceStatus::*;
    let idle_ms = state.config.workspace_idle_minutes as i64 * 60 * 1000;
    let now = now_millis();
    for ws in state.store.workspaces_with_status(&[Running]).await? {
        if state.docker.state(ws.id).await? != ContainerState::Running {
            let error = format!(
                "the container stopped: {}",
                state.docker.log_tail(ws.id).await
            );
            state
                .store
                .transition_workspace(ws.id, &[Running], Failed, Some(error), None)
                .await?;
            continue;
        }
        let Some(last) = state.activity.last_used(ws.id) else {
            continue;
        };
        if now - last.max(ws.updated_at) > idle_ms
            && state
                .store
                .transition_workspace(ws.id, &[Running], Stopping, None, None)
                .await?
        {
            tracing::info!(workspace = ws.id, "stopping idle workspace");
            shut_down(state.clone(), ws.id).await;
        }
    }
    Ok(())
}

/// Removes containers and volumes of workspaces that no longer exist.
async fn sweep(state: &AppState) -> anyhow::Result<()> {
    // Docker first: a workspace's record always exists before its container does.
    let managed = state.docker.managed_ids().await?;
    let known: std::collections::BTreeSet<i64> =
        state.store.workspace_ids().await?.into_iter().collect();
    for id in managed.difference(&known) {
        tracing::info!(workspace = id, "removing container of deleted workspace");
        state.docker.remove(*id).await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Serving workspace origins

fn cookie_name(state: &AppState) -> &'static str {
    match &state.config.workspace_url {
        // The __Host- prefix stops other workspaces' pages setting this cookie for a sibling.
        Some(u) if u.scheme == "https" => "__Host-bytewharf_ws",
        _ => "bytewharf_ws",
    }
}

/// Sends requests for a workspace's host to the workspace; everything else goes on to the
/// main site.
pub async fn dispatch(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let label = state.config.workspace_url.as_ref().and_then(|u| {
        req.headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .or_else(|| req.uri().authority().map(|a| a.as_str()))
            .and_then(|h| u.label_of(h))
    });
    match label {
        Some(label) => serve(state, label, req).await,
        None => next.run(req).await,
    }
}

fn page(state: &AppState, status: StatusCode, message: &str) -> Response {
    let link = format!("{}/workspaces", state.config.base_url);
    let html = format!(
        "<!doctype html><meta charset=utf-8><title>Bytewharf workspace</title>\
         <body style=\"font-family:system-ui,sans-serif;margin:4rem auto;max-width:36rem\">\
         <h1>Workspace unavailable</h1><p>{}</p><p><a href=\"{}\">Go to your workspaces</a></p>",
        escape(message),
        escape(&link)
    );
    (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        html,
    )
        .into_response()
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(n, v)| *n == name && !v.is_empty())
        .map(|(_, v)| v.to_string())
}

async fn serve(state: AppState, label: String, req: Request) -> Response {
    if req.uri().path() == AUTH_PATH {
        return sign_in(state, label, req).await;
    }
    let Some(token) = cookie_value(req.headers(), cookie_name(&state)) else {
        return page(
            &state,
            StatusCode::UNAUTHORIZED,
            "Open this workspace from Bytewharf to sign in to it.",
        );
    };
    let ws = match state
        .store
        .workspace_session(hash_token(&token), label)
        .await
    {
        Ok(ws) => ws,
        Err(StoreError::NotFound) => {
            return page(
                &state,
                StatusCode::UNAUTHORIZED,
                "Your session for this workspace has ended. Open it again from Bytewharf.",
            );
        }
        Err(e) => return ApiError::internal(e).into_response(),
    };
    match (ws.status, ws.host_port) {
        (WorkspaceStatus::Running, Some(port)) => {
            if let Some(rest) = req.uri().path().strip_prefix("/_bytewharf/port/") {
                let (port_str, sub) = match rest.split_once('/') {
                    Some((p, tail)) => (p, format!("/{tail}")),
                    None => (rest, "/".to_string()),
                };
                let Ok(container_port) = port_str.parse::<u16>() else {
                    return page(&state, StatusCode::BAD_REQUEST, "Invalid forwarded port.");
                };
                let Some(&target_port) = ws.port_bindings.get(&container_port) else {
                    return page(
                        &state,
                        StatusCode::NOT_FOUND,
                        &format!("Port {container_port} is not forwarded on this workspace."),
                    );
                };
                let query = req
                    .uri()
                    .query()
                    .map(|q| format!("?{q}"))
                    .unwrap_or_default();
                let new_uri: axum::http::Uri = format!("{sub}{query}")
                    .parse()
                    .unwrap_or_else(|_| "/".parse().unwrap());
                let mut req = req;
                *req.uri_mut() = new_uri;
                return proxy(&state, ws.id, target_port, req).await;
            }
            proxy(&state, ws.id, port as u16, req).await
        }
        _ => page(
            &state,
            StatusCode::SERVICE_UNAVAILABLE,
            &format!(
                "This workspace is {}. Start it from Bytewharf.",
                ws.status.as_str()
            ),
        ),
    }
}

#[derive(Deserialize)]
struct TicketQuery {
    ticket: String,
}

async fn sign_in(state: AppState, label: String, req: Request) -> Response {
    let Ok(Query(q)) = Query::<TicketQuery>::try_from_uri(req.uri()) else {
        return page(&state, StatusCode::BAD_REQUEST, "This link is incomplete.");
    };
    let (session, session_hash) = new_token("");
    match state
        .store
        .exchange_workspace_ticket(
            hash_token(&q.ticket),
            label,
            session_hash,
            now_millis() + SESSION_TTL_MS,
        )
        .await
    {
        Ok(()) => {}
        Err(StoreError::NotFound) => {
            return page(
                &state,
                StatusCode::FORBIDDEN,
                "This link has expired or was already used. Open the workspace again from Bytewharf.",
            );
        }
        Err(e) => return ApiError::internal(e).into_response(),
    }
    let secure = state
        .config
        .workspace_url
        .as_ref()
        .is_some_and(|u| u.scheme == "https");
    let cookie = format!(
        "{}={session}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{}",
        cookie_name(&state),
        SESSION_TTL_MS / 1000,
        if secure { "; Secure" } else { "" }
    );
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, "/".to_string()),
            (header::SET_COOKIE, cookie),
            (header::CACHE_CONTROL, "no-store".into()),
            (header::REFERRER_POLICY, "no-referrer".into()),
        ],
    )
        .into_response()
}

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let listed: Vec<String> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    for name in HOP_BY_HOP
        .iter()
        .copied()
        .chain(listed.iter().map(String::as_str))
    {
        headers.remove(name);
    }
}

/// Bytewharf's cookies stay out of the container.
fn strip_own_cookies(headers: &mut HeaderMap) {
    let kept: Vec<String> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .map(str::trim)
        .filter(|pair| {
            let name = pair.split('=').next().unwrap_or("");
            !pair.is_empty() && !name.contains("bytewharf")
        })
        .map(String::from)
        .collect();
    headers.remove(header::COOKIE);
    if !kept.is_empty()
        && let Ok(v) = HeaderValue::from_str(&kept.join("; "))
    {
        headers.insert(header::COOKIE, v);
    }
}

fn wants_upgrade(headers: &HeaderMap) -> Option<HeaderValue> {
    let connection_upgrade = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    if connection_upgrade {
        headers.get(header::UPGRADE).cloned()
    } else {
        None
    }
}

fn bad_gateway(e: impl std::fmt::Display) -> Response {
    tracing::warn!("workspace proxy: {e}");
    (StatusCode::BAD_GATEWAY, "the workspace did not respond").into_response()
}

/// Forwards a request, including WebSocket upgrades, to code-server on the loopback port.
async fn proxy(state: &AppState, id: i64, port: u16, mut req: Request) -> Response {
    let guard = state.activity.enter(id);
    let upgrade = wants_upgrade(req.headers());
    let client_upgrade = upgrade.as_ref().map(|_| hyper::upgrade::on(&mut req));

    let (mut parts, body) = req.into_parts();
    let path = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".into());
    parts.uri = match path.parse() {
        Ok(u) => u,
        Err(e) => return bad_gateway(e),
    };
    parts.extensions = Default::default();
    strip_hop_by_hop(&mut parts.headers);
    strip_own_cookies(&mut parts.headers);
    parts.headers.remove(header::AUTHORIZATION);
    if let Some(proto) = &upgrade {
        parts
            .headers
            .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        parts.headers.insert(header::UPGRADE, proto.clone());
    }
    let backend_req = Request::from_parts(parts, body);

    let stream = match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
        Ok(s) => s,
        Err(e) => return bad_gateway(e),
    };
    let (mut sender, conn) = match hyper::client::conn::http1::handshake(TokioIo::new(stream)).await
    {
        Ok(x) => x,
        Err(e) => return bad_gateway(e),
    };
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    let mut res = match sender.send_request(backend_req).await {
        Ok(r) => r,
        Err(e) => return bad_gateway(e),
    };

    if res.status() == StatusCode::SWITCHING_PROTOCOLS
        && let Some(client_upgrade) = client_upgrade
    {
        let backend_upgrade = hyper::upgrade::on(&mut res);
        tokio::spawn(async move {
            let _guard = guard;
            let (client, backend) = match tokio::join!(client_upgrade, backend_upgrade) {
                (Ok(c), Ok(b)) => (c, b),
                _ => return,
            };
            let _ = tokio::io::copy_bidirectional(
                &mut TokioIo::new(client),
                &mut TokioIo::new(backend),
            )
            .await;
        });
        let (parts, _) = res.into_parts();
        return Response::from_parts(parts, Body::empty());
    }

    let (mut parts, body) = res.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    drop(guard);
    Response::from_parts(parts, Body::new(body))
}

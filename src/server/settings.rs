//! Organization settings, and the project settings that can override some of them.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::RwLock;

use super::api::{ApiResult, char_len, load_project, require_user};
use super::identity::require_org;
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_branch};
use crate::access::Perm;
use crate::store::{Project, Store, User};

/// The organization's settings. Every field has a default, so a fresh install needs none.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct OrgSettings {
    /// Anyone may create an account (the first account can always be created).
    pub open_signup: bool,
    /// Everyone must turn on two-factor authentication before using the web UI and API.
    pub require_two_factor: bool,
    /// Who may sign in with a Bytewharf password: `everyone`, or only site `admins` (everyone
    /// else then uses a sign-in provider).
    pub password_login: String,
    /// Who may create projects: `everyone`, or those `permitted` by an organization role.
    pub project_creation: String,
    pub allow_public_projects: bool,
    /// How long a browser session lasts.
    pub session_hours: u32,
    /// Project defaults, which projects can override:
    pub default_branch: String,
    pub workspaces_enabled: bool,
    /// Enterprise operations defaults (0 = unlimited).
    pub default_max_repos: u32,
    pub default_max_storage_mb: u64,
    pub default_max_concurrent_runs: u32,
    pub default_max_workspaces: u32,
    pub maintenance_mode: bool,
    /// Pipelines run only on runners a site admin marked isolated, except in the projects of
    /// `trusted_runner_projects`. Turn on before letting people you do not trust run pipelines.
    pub require_isolated_runners: bool,
    /// Ids of projects whose jobs may also run on runners that are not isolated.
    pub trusted_runner_projects: Vec<i64>,
}

impl OrgSettings {
    /// Whether a runner may take a job of `project_id`.
    pub fn runner_may_take(&self, runner_isolated: bool, project_id: i64) -> bool {
        runner_isolated
            || !self.require_isolated_runners
            || self.trusted_runner_projects.contains(&project_id)
    }
}

impl Default for OrgSettings {
    fn default() -> Self {
        Self {
            open_signup: false,
            require_two_factor: false,
            password_login: "everyone".into(),
            project_creation: "everyone".into(),
            allow_public_projects: true,
            session_hours: 14 * 24,
            default_branch: "main".into(),
            workspaces_enabled: true,
            default_max_repos: 0,
            default_max_storage_mb: 0,
            default_max_concurrent_runs: 0,
            default_max_workspaces: 0,
            maintenance_mode: false,
            require_isolated_runners: false,
            trusted_runner_projects: Vec::new(),
        }
    }
}

impl OrgSettings {
    fn validate(&self) -> Result<(), String> {
        if !matches!(self.password_login.as_str(), "everyone" | "admins") {
            return Err("passwordLogin must be \"everyone\" or \"admins\"".into());
        }
        if !matches!(self.project_creation.as_str(), "everyone" | "permitted") {
            return Err("projectCreation must be \"everyone\" or \"permitted\"".into());
        }
        if !(1..=24 * 90).contains(&self.session_hours) {
            return Err("sessionHours must be between 1 and 2160".into());
        }
        if !valid_branch(&self.default_branch) {
            return Err("invalid default branch name".into());
        }
        Ok(())
    }

    pub fn session_ms(&self) -> i64 {
        i64::from(self.session_hours) * 60 * 60 * 1000
    }
}

/// The settings in force, read from the database once and replaced when an admin changes them.
#[derive(Clone)]
pub struct SettingsCache {
    current: Arc<RwLock<Option<OrgSettings>>>,
    store: Store,
    /// The server's configured default for `open_signup`.
    open_signup: bool,
}

impl SettingsCache {
    pub fn new(store: Store, open_signup: bool) -> Self {
        Self {
            current: Default::default(),
            store,
            open_signup,
        }
    }

    pub async fn get(&self) -> OrgSettings {
        if let Some(s) = self.current.read().await.as_ref() {
            return s.clone();
        }
        let loaded = self.load().await.unwrap_or_else(|e| {
            tracing::error!("could not read settings: {e}");
            OrgSettings::default()
        });
        *self.current.write().await = Some(loaded.clone());
        loaded
    }

    async fn set(&self, s: OrgSettings) {
        *self.current.write().await = Some(s);
    }

    pub async fn invalidate(&self) {
        *self.current.write().await = None;
    }

    pub async fn save(&self, next: OrgSettings) -> Result<OrgSettings, crate::store::StoreError> {
        let map = serde_json::to_value(&next).unwrap_or_default();
        let values = map
            .as_object()
            .map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        self.store.set_settings(values).await?;
        self.set(next.clone()).await;
        Ok(next)
    }

    /// Reads the stored settings over the defaults.
    async fn load(&self) -> anyhow::Result<OrgSettings> {
        let mut merged = serde_json::to_value(OrgSettings {
            open_signup: self.open_signup,
            ..Default::default()
        })?;
        for (k, v) in self.store.settings().await? {
            if merged.get(&k).is_some() {
                merged[k] = v;
            }
        }
        Ok(serde_json::from_value(merged).unwrap_or_default())
    }
}

/// Settings a project can override.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspaces_enabled: Option<bool>,
    /// Only makes things stricter: a project cannot turn off an organization-wide requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_two_factor: Option<bool>,
}

/// What applies to a project (or to the organization alone when `project` is None).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Effective {
    pub default_branch: String,
    pub workspaces_enabled: bool,
    pub require_two_factor: bool,
    pub project_creation: String,
    pub allow_public_projects: bool,
}

async fn overrides(state: &AppState, project_id: i64) -> ApiResult<ProjectOverrides> {
    let stored = state.store.project_settings(project_id).await?;
    let mut map = serde_json::Map::new();
    for (k, v) in stored {
        map.insert(k, v);
    }
    Ok(serde_json::from_value(Value::Object(map)).unwrap_or_default())
}

pub async fn effective(state: &AppState, project: Option<&Project>) -> ApiResult<Effective> {
    let org = state.settings.get().await;
    let o = match project {
        Some(p) => overrides(state, p.id).await?,
        None => ProjectOverrides::default(),
    };
    Ok(Effective {
        default_branch: o.default_branch.unwrap_or(org.default_branch),
        workspaces_enabled: o.workspaces_enabled.unwrap_or(org.workspaces_enabled),
        require_two_factor: org.require_two_factor || o.require_two_factor == Some(true),
        project_creation: org.project_creation,
        allow_public_projects: org.allow_public_projects,
    })
}

/// Whether a user lacks the two-factor authentication a project requires.
pub async fn project_two_factor_missing(
    state: &AppState,
    user: &User,
    project: &Project,
) -> ApiResult<bool> {
    if user.two_factor {
        return Ok(false);
    }
    Ok(effective(state, Some(project)).await?.require_two_factor)
}

pub async fn check_project_two_factor(
    state: &AppState,
    user: &CurrentUser,
    project: &Project,
) -> ApiResult<()> {
    if let Some(u) = &user.0
        && project_two_factor_missing(state, u, project).await?
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "this project requires two-factor authentication; turn it on in your settings",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Handlers

pub async fn get_org(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<OrgSettings>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    Ok(Json(state.settings.get().await))
}

/// Changes some organization settings; fields left out keep their values.
pub async fn update_org(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<serde_json::Map<String, Value>>,
) -> ApiResult<Json<OrgSettings>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let current = state.settings.get().await;
    let mut merged = serde_json::to_value(&current).map_err(ApiError::internal)?;
    for (k, v) in &input {
        if merged.get(k).is_none() {
            return Err(ApiError::bad_request(format!("unknown setting {k:?}")));
        }
        merged[k] = v.clone();
    }
    let next: OrgSettings = serde_json::from_value(merged)
        .map_err(|e| ApiError::bad_request(format!("invalid settings: {e}")))?;
    next.validate().map_err(ApiError::bad_request)?;
    let me = require_user(&user)?;
    if next.password_login == "admins" && !me.is_admin {
        return Err(ApiError::bad_request(
            "only a site admin can limit password sign-in to site admins",
        ));
    }
    // Which code may run on which machines is a site admin's decision, like runners themselves.
    if !me.is_admin
        && (next.require_isolated_runners != current.require_isolated_runners
            || next.trusted_runner_projects != current.trusted_runner_projects)
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only site admins can change where pipelines may run",
        ));
    }
    let values: Vec<(String, Value)> = input
        .keys()
        .map(|k| (k.clone(), serde_json::to_value(&next).unwrap()[k].clone()))
        .collect();
    state.store.set_settings(values).await?;
    state.settings.set(next.clone()).await;
    Ok(Json(next))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectSettingsView {
    overrides: ProjectOverrides,
    effective: Effective,
}

pub async fn get_project(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(slug): Path<String>,
) -> ApiResult<Json<ProjectSettingsView>> {
    let (project, _) = load_project(&state, &user, &slug, Perm::Read).await?;
    Ok(Json(ProjectSettingsView {
        overrides: overrides(&state, project.id).await?,
        effective: effective(&state, Some(&project)).await?,
    }))
}

/// Sets a project's overrides; null goes back to the organization's setting.
pub async fn update_project(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(slug): Path<String>,
    JsonBody(input): JsonBody<serde_json::Map<String, Value>>,
) -> ApiResult<Json<ProjectSettingsView>> {
    let (project, _) = load_project(&state, &user, &slug, Perm::ProjectManage).await?;
    // Check the whole result parses, so bad values are refused before anything is stored.
    let mut all =
        serde_json::to_value(overrides(&state, project.id).await?).map_err(ApiError::internal)?;
    for (k, v) in &input {
        all[k] = v.clone();
    }
    if let Value::Object(m) = &mut all {
        m.retain(|_, v| !v.is_null());
    }
    let checked: ProjectOverrides = serde_json::from_value(all)
        .map_err(|e| ApiError::bad_request(format!("invalid settings: {e}")))?;
    if let Some(b) = &checked.default_branch
        && !valid_branch(b)
    {
        return Err(ApiError::bad_request("invalid default branch name"));
    }
    state
        .store
        .set_project_settings(project.id, input.into_iter().collect())
        .await?;
    get_project(State(state), Extension(user), Path(slug)).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProjectEdit {
    name: Option<String>,
    description: Option<String>,
    is_public: Option<bool>,
}

/// Renames a project, changes its description or its visibility.
pub async fn edit_project(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(slug): Path<String>,
    JsonBody(input): JsonBody<ProjectEdit>,
) -> ApiResult<Json<Project>> {
    let (project, _) = load_project(&state, &user, &slug, Perm::ProjectManage).await?;
    let name = input.name.map(|n| n.trim().to_string());
    if name
        .as_ref()
        .is_some_and(|n| n.is_empty() || char_len(n) > 100)
        || input
            .description
            .as_ref()
            .is_some_and(|d| char_len(d) > 1000)
    {
        return Err(ApiError::bad_request(
            "name or description is too long or empty",
        ));
    }
    if input.is_public == Some(true)
        && !project.is_public
        && !state.settings.get().await.allow_public_projects
    {
        return Err(ApiError::bad_request(
            "public projects are turned off for this organization",
        ));
    }
    Ok(Json(
        state
            .store
            .update_project(project.id, name, input.description, input.is_public)
            .await?,
    ))
}

/// The settings the sign-in page needs before anyone has signed in.
pub fn public_view(s: &OrgSettings) -> Value {
    json!({ "passwordLogin": s.password_login })
}

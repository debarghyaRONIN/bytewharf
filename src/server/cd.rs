//! Continuous delivery: environment groups, environments, environment-scoped configuration &
//! encrypted secrets, deployment freeze windows, deployment templates, deployment approvals,
//! multi-environment deployment pipelines, history/tracking, manual rollback, and notifications.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};

use super::api::{ApiResult, char_len, load_project, require_user};
use super::identity::require_org;
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_slug};
use crate::access::Perm;
use crate::pipeline;
use crate::store::{
    Deployment, DeploymentApproval, DeploymentPipeline, DeploymentTemplate, EncryptedEnvSecret,
    Environment, EnvironmentGroup, EnvironmentSecretMeta, FreezeWindow, NewDeployment,
    NewDeploymentTemplate, NewEnvironment, NewFreezeWindow, PipelineStage, ProtectionRules, Repo,
    Run, RunJob, StoreError, now_millis,
};

fn valid_tier(t: &str) -> bool {
    matches!(t, "development" | "staging" | "production" | "other")
}

fn valid_strategy(s: &str) -> bool {
    matches!(s, "basic" | "rolling" | "multi_env")
}

fn env_secret_context(env_id: i64, name: &str) -> String {
    format!("env-secret:{env_id}:{name}")
}

fn validate_variables(vars: &BTreeMap<String, String>) -> ApiResult<()> {
    if vars.len() > 64 {
        return Err(ApiError::bad_request("at most 64 environment variables"));
    }
    for (k, v) in vars {
        if !pipeline::valid_env_name(k) {
            return Err(ApiError::bad_request(format!(
                "invalid environment variable name {k:?}"
            )));
        }
        if v.len() > 32 * 1024 {
            return Err(ApiError::bad_request(format!(
                "environment variable {k:?} is too large"
            )));
        }
    }
    Ok(())
}

fn validate_protection(p: &ProtectionRules) -> ApiResult<()> {
    if p.min_approvals > 20 {
        return Err(ApiError::bad_request("minApprovals must be 0-20"));
    }
    if p.required_approvers.len() > 32 {
        return Err(ApiError::bad_request("at most 32 required approvers"));
    }
    if p.allowed_branches.len() > 32 {
        return Err(ApiError::bad_request("at most 32 allowed branch patterns"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Notifications helper

async fn notify_deployment(state: &AppState, d: &Deployment, action: &str, recipients: Vec<i64>) {
    super::events::emit_deployment(state, d, action);
    if recipients.is_empty() {
        return;
    }
    let project_slug = state
        .store
        .project_by_id(d.project_id)
        .await
        .map(|p| p.slug)
        .unwrap_or_default();
    let link = format!("/{project_slug}?tab=deployments&deployment={}", d.number);
    let title = format!(
        "Deployment #{} to {} ({}): {}",
        d.number,
        d.environment_slug,
        d.release_ref,
        action.replace('_', " ")
    );
    let body = if d.summary.is_empty() {
        format!("Status: {}", d.status)
    } else {
        d.summary.clone()
    };
    if let Err(e) = state
        .store
        .notify(recipients, "deployment", title, body, link)
        .await
    {
        tracing::error!("deployment notification failed: {e}");
    }
}

async fn resolve_approver_ids(state: &AppState, rules: &ProtectionRules) -> Vec<i64> {
    let mut ids = Vec::new();
    for u in &rules.required_approvers {
        if let Ok(user) = state.store.user_by_username(u.to_string()).await {
            ids.push(user.id);
        }
    }
    ids
}

// ---------------------------------------------------------------------------------------------
// Environment groups

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GroupInput {
    pub slug: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
}

pub async fn list_groups(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<EnvironmentGroup>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(state.store.list_environment_groups(project.id).await?))
}

pub async fn create_group(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<GroupInput>,
) -> ApiResult<(StatusCode, Json<EnvironmentGroup>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    let slug = input
        .slug
        .unwrap_or_else(|| input.name.trim().to_ascii_lowercase().replace(' ', "-"));
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request("invalid group slug"));
    }
    let name = input.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    let grp = state
        .store
        .create_environment_group(project.id, slug, name, input.description.trim().to_string())
        .await?;
    Ok((StatusCode::CREATED, Json(grp)))
}

pub async fn update_group(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<GroupInput>,
) -> ApiResult<Json<EnvironmentGroup>> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    let name = input.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    let grp = state
        .store
        .update_environment_group(id, project.id, name, input.description.trim().to_string())
        .await?;
    Ok(Json(grp))
}

pub async fn delete_group(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    state.store.delete_environment_group(id, project.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Environments & environment secrets

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentView {
    #[serde(flatten)]
    pub env: Environment,
    pub secret_names: Vec<EnvironmentSecretMeta>,
    pub active_freeze: Option<FreezeWindow>,
    pub latest_deployment: Option<Deployment>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvironmentInput {
    #[serde(default)]
    pub slug: Option<String>,
    pub name: String,
    #[serde(default = "default_tier")]
    pub tier: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub group_id: Option<i64>,
    #[serde(default)]
    pub protection_rules: ProtectionRules,
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
}

fn default_tier() -> String {
    "other".into()
}

async fn env_view(state: &AppState, env: Environment) -> ApiResult<EnvironmentView> {
    let secret_names = state.store.list_env_secrets(env.id).await?;
    let active_freeze = find_active_freeze(state, env.project_id, &env.slug).await?;
    let mut deps = state
        .store
        .list_deployments(env.project_id, Some(env.id))
        .await?;
    let latest_deployment = deps.drain(..).next();
    Ok(EnvironmentView {
        env,
        secret_names,
        active_freeze,
        latest_deployment,
    })
}

pub async fn list_environments(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<EnvironmentView>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let envs = state.store.list_environments(project.id).await?;
    let mut out = Vec::with_capacity(envs.len());
    for e in envs {
        out.push(env_view(&state, e).await?);
    }
    Ok(Json(out))
}

pub async fn get_environment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<EnvironmentView>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let env = state.store.get_environment(project.id, id).await?;
    Ok(Json(env_view(&state, env).await?))
}

pub async fn create_environment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<EnvironmentInput>,
) -> ApiResult<(StatusCode, Json<EnvironmentView>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    let slug = input
        .slug
        .unwrap_or_else(|| input.name.trim().to_ascii_lowercase().replace(' ', "-"));
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request("invalid environment slug"));
    }
    let name = input.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    if !valid_tier(&input.tier) {
        return Err(ApiError::bad_request(
            "tier must be development, staging, production, or other",
        ));
    }
    validate_protection(&input.protection_rules)?;
    validate_variables(&input.variables)?;
    let env = state
        .store
        .create_environment(NewEnvironment {
            project_id: project.id,
            group_id: input.group_id,
            slug,
            name,
            tier: input.tier,
            url: input.url.trim().to_string(),
            description: input.description.trim().to_string(),
            protection_rules: input.protection_rules,
            variables: input.variables,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(env_view(&state, env).await?)))
}

pub async fn update_environment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<EnvironmentInput>,
) -> ApiResult<Json<EnvironmentView>> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    let existing = state.store.get_environment(project.id, id).await?;
    let name = input.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    if !valid_tier(&input.tier) {
        return Err(ApiError::bad_request(
            "tier must be development, staging, production, or other",
        ));
    }
    validate_protection(&input.protection_rules)?;
    validate_variables(&input.variables)?;
    let updated = state
        .store
        .update_environment(
            id,
            NewEnvironment {
                project_id: project.id,
                group_id: input.group_id,
                slug: existing.slug,
                name,
                tier: input.tier,
                url: input.url.trim().to_string(),
                description: input.description.trim().to_string(),
                protection_rules: input.protection_rules,
                variables: input.variables,
            },
        )
        .await?;
    Ok(Json(env_view(&state, updated).await?))
}

pub async fn delete_environment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    state.store.delete_environment(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvSecretInput {
    pub value: String,
}

pub async fn set_env_secret(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, env_id, name)): Path<(String, i64, String)>,
    JsonBody(input): JsonBody<EnvSecretInput>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::SecretsManage).await?;
    let env = state.store.get_environment(project.id, env_id).await?;
    if !pipeline::valid_env_name(&name) {
        return Err(ApiError::bad_request("invalid secret name"));
    }
    if input.value.len() > 64 * 1024 {
        return Err(ApiError::bad_request("secret value too large"));
    }
    let ctx = env_secret_context(env.id, &name);
    let ciphertext = state.secrets.seal(input.value.as_bytes(), &ctx);
    state
        .store
        .set_env_secret(
            env.id,
            EncryptedEnvSecret {
                name,
                nonce: Vec::new(),
                ciphertext,
            },
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_env_secret(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, env_id, name)): Path<(String, i64, String)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::SecretsManage).await?;
    let env = state.store.get_environment(project.id, env_id).await?;
    state.store.delete_env_secret(env.id, name).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Deployment freeze windows

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FreezeInput {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_pattern")]
    pub environment_pattern: String,
    pub starts_at: i64,
    pub ends_at: i64,
    #[serde(default = "yes")]
    pub active: bool,
}

fn default_pattern() -> String {
    "*".into()
}
fn yes() -> bool {
    true
}

fn check_freeze_input(input: &FreezeInput) -> ApiResult<()> {
    if input.name.trim().is_empty() || char_len(&input.name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    if input.environment_pattern.trim().is_empty() || input.environment_pattern.len() > 100 {
        return Err(ApiError::bad_request("invalid environment pattern"));
    }
    if input.ends_at <= input.starts_at {
        return Err(ApiError::bad_request("endsAt must be after startsAt"));
    }
    Ok(())
}

pub async fn find_active_freeze(
    state: &AppState,
    project_id: i64,
    env_slug: &str,
) -> ApiResult<Option<FreezeWindow>> {
    let now = now_millis();
    let windows = state.store.list_freeze_windows(Some(project_id)).await?;
    Ok(windows.into_iter().find(|w| {
        w.active
            && now >= w.starts_at
            && now <= w.ends_at
            && pipeline::glob_match(&w.environment_pattern, env_slug)
    }))
}

pub async fn list_org_freezes(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<FreezeWindow>>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    Ok(Json(state.store.list_freeze_windows(None).await?))
}

pub async fn create_org_freeze(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<FreezeInput>,
) -> ApiResult<(StatusCode, Json<FreezeWindow>)> {
    let actor = require_org(&state, &user, Perm::OrgSettingsManage).await?;
    check_freeze_input(&input)?;
    let w = state
        .store
        .create_freeze_window(NewFreezeWindow {
            project_id: None,
            name: input.name.trim().to_string(),
            description: input.description.trim().to_string(),
            environment_pattern: input.environment_pattern.trim().to_string(),
            starts_at: input.starts_at,
            ends_at: input.ends_at,
            active: input.active,
            created_by: Some(actor.id),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(w)))
}

pub async fn update_org_freeze(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    JsonBody(input): JsonBody<FreezeInput>,
) -> ApiResult<Json<FreezeWindow>> {
    let actor = require_org(&state, &user, Perm::OrgSettingsManage).await?;
    check_freeze_input(&input)?;
    let w = state
        .store
        .update_freeze_window(
            id,
            None,
            NewFreezeWindow {
                project_id: None,
                name: input.name.trim().to_string(),
                description: input.description.trim().to_string(),
                environment_pattern: input.environment_pattern.trim().to_string(),
                starts_at: input.starts_at,
                ends_at: input.ends_at,
                active: input.active,
                created_by: Some(actor.id),
            },
        )
        .await?;
    Ok(Json(w))
}

pub async fn delete_org_freeze(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    state.store.delete_freeze_window(id, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_project_freezes(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<FreezeWindow>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(
        state.store.list_freeze_windows(Some(project.id)).await?,
    ))
}

pub async fn create_project_freeze(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<FreezeInput>,
) -> ApiResult<(StatusCode, Json<FreezeWindow>)> {
    let actor = require_user(&user)?.clone();
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    check_freeze_input(&input)?;
    let w = state
        .store
        .create_freeze_window(NewFreezeWindow {
            project_id: Some(project.id),
            name: input.name.trim().to_string(),
            description: input.description.trim().to_string(),
            environment_pattern: input.environment_pattern.trim().to_string(),
            starts_at: input.starts_at,
            ends_at: input.ends_at,
            active: input.active,
            created_by: Some(actor.id),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(w)))
}

pub async fn update_project_freeze(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<FreezeInput>,
) -> ApiResult<Json<FreezeWindow>> {
    let actor = require_user(&user)?.clone();
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    check_freeze_input(&input)?;
    let w = state
        .store
        .update_freeze_window(
            id,
            Some(project.id),
            NewFreezeWindow {
                project_id: Some(project.id),
                name: input.name.trim().to_string(),
                description: input.description.trim().to_string(),
                environment_pattern: input.environment_pattern.trim().to_string(),
                starts_at: input.starts_at,
                ends_at: input.ends_at,
                active: input.active,
                created_by: Some(actor.id),
            },
        )
        .await?;
    Ok(Json(w))
}

pub async fn delete_project_freeze(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    state
        .store
        .delete_freeze_window(id, Some(project.id))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Deployment templates

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemplateInput {
    pub slug: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_strategy")]
    pub strategy: String,
    #[serde(default)]
    pub steps_script: String,
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
    #[serde(default)]
    pub min_approvals: u32,
}

fn default_strategy() -> String {
    "basic".into()
}

fn validate_template(input: &TemplateInput) -> ApiResult<()> {
    if input.name.trim().is_empty() || char_len(&input.name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    if !valid_strategy(&input.strategy) {
        return Err(ApiError::bad_request(
            "strategy must be basic, rolling, or multi_env",
        ));
    }
    if input.min_approvals > 20 {
        return Err(ApiError::bad_request("minApprovals must be 0-20"));
    }
    validate_variables(&input.variables)?;
    Ok(())
}

pub async fn list_org_templates(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<DeploymentTemplate>>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    Ok(Json(state.store.list_deployment_templates(None).await?))
}

pub async fn create_org_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<TemplateInput>,
) -> ApiResult<(StatusCode, Json<DeploymentTemplate>)> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    validate_template(&input)?;
    let slug = input
        .slug
        .unwrap_or_else(|| input.name.trim().to_ascii_lowercase().replace(' ', "-"));
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request("invalid template slug"));
    }
    let tpl = state
        .store
        .create_deployment_template(NewDeploymentTemplate {
            project_id: None,
            slug,
            name: input.name.trim().to_string(),
            description: input.description.trim().to_string(),
            strategy: input.strategy,
            steps_script: input.steps_script,
            variables: input.variables,
            min_approvals: input.min_approvals,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(tpl)))
}

pub async fn update_org_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    JsonBody(input): JsonBody<TemplateInput>,
) -> ApiResult<Json<DeploymentTemplate>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    validate_template(&input)?;
    let tpl = state
        .store
        .update_deployment_template(
            id,
            None,
            NewDeploymentTemplate {
                project_id: None,
                slug: String::new(),
                name: input.name.trim().to_string(),
                description: input.description.trim().to_string(),
                strategy: input.strategy,
                steps_script: input.steps_script,
                variables: input.variables,
                min_approvals: input.min_approvals,
            },
        )
        .await?;
    Ok(Json(tpl))
}

pub async fn delete_org_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    state.store.delete_deployment_template(id, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_project_templates(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<DeploymentTemplate>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .list_deployment_templates(Some(project.id))
            .await?,
    ))
}

pub async fn create_project_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<TemplateInput>,
) -> ApiResult<(StatusCode, Json<DeploymentTemplate>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    validate_template(&input)?;
    let slug = input
        .slug
        .unwrap_or_else(|| input.name.trim().to_ascii_lowercase().replace(' ', "-"));
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request("invalid template slug"));
    }
    let tpl = state
        .store
        .create_deployment_template(NewDeploymentTemplate {
            project_id: Some(project.id),
            slug,
            name: input.name.trim().to_string(),
            description: input.description.trim().to_string(),
            strategy: input.strategy,
            steps_script: input.steps_script,
            variables: input.variables,
            min_approvals: input.min_approvals,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(tpl)))
}

pub async fn update_project_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<TemplateInput>,
) -> ApiResult<Json<DeploymentTemplate>> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    validate_template(&input)?;
    let tpl = state
        .store
        .update_deployment_template(
            id,
            Some(project.id),
            NewDeploymentTemplate {
                project_id: Some(project.id),
                slug: String::new(),
                name: input.name.trim().to_string(),
                description: input.description.trim().to_string(),
                strategy: input.strategy,
                steps_script: input.steps_script,
                variables: input.variables,
                min_approvals: input.min_approvals,
            },
        )
        .await?;
    Ok(Json(tpl))
}

pub async fn delete_project_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    state
        .store
        .delete_deployment_template(id, Some(project.id))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Multi-environment deployment pipelines

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PipelineInput {
    pub slug: Option<String>,
    pub name: String,
    #[serde(default)]
    pub repo_id: Option<i64>,
    #[serde(default)]
    pub description: String,
    pub stages: Vec<PipelineStage>,
}

pub async fn list_cd_pipelines(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<DeploymentPipeline>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(
        state.store.list_deployment_pipelines(project.id).await?,
    ))
}

pub async fn create_cd_pipeline(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<PipelineInput>,
) -> ApiResult<(StatusCode, Json<DeploymentPipeline>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    let slug = input
        .slug
        .unwrap_or_else(|| input.name.trim().to_ascii_lowercase().replace(' ', "-"));
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request("invalid pipeline slug"));
    }
    let name = input.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    if input.stages.is_empty() || input.stages.len() > 20 {
        return Err(ApiError::bad_request("stages must have 1-20 entries"));
    }
    for st in &input.stages {
        state
            .store
            .get_environment_by_slug(project.id, &st.environment_slug)
            .await
            .map_err(|_| {
                ApiError::bad_request(format!("unknown environment {:?}", st.environment_slug))
            })?;
    }
    let pipe = state
        .store
        .create_deployment_pipeline(
            project.id,
            slug,
            name,
            input.repo_id,
            input.description.trim().to_string(),
            input.stages,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(pipe)))
}

pub async fn delete_cd_pipeline(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    state
        .store
        .delete_deployment_pipeline(project.id, id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TriggerCdPipelineInput {
    #[serde(default)]
    pub release_ref: String,
    #[serde(default)]
    pub commit_sha: String,
    #[serde(default)]
    pub summary: String,
}

pub async fn trigger_cd_pipeline(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<TriggerCdPipelineInput>,
) -> ApiResult<(StatusCode, Json<DeploymentView>)> {
    let actor = require_user(&user)?.clone();
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let pipe = state.store.get_deployment_pipeline(project.id, id).await?;
    let first = pipe
        .stages
        .first()
        .ok_or_else(|| ApiError::bad_request("pipeline has no stages"))?;
    let dep = start_deployment_for_env(
        &state,
        project.id,
        first.environment_slug.clone(),
        pipe.repo_id,
        first.template_id,
        Some(pipe.id),
        0,
        if input.release_ref.is_empty() {
            "main".into()
        } else {
            input.release_ref
        },
        input.commit_sha,
        "multi_env".into(),
        input.summary,
        BTreeMap::new(),
        None,
        Some(actor.id),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(deployment_view(&state, dep).await?),
    ))
}

// ---------------------------------------------------------------------------------------------
// Deployments, approvals, promotions & manual rollbacks

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentView {
    #[serde(flatten)]
    pub deployment: Deployment,
    pub required_approvals: u32,
    pub approvals: Vec<DeploymentApproval>,
}

async fn deployment_view(state: &AppState, d: Deployment) -> ApiResult<DeploymentView> {
    let env = state
        .store
        .get_environment(d.project_id, d.environment_id)
        .await?;
    let tpl_min = match d.template_id {
        Some(tid) => state
            .store
            .get_deployment_template(tid)
            .await
            .map(|t| t.min_approvals)
            .unwrap_or(0),
        None => 0,
    };
    let required_approvals = env.protection_rules.min_approvals.max(tpl_min);
    let approvals = state.store.deployment_approvals(d.id).await?;
    Ok(DeploymentView {
        deployment: d,
        required_approvals,
        approvals,
    })
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentQuery {
    pub environment: Option<String>,
}

pub async fn list_deployments(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    Query(q): Query<DeploymentQuery>,
) -> ApiResult<Json<Vec<DeploymentView>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let env_id = match q.environment.as_deref().filter(|s| !s.is_empty()) {
        Some(slug) => Some(
            state
                .store
                .get_environment_by_slug(project.id, slug)
                .await?
                .id,
        ),
        None => None,
    };
    let list = state.store.list_deployments(project.id, env_id).await?;
    let mut out = Vec::with_capacity(list.len());
    for d in list {
        out.push(deployment_view(&state, d).await?);
    }
    Ok(Json(out))
}

pub async fn get_deployment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<DeploymentView>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let d = state.store.get_deployment(project.id, id).await?;
    Ok(Json(deployment_view(&state, d).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateDeploymentInput {
    pub environment: String,
    #[serde(default)]
    pub repo_id: Option<i64>,
    #[serde(default)]
    pub template_id: Option<i64>,
    #[serde(default)]
    pub release_ref: String,
    #[serde(default)]
    pub commit_sha: String,
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
}

#[allow(clippy::too_many_arguments)]
async fn start_deployment_for_env(
    state: &AppState,
    project_id: i64,
    environment_slug: String,
    repo_id: Option<i64>,
    template_id: Option<i64>,
    pipeline_id: Option<i64>,
    stage_index: i64,
    release_ref: String,
    commit_sha: String,
    strategy: String,
    summary: String,
    extra_vars: BTreeMap<String, String>,
    rolled_back_from_id: Option<i64>,
    triggered_by: Option<i64>,
) -> ApiResult<Deployment> {
    let env = state
        .store
        .get_environment_by_slug(project_id, &environment_slug)
        .await
        .map_err(|_| {
            ApiError::bad_request(format!("environment {environment_slug:?} not found"))
        })?;
    if !env.protection_rules.allowed_branches.is_empty()
        && !release_ref.is_empty()
        && !env
            .protection_rules
            .allowed_branches
            .iter()
            .any(|pat| pipeline::glob_match(pat, &release_ref))
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            format!(
                "ref {release_ref:?} is not allowed to deploy to environment {:?}",
                env.slug
            ),
        ));
    }
    if let Some(freeze) = find_active_freeze(state, project_id, &env.slug).await? {
        return Err(ApiError::new(
            StatusCode::LOCKED,
            format!(
                "deployment to {:?} blocked by freeze window {:?}",
                env.slug, freeze.name
            ),
        ));
    }

    let tpl = match template_id {
        Some(tid) => {
            let t = state.store.get_deployment_template(tid).await?;
            if t.project_id.is_some() && t.project_id != Some(project_id) {
                return Err(ApiError::new(StatusCode::NOT_FOUND, "template not found"));
            }
            Some(t)
        }
        None => None,
    };

    let mut vars = tpl
        .as_ref()
        .map(|t| t.variables.clone())
        .unwrap_or_default();
    vars.extend(env.variables.clone());
    vars.extend(extra_vars);

    let min_approvals = env
        .protection_rules
        .min_approvals
        .max(tpl.as_ref().map_or(0, |t| t.min_approvals));
    let status = if min_approvals > 0 {
        "pending_approval"
    } else {
        "in_progress"
    };

    let d = state
        .store
        .create_deployment(NewDeployment {
            project_id,
            repo_id,
            environment_id: env.id,
            template_id,
            pipeline_id,
            stage_index,
            run_id: None,
            job_id: None,
            release_ref,
            commit_sha,
            strategy: tpl.as_ref().map_or(strategy, |t| t.strategy.clone()),
            status: status.into(),
            summary,
            variables: vars,
            rolled_back_from_id,
            triggered_by,
        })
        .await?;

    let recipients = if status == "pending_approval" {
        resolve_approver_ids(state, &env.protection_rules).await
    } else {
        triggered_by.into_iter().collect()
    };
    let action = if rolled_back_from_id.is_some() {
        "rollback_initiated"
    } else if status == "pending_approval" {
        "approval_required"
    } else {
        "started"
    };
    notify_deployment(state, &d, action, recipients).await;
    Ok(d)
}

pub async fn create_deployment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<CreateDeploymentInput>,
) -> ApiResult<(StatusCode, Json<DeploymentView>)> {
    let actor = require_user(&user)?.clone();
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    validate_variables(&input.variables)?;
    let strategy = input.strategy.unwrap_or_else(|| "basic".into());
    if !valid_strategy(&strategy) {
        return Err(ApiError::bad_request(
            "strategy must be basic, rolling, or multi_env",
        ));
    }
    let d = start_deployment_for_env(
        &state,
        project.id,
        input.environment,
        input.repo_id,
        input.template_id,
        None,
        0,
        if input.release_ref.is_empty() {
            "main".into()
        } else {
            input.release_ref
        },
        input.commit_sha,
        strategy,
        input.summary,
        input.variables,
        None,
        Some(actor.id),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(deployment_view(&state, d).await?)))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ApprovalCommentInput {
    #[serde(default)]
    pub comment: String,
}

pub async fn approve_deployment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<ApprovalCommentInput>,
) -> ApiResult<Json<DeploymentView>> {
    let approver = require_user(&user)?.clone();
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesApprove).await?;
    let mut dep = state.store.get_deployment(project.id, id).await?;
    if dep.status != "pending_approval" {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "deployment is not waiting for approval",
        ));
    }
    let env = state
        .store
        .get_environment(project.id, dep.environment_id)
        .await?;
    if !env.protection_rules.required_approvers.is_empty()
        && !env
            .protection_rules
            .required_approvers
            .iter()
            .any(|u| u.eq_ignore_ascii_case(&approver.username))
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "you are not listed as a required approver for this environment",
        ));
    }
    if let Some(freeze) = find_active_freeze(&state, project.id, &env.slug).await? {
        return Err(ApiError::new(
            StatusCode::LOCKED,
            format!(
                "deployment to {:?} blocked by freeze window {:?}",
                env.slug, freeze.name
            ),
        ));
    }
    let approvals = state
        .store
        .record_deployment_approval(
            dep.id,
            approver.id,
            approver.username,
            "approved".into(),
            input.comment.trim().to_string(),
        )
        .await?;
    let approved_count = approvals
        .iter()
        .filter(|a| a.decision == "approved")
        .count() as u32;
    let tpl_min = match dep.template_id {
        Some(tid) => state
            .store
            .get_deployment_template(tid)
            .await
            .map(|t| t.min_approvals)
            .unwrap_or(0),
        None => 0,
    };
    let required = env.protection_rules.min_approvals.max(tpl_min).max(1);
    if approved_count >= required {
        dep = state
            .store
            .update_deployment_status(dep.id, "in_progress", None)
            .await?;
        release_held_job(&state, &dep, true).await;
        let recips: Vec<i64> = dep.triggered_by.into_iter().collect();
        notify_deployment(&state, &dep, "approved", recips).await;
    }
    Ok(Json(deployment_view(&state, dep).await?))
}

pub async fn reject_deployment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<ApprovalCommentInput>,
) -> ApiResult<Json<DeploymentView>> {
    let approver = require_user(&user)?.clone();
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesApprove).await?;
    let dep = state.store.get_deployment(project.id, id).await?;
    if dep.status != "pending_approval" {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "deployment is not waiting for approval",
        ));
    }
    let _ = state
        .store
        .record_deployment_approval(
            dep.id,
            approver.id,
            approver.username,
            "rejected".into(),
            input.comment.trim().to_string(),
        )
        .await?;
    let cancelled = state
        .store
        .update_deployment_status(
            dep.id,
            "cancelled",
            if input.comment.trim().is_empty() {
                None
            } else {
                Some(input.comment.trim().to_string())
            },
        )
        .await?;
    release_held_job(&state, &cancelled, false).await;
    let recips: Vec<i64> = cancelled.triggered_by.into_iter().collect();
    notify_deployment(&state, &cancelled, "rejected", recips).await;
    Ok(Json(deployment_view(&state, cancelled).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompleteDeploymentInput {
    pub status: String,
    #[serde(default)]
    pub summary: Option<String>,
}

async fn maybe_auto_promote(
    state: &AppState,
    d: &Deployment,
    actor_id: Option<i64>,
) -> ApiResult<()> {
    let Some(pipe_id) = d.pipeline_id else {
        return Ok(());
    };
    let pipe = state
        .store
        .get_deployment_pipeline(d.project_id, pipe_id)
        .await?;
    let next_idx = usize::try_from(d.stage_index + 1).ok();
    let Some(next) = next_idx.and_then(|i| pipe.stages.get(i)) else {
        return Ok(());
    };
    if !next.auto_promote {
        return Ok(());
    }
    let _ = start_deployment_for_env(
        state,
        d.project_id,
        next.environment_slug.clone(),
        d.repo_id,
        next.template_id,
        Some(pipe.id),
        d.stage_index + 1,
        d.release_ref.clone(),
        d.commit_sha.clone(),
        "multi_env".into(),
        format!("Auto-promoted from deployment #{}", d.number),
        BTreeMap::new(),
        None,
        actor_id,
    )
    .await?;
    Ok(())
}

pub async fn complete_deployment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<CompleteDeploymentInput>,
) -> ApiResult<Json<DeploymentView>> {
    let actor = require_user(&user)?.clone();
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let dep = state.store.get_deployment(project.id, id).await?;
    if !matches!(dep.status.as_str(), "in_progress" | "queued") {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "only active deployments can be completed",
        ));
    }
    if !matches!(input.status.as_str(), "succeeded" | "failed" | "cancelled") {
        return Err(ApiError::bad_request(
            "status must be succeeded, failed, or cancelled",
        ));
    }
    let updated = state
        .store
        .update_deployment_status(dep.id, &input.status, input.summary)
        .await?;
    let recips: Vec<i64> = updated.triggered_by.into_iter().collect();
    notify_deployment(&state, &updated, &input.status, recips).await;
    if input.status == "succeeded" {
        let _ = maybe_auto_promote(&state, &updated, Some(actor.id)).await;
    }
    Ok(Json(deployment_view(&state, updated).await?))
}

pub async fn promote_deployment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<(StatusCode, Json<DeploymentView>)> {
    let actor = require_user(&user)?.clone();
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let dep = state.store.get_deployment(project.id, id).await?;
    if dep.status != "succeeded" {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "only a succeeded deployment can be promoted",
        ));
    }
    let pipe_id = dep
        .pipeline_id
        .ok_or_else(|| ApiError::bad_request("deployment is not part of a deployment pipeline"))?;
    let pipe = state
        .store
        .get_deployment_pipeline(project.id, pipe_id)
        .await?;
    let next_idx = usize::try_from(dep.stage_index + 1)
        .ok()
        .ok_or_else(|| ApiError::bad_request("invalid stage index"))?;
    let next = pipe
        .stages
        .get(next_idx)
        .ok_or_else(|| ApiError::bad_request("deployment is already at the final stage"))?;
    let created = start_deployment_for_env(
        &state,
        project.id,
        next.environment_slug.clone(),
        dep.repo_id,
        next.template_id,
        Some(pipe.id),
        dep.stage_index + 1,
        dep.release_ref,
        dep.commit_sha,
        "multi_env".into(),
        format!("Promoted from deployment #{}", dep.number),
        BTreeMap::new(),
        None,
        Some(actor.id),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(deployment_view(&state, created).await?),
    ))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RollbackInput {
    #[serde(default)]
    pub target_deployment_id: Option<i64>,
    #[serde(default)]
    pub summary: String,
}

pub async fn rollback_deployment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<RollbackInput>,
) -> ApiResult<(StatusCode, Json<DeploymentView>)> {
    let actor = require_user(&user)?.clone();
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let current = state.store.get_deployment(project.id, id).await?;
    let target = match input.target_deployment_id {
        Some(tid) => {
            let t = state.store.get_deployment(project.id, tid).await?;
            if t.environment_id != current.environment_id {
                return Err(ApiError::bad_request(
                    "target deployment must belong to the same environment",
                ));
            }
            t
        }
        None => state
            .store
            .previous_succeeded_deployment(current.environment_id, current.id)
            .await?
            .ok_or_else(|| {
                ApiError::bad_request("no previous succeeded deployment available to roll back to")
            })?,
    };
    let _ = state
        .store
        .update_deployment_status(current.id, "rolled_back", None)
        .await?;
    let summary = if input.summary.trim().is_empty() {
        format!(
            "Manual rollback from #{} to #{} ({})",
            current.number, target.number, target.release_ref
        )
    } else {
        input.summary.trim().to_string()
    };
    let created = start_deployment_for_env(
        &state,
        project.id,
        current.environment_slug,
        target.repo_id,
        target.template_id,
        target.pipeline_id,
        target.stage_index,
        target.release_ref,
        target.commit_sha,
        target.strategy,
        summary,
        target.variables,
        Some(target.id),
        Some(actor.id),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(deployment_view(&state, created).await?),
    ))
}

// ---------------------------------------------------------------------------------------------
// Integration hooks for CI pipeline runs targeting an environment

/// Checks whether a CI job targeting `environment` may run, and creates its tracked Deployment.
pub async fn check_and_track_job_deployment(
    state: &AppState,
    repo: &Repo,
    run: &Run,
    job: &RunJob,
    env_slug: &str,
) -> Result<bool, String> {
    let env = match state
        .store
        .get_environment_by_slug(repo.project_id, env_slug)
        .await
    {
        Ok(e) => e,
        Err(StoreError::NotFound) => {
            return Err(format!("environment {env_slug:?} does not exist"));
        }
        Err(e) => return Err(e.to_string()),
    };
    if !env.protection_rules.allowed_branches.is_empty()
        && !env
            .protection_rules
            .allowed_branches
            .iter()
            .any(|p| pipeline::glob_match(p, &run.branch))
    {
        return Err(format!(
            "branch {:?} is not allowed to deploy to environment {:?}",
            run.branch, env.slug
        ));
    }
    if let Ok(Some(freeze)) = find_active_freeze(state, repo.project_id, &env.slug).await {
        let d = state
            .store
            .create_deployment(NewDeployment {
                project_id: repo.project_id,
                repo_id: Some(repo.id),
                environment_id: env.id,
                template_id: None,
                pipeline_id: None,
                stage_index: 0,
                run_id: Some(run.id),
                job_id: Some(job.id),
                release_ref: run.branch.clone(),
                commit_sha: run.commit_sha.clone(),
                strategy: "basic".into(),
                status: "frozen".into(),
                summary: format!("Blocked by freeze window {:?}", freeze.name),
                variables: env.variables.clone(),
                rolled_back_from_id: None,
                triggered_by: run.triggered_by_id,
            })
            .await
            .map_err(|e| e.to_string())?;
        notify_deployment(
            state,
            &d,
            "frozen",
            run.triggered_by_id.into_iter().collect(),
        )
        .await;
        return Err(format!(
            "deployment to {:?} blocked by freeze window {:?}",
            env.slug, freeze.name
        ));
    }
    // An environment that needs approvals holds the job (and its secrets) until the
    // deployment is approved; approving it queues the job, rejecting it fails the job.
    let needs_approval = env.protection_rules.min_approvals > 0
        || !env.protection_rules.required_approvers.is_empty();
    let d = state
        .store
        .create_deployment(NewDeployment {
            project_id: repo.project_id,
            repo_id: Some(repo.id),
            environment_id: env.id,
            template_id: None,
            pipeline_id: None,
            stage_index: 0,
            run_id: Some(run.id),
            job_id: Some(job.id),
            release_ref: run.branch.clone(),
            commit_sha: run.commit_sha.clone(),
            strategy: "basic".into(),
            status: if needs_approval {
                "pending_approval".into()
            } else {
                "queued".into()
            },
            summary: format!("CI run #{} job {}", run.number, job.name),
            variables: env.variables.clone(),
            rolled_back_from_id: None,
            triggered_by: run.triggered_by_id,
        })
        .await
        .map_err(|e| e.to_string())?;
    if needs_approval {
        let recipients = resolve_approver_ids(state, &env.protection_rules).await;
        notify_deployment(state, &d, "approval_required", recipients).await;
        return Ok(false);
    }
    notify_deployment(
        state,
        &d,
        "started",
        run.triggered_by_id.into_iter().collect(),
    )
    .await;
    Ok(true)
}

/// Direct deployments (rollouts, multi-target deploys) skip the approval step, so into an
/// environment that needs approvals only someone who could approve it may start one.
pub(super) async fn require_direct_deploy_allowed(
    state: &AppState,
    project_id: i64,
    env_slug: &str,
    user: &crate::store::User,
    access: &crate::access::Access,
) -> ApiResult<()> {
    let env = match state
        .store
        .get_environment_by_slug(project_id, env_slug)
        .await
    {
        Ok(e) => e,
        Err(StoreError::NotFound) => {
            return Err(ApiError::bad_request(format!(
                "environment {env_slug:?} not found"
            )));
        }
        Err(e) => return Err(e.into()),
    };
    let rules = &env.protection_rules;
    if rules.min_approvals == 0 && rules.required_approvers.is_empty() {
        return Ok(());
    }
    let listed = rules.required_approvers.is_empty()
        || rules
            .required_approvers
            .iter()
            .any(|u| u.eq_ignore_ascii_case(&user.username));
    if access.has(Perm::PipelinesApprove) && listed {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        format!(
            "environment {:?} requires approval: deploy through a deployment that its approvers approve",
            env.slug
        ),
    ))
}

/// Releases or fails the CI job held by a deployment once its approval is decided.
async fn release_held_job(state: &AppState, dep: &crate::store::Deployment, approved: bool) {
    let (Some(job_id), Some(run_id)) = (dep.job_id, dep.run_id) else {
        return;
    };
    let (to, msg) = if approved {
        (crate::store::JobStatus::Queued, String::new())
    } else {
        (
            crate::store::JobStatus::Failure,
            "deployment was rejected".to_string(),
        )
    };
    match state
        .store
        .move_job(job_id, &[crate::store::JobStatus::Waiting], to, msg)
        .await
    {
        Ok(_) => {
            if approved {
                state.run_queued.notify_waiters();
            } else {
                super::ci::advance(state, run_id).await;
            }
        }
        Err(e) => tracing::warn!(job_id, "release held deployment job: {e}"),
    }
}

/// Injects environment variables and decrypted environment secrets into a claimed CI job step.
pub async fn inject_environment_context(
    state: &AppState,
    project_id: i64,
    env_slug: &str,
    env_map: &mut BTreeMap<String, String>,
    secrets_map: &mut BTreeMap<String, String>,
) -> ApiResult<()> {
    let env = match state
        .store
        .get_environment_by_slug(project_id, env_slug)
        .await
    {
        Ok(e) => e,
        Err(StoreError::NotFound) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    env_map.insert("BYTEWHARF_ENVIRONMENT".into(), env.slug.clone());
    env_map.insert("BYTEWHARF_ENVIRONMENT_TIER".into(), env.tier.clone());
    if !env.url.is_empty() {
        env_map.insert("BYTEWHARF_ENVIRONMENT_URL".into(), env.url);
    }
    for (k, v) in env.variables {
        env_map.entry(k).or_insert(v);
    }
    for sec in state.store.encrypted_env_secrets(env.id).await? {
        let ctx = env_secret_context(env.id, &sec.name);
        let raw = state
            .secrets
            .open(&sec.ciphertext, &ctx)
            .map_err(ApiError::internal)?;
        let val = String::from_utf8(raw)
            .map_err(|_| ApiError::internal("environment secret is not valid utf-8"))?;
        secrets_map.insert(sec.name, val);
    }
    Ok(())
}

pub async fn on_ci_job_finished(state: &AppState, job_id: i64, status_str: &str) {
    let Ok(Some(dep)) = state.store.deployment_by_job(job_id).await else {
        return;
    };
    if let Ok(updated) = state
        .store
        .update_deployment_status(dep.id, status_str, None)
        .await
    {
        let recips: Vec<i64> = updated.triggered_by.into_iter().collect();
        notify_deployment(state, &updated, status_str, recips).await;
    }
}

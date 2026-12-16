//! HTTP handlers for Phase 16 Deployment Targets: Kubernetes/Docker/SSH/Cloud target CRUD &
//! health checks, multi-cluster / multi-target execution, Helm releases (install, upgrade,
//! rollback, values & env overrides), and Kubernetes manifest management & validation.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::api::{ApiResult, char_len, load_project, require_user};
use super::identity::require_org;
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_slug};
use crate::access::Perm;
use crate::store::{
    DeploymentTarget, HelmRelease, HelmRevision, KubeManifest, ManifestIssue, NewDeploymentTarget,
    NewKubeManifest,
};
use crate::targets::{
    TargetCredentials, apply_kubernetes_docs, check_target_health, deploy_to_target,
    merge_helm_values, render_helm_release_manifest, validate_kubernetes_manifest,
};

fn valid_kind(k: &str) -> bool {
    matches!(k, "kubernetes" | "docker" | "ssh" | "cloud")
}

fn target_ctx(id: i64) -> String {
    format!("deployment-target:{id}")
}

pub(super) async fn load_target_creds(
    state: &AppState,
    target_id: i64,
) -> ApiResult<TargetCredentials> {
    let cipher = state.store.target_credentials(target_id).await?;
    if cipher.is_empty() {
        return Ok(TargetCredentials::default());
    }
    let raw = state
        .secrets
        .open(&cipher, &target_ctx(target_id))
        .map_err(ApiError::internal)?;
    serde_json::from_slice(&raw).map_err(ApiError::internal)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TargetInput {
    pub slug: Option<String>,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub config: Value,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub credentials: Option<TargetCredentials>,
}

fn validate_target_input(input: &TargetInput) -> ApiResult<()> {
    if input.name.trim().is_empty() || char_len(&input.name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    if !valid_kind(&input.kind) {
        return Err(ApiError::bad_request(
            "kind must be kubernetes, docker, ssh, or cloud",
        ));
    }
    if input.labels.len() > 20 {
        return Err(ApiError::bad_request("at most 20 labels"));
    }
    Ok(())
}

async fn create_target_inner(
    state: &AppState,
    project_id: Option<i64>,
    input: TargetInput,
) -> ApiResult<DeploymentTarget> {
    validate_target_input(&input)?;
    let slug = input
        .slug
        .unwrap_or_else(|| input.name.trim().to_ascii_lowercase().replace(' ', "-"));
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request("invalid target slug"));
    }
    let creds = input.credentials;
    let (mut t, _) = state
        .store
        .create_deployment_target(NewDeploymentTarget {
            project_id,
            slug,
            name: input.name.trim().to_string(),
            kind: input.kind,
            description: input.description.trim().to_string(),
            config: if input.config.is_null() {
                Value::Object(Default::default())
            } else {
                input.config
            },
            labels: input.labels,
            credentials_ciphertext: None,
        })
        .await?;
    if let Some(c) = creds {
        let json = serde_json::to_vec(&c).map_err(ApiError::internal)?;
        let cipher = state.secrets.seal(&json, &target_ctx(t.id));
        state.store.set_target_credentials(t.id, cipher).await?;
        t.has_credentials = true;
    }
    Ok(t)
}

async fn check_target_inner(state: &AppState, t: &DeploymentTarget) -> ApiResult<DeploymentTarget> {
    let creds = load_target_creds(state, t.id).await?;
    let allow = state.config.remotes_allow_private;
    let (status, msg) = match check_target_health(&t.kind, &t.config, &creds, allow).await {
        Ok(m) => ("healthy", m),
        Err(e) => ("unreachable", e),
    };
    Ok(state.store.record_target_health(t.id, status, msg).await?)
}

// Org-level targets

pub async fn list_org_targets(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<DeploymentTarget>>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    Ok(Json(
        state.store.list_deployment_targets(None, false).await?,
    ))
}

pub async fn create_org_target(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<TargetInput>,
) -> ApiResult<(StatusCode, Json<DeploymentTarget>)> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let t = create_target_inner(&state, None, input).await?;
    Ok((StatusCode::CREATED, Json(t)))
}

pub async fn update_org_target(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    JsonBody(input): JsonBody<TargetInput>,
) -> ApiResult<Json<DeploymentTarget>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    validate_target_input(&input)?;
    let existing = state.store.get_deployment_target(id).await?;
    if existing.project_id.is_some() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "target not found"));
    }
    let cipher = input.credentials.map(|c| {
        let raw = serde_json::to_vec(&c).unwrap_or_default();
        state.secrets.seal(&raw, &target_ctx(id))
    });
    let updated = state
        .store
        .update_deployment_target(
            id,
            NewDeploymentTarget {
                project_id: None,
                slug: existing.slug,
                name: input.name.trim().to_string(),
                kind: existing.kind,
                description: input.description.trim().to_string(),
                config: input.config,
                labels: input.labels,
                credentials_ciphertext: cipher,
            },
        )
        .await?;
    Ok(Json(updated))
}

pub async fn delete_org_target(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    state.store.delete_deployment_target(id, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn test_org_target(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<DeploymentTarget>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let t = state.store.get_deployment_target(id).await?;
    if t.project_id.is_some() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "target not found"));
    }
    Ok(Json(check_target_inner(&state, &t).await?))
}

// Project-level targets

pub async fn list_project_targets(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<DeploymentTarget>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .list_deployment_targets(Some(project.id), true)
            .await?,
    ))
}

pub async fn create_project_target(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<TargetInput>,
) -> ApiResult<(StatusCode, Json<DeploymentTarget>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    let t = create_target_inner(&state, Some(project.id), input).await?;
    Ok((StatusCode::CREATED, Json(t)))
}

pub(super) async fn load_project_target(
    state: &AppState,
    project_id: i64,
    id: i64,
    allow_org: bool,
) -> ApiResult<DeploymentTarget> {
    let t = state.store.get_deployment_target(id).await?;
    if t.project_id == Some(project_id) || (allow_org && t.project_id.is_none()) {
        Ok(t)
    } else {
        Err(ApiError::new(StatusCode::NOT_FOUND, "target not found"))
    }
}

pub async fn update_project_target(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<TargetInput>,
) -> ApiResult<Json<DeploymentTarget>> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    validate_target_input(&input)?;
    let existing = load_project_target(&state, project.id, id, false).await?;
    let cipher = input.credentials.map(|c| {
        let raw = serde_json::to_vec(&c).unwrap_or_default();
        state.secrets.seal(&raw, &target_ctx(id))
    });
    let updated = state
        .store
        .update_deployment_target(
            id,
            NewDeploymentTarget {
                project_id: Some(project.id),
                slug: existing.slug,
                name: input.name.trim().to_string(),
                kind: existing.kind,
                description: input.description.trim().to_string(),
                config: input.config,
                labels: input.labels,
                credentials_ciphertext: cipher,
            },
        )
        .await?;
    Ok(Json(updated))
}

pub async fn delete_project_target(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    state
        .store
        .delete_deployment_target(id, Some(project.id))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn test_project_target(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<DeploymentTarget>> {
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let t = load_project_target(&state, project.id, id, true).await?;
    Ok(Json(check_target_inner(&state, &t).await?))
}

// Multi-cluster & multi-target deploy

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MultiDeployInput {
    pub target_ids: Vec<i64>,
    #[serde(default)]
    pub release_ref: String,
    #[serde(default)]
    pub manifest_id: Option<i64>,
    #[serde(default)]
    pub environment: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetDeployResult {
    pub target_id: i64,
    pub target_name: String,
    pub kind: String,
    pub ok: bool,
    pub message: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiDeployResponse {
    pub all_ok: bool,
    pub results: Vec<TargetDeployResult>,
}

pub async fn multi_target_deploy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<MultiDeployInput>,
) -> ApiResult<Json<MultiDeployResponse>> {
    let actor = require_user(&user)?.clone();
    let (project, access) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    if input.target_ids.is_empty() || input.target_ids.len() > 32 {
        return Err(ApiError::bad_request("targetIds must have 1-32 entries"));
    }
    if let Some(env_slug) = input.environment.as_deref().filter(|s| !s.is_empty()) {
        super::cd::require_direct_deploy_allowed(&state, project.id, env_slug, &actor, &access)
            .await?;
    }
    if let Some(env_slug) = input.environment.as_deref().filter(|s| !s.is_empty())
        && let Some(freeze) = super::cd::find_active_freeze(&state, project.id, env_slug).await?
    {
        return Err(ApiError::new(
            StatusCode::LOCKED,
            format!("deployment blocked by freeze window {:?}", freeze.name),
        ));
    }

    let (docs, default_ns) = match input.manifest_id {
        Some(mid) => {
            let m = state.store.get_kube_manifest(project.id, mid).await?;
            let (ok, issues, docs) = validate_kubernetes_manifest(&m.manifest_yaml);
            if !ok {
                return Err(ApiError::bad_request(format!(
                    "manifest validation failed: {}",
                    issues
                        .first()
                        .map(|i| i.message.as_str())
                        .unwrap_or("invalid YAML")
                )));
            }
            (Some(docs), m.namespace)
        }
        None => (None, "default".to_string()),
    };

    let mut results = Vec::with_capacity(input.target_ids.len());
    let mut all_ok = true;
    for tid in input.target_ids {
        let t = load_project_target(&state, project.id, tid, true).await?;
        let creds = load_target_creds(&state, t.id).await?;
        let outcome = deploy_to_target(
            &t.kind,
            &t.config,
            &creds,
            &input.release_ref,
            docs.as_deref(),
            &default_ns,
            state.config.remotes_allow_private,
        )
        .await;
        match outcome {
            Ok(msg) => {
                let _ = state
                    .store
                    .record_target_health(t.id, "healthy", msg.clone())
                    .await;
                results.push(TargetDeployResult {
                    target_id: t.id,
                    target_name: t.name,
                    kind: t.kind,
                    ok: true,
                    message: msg,
                });
            }
            Err(err) => {
                all_ok = false;
                let _ = state
                    .store
                    .record_target_health(t.id, "unreachable", err.clone())
                    .await;
                results.push(TargetDeployResult {
                    target_id: t.id,
                    target_name: t.name,
                    kind: t.kind,
                    ok: false,
                    message: err,
                });
            }
        }
    }
    Ok(Json(MultiDeployResponse { all_ok, results }))
}

// ---------------------------------------------------------------------------------------------
// Helm releases & revisions

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallHelmInput {
    pub target_id: i64,
    #[serde(default)]
    pub environment: Option<String>,
    pub name: String,
    #[serde(default = "default_ns")]
    pub namespace: String,
    pub chart: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub values_yaml: String,
    #[serde(default)]
    pub env_values: BTreeMap<String, String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub apply_to_cluster: bool,
}

fn default_ns() -> String {
    "default".into()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HelmReleaseDetail {
    #[serde(flatten)]
    pub release: HelmRelease,
    pub merged_values_yaml: String,
    pub revisions: Vec<HelmRevision>,
}

async fn resolve_helm_values(
    state: &AppState,
    project_id: i64,
    env_id: Option<i64>,
    env_slug_override: Option<&str>,
    base_yaml: &str,
    env_values: &BTreeMap<String, String>,
) -> ApiResult<(Option<i64>, String)> {
    let (eid, slug) = if let Some(s) = env_slug_override.filter(|x| !x.is_empty()) {
        let e = state
            .store
            .get_environment_by_slug(project_id, s)
            .await
            .map_err(|_| ApiError::bad_request(format!("environment {s:?} not found")))?;
        (Some(e.id), Some(e.slug))
    } else if let Some(id) = env_id {
        let e = state.store.get_environment(project_id, id).await.ok();
        (e.as_ref().map(|x| x.id), e.map(|x| x.slug))
    } else {
        (None, None)
    };
    let overlay = slug
        .as_deref()
        .and_then(|s| env_values.get(s))
        .map(String::as_str)
        .unwrap_or("");
    let merged = merge_helm_values(base_yaml, overlay).map_err(ApiError::bad_request)?;
    Ok((eid, merged))
}

pub async fn list_helm_releases(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<HelmRelease>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(state.store.list_helm_releases(project.id).await?))
}

pub async fn get_helm_release(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    Query(q): Query<BTreeMap<String, String>>,
) -> ApiResult<Json<HelmReleaseDetail>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let rel = state.store.get_helm_release(project.id, id).await?;
    let (_, merged) = resolve_helm_values(
        &state,
        project.id,
        rel.environment_id,
        q.get("environment").map(String::as_str),
        &rel.values_yaml,
        &rel.env_values,
    )
    .await?;
    let revisions = state.store.helm_release_revisions(rel.id).await?;
    Ok(Json(HelmReleaseDetail {
        release: rel,
        merged_values_yaml: merged,
        revisions,
    }))
}

pub async fn install_helm_release(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<InstallHelmInput>,
) -> ApiResult<(StatusCode, Json<HelmReleaseDetail>)> {
    let actor = require_user(&user)?.clone();
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    if !valid_slug(&input.name) {
        return Err(ApiError::bad_request("invalid Helm release name"));
    }
    let target = load_project_target(&state, project.id, input.target_id, true).await?;
    if target.kind != "kubernetes" {
        return Err(ApiError::bad_request(
            "Helm releases require a kubernetes target",
        ));
    }
    let (eid, merged) = resolve_helm_values(
        &state,
        project.id,
        None,
        input.environment.as_deref(),
        &input.values_yaml,
        &input.env_values,
    )
    .await?;
    let rendered = render_helm_release_manifest(
        &input.name,
        &input.namespace,
        &input.chart,
        &input.version,
        &merged,
        1,
    );
    if input.apply_to_cluster {
        let (_, _, docs) = validate_kubernetes_manifest(&rendered);
        let creds = load_target_creds(&state, target.id).await?;
        apply_kubernetes_docs(
            &target.config,
            &creds,
            &input.namespace,
            &docs,
            state.config.remotes_allow_private,
        )
        .await
        .map_err(ApiError::bad_request)?;
    }
    let rel = state
        .store
        .install_helm_release(
            project.id,
            eid,
            target.id,
            input.name,
            input.namespace,
            input.chart,
            input.version,
            input.values_yaml,
            input.env_values,
            rendered,
            input.notes,
            Some(actor.id),
        )
        .await?;
    let revisions = state.store.helm_release_revisions(rel.id).await?;
    Ok((
        StatusCode::CREATED,
        Json(HelmReleaseDetail {
            release: rel,
            merged_values_yaml: merged,
            revisions,
        }),
    ))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpgradeHelmInput {
    pub chart: Option<String>,
    pub version: Option<String>,
    pub values_yaml: Option<String>,
    pub env_values: Option<BTreeMap<String, String>>,
    pub environment: Option<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub apply_to_cluster: bool,
}

pub async fn upgrade_helm_release(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<UpgradeHelmInput>,
) -> ApiResult<Json<HelmReleaseDetail>> {
    let actor = require_user(&user)?.clone();
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let rel = state.store.get_helm_release(project.id, id).await?;
    let chart = input.chart.unwrap_or(rel.chart);
    let version = input.version.unwrap_or(rel.version);
    let values_yaml = input.values_yaml.unwrap_or(rel.values_yaml);
    let env_values = input.env_values.unwrap_or(rel.env_values);
    let (eid, merged) = resolve_helm_values(
        &state,
        project.id,
        rel.environment_id,
        input.environment.as_deref(),
        &values_yaml,
        &env_values,
    )
    .await?;
    let rendered = render_helm_release_manifest(
        &rel.name,
        &rel.namespace,
        &chart,
        &version,
        &merged,
        rel.revision + 1,
    );
    if input.apply_to_cluster {
        let target = state.store.get_deployment_target(rel.target_id).await?;
        let (_, _, docs) = validate_kubernetes_manifest(&rendered);
        let creds = load_target_creds(&state, target.id).await?;
        apply_kubernetes_docs(
            &target.config,
            &creds,
            &rel.namespace,
            &docs,
            state.config.remotes_allow_private,
        )
        .await
        .map_err(ApiError::bad_request)?;
    }
    let updated = state
        .store
        .advance_helm_release(
            rel.id,
            eid,
            chart,
            version,
            values_yaml,
            env_values,
            rendered,
            "upgrade",
            "upgraded",
            input.notes,
            Some(actor.id),
        )
        .await?;
    let revisions = state.store.helm_release_revisions(updated.id).await?;
    Ok(Json(HelmReleaseDetail {
        release: updated,
        merged_values_yaml: merged,
        revisions,
    }))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RollbackHelmInput {
    pub to_revision: Option<i64>,
    #[serde(default)]
    pub apply_to_cluster: bool,
}

pub async fn rollback_helm_release(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<RollbackHelmInput>,
) -> ApiResult<Json<HelmReleaseDetail>> {
    let actor = require_user(&user)?.clone();
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let rel = state.store.get_helm_release(project.id, id).await?;
    let revs = state.store.helm_release_revisions(rel.id).await?;
    let target_rev = match input.to_revision {
        Some(n) => revs
            .iter()
            .find(|r| r.revision == n)
            .ok_or_else(|| ApiError::bad_request(format!("revision {n} not found")))?,
        None => revs
            .get(1)
            .ok_or_else(|| ApiError::bad_request("no previous Helm revision to roll back to"))?,
    }
    .clone();
    let (_, merged) = resolve_helm_values(
        &state,
        project.id,
        rel.environment_id,
        None,
        &target_rev.values_yaml,
        &rel.env_values,
    )
    .await?;
    let rendered = render_helm_release_manifest(
        &rel.name,
        &rel.namespace,
        &target_rev.chart,
        &target_rev.version,
        &merged,
        rel.revision + 1,
    );
    if input.apply_to_cluster {
        let target = state.store.get_deployment_target(rel.target_id).await?;
        let (_, _, docs) = validate_kubernetes_manifest(&rendered);
        let creds = load_target_creds(&state, target.id).await?;
        apply_kubernetes_docs(
            &target.config,
            &creds,
            &rel.namespace,
            &docs,
            state.config.remotes_allow_private,
        )
        .await
        .map_err(ApiError::bad_request)?;
    }
    let updated = state
        .store
        .advance_helm_release(
            rel.id,
            rel.environment_id,
            target_rev.chart,
            target_rev.version,
            target_rev.values_yaml,
            rel.env_values,
            rendered,
            "rollback",
            "rolled_back",
            format!("Rolled back to revision {}", target_rev.revision),
            Some(actor.id),
        )
        .await?;
    let revisions = state.store.helm_release_revisions(updated.id).await?;
    Ok(Json(HelmReleaseDetail {
        release: updated,
        merged_values_yaml: merged,
        revisions,
    }))
}

pub async fn delete_helm_release(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    state.store.delete_helm_release(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Kubernetes manifests & validation

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidateManifestInput {
    pub manifest_yaml: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidateManifestView {
    pub ok: bool,
    pub resource_count: usize,
    pub issues: Vec<ManifestIssue>,
}

pub async fn validate_manifest(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<ValidateManifestInput>,
) -> ApiResult<Json<ValidateManifestView>> {
    let _ = load_project(&state, &user, &project, Perm::Read).await?;
    let (ok, issues, docs) = validate_kubernetes_manifest(&input.manifest_yaml);
    Ok(Json(ValidateManifestView {
        ok,
        resource_count: docs.len(),
        issues,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestInput {
    pub slug: Option<String>,
    pub name: String,
    #[serde(default = "default_ns")]
    pub namespace: String,
    #[serde(default)]
    pub environment_id: Option<i64>,
    #[serde(default)]
    pub target_id: Option<i64>,
    pub manifest_yaml: String,
}

pub async fn list_manifests(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<KubeManifest>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(state.store.list_kube_manifests(project.id).await?))
}

pub async fn create_manifest(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<ManifestInput>,
) -> ApiResult<(StatusCode, Json<KubeManifest>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    let slug = input
        .slug
        .unwrap_or_else(|| input.name.trim().to_ascii_lowercase().replace(' ', "-"));
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request("invalid manifest slug"));
    }
    let name = input.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    let (ok, issues, _) = validate_kubernetes_manifest(&input.manifest_yaml);
    let m = state
        .store
        .create_kube_manifest(NewKubeManifest {
            project_id: project.id,
            environment_id: input.environment_id,
            target_id: input.target_id,
            slug,
            name,
            namespace: input.namespace.trim().to_string(),
            manifest_yaml: input.manifest_yaml,
            validation_ok: ok,
            validation_errors: issues,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(m)))
}

pub async fn update_manifest(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<ManifestInput>,
) -> ApiResult<Json<KubeManifest>> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    let existing = state.store.get_kube_manifest(project.id, id).await?;
    let name = input.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    let (ok, issues, _) = validate_kubernetes_manifest(&input.manifest_yaml);
    let updated = state
        .store
        .update_kube_manifest(
            id,
            NewKubeManifest {
                project_id: project.id,
                environment_id: input.environment_id,
                target_id: input.target_id,
                slug: existing.slug,
                name,
                namespace: input.namespace.trim().to_string(),
                manifest_yaml: input.manifest_yaml,
                validation_ok: ok,
                validation_errors: issues,
            },
        )
        .await?;
    Ok(Json(updated))
}

pub async fn delete_manifest(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    state.store.delete_kube_manifest(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplyManifestInput {
    #[serde(default)]
    pub target_ids: Vec<i64>,
}

pub async fn apply_manifest(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<ApplyManifestInput>,
) -> ApiResult<Json<MultiDeployResponse>> {
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let m = state.store.get_kube_manifest(project.id, id).await?;
    let (ok, issues, docs) = validate_kubernetes_manifest(&m.manifest_yaml);
    if !ok {
        return Err(ApiError::bad_request(
            issues
                .first()
                .map(|i| i.message.clone())
                .unwrap_or_else(|| "invalid Kubernetes manifest".into()),
        ));
    }
    let target_ids = if !input.target_ids.is_empty() {
        input.target_ids
    } else if let Some(tid) = m.target_id {
        vec![tid]
    } else {
        return Err(ApiError::bad_request(
            "select at least one kubernetes target",
        ));
    };
    let mut results = Vec::new();
    let mut all_ok = true;
    for tid in target_ids {
        let t = load_project_target(&state, project.id, tid, true).await?;
        if t.kind != "kubernetes" {
            return Err(ApiError::bad_request(format!(
                "target {:?} is not a kubernetes cluster",
                t.name
            )));
        }
        let creds = load_target_creds(&state, t.id).await?;
        match apply_kubernetes_docs(
            &t.config,
            &creds,
            &m.namespace,
            &docs,
            state.config.remotes_allow_private,
        )
        .await
        {
            Ok(msg) => {
                let _ = state
                    .store
                    .record_target_health(t.id, "healthy", msg.clone())
                    .await;
                results.push(TargetDeployResult {
                    target_id: t.id,
                    target_name: t.name,
                    kind: t.kind,
                    ok: true,
                    message: msg,
                });
            }
            Err(err) => {
                all_ok = false;
                let _ = state
                    .store
                    .record_target_health(t.id, "unreachable", err.clone())
                    .await;
                results.push(TargetDeployResult {
                    target_id: t.id,
                    target_name: t.name,
                    kind: t.kind,
                    ok: false,
                    message: err,
                });
            }
        }
    }
    let _ = state
        .store
        .record_manifest_apply(
            m.id,
            if all_ok {
                "applied".into()
            } else {
                "partial_failure".into()
            },
        )
        .await;
    Ok(Json(MultiDeployResponse { all_ok, results }))
}

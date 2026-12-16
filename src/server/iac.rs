//! HTTP handlers & orchestration for Phase 23 Infrastructure as Code.

use std::collections::BTreeMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::api::{ApiResult, char_len, load_project};
use super::identity::require_org;
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_slug};
use crate::access::Perm;
use crate::iac::{
    DesiredResource, DriftItem, PlanSummary, build_tf_state, detect_drift, parse_iac_source,
    plan_changes,
};
use crate::store::{
    IacModule, IacModuleVersion, IacPolicy, IacResourceRecord, IacRun, IacStateVersion,
    IacTemplate, IacVariableView, IacWorkspace, NewIacWorkspace,
};

fn valid_engine(e: &str) -> bool {
    matches!(
        e,
        "terraform" | "opentofu" | "terragrunt" | "cdk" | "ansible"
    )
}

fn valid_cloud(c: &str) -> bool {
    matches!(
        c,
        "aws" | "gcp" | "azure" | "kubernetes" | "multi-cloud" | "custom"
    )
}

fn var_ctx(ws_id: i64, key: &str) -> String {
    format!("iac-var:{ws_id}:{key}")
}

fn desired_from_state_json(state: &Value, current: &[IacResourceRecord]) -> Vec<DesiredResource> {
    if !current.is_empty() {
        return current
            .iter()
            .map(|r| DesiredResource {
                address: r.address.clone(),
                resource_type: r.resource_type.clone(),
                name: r.name.clone(),
                provider_name: r.provider_name.clone(),
                cloud_provider: r.cloud_provider.clone(),
                region: r.region.clone(),
                attributes: r.attributes.clone(),
                estimated_monthly_cost: r.estimated_monthly_cost,
            })
            .collect();
    }
    let Some(res_arr) = state.get("resources").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for r in res_arr {
        let rtype = r
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("resource")
            .to_string();
        let name = r
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("item")
            .to_string();
        let attrs: BTreeMap<String, Value> = r
            .pointer("/instances/0/attributes")
            .and_then(|v| v.as_object())
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        let (cloud, prov) = crate::iac::infer_cloud(&rtype);
        let region = attrs
            .get("region")
            .and_then(|v| v.as_str())
            .unwrap_or("us-east-1")
            .to_string();
        let cost = crate::iac::estimate_resource_monthly_cost(&rtype, &attrs);
        out.push(DesiredResource {
            address: format!("{rtype}.{name}"),
            resource_type: rtype,
            name,
            provider_name: prov.into(),
            cloud_provider: cloud.into(),
            region,
            attributes: attrs,
            estimated_monthly_cost: cost,
        });
    }
    out
}

fn eval_iac_policies(
    policies: &[IacPolicy],
    desired: &[DesiredResource],
    plan: &PlanSummary,
) -> (bool, Value) {
    let mut violations = Vec::new();
    for p in policies.iter().filter(|p| p.enabled) {
        if p.max_monthly_cost_usd > 0.0 && plan.monthly_cost_after > p.max_monthly_cost_usd {
            violations.push(json!({
                "policy": p.name,
                "reason": format!(
                    "estimated monthly cost ${:.2} exceeds budget cap ${:.2}",
                    plan.monthly_cost_after, p.max_monthly_cost_usd
                )
            }));
        }
        if p.max_monthly_delta_usd > 0.0 && plan.monthly_cost_delta > p.max_monthly_delta_usd {
            violations.push(json!({
                "policy": p.name,
                "reason": format!(
                    "monthly cost increase ${:.2} exceeds max delta ${:.2}",
                    plan.monthly_cost_delta, p.max_monthly_delta_usd
                )
            }));
        }
        if p.block_destroy && plan.destroy_count > 0 {
            violations.push(json!({
                "policy": p.name,
                "reason": format!("plan would destroy {} resource(s) while blockDestroy is active", plan.destroy_count)
            }));
        }
        if !p.allowed_clouds.is_empty() {
            for r in desired {
                if !p
                    .allowed_clouds
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(&r.cloud_provider))
                {
                    violations.push(json!({
                        "policy": p.name,
                        "reason": format!("resource {} targets disallowed cloud '{}'", r.address, r.cloud_provider)
                    }));
                }
            }
        }
        if p.forbid_public_ingress {
            for r in desired {
                let s = serde_json::to_string(&r.attributes).unwrap_or_default();
                if s.contains("0.0.0.0/0") || s.contains("public-read") {
                    violations.push(json!({
                        "policy": p.name,
                        "reason": format!("resource {} exposes public ingress/ACL", r.address)
                    }));
                }
            }
        }
        if p.require_encryption {
            for r in desired {
                if r.attributes.get("encrypted").and_then(|v| v.as_bool()) == Some(false)
                    || r.attributes
                        .get("storage_encrypted")
                        .and_then(|v| v.as_bool())
                        == Some(false)
                {
                    violations.push(json!({
                        "policy": p.name,
                        "reason": format!("resource {} disables encryption at rest", r.address)
                    }));
                }
            }
        }
    }
    (violations.is_empty(), Value::Array(violations))
}

async fn load_workspace_sources(
    state: &AppState,
    ws: &IacWorkspace,
    inline_override: Option<String>,
) -> ApiResult<(BTreeMap<String, String>, String, BTreeMap<String, String>)> {
    let vars_rows = state.store.list_iac_variables(ws.id).await?;
    let mut vars = BTreeMap::new();
    for vr in vars_rows {
        let val = if vr.is_secret && !vr.cipher.is_empty() {
            state
                .secrets
                .open(&vr.cipher, &var_ctx(ws.id, &vr.key))
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default()
        } else {
            vr.value
        };
        vars.insert(vr.key, val);
    }

    let mut files = BTreeMap::new();
    let mut sha = String::new();
    if let Some(ov) = inline_override.filter(|s| !s.trim().is_empty()) {
        let ext = match ws.engine.as_str() {
            "ansible" => "playbook.yml",
            "cdk" => "stack.ts",
            "terragrunt" => "terragrunt.hcl",
            _ => "main.tf",
        };
        files.insert(ext.to_string(), ov);
        return Ok((files, sha, vars));
    }

    if let Some(repo_id) = ws.repo_id
        && let Ok(csha) = state.git.resolve_commit(repo_id, &ws.branch).await
    {
        sha = csha;
        let prefix = ws.working_dir.trim().trim_matches('/');
        if let Ok(paths) = state.git.list_files(repo_id, &sha).await {
            for p in paths {
                if !prefix.is_empty() && prefix != "." && !p.starts_with(prefix) {
                    continue;
                }
                if let Ok(blob) = state.git.file(repo_id, &sha, &p).await
                    && !blob.binary
                {
                    files.insert(p, blob.content);
                }
            }
        }
    }

    if files.is_empty() && !ws.inline_hcl.trim().is_empty() {
        let ext = match ws.engine.as_str() {
            "ansible" => "playbook.yml",
            "cdk" => "stack.ts",
            "terragrunt" => "terragrunt.hcl",
            _ => "main.tf",
        };
        files.insert(ext.to_string(), ws.inline_hcl.clone());
    }
    Ok((files, sha, vars))
}

// -------------------------------------------------------------------------------------------------
// Private Module Registry & Versioning

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublishModuleInput {
    pub namespace: String,
    pub name: String,
    pub provider: String,
    #[serde(default = "default_tf")]
    pub engine: String,
    #[serde(default)]
    pub description: String,
    pub version: String,
    #[serde(default)]
    pub readme: String,
    #[serde(default)]
    pub definition_hcl: String,
    #[serde(default)]
    pub inputs: Value,
    #[serde(default)]
    pub outputs: Value,
}

fn default_tf() -> String {
    "terraform".into()
}

pub async fn list_modules(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<IacModule>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_iac_modules(project.id).await?))
}

pub async fn get_module(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let m = state.store.get_iac_module(project.id, id).await?;
    let versions = state.store.list_iac_module_versions(m.id).await?;
    Ok(Json(json!({ "module": m, "versions": versions })))
}

pub async fn publish_module(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<PublishModuleInput>,
) -> ApiResult<(StatusCode, Json<IacModuleVersion>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if !valid_engine(&input.engine) {
        return Err(ApiError::bad_request("invalid IaC engine"));
    }
    if input.namespace.trim().is_empty()
        || input.name.trim().is_empty()
        || input.provider.trim().is_empty()
        || input.version.trim().is_empty()
    {
        return Err(ApiError::bad_request(
            "namespace, name, provider, and version are required",
        ));
    }
    let m = state
        .store
        .create_or_get_iac_module(
            project.id,
            input.namespace.trim().to_ascii_lowercase(),
            input.name.trim().to_ascii_lowercase(),
            input.provider.trim().to_ascii_lowercase(),
            input.engine,
            input.description.trim().to_string(),
        )
        .await?;
    let mut files = BTreeMap::new();
    files.insert("main.tf".into(), input.definition_hcl.clone());
    let parsed_resources = parse_iac_source(&m.engine, &files, &BTreeMap::new());
    let sha = hex::encode(Sha256::digest(input.definition_hcl.as_bytes()));
    let ver = state
        .store
        .add_iac_module_version(
            m.id,
            input.version.trim().to_string(),
            input.readme,
            input.definition_hcl,
            if input.inputs.is_null() {
                json!([])
            } else {
                input.inputs
            },
            if input.outputs.is_null() {
                json!([])
            } else {
                input.outputs
            },
            serde_json::to_value(parsed_resources).unwrap_or(json!([])),
            sha,
            user.0.as_ref().map(|u| u.id),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(ver)))
}

pub async fn delete_module(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    state.store.delete_iac_module(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Native Terraform/OpenTofu Registry Protocol (`GET /iac-registry/{project}/modules/{ns}/{name}/{provider}/versions`).
pub async fn native_module_versions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, ns, name, provider)): Path<(String, String, String, String)>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let m = state
        .store
        .find_iac_module_by_coords(
            project.id,
            &ns.to_ascii_lowercase(),
            &name.to_ascii_lowercase(),
            &provider.to_ascii_lowercase(),
        )
        .await?;
    let vers = state.store.list_iac_module_versions(m.id).await?;
    Ok(Json(json!({
        "modules": [{
            "versions": vers.into_iter().map(|v| json!({ "version": v.version })).collect::<Vec<_>>()
        }]
    })))
}

// -------------------------------------------------------------------------------------------------
// Infrastructure Templates (Org & Project)

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IacTemplateInput {
    #[serde(default)]
    pub slug: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_tf")]
    pub engine: String,
    #[serde(default = "default_mc")]
    pub cloud_provider: String,
    #[serde(default)]
    pub definition_hcl: String,
    #[serde(default)]
    pub default_variables: Value,
}

fn default_mc() -> String {
    "multi-cloud".into()
}

pub async fn admin_list_templates(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<IacTemplate>>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    Ok(Json(state.store.list_iac_templates(None).await?))
}

pub async fn admin_create_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<IacTemplateInput>,
) -> ApiResult<(StatusCode, Json<IacTemplate>)> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    create_tpl_inner(&state, None, input).await
}

pub async fn admin_delete_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    state.store.delete_iac_template(id, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_project_templates(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<IacTemplate>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state.store.list_iac_templates(Some(project.id)).await?,
    ))
}

pub async fn create_project_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<IacTemplateInput>,
) -> ApiResult<(StatusCode, Json<IacTemplate>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    create_tpl_inner(&state, Some(project.id), input).await
}

pub async fn delete_project_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    state
        .store
        .delete_iac_template(id, Some(project.id))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn create_tpl_inner(
    state: &AppState,
    project_id: Option<i64>,
    input: IacTemplateInput,
) -> ApiResult<(StatusCode, Json<IacTemplate>)> {
    if input.name.trim().is_empty() || char_len(&input.name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    if !valid_engine(&input.engine) || !valid_cloud(&input.cloud_provider) {
        return Err(ApiError::bad_request("invalid engine or cloudProvider"));
    }
    let slug = input
        .slug
        .unwrap_or_else(|| input.name.trim().to_ascii_lowercase().replace(' ', "-"));
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request("invalid template slug"));
    }
    let tpl = state
        .store
        .create_iac_template(
            project_id,
            slug,
            input.name.trim().to_string(),
            input.description.trim().to_string(),
            input.engine,
            input.cloud_provider,
            input.definition_hcl,
            if input.default_variables.is_null() {
                json!({})
            } else {
                input.default_variables
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(tpl)))
}

// -------------------------------------------------------------------------------------------------
// IaC Policies

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IacPolicyInput {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub max_monthly_cost_usd: f64,
    #[serde(default)]
    pub max_monthly_delta_usd: f64,
    #[serde(default)]
    pub block_destroy: bool,
    #[serde(default = "default_true")]
    pub forbid_public_ingress: bool,
    #[serde(default)]
    pub require_encryption: bool,
    #[serde(default)]
    pub allowed_clouds: Vec<String>,
}

fn default_true() -> bool {
    true
}

pub async fn list_iac_policies(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<IacPolicy>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_iac_policies(project.id).await?))
}

pub async fn create_iac_policy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<IacPolicyInput>,
) -> ApiResult<(StatusCode, Json<IacPolicy>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if input.name.trim().is_empty() {
        return Err(ApiError::bad_request("name is required"));
    }
    let pol = state
        .store
        .create_iac_policy(
            project.id,
            input.name.trim().to_string(),
            input.enabled,
            input.max_monthly_cost_usd.max(0.0),
            input.max_monthly_delta_usd.max(0.0),
            input.block_destroy,
            input.forbid_public_ingress,
            input.require_encryption,
            input.allowed_clouds,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(pol)))
}

pub async fn delete_iac_policy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    state.store.delete_iac_policy(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// -------------------------------------------------------------------------------------------------
// Workspaces, Variables & Locking

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateWorkspaceInput {
    #[serde(default)]
    pub slug: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_tf")]
    pub engine: String,
    #[serde(default)]
    pub cloud_providers: Vec<String>,
    #[serde(default)]
    pub repo_id: Option<i64>,
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default = "default_workdir")]
    pub working_dir: String,
    #[serde(default)]
    pub inline_hcl: String,
    #[serde(default)]
    pub template_id: Option<i64>,
    #[serde(default)]
    pub environment_id: Option<i64>,
    #[serde(default)]
    pub auto_apply: bool,
    #[serde(default = "default_true")]
    pub requires_approval: bool,
}

fn default_branch() -> String {
    "main".into()
}
fn default_workdir() -> String {
    ".".into()
}

pub async fn list_workspaces(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<IacWorkspace>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_iac_workspaces(project.id).await?))
}

pub async fn create_workspace(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateWorkspaceInput>,
) -> ApiResult<(StatusCode, Json<IacWorkspace>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if input.name.trim().is_empty() || char_len(&input.name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    let slug = input
        .slug
        .unwrap_or_else(|| input.name.trim().to_ascii_lowercase().replace(' ', "-"));
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request("invalid workspace slug"));
    }

    let mut engine = input.engine;
    let mut inline_hcl = input.inline_hcl;
    let mut template_vars = None;
    if let Some(tid) = input.template_id {
        let tpl = state.store.get_iac_template(tid).await?;
        if tpl.project_id.is_some_and(|pid| pid != project.id) {
            return Err(ApiError::new(StatusCode::NOT_FOUND, "template not found"));
        }
        engine = tpl.engine;
        if inline_hcl.trim().is_empty() {
            inline_hcl = tpl.definition_hcl;
        }
        template_vars = tpl.default_variables.as_object().cloned();
    }
    if !valid_engine(&engine) {
        return Err(ApiError::bad_request("invalid engine"));
    }

    let clouds = if input.cloud_providers.is_empty() {
        vec!["aws".into()]
    } else {
        input.cloud_providers
    };
    let ws = state
        .store
        .create_iac_workspace(NewIacWorkspace {
            project_id: project.id,
            slug,
            name: input.name.trim().to_string(),
            description: input.description.trim().to_string(),
            engine,
            cloud_providers: clouds,
            repo_id: input.repo_id,
            branch: input.branch,
            working_dir: input.working_dir,
            inline_hcl,
            template_id: input.template_id,
            environment_id: input.environment_id,
            auto_apply: input.auto_apply,
            requires_approval: input.requires_approval,
        })
        .await?;

    if let Some(tvs) = template_vars {
        for (k, v) in tvs {
            let s = v
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| v.to_string());
            let _ = state
                .store
                .set_iac_variable(ws.id, k, s, Vec::new(), false, "terraform".into())
                .await;
        }
    }

    Ok((StatusCode::CREATED, Json(ws)))
}

pub async fn get_workspace(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let ws = state.store.get_iac_workspace(project.id, id).await?;
    let runs = state.store.list_iac_runs(ws.id).await?;
    let states = state.store.list_iac_states(ws.id).await?;
    let resources = state
        .store
        .list_iac_resources(project.id, Some(ws.id))
        .await?;
    let variables = state.store.list_iac_variables(ws.id).await?;
    Ok(Json(json!({
        "workspace": ws,
        "runs": runs,
        "states": states,
        "resources": resources,
        "variables": variables,
    })))
}

pub async fn delete_workspace(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    state.store.delete_iac_workspace(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetVarInput {
    pub key: String,
    pub value: String,
    #[serde(default)]
    pub is_secret: bool,
    #[serde(default = "default_tf_cat")]
    pub category: String,
}

fn default_tf_cat() -> String {
    "terraform".into()
}

pub async fn list_variables(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<Vec<IacVariableView>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let ws = state.store.get_iac_workspace(project.id, id).await?;
    Ok(Json(state.store.list_iac_variables(ws.id).await?))
}

pub async fn upsert_variable(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<SetVarInput>,
) -> ApiResult<Json<Vec<IacVariableView>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let ws = state.store.get_iac_workspace(project.id, id).await?;
    if input.key.trim().is_empty() || !matches!(input.category.as_str(), "terraform" | "env") {
        return Err(ApiError::bad_request("valid key and category required"));
    }
    let key = input.key.trim().to_string();
    let (plain, cipher) = if input.is_secret {
        (
            String::new(),
            state
                .secrets
                .seal(input.value.as_bytes(), &var_ctx(ws.id, &key)),
        )
    } else {
        (input.value, Vec::new())
    };
    state
        .store
        .set_iac_variable(ws.id, key, plain, cipher, input.is_secret, input.category)
        .await?;
    Ok(Json(state.store.list_iac_variables(ws.id).await?))
}

pub async fn delete_variable(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id, vid)): Path<(String, i64, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let ws = state.store.get_iac_workspace(project.id, id).await?;
    state.store.delete_iac_variable(ws.id, vid).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LockInput {
    #[serde(default)]
    pub lock_id: String,
}

pub async fn lock_workspace(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    body: Option<Json<LockInput>>,
) -> ApiResult<Json<IacWorkspace>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let ws = state.store.get_iac_workspace(project.id, id).await?;
    let lid = body
        .map(|b| b.lock_id.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("lock-{}", crate::store::now_millis()));
    let uname = user
        .0
        .as_ref()
        .map_or_else(|| "system".into(), |u| u.username.clone());
    if !state.store.lock_iac_workspace(ws.id, lid, uname).await? {
        return Err(ApiError::new(
            StatusCode::LOCKED,
            "workspace is already locked",
        ));
    }
    Ok(Json(state.store.get_iac_workspace(project.id, id).await?))
}

pub async fn unlock_workspace(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    body: Option<Json<LockInput>>,
) -> ApiResult<Json<IacWorkspace>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let ws = state.store.get_iac_workspace(project.id, id).await?;
    let lid = body.map(|b| b.lock_id.clone()).filter(|s| !s.is_empty());
    state
        .store
        .unlock_iac_workspace(ws.id, lid.as_deref())
        .await?;
    Ok(Json(state.store.get_iac_workspace(project.id, id).await?))
}

// -------------------------------------------------------------------------------------------------
// Planning, Applying, Approval Workflows, Destroy & Rollback

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlanRunInput {
    #[serde(default)]
    pub inline_hcl: Option<String>,
    #[serde(default)]
    pub apply: bool,
    #[serde(default)]
    pub destroy: bool,
}

async fn current_workspace_resources(
    state: &AppState,
    project_id: i64,
    ws_id: i64,
) -> ApiResult<Vec<DesiredResource>> {
    let cur_recs = state
        .store
        .list_iac_resources(project_id, Some(ws_id))
        .await?;
    Ok(desired_from_state_json(&Value::Null, &cur_recs))
}

async fn commit_state_for_run(
    state: &AppState,
    ws: &IacWorkspace,
    run_id: i64,
    resources: Vec<DesiredResource>,
    uid: Option<i64>,
) -> ApiResult<IacStateVersion> {
    let next_serial = ws.current_state_serial + 1;
    let lineage = format!("ws-{}-lineage", ws.id);
    let outs = json!({
        "resource_count": resources.len(),
        "clouds": resources.iter().map(|r| r.cloud_provider.clone()).collect::<std::collections::BTreeSet<_>>(),
    });
    let (tf_state, sha) = build_tf_state(next_serial, &lineage, &resources, &outs);
    Ok(state
        .store
        .save_iac_state_snapshot(
            ws.id,
            Some(run_id),
            next_serial,
            lineage,
            resources,
            outs,
            tf_state,
            sha,
            uid,
        )
        .await?)
}

pub async fn run_workspace_plan_or_apply(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    body: Option<Json<PlanRunInput>>,
) -> ApiResult<(StatusCode, Json<IacRun>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let ws = state.store.get_iac_workspace(project.id, id).await?;
    if !ws.lock_id.is_empty() {
        return Err(ApiError::new(
            StatusCode::LOCKED,
            format!("workspace locked by {}", ws.locked_by),
        ));
    }
    let opts = body.map(|b| b.0).unwrap_or(PlanRunInput {
        inline_hcl: None,
        apply: false,
        destroy: false,
    });

    let (files, commit_sha, vars) = load_workspace_sources(&state, &ws, opts.inline_hcl).await?;
    let parsed = parse_iac_source(&ws.engine, &files, &vars);
    let desired = if opts.destroy { Vec::new() } else { parsed };
    let current = current_workspace_resources(&state, project.id, ws.id).await?;
    let plan = plan_changes(&desired, &current, opts.destroy);
    let policies = state.store.list_iac_policies(project.id).await?;
    let (policy_passed, violations) = eval_iac_policies(&policies, &desired, &plan);

    let op = if opts.destroy {
        "destroy"
    } else if opts.apply {
        "apply"
    } else {
        "plan"
    };

    let status = if !policy_passed {
        "policy_blocked"
    } else if opts.apply || opts.destroy {
        if ws.requires_approval && !ws.auto_apply {
            "awaiting_approval"
        } else {
            "applied"
        }
    } else {
        "planned"
    };

    let uid = user.0.as_ref().map(|u| u.id);
    let mut run = state
        .store
        .insert_iac_run(
            ws.id,
            project.id,
            op,
            &ws.engine,
            &commit_sha,
            status,
            &plan,
            policy_passed,
            violations,
            &plan.log_text,
            None,
            uid,
        )
        .await?;

    if status == "applied" {
        let sv = commit_state_for_run(&state, &ws, run.id, desired, uid).await?;
        run = state
            .store
            .update_iac_run_status(project.id, run.id, "applied", uid, Some(sv.serial))
            .await?;
    }

    Ok((StatusCode::CREATED, Json(run)))
}

pub async fn approve_iac_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, run_id)): Path<(String, i64)>,
) -> ApiResult<Json<IacRun>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesApprove).await?;
    let run = state.store.get_iac_run(project.id, run_id).await?;
    if !run.policy_passed {
        return Err(ApiError::bad_request(
            "cannot approve a policy-blocked IaC run",
        ));
    }
    if run.status != "awaiting_approval" && run.status != "planned" {
        return Err(ApiError::bad_request("run is not awaiting approval"));
    }
    let ws = state
        .store
        .get_iac_workspace(project.id, run.workspace_id)
        .await?;
    let desired = if run.operation == "destroy" {
        Vec::new()
    } else {
        let (files, _, vars) = load_workspace_sources(&state, &ws, None).await?;
        parse_iac_source(&ws.engine, &files, &vars)
    };
    let uid = user.0.as_ref().map(|u| u.id);
    let sv = commit_state_for_run(&state, &ws, run.id, desired, uid).await?;
    Ok(Json(
        state
            .store
            .update_iac_run_status(project.id, run.id, "applied", uid, Some(sv.serial))
            .await?,
    ))
}

pub async fn reject_iac_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, run_id)): Path<(String, i64)>,
) -> ApiResult<Json<IacRun>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesApprove).await?;
    let _run = state.store.get_iac_run(project.id, run_id).await?;
    let uid = user.0.as_ref().map(|u| u.id);
    Ok(Json(
        state
            .store
            .update_iac_run_status(project.id, run_id, "rejected", uid, None)
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RollbackInput {
    pub target_serial: i64,
}

pub async fn rollback_workspace(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<RollbackInput>,
) -> ApiResult<Json<IacRun>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let ws = state.store.get_iac_workspace(project.id, id).await?;
    let target_sv = state
        .store
        .get_iac_state_by_serial(ws.id, input.target_serial)
        .await?;
    let restored = desired_from_state_json(&target_sv.state, &[]);
    let current = current_workspace_resources(&state, project.id, ws.id).await?;
    let plan = plan_changes(&restored, &current, false);
    let uid = user.0.as_ref().map(|u| u.id);
    let log = format!(
        "Rollback to state serial #{}:\n{}",
        input.target_serial, plan.log_text
    );
    let run = state
        .store
        .insert_iac_run(
            ws.id,
            project.id,
            "rollback",
            &ws.engine,
            "",
            "rolled_back",
            &plan,
            true,
            json!([]),
            &log,
            Some(input.target_serial),
            uid,
        )
        .await?;
    let sv = commit_state_for_run(&state, &ws, run.id, restored, uid).await?;
    Ok(Json(
        state
            .store
            .update_iac_run_status(project.id, run.id, "rolled_back", uid, Some(sv.serial))
            .await?,
    ))
}

// -------------------------------------------------------------------------------------------------
// Drift Detection, Remediation & Multi-Cloud Resources

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DriftCheckInput {
    #[serde(default)]
    pub observed_resources: Option<Vec<DesiredResource>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DriftCheckResult {
    pub drifted: bool,
    pub items: Vec<DriftItem>,
    pub run: IacRun,
}

pub async fn check_workspace_drift(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    body: Option<Json<DriftCheckInput>>,
) -> ApiResult<Json<DriftCheckResult>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let ws = state.store.get_iac_workspace(project.id, id).await?;
    let current = current_workspace_resources(&state, project.id, ws.id).await?;
    let observed = match body.and_then(|b| b.0.observed_resources) {
        Some(o) => o,
        None => {
            let (files, _, vars) = load_workspace_sources(&state, &ws, None).await?;
            parse_iac_source(&ws.engine, &files, &vars)
        }
    };
    let items = detect_drift(&current, &observed);
    let drifted_addrs: Vec<String> = items.iter().map(|i| i.address.clone()).collect();
    state
        .store
        .mark_iac_workspace_drifted(ws.id, drifted_addrs)
        .await?;

    let plan = plan_changes(&current, &observed, false);
    let uid = user.0.as_ref().map(|u| u.id);
    let log = if items.is_empty() {
        "Drift check complete: live infrastructure matches state.".into()
    } else {
        format!(
            "Detected {} drifted resource(s):\n{}",
            items.len(),
            items
                .iter()
                .map(|i| format!("  * {}: {} ({})", i.address, i.drift_kind, i.details))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    let run = state
        .store
        .insert_iac_run(
            ws.id,
            project.id,
            "drift_check",
            &ws.engine,
            "",
            "planned",
            &plan,
            true,
            json!([]),
            &log,
            None,
            uid,
        )
        .await?;

    Ok(Json(DriftCheckResult {
        drifted: !items.is_empty(),
        items,
        run,
    }))
}

pub async fn remediate_workspace_drift(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<IacRun>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let ws = state.store.get_iac_workspace(project.id, id).await?;
    let (files, sha, vars) = load_workspace_sources(&state, &ws, None).await?;
    let desired = parse_iac_source(&ws.engine, &files, &vars);
    let current = current_workspace_resources(&state, project.id, ws.id).await?;
    let plan = plan_changes(&desired, &current, false);
    let uid = user.0.as_ref().map(|u| u.id);
    let run = state
        .store
        .insert_iac_run(
            ws.id,
            project.id,
            "remediate",
            &ws.engine,
            &sha,
            "applied",
            &plan,
            true,
            json!([]),
            &format!("Drift remediated cleanly:\n{}", plan.log_text),
            None,
            uid,
        )
        .await?;
    let sv = commit_state_for_run(&state, &ws, run.id, desired, uid).await?;
    Ok(Json(
        state
            .store
            .update_iac_run_status(project.id, run.id, "applied", uid, Some(sv.serial))
            .await?,
    ))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiCloudSummary {
    pub total_resources: usize,
    pub total_monthly_cost_usd: f64,
    pub drifted_resources: usize,
    pub by_cloud: BTreeMap<String, usize>,
    pub cost_by_cloud: BTreeMap<String, f64>,
    pub resources: Vec<IacResourceRecord>,
}

pub async fn project_iac_resources(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<MultiCloudSummary>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let resources = state.store.list_iac_resources(project.id, None).await?;
    let mut by_cloud = BTreeMap::new();
    let mut cost_by_cloud: BTreeMap<String, f64> = BTreeMap::new();
    let mut total_cost = 0.0f64;
    let mut drifted = 0usize;
    for r in &resources {
        *by_cloud.entry(r.cloud_provider.clone()).or_insert(0) += 1;
        *cost_by_cloud.entry(r.cloud_provider.clone()).or_insert(0.0) += r.estimated_monthly_cost;
        total_cost += r.estimated_monthly_cost;
        if r.status == "drifted" {
            drifted += 1;
        }
    }
    Ok(Json(MultiCloudSummary {
        total_resources: resources.len(),
        total_monthly_cost_usd: (total_cost * 100.0).round() / 100.0,
        drifted_resources: drifted,
        by_cloud,
        cost_by_cloud,
        resources,
    }))
}

// -------------------------------------------------------------------------------------------------
// Terraform HTTP Remote State Backend (/pkg/{project}/tfstate/{workspace})

#[derive(Deserialize)]
pub struct TfStateQuery {
    #[serde(default, rename = "ID")]
    pub id: String,
}

pub async fn tf_http_state_handler(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, ws_slug)): Path<(String, String)>,
    Query(q): Query<TfStateQuery>,
    method: Method,
    _headers: HeaderMap,
    body: Bytes,
) -> Response {
    let need = if method == Method::GET {
        Perm::Read
    } else {
        Perm::RegistryPush
    };
    let (project, _) = match load_project(&state, &user, &project_slug, need).await {
        Ok(x) => x,
        Err(e) => return e.into_response(),
    };
    let ws = match state
        .store
        .get_iac_workspace_by_slug(project.id, &ws_slug)
        .await
    {
        Ok(w) => w,
        Err(e) => return ApiError::from(e).into_response(),
    };

    match method.as_str() {
        "GET" => {
            if ws.current_state_serial == 0 {
                return StatusCode::NO_CONTENT.into_response();
            }
            match state
                .store
                .get_iac_state_by_serial(ws.id, ws.current_state_serial)
                .await
            {
                Ok(sv) => Json(sv.state).into_response(),
                Err(e) => ApiError::from(e).into_response(),
            }
        }
        "POST" => {
            let Ok(doc) = serde_json::from_slice::<Value>(&body) else {
                return ApiError::bad_request("invalid Terraform state JSON").into_response();
            };
            let serial = ws.current_state_serial + 1;
            let resources = desired_from_state_json(&doc, &[]);
            let outs = doc.get("outputs").cloned().unwrap_or_else(|| json!({}));
            let sha = hex::encode(Sha256::digest(&body));
            let uid = user.0.as_ref().map(|u| u.id);
            match state
                .store
                .save_iac_state_snapshot(
                    ws.id,
                    None,
                    serial,
                    format!("ws-{}-lineage", ws.id),
                    resources,
                    outs,
                    doc,
                    sha,
                    uid,
                )
                .await
            {
                Ok(_) => StatusCode::OK.into_response(),
                Err(e) => ApiError::from(e).into_response(),
            }
        }
        "LOCK" => {
            let lid = if !q.id.is_empty() {
                q.id
            } else {
                serde_json::from_slice::<Value>(&body)
                    .ok()
                    .and_then(|v| v.get("ID").and_then(|s| s.as_str()).map(str::to_string))
                    .unwrap_or_else(|| format!("tf-{}", crate::store::now_millis()))
            };
            let uname = user
                .0
                .as_ref()
                .map_or_else(|| "terraform".into(), |u| u.username.clone());
            match state.store.lock_iac_workspace(ws.id, lid, uname).await {
                Ok(true) => StatusCode::OK.into_response(),
                Ok(false) => {
                    (StatusCode::LOCKED, Json(json!({ "lockId": ws.lock_id }))).into_response()
                }
                Err(e) => ApiError::from(e).into_response(),
            }
        }
        "UNLOCK" => {
            let lid = if q.id.is_empty() {
                None
            } else {
                Some(q.id.as_str())
            };
            match state.store.unlock_iac_workspace(ws.id, lid).await {
                Ok(_) => StatusCode::OK.into_response(),
                Err(e) => ApiError::from(e).into_response(),
            }
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

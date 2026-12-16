//! HTTP handlers and reconciliation loop for Phase 18 GitOps & Kubernetes CRDs.

use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::api::{ApiResult, char_len, load_project, require_user};
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_branch, valid_slug};
use crate::access::Perm;
use crate::connectors::pinned_client;
use crate::gitops::{
    diff_kubernetes_resource, drift_item, parse_and_validate_crd, validate_custom_resource,
    version_satisfies,
};
use crate::store::{
    CrdDependency, CrdInstallation, CrdPackage, CrdVersion, CustomResourceRecord, DriftItem,
    GitopsApp, GitopsSyncEvent, NewGitopsApp, now_millis,
};
use crate::targets::{apply_kubernetes_docs, kube_collection_path, validate_kubernetes_manifest};

// ---------------------------------------------------------------------------------------------
// GitOps sync, drift detection & manifest remediation

async fn load_repo_yaml_docs(
    state: &AppState,
    app: &GitopsApp,
) -> Result<(String, Vec<Value>), String> {
    let sha = state
        .git
        .branch_sha(app.repo_id, &app.branch)
        .await
        .map_err(|e| format!("read branch {:?}: {e}", app.branch))?;

    let path = app.path.trim_matches('/');
    let mut contents = Vec::new();
    if path.ends_with(".yaml") || path.ends_with(".yml") {
        let blob = state
            .git
            .file(app.repo_id, &sha, path)
            .await
            .map_err(|e| format!("read {path}: {e}"))?;
        contents.push(blob.content);
    } else {
        let mut stack = vec![path.to_string()];
        while let Some(dir) = stack.pop() {
            let entries = state
                .git
                .tree(app.repo_id, &sha, &dir)
                .await
                .map_err(|e| format!("list {dir}: {e}"))?;
            for e in entries {
                if e.kind == "dir" {
                    stack.push(e.path);
                } else if e.kind == "file"
                    && (e.name.ends_with(".yaml") || e.name.ends_with(".yml"))
                {
                    let blob = state
                        .git
                        .file(app.repo_id, &sha, &e.path)
                        .await
                        .map_err(|err| format!("read {}: {err}", e.path))?;
                    contents.push(blob.content);
                }
            }
        }
    }
    if contents.is_empty() {
        return Err(format!("no YAML manifests found at {:?}", app.path));
    }

    let mut all_docs = Vec::new();
    for raw in contents {
        let (ok, issues, docs) = validate_kubernetes_manifest(&raw);
        if !ok {
            let msg = issues
                .first()
                .map(|i| i.message.clone())
                .unwrap_or_else(|| "invalid YAML manifest".into());
            return Err(msg);
        }
        all_docs.extend(docs);
    }
    Ok((sha, all_docs))
}

async fn inspect_cluster_drift(
    state: &AppState,
    app: &GitopsApp,
    docs: &[Value],
) -> Result<(Vec<DriftItem>, Vec<Value>), String> {
    let target = super::targets::load_project_target(state, app.project_id, app.target_id, true)
        .await
        .map_err(|e| e.message().to_string())?;
    let creds = super::targets::load_target_creds(state, target.id)
        .await
        .map_err(|e| e.message().to_string())?;
    let api_url = target
        .config
        .get("apiUrl")
        .and_then(|v| v.as_str())
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .ok_or("target missing config.apiUrl")?;
    let client = pinned_client(api_url, state.config.remotes_allow_private)
        .await
        .map_err(|e| e.0)?;

    let mut drifted = Vec::new();
    let mut to_remediate = Vec::new();
    for doc in docs {
        let (coll, name) = kube_collection_path(doc, &app.namespace)?;
        let mut req = client.get(format!("{api_url}{coll}/{name}"));
        if !creds.token.is_empty() {
            req = req.bearer_auth(&creds.token);
        }
        let resp = req.send().await.map_err(|e| format!("fetch {name}: {e}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            drifted.push(drift_item(
                doc,
                &app.namespace,
                "missing_in_cluster",
                vec![],
            ));
            to_remediate.push(doc.clone());
        } else if resp.status().is_success() {
            let live: Value = resp.json().await.unwrap_or(Value::Null);
            let fields = diff_kubernetes_resource(doc, &live);
            if !fields.is_empty() {
                drifted.push(drift_item(doc, &app.namespace, "spec_drift", fields));
                to_remediate.push(doc.clone());
            }
        } else {
            return Err(format!("cluster GET {name} returned {}", resp.status()));
        }
    }
    Ok((drifted, to_remediate))
}

pub async fn reconcile_one_app(
    state: &AppState,
    app: &GitopsApp,
    action: &str,
    apply_all: bool,
    allow_remediate: bool,
) -> Result<(GitopsApp, GitopsSyncEvent), String> {
    let (sha, docs) = match load_repo_yaml_docs(state, app).await {
        Ok(v) => v,
        Err(err) => {
            return state
                .store
                .record_gitops_sync(app.id, String::new(), action, "failed", 0, vec![], err)
                .await
                .map_err(|e| e.to_string());
        }
    };
    let count = docs.len() as i64;
    let target = super::targets::load_project_target(state, app.project_id, app.target_id, true)
        .await
        .map_err(|e| e.message().to_string())?;
    let creds = super::targets::load_target_creds(state, target.id)
        .await
        .map_err(|e| e.message().to_string())?;
    let allow = state.config.remotes_allow_private;

    if apply_all {
        return match apply_kubernetes_docs(&target.config, &creds, &app.namespace, &docs, allow)
            .await
        {
            Ok(msg) => state
                .store
                .record_gitops_sync(app.id, sha, action, "synced", count, vec![], msg)
                .await
                .map_err(|e| e.to_string()),
            Err(err) => state
                .store
                .record_gitops_sync(app.id, sha, action, "failed", count, vec![], err)
                .await
                .map_err(|e| e.to_string()),
        };
    }

    match inspect_cluster_drift(state, app, &docs).await {
        Ok((drifted, remediate_docs)) => {
            if drifted.is_empty() {
                state
                    .store
                    .record_gitops_sync(
                        app.id,
                        sha,
                        action,
                        "synced",
                        count,
                        vec![],
                        "In sync with Git".into(),
                    )
                    .await
                    .map_err(|e| e.to_string())
            } else if allow_remediate {
                match apply_kubernetes_docs(
                    &target.config,
                    &creds,
                    &app.namespace,
                    &remediate_docs,
                    allow,
                )
                .await
                {
                    Ok(msg) => state
                        .store
                        .record_gitops_sync(
                            app.id,
                            sha,
                            "remediate",
                            "remediated",
                            count,
                            drifted,
                            format!("Remediated drift: {msg}"),
                        )
                        .await
                        .map_err(|e| e.to_string()),
                    Err(err) => state
                        .store
                        .record_gitops_sync(app.id, sha, "remediate", "failed", count, drifted, err)
                        .await
                        .map_err(|e| e.to_string()),
                }
            } else {
                state
                    .store
                    .record_gitops_sync(
                        app.id,
                        sha,
                        action,
                        "out_of_sync",
                        count,
                        drifted.clone(),
                        format!("{} drifted resource(s) detected", drifted.len()),
                    )
                    .await
                    .map_err(|e| e.to_string())
            }
        }
        Err(err) => state
            .store
            .record_gitops_sync(app.id, sha, action, "failed", count, vec![], err)
            .await
            .map_err(|e| e.to_string()),
    }
}

pub async fn maintenance(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(15));
    loop {
        tick.tick().await;
        let Ok(due) = state.store.due_gitops_apps(now_millis()).await else {
            continue;
        };
        for app in due {
            let remediate = app.self_heal;
            if let Err(e) = reconcile_one_app(&state, &app, "reconcile", false, remediate).await {
                tracing::warn!(app_id = app.id, "gitops reconcile failed: {e}");
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// GitOps HTTP handlers

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GitopsAppInput {
    pub slug: Option<String>,
    pub name: String,
    pub repo_id: i64,
    pub target_id: i64,
    #[serde(default)]
    pub environment_id: Option<i64>,
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default = "default_path")]
    pub path: String,
    #[serde(default = "default_ns")]
    pub namespace: String,
    #[serde(default = "yes")]
    pub auto_sync: bool,
    #[serde(default)]
    pub prune: bool,
    #[serde(default = "yes")]
    pub self_heal: bool,
    #[serde(default = "default_interval")]
    pub interval_seconds: i64,
}

fn default_branch() -> String {
    "main".into()
}
fn default_path() -> String {
    "manifests".into()
}
fn default_ns() -> String {
    "default".into()
}
fn default_interval() -> i64 {
    60
}
fn yes() -> bool {
    true
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitopsAppDetail {
    #[serde(flatten)]
    pub app: GitopsApp,
    pub events: Vec<GitopsSyncEvent>,
}

pub async fn list_apps(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<GitopsApp>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(state.store.list_gitops_apps(project.id).await?))
}

pub async fn get_app(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<GitopsAppDetail>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let app = state.store.get_gitops_app(project.id, id).await?;
    let events = state.store.list_gitops_events(app.id).await?;
    Ok(Json(GitopsAppDetail { app, events }))
}

pub async fn create_app(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<GitopsAppInput>,
) -> ApiResult<(StatusCode, Json<GitopsApp>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    let name = input.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    let slug = input
        .slug
        .unwrap_or_else(|| name.to_ascii_lowercase().replace(' ', "-"));
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request("invalid app slug"));
    }
    if !valid_branch(&input.branch) {
        return Err(ApiError::bad_request("invalid branch"));
    }
    if !(0..=86400).contains(&input.interval_seconds) {
        return Err(ApiError::bad_request("intervalSeconds must be 0-86400"));
    }
    let target =
        super::targets::load_project_target(&state, project.id, input.target_id, true).await?;
    if target.kind != "kubernetes" {
        return Err(ApiError::bad_request(
            "GitOps apps require a kubernetes target",
        ));
    }
    let repo = state.store.repo(input.repo_id).await?;
    if repo.project_id != project.id {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "repository not found"));
    }
    if let Some(env_id) = input.environment_id {
        state.store.get_environment(project.id, env_id).await?;
    }
    let app = state
        .store
        .create_gitops_app(NewGitopsApp {
            project_id: project.id,
            repo_id: input.repo_id,
            target_id: input.target_id,
            environment_id: input.environment_id,
            slug,
            name,
            branch: input.branch,
            path: input.path.trim().to_string(),
            namespace: input.namespace.trim().to_string(),
            auto_sync: input.auto_sync,
            prune: input.prune,
            self_heal: input.self_heal,
            interval_seconds: input.interval_seconds,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(app)))
}

pub async fn delete_app(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    state.store.delete_gitops_app(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReconcileResponse {
    pub app: GitopsApp,
    pub event: GitopsSyncEvent,
}

pub async fn sync_app(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<ReconcileResponse>> {
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let app = state.store.get_gitops_app(project.id, id).await?;
    let (app, event) = reconcile_one_app(&state, &app, "sync", true, true)
        .await
        .map_err(ApiError::bad_request)?;
    Ok(Json(ReconcileResponse { app, event }))
}

pub async fn check_app_drift(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<ReconcileResponse>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let app = state.store.get_gitops_app(project.id, id).await?;
    let (app, event) = reconcile_one_app(&state, &app, "drift_check", false, false)
        .await
        .map_err(ApiError::bad_request)?;
    Ok(Json(ReconcileResponse { app, event }))
}

pub async fn remediate_app(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<ReconcileResponse>> {
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let app = state.store.get_gitops_app(project.id, id).await?;
    let (app, event) = reconcile_one_app(&state, &app, "remediate", false, true)
        .await
        .map_err(ApiError::bad_request)?;
    Ok(Json(ReconcileResponse { app, event }))
}

// ---------------------------------------------------------------------------------------------
// Kubernetes CRD Packaging, Publishing, Versioning, Dependency Management & Custom Resources

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateCrdInput {
    pub slug: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub version: String,
    pub crd_yaml: String,
    #[serde(default)]
    pub dependencies: Vec<CrdDependency>,
    #[serde(default)]
    pub publish: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrdWithVersion {
    pub package: CrdPackage,
    pub version: CrdVersion,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrdDetailView {
    #[serde(flatten)]
    pub package: CrdPackage,
    pub versions: Vec<CrdVersion>,
}

pub async fn list_crds(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<CrdPackage>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(state.store.list_crds(project.id).await?))
}

pub async fn get_crd(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<CrdDetailView>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let package = state.store.get_crd(project.id, id).await?;
    let versions = state.store.list_crd_versions(package.id).await?;
    Ok(Json(CrdDetailView { package, versions }))
}

pub async fn create_or_add_crd_version(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<CreateCrdInput>,
) -> ApiResult<(StatusCode, Json<CrdWithVersion>)> {
    let actor = require_user(&user)?.clone();
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    let name = input.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    let slug = input
        .slug
        .unwrap_or_else(|| name.to_ascii_lowercase().replace(' ', "-"));
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request("invalid CRD slug"));
    }
    if input.version.trim().is_empty() || input.version.len() > 64 {
        return Err(ApiError::bad_request("invalid CRD version"));
    }
    let parsed = parse_and_validate_crd(&input.crd_yaml);
    if !parsed.errors.is_empty() {
        return Err(ApiError::bad_request(parsed.errors.join("; ")));
    }
    let (package, version) = state
        .store
        .upsert_crd_package_and_version(
            project.id,
            slug,
            name,
            parsed.group,
            parsed.kind,
            parsed.plural,
            parsed.scope,
            input.description.trim().to_string(),
            input.version.trim().to_string(),
            input.crd_yaml,
            parsed.open_api_schema,
            input.dependencies,
            true,
            vec![],
            input.publish,
            Some(actor.id),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(CrdWithVersion { package, version }),
    ))
}

pub async fn publish_crd_version(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id, ver)): Path<(String, i64, String)>,
) -> ApiResult<Json<CrdVersion>> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    let _ = state.store.get_crd(project.id, id).await?;
    Ok(Json(state.store.publish_crd_version(id, &ver).await?))
}

pub async fn download_crd_version(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id, ver)): Path<(String, i64, String)>,
) -> ApiResult<Response> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let pkg = state.store.get_crd(project.id, id).await?;
    let v = state.store.get_crd_version(pkg.id, &ver).await?;
    let filename = format!("{}-{}.yaml", pkg.slug, v.version);
    Ok((
        [
            (header::CONTENT_TYPE, "application/yaml".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        v.crd_yaml,
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InstallCrdInput {
    pub target_id: i64,
    pub version: Option<String>,
}

pub async fn install_crd(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<InstallCrdInput>,
) -> ApiResult<Json<CrdInstallation>> {
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let pkg = state.store.get_crd(project.id, id).await?;
    let ver_str = input.version.unwrap_or_else(|| pkg.latest_version.clone());
    let ver = state.store.get_crd_version(pkg.id, &ver_str).await?;
    let target =
        super::targets::load_project_target(&state, project.id, input.target_id, true).await?;
    if target.kind != "kubernetes" {
        return Err(ApiError::bad_request("CRDs require a kubernetes target"));
    }

    // Check CRD dependencies on target cluster!
    let installed_on_target = state
        .store
        .list_crd_installations(project.id, Some(target.id))
        .await?;
    for dep in &ver.dependencies {
        let found = installed_on_target
            .iter()
            .find(|inst| inst.crd_slug == dep.crd_slug && inst.status != "uninstalled");
        match found {
            None => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!(
                        "missing CRD dependency {:?} (>= {}) on target {:?}",
                        dep.crd_slug, dep.min_version, target.name
                    ),
                ));
            }
            Some(inst) if !version_satisfies(&inst.version, &dep.min_version) => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!(
                        "CRD dependency {:?} version {} does not satisfy >= {}",
                        dep.crd_slug, inst.version, dep.min_version
                    ),
                ));
            }
            Some(_) => {}
        }
    }

    // Apply CRD YAML to cluster API (/apis/apiextensions.k8s.io/v1/customresourcedefinitions).
    let creds = super::targets::load_target_creds(&state, target.id).await?;
    let api_url = target
        .config
        .get("apiUrl")
        .and_then(|v| v.as_str())
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("target missing config.apiUrl"))?;
    let client = pinned_client(api_url, state.config.remotes_allow_private)
        .await
        .map_err(|e| ApiError::bad_request(e.0))?;
    let crd_json: Value = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&ver.crd_yaml)
        .ok()
        .and_then(|v| serde_json::to_value(v).ok())
        .ok_or_else(|| ApiError::bad_request("invalid CRD YAML"))?;
    let coll = format!("{api_url}/apis/apiextensions.k8s.io/v1/customresourcedefinitions");
    let mut req = client.post(&coll).json(&crd_json);
    if !creds.token.is_empty() {
        req = req.bearer_auth(&creds.token);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| ApiError::bad_request(format!("apply CRD failed: {e}")))?;
    if resp.status() == reqwest::StatusCode::CONFLICT {
        let crd_name = format!("{}.{}", pkg.plural, pkg.group_name);
        let mut put_req = client.put(format!("{coll}/{crd_name}")).json(&crd_json);
        if !creds.token.is_empty() {
            put_req = put_req.bearer_auth(&creds.token);
        }
        let put_resp = put_req
            .send()
            .await
            .map_err(|e| ApiError::bad_request(format!("upgrade CRD failed: {e}")))?;
        if !put_resp.status().is_success() {
            return Err(ApiError::bad_request(format!(
                "cluster CRD upgrade returned {}",
                put_resp.status()
            )));
        }
    } else if !resp.status().is_success() {
        return Err(ApiError::bad_request(format!(
            "cluster CRD install returned {}",
            resp.status()
        )));
    }

    let was_installed = installed_on_target.iter().any(|i| i.crd_id == pkg.id);
    let inst_status = if was_installed {
        "upgraded"
    } else {
        "installed"
    };
    let rec = state
        .store
        .record_crd_installation(
            project.id,
            pkg.id,
            target.id,
            ver.version,
            inst_status,
            format!("CRD {} {inst_status} on {}", pkg.kind, target.name),
        )
        .await?;
    Ok(Json(rec))
}

pub async fn list_crd_installations(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<CrdInstallation>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(
        state.store.list_crd_installations(project.id, None).await?,
    ))
}

pub async fn delete_crd(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    state.store.delete_crd_package(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeployCrInput {
    pub crd_id: i64,
    pub target_id: i64,
    #[serde(default = "default_ns")]
    pub namespace: String,
    pub cr_yaml: String,
}

pub async fn deploy_custom_resource(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<DeployCrInput>,
) -> ApiResult<(StatusCode, Json<CustomResourceRecord>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let pkg = state.store.get_crd(project.id, input.crd_id).await?;
    let target =
        super::targets::load_project_target(&state, project.id, input.target_id, true).await?;
    let ver = state
        .store
        .get_crd_version(pkg.id, &pkg.latest_version)
        .await?;
    let (ok, errors, parsed) = validate_custom_resource(
        &input.cr_yaml,
        &pkg.group_name,
        &pkg.kind,
        &ver.open_api_schema,
    );
    if !ok {
        return Err(ApiError::bad_request(format!(
            "Custom Resource validation failed: {}",
            errors.join("; ")
        )));
    }
    let cr_json = parsed.ok_or_else(|| ApiError::bad_request("invalid CR YAML"))?;
    let cr_name = cr_json
        .get("metadata")
        .and_then(|m| m.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or("resource")
        .to_string();
    let api_ver = cr_json
        .get("apiVersion")
        .and_then(|v| v.as_str())
        .unwrap_or(&pkg.group_name);
    let ns = input.namespace.trim().to_string();
    let path_suffix = if pkg.scope == "Namespaced" {
        format!("/apis/{api_ver}/namespaces/{ns}/{}", pkg.plural)
    } else {
        format!("/apis/{api_ver}/{}", pkg.plural)
    };
    let creds = super::targets::load_target_creds(&state, target.id).await?;
    let api_url = target
        .config
        .get("apiUrl")
        .and_then(|v| v.as_str())
        .map(|s| s.trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("target missing config.apiUrl"))?;
    let client = pinned_client(api_url, state.config.remotes_allow_private)
        .await
        .map_err(|e| ApiError::bad_request(e.0))?;
    let mut req = client
        .post(format!("{api_url}{path_suffix}"))
        .json(&cr_json);
    if !creds.token.is_empty() {
        req = req.bearer_auth(&creds.token);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| ApiError::bad_request(format!("apply custom resource: {e}")))?;
    if !resp.status().is_success() {
        return Err(ApiError::bad_request(format!(
            "cluster returned {} for custom resource",
            resp.status()
        )));
    }
    let rec = state
        .store
        .upsert_custom_resource(
            project.id,
            pkg.id,
            target.id,
            ns,
            cr_name,
            input.cr_yaml,
            true,
            vec![],
            "applied",
            true,
            format!("Applied {} to {}", pkg.kind, target.name),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(rec)))
}

pub async fn list_custom_resources(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<CustomResourceRecord>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(state.store.list_custom_resources(project.id).await?))
}

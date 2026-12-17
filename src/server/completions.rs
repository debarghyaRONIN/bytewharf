//! HTTP handlers for platform completion features:
//! - Project/UI Git LFS File Locking API
//! - Built-in Runner Autoscaler & Executor Management
//! - Shared Cross-Runner Docker/OCI Layer Cache

use std::path::PathBuf;

use axum::Json;
use axum::body::Body;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use super::api::{ApiResult, load_project, load_repo, load_repo_access, require_user};
use super::ci::{job_run, require_site_admin};
use super::{ApiError, AppState, CurrentUser, JsonBody};
use crate::access::Perm;
use crate::completions::{
    evaluate_runner_autoscale, normalize_executor, runner_matches_executor, valid_layer_digest,
    valid_lfs_lock_path,
};
use crate::pipeline::Job;
use crate::store::{
    CreateLfsLockResult, NewLayerCacheEntry, NewRunnerAutoscalePolicy, ProvisionedRunner,
    RunnerAutoscalePolicy, StoreError, now_millis,
};

const MAX_LAYER_BYTES: i64 = 4 * 1024 * 1024 * 1024;
const DEFAULT_LAYER_TTL_MS: i64 = 14 * 24 * 60 * 60 * 1000;

// ---------------------------------------------------------------------------------------------
// 1. Project-scoped Git LFS File Locking REST Endpoints

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateRepoLfsLockInput {
    pub path: String,
    #[serde(default)]
    pub ref_name: String,
}

#[derive(Deserialize, Default)]
pub struct DeleteRepoLfsLockQuery {
    #[serde(default)]
    pub force: bool,
}

pub async fn list_repo_lfs_locks(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo_slug)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let (_p, repo) = load_repo(&state, &user, &project, &repo_slug, Perm::Read).await?;
    let (locks, next_cursor) = state
        .store
        .list_lfs_locks(repo.id, None, None, None, 200)
        .await?;
    Ok(Json(json!({ "locks": locks, "nextCursor": next_cursor })))
}

pub async fn create_repo_lfs_lock(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo_slug)): Path<(String, String)>,
    JsonBody(input): JsonBody<CreateRepoLfsLockInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let u = require_user(&user)?;
    let (_p, repo) = load_repo(&state, &user, &project, &repo_slug, Perm::CodeWrite).await?;
    let path = valid_lfs_lock_path(&input.path).map_err(ApiError::bad_request)?;
    match state
        .store
        .create_lfs_lock(repo.id, path, u.id, u.username.clone(), input.ref_name)
        .await?
    {
        CreateLfsLockResult::Created(lock) => {
            Ok((StatusCode::CREATED, Json(json!({ "lock": lock }))))
        }
        CreateLfsLockResult::AlreadyLocked(lock) => Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("{} is already locked by {}", lock.path, lock.owner.name),
        )),
    }
}

pub async fn unlock_repo_lfs_lock(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo_slug, lock_id)): Path<(String, String, i64)>,
    Query(q): Query<DeleteRepoLfsLockQuery>,
) -> ApiResult<Json<Value>> {
    let u = require_user(&user)?;
    let (_p, repo, access) =
        load_repo_access(&state, &user, &project, &repo_slug, Perm::CodeWrite).await?;
    let can_force = u.is_admin || access.has(Perm::ProjectManage);
    match state
        .store
        .delete_lfs_lock(repo.id, lock_id, u.id, can_force, q.force)
        .await?
    {
        Ok(lock) => Ok(Json(json!({ "lock": lock }))),
        Err(msg) => Err(ApiError::new(StatusCode::FORBIDDEN, msg)),
    }
}

// ---------------------------------------------------------------------------------------------
// 2. Built-in Runner Autoscaler

fn default_executor() -> String {
    "docker".into()
}
fn default_max_runners() -> i64 {
    10
}
fn default_target_ratio() -> i64 {
    1
}
fn default_cooldown() -> i64 {
    60
}
fn default_idle() -> i64 {
    300
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunnerAutoscalePolicyInput {
    pub name: String,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default = "default_executor")]
    pub executor: String,
    #[serde(default)]
    pub min_runners: i64,
    #[serde(default = "default_max_runners")]
    pub max_runners: i64,
    #[serde(default = "default_target_ratio")]
    pub target_jobs_per_runner: i64,
    #[serde(default = "default_cooldown")]
    pub cooldown_seconds: i64,
    #[serde(default = "default_idle")]
    pub scale_down_idle_seconds: i64,
    #[serde(default)]
    pub image_or_template: String,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// The machines the webhook provisions sandbox jobs (see isolated runners).
    #[serde(default)]
    pub isolated: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoscalerTickReport {
    pub evaluated_policies: usize,
    pub provisioned: Vec<ProvisionedRunner>,
    pub terminated: Vec<String>,
    pub decisions: Vec<Value>,
}

pub async fn autoscaler_overview(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Value>> {
    require_site_admin(&user)?;
    let policies = state.store.list_runner_autoscale_policies().await?;
    let managed = state.store.list_managed_runners().await?;
    let events = state.store.list_runner_autoscale_events().await?;
    let queued = state.store.queued_jobs().await?;
    Ok(Json(json!({
        "policies": policies,
        "managedRunners": managed,
        "events": events,
        "queuedJobs": queued.len(),
        "supportedExecutors": crate::completions::VALID_EXECUTORS,
    })))
}

pub async fn upsert_autoscaler_policy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<RunnerAutoscalePolicyInput>,
) -> ApiResult<(StatusCode, Json<RunnerAutoscalePolicy>)> {
    require_site_admin(&user)?;
    let name = input.name.trim().to_string();
    if !super::valid_slug(&name) {
        return Err(ApiError::bad_request(
            "policy name must be 1-63 lowercase letters, digits, '.', '-' or '_'",
        ));
    }
    let executor = normalize_executor(&input.executor).map_err(ApiError::bad_request)?;
    let mut labels: Vec<String> = input
        .labels
        .into_iter()
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| !l.is_empty())
        .take(20)
        .collect();
    labels.sort();
    labels.dedup();
    if let Some(bad) = labels.iter().find(|l| !crate::pipeline::valid_label(l)) {
        return Err(ApiError::bad_request(format!(
            "{bad:?} is not a valid label"
        )));
    }
    if input.min_runners < 0 || input.max_runners < input.min_runners || input.max_runners > 500 {
        return Err(ApiError::bad_request(
            "minRunners must be >= 0 and maxRunners must be between minRunners and 500",
        ));
    }
    let webhook_url = input.webhook_url.trim().to_string();
    if input.isolated && webhook_url.is_empty() {
        return Err(ApiError::bad_request(
            "the built-in autoscaler starts runners on this server's machine, which is not \
             isolated; set a provisioning webhook that starts isolated machines",
        ));
    }
    if !webhook_url.is_empty() {
        crate::gitrepo::resolve_url(&webhook_url, state.config.remotes_allow_private)
            .await
            .map_err(ApiError::bad_request)?;
    }
    let saved = state
        .store
        .upsert_runner_autoscale_policy(NewRunnerAutoscalePolicy {
            name,
            labels,
            executor,
            min_runners: input.min_runners,
            max_runners: input.max_runners,
            target_jobs_per_runner: input.target_jobs_per_runner.clamp(1, 32),
            cooldown_seconds: input.cooldown_seconds.clamp(0, 3600),
            scale_down_idle_seconds: input.scale_down_idle_seconds.clamp(0, 86_400),
            image_or_template: input.image_or_template.trim().to_string(),
            webhook_url,
            enabled: input.enabled,
            isolated: input.isolated,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(saved)))
}

pub async fn delete_autoscaler_policy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_site_admin(&user)?;
    state.store.delete_runner_autoscale_policy(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn tick_runner_autoscaler(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<AutoscalerTickReport>> {
    require_site_admin(&user)?;
    let uid = require_user(&user)?.id;
    let report = run_runner_autoscaler_cycle(&state, Some(uid)).await?;
    Ok(Json(report))
}

/// Evaluates all enabled built-in runner autoscale policies against queued jobs and
/// provisions or drains managed ephemeral runners accordingly.
pub async fn run_runner_autoscaler_cycle(
    state: &AppState,
    actor_id: Option<i64>,
) -> Result<AutoscalerTickReport, StoreError> {
    let policies = state.store.list_runner_autoscale_policies().await?;
    if policies.is_empty() {
        return Ok(AutoscalerTickReport {
            evaluated_policies: 0,
            provisioned: Vec::new(),
            terminated: Vec::new(),
            decisions: Vec::new(),
        });
    }
    let queued = state.store.queued_jobs().await?;
    let mut managed = state.store.list_managed_runners().await?;
    if reap_local_runners(state, &policies, &managed).await? {
        managed = state.store.list_managed_runners().await?;
    }
    let busy = state.store.busy_jobs().await?;
    let now = now_millis();

    let created_by = match actor_id {
        Some(id) => id,
        None => {
            // Fallback to first admin user if triggered in background upkeep
            let Ok(users) = state.store.list_users().await else {
                return Ok(AutoscalerTickReport {
                    evaluated_policies: 0,
                    provisioned: Vec::new(),
                    terminated: Vec::new(),
                    decisions: Vec::new(),
                });
            };
            let Some(admin) = users.into_iter().find(|u| u.is_admin) else {
                return Ok(AutoscalerTickReport {
                    evaluated_policies: 0,
                    provisioned: Vec::new(),
                    terminated: Vec::new(),
                    decisions: Vec::new(),
                });
            };
            admin.id
        }
    };

    let busy_ids: std::collections::HashSet<i64> = busy.iter().map(|b| b.runner_id).collect();
    let parsed_jobs: Vec<(Job, i64)> = queued
        .iter()
        .filter_map(|q| {
            serde_json::from_str::<Job>(&q.spec)
                .ok()
                .map(|j| (j, q.project_id))
        })
        .collect();
    let org = state.settings.get().await;

    let mut provisioned = Vec::new();
    let mut terminated = Vec::new();
    let mut decisions = Vec::new();

    for p in policies.iter().filter(|p| p.enabled) {
        let matching_jobs = parsed_jobs
            .iter()
            .filter(|(j, project_id)| {
                org.runner_may_take(p.isolated && !p.webhook_url.is_empty(), *project_id)
                    && j.runs_on().iter().all(|l| p.labels.contains(l))
                    && runner_matches_executor(&p.executor, j.executor())
            })
            .count();

        let policy_managed: Vec<_> = managed.iter().filter(|m| m.policy_id == p.id).collect();
        let active_managed = policy_managed.len() as i64;
        let idle_candidates = policy_managed
            .iter()
            .filter(|m| !busy_ids.contains(&m.runner_id))
            .count() as i64;
        let in_cooldown = p
            .last_scaled_at
            .is_some_and(|t| now - t < p.cooldown_seconds * 1000);

        let d = evaluate_runner_autoscale(
            matching_jobs,
            active_managed,
            p.min_runners,
            p.max_runners,
            p.target_jobs_per_runner,
            in_cooldown,
            idle_candidates,
        );
        decisions.push(json!({
            "policyId": p.id,
            "policyName": p.name,
            "matchingQueuedJobs": matching_jobs,
            "activeManaged": active_managed,
            "decision": d,
        }));

        if d.action == "scale_up" && d.delta > 0 {
            for step_i in 0..d.delta {
                let pr = state
                    .store
                    .provision_managed_runner(
                        p,
                        created_by,
                        matching_jobs as i64,
                        active_managed + step_i,
                        active_managed + step_i + 1,
                        d.reason.clone(),
                    )
                    .await?;
                if p.webhook_url.is_empty() {
                    if let Err(e) = start_local_runner(
                        state,
                        p,
                        &pr.managed.name,
                        pr.managed.runner_id,
                        &pr.token,
                    )
                    .await
                    {
                        tracing::error!(
                            "autoscaler: could not start runner {}: {e:#}",
                            pr.managed.name
                        );
                        state
                            .store
                            .retire_managed_runner(
                                pr.managed.runner_id,
                                format!("could not start the runner: {e:#}"),
                            )
                            .await?;
                        continue;
                    }
                } else if let Ok(client) = crate::connectors::pinned_client(
                    &p.webhook_url,
                    state.config.remotes_allow_private,
                )
                .await
                {
                    let _ = client
                        .post(&p.webhook_url)
                        .json(&json!({
                            "action": "provision",
                            "policy": p.name,
                            "executor": p.executor,
                            "labels": p.labels,
                            "imageOrTemplate": p.image_or_template,
                            "runnerName": pr.managed.name,
                            "runnerToken": pr.token,
                            "serverUrl": state.config.base_url,
                        }))
                        .send()
                        .await;
                }
                provisioned.push(pr);
            }
        } else if d.action == "scale_down" && d.delta < 0 {
            let count = (-d.delta) as usize;
            let removed = state
                .store
                .terminate_idle_managed_runners(
                    p.id,
                    count,
                    matching_jobs as i64,
                    active_managed,
                    d.new_desired,
                    d.reason.clone(),
                )
                .await?;
            for name in &removed {
                stop_local_runner(name).await;
            }
            if !p.webhook_url.is_empty()
                && !removed.is_empty()
                && let Ok(client) = crate::connectors::pinned_client(
                    &p.webhook_url,
                    state.config.remotes_allow_private,
                )
                .await
            {
                let _ = client
                    .post(&p.webhook_url)
                    .json(&json!({
                        "action": "terminate",
                        "policy": p.name,
                        "runners": removed,
                    }))
                    .send()
                    .await;
            }
            terminated.extend(removed);
        }
    }

    Ok(AutoscalerTickReport {
        evaluated_policies: decisions.len(),
        provisioned,
        terminated,
        decisions,
    })
}

// ---------------------------------------------------------------------------------------------
// Built-in provider: runner processes started on this machine.

/// Runner processes the built-in autoscaler started, by runner name.
static LOCAL_RUNNERS: std::sync::LazyLock<
    tokio::sync::Mutex<std::collections::HashMap<String, (i64, tokio::process::Child)>>,
> = std::sync::LazyLock::new(Default::default);

fn runner_binary(state: &AppState) -> PathBuf {
    if let Some(p) = &state.config.runner_binary {
        return p.clone();
    }
    let name = format!("bytewharf-runner{}", std::env::consts::EXE_SUFFIX);
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.join(&name)))
        .unwrap_or_else(|| PathBuf::from(name))
}

/// Starts an ephemeral `bytewharf-runner` for a policy without a provisioning webhook. It
/// claims one job matching the policy's labels and executor, runs it and exits.
async fn start_local_runner(
    state: &AppState,
    policy: &crate::store::RunnerAutoscalePolicy,
    name: &str,
    runner_id: i64,
    token: &str,
) -> anyhow::Result<()> {
    let logs = state.config.data_dir.join("autoscaler");
    tokio::fs::create_dir_all(&logs).await?;
    let log = std::fs::File::create(logs.join(format!("{name}.log")))?;
    let child = tokio::process::Command::new(runner_binary(state))
        .env("BYTEWHARF_URL", &state.config.base_url)
        .env("BYTEWHARF_RUNNER_TOKEN", token)
        .env("BYTEWHARF_RUNNER_LABELS", policy.labels.join(","))
        .env("BYTEWHARF_RUNNER_EXECUTOR", &policy.executor)
        .env("BYTEWHARF_RUNNER_EPHEMERAL", "1")
        .env("BYTEWHARF_DOCKER", &state.config.docker)
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()?;
    LOCAL_RUNNERS
        .lock()
        .await
        .insert(name.to_string(), (runner_id, child));
    Ok(())
}

/// Retires managed runners of built-in policies whose process has ended or is unknown (the
/// server restarted), so the next decision counts only runners that can take work.
async fn reap_local_runners(
    state: &AppState,
    policies: &[crate::store::RunnerAutoscalePolicy],
    managed: &[crate::store::ManagedRunnerRecord],
) -> Result<bool, StoreError> {
    let mut gone = Vec::new();
    {
        let mut local = LOCAL_RUNNERS.lock().await;
        local.retain(|_, (rid, child)| match child.try_wait() {
            Ok(Some(_)) | Err(_) => {
                gone.push(*rid);
                false
            }
            Ok(None) => true,
        });
        for m in managed {
            let built_in = policies
                .iter()
                .any(|p| p.id == m.policy_id && p.webhook_url.is_empty());
            if built_in && !local.contains_key(&m.name) && !gone.contains(&m.runner_id) {
                gone.push(m.runner_id);
            }
        }
    }
    for rid in &gone {
        state
            .store
            .retire_managed_runner(*rid, "runner process exited".into())
            .await?;
    }
    Ok(!gone.is_empty())
}

async fn stop_local_runner(name: &str) {
    if let Some((_, mut child)) = LOCAL_RUNNERS.lock().await.remove(name) {
        let _ = child.kill().await;
    }
}

// ---------------------------------------------------------------------------------------------
// 3. Shared Cross-Runner Docker / OCI Layer Cache

fn layer_blob_path(state: &AppState, digest: &str) -> PathBuf {
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    state.config.layer_cache_dir().join("blobs").join(hex)
}

#[derive(Deserialize, Default)]
pub struct LayerCacheQuery {
    pub scope: Option<String>,
}

/// `GET /runner/job/layer-cache`: returns shared Docker/OCI layer entries cached for this project.
pub async fn list_job_layer_cache(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LayerCacheQuery>,
) -> ApiResult<Json<Value>> {
    let (run, _job) = job_run(&state, &headers).await?;
    let project_id = state.store.repo_project_id(run.repo_id).await?;
    let entries = state
        .store
        .list_docker_layer_caches(project_id, q.scope)
        .await?;
    Ok(Json(json!({ "layers": entries })))
}

/// `PUT /runner/job/layer-cache/{scope_key}/{digest}`: streams and verifies a layer blob across runners.
pub async fn put_job_layer_cache(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((scope_key, digest)): Path<(String, String)>,
    req: Request,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (run, job) = job_run(&state, &headers).await?;
    if !valid_layer_digest(&digest) {
        return Err(ApiError::bad_request(
            "layer digest must be sha256:<64-hex-chars>",
        ));
    }
    let scope = scope_key.trim().to_string();
    if scope.is_empty() || scope.len() > 200 {
        return Err(ApiError::bad_request("scope_key must be 1-200 characters"));
    }
    let project_id = state.store.repo_project_id(run.repo_id).await?;
    let tmp_dir = state.config.layer_cache_dir().join("tmp");
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut rand_name = [0u8; 12];
    rand::fill(&mut rand_name);
    let tmp = tmp_dir.join(hex::encode(rand_name));

    let media_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .unwrap_or("application/vnd.oci.image.layer.v1.tar+gzip")
        .to_string();

    let mut file = tokio::fs::File::create(&tmp)
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut size: i64 = 0;
    let mut stream = req.into_body().into_data_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = match chunk {
            Ok(c) => c,
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(ApiError::bad_request(format!("read layer stream: {e}")));
            }
        };
        size += chunk.len() as i64;
        if size > MAX_LAYER_BYTES {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "layer blob exceeds limit",
            ));
        }
        hasher.update(&chunk);
        if let Err(e) = file.write_all(&chunk).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                e.to_string(),
            ));
        }
    }
    let _ = file.flush().await;
    drop(file);

    let actual_digest = format!("sha256:{}", hex::encode(hasher.finalize()));
    if actual_digest != digest {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("layer digest mismatch: expected {digest}, got {actual_digest}"),
        ));
    }
    if let Err(e) = super::operations::check_storage_quota(&state, project_id, size).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e);
    }

    let dest = layer_blob_path(&state, &digest);
    if let Some(parent) = dest.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    if let Err(e) = tokio::fs::rename(&tmp, &dest).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        if !dest.exists() {
            return Err(ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                e.to_string(),
            ));
        }
    }

    let (_run, _job) = (&run, &job);
    let saved = state
        .store
        .put_docker_layer_cache(NewLayerCacheEntry {
            project_id,
            scope_key: scope,
            layer_digest: digest,
            media_type,
            size_bytes: size,
            source_runner_id: None,
            ttl_ms: DEFAULT_LAYER_TTL_MS,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(json!({ "layer": saved }))))
}

/// `GET /runner/job/layer-cache/blobs/{digest}`: streams a cached layer blob to another runner.
pub async fn get_job_layer_cache_blob(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(digest): Path<String>,
) -> ApiResult<Response> {
    let (run, _job) = job_run(&state, &headers).await?;
    if !valid_layer_digest(&digest) {
        return Err(ApiError::bad_request(
            "layer digest must be sha256:<64-hex-chars>",
        ));
    }
    let project_id = state.store.repo_project_id(run.repo_id).await?;
    let Some(entry) = state
        .store
        .hit_docker_layer_cache(project_id, digest.clone())
        .await?
    else {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "layer not cached"));
    };
    let file = tokio::fs::File::open(layer_blob_path(&state, &digest))
        .await
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "layer blob missing on disk"))?;
    let len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, entry.media_type),
            (header::CONTENT_LENGTH, len.to_string()),
            (
                "x-layer-hit-count".parse().unwrap(),
                entry.hit_count.to_string(),
            ),
        ],
        Body::from_stream(tokio_util::io::ReaderStream::new(file)),
    )
        .into_response())
}

pub async fn list_project_layer_caches(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    Query(q): Query<LayerCacheQuery>,
) -> ApiResult<Json<Value>> {
    let (project, _access) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let entries = state
        .store
        .list_docker_layer_caches(project.id, q.scope)
        .await?;
    let total_bytes: i64 = entries.iter().map(|e| e.size_bytes).sum();
    let total_hits: i64 = entries.iter().map(|e| e.hit_count).sum();
    Ok(Json(json!({
        "entries": entries,
        "totalBytes": total_bytes,
        "totalHits": total_hits,
    })))
}

pub async fn delete_project_layer_cache(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _access) =
        load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    if let Some(orphan) = state
        .store
        .delete_docker_layer_cache(project.id, id)
        .await?
    {
        let _ = tokio::fs::remove_file(layer_blob_path(&state, &orphan)).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn prune_project_layer_caches(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Value>> {
    let (project, _access) =
        load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    let (deleted, orphans) = state.store.prune_docker_layer_caches(project.id).await?;
    for d in orphans {
        let _ = tokio::fs::remove_file(layer_blob_path(&state, &d)).await;
    }
    Ok(Json(json!({ "deleted": deleted })))
}

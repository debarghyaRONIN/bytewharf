//! Platform operations: full & per-repository backups/restoration, data retention policies,
//! resource quotas & isolation defaults, usage metering, concurrent execution checks, system
//! health & upgrade management, and on-prem / private-cloud / Kubernetes deployment manifests.

use std::path::{Component, Path, PathBuf};

use axum::Json;
use axum::body::Body;
use axum::extract::{Extension, Path as ApiPath, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::io::ReaderStream;

use super::api::{ApiResult, load_project, load_repo, require_user};
use super::identity::require_org;
use super::{ApiError, AppState, CurrentUser, JsonBody};
use crate::access::Perm;
use crate::pipeline;
use crate::store::{
    BackupRecord, NewBackup, ProjectQuota, ProjectStoreUsage, RetentionPolicy, SystemDbStats,
    now_millis,
};

const MS_PER_DAY: i64 = 24 * 60 * 60 * 1000;
const ONLINE_RUNNER_MS: i64 = 90 * 1000;

// ---------------------------------------------------------------------------------------------
// Quotas, isolation & usage metering

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EffectiveQuota {
    pub max_repos: i64,
    pub max_storage_bytes: i64,
    pub max_concurrent_runs: i64,
    pub max_workspaces: i64,
    pub default_job_cpus: String,
    pub default_job_memory: String,
    pub source: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectUsageView {
    pub project_id: i64,
    pub project_slug: String,
    pub project_name: String,
    pub repos_count: i64,
    pub active_runs_count: i64,
    pub total_runs_count: i64,
    pub workspaces_count: i64,
    pub git_bytes: i64,
    pub lfs_bytes: i64,
    pub registry_bytes: i64,
    pub build_files_bytes: i64,
    pub snapshot_bytes: i64,
    pub total_storage_bytes: i64,
    pub quota: EffectiveQuota,
    pub retention: RetentionPolicy,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgUsageView {
    pub projects: Vec<ProjectUsageView>,
    pub totals: UsageTotals,
}

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct UsageTotals {
    pub projects: usize,
    pub repos: i64,
    pub active_runs: i64,
    pub workspaces: i64,
    pub git_bytes: i64,
    pub lfs_bytes: i64,
    pub registry_bytes: i64,
    pub build_files_bytes: i64,
    pub snapshot_bytes: i64,
    pub total_storage_bytes: i64,
    pub backups_bytes: i64,
}

pub async fn effective_quota(state: &AppState, project_id: i64) -> ApiResult<EffectiveQuota> {
    let org = state.settings.get().await;
    let proj = state.store.get_project_quota(project_id).await?;
    let org_storage_bytes = i64::try_from(org.default_max_storage_mb)
        .unwrap_or(0)
        .saturating_mul(1024 * 1024);
    let has_override = proj.as_ref().is_some_and(|p| {
        p.max_repos > 0
            || p.max_storage_bytes > 0
            || p.max_concurrent_runs > 0
            || p.max_workspaces > 0
            || !p.default_job_cpus.is_empty()
            || !p.default_job_memory.is_empty()
    });
    let pick = |override_val: i64, default_val: i64| -> i64 {
        if override_val > 0 {
            override_val
        } else {
            default_val
        }
    };
    let (max_repos, max_storage_bytes, max_concurrent_runs, max_workspaces, cpus, memory) =
        match proj {
            Some(p) => (
                pick(p.max_repos, i64::from(org.default_max_repos)),
                pick(p.max_storage_bytes, org_storage_bytes),
                pick(
                    p.max_concurrent_runs,
                    i64::from(org.default_max_concurrent_runs),
                ),
                pick(p.max_workspaces, i64::from(org.default_max_workspaces)),
                p.default_job_cpus,
                p.default_job_memory,
            ),
            None => (
                i64::from(org.default_max_repos),
                org_storage_bytes,
                i64::from(org.default_max_concurrent_runs),
                i64::from(org.default_max_workspaces),
                String::new(),
                String::new(),
            ),
        };
    Ok(EffectiveQuota {
        max_repos,
        max_storage_bytes,
        max_concurrent_runs,
        max_workspaces,
        default_job_cpus: cpus,
        default_job_memory: memory,
        source: if has_override { "project" } else { "org" },
    })
}

pub async fn dir_bytes(root: &Path) -> u64 {
    if !root.exists() {
        return 0;
    }
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(mut rd) = tokio::fs::read_dir(&dir).await else {
            continue;
        };
        while let Ok(Some(entry)) = rd.next_entry().await {
            let Ok(ft) = entry.file_type().await else {
                continue;
            };
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file()
                && let Ok(meta) = entry.metadata().await
            {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

async fn build_project_usage(
    state: &AppState,
    row: ProjectStoreUsage,
) -> ApiResult<ProjectUsageView> {
    let mut git_bytes = 0u64;
    for rid in &row.repo_ids {
        git_bytes = git_bytes.saturating_add(dir_bytes(&state.git.path(*rid)).await);
    }
    let git_bytes = i64::try_from(git_bytes).unwrap_or(i64::MAX);
    let total_storage_bytes = git_bytes
        .saturating_add(row.lfs_bytes)
        .saturating_add(row.registry_bytes)
        .saturating_add(row.build_files_bytes)
        .saturating_add(row.snapshot_bytes);
    let quota = effective_quota(state, row.project_id).await?;
    let retention = state
        .store
        .get_retention_policy(Some(row.project_id))
        .await?;
    Ok(ProjectUsageView {
        project_id: row.project_id,
        project_slug: row.project_slug,
        project_name: row.project_name,
        repos_count: row.repos_count,
        active_runs_count: row.active_runs_count,
        total_runs_count: row.total_runs_count,
        workspaces_count: row.workspaces_count,
        git_bytes,
        lfs_bytes: row.lfs_bytes,
        registry_bytes: row.registry_bytes,
        build_files_bytes: row.build_files_bytes,
        snapshot_bytes: row.snapshot_bytes,
        total_storage_bytes,
        quota,
        retention,
    })
}

pub async fn project_usage(state: &AppState, project_id: i64) -> ApiResult<ProjectUsageView> {
    let mut rows = state.store.project_usage_rows(Some(project_id)).await?;
    let row = rows
        .pop()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "project not found"))?;
    build_project_usage(state, row).await
}

pub async fn check_not_maintenance(state: &AppState) -> ApiResult<()> {
    if state.settings.get().await.maintenance_mode {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "the platform is currently in maintenance mode; new operations are paused",
        ));
    }
    Ok(())
}

pub async fn check_repo_quota(state: &AppState, project_id: i64) -> ApiResult<()> {
    let q = effective_quota(state, project_id).await?;
    if q.max_repos > 0 {
        let usage = project_usage(state, project_id).await?;
        if usage.repos_count >= q.max_repos {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                format!(
                    "project repository quota reached ({} / {})",
                    usage.repos_count, q.max_repos
                ),
            ));
        }
    }
    Ok(())
}

pub async fn check_run_quota(state: &AppState, project_id: i64) -> ApiResult<()> {
    let q = effective_quota(state, project_id).await?;
    if q.max_concurrent_runs > 0 {
        let usage = project_usage(state, project_id).await?;
        if usage.active_runs_count >= q.max_concurrent_runs {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                format!(
                    "project concurrent pipeline run limit reached ({} / {})",
                    usage.active_runs_count, q.max_concurrent_runs
                ),
            ));
        }
    }
    Ok(())
}

pub async fn check_workspace_quota(state: &AppState, project_id: i64) -> ApiResult<()> {
    let q = effective_quota(state, project_id).await?;
    if q.max_workspaces > 0 {
        let usage = project_usage(state, project_id).await?;
        if usage.workspaces_count >= q.max_workspaces {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                format!(
                    "project workspace quota reached ({} / {})",
                    usage.workspaces_count, q.max_workspaces
                ),
            ));
        }
    }
    Ok(())
}

/// How many more bytes the project may store, if its quota limits storage.
pub async fn remaining_storage(state: &AppState, project_id: i64) -> ApiResult<Option<u64>> {
    let q = effective_quota(state, project_id).await?;
    if q.max_storage_bytes <= 0 {
        return Ok(None);
    }
    let usage = project_usage(state, project_id).await?;
    Ok(Some(
        q.max_storage_bytes
            .saturating_sub(usage.total_storage_bytes)
            .max(0) as u64,
    ))
}

pub async fn check_storage_quota(
    state: &AppState,
    project_id: i64,
    extra_bytes: i64,
) -> ApiResult<()> {
    let q = effective_quota(state, project_id).await?;
    if q.max_storage_bytes > 0 {
        let usage = project_usage(state, project_id).await?;
        let projected = usage.total_storage_bytes.saturating_add(extra_bytes.max(0));
        if projected > q.max_storage_bytes {
            return Err(ApiError::new(
                StatusCode::INSUFFICIENT_STORAGE,
                format!(
                    "project storage quota exceeded ({} bytes used, limit {} bytes)",
                    projected, q.max_storage_bytes
                ),
            ));
        }
    }
    Ok(())
}

pub async fn get_project_usage(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    ApiPath(project): ApiPath<String>,
) -> ApiResult<Json<ProjectUsageView>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(project_usage(&state, project.id).await?))
}

pub async fn admin_usage(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<OrgUsageView>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let rows = state.store.project_usage_rows(None).await?;
    let mut projects = Vec::with_capacity(rows.len());
    let mut totals = UsageTotals {
        projects: rows.len(),
        ..Default::default()
    };
    for r in rows {
        let view = build_project_usage(&state, r).await?;
        totals.repos += view.repos_count;
        totals.active_runs += view.active_runs_count;
        totals.workspaces += view.workspaces_count;
        totals.git_bytes += view.git_bytes;
        totals.lfs_bytes += view.lfs_bytes;
        totals.registry_bytes += view.registry_bytes;
        totals.build_files_bytes += view.build_files_bytes;
        totals.snapshot_bytes += view.snapshot_bytes;
        totals.total_storage_bytes += view.total_storage_bytes;
        projects.push(view);
    }
    totals.backups_bytes = i64::try_from(dir_bytes(&state.config.backups_dir()).await).unwrap_or(0);
    Ok(Json(OrgUsageView { projects, totals }))
}

pub async fn list_quotas(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<ProjectQuota>>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    Ok(Json(state.store.list_project_quotas().await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuotaInput {
    #[serde(default)]
    pub max_repos: i64,
    #[serde(default)]
    pub max_storage_bytes: i64,
    #[serde(default)]
    pub max_concurrent_runs: i64,
    #[serde(default)]
    pub max_workspaces: i64,
    #[serde(default)]
    pub default_job_cpus: String,
    #[serde(default)]
    pub default_job_memory: String,
}

pub async fn put_project_quota(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    ApiPath(project_slug): ApiPath<String>,
    JsonBody(input): JsonBody<QuotaInput>,
) -> ApiResult<Json<ProjectQuota>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let project = state.store.project_by_slug(project_slug).await?;
    if input.max_repos < 0
        || input.max_storage_bytes < 0
        || input.max_concurrent_runs < 0
        || input.max_workspaces < 0
    {
        return Err(ApiError::bad_request("quota limits cannot be negative"));
    }
    let cpus = input.default_job_cpus.trim().to_string();
    let memory = input.default_job_memory.trim().to_string();
    if !cpus.is_empty() && !pipeline::valid_cpus(&cpus) {
        return Err(ApiError::bad_request(
            "defaultJobCpus must be a number from 0.01 to 64",
        ));
    }
    if !memory.is_empty() && !pipeline::valid_memory(&memory) {
        return Err(ApiError::bad_request(
            "defaultJobMemory must be like 512m or 4g",
        ));
    }
    let saved = state
        .store
        .set_project_quota(ProjectQuota {
            project_id: project.id,
            max_repos: input.max_repos,
            max_storage_bytes: input.max_storage_bytes,
            max_concurrent_runs: input.max_concurrent_runs,
            max_workspaces: input.max_workspaces,
            default_job_cpus: cpus,
            default_job_memory: memory,
            updated_at: 0,
        })
        .await?;
    Ok(Json(saved))
}

// ---------------------------------------------------------------------------------------------
// Data retention policies

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetentionInput {
    #[serde(default)]
    pub pipeline_run_days: i64,
    #[serde(default)]
    pub artifact_days: i64,
    #[serde(default)]
    pub cache_days: i64,
    #[serde(default)]
    pub webhook_delivery_days: i64,
    #[serde(default)]
    pub backup_keep_count: i64,
}

#[derive(Debug, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RetentionSweepResult {
    pub deleted_runs: usize,
    pub deleted_artifacts: usize,
    pub deleted_caches: usize,
    pub deleted_deliveries: usize,
    pub deleted_backups: usize,
}

fn validate_retention(input: &RetentionInput) -> ApiResult<()> {
    for v in [
        input.pipeline_run_days,
        input.artifact_days,
        input.cache_days,
        input.webhook_delivery_days,
        input.backup_keep_count,
    ] {
        if !(0..=36500).contains(&v) {
            return Err(ApiError::bad_request(
                "retention values must be between 0 and 36500",
            ));
        }
    }
    Ok(())
}

pub async fn get_org_retention(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<RetentionPolicy>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    Ok(Json(state.store.get_retention_policy(None).await?))
}

pub async fn put_org_retention(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<RetentionInput>,
) -> ApiResult<Json<RetentionPolicy>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    validate_retention(&input)?;
    let saved = state
        .store
        .set_retention_policy(RetentionPolicy {
            project_id: None,
            pipeline_run_days: input.pipeline_run_days,
            artifact_days: input.artifact_days,
            cache_days: input.cache_days,
            webhook_delivery_days: input.webhook_delivery_days,
            backup_keep_count: input.backup_keep_count,
            updated_at: 0,
        })
        .await?;
    Ok(Json(saved))
}

pub async fn get_project_retention(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    ApiPath(project): ApiPath<String>,
) -> ApiResult<Json<RetentionPolicy>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(
        state.store.get_retention_policy(Some(project.id)).await?,
    ))
}

pub async fn put_project_retention(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    ApiPath(project): ApiPath<String>,
    JsonBody(input): JsonBody<RetentionInput>,
) -> ApiResult<Json<RetentionPolicy>> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    validate_retention(&input)?;
    let saved = state
        .store
        .set_retention_policy(RetentionPolicy {
            project_id: Some(project.id),
            pipeline_run_days: input.pipeline_run_days,
            artifact_days: input.artifact_days,
            cache_days: input.cache_days,
            webhook_delivery_days: input.webhook_delivery_days,
            backup_keep_count: input.backup_keep_count,
            updated_at: 0,
        })
        .await?;
    Ok(Json(saved))
}

async fn apply_policy_for(
    state: &AppState,
    policy: &RetentionPolicy,
    now: i64,
    res: &mut RetentionSweepResult,
) {
    let pid = policy.project_id;
    let build_files_dir = state.config.build_files_dir();
    if policy.pipeline_run_days > 0 {
        let cutoff = now - policy.pipeline_run_days * MS_PER_DAY;
        match state.store.prune_finished_runs_before(cutoff, pid).await {
            Ok((runs, files)) => {
                res.deleted_runs += runs;
                for fid in files {
                    let _ = tokio::fs::remove_file(build_files_dir.join(fid.to_string())).await;
                }
            }
            Err(e) => tracing::error!("retention prune runs: {e}"),
        }
    }
    if policy.artifact_days > 0 {
        let cutoff = now - policy.artifact_days * MS_PER_DAY;
        match state
            .store
            .prune_artifacts_created_before(cutoff, pid)
            .await
        {
            Ok(files) => {
                res.deleted_artifacts += files.len();
                for fid in files {
                    let _ = tokio::fs::remove_file(build_files_dir.join(fid.to_string())).await;
                }
            }
            Err(e) => tracing::error!("retention prune artifacts: {e}"),
        }
    }
    if policy.cache_days > 0 {
        let cutoff = now - policy.cache_days * MS_PER_DAY;
        match state.store.prune_caches_unused_before(cutoff, pid).await {
            Ok((caches, files)) => {
                res.deleted_caches += caches;
                for fid in files {
                    let _ = tokio::fs::remove_file(build_files_dir.join(fid.to_string())).await;
                }
            }
            Err(e) => tracing::error!("retention prune caches: {e}"),
        }
    }
    if policy.webhook_delivery_days > 0 {
        let cutoff = now - policy.webhook_delivery_days * MS_PER_DAY;
        match state
            .store
            .prune_webhook_deliveries_before(cutoff, pid)
            .await
        {
            Ok(n) => res.deleted_deliveries += n,
            Err(e) => tracing::error!("retention prune webhook deliveries: {e}"),
        }
    }
    if pid.is_none() && policy.backup_keep_count > 0 {
        match state
            .store
            .prune_excess_backups(policy.backup_keep_count)
            .await
        {
            Ok(victims) => {
                res.deleted_backups += victims.len();
                let backups_dir = state.config.backups_dir();
                for v in victims {
                    let _ = tokio::fs::remove_file(backups_dir.join(&v.filename)).await;
                }
            }
            Err(e) => tracing::error!("retention prune backups: {e}"),
        }
    }
}

pub async fn run_retention_sweep(state: &AppState) -> RetentionSweepResult {
    let now = now_millis();
    let mut res = RetentionSweepResult::default();
    if let Ok(org_policy) = state.store.get_retention_policy(None).await {
        apply_policy_for(state, &org_policy, now, &mut res).await;
    }
    if let Ok(proj_policies) = state.store.list_project_retention_policies().await {
        for p in proj_policies {
            apply_policy_for(state, &p, now, &mut res).await;
        }
    }
    res
}

pub async fn post_run_retention(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<RetentionSweepResult>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    Ok(Json(run_retention_sweep(&state).await))
}

// ---------------------------------------------------------------------------------------------
// Pure-Rust ustar TAR helpers for portable full & repository backups

fn tar_header(name: &str, size: u64) -> Result<[u8; 512], String> {
    let (prefix, rel) = if name.len() <= 100 {
        ("", name)
    } else if name.len() <= 255 {
        let split_at = name
            .char_indices()
            .filter(|(i, c)| *c == '/' && name.len() - i - 1 <= 100 && *i <= 155)
            .map(|(i, _)| i)
            .next_back()
            .ok_or_else(|| format!("archive path too long: {name}"))?;
        (&name[..split_at], &name[split_at + 1..])
    } else {
        return Err(format!("archive path exceeds 255 bytes: {name}"));
    };

    let mut h = [0u8; 512];
    let field = |h: &mut [u8; 512], at: usize, value: &[u8]| {
        h[at..at + value.len()].copy_from_slice(value);
    };
    field(&mut h, 0, rel.as_bytes());
    field(&mut h, 100, b"0000644\0");
    field(&mut h, 108, b"0000000\0");
    field(&mut h, 116, b"0000000\0");
    field(&mut h, 124, format!("{size:011o}\0").as_bytes());
    field(&mut h, 136, b"00000000000\0");
    field(&mut h, 148, b"        ");
    h[156] = b'0';
    field(&mut h, 257, b"ustar\0");
    field(&mut h, 263, b"00");
    if !prefix.is_empty() {
        field(&mut h, 345, prefix.as_bytes());
    }
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    field(&mut h, 148, format!("{sum:06o}\0 ").as_bytes());
    Ok(h)
}

async fn write_tar_mem(out: &mut tokio::fs::File, name: &str, data: &[u8]) -> std::io::Result<()> {
    let hdr = tar_header(name, data.len() as u64)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    out.write_all(&hdr).await?;
    out.write_all(data).await?;
    let rem = data.len() % 512;
    if rem != 0 {
        let pad = vec![0u8; 512 - rem];
        out.write_all(&pad).await?;
    }
    Ok(())
}

async fn write_tar_file(out: &mut tokio::fs::File, name: &str, path: &Path) -> std::io::Result<()> {
    let meta = tokio::fs::metadata(path).await?;
    let size = meta.len();
    let hdr = tar_header(name, size)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    out.write_all(&hdr).await?;
    let mut f = tokio::fs::File::open(path).await?;
    let copied = tokio::io::copy(&mut f, out).await?;
    if copied != size {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "file changed size while archiving",
        ));
    }
    let rem = (size % 512) as usize;
    if rem != 0 {
        let pad = vec![0u8; 512 - rem];
        out.write_all(&pad).await?;
    }
    Ok(())
}

async fn finish_tar(out: &mut tokio::fs::File) -> std::io::Result<()> {
    out.write_all(&[0u8; 1024]).await?;
    out.flush().await
}

fn collect_disk_files(base: &Path, archive_prefix: &str, out: &mut Vec<(String, PathBuf)>) {
    if !base.exists() {
        return;
    }
    let mut stack = vec![base.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|x| x.path())).collect();
        children.sort();
        for p in children {
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file()
                && let Ok(rel) = p.strip_prefix(base)
            {
                let rel_str = rel
                    .components()
                    .filter_map(|c| match c {
                        Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("/");
                if !rel_str.is_empty() {
                    out.push((format!("{archive_prefix}/{rel_str}"), p));
                }
            }
        }
    }
}

fn parse_octal(bytes: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(bytes)
        .ok()?
        .trim_matches(|c: char| c == '\0' || c == ' ');
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

fn safe_rel_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.starts_with('/') || raw.contains('\\') || raw.contains('\0') {
        return Err(format!("unsafe archive path: {raw:?}"));
    }
    let mut out = PathBuf::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("invalid archive path segment in {raw:?}"));
        }
        out.push(seg);
    }
    Ok(out)
}

async fn extract_or_verify_tar(archive: &Path, dest_dir: Option<&Path>) -> ApiResult<Vec<String>> {
    let mut file = tokio::fs::File::open(archive)
        .await
        .map_err(|e| ApiError::bad_request(format!("cannot open archive: {e}")))?;
    let mut entries = Vec::new();
    let mut hdr = [0u8; 512];
    loop {
        let mut read = 0usize;
        while read < 512 {
            let n = file
                .read(&mut hdr[read..])
                .await
                .map_err(|e| ApiError::bad_request(format!("read tar header: {e}")))?;
            if n == 0 {
                if read == 0 {
                    return Ok(entries);
                }
                return Err(ApiError::bad_request("truncated tar archive"));
            }
            read += n;
        }
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let stored_sum = parse_octal(&hdr[148..156])
            .ok_or_else(|| ApiError::bad_request("invalid tar checksum"))?;
        let mut check_hdr = hdr;
        check_hdr[148..156].copy_from_slice(b"        ");
        let computed: u64 = check_hdr.iter().map(|&b| u64::from(b)).sum();
        if stored_sum != computed {
            return Err(ApiError::bad_request("tar header checksum mismatch"));
        }
        let name_end = hdr[0..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name_part = std::str::from_utf8(&hdr[0..name_end])
            .map_err(|_| ApiError::bad_request("invalid utf-8 in tar name"))?;
        let prefix_end = hdr[345..500].iter().position(|&b| b == 0).unwrap_or(155);
        let prefix_part = std::str::from_utf8(&hdr[345..345 + prefix_end])
            .map_err(|_| ApiError::bad_request("invalid utf-8 in tar prefix"))?;
        let full_name = if prefix_part.is_empty() {
            name_part.to_string()
        } else {
            format!("{prefix_part}/{name_part}")
        };
        let size =
            parse_octal(&hdr[124..136]).ok_or_else(|| ApiError::bad_request("invalid tar size"))?;
        let rel = safe_rel_path(&full_name).map_err(ApiError::bad_request)?;
        entries.push(full_name);

        let mut remaining = size;
        let mut buf = vec![0u8; 64 * 1024];
        if let Some(root) = dest_dir {
            let target = root.join(rel);
            if let Some(parent) = target.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }
            let mut out = tokio::fs::File::create(&target).await?;
            while remaining > 0 {
                let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
                file.read_exact(&mut buf[..to_read])
                    .await
                    .map_err(|e| ApiError::bad_request(format!("truncated tar data: {e}")))?;
                out.write_all(&buf[..to_read]).await?;
                remaining -= to_read as u64;
            }
            out.flush().await?;
        } else {
            while remaining > 0 {
                let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
                file.read_exact(&mut buf[..to_read])
                    .await
                    .map_err(|e| ApiError::bad_request(format!("truncated tar data: {e}")))?;
                remaining -= to_read as u64;
            }
        }
        let rem = (size % 512) as usize;
        if rem != 0 {
            let pad = 512 - rem;
            let mut pad_buf = vec![0u8; pad];
            file.read_exact(&mut pad_buf)
                .await
                .map_err(|e| ApiError::bad_request(format!("truncated tar padding: {e}")))?;
        }
    }
    Ok(entries)
}

async fn sha256_file(path: &Path) -> std::io::Result<(String, i64)> {
    let mut f = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut total = 0i64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as i64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

async fn copy_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    if !src.exists() {
        return Ok(());
    }
    tokio::fs::create_dir_all(dst).await?;
    let mut stack = vec![(src.to_path_buf(), dst.to_path_buf())];
    while let Some((sdir, ddir)) = stack.pop() {
        let mut rd = tokio::fs::read_dir(&sdir).await?;
        while let Some(entry) = rd.next_entry().await? {
            let ft = entry.file_type().await?;
            let sp = entry.path();
            let dp = ddir.join(entry.file_name());
            if ft.is_dir() {
                tokio::fs::create_dir_all(&dp).await?;
                stack.push((sp, dp));
            } else if ft.is_file() {
                tokio::fs::copy(&sp, &dp).await?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Backup manifests & endpoints (full platform + per-repository)

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupManifest {
    format: String,
    kind: String,
    bytewharf_version: String,
    schema_version: String,
    instance_id: String,
    created_at: i64,
    #[serde(default)]
    project_slug: String,
    #[serde(default)]
    repo_slug: String,
    #[serde(default)]
    repo_description: String,
    #[serde(default)]
    default_branch: String,
    #[serde(default)]
    has_bundle: bool,
    #[serde(default)]
    lfs_objects: Vec<(String, i64)>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateBackupInput {
    #[serde(default)]
    pub notes: String,
}

pub async fn list_full_backups(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<BackupRecord>>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    Ok(Json(
        state.store.list_backups(Some("full".into()), None).await?,
    ))
}

pub async fn create_full_backup(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<CreateBackupInput>,
) -> ApiResult<(StatusCode, Json<BackupRecord>)> {
    let actor = require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let backups_dir = state.config.backups_dir();
    tokio::fs::create_dir_all(&backups_dir).await?;
    let now = now_millis();
    let filename = format!("bytewharf-backup-{now}.tar");
    let final_path = backups_dir.join(&filename);
    let stage = backups_dir.join(format!(".stage-full-{now}"));
    tokio::fs::create_dir_all(&stage).await?;
    let db_snap = stage.join("bytewharf.db");
    state.store.vacuum_into(&db_snap).await?;

    let stats = state
        .store
        .system_db_stats(now - ONLINE_RUNNER_MS, now - MS_PER_DAY)
        .await?;
    let manifest = BackupManifest {
        format: "bytewharf-backup-v1".into(),
        kind: "full".into(),
        bytewharf_version: env!("CARGO_PKG_VERSION").into(),
        schema_version: stats.schema_version.clone(),
        instance_id: state.docker.instance.clone(),
        created_at: now,
        project_slug: String::new(),
        repo_slug: String::new(),
        repo_description: String::new(),
        default_branch: String::new(),
        has_bundle: false,
        lfs_objects: Vec::new(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(ApiError::internal)?;

    let mut disk_entries = Vec::new();
    collect_disk_files(&state.config.repos_dir(), "repos", &mut disk_entries);
    collect_disk_files(
        &state.config.lfs_dir().join("objects"),
        "lfs/objects",
        &mut disk_entries,
    );
    collect_disk_files(&state.config.registry_dir(), "registry", &mut disk_entries);
    collect_disk_files(
        &state.config.build_files_dir(),
        "build-files",
        &mut disk_entries,
    );
    collect_disk_files(
        &state.config.snapshots_dir(),
        "workspace-snapshots",
        &mut disk_entries,
    );

    let tmp_tar = backups_dir.join(format!(".tmp-{filename}"));
    let mut tar = tokio::fs::File::create(&tmp_tar).await?;
    write_tar_mem(&mut tar, "manifest.json", &manifest_bytes).await?;
    write_tar_file(&mut tar, "bytewharf.db", &db_snap).await?;
    for (arch_path, disk_path) in disk_entries {
        if arch_path.starts_with("repos/.") || arch_path.contains("/tmp/") {
            continue;
        }
        write_tar_file(&mut tar, &arch_path, &disk_path).await?;
    }
    finish_tar(&mut tar).await?;
    drop(tar);
    let _ = tokio::fs::remove_dir_all(&stage).await;

    let (sha256, size_bytes) = sha256_file(&tmp_tar).await?;
    tokio::fs::rename(&tmp_tar, &final_path).await?;
    let rec = state
        .store
        .create_backup(NewBackup {
            filename,
            kind: "full".into(),
            repo_id: None,
            project_slug: String::new(),
            repo_slug: String::new(),
            size_bytes,
            sha256,
            schema_version: stats.schema_version,
            created_by: Some(actor.id),
            notes: input.notes.trim().chars().take(500).collect(),
        })
        .await?;

    if let Ok(pol) = state.store.get_retention_policy(None).await
        && pol.backup_keep_count > 0
        && let Ok(victims) = state
            .store
            .prune_excess_backups(pol.backup_keep_count)
            .await
    {
        for v in victims {
            let _ = tokio::fs::remove_file(backups_dir.join(&v.filename)).await;
        }
    }
    Ok((StatusCode::CREATED, Json(rec)))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyBackupView {
    pub ok: bool,
    pub sha256_match: bool,
    pub archive_entries: usize,
    pub database_integrity_ok: bool,
    pub kind: String,
    pub schema_version: String,
}

pub async fn verify_full_backup(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    ApiPath(id): ApiPath<i64>,
) -> ApiResult<Json<VerifyBackupView>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let rec = state.store.get_backup(id).await?;
    let path = state.config.backups_dir().join(&rec.filename);
    let (actual_sha, _) = sha256_file(&path)
        .await
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "backup file missing from disk"))?;
    let sha256_match = actual_sha == rec.sha256;

    let stage = state
        .config
        .backups_dir()
        .join(format!(".verify-{}-{}", id, now_millis()));
    tokio::fs::create_dir_all(&stage).await?;
    let entries = extract_or_verify_tar(&path, Some(&stage)).await?;
    let manifest_text = tokio::fs::read_to_string(stage.join("manifest.json"))
        .await
        .map_err(|_| ApiError::bad_request("manifest.json missing from backup"))?;
    let manifest: BackupManifest = serde_json::from_str(&manifest_text)
        .map_err(|e| ApiError::bad_request(format!("invalid backup manifest: {e}")))?;
    let db_ok = if stage.join("bytewharf.db").exists() {
        state
            .store
            .verify_sqlite_file(&stage.join("bytewharf.db"))
            .await?
    } else {
        manifest.kind == "repo"
    };
    let _ = tokio::fs::remove_dir_all(&stage).await;

    Ok(Json(VerifyBackupView {
        ok: sha256_match && db_ok,
        sha256_match,
        archive_entries: entries.len(),
        database_integrity_ok: db_ok,
        kind: manifest.kind,
        schema_version: manifest.schema_version,
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreResult {
    pub restored: bool,
    pub kind: String,
    pub schema_version: String,
    pub files_restored: usize,
}

pub async fn restore_full_backup(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    ApiPath(id): ApiPath<i64>,
) -> ApiResult<Json<RestoreResult>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let rec = state.store.get_backup(id).await?;
    if rec.kind != "full" {
        return Err(ApiError::bad_request("expected a full platform backup"));
    }
    let path = state.config.backups_dir().join(&rec.filename);
    if !path.exists() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "backup file missing from disk",
        ));
    }
    let stage = state
        .config
        .backups_dir()
        .join(format!(".restore-{}-{}", id, now_millis()));
    tokio::fs::create_dir_all(&stage).await?;
    let entries = extract_or_verify_tar(&path, Some(&stage)).await?;
    let manifest_text = tokio::fs::read_to_string(stage.join("manifest.json"))
        .await
        .map_err(|_| ApiError::bad_request("manifest.json missing from backup"))?;
    let manifest: BackupManifest = serde_json::from_str(&manifest_text)
        .map_err(|e| ApiError::bad_request(format!("invalid backup manifest: {e}")))?;
    if manifest.kind != "full" {
        let _ = tokio::fs::remove_dir_all(&stage).await;
        return Err(ApiError::bad_request(
            "archive is not a full platform backup",
        ));
    }
    let staged_db = stage.join("bytewharf.db");
    if !staged_db.exists() || !state.store.verify_sqlite_file(&staged_db).await? {
        let _ = tokio::fs::remove_dir_all(&stage).await;
        return Err(ApiError::bad_request(
            "backup SQLite snapshot failed integrity check",
        ));
    }

    // Replace data directories (while keeping hooks/signing/backups untouched).
    for (sub, target) in [
        ("repos", state.config.repos_dir()),
        ("lfs/objects", state.config.lfs_dir().join("objects")),
        ("registry", state.config.registry_dir()),
        ("build-files", state.config.build_files_dir()),
        ("workspace-snapshots", state.config.snapshots_dir()),
    ] {
        let staged_sub = stage.join(sub);
        if staged_sub.exists() {
            if sub == "repos" {
                // Keep .hooks and signing dirs while restoring numbered <id>.git dirs.
                if let Ok(mut rd) = tokio::fs::read_dir(&target).await {
                    while let Ok(Some(entry)) = rd.next_entry().await {
                        let name = entry.file_name();
                        if !name.to_string_lossy().starts_with('.') {
                            let _ = tokio::fs::remove_dir_all(entry.path()).await;
                        }
                    }
                }
            } else if target.exists() {
                let _ = tokio::fs::remove_dir_all(&target).await;
            }
            copy_tree(&staged_sub, &target).await?;
        }
    }

    state.store.restore_from_sqlite(&staged_db).await?;
    state.settings.invalidate().await;
    let _ = tokio::fs::remove_dir_all(&stage).await;
    Ok(Json(RestoreResult {
        restored: true,
        kind: manifest.kind,
        schema_version: manifest.schema_version,
        files_restored: entries.len(),
    }))
}

async fn stream_backup_file(path: &Path, filename: &str) -> ApiResult<Response> {
    let f = tokio::fs::File::open(path)
        .await
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "backup file not found on disk"))?;
    let disp = format!("attachment; filename=\"{filename}\"");
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-tar".to_string()),
            (header::CONTENT_DISPOSITION, disp),
        ],
        Body::from_stream(ReaderStream::new(f)),
    )
        .into_response())
}

pub async fn download_full_backup(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    ApiPath(id): ApiPath<i64>,
) -> ApiResult<Response> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let rec = state.store.get_backup(id).await?;
    stream_backup_file(
        &state.config.backups_dir().join(&rec.filename),
        &rec.filename,
    )
    .await
}

pub async fn delete_full_backup(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    ApiPath(id): ApiPath<i64>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let rec = state.store.delete_backup(id).await?;
    let _ = tokio::fs::remove_file(state.config.backups_dir().join(&rec.filename)).await;
    Ok(StatusCode::NO_CONTENT)
}

// Per-repository backups (`18`)

pub async fn list_repo_backups(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    ApiPath((project, repo)): ApiPath<(String, String)>,
) -> ApiResult<Json<Vec<BackupRecord>>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::ReposManage).await?;
    Ok(Json(
        state
            .store
            .list_backups(Some("repo".into()), Some(repo.id))
            .await?,
    ))
}

pub async fn create_repo_backup(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    ApiPath((project_slug, repo_slug)): ApiPath<(String, String)>,
    JsonBody(input): JsonBody<CreateBackupInput>,
) -> ApiResult<(StatusCode, Json<BackupRecord>)> {
    let actor = require_user(&user)?;
    let (project, repo) =
        load_repo(&state, &user, &project_slug, &repo_slug, Perm::ReposManage).await?;
    let backups_dir = state.config.backups_dir();
    tokio::fs::create_dir_all(&backups_dir).await?;
    let now = now_millis();
    let filename = format!("{}-{}-{now}.tar", project.slug, repo.slug);
    let final_path = backups_dir.join(&filename);
    let stage = backups_dir.join(format!(".stage-repo-{}-{now}", repo.id));
    tokio::fs::create_dir_all(&stage).await?;
    let bundle_path = stage.join("repo.bundle");
    let has_bundle = state.git.create_bundle(repo.id, &bundle_path).await?;
    let lfs_list = state.store.project_lfs_digests(repo.id).await?;
    let stats = state
        .store
        .system_db_stats(now - ONLINE_RUNNER_MS, now - MS_PER_DAY)
        .await?;

    let manifest = BackupManifest {
        format: "bytewharf-backup-v1".into(),
        kind: "repo".into(),
        bytewharf_version: env!("CARGO_PKG_VERSION").into(),
        schema_version: stats.schema_version.clone(),
        instance_id: state.docker.instance.clone(),
        created_at: now,
        project_slug: project.slug.clone(),
        repo_slug: repo.slug.clone(),
        repo_description: repo.description.clone(),
        default_branch: repo.default_branch.clone(),
        has_bundle,
        lfs_objects: lfs_list.clone(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(ApiError::internal)?;

    let tmp_tar = backups_dir.join(format!(".tmp-{filename}"));
    let mut tar = tokio::fs::File::create(&tmp_tar).await?;
    write_tar_mem(&mut tar, "manifest.json", &manifest_bytes).await?;
    if has_bundle {
        write_tar_file(&mut tar, "repo.bundle", &bundle_path).await?;
    }
    for (oid, _) in &lfs_list {
        let obj = state
            .config
            .lfs_dir()
            .join("objects")
            .join(&oid[0..2])
            .join(&oid[2..4])
            .join(oid);
        if obj.exists() {
            write_tar_file(&mut tar, &format!("lfs/{oid}"), &obj).await?;
        }
    }
    finish_tar(&mut tar).await?;
    drop(tar);
    let _ = tokio::fs::remove_dir_all(&stage).await;

    let (sha256, size_bytes) = sha256_file(&tmp_tar).await?;
    tokio::fs::rename(&tmp_tar, &final_path).await?;
    let rec = state
        .store
        .create_backup(NewBackup {
            filename,
            kind: "repo".into(),
            repo_id: Some(repo.id),
            project_slug: project.slug,
            repo_slug: repo.slug,
            size_bytes,
            sha256,
            schema_version: stats.schema_version,
            created_by: Some(actor.id),
            notes: input.notes.trim().chars().take(500).collect(),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(rec)))
}

pub async fn download_repo_backup(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    ApiPath((project, repo, id)): ApiPath<(String, String, i64)>,
) -> ApiResult<Response> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::ReposManage).await?;
    let rec = state.store.get_backup(id).await?;
    if rec.repo_id != Some(repo.id) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "backup not found"));
    }
    stream_backup_file(
        &state.config.backups_dir().join(&rec.filename),
        &rec.filename,
    )
    .await
}

pub async fn restore_repo_backup(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    ApiPath((project, repo, id)): ApiPath<(String, String, i64)>,
) -> ApiResult<Json<RestoreResult>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::ReposManage).await?;
    let rec = state.store.get_backup(id).await?;
    if rec.kind != "repo" || rec.repo_id != Some(repo.id) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "backup not found"));
    }
    let path = state.config.backups_dir().join(&rec.filename);
    let stage =
        state
            .config
            .backups_dir()
            .join(format!(".restore-repo-{}-{}", repo.id, now_millis()));
    tokio::fs::create_dir_all(&stage).await?;
    let entries = extract_or_verify_tar(&path, Some(&stage)).await?;
    let manifest_text = tokio::fs::read_to_string(stage.join("manifest.json"))
        .await
        .map_err(|_| ApiError::bad_request("manifest.json missing from repo backup"))?;
    let manifest: BackupManifest = serde_json::from_str(&manifest_text)
        .map_err(|e| ApiError::bad_request(format!("invalid backup manifest: {e}")))?;
    if manifest.kind != "repo" {
        let _ = tokio::fs::remove_dir_all(&stage).await;
        return Err(ApiError::bad_request("archive is not a repository backup"));
    }
    let bundle = if manifest.has_bundle && stage.join("repo.bundle").exists() {
        Some(stage.join("repo.bundle"))
    } else {
        None
    };
    let branch = if manifest.default_branch.is_empty() {
        repo.default_branch.as_str()
    } else {
        manifest.default_branch.as_str()
    };
    state
        .git
        .restore_bundle(repo.id, bundle.as_deref(), branch)
        .await?;
    for (oid, size) in &manifest.lfs_objects {
        let src = stage.join("lfs").join(oid);
        if src.exists() {
            let dst = state
                .config
                .lfs_dir()
                .join("objects")
                .join(&oid[0..2])
                .join(&oid[2..4])
                .join(oid);
            if let Some(p) = dst.parent() {
                tokio::fs::create_dir_all(p).await?;
            }
            tokio::fs::copy(&src, &dst).await?;
            let _ = state
                .store
                .link_lfs_object(repo.id, oid.clone(), *size)
                .await;
        }
    }
    state
        .store
        .update_repo_metadata(repo.id, &manifest.repo_description, branch)
        .await?;
    let _ = tokio::fs::remove_dir_all(&stage).await;
    Ok(Json(RestoreResult {
        restored: true,
        kind: manifest.kind,
        schema_version: manifest.schema_version,
        files_restored: entries.len(),
    }))
}

pub async fn delete_repo_backup(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    ApiPath((project, repo, id)): ApiPath<(String, String, i64)>,
) -> ApiResult<StatusCode> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::ReposManage).await?;
    let rec = state.store.get_backup(id).await?;
    if rec.repo_id != Some(repo.id) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "backup not found"));
    }
    state.store.delete_backup(id).await?;
    let _ = tokio::fs::remove_file(state.config.backups_dir().join(&rec.filename)).await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// System health, maintenance, upgrades & deployment manifests

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthView {
    pub status: &'static str,
    pub version: &'static str,
    pub schema_version: String,
    pub maintenance_mode: bool,
    pub database_ok: bool,
    pub git_ok: bool,
    pub docker_ok: bool,
}

pub async fn health(State(state): State<AppState>) -> (StatusCode, Json<HealthView>) {
    let now = now_millis();
    let db = state
        .store
        .system_db_stats(now - ONLINE_RUNNER_MS, now - MS_PER_DAY)
        .await;
    let git_version = state.git.version().await.ok();
    let docker_ok = state.docker.available().await;
    let maint = state.settings.get().await.maintenance_mode;
    let (database_ok, schema_version) = match db {
        Ok(s) => (s.integrity_ok, s.schema_version),
        Err(_) => (false, String::new()),
    };
    let git_ok = git_version.is_some();
    let status = if !database_ok || !git_ok {
        "degraded"
    } else if maint {
        "maintenance"
    } else {
        "ok"
    };
    let code = if database_ok && git_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        code,
        Json(HealthView {
            status,
            version: env!("CARGO_PKG_VERSION"),
            schema_version,
            maintenance_mode: maint,
            database_ok,
            git_ok,
            docker_ok,
        }),
    )
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemHealthView {
    pub status: &'static str,
    pub version: &'static str,
    pub instance_id: String,
    pub uptime_seconds: i64,
    pub maintenance_mode: bool,
    pub db: SystemDbStats,
    pub db_size_bytes: u64,
    pub storage: StorageBreakdown,
    pub git_version: String,
    pub docker_version: Option<String>,
    pub ssh_enabled: bool,
    pub audit_events: i64,
    pub audit_intact: bool,
    pub upgrade: UpgradeSummary,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageBreakdown {
    pub data_dir: String,
    pub git_bytes: u64,
    pub lfs_bytes: u64,
    pub registry_bytes: u64,
    pub build_files_bytes: u64,
    pub snapshots_bytes: u64,
    pub backups_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpgradeSummary {
    pub current_version: &'static str,
    pub current_schema: String,
    pub update_channel: &'static str,
    pub backup_count: usize,
    pub last_backup_at: Option<i64>,
    pub checklist: Vec<&'static str>,
}

pub async fn admin_system(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<SystemHealthView>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let now = now_millis();
    let db = state
        .store
        .system_db_stats(now - ONLINE_RUNNER_MS, now - MS_PER_DAY)
        .await?;
    let db_size_bytes = tokio::fs::metadata(state.config.database_path())
        .await
        .map(|m| m.len())
        .unwrap_or(0);
    let git_bytes = dir_bytes(&state.config.repos_dir()).await;
    let lfs_bytes = dir_bytes(&state.config.lfs_dir()).await;
    let registry_bytes = dir_bytes(&state.config.registry_dir()).await;
    let build_files_bytes = dir_bytes(&state.config.build_files_dir()).await;
    let snapshots_bytes = dir_bytes(&state.config.snapshots_dir()).await;
    let backups_bytes = dir_bytes(&state.config.backups_dir()).await;
    let total_bytes = db_size_bytes
        + git_bytes
        + lfs_bytes
        + registry_bytes
        + build_files_bytes
        + snapshots_bytes
        + backups_bytes;
    let git_version = state
        .git
        .version()
        .await
        .unwrap_or_else(|_| "unavailable".into());
    let docker_version = state.docker.version().await.ok();
    let audit = state.store.verify_audit().await?;
    let backups = state.store.list_backups(Some("full".into()), None).await?;
    let last_backup_at = backups.first().map(|b| b.created_at);
    let org = state.settings.get().await;
    let status = if !db.integrity_ok {
        "degraded"
    } else if org.maintenance_mode {
        "maintenance"
    } else {
        "ok"
    };
    let current_schema = db.schema_version.clone();
    Ok(Json(SystemHealthView {
        status,
        version: env!("CARGO_PKG_VERSION"),
        instance_id: state.docker.instance.clone(),
        uptime_seconds: ((now - state.started_at) / 1000).max(0),
        maintenance_mode: org.maintenance_mode,
        db,
        db_size_bytes,
        storage: StorageBreakdown {
            data_dir: state.config.data_dir.display().to_string(),
            git_bytes,
            lfs_bytes,
            registry_bytes,
            build_files_bytes,
            snapshots_bytes,
            backups_bytes,
            total_bytes,
        },
        git_version,
        docker_version,
        ssh_enabled: state.config.ssh_addr.is_some(),
        audit_events: audit.events,
        audit_intact: audit.intact,
        upgrade: UpgradeSummary {
            current_version: env!("CARGO_PKG_VERSION"),
            current_schema,
            update_channel: if std::env::var("BYTEWHARF_AIRGAP")
                .is_ok_and(|v| v == "1" || v == "true")
            {
                "air-gapped"
            } else {
                "self-hosted"
            },
            backup_count: backups.len(),
            last_backup_at,
            checklist: vec![
                "Enable maintenance mode before cutting over to a new binary",
                "Create and verify a full platform backup archive",
                "Back up BYTEWHARF_SECRET_KEY / <data>/secret.key separately",
                "Replace the bytewharf binary or container image tag (migrations run automatically on startup)",
                "Drain or upgrade bytewharf-runner agents to match and disable maintenance mode",
            ],
        },
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MaintenanceInput {
    pub maintenance_mode: bool,
}

pub async fn set_maintenance(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<MaintenanceInput>,
) -> ApiResult<Json<super::settings::OrgSettings>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let mut current = state.settings.get().await;
    current.maintenance_mode = input.maintenance_mode;
    let saved = state.settings.save(current).await?;
    Ok(Json(saved))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VacuumResult {
    pub integrity_ok: bool,
    pub db_size_bytes: u64,
}

pub async fn post_vacuum(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<VacuumResult>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let integrity_ok = state.store.maintenance_checkpoint().await?;
    let db_size_bytes = tokio::fs::metadata(state.config.database_path())
        .await
        .map(|m| m.len())
        .unwrap_or(0);
    Ok(Json(VacuumResult {
        integrity_ok,
        db_size_bytes,
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentManifestsView {
    pub base_url: String,
    pub version: &'static str,
    pub systemd: String,
    pub docker_compose: String,
    pub kubernetes: String,
    pub private_cloud_env: String,
    pub remote_runner: String,
}

pub async fn admin_deployment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<DeploymentManifestsView>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let base_url = state.config.base_url.clone();
    let ver = env!("CARGO_PKG_VERSION");
    let systemd = format!(
        "[Unit]\nDescription=Bytewharf Source Control & Delivery Server ({ver})\nAfter=network-online.target docker.service\nWants=network-online.target\n\n[Service]\nType=simple\nUser=bytewharf\nGroup=bytewharf\nWorkingDirectory=/var/lib/bytewharf\nEnvironment=BYTEWHARF_ADDR=127.0.0.1:3200\nEnvironment=BYTEWHARF_BASE_URL={base_url}\nEnvironment=BYTEWHARF_DATA=/var/lib/bytewharf\nEnvironment=BYTEWHARF_SSH_ADDR=0.0.0.0:2222\nExecStart=/usr/local/bin/bytewharf\nRestart=on-failure\nRestartSec=5\nLimitNOFILE=65536\n\n[Install]\nWantedBy=multi-user.target\n"
    );
    let docker_compose = format!(
        "services:\n  bytewharf:\n    image: bytewharf/bytewharf:{ver}\n    restart: unless-stopped\n    ports:\n      - \"3200:3200\"\n      - \"2222:2222\"\n    environment:\n      BYTEWHARF_ADDR: 0.0.0.0:3200\n      BYTEWHARF_BASE_URL: {base_url}\n      BYTEWHARF_DATA: /data\n      BYTEWHARF_SSH_ADDR: 0.0.0.0:2222\n    volumes:\n      - bytewharf_data:/data\n    healthcheck:\n      test: [\"CMD\", \"curl\", \"-fsS\", \"http://127.0.0.1:3200/healthz\"]\n      interval: 15s\n      timeout: 5s\n      retries: 3\n\n  runner:\n    image: bytewharf/bytewharf:{ver}\n    entrypoint: [\"/usr/local/bin/bytewharf-runner\"]\n    restart: unless-stopped\n    depends_on:\n      bytewharf:\n        condition: service_healthy\n    environment:\n      BYTEWHARF_URL: http://bytewharf:3200\n      BYTEWHARF_RUNNER_TOKEN: ${{BYTEWHARF_RUNNER_TOKEN}}\n      BYTEWHARF_RUNNER_CONCURRENCY: \"4\"\n      BYTEWHARF_RUNNER_MEMORY: \"4g\"\n      BYTEWHARF_RUNNER_CPUS: \"2\"\n      BYTEWHARF_RUNNER_PIDS_LIMIT: \"512\"\n      BYTEWHARF_RUNNER_LABELS: \"linux,docker\"\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n\nvolumes:\n  bytewharf_data:\n"
    );
    let kubernetes = format!(
        "apiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: bytewharf\nspec:\n  serviceName: bytewharf\n  replicas: 1\n  selector:\n    matchLabels: {{ app: bytewharf }}\n  template:\n    metadata:\n      labels: {{ app: bytewharf }}\n    spec:\n      containers:\n        - name: server\n          image: bytewharf/bytewharf:{ver}\n          ports:\n            - containerPort: 3200\n            - containerPort: 2222\n          env:\n            - name: BYTEWHARF_ADDR\n              value: \"0.0.0.0:3200\"\n            - name: BYTEWHARF_BASE_URL\n              value: \"{base_url}\"\n            - name: BYTEWHARF_DATA\n              value: \"/data\"\n          livenessProbe:\n            httpGet: {{ path: /healthz, port: 3200 }}\n            initialDelaySeconds: 10\n            periodSeconds: 15\n          readinessProbe:\n            httpGet: {{ path: /healthz, port: 3200 }}\n            initialDelaySeconds: 5\n            periodSeconds: 10\n          volumeMounts:\n            - name: data\n              mountPath: /data\n  volumeClaimTemplates:\n    - metadata:\n        name: data\n      spec:\n        accessModes: [\"ReadWriteOnce\"]\n        resources:\n          requests:\n            storage: 50Gi\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: bytewharf-runner\nspec:\n  replicas: 2\n  selector:\n    matchLabels: {{ app: bytewharf-runner }}\n  template:\n    metadata:\n      labels: {{ app: bytewharf-runner }}\n    spec:\n      containers:\n        - name: runner\n          image: bytewharf/bytewharf:{ver}\n          command: [\"/usr/local/bin/bytewharf-runner\"]\n          env:\n            - name: BYTEWHARF_URL\n              value: \"http://bytewharf:3200\"\n            - name: BYTEWHARF_RUNNER_TOKEN\n              valueFrom:\n                secretKeyRef: {{ name: bytewharf-runner-secret, key: token }}\n            - name: BYTEWHARF_RUNNER_CONCURRENCY\n              value: \"2\"\n            - name: BYTEWHARF_RUNNER_PIDS_LIMIT\n              value: \"512\"\n"
    );
    let private_cloud_env = format!(
        "# Air-gapped / Private Cloud Environment Template\nBYTEWHARF_ADDR=0.0.0.0:3200\nBYTEWHARF_BASE_URL={base_url}\nBYTEWHARF_DATA=/var/lib/bytewharf\nBYTEWHARF_OPEN_SIGNUP=false\nBYTEWHARF_REMOTES_ALLOW_PRIVATE=false\nBYTEWHARF_AIRGAP=1\n# Enforce internal KMS / secret key management:\n# BYTEWHARF_SECRET_KEY=<base64-32-byte-key>\n"
    );
    let remote_runner = format!(
        "BYTEWHARF_URL={base_url} \\\nBYTEWHARF_RUNNER_TOKEN=<paste-bwr-token> \\\nBYTEWHARF_RUNNER_CONCURRENCY=4 \\\nBYTEWHARF_RUNNER_CPUS=2 \\\nBYTEWHARF_RUNNER_MEMORY=4g \\\nBYTEWHARF_RUNNER_PIDS_LIMIT=512 \\\nBYTEWHARF_RUNNER_LABELS=linux,amd64 \\\nbytewharf-runner\n"
    );
    Ok(Json(DeploymentManifestsView {
        base_url,
        version: ver,
        systemd,
        docker_compose,
        kubernetes,
        private_cloud_env,
        remote_runner,
    }))
}

/// Applies per-project resource isolation defaults & limits when a job lacks explicit values.
pub async fn apply_job_isolation(
    state: &AppState,
    project_id: i64,
    resources: &mut pipeline::Resources,
) -> ApiResult<()> {
    let quota = effective_quota(state, project_id).await?;
    if resources.cpus.is_none() && !quota.default_job_cpus.is_empty() {
        resources.cpus = Some(quota.default_job_cpus);
    }
    if resources.memory.is_none() && !quota.default_job_memory.is_empty() {
        resources.memory = Some(quota.default_job_memory);
    }
    Ok(())
}

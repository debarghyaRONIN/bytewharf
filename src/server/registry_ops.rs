//! HTTP handlers and operations engine for Phase 20 Registry Operations:
//! - Retention & cleanup policies (manual sweep & background schedule across packages + OCI tags)
//! - Upstream proxying & artifact caching (transparent proxy fetch + TTL + cache purge)
//! - Multi-region artifact replication & execution logs
//! - Artifact stage promotion (dev -> staging -> production, retagging, cross-project)
//! - Structured artifact metadata (labels & annotations)
//! - Filterable artifact audit trails

use std::collections::HashSet;
use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::api::{ApiResult, char_len, load_project};
use super::packages::{
    delete_version_files_from_disk, pkg_file_path, safe_filename, save_package_file,
    serve_file_bytes,
};
use super::{ApiError, AppState, CurrentUser};
use crate::access::Perm;
use crate::connectors::pinned_client;
use crate::store::{
    ArtifactAuditEvent, ArtifactMetadataEntry, ArtifactPromotion, ArtifactReplicationRule,
    ArtifactReplicationRun, ArtifactRetentionPolicy, NewArtifactAuditEvent, NewArtifactPromotion,
    NewReplicationRule, NewRetentionPolicy, NewUpstreamProxy, PackageFile, StoreError,
    UpstreamProxy, User, now_millis,
};

// -------------------------------------------------------------------------------------------------
// Audit trail helper shared across packages & registry_ops

#[allow(clippy::too_many_arguments)]
pub(super) async fn audit_artifact(
    state: &AppState,
    project_id: i64,
    user: Option<&User>,
    action: &str,
    format: &str,
    artifact_name: &str,
    version_or_tag: &str,
    digest: &str,
    region: &str,
    details: Value,
) {
    let ev = NewArtifactAuditEvent {
        project_id,
        actor_id: user.map(|u| u.id),
        actor_username: user.map_or_else(|| "system".to_string(), |u| u.username.clone()),
        action: action.to_string(),
        format: format.to_string(),
        artifact_name: artifact_name.to_string(),
        version_or_tag: version_or_tag.to_string(),
        digest: digest.to_string(),
        region: region.to_string(),
        details,
    };
    if let Err(e) = state.store.record_artifact_audit(ev).await {
        tracing::warn!("record artifact audit failed: {e}");
    }
}

// -------------------------------------------------------------------------------------------------
// Pattern matching helper

fn matches_pattern(pattern: &str, value: &str) -> bool {
    let p = pattern.trim();
    if p.is_empty() || p == "*" {
        return true;
    }
    if let Some(sub) = p.strip_prefix('*').and_then(|s| s.strip_suffix('*')) {
        return value.contains(sub);
    }
    if let Some(suf) = p.strip_prefix('*') {
        return value.ends_with(suf);
    }
    if let Some(pre) = p.strip_suffix('*') {
        return value.starts_with(pre);
    }
    value == p
}

// -------------------------------------------------------------------------------------------------
// Artifact retention & cleanup policies

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetentionPolicyInput {
    pub name: String,
    #[serde(default = "default_all")]
    pub format: String,
    #[serde(default = "default_star")]
    pub name_pattern: String,
    #[serde(default)]
    pub keep_last: i64,
    #[serde(default)]
    pub max_age_days: i64,
    #[serde(default)]
    pub protect_regex: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_all() -> String {
    "all".into()
}
fn default_star() -> String {
    "*".into()
}
fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunPoliciesInput {
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetentionCandidate {
    pub policy_name: String,
    pub format: String,
    pub artifact_name: String,
    pub version_or_tag: String,
    pub size_bytes: i64,
    pub deleted: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RetentionSweepResult {
    pub dry_run: bool,
    pub policies_evaluated: usize,
    pub deleted_count: i64,
    pub freed_bytes: i64,
    pub candidates: Vec<RetentionCandidate>,
}

pub async fn list_retention_policies(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ArtifactRetentionPolicy>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .list_artifact_retention_policies(Some(project.id))
            .await?,
    ))
}

pub async fn create_retention_policy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    Json(input): Json<RetentionPolicyInput>,
) -> ApiResult<(StatusCode, Json<ArtifactRetentionPolicy>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if input.name.trim().is_empty() || char_len(&input.name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    if !matches!(
        input.format.as_str(),
        "all" | "oci" | "helm" | "npm" | "pypi" | "maven" | "nuget" | "go" | "generic"
    ) {
        return Err(ApiError::bad_request("invalid artifact format"));
    }
    if input.keep_last < 0 || input.max_age_days < 0 {
        return Err(ApiError::bad_request(
            "keepLast and maxAgeDays must be >= 0",
        ));
    }
    if !input.protect_regex.trim().is_empty() && Regex::new(input.protect_regex.trim()).is_err() {
        return Err(ApiError::bad_request("invalid protectRegex"));
    }
    let rec = state
        .store
        .create_artifact_retention_policy(NewRetentionPolicy {
            project_id: project.id,
            name: input.name.trim().to_string(),
            format: input.format,
            name_pattern: if input.name_pattern.trim().is_empty() {
                "*".into()
            } else {
                input.name_pattern.trim().to_string()
            },
            keep_last: input.keep_last,
            max_age_days: input.max_age_days,
            protect_regex: input.protect_regex.trim().to_string(),
            enabled: input.enabled,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(rec)))
}

pub async fn delete_retention_policy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    state
        .store
        .delete_artifact_retention_policy(project.id, id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn run_retention_policies(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    body: Option<Json<RunPoliciesInput>>,
) -> ApiResult<Json<RetentionSweepResult>> {
    let dry_run = body.as_ref().is_some_and(|b| b.dry_run);
    let perm = if dry_run {
        Perm::Read
    } else {
        Perm::RegistryPush
    };
    let (project, _) = load_project(&state, &user, &project_slug, perm).await?;
    let actor = user.0.as_ref();
    let res = apply_retention_for_project(&state, project.id, actor, dry_run).await?;
    Ok(Json(res))
}

async fn apply_retention_for_project(
    state: &AppState,
    project_id: i64,
    actor: Option<&User>,
    dry_run: bool,
) -> ApiResult<RetentionSweepResult> {
    let policies = state
        .store
        .list_artifact_retention_policies(Some(project_id))
        .await?;
    let enabled: Vec<ArtifactRetentionPolicy> =
        policies.into_iter().filter(|p| p.enabled).collect();
    let policies_evaluated = enabled.len();
    let now = now_millis();
    let mut deleted_count = 0i64;
    let mut freed_bytes = 0i64;
    let mut candidates = Vec::new();

    for pol in &enabled {
        let protect = if pol.protect_regex.is_empty() {
            None
        } else {
            Regex::new(&pol.protect_regex).ok()
        };
        let age_cutoff = if pol.max_age_days > 0 {
            Some(now - pol.max_age_days * 86_400_000)
        } else {
            None
        };
        let mut pol_deleted = 0i64;

        // 1. Package formats
        if pol.format != "oci" {
            let fmt_filter = if pol.format == "all" {
                None
            } else {
                Some(pol.format.clone())
            };
            let pkgs = state.store.list_packages(project_id, fmt_filter).await?;
            for pkg in pkgs {
                if !matches_pattern(&pol.name_pattern, &pkg.name) {
                    continue;
                }
                let vers = state.store.list_package_versions(pkg.id).await?;
                let mut seen_unprotected = 0i64;
                for v in vers {
                    if let Some(re) = &protect
                        && re.is_match(&v.version)
                    {
                        continue;
                    }
                    seen_unprotected += 1;
                    let over_keep = pol.keep_last > 0 && seen_unprotected > pol.keep_last;
                    let too_old = age_cutoff.is_some_and(|cut| v.created_at < cut);
                    if over_keep || too_old {
                        let files = state.store.list_package_files(v.id).await?;
                        let size: i64 = files.iter().map(|f| f.size_bytes).sum();
                        if !dry_run {
                            delete_version_files_from_disk(state, v.id).await;
                            state
                                .store
                                .delete_package_version(project_id, pkg.id, &v.version)
                                .await?;
                            audit_artifact(
                                state,
                                project_id,
                                actor,
                                "deleted",
                                &pkg.format,
                                &pkg.name,
                                &v.version,
                                "",
                                "",
                                json!({ "policy": pol.name, "sizeBytes": size }),
                            )
                            .await;
                        }
                        deleted_count += 1;
                        pol_deleted += 1;
                        freed_bytes += size;
                        candidates.push(RetentionCandidate {
                            policy_name: pol.name.clone(),
                            format: pkg.format.clone(),
                            artifact_name: pkg.name.clone(),
                            version_or_tag: v.version,
                            size_bytes: size,
                            deleted: !dry_run,
                        });
                    }
                }
            }
            if !dry_run {
                state.store.purge_orphaned_packages(project_id).await?;
            }
        }

        // 2. OCI container images
        if pol.format == "all" || pol.format == "oci" {
            let images = state.store.list_images(project_id).await?;
            for img in images {
                if !matches_pattern(&pol.name_pattern, &img.name) {
                    continue;
                }
                let Some(image_id) = state.store.image_id(project_id, img.name.clone()).await?
                else {
                    continue;
                };
                let tags = state.store.image_tags(image_id).await?;
                let mut seen_unprotected = 0i64;
                for tag in tags {
                    if let Some(re) = &protect
                        && re.is_match(&tag.name)
                    {
                        continue;
                    }
                    seen_unprotected += 1;
                    let over_keep = pol.keep_last > 0 && seen_unprotected > pol.keep_last;
                    let too_old = age_cutoff.is_some_and(|cut| tag.updated_at < cut);
                    if over_keep || too_old {
                        if !dry_run {
                            state.store.delete_tag(image_id, tag.name.clone()).await?;
                            audit_artifact(
                                state,
                                project_id,
                                actor,
                                "deleted",
                                "oci",
                                &img.name,
                                &tag.name,
                                &tag.digest,
                                "",
                                json!({ "policy": pol.name, "sizeBytes": tag.total_size }),
                            )
                            .await;
                        }
                        deleted_count += 1;
                        pol_deleted += 1;
                        freed_bytes += tag.total_size;
                        candidates.push(RetentionCandidate {
                            policy_name: pol.name.clone(),
                            format: "oci".into(),
                            artifact_name: img.name.clone(),
                            version_or_tag: tag.name,
                            size_bytes: tag.total_size,
                            deleted: !dry_run,
                        });
                    }
                }
            }
        }

        if !dry_run {
            state
                .store
                .record_retention_policy_run(pol.id, pol_deleted)
                .await?;
        }
    }

    // Blobs no longer referenced by any deleted tag are freed by the registry's hourly
    // garbage collection.
    Ok(RetentionSweepResult {
        dry_run,
        policies_evaluated,
        deleted_count,
        freed_bytes,
        candidates,
    })
}

pub async fn maintenance(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tick.tick().await;
        let Ok(policies) = state.store.list_artifact_retention_policies(None).await else {
            continue;
        };
        let pids: HashSet<i64> = policies.into_iter().map(|p| p.project_id).collect();
        for pid in pids {
            if let Err(e) = apply_retention_for_project(&state, pid, None, false).await {
                tracing::warn!(project_id = pid, "artifact retention sweep: {e:?}");
            }
        }
    }
}

// -------------------------------------------------------------------------------------------------
// Upstream Proxies & Artifact Caching

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProxyCreds {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpstreamProxyInput {
    pub name: String,
    pub format: String,
    pub upstream_url: String,
    #[serde(default = "default_prio")]
    pub priority: i64,
    #[serde(default = "default_ttl")]
    pub cache_ttl_seconds: i64,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_prio() -> i64 {
    100
}
fn default_ttl() -> i64 {
    3600
}

fn proxy_ctx(id: i64) -> String {
    format!("upstream-proxy:{id}")
}

pub async fn list_upstream_proxies(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<UpstreamProxy>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state.store.list_upstream_proxies(project.id, None).await?,
    ))
}

pub async fn create_upstream_proxy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    Json(input): Json<UpstreamProxyInput>,
) -> ApiResult<(StatusCode, Json<UpstreamProxy>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if input.name.trim().is_empty() || char_len(&input.name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    if !matches!(
        input.format.as_str(),
        "helm" | "npm" | "pypi" | "maven" | "nuget" | "go" | "generic"
    ) {
        return Err(ApiError::bad_request("invalid upstream proxy format"));
    }
    let url = input.upstream_url.trim().trim_end_matches('/').to_string();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(ApiError::bad_request(
            "upstreamUrl must start with http:// or https://",
        ));
    }
    let rec = state
        .store
        .create_upstream_proxy(NewUpstreamProxy {
            project_id: project.id,
            name: input.name.trim().to_string(),
            format: input.format,
            upstream_url: url,
            priority: input.priority,
            cache_ttl_seconds: input.cache_ttl_seconds.max(0),
            username: input.username.trim().to_string(),
            enabled: input.enabled,
        })
        .await?;
    if !input.password.is_empty() || !input.username.is_empty() {
        let raw = serde_json::to_vec(&ProxyCreds {
            username: input.username.trim().to_string(),
            password: input.password,
        })
        .map_err(ApiError::internal)?;
        let cipher = state.secrets.seal(&raw, &proxy_ctx(rec.id));
        state
            .store
            .set_upstream_proxy_credentials(rec.id, cipher)
            .await?;
        return Ok((
            StatusCode::CREATED,
            Json(state.store.get_upstream_proxy(project.id, rec.id).await?),
        ));
    }
    Ok((StatusCode::CREATED, Json(rec)))
}

pub async fn delete_upstream_proxy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    state.store.delete_upstream_proxy(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PurgeCacheResult {
    pub deleted_versions: i64,
}

pub async fn purge_upstream_proxy_cache(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<PurgeCacheResult>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let proxy = state.store.get_upstream_proxy(project.id, id).await?;
    let ver_ids = state
        .store
        .cached_version_ids_for_proxy(project.id, id)
        .await?;
    for vid in ver_ids {
        delete_version_files_from_disk(&state, vid).await;
    }
    let deleted_versions = state
        .store
        .delete_cached_versions_for_proxy(project.id, id)
        .await?;
    audit_artifact(
        &state,
        project.id,
        user.0.as_ref(),
        "purged",
        &proxy.format,
        &proxy.name,
        "",
        "",
        "",
        json!({ "deletedVersions": deleted_versions }),
    )
    .await;
    Ok(Json(PurgeCacheResult { deleted_versions }))
}

/// Largest file an upstream proxy may return; the same cap as a direct upload.
const MAX_PROXIED_BYTES: usize = 128 * 1024 * 1024;

/// A package file looked up locally, then through upstream proxies when it is missing.
pub(super) struct ProxiedFile<'a> {
    pub format: &'a str,
    /// Path of the file below the upstream URL, e.g. `org/acme/lib/1.0/lib-1.0.jar`.
    pub sub_path: &'a str,
    pub name: &'a str,
    pub normalized_name: &'a str,
    pub version: &'a str,
    pub filename: &'a str,
    pub pkg_meta: Value,
}

fn safe_sub_path(p: &str) -> bool {
    !p.is_empty()
        && !p.contains(['?', '#', '\\', '%'])
        && p.split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Reads an upstream response body, refusing anything over `MAX_PROXIED_BYTES`.
async fn read_capped(mut resp: reqwest::Response) -> Option<Vec<u8>> {
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_PROXIED_BYTES as u64)
    {
        return None;
    }
    let mut data = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        if data.len() + chunk.len() > MAX_PROXIED_BYTES {
            return None;
        }
        data.extend_from_slice(&chunk);
    }
    Some(data)
}

/// Fetches a file through the project's enabled upstream proxies for `f.format`, in priority
/// order, and caches the first hit as a local package version. Remote addresses are resolved
/// and pinned (private networks refused unless the server allows them); redirects are not
/// followed.
async fn proxy_fetch_and_cache(
    state: &AppState,
    project_id: i64,
    actor: Option<&User>,
    f: &ProxiedFile<'_>,
) -> ApiResult<Option<(Vec<u8>, String)>> {
    if !safe_sub_path(f.sub_path)
        || state
            .store
            .package_has_local_versions(project_id, f.format, f.normalized_name)
            .await?
    {
        return Ok(None);
    }
    let proxies = state
        .store
        .list_upstream_proxies(project_id, Some(f.format.into()))
        .await?;
    for proxy in proxies.into_iter().filter(|p| p.enabled) {
        let url = format!(
            "{}/{}",
            proxy.upstream_url.trim_end_matches('/'),
            f.sub_path.trim_start_matches('/')
        );
        let Ok(client) = pinned_client(&url, state.config.remotes_allow_private).await else {
            continue;
        };
        let mut req = client.get(&url);
        if proxy.has_credentials
            && let Ok(cipher) = state.store.upstream_proxy_credentials(proxy.id).await
            && let Ok(raw) = state.secrets.open(&cipher, &proxy_ctx(proxy.id))
            && let Ok(creds) = serde_json::from_slice::<ProxyCreds>(&raw)
            && !creds.password.is_empty()
        {
            req = req.basic_auth(creds.username, Some(creds.password));
        }
        let Ok(resp) = req.send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Some(data) = read_capped(resp).await else {
            continue;
        };
        let (_p, ver, file) = save_package_file(
            state,
            project_id,
            f.format,
            f.name,
            f.normalized_name,
            "Cached from upstream proxy",
            f.pkg_meta.clone(),
            f.version,
            json!({ "upstreamUrl": url, "upstreamProxyId": proxy.id }),
            "",
            actor.map(|u| u.id),
            f.filename,
            &data,
        )
        .await?;
        state.store.mark_version_cached(ver.id, proxy.id).await?;
        state.store.bump_proxy_fetch(proxy.id).await?;
        audit_artifact(
            state,
            project_id,
            actor,
            "cached",
            f.format,
            f.name,
            f.version,
            &file.sha256,
            "",
            json!({ "proxy": proxy.name, "upstreamUrl": url }),
        )
        .await;
        return Ok(Some((data, file.sha256)));
    }
    Ok(None)
}

/// Whether a local file came from an upstream proxy whose cache lifetime has run out.
/// Counts a cache hit when it is still fresh.
async fn cached_copy_expired(state: &AppState, project_id: i64, file: &PackageFile) -> bool {
    let Ok(info) = state
        .store
        .package_version_cache_info(file.version_id)
        .await
    else {
        return false;
    };
    let Some(pid) = info.cached_from_proxy_id else {
        return false;
    };
    let Ok(proxy) = state.store.get_upstream_proxy(project_id, pid).await else {
        return false;
    };
    if proxy.cache_ttl_seconds > 0
        && now_millis() > file.created_at + proxy.cache_ttl_seconds * 1000
    {
        return true;
    }
    let _ = state.store.bump_proxy_hit(pid).await;
    false
}

/// Serves a package file from local storage, falling back to the project's upstream proxies
/// when it is missing, and refreshing a proxied copy whose cache lifetime has expired (the stale
/// copy is served when the upstream cannot be reached).
pub(super) async fn serve_or_proxy(
    state: &AppState,
    project_id: i64,
    actor: Option<&User>,
    f: ProxiedFile<'_>,
) -> ApiResult<axum::response::Response> {
    match state
        .store
        .get_package_file_by_name(
            project_id,
            f.format,
            f.normalized_name,
            Some(f.version),
            f.filename,
        )
        .await
    {
        Ok(file) => {
            if cached_copy_expired(state, project_id, &file).await
                && let Ok(Some((data, sha))) =
                    proxy_fetch_and_cache(state, project_id, actor, &f).await
            {
                return Ok(serve_file_bytes(data, f.filename, Some(&sha)));
            }
            let bytes = tokio::fs::read(pkg_file_path(state, file.id))
                .await
                .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "artifact missing on disk"))?;
            Ok(serve_file_bytes(bytes, &file.filename, Some(&file.sha256)))
        }
        Err(StoreError::NotFound) => {
            match proxy_fetch_and_cache(state, project_id, actor, &f).await? {
                Some((data, sha)) => Ok(serve_file_bytes(data, f.filename, Some(&sha))),
                None => Err(ApiError::new(StatusCode::NOT_FOUND, "artifact not found")),
            }
        }
        Err(e) => Err(e.into()),
    }
}

#[derive(Deserialize)]
struct ReplicaQuery {
    format: String,
    name: String,
    normalized: String,
    version: String,
    filename: String,
}

/// `PUT /pkg/{project}/replica?format=&name=&normalized=&version=&filename=`: stores one package
/// file sent by another Bytewharf region's replication rule. Needs registry push access.
pub(super) async fn receive_replica(
    state: &AppState,
    project_id: i64,
    actor: Option<&User>,
    uri: &axum::http::Uri,
    body: &[u8],
) -> ApiResult<axum::response::Response> {
    use axum::response::IntoResponse;
    let Query(q) = Query::<ReplicaQuery>::try_from_uri(uri).map_err(|_| {
        ApiError::bad_request("format, name, normalized, version and filename are required")
    })?;
    if !matches!(
        q.format.as_str(),
        "helm" | "npm" | "pypi" | "maven" | "nuget" | "go" | "generic"
    ) {
        return Err(ApiError::bad_request("invalid format"));
    }
    if q.name.is_empty()
        || q.normalized.is_empty()
        || q.version.is_empty()
        || char_len(&q.name) > 255
        || char_len(&q.version) > 128
    {
        return Err(ApiError::bad_request("invalid name or version"));
    }
    let filename =
        safe_filename(&q.filename).ok_or_else(|| ApiError::bad_request("invalid filename"))?;
    let (_p, _v, file) = save_package_file(
        state,
        project_id,
        &q.format,
        &q.name,
        &q.normalized,
        "",
        json!({ "replicated": true }),
        &q.version,
        json!({}),
        "",
        actor.map(|u| u.id),
        &filename,
        body,
    )
    .await?;
    audit_artifact(
        state,
        project_id,
        actor,
        "replica_received",
        &q.format,
        &q.name,
        &q.version,
        &file.sha256,
        "",
        json!({ "filename": filename }),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "sha256": file.sha256, "sizeBytes": file.size_bytes })),
    )
        .into_response())
}

// -------------------------------------------------------------------------------------------------
// Multi-Region Artifact Replication

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplicationRuleInput {
    pub name: String,
    pub region: String,
    #[serde(default = "default_all")]
    pub format_filter: String,
    #[serde(default = "default_star")]
    pub name_pattern: String,
    pub target_url: String,
    pub target_project: String,
    #[serde(default)]
    pub container_registry_id: Option<i64>,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn repl_ctx(id: i64) -> String {
    format!("artifact-replication:{id}")
}

pub async fn list_replication_rules(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ArtifactReplicationRule>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_replication_rules(project.id).await?))
}

pub async fn list_replication_runs(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ArtifactReplicationRun>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_replication_runs(project.id).await?))
}

pub async fn create_replication_rule(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    Json(input): Json<ReplicationRuleInput>,
) -> ApiResult<(StatusCode, Json<ArtifactReplicationRule>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if input.name.trim().is_empty() || char_len(&input.name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    if input.region.trim().is_empty() || char_len(&input.region) > 64 {
        return Err(ApiError::bad_request("region is required (e.g. us-east-1)"));
    }
    if !matches!(
        input.format_filter.as_str(),
        "all" | "helm" | "npm" | "pypi" | "maven" | "nuget" | "go" | "generic"
    ) {
        return Err(ApiError::bad_request("invalid formatFilter"));
    }
    let url = input.target_url.trim().trim_end_matches('/').to_string();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(ApiError::bad_request(
            "targetUrl must start with http:// or https://",
        ));
    }
    if input.target_project.trim().is_empty() {
        return Err(ApiError::bad_request("targetProject is required"));
    }
    let rec = state
        .store
        .create_replication_rule(NewReplicationRule {
            project_id: project.id,
            name: input.name.trim().to_string(),
            region: input.region.trim().to_string(),
            format_filter: input.format_filter,
            name_pattern: if input.name_pattern.trim().is_empty() {
                "*".into()
            } else {
                input.name_pattern.trim().to_string()
            },
            target_url: url,
            target_project: input.target_project.trim().to_string(),
            container_registry_id: input.container_registry_id,
            username: input.username.trim().to_string(),
            enabled: input.enabled,
        })
        .await?;
    if !input.password.is_empty() || !input.username.is_empty() {
        let raw = serde_json::to_vec(&ProxyCreds {
            username: input.username.trim().to_string(),
            password: input.password,
        })
        .map_err(ApiError::internal)?;
        let cipher = state.secrets.seal(&raw, &repl_ctx(rec.id));
        state
            .store
            .set_replication_rule_credentials(rec.id, cipher)
            .await?;
        return Ok((
            StatusCode::CREATED,
            Json(state.store.get_replication_rule(project.id, rec.id).await?),
        ));
    }
    Ok((StatusCode::CREATED, Json(rec)))
}

pub async fn delete_replication_rule(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    state.store.delete_replication_rule(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplicationSyncSummary {
    pub rules_executed: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub runs: Vec<ArtifactReplicationRun>,
}

async fn execute_single_replication_rule(
    state: &AppState,
    project_id: i64,
    actor: Option<&User>,
    rule: &ArtifactReplicationRule,
) -> ApiResult<(usize, usize, Vec<ArtifactReplicationRun>)> {
    let fmt = if rule.format_filter == "all" {
        None
    } else {
        Some(rule.format_filter.clone())
    };
    let pkgs = state.store.list_packages(project_id, fmt).await?;
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut runs = Vec::new();

    let creds = match state.store.replication_rule_credentials(rule.id).await {
        Ok(c) if !c.is_empty() => state
            .secrets
            .open(&c, &repl_ctx(rule.id))
            .ok()
            .and_then(|raw| serde_json::from_slice::<ProxyCreds>(&raw).ok()),
        _ => None,
    };

    for pkg in pkgs {
        if !matches_pattern(&rule.name_pattern, &pkg.name) {
            continue;
        }
        let vers = state.store.list_package_versions(pkg.id).await?;
        for v in vers {
            let files = state.store.list_package_files(v.id).await?;
            for f in files {
                let Ok(bytes) = tokio::fs::read(pkg_file_path(state, f.id)).await else {
                    continue;
                };
                let push_url = match reqwest::Url::parse_with_params(
                    &format!(
                        "{}/pkg/{}/replica",
                        rule.target_url.trim_end_matches('/'),
                        rule.target_project
                    ),
                    &[
                        ("format", pkg.format.as_str()),
                        ("name", pkg.name.as_str()),
                        ("normalized", pkg.normalized_name.as_str()),
                        ("version", v.version.as_str()),
                        ("filename", f.filename.as_str()),
                    ],
                ) {
                    Ok(u) => u.to_string(),
                    Err(_) => continue,
                };
                let client =
                    match pinned_client(&push_url, state.config.remotes_allow_private).await {
                        Ok(c) => c,
                        Err(e) => {
                            failed += 1;
                            let run = state
                                .store
                                .insert_replication_run(
                                    rule.id,
                                    project_id,
                                    &rule.region,
                                    &pkg.format,
                                    &pkg.name,
                                    &v.version,
                                    "failed",
                                    &e.to_string(),
                                )
                                .await?;
                            runs.push(run);
                            continue;
                        }
                    };
                let mut req = client.put(&push_url).body(bytes);
                if let Some(c) = &creds
                    && !c.password.is_empty()
                {
                    if c.username.is_empty() {
                        req = req.bearer_auth(&c.password);
                    } else {
                        req = req.basic_auth(&c.username, Some(&c.password));
                    }
                }
                let (st, detail) = match req.send().await {
                    Ok(r) if r.status().is_success() => {
                        succeeded += 1;
                        (
                            "succeeded",
                            format!("HTTP {} -> {}", r.status().as_u16(), rule.region),
                        )
                    }
                    Ok(r) => {
                        failed += 1;
                        (
                            "failed",
                            format!("HTTP {} from {push_url}", r.status().as_u16()),
                        )
                    }
                    Err(e) => {
                        failed += 1;
                        ("failed", e.to_string())
                    }
                };
                let run = state
                    .store
                    .insert_replication_run(
                        rule.id,
                        project_id,
                        &rule.region,
                        &pkg.format,
                        &pkg.name,
                        &v.version,
                        st,
                        &detail,
                    )
                    .await?;
                runs.push(run);
                if st == "succeeded" {
                    audit_artifact(
                        state,
                        project_id,
                        actor,
                        "replicated",
                        &pkg.format,
                        &pkg.name,
                        &v.version,
                        &f.sha256,
                        &rule.region,
                        json!({ "rule": rule.name, "targetUrl": rule.target_url, "targetProject": rule.target_project }),
                    )
                    .await;
                }
            }
        }
    }

    let summary_status = if failed > 0 && succeeded == 0 {
        "failed"
    } else if failed > 0 {
        "partial"
    } else {
        "succeeded"
    };
    state
        .store
        .record_replication_status(
            rule.id,
            summary_status,
            format!("{succeeded} succeeded, {failed} failed ({})", rule.region),
        )
        .await?;
    Ok((succeeded, failed, runs))
}

pub async fn run_replication_rule(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<ReplicationSyncSummary>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let rule = state.store.get_replication_rule(project.id, id).await?;
    let (succeeded, failed, runs) =
        execute_single_replication_rule(&state, project.id, user.0.as_ref(), &rule).await?;
    Ok(Json(ReplicationSyncSummary {
        rules_executed: 1,
        succeeded,
        failed,
        runs,
    }))
}

pub async fn sync_all_replications(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<ReplicationSyncSummary>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let rules: Vec<ArtifactReplicationRule> = state
        .store
        .list_replication_rules(project.id)
        .await?
        .into_iter()
        .filter(|r| r.enabled)
        .collect();
    let mut total_ok = 0usize;
    let mut total_err = 0usize;
    let mut all_runs = Vec::new();
    for rule in &rules {
        let (ok, err, runs) =
            execute_single_replication_rule(&state, project.id, user.0.as_ref(), rule).await?;
        total_ok += ok;
        total_err += err;
        all_runs.extend(runs);
    }
    Ok(Json(ReplicationSyncSummary {
        rules_executed: rules.len(),
        succeeded: total_ok,
        failed: total_err,
        runs: all_runs,
    }))
}

// -------------------------------------------------------------------------------------------------
// Artifact Promotion

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PromoteArtifactInput {
    pub artifact_kind: String,
    #[serde(default)]
    pub package_id: Option<i64>,
    #[serde(default)]
    pub artifact_name: String,
    pub version_or_tag: String,
    pub to_stage: String,
    #[serde(default)]
    pub retag_to: String,
    #[serde(default)]
    pub target_project_slug: Option<String>,
    #[serde(default)]
    pub notes: String,
}

pub async fn list_artifact_promotions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ArtifactPromotion>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state.store.list_artifact_promotions(project.id).await?,
    ))
}

pub async fn promote_artifact(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    Json(input): Json<PromoteArtifactInput>,
) -> ApiResult<(StatusCode, Json<ArtifactPromotion>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if !matches!(input.artifact_kind.as_str(), "package" | "image") {
        return Err(ApiError::bad_request(
            "artifactKind must be package or image",
        ));
    }
    if input.to_stage.trim().is_empty() || char_len(&input.to_stage) > 64 {
        return Err(ApiError::bad_request("toStage is required"));
    }

    let target_proj = if let Some(tp_slug) = &input.target_project_slug
        && !tp_slug.trim().is_empty()
    {
        let (tp, _) = load_project(&state, &user, tp_slug, Perm::RegistryPush).await?;
        Some(tp)
    } else {
        None
    };

    let to_stage = input.to_stage.trim().to_string();
    let actor = user.0.as_ref();

    let (from_stage, pkg_id, artifact_name, format, digest) = if input.artifact_kind == "package" {
        let pid = input
            .package_id
            .ok_or_else(|| ApiError::bad_request("packageId is required for package promotion"))?;
        let pkg = state.store.get_package(project.id, pid).await?;
        let vers = state.store.list_package_versions(pkg.id).await?;
        let ver = vers
            .into_iter()
            .find(|v| v.version == input.version_or_tag)
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "package version not found"))?;
        let info = state.store.package_version_cache_info(ver.id).await?;
        state
            .store
            .set_package_version_stage(ver.id, &to_stage)
            .await?;

        let files = state.store.list_package_files(ver.id).await?;
        if let Some(tp) = &target_proj {
            for f in &files {
                if let Ok(bytes) = tokio::fs::read(pkg_file_path(&state, f.id)).await {
                    let (_, new_ver, _) = save_package_file(
                        &state,
                        tp.id,
                        &pkg.format,
                        &pkg.name,
                        &pkg.normalized_name,
                        &pkg.description,
                        pkg.metadata.clone(),
                        &ver.version,
                        ver.metadata.clone(),
                        &ver.readme,
                        actor.map(|u| u.id),
                        &f.filename,
                        &bytes,
                    )
                    .await?;
                    state
                        .store
                        .set_package_version_stage(new_ver.id, &to_stage)
                        .await?;
                }
            }
        }
        let d = files.first().map_or_else(String::new, |f| f.sha256.clone());
        (info.stage, Some(pkg.id), pkg.name, pkg.format, d)
    } else {
        let dst_id = target_proj.as_ref().map_or(project.id, |p| p.id);
        let to_tag = if input.retag_to.trim().is_empty() {
            to_stage.clone()
        } else {
            input.retag_to.trim().to_string()
        };
        let d = state
            .store
            .promote_oci_tag(
                project.id,
                &input.artifact_name,
                &input.version_or_tag,
                dst_id,
                &to_tag,
            )
            .await?;
        (
            "registry".to_string(),
            None,
            input.artifact_name.clone(),
            "oci".to_string(),
            d,
        )
    };

    let rec = state
        .store
        .insert_artifact_promotion(NewArtifactPromotion {
            project_id: project.id,
            artifact_kind: input.artifact_kind,
            package_id: pkg_id,
            artifact_name: artifact_name.clone(),
            version_or_tag: input.version_or_tag.clone(),
            from_stage: from_stage.clone(),
            to_stage: to_stage.clone(),
            retagged_to: input.retag_to.trim().to_string(),
            target_project_id: target_proj.as_ref().map(|p| p.id),
            promoted_by: actor.map(|u| u.id),
            notes: input.notes.trim().to_string(),
        })
        .await?;

    audit_artifact(
        &state,
        project.id,
        actor,
        "promoted",
        &format,
        &artifact_name,
        &input.version_or_tag,
        &digest,
        "",
        json!({
            "fromStage": from_stage,
            "toStage": to_stage,
            "retaggedTo": input.retag_to,
            "targetProject": target_proj.as_ref().map(|p| p.slug.as_str()),
        }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(rec)))
}

// -------------------------------------------------------------------------------------------------
// Artifact Metadata (Labels & Annotations)

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetadataQuery {
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactMetadataInput {
    pub artifact_kind: String,
    pub artifact_name: String,
    pub version_or_tag: String,
    #[serde(default)]
    pub labels: Value,
    #[serde(default)]
    pub annotations: Value,
}

pub async fn list_artifact_metadata(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    Query(q): Query<MetadataQuery>,
) -> ApiResult<Json<Vec<ArtifactMetadataEntry>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .list_artifact_metadata(project.id, q.name)
            .await?,
    ))
}

pub async fn upsert_artifact_metadata(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    Json(input): Json<ArtifactMetadataInput>,
) -> ApiResult<Json<ArtifactMetadataEntry>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if !matches!(input.artifact_kind.as_str(), "package" | "image") {
        return Err(ApiError::bad_request(
            "artifactKind must be package or image",
        ));
    }
    if input.artifact_name.trim().is_empty() || input.version_or_tag.trim().is_empty() {
        return Err(ApiError::bad_request(
            "artifactName and versionOrTag are required",
        ));
    }
    let labels = if input.labels.is_object() {
        input.labels
    } else {
        json!({})
    };
    let annotations = if input.annotations.is_object() {
        input.annotations
    } else {
        json!({})
    };
    let entry = state
        .store
        .upsert_artifact_metadata(
            project.id,
            &input.artifact_kind,
            input.artifact_name.trim(),
            input.version_or_tag.trim(),
            labels.clone(),
            annotations.clone(),
            user.0.as_ref().map(|u| u.id),
        )
        .await?;
    audit_artifact(
        &state,
        project.id,
        user.0.as_ref(),
        "metadata_updated",
        &entry.artifact_kind,
        &entry.artifact_name,
        &entry.version_or_tag,
        "",
        "",
        json!({ "labels": labels, "annotations": annotations }),
    )
    .await;
    Ok(Json(entry))
}

pub async fn delete_artifact_metadata(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    state.store.delete_artifact_metadata(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// -------------------------------------------------------------------------------------------------
// Artifact Audit Trails

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditQuery {
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
}

pub async fn list_artifact_audit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<Vec<ArtifactAuditEvent>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .list_artifact_audit(project.id, q.format, q.action)
            .await?,
    ))
}

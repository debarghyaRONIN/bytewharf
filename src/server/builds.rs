//! Build execution around jobs: artifacts and caches (tar archives of workspace paths), test
//! reports, runner fleet management, notifications, and the pipeline editor's endpoints.
//!
//! Archives are stored as files under `<data>/build-files/<id>` and recorded in `build_files`.
//! Runners upload them with the job's token after its steps and download the ones a job needs
//! before its first step. Artifacts expire; caches are evicted when unused or over a
//! repository's quota. A sweep removes files nothing refers to.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use super::api::{ApiResult, load_repo, require_user};
use super::ci::{
    RUNNER_TOKEN_PREFIX, RepoLoader, bearer, job_run, load_repo_role, load_run, require_site_admin,
    spec, unauthorized,
};
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_branch};
use crate::access::Perm;
use crate::auth::hash_token;
use crate::gitrepo::{GitError, Signature};
use crate::pipeline::{self, Cache, Job, JobKind};
use crate::store::{
    BuildFile, NewFile, PipelineCache, Repo, Run, RunJob, RunStatus, StoreError, TestRun,
    TestSummary, now_millis,
};

/// The largest archive of one path, for artifacts and caches.
const MAX_ARCHIVE_BYTES: i64 = 2 * 1024 * 1024 * 1024;
/// The largest test report upload.
const MAX_REPORT_BYTES: i64 = 32 * 1024 * 1024;
/// A repository's caches are kept within this size, least recently used first out.
const CACHE_QUOTA_BYTES: i64 = 10 * 1024 * 1024 * 1024;
/// Caches nobody restored for this long are deleted.
const CACHE_UNUSED_MS: i64 = 14 * 24 * 60 * 60 * 1000;
/// A runner seen this recently counts as online.
const ONLINE_MS: i64 = 90 * 1000;
/// Files the pipeline editor commits are at most this large.
const MAX_EDIT_BYTES: usize = 1024 * 1024;

fn files_dir(state: &AppState) -> PathBuf {
    state.config.data_dir.join("build-files")
}

fn file_path(state: &AppState, id: i64) -> PathBuf {
    files_dir(state).join(id.to_string())
}

async fn remove_files(state: &AppState, ids: impl IntoIterator<Item = i64>) {
    for id in ids {
        let _ = tokio::fs::remove_file(file_path(state, id)).await;
    }
}

// ---------------------------------------------------------------------------------------------
// What a claimed job gets

/// The cache a job restores before its steps and saves after them.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimedCache {
    /// The key with `hashFiles(…)` filled in.
    key: String,
    paths: Vec<String>,
    /// The key of the cache being restored, if any.
    restored: Option<String>,
    /// Whether `restored` is `key` itself, in which case nothing needs saving.
    exact: bool,
}

/// An archive to unpack into the workspace, from `/runner/job/files/{id}`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Download {
    id: i64,
    /// Where in the workspace the archive's top entry goes.
    path: String,
    /// "artifact" or "cache".
    kind: &'static str,
    /// The job an artifact came from.
    from: Option<String>,
}

/// Fills in `${{ hashFiles('a', 'b') }}`: a digest of those files at the run's commit, so the
/// key changes whenever they do. Missing files count as empty.
async fn resolve_key(state: &AppState, run: &Run, key: &str) -> ApiResult<String> {
    const OPEN: &str = "${{";
    let mut out = String::new();
    let mut rest = key;
    while let Some(i) = rest.find(OPEN) {
        out.push_str(&rest[..i]);
        let after = &rest[i + OPEN.len()..];
        let end = after
            .find("}}")
            .ok_or_else(|| ApiError::bad_request("cache key: unclosed ${{"))?;
        let expr = after[..end].trim();
        let args = expr
            .strip_prefix("hashFiles(")
            .and_then(|a| a.strip_suffix(')'))
            .ok_or_else(|| {
                ApiError::bad_request(format!(
                    "cache key: only hashFiles(…) may be used, not {expr:?}"
                ))
            })?;
        let mut hasher = Sha256::new();
        for arg in args.split(',').map(str::trim).filter(|a| !a.is_empty()) {
            let path = arg
                .strip_prefix('\'')
                .and_then(|a| a.strip_suffix('\''))
                .or_else(|| arg.strip_prefix('"').and_then(|a| a.strip_suffix('"')))
                .ok_or_else(|| ApiError::bad_request("cache key: hashFiles takes quoted paths"))?;
            let id = match state.git.blob_id(run.repo_id, &run.commit_sha, path).await {
                Ok(id) => id.unwrap_or_default(),
                Err(GitError::Invalid(_)) => {
                    return Err(ApiError::bad_request(format!(
                        "cache key: {path:?} is not a valid path"
                    )));
                }
                Err(e) => return Err(e.into()),
            };
            hasher.update(path.as_bytes());
            hasher.update([0]);
            hasher.update(id.as_bytes());
            hasher.update([0]);
        }
        out.push_str(&hex::encode(hasher.finalize())[..32]);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    if out.trim().is_empty() || out.len() > 250 {
        return Err(ApiError::bad_request("cache key must be 1-250 characters"));
    }
    Ok(out)
}

pub(super) async fn prepare_cache(
    state: &AppState,
    run: &Run,
    cache: Option<Cache>,
) -> ApiResult<(Option<ClaimedCache>, Vec<Download>)> {
    let Some(cache) = cache else {
        return Ok((None, vec![]));
    };
    let key = resolve_key(state, run, &cache.key).await?;
    let mut restore_keys = Vec::new();
    for k in &cache.restore_keys {
        restore_keys.push(resolve_key(state, run, k).await?);
    }
    // Caches are kept per branch. A job restores its own branch's cache, else the default
    // branch's, but never another branch's: otherwise any branch could plant files that the
    // default branch's builds (with their secrets) would then run.
    let default_branch = state.store.repo(run.repo_id).await?.default_branch;
    let mut scopes = vec![run.branch.clone()];
    if default_branch != run.branch {
        scopes.push(default_branch);
    }
    let mut found = None;
    for branch in &scopes {
        found = state
            .store
            .find_cache(
                run.repo_id,
                cache_scope(branch, &key),
                restore_keys
                    .iter()
                    .map(|k| cache_scope(branch, k))
                    .collect(),
            )
            .await?;
        if found.is_some() {
            break;
        }
    }
    let own_key = cache_scope(&run.branch, &key);
    let found_key = found.as_ref().map(|(c, _)| c.key.clone());
    let (restored, downloads) = match found {
        Some((c, files)) => (
            Some(
                c.key
                    .split_once(':')
                    .map_or(c.key.clone(), |(_, k)| k.to_string()),
            ),
            files
                .into_iter()
                .map(|f| Download {
                    id: f.id,
                    path: f.path,
                    kind: "cache",
                    from: None,
                })
                .collect(),
        ),
        None => (None, vec![]),
    };
    Ok((
        Some(ClaimedCache {
            exact: found_key.as_deref() == Some(own_key.as_str()),
            key,
            paths: cache.paths,
            restored,
        }),
        downloads,
    ))
}

/// The artifacts of the jobs this job needs, in the same run.
pub(super) async fn needed_artifacts(
    state: &AppState,
    run: &Run,
    spec: &Job,
) -> ApiResult<Vec<Download>> {
    if spec.needs.is_empty() {
        return Ok(vec![]);
    }
    Ok(state
        .store
        .run_artifacts(run.id)
        .await?
        .into_iter()
        .filter(|f| f.job_group.as_ref().is_some_and(|g| spec.needs.contains(g)))
        .map(|f| Download {
            id: f.id,
            path: f.path,
            kind: "artifact",
            from: f.job,
        })
        .collect())
}

// ---------------------------------------------------------------------------------------------
// Runner uploads and downloads

/// Streams a request body to a temporary file; returns it with its size and SHA-256.
async fn receive(state: &AppState, req: Request, max: i64) -> ApiResult<(PathBuf, i64, String)> {
    let tmp_dir = files_dir(state).join("tmp");
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .map_err(ApiError::internal)?;
    let mut name = [0u8; 12];
    rand::fill(&mut name);
    let tmp = tmp_dir.join(hex::encode(name));
    let result = async {
        let mut file = tokio::fs::File::create(&tmp).await?;
        let mut hasher = Sha256::new();
        let mut size: i64 = 0;
        let mut stream = req.into_body().into_data_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(std::io::Error::other)?;
            size += chunk.len() as i64;
            if size > max {
                return Ok(Err(size));
            }
            hasher.update(&chunk);
            file.write_all(&chunk).await?;
        }
        file.flush().await?;
        Ok::<_, std::io::Error>(Ok((size, hex::encode(hasher.finalize()))))
    }
    .await;
    match result {
        Ok(Ok((size, sha))) => Ok((tmp, size, sha)),
        Ok(Err(_)) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("the upload is larger than {max} bytes"),
            ))
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            Err(ApiError::internal(e))
        }
    }
}

async fn keep(state: &AppState, tmp: &PathBuf, id: i64) -> ApiResult<()> {
    tokio::fs::rename(tmp, file_path(state, id))
        .await
        .map_err(ApiError::internal)
}

fn steps_kind(job: &RunJob) -> ApiResult<(Job, JobKind)> {
    let spec = spec(job).ok_or_else(|| ApiError::bad_request("the job could not be read"))?;
    let kind = spec.kind.clone();
    Ok((spec, kind))
}

/// `PUT /runner/job/artifacts/{index}`: a tar archive of the job's `artifacts.paths[index]`.
pub async fn upload_artifact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(index): Path<usize>,
    req: Request,
) -> ApiResult<StatusCode> {
    let (run, job) = job_run(&state, &headers).await?;
    let (_, kind) = steps_kind(&job)?;
    let JobKind::Steps {
        artifacts: Some(artifacts),
        ..
    } = kind
    else {
        return Err(ApiError::bad_request("this job keeps no artifacts"));
    };
    let path = artifacts
        .paths
        .get(index)
        .ok_or_else(|| ApiError::bad_request("no artifact path with that index"))?
        .clone();
    let (tmp, size, sha256) = receive(&state, req, MAX_ARCHIVE_BYTES).await?;
    let project_id = state.store.repo_project_id(run.repo_id).await?;
    if let Err(e) = super::operations::check_storage_quota(&state, project_id, size).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e);
    }
    let expires = now_millis() + i64::from(artifacts.expire_in_days) * 24 * 60 * 60 * 1000;
    let added = state
        .store
        .add_artifact(run.id, job.id, NewFile { path, size, sha256 }, expires)
        .await;
    let (id, old) = match added {
        Ok(v) => v,
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e.into());
        }
    };
    keep(&state, &tmp, id).await?;
    remove_files(&state, old).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /runner/job/reports/{index}`: a tar archive of `reports.junit[index]`, read as JUnit.
pub async fn upload_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(index): Path<usize>,
    req: Request,
) -> ApiResult<StatusCode> {
    let (run, job) = job_run(&state, &headers).await?;
    let (_, kind) = steps_kind(&job)?;
    let JobKind::Steps { reports, .. } = kind else {
        return Err(ApiError::bad_request("this job has no reports"));
    };
    if index >= reports.len() {
        return Err(ApiError::bad_request("no report path with that index"));
    }
    let (tmp, _, _) = receive(&state, req, MAX_REPORT_BYTES).await?;
    let data = tokio::fs::read(&tmp).await;
    let _ = tokio::fs::remove_file(&tmp).await;
    let data = data.map_err(ApiError::internal)?;
    let results = tokio::task::spawn_blocking(move || crate::junit::results_from_tar(&data))
        .await
        .map_err(ApiError::internal)?
        .map_err(|e| ApiError::bad_request(format!("test report: {e}")))?;
    state
        .store
        .add_test_results(run.repo_id, run.id, job.id, job.attempt, results)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The stored key of a cache saved by `branch`. Git ref names cannot contain `:`, so the
/// branch part is unambiguous.
fn cache_scope(branch: &str, key: &str) -> String {
    format!("{branch}:{key}")
}

async fn job_cache(state: &AppState, run: &Run, job: &RunJob) -> ApiResult<(String, Cache)> {
    let (_, kind) = steps_kind(job)?;
    let JobKind::Steps {
        cache: Some(cache), ..
    } = kind
    else {
        return Err(ApiError::bad_request("this job has no cache"));
    };
    Ok((resolve_key(state, run, &cache.key).await?, cache))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginCache {
    /// Whether to upload; false when the key is saved already or another job is saving it.
    upload: bool,
    key: String,
}

/// `POST /runner/job/cache`: asks to save the job's cache.
pub async fn begin_cache(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<BeginCache>> {
    let (run, job) = job_run(&state, &headers).await?;
    let (key, _) = job_cache(&state, &run, &job).await?;
    let upload = state
        .store
        .begin_cache(run.repo_id, cache_scope(&run.branch, &key), job.id)
        .await?
        .is_some();
    Ok(Json(BeginCache { upload, key }))
}

/// `PUT /runner/job/cache/{index}`: a tar archive of `cache.paths[index]`.
pub async fn upload_cache(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(index): Path<usize>,
    req: Request,
) -> ApiResult<StatusCode> {
    let (run, job) = job_run(&state, &headers).await?;
    let (_, cache) = job_cache(&state, &run, &job).await?;
    let path = cache
        .paths
        .get(index)
        .ok_or_else(|| ApiError::bad_request("no cache path with that index"))?
        .clone();
    let cache_id = state
        .store
        .uploading_cache(run.repo_id, job.id)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::CONFLICT, "begin the cache first"),
            other => other.into(),
        })?;
    let (tmp, size, sha256) = receive(&state, req, MAX_ARCHIVE_BYTES).await?;
    let project_id = state.store.repo_project_id(run.repo_id).await?;
    if let Err(e) = super::operations::check_storage_quota(&state, project_id, size).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e);
    }
    let old = match state
        .store
        .add_cache_file(cache_id, NewFile { path, size, sha256 })
        .await
    {
        Ok(old) => old,
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e.into());
        }
    };
    // The new file's id is not returned by add_cache_file; look it up by path.
    let id = cache_file_id(&state, cache_id, index, &cache).await?;
    keep(&state, &tmp, id).await?;
    remove_files(&state, old).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn cache_file_id(
    state: &AppState,
    cache_id: i64,
    index: usize,
    cache: &Cache,
) -> ApiResult<i64> {
    let path = cache.paths[index].clone();
    state
        .store
        .cache_file_id(cache_id, path)
        .await
        .map_err(Into::into)
}

/// `POST /runner/job/cache/done`: the cache is complete and may be restored.
pub async fn finish_cache(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    let (run, job) = job_run(&state, &headers).await?;
    let cache_id = state
        .store
        .uploading_cache(run.repo_id, job.id)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::CONFLICT, "begin the cache first"),
            other => other.into(),
        })?;
    state.store.complete_cache(cache_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /runner/job/files/{id}`: an archive the job may unpack: an artifact of a job it needs,
/// or a cache of its repository.
pub async fn download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> ApiResult<Response> {
    let (run, job) = job_run(&state, &headers).await?;
    let file = state.store.build_file(id).await?;
    let allowed = match (file.run_id, file.cache_id) {
        (Some(r), _) if r == run.id => {
            let needs = spec(&job).map(|s| s.needs).unwrap_or_default();
            file.job_group.as_ref().is_some_and(|g| needs.contains(g))
        }
        (_, Some(_)) => {
            state
                .store
                .cache_repo(file.cache_id.unwrap_or_default())
                .await?
                == run.repo_id
        }
        _ => false,
    };
    if !allowed {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "no such file"));
    }
    serve_file(&state, &file, None).await
}

async fn serve_file(
    state: &AppState,
    file: &BuildFile,
    name: Option<String>,
) -> ApiResult<Response> {
    let f = tokio::fs::File::open(file_path(state, file.id))
        .await
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "the file is no longer stored"))?;
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(f));
    let mut res = (
        [
            (header::CONTENT_TYPE, "application/x-tar".to_string()),
            (header::CONTENT_LENGTH, file.size.to_string()),
        ],
        body,
    )
        .into_response();
    if let Some(name) = name {
        let safe: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        res.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{safe}.tar\"")
                .parse()
                .expect("a safe header value"),
        );
    }
    Ok(res)
}

// ---------------------------------------------------------------------------------------------
// Artifacts, tests and caches, for people

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactView {
    #[serde(flatten)]
    file: BuildFile,
    /// Whether it can still be downloaded.
    available: bool,
}

pub async fn run_artifacts(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number)): Path<(String, String, i64)>,
) -> ApiResult<Json<Vec<ArtifactView>>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    let run = load_run(&state, &repo, number).await?;
    let now = now_millis();
    Ok(Json(
        state
            .store
            .run_artifacts(run.id)
            .await?
            .into_iter()
            .map(|f| ArtifactView {
                available: f.expires_at.is_none_or(|e| e > now),
                file: f,
            })
            .collect(),
    ))
}

pub async fn artifact_download(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number, id)): Path<(String, String, i64, i64)>,
) -> ApiResult<Response> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    let run = load_run(&state, &repo, number).await?;
    let file = state.store.build_file(id).await?;
    if file.run_id != Some(run.id) || file.job_id.is_none() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "no such artifact"));
    }
    let name = format!(
        "{}-{}-{}",
        run.number,
        file.job.clone().unwrap_or_default(),
        file.path.rsplit('/').next().unwrap_or_default()
    );
    serve_file(&state, &file, Some(name)).await
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TestCounts {
    total: usize,
    passed: usize,
    failed: usize,
    skipped: usize,
    /// Failed in an earlier attempt of the job, passed in the last.
    flaky: usize,
    duration_ms: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestView {
    job: String,
    suite: String,
    classname: String,
    name: String,
    /// passed, failed, error or skipped, in the last attempt.
    status: String,
    duration_ms: i64,
    message: String,
    attempts: i64,
    flaky: bool,
}

#[derive(Serialize)]
pub struct RunTests {
    summary: TestCounts,
    tests: Vec<TestView>,
}

/// A run's test results, one per test and job: the last attempt's, failures first.
pub async fn run_tests(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number)): Path<(String, String, i64)>,
) -> ApiResult<Json<RunTests>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    let run = load_run(&state, &repo, number).await?;
    let mut by_test: BTreeMap<(String, String, String), TestView> = BTreeMap::new();
    let mut order: Vec<(String, String, String)> = Vec::new();
    for t in state.store.run_tests(run.id).await? {
        let key = (t.job.clone(), t.classname.clone(), t.name.clone());
        match by_test.get_mut(&key) {
            Some(v) if t.attempt >= v.attempts => {
                let failed_before = v.flaky || matches!(v.status.as_str(), "failed" | "error");
                v.flaky = t.attempt > v.attempts && failed_before && t.status == "passed";
                v.attempts = t.attempt;
                v.status = t.status;
                v.duration_ms = t.duration_ms;
                v.message = t.message;
            }
            Some(_) => {}
            None => {
                order.push(key.clone());
                by_test.insert(
                    key,
                    TestView {
                        job: t.job,
                        suite: t.suite,
                        classname: t.classname,
                        name: t.name,
                        status: t.status,
                        duration_ms: t.duration_ms,
                        message: t.message,
                        attempts: t.attempt,
                        flaky: false,
                    },
                );
            }
        }
    }
    let mut tests: Vec<TestView> = order
        .into_iter()
        .filter_map(|k| by_test.remove(&k))
        .collect();
    let mut summary = TestCounts::default();
    for t in &tests {
        summary.total += 1;
        summary.duration_ms += t.duration_ms;
        match t.status.as_str() {
            "passed" => summary.passed += 1,
            "skipped" => summary.skipped += 1,
            _ => summary.failed += 1,
        }
        summary.flaky += usize::from(t.flaky);
    }
    let rank = |t: &TestView| match (t.status.as_str(), t.flaky) {
        ("failed" | "error", _) => 0,
        (_, true) => 1,
        ("skipped", _) => 3,
        _ => 2,
    };
    tests.sort_by_key(rank);
    Ok(Json(RunTests { summary, tests }))
}

/// The tests of the repository's last 30 runs that reported any, worst first.
pub async fn repo_tests(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
) -> ApiResult<Json<Vec<TestSummary>>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    Ok(Json(state.store.test_summaries(repo.id, 30).await?))
}

#[derive(Deserialize)]
pub struct TestQuery {
    classname: String,
    name: String,
}

pub async fn test_history(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
    Query(q): Query<TestQuery>,
) -> ApiResult<Json<Vec<TestRun>>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .test_history(repo.id, q.classname, q.name)
            .await?,
    ))
}

pub async fn list_caches(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
) -> ApiResult<Json<Vec<CacheView>>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .caches(repo.id)
            .await?
            .into_iter()
            .map(|mut cache| {
                let branch = match cache.key.split_once(':') {
                    Some((b, k)) => {
                        let b = b.to_string();
                        cache.key = k.to_string();
                        Some(b)
                    }
                    None => None,
                };
                CacheView { cache, branch }
            })
            .collect(),
    ))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheView {
    #[serde(flatten)]
    cache: PipelineCache,
    /// The branch that saved it.
    branch: Option<String>,
}

pub async fn delete_cache(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, id)): Path<(String, String, i64)>,
) -> ApiResult<StatusCode> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::PipelinesRun).await?;
    let files = state.store.delete_cache(repo.id, id).await?;
    remove_files(&state, files).await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Runner fleet

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerView {
    #[serde(flatten)]
    runner: crate::store::Runner,
    online: bool,
    jobs: Vec<crate::store::BusyJob>,
}

pub async fn list_runners(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<RunnerView>>> {
    require_site_admin(&user)?;
    let busy = state.store.busy_jobs().await?;
    let now = now_millis();
    Ok(Json(
        state
            .store
            .list_runners()
            .await?
            .into_iter()
            .map(|r| RunnerView {
                online: r.last_seen_at.is_some_and(|t| now - t < ONLINE_MS),
                jobs: busy
                    .iter()
                    .filter(|b| b.runner_id == r.id)
                    .cloned()
                    .collect(),
                runner: r,
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerUpdate {
    paused: bool,
}

pub async fn update_runner(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    JsonBody(input): JsonBody<RunnerUpdate>,
) -> ApiResult<Json<crate::store::Runner>> {
    require_site_admin(&user)?;
    Ok(Json(state.store.set_runner_paused(id, input.paused).await?))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabelQueue {
    labels: Vec<String>,
    queued: usize,
    oldest_queued_at: Option<i64>,
    /// Online, unpaused runners that have these labels.
    runners: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueReport {
    queued: usize,
    oldest_queued_at: Option<i64>,
    /// Queued jobs grouped by the labels they need.
    by_labels: Vec<LabelQueue>,
    runners_online: usize,
    runners_paused: usize,
    running_jobs: usize,
    /// Jobs the online, unpaused runners can run at once.
    capacity: i64,
}

async fn queue_report(state: &AppState) -> ApiResult<QueueReport> {
    let queued = state.store.queued_jobs().await?;
    let runners = state.store.list_runners().await?;
    let busy = state.store.busy_jobs().await?;
    let now = now_millis();
    let online: Vec<_> = runners
        .iter()
        .filter(|r| r.last_seen_at.is_some_and(|t| now - t < ONLINE_MS))
        .collect();
    let mut groups: BTreeMap<Vec<String>, (usize, Option<i64>)> = BTreeMap::new();
    for q in &queued {
        let labels = serde_json::from_str::<Job>(&q.spec)
            .map(|j| {
                let mut l = j.runs_on().to_vec();
                l.sort();
                l
            })
            .unwrap_or_default();
        let g = groups.entry(labels).or_default();
        g.0 += 1;
        g.1 = match (g.1, q.queued_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
    let by_labels = groups
        .into_iter()
        .map(|(labels, (n, oldest))| LabelQueue {
            runners: online
                .iter()
                .filter(|r| !r.paused && labels.iter().all(|l| r.labels.contains(l)))
                .count(),
            labels,
            queued: n,
            oldest_queued_at: oldest,
        })
        .collect();
    Ok(QueueReport {
        queued: queued.len(),
        oldest_queued_at: queued.iter().filter_map(|q| q.queued_at).min(),
        by_labels,
        runners_online: online.len(),
        runners_paused: runners.iter().filter(|r| r.paused).count(),
        running_jobs: busy.len(),
        capacity: online
            .iter()
            .filter(|r| !r.paused)
            .map(|r| r.capacity)
            .sum(),
    })
}

pub async fn admin_queue(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<QueueReport>> {
    require_site_admin(&user)?;
    Ok(Json(queue_report(&state).await?))
}

/// `GET /runner/queue`, with a runner token: what an autoscaler needs to decide how many
/// runners to start.
pub async fn runner_queue(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<QueueReport>> {
    let token = bearer(&headers, RUNNER_TOKEN_PREFIX).ok_or_else(unauthorized)?;
    state
        .store
        .runner_by_token(hash_token(&token))
        .await
        .map_err(|e| match e {
            StoreError::NotFound => unauthorized(),
            other => other.into(),
        })?;
    Ok(Json(queue_report(&state).await?))
}

// ---------------------------------------------------------------------------------------------
// Notifications

fn run_link(label: &str, run: &Run) -> String {
    format!("/{label}/pipelines/{}", run.number)
}

pub(super) async fn notify_run_finished(state: &AppState, run: &Run) {
    let Some(user) = run.triggered_by_id else {
        return;
    };
    let Ok(label) = state.store.repo_label(run.repo_id).await else {
        return;
    };
    let (kind, title) = match run.status {
        RunStatus::Failure | RunStatus::Error => (
            "run_failed",
            format!("Run #{} failed on {} in {label}", run.number, run.branch),
        ),
        RunStatus::Success => {
            let before = state
                .store
                .previous_run_status(run.repo_id, run.branch.clone(), run.number)
                .await
                .ok()
                .flatten();
            // A job past its automatic attempts was retried by hand after the run failed.
            let retried = state.store.run_jobs(run.id).await.is_ok_and(|jobs| {
                jobs.iter()
                    .any(|j| spec(j).is_some_and(|s| j.attempt > i64::from(s.retries) + 1))
            });
            if !retried && !matches!(before, Some(RunStatus::Failure | RunStatus::Error)) {
                return;
            }
            (
                "run_fixed",
                format!(
                    "Run #{} passed again on {} in {label}",
                    run.number, run.branch
                ),
            )
        }
        _ => return,
    };
    let body = if run.error.is_empty() {
        String::new()
    } else {
        run.error.chars().take(300).collect()
    };
    if let Err(e) = state
        .store
        .notify(vec![user], kind, title, body, run_link(&label, run))
        .await
    {
        tracing::error!("notify: {e}");
    }
}

pub(super) async fn notify_approval(
    state: &AppState,
    run: &Run,
    repo: &Repo,
    job: &RunJob,
    approvers: &[String],
) {
    let result = async {
        let label = state.store.repo_label(repo.id).await?;
        let users: Vec<i64> = if approvers.is_empty() {
            state
                .store
                .users_with(repo.project_id, Some(repo.id), Perm::PipelinesApprove)
                .await?
                .into_iter()
                .map(|(id, _)| id)
                .collect()
        } else {
            let mut ids = Vec::new();
            for name in approvers {
                if let Ok(u) = state.store.user_by_username(name.clone()).await {
                    ids.push(u.id);
                }
            }
            ids
        };
        state
            .store
            .notify(
                users,
                "approval",
                format!(
                    "{} in run #{} of {label} is waiting for approval",
                    job.name, run.number
                ),
                String::new(),
                run_link(&label, run),
            )
            .await
    }
    .await;
    if let Err(e) = result {
        tracing::error!("notify approvers: {e}");
    }
}

#[derive(Serialize)]
pub struct NotificationList {
    unread: i64,
    items: Vec<crate::store::Notification>,
}

pub async fn notifications(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<NotificationList>> {
    let u = require_user(&user)?;
    let (items, unread) = state.store.notifications(u.id).await?;
    Ok(Json(NotificationList { unread, items }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadInput {
    /// One notification; all of them when left out.
    id: Option<i64>,
}

pub async fn read_notifications(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<ReadInput>,
) -> ApiResult<StatusCode> {
    let u = require_user(&user)?;
    state.store.mark_notifications_read(u.id, input.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Pipeline editor

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidateInput {
    source: String,
    /// Where `include` and `uses` files are read from; the default branch when left out.
    #[serde(default)]
    branch: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewJob {
    name: String,
    group: String,
    kind: &'static str,
    needs: Vec<String>,
    #[serde(rename = "if")]
    condition: Option<String>,
    runs_on: Vec<String>,
    steps: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Validation {
    error: Option<String>,
    jobs: Vec<PreviewJob>,
    branches: Vec<String>,
    triggers: Vec<String>,
}

/// Parses a pipeline file without running it, for the editor's preview.
pub async fn validate_pipeline(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
    JsonBody(input): JsonBody<ValidateInput>,
) -> ApiResult<Json<Validation>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    if input.source.len() > MAX_EDIT_BYTES {
        return Err(ApiError::bad_request("the file is too large"));
    }
    let branch = input.branch.unwrap_or_else(|| repo.default_branch.clone());
    let sha = if valid_branch(&branch) {
        state
            .git
            .branch_sha(repo.id, &branch)
            .await
            .unwrap_or_default()
    } else {
        String::new()
    };
    let mut loader = RepoLoader {
        state: &state,
        repo: &repo,
        sha: if sha.is_empty() { "HEAD" } else { &sha },
        loaded: 0,
    };
    Ok(Json(
        match pipeline::parse_with(&input.source, &mut loader).await {
            Ok(p) => Validation {
                error: None,
                jobs: p
                    .jobs
                    .iter()
                    .map(|j| PreviewJob {
                        name: j.name.clone(),
                        group: j.group.clone(),
                        kind: j.kind_name(),
                        needs: j.needs.clone(),
                        condition: j.condition.clone(),
                        runs_on: j.runs_on().to_vec(),
                        steps: j.steps().iter().map(|s| s.name.clone()).collect(),
                    })
                    .collect(),
                branches: p.branches,
                triggers: p.triggers,
            },
            Err(e) => Validation {
                error: Some(e),
                jobs: vec![],
                branches: vec![],
                triggers: vec![],
            },
        },
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileEdit {
    branch: String,
    path: String,
    content: String,
    message: String,
    /// The commit the edit was based on; the save fails if the branch has moved since.
    #[serde(default)]
    base_sha: Option<String>,
    /// Commit to this new branch, created from `branch`, instead.
    #[serde(default)]
    new_branch: Option<String>,
}

#[derive(Serialize)]
pub struct Committed {
    branch: String,
    commit: String,
}

const ZERO_SHA: &str = "0000000000000000000000000000000000000000";

/// Commits one file to a branch from the browser. Branches that only take changes through pull
/// requests refuse it; commit to a new branch and open a pull request instead.
pub async fn commit_file(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
    JsonBody(input): JsonBody<FileEdit>,
) -> ApiResult<(StatusCode, Json<Committed>)> {
    let me = require_user(&user)?.clone();
    let (role, repo) = load_repo_role(&state, &user, &project, &repo).await?;
    if !role.has(Perm::CodeWrite) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "you need the code.write permission in this repository",
        ));
    }
    if input.content.len() > MAX_EDIT_BYTES {
        return Err(ApiError::bad_request("the file is larger than 1 MiB"));
    }
    let message = input.message.trim();
    if message.is_empty() || message.len() > 2000 {
        return Err(ApiError::bad_request(
            "the commit message must be 1-2000 characters",
        ));
    }
    if !valid_branch(&input.branch) {
        return Err(ApiError::bad_request("invalid branch name"));
    }
    let head = match state.git.branch_sha(repo.id, &input.branch).await {
        Ok(sha) => Some(sha),
        Err(GitError::NotFound) if state.git.is_empty(repo.id).await? => None,
        Err(GitError::NotFound) => {
            return Err(ApiError::bad_request(format!(
                "branch {:?} does not exist",
                input.branch
            )));
        }
        Err(e) => return Err(e.into()),
    };
    let target = match &input.new_branch {
        Some(b) => {
            if !valid_branch(b) {
                return Err(ApiError::bad_request("invalid new branch name"));
            }
            if state.git.branch_sha(repo.id, b).await.is_ok() {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!("branch {b:?} already exists"),
                ));
            }
            b.clone()
        }
        None => {
            if let (Some(base), Some(h)) = (&input.base_sha, &head)
                && base != h
            {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "the branch has new commits since you started editing",
                ));
            }
            input.branch.clone()
        }
    };
    let rules = state.store.branch_rules(repo.id).await?;
    if let Some(e) = crate::protection::effective(&rules, &target) {
        let bypass = role.has(Perm::ReposManage) && e.admins_bypass;
        if !bypass && (e.require_pull_request || e.require_signed_commits || e.require_merge_queue)
        {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                format!("{target} is protected: commit to a new branch and open a pull request"),
            ));
        }
    }
    let who = Signature {
        name: &me.username,
        email: &me.email,
    };
    let commit = state
        .git
        .commit_file(
            repo.id,
            head.as_deref(),
            &input.path,
            input.content.as_bytes(),
            message,
            &who,
        )
        .await
        .map_err(|e| match e {
            GitError::Invalid(p) => ApiError::bad_request(format!("invalid path {p:?}")),
            other => other.into(),
        })?;
    let old = if input.new_branch.is_some() {
        None
    } else {
        head.clone()
    };
    state
        .git
        .move_branch(
            repo.id,
            &target,
            old.as_deref().unwrap_or(ZERO_SHA),
            &commit,
        )
        .await
        .map_err(|e| match e {
            GitError::Moved => ApiError::new(
                StatusCode::CONFLICT,
                "the branch moved while saving; reload and try again",
            ),
            other => other.into(),
        })?;
    super::git::branches_moved(
        &state,
        &repo,
        vec![(target.clone(), old, Some(commit.clone()))],
        Some(&me),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(Committed {
            branch: target,
            commit,
        }),
    ))
}

// ---------------------------------------------------------------------------------------------
// Upkeep

/// Expires artifacts, evicts caches and removes archives nothing refers to.
pub async fn upkeep(state: &AppState) {
    let now = now_millis();
    match state.store.expire_artifacts(now).await {
        Ok(ids) => remove_files(state, ids).await,
        Err(e) => tracing::error!("expire artifacts: {e}"),
    }
    match state
        .store
        .evict_caches(now - CACHE_UNUSED_MS, CACHE_QUOTA_BYTES)
        .await
    {
        Ok(ids) => remove_files(state, ids).await,
        Err(e) => tracing::error!("evict caches: {e}"),
    }
    let Ok(known) = state.store.build_file_ids().await else {
        return;
    };
    let Ok(mut dir) = tokio::fs::read_dir(files_dir(state)).await else {
        return;
    };
    let cutoff = std::time::SystemTime::now() - Duration::from_secs(3600);
    let mut orphans: Vec<PathBuf> = Vec::new();
    while let Ok(Some(entry)) = dir.next_entry().await {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let old = entry
            .metadata()
            .await
            .and_then(|m| m.modified())
            .is_ok_and(|t| t < cutoff);
        let orphan = match name.parse::<i64>() {
            Ok(id) => !known.contains(&id),
            Err(_) => false,
        };
        if orphan && old {
            orphans.push(entry.path());
        }
    }
    // Leftover temporary uploads.
    if let Ok(mut tmp) = tokio::fs::read_dir(files_dir(state).join("tmp")).await {
        while let Ok(Some(entry)) = tmp.next_entry().await {
            if entry
                .metadata()
                .await
                .and_then(|m| m.modified())
                .is_ok_and(|t| t < cutoff)
            {
                orphans.push(entry.path());
            }
        }
    }
    for p in orphans {
        let _ = tokio::fs::remove_file(p).await;
    }
    super::operations::run_retention_sweep(state).await;
    if let Err(e) = super::completions::run_runner_autoscaler_cycle(state, None).await {
        tracing::error!("runner autoscaler cycle: {e}");
    }
}

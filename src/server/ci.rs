//! Pipelines: triggering runs, the API people use to follow them, and the API runners use to
//! execute them.
//!
//! Runners authenticate with a runner token (`bwr_…`) to claim work. Each claimed run gets its
//! own job token (`bwj_…`), valid only for that run and only while it is running, which the
//! runner uses to fetch the source and report progress.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::time::Duration;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use super::api::{ApiResult, load_project, load_repo, require_user};
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_branch};
use crate::auth::{hash_token, new_token};
use crate::gitrepo::GitError;
use crate::pipeline::{self, PIPELINE_PATH, Pipeline};
use crate::store::{NewRun, PrState, Repo, Role, Run, RunStatus, RunStep, StoreError};

pub const RUNNER_TOKEN_PREFIX: &str = "bwr_";
pub const JOB_TOKEN_PREFIX: &str = "bwj_";
/// The longest a runner's claim request waits for work.
const CLAIM_WAIT: Duration = Duration::from_secs(25);
/// Each step's log is cut off past this size.
const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
/// A running run whose runner has been silent this long is failed.
pub const RUNNER_SILENCE_LIMIT_MS: i64 = 2 * 60 * 1000;

// ---------------------------------------------------------------------------------------------
// Triggering

/// Why a run is being created.
#[derive(Clone, PartialEq, Eq)]
pub enum Trigger {
    Push,
    PullRequest(i64),
    Manual,
    /// Testing a pull request's merge result in the merge queue.
    MergeQueue(i64),
    /// An inbound trigger was called, with this request body.
    Webhook(String),
}

impl Trigger {
    fn event(&self) -> &'static str {
        match self {
            Trigger::Push => "push",
            Trigger::PullRequest(_) => "pull_request",
            Trigger::Manual => "manual",
            Trigger::MergeQueue(_) => "merge_queue",
            Trigger::Webhook(_) => "webhook",
        }
    }
}

/// Reads the pipeline file at `sha` and queues a run for it. Returns Ok(None) when the commit has
/// no pipeline file, or when a push trigger does not match the pipeline's branch filter. An
/// invalid file creates a run that is already failed, so the mistake is visible.
pub async fn trigger(
    state: &AppState,
    repo: &Repo,
    sha: &str,
    branch: &str,
    trigger: Trigger,
    user: Option<i64>,
) -> ApiResult<Option<Run>> {
    let file = match state.git.file(repo.id, sha, PIPELINE_PATH).await {
        Ok(f) => f,
        Err(GitError::NotFound) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let parsed = if file.binary || file.truncated {
        Err("the pipeline file is not readable text".to_string())
    } else {
        pipeline::parse(&file.content)
    };
    if let Ok(p) = &parsed {
        let runs = match &trigger {
            Trigger::Push => p.runs_on_push(branch),
            other => p.runs_on(other.event()),
        };
        if !runs {
            return Ok(None);
        }
    }
    let config = parsed.map(|p| {
        let steps = p
            .steps
            .iter()
            .map(|s| (s.name.clone(), s.image.clone()))
            .collect();
        (
            serde_json::to_string(&p).expect("pipeline serialises"),
            steps,
        )
    });
    let event = trigger.event();
    let (pr_number, payload) = match trigger {
        Trigger::PullRequest(n) | Trigger::MergeQueue(n) => (Some(n), None),
        Trigger::Webhook(body) => (None, Some(body)),
        Trigger::Push | Trigger::Manual => (None, None),
    };
    let Some(run) = state
        .store
        .create_run(NewRun {
            repo_id: repo.id,
            commit_sha: sha.to_string(),
            branch: branch.to_string(),
            event,
            pr_number,
            triggered_by: user,
            config,
            payload,
        })
        .await?
    else {
        return Ok(None);
    };
    if run.status == RunStatus::Queued {
        state.run_queued.notify_waiters();
    }
    super::events::emit_run(
        state,
        &run,
        if run.status == RunStatus::Queued {
            "queued"
        } else {
            "completed"
        },
    )
    .await;
    Ok(Some(run))
}

/// Called after a push has updated branches. A push to a branch the pipeline covers runs as a
/// push; otherwise a push to the source branch of an open pull request runs for that request.
pub async fn on_push(
    state: &AppState,
    repo: &Repo,
    changed: Vec<(String, String)>,
    user: Option<i64>,
) {
    let open = match state
        .store
        .list_pull_requests(repo.id, Some(PrState::Open))
        .await
    {
        Ok(list) => list,
        Err(e) => {
            tracing::error!("list pull requests after push: {e}");
            return;
        }
    };
    for (branch, sha) in changed {
        let result = match trigger(state, repo, &sha, &branch, Trigger::Push, user).await {
            Ok(Some(run)) => Ok(Some(run)),
            Ok(None) => match open.iter().find(|pr| pr.source_branch == branch) {
                Some(pr) => {
                    trigger(
                        state,
                        repo,
                        &sha,
                        &branch,
                        Trigger::PullRequest(pr.number),
                        user,
                    )
                    .await
                }
                None => Ok(None),
            },
            Err(e) => Err(e),
        };
        match result {
            Ok(Some(run)) => {
                tracing::info!(repo_id = repo.id, run = run.number, %branch, "pipeline run queued")
            }
            Ok(None) => {}
            Err(e) => {
                tracing::error!(repo_id = repo.id, %branch, "could not trigger pipeline: {e:?}")
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Following runs

type RepoPath = Path<(String, String)>;
type RunPath = Path<(String, String, i64)>;

pub async fn list_runs(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): RepoPath,
) -> ApiResult<Json<Vec<Run>>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Role::Reader).await?;
    Ok(Json(state.store.list_runs(repo.id, 100).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualInput {
    branch: String,
}

pub async fn start_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): RepoPath,
    JsonBody(input): JsonBody<ManualInput>,
) -> ApiResult<(StatusCode, Json<Run>)> {
    let starter = require_user(&user)?.clone();
    let (_, repo) = load_repo(&state, &user, &project, &repo, Role::Writer).await?;
    if !valid_branch(&input.branch) {
        return Err(ApiError::bad_request("invalid branch name"));
    }
    let sha = match state.git.branch_sha(repo.id, &input.branch).await {
        Ok(sha) => sha,
        Err(GitError::NotFound) => {
            return Err(ApiError::bad_request(format!(
                "branch {:?} does not exist",
                input.branch
            )));
        }
        Err(e) => return Err(e.into()),
    };
    match trigger(
        &state,
        &repo,
        &sha,
        &input.branch,
        Trigger::Manual,
        Some(starter.id),
    )
    .await?
    {
        Some(run) => Ok((StatusCode::CREATED, Json(run))),
        None => Err(ApiError::bad_request(format!(
            "{} has no {PIPELINE_PATH} file",
            input.branch
        ))),
    }
}

#[derive(Serialize)]
pub struct RunView {
    #[serde(flatten)]
    run: Run,
    steps: Vec<RunStep>,
}

async fn load_run(state: &AppState, repo: &Repo, number: i64) -> ApiResult<Run> {
    state.store.run(repo.id, number).await.map_err(|e| match e {
        StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "run not found"),
        other => other.into(),
    })
}

pub async fn get_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number)): RunPath,
) -> ApiResult<Json<RunView>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Role::Reader).await?;
    let run = load_run(&state, &repo, number).await?;
    let steps = state.store.run_steps(run.id).await?;
    Ok(Json(RunView { run, steps }))
}

pub async fn cancel_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number)): RunPath,
) -> ApiResult<StatusCode> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Role::Writer).await?;
    let run = load_run(&state, &repo, number).await?;
    let status = state.store.cancel_run(run.id).await.map_err(|e| match e {
        StoreError::Conflict => {
            ApiError::new(StatusCode::CONFLICT, "this run has already finished")
        }
        other => other.into(),
    })?;
    // A queued run is cancelled at once; a running one ends when its runner reports back.
    if status == RunStatus::Queued {
        run_finished(&state, run.id).await;
    }
    Ok(StatusCode::ACCEPTED)
}

fn log_path(state: &AppState, run_id: i64, idx: i64) -> PathBuf {
    state
        .config
        .logs_dir()
        .join(run_id.to_string())
        .join(format!("{idx}.log"))
}

#[derive(Deserialize)]
pub struct LogQuery {
    #[serde(default)]
    offset: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogChunk {
    content: String,
    next_offset: u64,
    /// The step has finished, so no more output will come.
    complete: bool,
}

/// Reads a step's log from `offset`, at most 256 KiB at a time, so the page can follow it live.
pub async fn step_log(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number, idx)): Path<(String, String, i64, i64)>,
    Query(q): Query<LogQuery>,
) -> ApiResult<Json<LogChunk>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Role::Reader).await?;
    let run = load_run(&state, &repo, number).await?;
    let steps = state.store.run_steps(run.id).await?;
    let step = steps
        .iter()
        .find(|s| s.idx == idx)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "step not found"))?;
    let complete = !matches!(step.status.as_str(), "pending" | "running");

    let mut content = Vec::new();
    match tokio::fs::File::open(log_path(&state, run.id, idx)).await {
        Ok(mut f) => {
            f.seek(std::io::SeekFrom::Start(q.offset))
                .await
                .map_err(ApiError::internal)?;
            f.take(256 * 1024)
                .read_to_end(&mut content)
                .await
                .map_err(ApiError::internal)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(ApiError::internal(e)),
    }
    // Do not split a UTF-8 character across two reads.
    let mut end = content.len();
    while end > 0 && std::str::from_utf8(&content[..end]).is_err() && content.len() - end < 4 {
        end -= 1;
    }
    content.truncate(end);
    let next_offset = q.offset + content.len() as u64;
    Ok(Json(LogChunk {
        content: String::from_utf8_lossy(&content).into_owned(),
        next_offset,
        complete,
    }))
}

// ---------------------------------------------------------------------------------------------
// Secrets (project admins)

fn secret_context(project_id: i64, name: &str) -> String {
    format!("bytewharf secret / project {project_id} / {name}")
}

pub async fn list_secrets(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Response> {
    let (project, _) = load_project(&state, &user, &project, Role::Admin).await?;
    Ok(Json(state.store.list_secrets(project.id).await?).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretInput {
    value: String,
}

pub async fn set_secret(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, name)): Path<(String, String)>,
    JsonBody(input): JsonBody<SecretInput>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Role::Admin).await?;
    let valid_name = name.len() <= 128
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid_name {
        return Err(ApiError::bad_request(
            "secret names use letters, digits and _, and do not start with a digit",
        ));
    }
    if input.value.is_empty() || input.value.len() > 64 * 1024 {
        return Err(ApiError::bad_request("a secret must be 1 byte to 64 KiB"));
    }
    let sealed = state
        .secrets
        .seal(input.value.as_bytes(), &secret_context(project.id, &name));
    state.store.set_secret(project.id, name, sealed).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_secret(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, name)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Role::Admin).await?;
    state
        .store
        .delete_secret(project.id, name)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "secret not found"),
            other => other.into(),
        })?;
    Ok(StatusCode::NO_CONTENT)
}

/// After a run ends: tells webhooks and moves the merge queue along.
pub async fn run_finished(state: &AppState, run_id: i64) {
    if let Ok(run) = state.store.run_by_id(run_id).await {
        super::events::emit_run(state, &run, "completed").await;
        super::review::nudge(state, run.repo_id);
    }
}

// ---------------------------------------------------------------------------------------------
// Runner management (site admins)

fn require_site_admin(user: &CurrentUser) -> ApiResult<()> {
    let u = require_user(user)?;
    if !u.is_admin {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only site admins can manage runners",
        ));
    }
    Ok(())
}

pub async fn list_runners(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Response> {
    require_site_admin(&user)?;
    Ok(Json(state.store.list_runners().await?).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerInput {
    name: String,
}

pub async fn create_runner(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<RunnerInput>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    require_site_admin(&user)?;
    let name = input.name.trim().to_string();
    if !super::valid_slug(&name) {
        return Err(ApiError::bad_request(
            "runner name must be 1-63 lowercase letters, digits, '.', '-' or '_'",
        ));
    }
    let (token, hash) = new_token(RUNNER_TOKEN_PREFIX);
    let runner = state
        .store
        .create_runner(name, hash, require_user(&user)?.id)
        .await
        .map_err(|e| match e {
            StoreError::Conflict => {
                ApiError::new(StatusCode::CONFLICT, "a runner with that name exists")
            }
            other => other.into(),
        })?;
    // The token is shown once, here, and never stored.
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "runner": runner, "token": token })),
    ))
}

pub async fn delete_runner(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_site_admin(&user)?;
    state.store.delete_runner(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Runner API

fn bearer(headers: &HeaderMap, prefix: &str) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| t.starts_with(prefix))
        .map(str::to_string)
}

fn unauthorized() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "invalid runner credentials")
}

/// The run a job token belongs to, while that run is still running.
async fn job_run(state: &AppState, headers: &HeaderMap) -> ApiResult<Run> {
    let token = bearer(headers, JOB_TOKEN_PREFIX).ok_or_else(unauthorized)?;
    state
        .store
        .run_by_job_token(hash_token(&token))
        .await
        .map_err(|e| match e {
            StoreError::NotFound => unauthorized(),
            other => other.into(),
        })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Job {
    job_token: String,
    run_number: i64,
    repo: String,
    commit_sha: String,
    branch: String,
    timeout_minutes: u32,
    steps: Vec<JobStep>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobStep {
    name: String,
    image: String,
    run: String,
    env: BTreeMap<String, String>,
    /// Decrypted values of the secrets this step asked for. The runner masks them in logs.
    secrets: BTreeMap<String, String>,
}

/// Gives a runner the next queued run, waiting up to 25 seconds for one to appear.
pub async fn claim(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    let token = bearer(&headers, RUNNER_TOKEN_PREFIX).ok_or_else(unauthorized)?;
    let runner = state
        .store
        .runner_by_token(hash_token(&token))
        .await
        .map_err(|e| match e {
            StoreError::NotFound => unauthorized(),
            other => other.into(),
        })?;

    let deadline = tokio::time::Instant::now() + CLAIM_WAIT;
    loop {
        // Register interest before checking, so a run queued in between is not missed.
        let notified = state.run_queued.notified();
        let (job_token, job_hash) = new_token(JOB_TOKEN_PREFIX);
        if let Some(run) = state.store.claim_run(runner.id, job_hash).await? {
            // A registry password for this run only, so steps can push images to the project.
            let (registry_token, registry_hash) = new_token(super::registry::REGISTRY_TOKEN_PREFIX);
            state
                .store
                .set_registry_token(run.id, registry_hash)
                .await?;
            return match build_job(&state, &run, job_token, registry_token).await {
                Ok(job) => Ok(Json(job).into_response()),
                Err(e) => {
                    // The run cannot be executed (e.g. a secret no longer decrypts): fail it
                    // rather than leaving it stuck.
                    let _ = state
                        .store
                        .finish_run(run.id, RunStatus::Error, format!("{e:?}"))
                        .await;
                    run_finished(&state, run.id).await;
                    Err(e)
                }
            };
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
    }
}

async fn build_job(
    state: &AppState,
    run: &Run,
    job_token: String,
    registry_token: String,
) -> ApiResult<Job> {
    let pipeline: Pipeline = serde_json::from_str(&run.config).map_err(ApiError::internal)?;
    let project_id = state.store.repo_project_id(run.repo_id).await?;
    let wanted: Vec<String> = pipeline
        .steps
        .iter()
        .flat_map(|s| s.secrets.clone())
        .collect();
    let mut values: HashMap<String, String> = HashMap::new();
    for (name, sealed) in state.store.secret_values(project_id, wanted).await? {
        let plain = state
            .secrets
            .open(&sealed, &secret_context(project_id, &name))
            .map_err(ApiError::internal)?;
        values.insert(name, String::from_utf8_lossy(&plain).into_owned());
    }
    let repo_label = repo_label(state, run.repo_id).await?;

    let mut steps = Vec::new();
    for s in pipeline.steps {
        let mut secrets = BTreeMap::new();
        for name in &s.secrets {
            let value = values.get(name).ok_or_else(|| {
                ApiError::bad_request(format!(
                    "step {:?} needs secret {name}, which the project does not have",
                    s.name
                ))
            })?;
            secrets.insert(name.clone(), value.clone());
        }
        // Masked in logs like any secret.
        secrets.insert("BYTEWHARF_REGISTRY_PASSWORD".into(), registry_token.clone());
        let mut env = s.env;
        let registry = super::registry::registry_host(&state.config.base_url);
        let project = repo_label.split('/').next().unwrap_or_default();
        env.insert("BYTEWHARF_REGISTRY".into(), registry.clone());
        env.insert(
            "BYTEWHARF_REGISTRY_USER".into(),
            super::registry::PIPELINE_REGISTRY_USER.into(),
        );
        env.insert(
            "BYTEWHARF_IMAGE_PREFIX".into(),
            format!("{registry}/{project}"),
        );
        env.insert("CI".into(), "true".into());
        env.insert("BYTEWHARF".into(), "true".into());
        env.insert("BYTEWHARF_REPO".into(), repo_label.clone());
        env.insert("BYTEWHARF_COMMIT".into(), run.commit_sha.clone());
        env.insert("BYTEWHARF_BRANCH".into(), run.branch.clone());
        env.insert("BYTEWHARF_RUN".into(), run.number.to_string());
        env.insert("BYTEWHARF_EVENT".into(), run.event.clone());
        if let Some(n) = run.pr_number {
            env.insert("BYTEWHARF_PULL_REQUEST".into(), n.to_string());
        }
        if let Some(p) = &run.payload {
            env.insert("BYTEWHARF_TRIGGER_PAYLOAD".into(), p.clone());
        }
        steps.push(JobStep {
            name: s.name,
            image: s.image,
            run: s.run,
            env,
            secrets,
        });
    }
    Ok(Job {
        job_token,
        run_number: run.number,
        repo: repo_label,
        commit_sha: run.commit_sha.clone(),
        branch: run.branch.clone(),
        timeout_minutes: pipeline.timeout_minutes,
        steps,
    })
}

async fn repo_label(state: &AppState, repo_id: i64) -> ApiResult<String> {
    state.store.repo_label(repo_id).await.map_err(Into::into)
}

/// The commit's files, as a tar archive.
pub async fn job_source(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    let run = job_run(&state, &headers).await?;
    let body: Body = state.git.archive(run.repo_id, &run.commit_sha)?;
    Ok(([(header::CONTENT_TYPE, "application/x-tar")], body).into_response())
}

#[derive(Serialize)]
pub struct Control {
    /// The run was cancelled: stop the current step and finish as cancelled.
    cancel: bool,
}

pub async fn job_heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Control>> {
    let run = job_run(&state, &headers).await?;
    Ok(Json(Control {
        cancel: state.store.heartbeat(run.id).await?,
    }))
}

pub async fn job_step_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(idx): Path<i64>,
) -> ApiResult<Json<Control>> {
    let run = job_run(&state, &headers).await?;
    state
        .store
        .start_step(run.id, idx)
        .await
        .map_err(|e| match e {
            StoreError::Conflict => {
                ApiError::new(StatusCode::CONFLICT, "that step cannot start now")
            }
            other => other.into(),
        })?;
    Ok(Json(Control {
        cancel: state.store.heartbeat(run.id).await?,
    }))
}

/// Appends output to a step's log.
pub async fn job_step_log(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(idx): Path<i64>,
    body: Bytes,
) -> ApiResult<Json<Control>> {
    let run = job_run(&state, &headers).await?;
    if body.len() > 1 << 20 {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "send logs in pieces of at most 1 MiB",
        ));
    }
    let steps = state.store.run_steps(run.id).await?;
    if !steps.iter().any(|s| s.idx == idx && s.status == "running") {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "that step is not running",
        ));
    }
    let path = log_path(&state, run.id, idx);
    if let Some(dir) = path.parent() {
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(ApiError::internal)?;
    }
    let mut f = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .await
        .map_err(ApiError::internal)?;
    let size = f.metadata().await.map_err(ApiError::internal)?.len();
    if size < MAX_LOG_BYTES {
        let room = (MAX_LOG_BYTES - size) as usize;
        if body.len() <= room {
            f.write_all(&body).await.map_err(ApiError::internal)?;
        } else {
            f.write_all(&body[..room])
                .await
                .map_err(ApiError::internal)?;
            f.write_all(b"\n[log truncated: the 10 MiB limit for a step was reached]\n")
                .await
                .map_err(ApiError::internal)?;
        }
    }
    Ok(Json(Control {
        cancel: state.store.heartbeat(run.id).await?,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StepResult {
    /// success, failure or cancelled.
    status: String,
    exit_code: Option<i64>,
}

pub async fn job_step_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(idx): Path<i64>,
    JsonBody(input): JsonBody<StepResult>,
) -> ApiResult<Json<Control>> {
    let run = job_run(&state, &headers).await?;
    let status = match input.status.as_str() {
        "success" => "success",
        "failure" => "failure",
        "cancelled" => "cancelled",
        _ => {
            return Err(ApiError::bad_request(
                "status must be success, failure or cancelled",
            ));
        }
    };
    state
        .store
        .finish_step(run.id, idx, status, input.exit_code)
        .await
        .map_err(|e| match e {
            StoreError::Conflict => {
                ApiError::new(StatusCode::CONFLICT, "that step has already finished")
            }
            other => other.into(),
        })?;
    Ok(Json(Control {
        cancel: state.store.heartbeat(run.id).await?,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunResult {
    /// success, failure, cancelled or error.
    status: String,
    #[serde(default)]
    error: String,
}

pub async fn job_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    JsonBody(input): JsonBody<RunResult>,
) -> ApiResult<StatusCode> {
    let run = job_run(&state, &headers).await?;
    let mut status = match RunStatus::parse(&input.status) {
        Some(s) if s.is_finished() => s,
        _ => {
            return Err(ApiError::bad_request(
                "status must be success, failure, cancelled or error",
            ));
        }
    };
    // Do not trust a runner's "success" over its own step reports.
    let steps = state.store.run_steps(run.id).await?;
    if status == RunStatus::Success && steps.iter().any(|s| s.status != "success") {
        status = RunStatus::Failure;
    }
    let error: String = input.error.chars().take(2000).collect();
    state
        .store
        .finish_run(run.id, status, error)
        .await
        .map_err(|e| match e {
            StoreError::Conflict => {
                ApiError::new(StatusCode::CONFLICT, "this run has already finished")
            }
            other => other.into(),
        })?;
    run_finished(&state, run.id).await;
    Ok(StatusCode::NO_CONTENT)
}

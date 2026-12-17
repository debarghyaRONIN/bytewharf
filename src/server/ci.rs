//! Pipelines: triggering runs, moving their jobs along, the API people use to follow and steer
//! them, and the API runners use to execute jobs.
//!
//! A run is a set of jobs (see [`crate::pipeline`]). [`advance`] decides what happens next
//! whenever something changes: jobs whose needs have finished are queued, skipped, put up for
//! approval or used to start another repository's run; when every job has finished, so has the
//! run. Runners authenticate with a runner token (`bwr_…`) to claim one job at a time; each
//! claimed job gets its own job token (`bwj_…`), valid only while that job runs.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use super::api::{ApiResult, load_repo, require_user};
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_branch};
use crate::access::{Access, Perm};
use crate::auth::{hash_token, new_token};
use crate::cron::Schedule;
use crate::gitrepo::GitError;
use crate::pipeline::expr::{self, Value};
use crate::pipeline::{self, Job, JobKind, Loader, PIPELINE_PATH};
use crate::store::{
    JobApproval, JobStatus, NewJob, NewRun, PipelineSchedule, PrState, Repo, Run, RunJob,
    RunStatus, RunStep, ScheduleFields, StoreError, now_millis,
};

pub const RUNNER_TOKEN_PREFIX: &str = "bwr_";
pub const JOB_TOKEN_PREFIX: &str = "bwj_";
/// The longest a runner's claim request waits for work.
const CLAIM_WAIT: Duration = Duration::from_secs(25);
/// Each step's log is cut off past this size.
const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
/// A running job whose runner has been silent this long fails.
pub const RUNNER_SILENCE_LIMIT_MS: i64 = 2 * 60 * 1000;
/// How many runs deep trigger jobs may chain.
const MAX_CHAIN: usize = 5;
/// The most files a pipeline may read through `include` and `uses`.
const MAX_FILES: usize = 20;
const MAX_JOBS: usize = 64;

/// Serialises [`advance`], so two finishing jobs never both decide what comes next.
#[derive(Clone, Default)]
pub struct RunLock(Arc<tokio::sync::Mutex<()>>);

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
    /// A pipeline schedule came due.
    Schedule,
    /// Another run's trigger job, by its id.
    Upstream(i64),
}

impl Trigger {
    fn event(&self) -> &'static str {
        match self {
            Trigger::Push => "push",
            Trigger::PullRequest(_) => "pull_request",
            Trigger::Manual => "manual",
            Trigger::MergeQueue(_) => "merge_queue",
            Trigger::Webhook(_) => "webhook",
            Trigger::Schedule => "schedule",
            Trigger::Upstream(_) => "pipeline",
        }
    }
}

/// Reads the files a pipeline refers to: a path at the run's commit, or `repo:path[@ref]` in
/// another repository of the same project.
pub(super) struct RepoLoader<'a> {
    pub(super) state: &'a AppState,
    pub(super) repo: &'a Repo,
    pub(super) sha: &'a str,
    pub(super) loaded: usize,
}

fn valid_path(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 255
        && !p.starts_with('/')
        && !p.split('/').any(|c| c == ".." || c.is_empty())
}

impl Loader for RepoLoader<'_> {
    async fn load(&mut self, reference: &str) -> Result<String, String> {
        self.loaded += 1;
        if self.loaded > MAX_FILES {
            return Err(format!(
                "a pipeline may read at most {MAX_FILES} other files"
            ));
        }
        let (repo, git_ref, path) = match reference.split_once(':') {
            Some((slug, rest)) if super::valid_slug(slug) => {
                let (path, git_ref) = match rest.rsplit_once('@') {
                    Some((p, r)) => (p, Some(r)),
                    None => (rest, None),
                };
                let other = self
                    .state
                    .store
                    .repo_by_slug(self.repo.project_id, slug.to_string())
                    .await
                    .map_err(|_| format!("{reference}: no repository {slug:?} in this project"))?;
                let git_ref = git_ref.map_or_else(|| other.default_branch.clone(), str::to_string);
                (other.id, git_ref, path)
            }
            _ => (self.repo.id, self.sha.to_string(), reference),
        };
        if !valid_path(path) || git_ref.starts_with('-') {
            return Err(format!("{reference}: not a valid file reference"));
        }
        match self.state.git.file(repo, &git_ref, path).await {
            Ok(f) if f.binary || f.truncated => {
                Err(format!("{reference}: not a readable text file"))
            }
            Ok(f) => Ok(f.content),
            Err(GitError::NotFound) => Err(format!("{reference}: file not found")),
            Err(e) => Err(format!("{reference}: {e}")),
        }
    }
}

fn new_jobs(jobs: &[Job]) -> Vec<NewJob> {
    jobs.iter()
        .map(|j| NewJob {
            name: j.name.clone(),
            group: j.group.clone(),
            kind: j.kind_name(),
            spec: serde_json::to_string(j).expect("jobs serialise"),
            steps: j
                .steps()
                .iter()
                .map(|s| (s.name.clone(), s.image.clone()))
                .collect(),
        })
        .collect()
}

/// Reads the pipeline file at `sha` and creates a run for it, without starting any job.
/// Returns Ok(None) when the commit has no pipeline file, or the pipeline does not run for this
/// trigger. An invalid file creates a run that is already failed, so the mistake is visible.
async fn create_run(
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
        let mut loader = RepoLoader {
            state,
            repo,
            sha,
            loaded: 0,
        };
        pipeline::parse_with(&file.content, &mut loader).await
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
        let jobs = new_jobs(&p.jobs);
        (
            serde_json::to_string(&p).expect("pipeline serialises"),
            jobs,
        )
    });
    let event = trigger.event();
    let (pr_number, payload, parent_job_id) = match trigger {
        Trigger::PullRequest(n) | Trigger::MergeQueue(n) => (Some(n), None, None),
        Trigger::Webhook(body) => (None, Some(body), None),
        Trigger::Upstream(job) => (None, None, Some(job)),
        Trigger::Push | Trigger::Manual | Trigger::Schedule => (None, None, None),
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
            parent_job_id,
        })
        .await?
    else {
        return Ok(None);
    };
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

/// Creates a run for `sha` (see [`create_run`]) and starts its first jobs.
pub async fn trigger(
    state: &AppState,
    repo: &Repo,
    sha: &str,
    branch: &str,
    trigger: Trigger,
    user: Option<i64>,
) -> ApiResult<Option<Run>> {
    let run = create_run(state, repo, sha, branch, trigger, user).await?;
    if let Some(r) = &run {
        advance(state, r.id).await;
        return Ok(Some(state.store.run_by_id(r.id).await?));
    }
    Ok(run)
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
// Moving runs along

pub(super) fn spec(job: &RunJob) -> Option<Job> {
    serde_json::from_str(&job.spec).ok()
}

/// Decides what happens next in a run, and in any run that depends on it. Safe to call at any
/// time; does nothing when nothing can move.
pub async fn advance(state: &AppState, run_id: i64) {
    let _guard = state.run_lock.0.lock().await;
    let mut todo = VecDeque::from([run_id]);
    let mut seen = 0;
    while let Some(id) = todo.pop_front() {
        seen += 1;
        if seen > 100 {
            break;
        }
        if let Err(e) = advance_one(state, id, &mut todo).await {
            tracing::error!(run_id = id, "could not advance run: {e:?}");
        }
    }
}

async fn advance_one(state: &AppState, run_id: i64, todo: &mut VecDeque<i64>) -> ApiResult<()> {
    let run = state.store.run_by_id(run_id).await?;
    if run.status.is_finished() {
        return Ok(());
    }
    let repo = state.store.repo(run.repo_id).await?;
    let label = state.store.repo_label(repo.id).await?;
    let mut queued_any = false;
    // Each pass may finish jobs (skips, failed triggers) that unblock others.
    for _ in 0..MAX_JOBS + 1 {
        let jobs = state.store.run_jobs(run.id).await?;
        let by_group = groups(&jobs);
        let mut changed = false;
        for job in jobs.iter().filter(|j| j.status == JobStatus::Pending) {
            let Some(spec) = spec(job) else {
                state
                    .store
                    .move_job(
                        job.id,
                        &[JobStatus::Pending],
                        JobStatus::Error,
                        "the job could not be read".into(),
                    )
                    .await?;
                changed = true;
                continue;
            };
            let needed: Vec<&RunJob> = spec
                .needs
                .iter()
                .flat_map(|g| by_group.get(g.as_str()).into_iter().flatten().copied())
                .collect();
            if needed.iter().any(|n| !n.status.is_finished()) {
                continue;
            }
            let cx = condition_context(&run, &label, &spec, &jobs, &by_group);
            let go = match &spec.condition {
                Some(c) => expr::parse(c).map(|c| c.eval(&cx)).unwrap_or(false),
                None => cx.needs_succeeded && !cx.cancelled,
            };
            changed = true;
            if !go {
                state
                    .store
                    .move_job(
                        job.id,
                        &[JobStatus::Pending],
                        JobStatus::Skipped,
                        String::new(),
                    )
                    .await?;
                continue;
            }
            match &spec.kind {
                JobKind::Steps { .. } => {
                    if let Some(env_slug) = spec.environment.as_deref() {
                        match super::cd::check_and_track_job_deployment(
                            state, &repo, &run, job, env_slug,
                        )
                        .await
                        {
                            Ok(true) => {}
                            Ok(false) => {
                                state
                                    .store
                                    .move_job(
                                        job.id,
                                        &[JobStatus::Pending],
                                        JobStatus::Waiting,
                                        format!("waiting for approval to deploy to {env_slug}"),
                                    )
                                    .await?;
                                continue;
                            }
                            Err(msg) => {
                                state
                                    .store
                                    .move_job(
                                        job.id,
                                        &[JobStatus::Pending],
                                        JobStatus::Failure,
                                        msg,
                                    )
                                    .await?;
                                continue;
                            }
                        }
                    }
                    state
                        .store
                        .move_job(
                            job.id,
                            &[JobStatus::Pending],
                            JobStatus::Queued,
                            String::new(),
                        )
                        .await?;
                    queued_any = true;
                }
                JobKind::Approval { approvers, .. } => {
                    state
                        .store
                        .move_job(
                            job.id,
                            &[JobStatus::Pending],
                            JobStatus::Waiting,
                            String::new(),
                        )
                        .await?;
                    super::builds::notify_approval(state, &run, &repo, job, approvers).await;
                }
                JobKind::Trigger {
                    repo: target,
                    branch,
                    wait,
                } => {
                    let outcome =
                        start_downstream(state, &run, &repo, job, target, branch.as_deref()).await;
                    match outcome {
                        Ok(child) => {
                            state.store.set_child_run(job.id, child.id).await?;
                            let to = if *wait {
                                JobStatus::Waiting
                            } else {
                                JobStatus::Success
                            };
                            state
                                .store
                                .move_job(job.id, &[JobStatus::Pending], to, String::new())
                                .await?;
                            todo.push_back(child.id);
                        }
                        Err(msg) => {
                            state
                                .store
                                .move_job(job.id, &[JobStatus::Pending], JobStatus::Failure, msg)
                                .await?;
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    if queued_any {
        state.run_queued.notify_waiters();
    }

    let jobs = state.store.run_jobs(run.id).await?;
    if jobs
        .iter()
        .any(|j| !matches!(j.status, JobStatus::Pending | JobStatus::Queued))
    {
        state.store.mark_run_started(run.id).await?;
    }
    if !jobs.iter().all(|j| j.status.is_finished()) {
        return Ok(());
    }
    let run = state.store.run_by_id(run.id).await?;
    let status = if run.cancel_requested {
        RunStatus::Cancelled
    } else if jobs.iter().any(|j| j.status == JobStatus::Failure) {
        RunStatus::Failure
    } else if jobs.iter().any(|j| j.status == JobStatus::Error) {
        RunStatus::Error
    } else if jobs.iter().any(|j| j.status == JobStatus::Cancelled) {
        RunStatus::Cancelled
    } else {
        RunStatus::Success
    };
    let error = jobs
        .iter()
        .find(|j| !j.error.is_empty() && matches!(j.status, JobStatus::Failure | JobStatus::Error))
        .map(|j| format!("{}: {}", j.name, j.error))
        .unwrap_or_default();
    match state.store.finish_run(run.id, status, error).await {
        Ok(()) => {}
        Err(StoreError::Conflict) => return Ok(()),
        Err(e) => return Err(e.into()),
    }
    run_finished(state, run.id).await;
    // A run started by another run's trigger job settles that job.
    if let Some(parent) = run.parent_job_id {
        let to = if status == RunStatus::Success {
            JobStatus::Success
        } else {
            JobStatus::Failure
        };
        let msg = if to == JobStatus::Success {
            String::new()
        } else {
            format!("{label} run #{} ended with {}", run.number, status.as_str())
        };
        if let Ok(parent) = state.store.run_job(parent).await
            && state
                .store
                .move_job(parent.id, &[JobStatus::Waiting], to, msg)
                .await?
        {
            todo.push_back(parent.run_id);
        }
    }
    Ok(())
}

fn groups(jobs: &[RunJob]) -> HashMap<&str, Vec<&RunJob>> {
    let mut out: HashMap<&str, Vec<&RunJob>> = HashMap::new();
    for j in jobs {
        out.entry(j.group.as_str()).or_default().push(j);
    }
    out
}

fn condition_context(
    run: &Run,
    label: &str,
    spec: &Job,
    jobs: &[RunJob],
    by_group: &HashMap<&str, Vec<&RunJob>>,
) -> expr::Context {
    let needs_of: HashMap<&str, Vec<String>> = jobs
        .iter()
        .filter_map(|j| spec_needs(j).map(|n| (j.group.as_str(), n)))
        .collect();
    // Every group this one depends on, directly or not.
    let mut ancestors: BTreeSet<&str> = BTreeSet::new();
    let mut stack: Vec<&str> = spec.needs.iter().map(String::as_str).collect();
    while let Some(g) = stack.pop() {
        if ancestors.insert(g)
            && let Some(n) = needs_of.get(g)
        {
            stack.extend(n.iter().map(String::as_str));
        }
    }
    let upstream_failed = ancestors.iter().any(|g| {
        by_group
            .get(g)
            .into_iter()
            .flatten()
            .any(|j| matches!(j.status, JobStatus::Failure | JobStatus::Error))
    });
    let needs_succeeded = spec.needs.iter().all(|g| {
        by_group
            .get(g.as_str())
            .into_iter()
            .flatten()
            .all(|j| j.status == JobStatus::Success)
    });
    let mut vars = HashMap::new();
    vars.insert("branch", Value::Str(run.branch.clone()));
    vars.insert("event", Value::Str(run.event.clone()));
    vars.insert("commit", Value::Str(run.commit_sha.clone()));
    vars.insert("repo", Value::Str(label.to_string()));
    vars.insert("run", Value::Str(run.number.to_string()));
    vars.insert(
        "pull_request",
        run.pr_number
            .map_or(Value::Null, |n| Value::Str(n.to_string())),
    );
    expr::Context {
        vars,
        needs_succeeded,
        upstream_failed,
        cancelled: run.cancel_requested,
    }
}

fn spec_needs(job: &RunJob) -> Option<Vec<String>> {
    #[derive(Deserialize)]
    struct Needs {
        needs: Vec<String>,
    }
    serde_json::from_str::<Needs>(&job.spec)
        .ok()
        .map(|n| n.needs)
}

/// Starts another repository's pipeline for a trigger job. Err is why it could not.
async fn start_downstream(
    state: &AppState,
    run: &Run,
    repo: &Repo,
    job: &RunJob,
    target: &str,
    branch: Option<&str>,
) -> Result<Run, String> {
    // Refuse chains that loop or grow without end.
    let mut depth = 0;
    let mut parent = run.parent_job_id;
    while let Some(job_id) = parent {
        depth += 1;
        if depth >= MAX_CHAIN {
            return Err(format!("runs may chain at most {MAX_CHAIN} deep"));
        }
        parent = match state.store.run_job(job_id).await {
            Ok(j) => state
                .store
                .run_by_id(j.run_id)
                .await
                .ok()
                .and_then(|r| r.parent_job_id),
            Err(_) => None,
        };
    }
    let other = state
        .store
        .repo_by_slug(repo.project_id, target.to_string())
        .await
        .map_err(|_| format!("no repository {target:?} in this project"))?;
    let branch = branch.map_or_else(|| other.default_branch.clone(), str::to_string);
    if !valid_branch(&branch) {
        return Err(format!("{branch:?} is not a valid branch name"));
    }
    let sha = match state.git.branch_sha(other.id, &branch).await {
        Ok(s) => s,
        Err(GitError::NotFound) => return Err(format!("{target} has no branch {branch:?}")),
        Err(e) => return Err(e.to_string()),
    };
    match create_run(
        state,
        &other,
        &sha,
        &branch,
        Trigger::Upstream(job.id),
        run.triggered_by_id,
    )
    .await
    {
        Ok(Some(child)) => Ok(child),
        Ok(None) => Err(format!(
            "{target} has no pipeline on {branch} that runs for upstream pipelines"
        )),
        Err(e) => Err(e.message().to_string()),
    }
}

/// After a run ends: tells webhooks and moves the merge queue along.
pub async fn run_finished(state: &AppState, run_id: i64) {
    if let Ok(run) = state.store.run_by_id(run_id).await {
        super::events::emit_run(state, &run, "completed").await;
        super::review::nudge(state, run.repo_id);
        super::builds::notify_run_finished(state, &run).await;
        // What a successful run built gets signed provenance.
        if run.status == RunStatus::Success {
            let state = state.clone();
            tokio::spawn(async move {
                if let Err(e) = super::supply_chain::record_run_provenance(&state, run_id).await {
                    tracing::warn!(run_id, error = %e.message(), "signing run provenance failed");
                }
            });
        }
    }
}

/// Settles a job its runner stopped working on: retries it if it may, otherwise finishes it.
async fn job_ended(
    state: &AppState,
    run: &Run,
    job: &RunJob,
    status: JobStatus,
    error: String,
) -> ApiResult<()> {
    let retries = spec(job).map_or(0, |s| s.retries);
    let retry = matches!(status, JobStatus::Failure | JobStatus::Error)
        && job.attempt <= i64::from(retries)
        && !state.store.heartbeat(job.id).await?;
    if retry {
        // Close the attempt first, so its token stops working, then queue it again.
        state
            .store
            .move_job(job.id, &[JobStatus::Running], status, error)
            .await?;
        state.store.retry_job(job.id).await?;
        let note = format!(
            "\n[bytewharf] attempt {} failed; retrying (attempt {} of {})\n",
            job.attempt,
            job.attempt + 1,
            retries + 1
        );
        for step in state
            .store
            .run_steps(run.id)
            .await?
            .iter()
            .filter(|s| s.job_id == job.id)
        {
            append_log(state, run.id, step.idx, note.as_bytes()).await?;
        }
        state.run_queued.notify_waiters();
        return Ok(());
    }
    state
        .store
        .move_job(job.id, &[JobStatus::Running], status, error)
        .await?;
    let dep_status = if status == JobStatus::Success {
        "succeeded"
    } else if status == JobStatus::Cancelled {
        "cancelled"
    } else {
        "failed"
    };
    super::cd::on_ci_job_finished(state, job.id, dep_status).await;
    advance(state, run.id).await;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Following and steering runs

type RepoPath = Path<(String, String)>;
type RunPath = Path<(String, String, i64)>;

pub async fn list_runs(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): RepoPath,
) -> ApiResult<Json<Vec<Run>>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    Ok(Json(state.store.list_runs(repo.id, 100).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualInput {
    branch: String,
    #[serde(default)]
    debug: bool,
}

pub async fn start_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): RepoPath,
    JsonBody(input): JsonBody<ManualInput>,
) -> ApiResult<(StatusCode, Json<Run>)> {
    let starter = require_user(&user)?.clone();
    super::operations::check_not_maintenance(&state).await?;
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::PipelinesRun).await?;
    super::operations::check_run_quota(&state, repo.project_id).await?;
    let sha = branch_sha(&state, &repo, &input.branch).await?;
    let created = create_run(
        &state,
        &repo,
        &sha,
        &input.branch,
        Trigger::Manual,
        Some(starter.id),
    )
    .await?;
    match created {
        Some(run) => {
            if input.debug {
                state.store.set_run_debug(run.id).await?;
            }
            advance(&state, run.id).await;
            Ok((
                StatusCode::CREATED,
                Json(state.store.run_by_id(run.id).await?),
            ))
        }
        None => Err(ApiError::bad_request(format!(
            "{} has no {PIPELINE_PATH} file",
            input.branch
        ))),
    }
}

async fn branch_sha(state: &AppState, repo: &Repo, branch: &str) -> ApiResult<String> {
    if !valid_branch(branch) {
        return Err(ApiError::bad_request("invalid branch name"));
    }
    match state.git.branch_sha(repo.id, branch).await {
        Ok(sha) => Ok(sha),
        Err(GitError::NotFound) => Err(ApiError::bad_request(format!(
            "branch {branch:?} does not exist"
        ))),
        Err(e) => Err(e.into()),
    }
}

/// Another run, as a link.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunRef {
    repo: String,
    number: i64,
    status: RunStatus,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalView {
    approvers: Vec<String>,
    min_approvals: u32,
    message: String,
    approvals: Vec<JobApproval>,
    /// Whether the person asking may approve now.
    can_approve: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobView {
    #[serde(flatten)]
    job: RunJob,
    needs: Vec<String>,
    #[serde(rename = "if")]
    condition: Option<String>,
    matrix: BTreeMap<String, String>,
    retries: u32,
    runs_on: Vec<String>,
    approval: Option<ApprovalView>,
    downstream: Option<RunRef>,
    steps: Vec<RunStep>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunView {
    #[serde(flatten)]
    run: Run,
    jobs: Vec<JobView>,
    /// Every step, in run order.
    steps: Vec<RunStep>,
    /// The run whose trigger job started this one.
    upstream: Option<RunRef>,
}

async fn run_ref(state: &AppState, run_id: i64) -> Option<RunRef> {
    let run = state.store.run_by_id(run_id).await.ok()?;
    Some(RunRef {
        repo: state.store.repo_label(run.repo_id).await.ok()?,
        number: run.number,
        status: run.status,
    })
}

/// A repository the user may read, and what they may do in it.
pub(super) async fn load_repo_role(
    state: &AppState,
    user: &CurrentUser,
    project: &str,
    repo: &str,
) -> ApiResult<(Access, Repo)> {
    let (_, repo, access) =
        super::api::load_repo_access(state, user, project, repo, Perm::Read).await?;
    Ok((access, repo))
}

pub(super) async fn load_run(state: &AppState, repo: &Repo, number: i64) -> ApiResult<Run> {
    state.store.run(repo.id, number).await.map_err(|e| match e {
        StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "run not found"),
        other => other.into(),
    })
}

/// Whether `user` may approve `job` now, and the reason if not.
fn may_approve(job: &RunJob, spec: &Job, user: &str, access: Access) -> Result<(), &'static str> {
    if job.status != JobStatus::Waiting {
        return Err("this job is not waiting for approval");
    }
    let JobKind::Approval { approvers, .. } = &spec.kind else {
        return Err("this job does not take approvals");
    };
    if !access.has(Perm::PipelinesApprove) {
        return Err("you need the pipelines.approve permission");
    }
    if !approvers.is_empty() && !approvers.iter().any(|a| a == user) {
        return Err("you are not one of this job's approvers");
    }
    Ok(())
}

pub async fn get_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number)): RunPath,
) -> ApiResult<Json<RunView>> {
    let (role, repo) = load_repo_role(&state, &user, &project, &repo).await?;
    let run = load_run(&state, &repo, number).await?;
    let steps = state.store.run_steps(run.id).await?;
    let me = user.0.as_ref().map(|u| u.username.clone());
    let mut jobs = Vec::new();
    for job in state.store.run_jobs(run.id).await? {
        let spec = spec(&job);
        let approval = match spec.as_ref().map(|s| &s.kind) {
            Some(JobKind::Approval {
                approvers,
                min_approvals,
                message,
            }) => Some(ApprovalView {
                approvers: approvers.clone(),
                min_approvals: *min_approvals,
                message: message.clone(),
                approvals: state.store.approvals(job.id).await?,
                can_approve: me.as_deref().is_some_and(|u| {
                    may_approve(&job, spec.as_ref().expect("set"), u, role).is_ok()
                }),
            }),
            _ => None,
        };
        let downstream = match job.child_run_id {
            Some(id) => run_ref(&state, id).await,
            None => None,
        };
        let job_steps = steps
            .iter()
            .filter(|s| s.job_id == job.id)
            .cloned()
            .collect();
        jobs.push(JobView {
            needs: spec.as_ref().map(|s| s.needs.clone()).unwrap_or_default(),
            condition: spec.as_ref().and_then(|s| s.condition.clone()),
            matrix: spec.as_ref().map(|s| s.matrix.clone()).unwrap_or_default(),
            retries: spec.as_ref().map_or(0, |s| s.retries),
            runs_on: spec
                .as_ref()
                .map(|s| s.runs_on().to_vec())
                .unwrap_or_default(),
            approval,
            downstream,
            steps: job_steps,
            job,
        });
    }
    let upstream = match run.parent_job_id {
        Some(job) => match state.store.run_job(job).await {
            Ok(j) => run_ref(&state, j.run_id).await,
            Err(_) => None,
        },
        None => None,
    };
    Ok(Json(RunView {
        run,
        jobs,
        steps,
        upstream,
    }))
}

pub async fn cancel_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number)): RunPath,
) -> ApiResult<StatusCode> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::PipelinesRun).await?;
    let run = load_run(&state, &repo, number).await?;
    state.store.cancel_run(run.id).await.map_err(|e| match e {
        StoreError::Conflict => {
            ApiError::new(StatusCode::CONFLICT, "this run has already finished")
        }
        other => other.into(),
    })?;
    // Jobs that were not running are cancelled already; running ones stop through their runner.
    advance(&state, run.id).await;
    Ok(StatusCode::ACCEPTED)
}

/// Runs again the jobs of a finished run that did not succeed.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RetryInput {
    /// Run the retried jobs with commands printed and the environment shown.
    #[serde(default)]
    debug: bool,
}

pub async fn retry_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number)): RunPath,
    body: axum::body::Bytes,
) -> ApiResult<StatusCode> {
    let who = require_user(&user)?.id;
    let input: RetryInput = if body.is_empty() {
        RetryInput::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| ApiError::bad_request(e.to_string()))?
    };
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::PipelinesRun).await?;
    let run = load_run(&state, &repo, number).await?;
    state
        .store
        .rerun_unsuccessful(run.id, who, input.debug)
        .await
        .map_err(|e| match e {
            StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "only a finished run with unsuccessful jobs can be retried",
            ),
            other => other.into(),
        })?;
    if let Ok(r) = state.store.run_by_id(run.id).await {
        super::events::emit_run(&state, &r, "queued").await;
    }
    advance(&state, run.id).await;
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalInput {
    approve: bool,
    #[serde(default)]
    comment: String,
}

pub async fn approve_job(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number, job_id)): Path<(String, String, i64, i64)>,
    JsonBody(input): JsonBody<ApprovalInput>,
) -> ApiResult<StatusCode> {
    let me = require_user(&user)?.clone();
    let (role, repo) = load_repo_role(&state, &user, &project, &repo).await?;
    let run = load_run(&state, &repo, number).await?;
    let job = state
        .store
        .run_job(job_id)
        .await
        .ok()
        .filter(|j| j.run_id == run.id)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "job not found"))?;
    let spec = spec(&job).ok_or_else(|| ApiError::bad_request("the job could not be read"))?;
    may_approve(&job, &spec, &me.username, role)
        .map_err(|why| ApiError::new(StatusCode::FORBIDDEN, why))?;
    if input.comment.len() > 2000 {
        return Err(ApiError::bad_request(
            "comments are at most 2000 characters",
        ));
    }
    state
        .store
        .add_approval(
            job.id,
            me.id,
            input.approve,
            input.comment.trim().to_string(),
        )
        .await?;
    let JobKind::Approval { min_approvals, .. } = spec.kind else {
        unreachable!("checked by may_approve")
    };
    let approvals = state.store.approvals(job.id).await?;
    let decided = if let Some(no) = approvals.iter().find(|a| !a.approved) {
        Some((JobStatus::Failure, format!("rejected by {}", no.username)))
    } else if approvals.len() >= min_approvals as usize {
        Some((JobStatus::Success, String::new()))
    } else {
        None
    };
    if let Some((to, msg)) = decided {
        state
            .store
            .move_job(job.id, &[JobStatus::Waiting], to, msg)
            .await?;
        advance(&state, run.id).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

fn log_path(state: &AppState, run_id: i64, idx: i64) -> PathBuf {
    state
        .config
        .logs_dir()
        .join(run_id.to_string())
        .join(format!("{idx}.log"))
}

async fn append_log(state: &AppState, run_id: i64, idx: i64, body: &[u8]) -> ApiResult<()> {
    let path = log_path(state, run_id, idx);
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
            f.write_all(body).await.map_err(ApiError::internal)?;
        } else {
            f.write_all(&body[..room])
                .await
                .map_err(ApiError::internal)?;
            f.write_all(b"\n[log truncated: the 10 MiB limit for a step was reached]\n")
                .await
                .map_err(ApiError::internal)?;
        }
    }
    Ok(())
}

/// How much of `bytes` to send now: all of it, less a UTF-8 character cut off at the end. Bytes
/// that are not UTF-8 at all are sent (and shown as replacement characters), so a log holding
/// them never stops moving.
fn complete_utf8_len(bytes: &[u8]) -> usize {
    let len = bytes.len();
    for back in 1..=len.min(3) {
        let b = bytes[len - back];
        if b & 0xC0 == 0x80 {
            continue; // a continuation byte: look further back for the lead byte
        }
        let needed = match b {
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            _ => 1,
        };
        return if back < needed { len - back } else { len };
    }
    len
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
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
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
    // Do not split a UTF-8 character across two reads (unless no more output will come).
    if !complete || content.len() == 256 * 1024 {
        content.truncate(complete_utf8_len(&content));
    }
    let next_offset = q.offset + content.len() as u64;
    Ok(Json(LogChunk {
        content: String::from_utf8_lossy(&content).into_owned(),
        next_offset,
        complete,
    }))
}

// ---------------------------------------------------------------------------------------------
// Schedules

pub async fn list_schedules(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): RepoPath,
) -> ApiResult<Json<Vec<PipelineSchedule>>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    Ok(Json(state.store.schedules(repo.id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleInput {
    name: String,
    cron: String,
    branch: String,
    #[serde(default = "yes")]
    active: bool,
}

fn yes() -> bool {
    true
}

fn schedule_fields(input: ScheduleInput) -> ApiResult<ScheduleFields> {
    let name = input.name.trim().to_string();
    if name.is_empty() || name.len() > 60 {
        return Err(ApiError::bad_request("name must be 1-60 characters"));
    }
    let schedule = Schedule::parse(&input.cron).map_err(ApiError::bad_request)?;
    if !valid_branch(&input.branch) {
        return Err(ApiError::bad_request("invalid branch name"));
    }
    let next_run_at = if input.active {
        Some(
            schedule
                .next_after(now_millis())
                .ok_or_else(|| ApiError::bad_request("that schedule never comes due"))?,
        )
    } else {
        None
    };
    Ok(ScheduleFields {
        name,
        cron: input.cron.trim().to_string(),
        branch: input.branch,
        active: input.active,
        next_run_at,
    })
}

fn schedule_error(e: StoreError) -> ApiError {
    match e {
        StoreError::Conflict => {
            ApiError::new(StatusCode::CONFLICT, "a schedule with that name exists")
        }
        StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "schedule not found"),
        other => other.into(),
    }
}

pub async fn create_schedule(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): RepoPath,
    JsonBody(input): JsonBody<ScheduleInput>,
) -> ApiResult<(StatusCode, Json<PipelineSchedule>)> {
    let me = require_user(&user)?.id;
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::PipelinesManage).await?;
    let fields = schedule_fields(input)?;
    let s = state
        .store
        .create_schedule(repo.id, fields, me)
        .await
        .map_err(schedule_error)?;
    Ok((StatusCode::CREATED, Json(s)))
}

pub async fn update_schedule(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, id)): Path<(String, String, i64)>,
    JsonBody(input): JsonBody<ScheduleInput>,
) -> ApiResult<Json<PipelineSchedule>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::PipelinesManage).await?;
    let fields = schedule_fields(input)?;
    Ok(Json(
        state
            .store
            .update_schedule(repo.id, id, fields)
            .await
            .map_err(schedule_error)?,
    ))
}

pub async fn delete_schedule(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, id)): Path<(String, String, i64)>,
) -> ApiResult<StatusCode> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::PipelinesManage).await?;
    state
        .store
        .delete_schedule(repo.id, id)
        .await
        .map_err(schedule_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Runs a schedule now, without changing when it runs next.
pub async fn run_schedule(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, id)): Path<(String, String, i64)>,
) -> ApiResult<(StatusCode, Json<Run>)> {
    let me = require_user(&user)?.id;
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::PipelinesRun).await?;
    let schedule = state
        .store
        .schedule(repo.id, id)
        .await
        .map_err(schedule_error)?;
    let sha = branch_sha(&state, &repo, &schedule.branch).await?;
    let run = trigger(
        &state,
        &repo,
        &sha,
        &schedule.branch,
        Trigger::Schedule,
        Some(me),
    )
    .await?
    .ok_or_else(|| {
        ApiError::bad_request(format!(
            "{} has no pipeline that runs on a schedule",
            schedule.branch
        ))
    })?;
    state
        .store
        .record_schedule_run(schedule.id, Some(run.id), None, schedule.next_run_at)
        .await?;
    Ok((StatusCode::CREATED, Json(run)))
}

async fn run_due_schedules(state: &AppState) -> ApiResult<()> {
    for s in state.store.due_schedules(now_millis()).await? {
        let next = Schedule::parse(&s.cron)
            .ok()
            .and_then(|c| c.next_after(now_millis()));
        let repo = state.store.repo(s.repo_id).await?;
        let outcome = match state.git.branch_sha(repo.id, &s.branch).await {
            Ok(sha) => {
                match trigger(state, &repo, &sha, &s.branch, Trigger::Schedule, None).await {
                    Ok(Some(run)) => Ok(run.id),
                    Ok(None) => Err(format!(
                        "{} has no pipeline that runs on a schedule",
                        s.branch
                    )),
                    Err(e) => Err(e.message().to_string()),
                }
            }
            Err(GitError::NotFound) => Err(format!("branch {:?} does not exist", s.branch)),
            Err(e) => Err(e.to_string()),
        };
        let (run, error) = match outcome {
            Ok(id) => (Some(id), None),
            Err(e) => (None, Some(e)),
        };
        state
            .store
            .record_schedule_run(s.id, run, error, next)
            .await?;
    }
    Ok(())
}

/// Background work: fails jobs whose runner went quiet, and starts scheduled runs.
pub async fn maintenance(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    let mut ticks: u64 = 0;
    loop {
        tick.tick().await;
        // About once every ten minutes, and once at startup.
        if ticks.is_multiple_of(60) {
            super::builds::upkeep(&state).await;
        }
        ticks += 1;
        // Queued jobs should not wait long for an autoscaled runner: evaluate every tick.
        if let Err(e) = super::completions::run_runner_autoscaler_cycle(&state, None).await {
            tracing::error!("runner autoscaler cycle: {e}");
        }
        match state
            .store
            .expire_stale_jobs(now_millis() - RUNNER_SILENCE_LIMIT_MS)
            .await
        {
            Ok(ids) => {
                for id in ids {
                    if let Ok(job) = state.store.run_job(id).await
                        && let Ok(run) = state.store.run_by_id(job.run_id).await
                    {
                        tracing::warn!(run_id = run.id, job = %job.name, "runner stopped responding");
                        if let Err(e) = job_ended(
                            &state,
                            &run,
                            &job,
                            JobStatus::Error,
                            "the runner stopped responding".into(),
                        )
                        .await
                        {
                            tracing::error!("expire job: {e:?}");
                        }
                    }
                }
            }
            Err(e) => tracing::error!("expire stale jobs: {e}"),
        }
        if let Err(e) = run_due_schedules(&state).await {
            tracing::error!("scheduled runs: {e:?}");
        }
    }
}

// Secrets moved to super::connectors.

// ---------------------------------------------------------------------------------------------
// Runner management (site admins)

pub(super) fn require_site_admin(user: &CurrentUser) -> ApiResult<()> {
    let u = require_user(user)?;
    if !u.is_admin {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only site admins can manage runners",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerInput {
    name: String,
    #[serde(default)]
    executor: Option<String>,
    /// The runner sandboxes jobs on a machine of its own (see docs on isolated runners).
    #[serde(default)]
    isolated: bool,
    /// One job only: for an autoscaler that starts a machine per job and throws it away.
    #[serde(default, rename = "singleUse")]
    single_use: bool,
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
    let executor = match input.executor {
        Some(raw) => crate::completions::normalize_executor(&raw).map_err(ApiError::bad_request)?,
        None => "docker".into(),
    };
    let (token, hash) = new_token(RUNNER_TOKEN_PREFIX);
    let runner = state
        .store
        .create_runner_full(
            name,
            hash,
            require_user(&user)?.id,
            executor,
            input.isolated,
            input.single_use,
        )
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

pub(super) fn bearer(headers: &HeaderMap, prefix: &str) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| t.starts_with(prefix))
        .map(str::to_string)
}

pub(super) fn unauthorized() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "invalid runner credentials")
}

/// The job a job token belongs to, while it is running, and its run.
pub(super) async fn job_run(state: &AppState, headers: &HeaderMap) -> ApiResult<(Run, RunJob)> {
    let token = bearer(headers, JOB_TOKEN_PREFIX).ok_or_else(unauthorized)?;
    state
        .store
        .job_by_token(hash_token(&token))
        .await
        .map_err(|e| match e {
            StoreError::NotFound => unauthorized(),
            other => other.into(),
        })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimInput {
    #[serde(default)]
    labels: Vec<String>,
    #[serde(default)]
    version: String,
    #[serde(default = "one")]
    capacity: i64,
    #[serde(default = "default_executor")]
    executor: String,
    /// The sandboxing runtime the runner runs steps under in isolated mode; empty otherwise.
    #[serde(default)]
    sandbox: String,
}

fn default_executor() -> String {
    "docker".into()
}

fn one() -> i64 {
    1
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimedJob {
    job_token: String,
    run_number: i64,
    job_name: String,
    attempt: i64,
    repo: String,
    commit_sha: String,
    branch: String,
    timeout_minutes: u32,
    /// A file the job writes whose jobs join the run; send it to `/job/generated`.
    generate: Option<String>,
    /// Print commands as they run, and the environment first.
    debug: bool,
    resources: crate::pipeline::Resources,
    /// Paths to upload to `/job/artifacts/{index}` after the steps.
    artifacts: Option<crate::pipeline::Artifacts>,
    /// Paths to upload to `/job/reports/{index}` after the steps, success or not.
    reports: Vec<String>,
    cache: Option<super::builds::ClaimedCache>,
    /// Archives to unpack into the workspace before the first step.
    downloads: Vec<super::builds::Download>,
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

/// Marks a single-use runner as claiming, so two claims with its token cannot both get a job.
struct SingleUseClaim(i64);

static SINGLE_USE_CLAIMS: std::sync::Mutex<std::collections::BTreeSet<i64>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

impl SingleUseClaim {
    /// `None` when the runner is not single-use or another claim of it is under way.
    fn begin(runner: &crate::store::Runner) -> Option<Self> {
        let mut claims = SINGLE_USE_CLAIMS.lock().unwrap_or_else(|e| e.into_inner());
        (runner.single_use && claims.insert(runner.id)).then_some(Self(runner.id))
    }
}

impl Drop for SingleUseClaim {
    fn drop(&mut self) {
        SINGLE_USE_CLAIMS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

/// Gives a runner the next queued job, waiting up to 25 seconds for one to appear.
pub async fn claim(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Response> {
    let token = bearer(&headers, RUNNER_TOKEN_PREFIX).ok_or_else(unauthorized)?;
    let mut runner = state
        .store
        .runner_by_token(hash_token(&token))
        .await
        .map_err(|e| match e {
            StoreError::NotFound => unauthorized(),
            other => other.into(),
        })?;
    // A single-use runner claims once at a time, and its token ends with the job it gets.
    let _claiming = match SingleUseClaim::begin(&runner) {
        Some(guard) => Some(guard),
        None if runner.single_use => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "this single-use runner is already claiming a job",
            ));
        }
        None => None,
    };
    // Isolated only if an admin marked it so and it runs in its sandboxed mode now: a
    // misconfigured machine gets no untrusted work. A disposable machine counts only for a
    // single-use runner: otherwise a job could take the runner's token and claim more jobs.
    let mut sandboxed = false;
    if !body.is_empty() {
        let info: ClaimInput = serde_json::from_slice(&body)
            .map_err(|e| ApiError::bad_request(format!("invalid claim: {e}")))?;
        let sandbox = info.sandbox.trim();
        sandboxed = !sandbox.is_empty()
            && (sandbox != crate::runner::DISPOSABLE_SANDBOX || runner.single_use);
        if runner.isolated && !sandboxed {
            tracing::warn!(
                runner = %runner.name,
                "runner is marked isolated but is not running in isolated mode; it gets only trusted projects' jobs"
            );
        }
        let mut labels: Vec<String> = info.labels.into_iter().take(20).collect();
        labels.sort();
        labels.dedup();
        if let Some(bad) = labels.iter().find(|l| !crate::pipeline::valid_label(l)) {
            return Err(ApiError::bad_request(format!(
                "{bad:?} is not a valid label"
            )));
        }
        let executor = crate::completions::normalize_executor(&info.executor)
            .map_err(ApiError::bad_request)?;
        let info = crate::store::RunnerInfo {
            labels,
            version: info.version.chars().take(40).collect(),
            capacity: info.capacity.clamp(1, 32),
            executor,
        };
        if info.labels != runner.labels
            || info.version != runner.version
            || info.capacity != runner.capacity
            || info.executor != runner.executor
        {
            runner.labels = info.labels.clone();
            runner.executor = info.executor.clone();
            state.store.update_runner_info(runner.id, info).await?;
        }
    }
    if runner.paused {
        // A paused runner gets no work; make it wait as long as an idle claim would.
        tokio::time::sleep(CLAIM_WAIT).await;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let labels: std::collections::BTreeSet<String> = runner.labels.iter().cloned().collect();
    let runner_executor = runner.executor.clone();

    let deadline = tokio::time::Instant::now() + CLAIM_WAIT;
    loop {
        // Register interest before checking, so a job queued in between is not missed.
        let notified = state.run_queued.notified();
        let (job_token, job_hash) = new_token(JOB_TOKEN_PREFIX);
        let have = labels.clone();
        let exec = runner_executor.clone();
        let org = state.settings.get().await;
        let placement = org.clone();
        let isolated = runner.isolated && sandboxed;
        let fits = move |spec: &str, project_id: i64| {
            placement.runner_may_take(isolated, project_id)
                && serde_json::from_str::<Job>(spec)
                    .map(|j| {
                        j.runs_on().iter().all(|l| have.contains(l))
                            && crate::completions::runner_matches_executor(&exec, j.executor())
                    })
                    .unwrap_or(true)
        };
        if org.maintenance_mode {
            tokio::time::sleep(CLAIM_WAIT).await;
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        let default_conc = i64::from(org.default_max_concurrent_runs);
        if let Some((run, job)) = state
            .store
            .claim_job_with_limit(runner.id, job_hash, default_conc, fits)
            .await?
        {
            if runner.single_use {
                state.store.retire_runner_token(runner.id).await?;
            }
            // A registry password for this job only, so steps can push images to the project.
            let (registry_token, registry_hash) = new_token(super::registry::REGISTRY_TOKEN_PREFIX);
            state
                .store
                .set_registry_token(job.id, registry_hash)
                .await?;
            return match build_job(&state, &run, &job, job_token, registry_token).await {
                Ok(claimed) => Ok(Json(claimed).into_response()),
                Err(e) => {
                    // The job cannot be executed (e.g. a secret no longer decrypts): fail it
                    // rather than leaving it stuck.
                    let _ = state
                        .store
                        .move_job(
                            job.id,
                            &[JobStatus::Running],
                            JobStatus::Error,
                            e.message().to_string(),
                        )
                        .await;
                    advance(&state, run.id).await;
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
    job: &RunJob,
    job_token: String,
    registry_token: String,
) -> ApiResult<ClaimedJob> {
    let spec = spec(job).ok_or_else(|| ApiError::bad_request("the job could not be read"))?;
    let JobKind::Steps {
        steps,
        generate,
        mut resources,
        artifacts,
        cache,
        reports,
        ..
    } = spec.kind.clone()
    else {
        return Err(ApiError::bad_request("this job has no steps to run"));
    };
    let (cache, mut downloads) = super::builds::prepare_cache(state, run, cache).await?;
    downloads.extend(super::builds::needed_artifacts(state, run, &spec).await?);
    let project_id = state.store.repo_project_id(run.repo_id).await?;
    super::operations::apply_job_isolation(state, project_id, &mut resources).await?;
    let repo_label = state.store.repo_label(run.repo_id).await?;
    let repo_slug = repo_label.split('/').nth(1).unwrap_or_default();
    let wanted: Vec<String> = steps.iter().flat_map(|s| s.secrets.clone()).collect();
    let values = super::connectors::resolve_job_secrets(
        state,
        project_id,
        repo_slug,
        &run.branch,
        &run.event,
        wanted,
    )
    .await?;

    let mut out = Vec::new();
    for s in steps {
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
        env.insert("BYTEWHARF_JOB".into(), job.name.clone());
        env.insert("BYTEWHARF_JOB_ATTEMPT".into(), job.attempt.to_string());
        if let Some(node) = spec.node {
            env.insert("BYTEWHARF_NODE_INDEX".into(), node.index.to_string());
            env.insert("BYTEWHARF_NODE_TOTAL".into(), node.total.to_string());
        }
        if job.debug {
            env.insert("BYTEWHARF_DEBUG".into(), "1".into());
        }
        for (k, v) in &spec.matrix {
            env.insert(
                format!("BYTEWHARF_MATRIX_{}", k.to_ascii_uppercase()),
                v.clone(),
            );
        }
        if let Some(n) = run.pr_number {
            env.insert("BYTEWHARF_PULL_REQUEST".into(), n.to_string());
        }
        if let Some(p) = &run.payload {
            env.insert("BYTEWHARF_TRIGGER_PAYLOAD".into(), p.clone());
        }
        if let Some(env_slug) = spec.environment.as_deref() {
            super::cd::inject_environment_context(
                state,
                project_id,
                env_slug,
                &mut env,
                &mut secrets,
            )
            .await?;
        }
        out.push(JobStep {
            name: s.name,
            image: s.image,
            run: s.run,
            env,
            secrets,
        });
    }
    Ok(ClaimedJob {
        job_token,
        run_number: run.number,
        job_name: job.name.clone(),
        attempt: job.attempt,
        repo: repo_label,
        commit_sha: run.commit_sha.clone(),
        branch: run.branch.clone(),
        timeout_minutes: spec.timeout_minutes,
        generate,
        debug: job.debug,
        resources,
        artifacts,
        reports,
        cache,
        downloads,
        steps: out,
    })
}

/// The commit's files, as a tar archive.
pub async fn job_source(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    let (run, _) = job_run(&state, &headers).await?;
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
    let (_, job) = job_run(&state, &headers).await?;
    Ok(Json(Control {
        cancel: state.store.heartbeat(job.id).await?,
    }))
}

/// The run-wide index of the job's `local`-th step.
async fn step_idx(state: &AppState, job: &RunJob, local: i64) -> ApiResult<i64> {
    state
        .store
        .step_index(job.id, local)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "no such step"),
            other => other.into(),
        })
}

pub async fn job_step_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(local): Path<i64>,
) -> ApiResult<Json<Control>> {
    let (run, job) = job_run(&state, &headers).await?;
    let idx = step_idx(&state, &job, local).await?;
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
        cancel: state.store.heartbeat(job.id).await?,
    }))
}

/// Appends output to a step's log.
pub async fn job_step_log(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(local): Path<i64>,
    body: Bytes,
) -> ApiResult<Json<Control>> {
    let (run, job) = job_run(&state, &headers).await?;
    if body.len() > 1 << 20 {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "send logs in pieces of at most 1 MiB",
        ));
    }
    let idx = step_idx(&state, &job, local).await?;
    let steps = state.store.run_steps(run.id).await?;
    if !steps.iter().any(|s| s.idx == idx && s.status == "running") {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "that step is not running",
        ));
    }
    append_log(&state, run.id, idx, &body).await?;
    Ok(Json(Control {
        cancel: state.store.heartbeat(job.id).await?,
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
    Path(local): Path<i64>,
    JsonBody(input): JsonBody<StepResult>,
) -> ApiResult<Json<Control>> {
    let (run, job) = job_run(&state, &headers).await?;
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
    let idx = step_idx(&state, &job, local).await?;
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
        cancel: state.store.heartbeat(job.id).await?,
    }))
}

/// Adds the jobs of the file a job generated to its run.
pub async fn job_generated(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let (run, job) = job_run(&state, &headers).await?;
    let spec = spec(&job).ok_or_else(|| ApiError::bad_request("the job could not be read"))?;
    if !matches!(
        spec.kind,
        JobKind::Steps {
            generate: Some(_),
            ..
        }
    ) {
        return Err(ApiError::bad_request("this job does not generate jobs"));
    }
    if body.len() > 64 * 1024 {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "a generated pipeline is at most 64 KiB",
        ));
    }
    let text = std::str::from_utf8(&body)
        .map_err(|_| ApiError::bad_request("the generated pipeline is not UTF-8 text"))?;
    let existing_jobs = state.store.run_jobs(run.id).await?;
    let existing: BTreeSet<String> = existing_jobs.iter().map(|j| j.group.clone()).collect();
    let repo = state.store.repo(run.repo_id).await?;
    let mut loader = RepoLoader {
        state: &state,
        repo: &repo,
        sha: &run.commit_sha,
        loaded: 0,
    };
    let mut jobs =
        match pipeline::parse_fragment(text, spec.timeout_minutes, &existing, &mut loader).await {
            Ok(j) => j,
            // A retried generator sends the same file again: its jobs are already there.
            Err(e) if e.contains("defined twice") => {
                let names: Option<Vec<String>> =
                    serde_yaml_ng::from_str::<serde_yaml_ng::Value>(text)
                        .ok()
                        .and_then(|v| {
                            v.get("jobs")?.as_mapping().map(|m| {
                                m.keys()
                                    .filter_map(|k| k.as_str().map(str::to_string))
                                    .collect()
                            })
                        });
                let ours = |name: &String| {
                    existing_jobs.iter().any(|j| {
                        &j.group == name && spec_needs(j).is_some_and(|n| n.contains(&job.group))
                    })
                };
                if names.is_some_and(|n| !n.is_empty() && n.iter().all(ours)) {
                    return Ok(StatusCode::NO_CONTENT);
                }
                return Err(ApiError::bad_request(e));
            }
            Err(e) => return Err(ApiError::bad_request(e)),
        };
    if existing_jobs.len() + jobs.len() > MAX_JOBS {
        return Err(ApiError::bad_request(format!(
            "a run has at most {MAX_JOBS} jobs"
        )));
    }
    // Generated jobs start after the job that generated them.
    for j in &mut jobs {
        if !j.needs.contains(&job.group) {
            j.needs.push(job.group.clone());
        }
    }
    state
        .store
        .add_jobs(run.id, new_jobs(&jobs))
        .await
        .map_err(|e| match e {
            StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "the run has finished or a job name is taken",
            ),
            other => other.into(),
        })?;
    Ok(StatusCode::NO_CONTENT)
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
    let (run, job) = job_run(&state, &headers).await?;
    let mut status = match input.status.as_str() {
        "success" => JobStatus::Success,
        "failure" => JobStatus::Failure,
        "cancelled" => JobStatus::Cancelled,
        "error" => JobStatus::Error,
        _ => {
            return Err(ApiError::bad_request(
                "status must be success, failure, cancelled or error",
            ));
        }
    };
    // Do not trust a runner's "success" over its own step reports.
    let steps = state.store.run_steps(run.id).await?;
    if status == JobStatus::Success
        && steps
            .iter()
            .any(|s| s.job_id == job.id && s.status != "success")
    {
        status = JobStatus::Failure;
    }
    let error: String = input.error.chars().take(2000).collect();
    job_ended(&state, &run, &job, status, error).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::complete_utf8_len;

    #[test]
    fn log_reads_keep_utf8_characters_whole() {
        assert_eq!(complete_utf8_len(b"plain"), 5);
        assert_eq!(complete_utf8_len("é".as_bytes()), 2);
        // The first two bytes of a three-byte character wait for the third.
        assert_eq!(complete_utf8_len(&"ab€".as_bytes()[..4]), 2);
        assert_eq!(complete_utf8_len(&[b'a', 0xF0]), 1);
        // Bytes that are not UTF-8 are passed on rather than held back forever.
        assert_eq!(complete_utf8_len(&[0xFF]), 1);
        assert_eq!(complete_utf8_len(&[0xFF, b'\n']), 2);
        assert_eq!(complete_utf8_len(&[0x80, 0x80, 0x80, 0x80]), 4);
        assert_eq!(complete_utf8_len(&[]), 0);
    }
}

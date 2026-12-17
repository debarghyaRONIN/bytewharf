//! Runners, pipeline runs, their steps, and encrypted project secrets.

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;

use super::{Result, Store, StoreError, now_millis};

// ---------------------------------------------------------------------------------------------
// Runners

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Runner {
    pub id: i64,
    pub name: String,
    pub created_at: i64,
    pub last_seen_at: Option<i64>,
    /// Reported by the runner when it asks for work.
    pub labels: Vec<String>,
    pub paused: bool,
    pub version: String,
    pub capacity: i64,
    pub executor: String,
    /// A site admin confirmed this runner sandboxes jobs on a machine of its own.
    pub isolated: bool,
    /// Gets one job: its token stops working once it has claimed one (disposable machines).
    pub single_use: bool,
}

const RUNNER_COLS: &str = "id, name, created_at, last_seen_at, labels, paused, version, capacity, executor, isolated, single_use FROM runners";

fn runner_row(r: &Row) -> rusqlite::Result<Runner> {
    Ok(Runner {
        id: r.get(0)?,
        name: r.get(1)?,
        created_at: r.get(2)?,
        last_seen_at: r.get(3)?,
        labels: split_labels(&r.get::<_, String>(4)?),
        paused: r.get(5)?,
        version: r.get(6)?,
        capacity: r.get(7)?,
        executor: r.get(8)?,
        isolated: r.get(9)?,
        single_use: r.get(10)?,
    })
}

fn split_labels(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_string).collect()
}

/// What a runner says about itself when it asks for work.
#[derive(Debug, Clone)]
pub struct RunnerInfo {
    pub labels: Vec<String>,
    pub version: String,
    pub capacity: i64,
    pub executor: String,
}

impl Default for RunnerInfo {
    fn default() -> Self {
        Self {
            labels: Vec::new(),
            version: String::new(),
            capacity: 1,
            executor: "docker".into(),
        }
    }
}

/// A job a runner is running, for the runners page.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BusyJob {
    pub runner_id: i64,
    pub repo: String,
    pub run_number: i64,
    pub job: String,
    pub started_at: Option<i64>,
}

/// A queued job, for the queue report autoscalers read.
#[derive(Debug, Clone)]
pub struct QueuedJob {
    pub id: i64,
    pub spec: String,
    pub queued_at: Option<i64>,
    pub project_id: i64,
}

impl Store {
    pub async fn create_runner(
        &self,
        name: String,
        token_hash: String,
        created_by: i64,
    ) -> Result<Runner> {
        self.create_runner_with_executor(name, token_hash, created_by, "docker".into())
            .await
    }

    pub async fn create_runner_with_executor(
        &self,
        name: String,
        token_hash: String,
        created_by: i64,
        executor: String,
    ) -> Result<Runner> {
        self.create_runner_full(name, token_hash, created_by, executor, false, false)
            .await
    }

    pub async fn create_runner_full(
        &self,
        name: String,
        token_hash: String,
        created_by: i64,
        executor: String,
        isolated: bool,
        single_use: bool,
    ) -> Result<Runner> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO runners (name, token_hash, created_by, created_at, executor, isolated, single_use)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![name, token_hash, created_by, now, executor, isolated, single_use],
            )
            .map_err(super::conflict)?;
            Ok(Runner {
                id: conn.last_insert_rowid(),
                name,
                created_at: now,
                last_seen_at: None,
                labels: vec![],
                paused: false,
                version: String::new(),
                capacity: 1,
                executor,
                isolated,
                single_use,
            })
        })
        .await
    }

    pub async fn list_runners(&self) -> Result<Vec<Runner>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(&format!("SELECT {RUNNER_COLS} ORDER BY name"))?;
            let rows = stmt.query_map([], runner_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Records the labels, version, capacity and executor a runner reported.
    pub async fn update_runner_info(&self, id: i64, info: RunnerInfo) -> Result<()> {
        self.call(move |conn| {
            let exec = if info.executor.trim().is_empty() {
                "docker".to_string()
            } else {
                info.executor
            };
            conn.execute(
                "UPDATE runners SET labels = ?1, version = ?2, capacity = ?3, executor = ?4 WHERE id = ?5",
                params![info.labels.join(" "), info.version, info.capacity, exec, id],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn set_runner_paused(&self, id: i64, paused: bool) -> Result<Runner> {
        self.update_runner(id, Some(paused), None).await
    }

    /// Ends a single-use runner's token after it claimed its job: the token no longer matches
    /// any runner (the hash of a new, discarded token replaces it), and the runner is paused.
    pub async fn retire_runner_token(&self, id: i64) -> Result<()> {
        let (_, unusable) = crate::auth::new_token("retired_");
        self.call(move |conn| {
            conn.execute(
                "UPDATE runners SET token_hash = ?1, paused = 1 WHERE id = ?2",
                params![unusable, id],
            )?;
            Ok(())
        })
        .await
    }

    /// Changes what a site admin controls about a runner; `None` keeps the current value.
    pub async fn update_runner(
        &self,
        id: i64,
        paused: Option<bool>,
        isolated: Option<bool>,
    ) -> Result<Runner> {
        self.call(move |conn| {
            if conn.execute(
                "UPDATE runners SET paused = COALESCE(?1, paused), isolated = COALESCE(?2, isolated)
                  WHERE id = ?3",
                params![paused, isolated, id],
            )? == 0
            {
                return Err(StoreError::NotFound);
            }
            Ok(conn.query_row(
                &format!("SELECT {RUNNER_COLS} WHERE id = ?1"),
                [id],
                runner_row,
            )?)
        })
        .await
    }

    /// Jobs runners are running now.
    pub async fn busy_jobs(&self) -> Result<Vec<BusyJob>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(
                "SELECT j.runner_id, p.slug || '/' || rp.slug, r.number, j.name, j.started_at
                   FROM run_jobs j JOIN pipeline_runs r ON r.id = j.run_id
                   JOIN repos rp ON rp.id = r.repo_id JOIN projects p ON p.id = rp.project_id
                  WHERE j.status = 'running' AND j.runner_id IS NOT NULL ORDER BY j.started_at",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(BusyJob {
                    runner_id: r.get(0)?,
                    repo: r.get(1)?,
                    run_number: r.get(2)?,
                    job: r.get(3)?,
                    started_at: r.get(4)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Jobs waiting for a runner, oldest first.
    pub async fn queued_jobs(&self) -> Result<Vec<QueuedJob>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(
                "SELECT j.id, j.spec, j.queued_at, rp.project_id FROM run_jobs j
                   JOIN pipeline_runs r ON r.id = j.run_id
                   JOIN repos rp ON rp.id = r.repo_id
                  WHERE j.status = 'queued' AND r.cancel_requested = 0
                  ORDER BY j.queued_at, j.id LIMIT 1000",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(QueuedJob {
                    id: r.get(0)?,
                    spec: r.get(1)?,
                    queued_at: r.get(2)?,
                    project_id: r.get(3)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Marks every job of a run to run in debug mode.
    pub async fn set_run_debug(&self, run_id: i64) -> Result<()> {
        self.call(move |conn| {
            conn.execute("UPDATE run_jobs SET debug = 1 WHERE run_id = ?1", [run_id])?;
            Ok(())
        })
        .await
    }

    pub async fn delete_runner(&self, id: i64) -> Result<()> {
        self.call(
            move |conn| match conn.execute("DELETE FROM runners WHERE id = ?1", [id])? {
                0 => Err(StoreError::NotFound),
                _ => Ok(()),
            },
        )
        .await
    }

    /// The runner a token belongs to; also records that it was seen.
    pub async fn runner_by_token(&self, token_hash: String) -> Result<Runner> {
        self.call(move |conn| {
            let runner = conn
                .query_row(
                    &format!("SELECT {RUNNER_COLS} WHERE token_hash = ?1"),
                    [&token_hash],
                    runner_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            conn.execute(
                "UPDATE runners SET last_seen_at = ?1 WHERE id = ?2",
                params![now_millis(), runner.id],
            )?;
            Ok(runner)
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// Runs

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Queued,
    Running,
    Success,
    Failure,
    Cancelled,
    Error,
}

impl RunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Cancelled => "cancelled",
            Self::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "queued" => Self::Queued,
            "running" => Self::Running,
            "success" => Self::Success,
            "failure" => Self::Failure,
            "cancelled" => Self::Cancelled,
            "error" => Self::Error,
            _ => return None,
        })
    }

    pub fn is_finished(self) -> bool {
        !matches!(self, Self::Queued | Self::Running)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Run {
    #[serde(skip)]
    pub id: i64,
    #[serde(skip)]
    pub repo_id: i64,
    pub number: i64,
    pub commit_sha: String,
    pub branch: String,
    pub event: String,
    pub pr_number: Option<i64>,
    pub status: RunStatus,
    pub error: String,
    #[serde(skip)]
    pub config: String,
    pub triggered_by: Option<String>,
    pub runner: Option<String>,
    pub cancel_requested: bool,
    pub created_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    #[serde(skip)]
    pub payload: Option<String>,
    #[serde(skip)]
    pub parent_job_id: Option<i64>,
    #[serde(skip)]
    pub triggered_by_id: Option<i64>,
}

pub(super) const RUN_SELECT: &str = "SELECT r.id, r.repo_id, r.number, r.commit_sha, r.branch, r.event, r.pr_number, r.status,
        r.error, r.config, u.username, rn.name, r.cancel_requested, r.created_at, r.started_at, r.finished_at,
        r.payload, r.parent_job_id, r.triggered_by
   FROM pipeline_runs r
   LEFT JOIN users u ON u.id = r.triggered_by
   LEFT JOIN runners rn ON rn.id = r.runner_id";

pub(super) fn run_row(r: &Row) -> rusqlite::Result<Run> {
    Ok(Run {
        id: r.get(0)?,
        repo_id: r.get(1)?,
        number: r.get(2)?,
        commit_sha: r.get(3)?,
        branch: r.get(4)?,
        event: r.get(5)?,
        pr_number: r.get(6)?,
        status: RunStatus::parse(&r.get::<_, String>(7)?).unwrap_or(RunStatus::Error),
        error: r.get(8)?,
        config: r.get(9)?,
        triggered_by: r.get(10)?,
        runner: r.get(11)?,
        cancel_requested: r.get(12)?,
        created_at: r.get(13)?,
        started_at: r.get(14)?,
        finished_at: r.get(15)?,
        payload: r.get(16)?,
        parent_job_id: r.get(17)?,
        triggered_by_id: r.get(18)?,
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunStep {
    pub idx: i64,
    /// The job the step belongs to.
    pub job_id: i64,
    pub name: String,
    pub image: String,
    pub status: String,
    pub exit_code: Option<i64>,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
}

/// A job to add to a run.
pub struct NewJob {
    pub name: String,
    pub group: String,
    /// steps, approval or trigger.
    pub kind: &'static str,
    /// The job, as JSON.
    pub spec: String,
    /// The names and images of its steps.
    pub steps: Vec<(String, String)>,
}

pub struct NewRun {
    pub repo_id: i64,
    pub commit_sha: String,
    pub branch: String,
    pub event: &'static str,
    pub pr_number: Option<i64>,
    pub triggered_by: Option<i64>,
    /// Ok(config JSON and its jobs), or Err(why the pipeline is invalid), which creates the run
    /// already failed so the problem is visible.
    pub config: std::result::Result<(String, Vec<NewJob>), String>,
    /// The body an inbound trigger was called with.
    pub payload: Option<String>,
    /// The trigger job of another run that started this one.
    pub parent_job_id: Option<i64>,
}

/// Inserts jobs and their steps after the run's existing ones.
fn insert_jobs(tx: &rusqlite::Transaction, run_id: i64, jobs: &[NewJob], now: i64) -> Result<()> {
    let (mut job_idx, mut step_idx): (i64, i64) = tx.query_row(
        "SELECT COALESCE((SELECT MAX(idx) + 1 FROM run_jobs WHERE run_id = ?1), 0),
                COALESCE((SELECT MAX(idx) + 1 FROM run_steps WHERE run_id = ?1), 0)",
        [run_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    for job in jobs {
        tx.execute(
            "INSERT INTO run_jobs (run_id, idx, name, grp, kind, spec, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                run_id, job_idx, job.name, job.group, job.kind, job.spec, now
            ],
        )
        .map_err(super::conflict)?;
        let job_id = tx.last_insert_rowid();
        job_idx += 1;
        for (name, image) in &job.steps {
            tx.execute(
                "INSERT INTO run_steps (run_id, idx, name, image, job_id) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![run_id, step_idx, name, image, job_id],
            )?;
            step_idx += 1;
        }
    }
    Ok(())
}

impl Store {
    /// Creates a run with its jobs, all pending. Automatic push and pull request runs are
    /// skipped, returning None, when the same commit already has a run on the same branch: a
    /// push and a pull request opening at once must not both run. The check and insert share
    /// one transaction, so they cannot race.
    pub async fn create_run(&self, new: NewRun) -> Result<Option<Run>> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            if matches!(new.event, "push" | "pull_request") {
                let exists: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM pipeline_runs WHERE repo_id = ?1 AND commit_sha = ?2 AND branch = ?3)",
                    params![new.repo_id, new.commit_sha, new.branch],
                    |r| r.get(0),
                )?;
                if exists {
                    return Ok(None);
                }
            }
            let number: i64 = tx.query_row(
                "SELECT COALESCE(MAX(number), 0) + 1 FROM pipeline_runs WHERE repo_id = ?1",
                [new.repo_id],
                |r| r.get(0),
            )?;
            let now = now_millis();
            let (status, config, error, jobs, finished) = match new.config {
                Ok((config, jobs)) => (RunStatus::Queued, config, String::new(), jobs, None),
                Err(e) => (RunStatus::Error, "{}".to_string(), e, vec![], Some(now)),
            };
            tx.execute(
                "INSERT INTO pipeline_runs
                    (repo_id, number, commit_sha, branch, event, pr_number, status, config, error, triggered_by,
                     created_at, finished_at, payload, parent_job_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    new.repo_id,
                    number,
                    new.commit_sha,
                    new.branch,
                    new.event,
                    new.pr_number,
                    status.as_str(),
                    config,
                    error,
                    new.triggered_by,
                    now,
                    finished,
                    new.payload,
                    new.parent_job_id
                ],
            )?;
            let id = tx.last_insert_rowid();
            insert_jobs(&tx, id, &jobs, now)?;
            let run = tx.query_row(&format!("{RUN_SELECT} WHERE r.id = ?1"), [id], run_row)?;
            tx.commit()?;
            Ok(Some(run))
        })
        .await
    }

    /// Adds jobs to an unfinished run (a generated pipeline). Conflict if a name is taken.
    pub async fn add_jobs(&self, run_id: i64, jobs: Vec<NewJob>) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let n = tx.execute(
                "UPDATE pipeline_runs SET id = id WHERE id = ?1 AND status IN ('queued', 'running')",
                [run_id],
            )?;
            if n == 0 {
                return Err(StoreError::Conflict);
            }
            insert_jobs(&tx, run_id, &jobs, now_millis())?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn list_runs(&self, repo_id: i64, limit: i64) -> Result<Vec<Run>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{RUN_SELECT} WHERE r.repo_id = ?1 ORDER BY r.number DESC LIMIT ?2"
            ))?;
            let rows = stmt.query_map(params![repo_id, limit], run_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Runs for one commit, newest first: a pull request's checks.
    pub async fn runs_for_commit(&self, repo_id: i64, sha: String) -> Result<Vec<Run>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{RUN_SELECT} WHERE r.repo_id = ?1 AND r.commit_sha = ?2 ORDER BY r.number DESC"
            ))?;
            let rows = stmt.query_map(params![repo_id, sha], run_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn run(&self, repo_id: i64, number: i64) -> Result<Run> {
        self.call(move |conn| {
            conn.query_row(
                &format!("{RUN_SELECT} WHERE r.repo_id = ?1 AND r.number = ?2"),
                params![repo_id, number],
                run_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn run_steps(&self, run_id: i64) -> Result<Vec<RunStep>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT idx, job_id, name, image, status, exit_code, started_at, finished_at FROM run_steps
                  WHERE run_id = ?1 ORDER BY idx",
            )?;
            let rows = stmt.query_map([run_id], |r| {
                Ok(RunStep {
                    idx: r.get(0)?,
                    job_id: r.get(1)?,
                    name: r.get(2)?,
                    image: r.get(3)?,
                    status: r.get(4)?,
                    exit_code: r.get(5)?,
                    started_at: r.get(6)?,
                    finished_at: r.get(7)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Marks a queued run as running once any of its jobs has started.
    pub async fn mark_run_started(&self, run_id: i64) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE pipeline_runs SET status = 'running', started_at = COALESCE(started_at, ?1)
                  WHERE id = ?2 AND status = 'queued'",
                params![now_millis(), run_id],
            )?;
            Ok(())
        })
        .await
    }

    /// Ends an unfinished run. Conflict if it has already finished.
    pub async fn finish_run(&self, run_id: i64, status: RunStatus, error: String) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let n = tx.execute(
                "UPDATE pipeline_runs SET status = ?1, error = ?2, finished_at = ?3,
                        started_at = COALESCE(started_at, ?3)
                  WHERE id = ?4 AND status IN ('queued', 'running')",
                params![status.as_str(), error, now, run_id],
            )?;
            if n == 0 {
                return Err(StoreError::Conflict);
            }
            // Anything left unfinished ends with the run.
            tx.execute(
                "UPDATE run_jobs SET status = 'cancelled', finished_at = ?1, job_token_hash = NULL,
                        registry_token_hash = NULL
                  WHERE run_id = ?2 AND status NOT IN ('success', 'failure', 'cancelled', 'skipped', 'error')",
                params![now, run_id],
            )?;
            tx.execute(
                "UPDATE run_steps SET status = 'cancelled', finished_at = ?1
                  WHERE run_id = ?2 AND status IN ('pending', 'running')",
                params![now, run_id],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// Cancels a run: jobs not yet running end at once; running ones are asked to stop through
    /// their runner's heartbeat. Conflict if the run has finished.
    pub async fn cancel_run(&self, run_id: i64) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let n = tx.execute(
                "UPDATE pipeline_runs SET cancel_requested = 1 WHERE id = ?1 AND status IN ('queued', 'running')",
                [run_id],
            )?;
            if n == 0 {
                let exists: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM pipeline_runs WHERE id = ?1)",
                    [run_id],
                    |r| r.get(0),
                )?;
                return Err(if exists { StoreError::Conflict } else { StoreError::NotFound });
            }
            tx.execute(
                "UPDATE run_steps SET status = 'cancelled', finished_at = ?1
                  WHERE job_id IN (SELECT id FROM run_jobs WHERE run_id = ?2 AND status IN ('pending', 'queued', 'waiting'))
                    AND status = 'pending'",
                params![now, run_id],
            )?;
            tx.execute(
                "UPDATE run_jobs SET status = 'cancelled', finished_at = ?1
                  WHERE run_id = ?2 AND status IN ('pending', 'queued', 'waiting')",
                params![now, run_id],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// Starts again every job of a finished run that did not succeed (and those skipped because
    /// of them). Conflict if the run is still going or everything succeeded.
    pub async fn rerun_unsuccessful(&self, run_id: i64, by: i64, debug: bool) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let n = tx.execute(
                "UPDATE pipeline_runs
                    SET status = 'running', error = '', finished_at = NULL, cancel_requested = 0,
                        triggered_by = COALESCE(triggered_by, ?2)
                  WHERE id = ?1 AND status IN ('failure', 'cancelled', 'error')
                    AND EXISTS (SELECT 1 FROM run_jobs WHERE run_id = ?1 AND status != 'success')",
                params![run_id, by],
            )?;
            if n == 0 {
                return Err(StoreError::Conflict);
            }
            tx.execute(
                "UPDATE run_steps SET status = 'pending', exit_code = NULL, started_at = NULL, finished_at = NULL
                  WHERE job_id IN (SELECT id FROM run_jobs WHERE run_id = ?1 AND status != 'success')",
                [run_id],
            )?;
            tx.execute(
                "UPDATE run_jobs
                    SET attempt = attempt + (started_at IS NOT NULL), status = 'pending', error = '',
                        runner_id = NULL, queued_at = NULL, started_at = NULL, finished_at = NULL,
                        child_run_id = NULL, job_token_hash = NULL, registry_token_hash = NULL,
                        debug = ?2
                  WHERE run_id = ?1 AND status != 'success'",
                params![run_id, debug],
            )?;
            tx.execute(
                "DELETE FROM job_approvals WHERE job_id IN (SELECT id FROM run_jobs WHERE run_id = ?1 AND status = 'pending')",
                [run_id],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// Jobs

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Pending,
    Queued,
    Running,
    Waiting,
    Success,
    Failure,
    Cancelled,
    Skipped,
    Error,
}

impl JobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Waiting => "waiting",
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Cancelled => "cancelled",
            Self::Skipped => "skipped",
            Self::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "pending" => Self::Pending,
            "queued" => Self::Queued,
            "running" => Self::Running,
            "waiting" => Self::Waiting,
            "success" => Self::Success,
            "failure" => Self::Failure,
            "cancelled" => Self::Cancelled,
            "skipped" => Self::Skipped,
            "error" => Self::Error,
            _ => return None,
        })
    }

    pub fn is_finished(self) -> bool {
        matches!(
            self,
            Self::Success | Self::Failure | Self::Cancelled | Self::Skipped | Self::Error
        )
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunJob {
    pub id: i64,
    #[serde(skip)]
    pub run_id: i64,
    pub idx: i64,
    pub name: String,
    pub group: String,
    pub kind: String,
    #[serde(skip)]
    pub spec: String,
    pub status: JobStatus,
    pub error: String,
    pub attempt: i64,
    pub runner: Option<String>,
    #[serde(skip)]
    pub child_run_id: Option<i64>,
    pub created_at: i64,
    pub queued_at: Option<i64>,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
    pub debug: bool,
}

const JOB_SELECT: &str =
    "SELECT j.id, j.run_id, j.idx, j.name, j.grp, j.kind, j.spec, j.status, j.error,
        j.attempt, rn.name, j.child_run_id, j.created_at, j.queued_at, j.started_at, j.finished_at,
        j.debug
   FROM run_jobs j LEFT JOIN runners rn ON rn.id = j.runner_id";

fn job_row(r: &Row) -> rusqlite::Result<RunJob> {
    Ok(RunJob {
        id: r.get(0)?,
        run_id: r.get(1)?,
        idx: r.get(2)?,
        name: r.get(3)?,
        group: r.get(4)?,
        kind: r.get(5)?,
        spec: r.get(6)?,
        status: JobStatus::parse(&r.get::<_, String>(7)?).unwrap_or(JobStatus::Error),
        error: r.get(8)?,
        attempt: r.get(9)?,
        runner: r.get(10)?,
        child_run_id: r.get(11)?,
        created_at: r.get(12)?,
        queued_at: r.get(13)?,
        started_at: r.get(14)?,
        finished_at: r.get(15)?,
        debug: r.get(16)?,
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobApproval {
    pub username: String,
    pub approved: bool,
    pub comment: String,
    pub created_at: i64,
}

impl Store {
    pub async fn run_jobs(&self, run_id: i64) -> Result<Vec<RunJob>> {
        self.call(move |conn| {
            let mut stmt =
                conn.prepare(&format!("{JOB_SELECT} WHERE j.run_id = ?1 ORDER BY j.idx"))?;
            let rows = stmt.query_map([run_id], job_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn run_job(&self, job_id: i64) -> Result<RunJob> {
        self.call(move |conn| {
            conn.query_row(&format!("{JOB_SELECT} WHERE j.id = ?1"), [job_id], job_row)
                .optional()?
                .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Moves a job from one of `from` to `to`, with `error`. Returns whether it moved.
    pub async fn move_job(
        &self,
        job_id: i64,
        from: &'static [JobStatus],
        to: JobStatus,
        error: String,
    ) -> Result<bool> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let current: Option<String> = tx
                .query_row("SELECT status FROM run_jobs WHERE id = ?1", [job_id], |r| r.get(0))
                .optional()?;
            let Some(current) = current.and_then(|s| JobStatus::parse(&s)) else {
                return Err(StoreError::NotFound);
            };
            if !from.contains(&current) {
                return Ok(false);
            }
            let (queued, finished) = (
                (to == JobStatus::Queued).then_some(now),
                to.is_finished().then_some(now),
            );
            tx.execute(
                "UPDATE run_jobs SET status = ?1, error = ?2, queued_at = COALESCE(?3, queued_at),
                        finished_at = ?4,
                        started_at = CASE WHEN ?5 THEN COALESCE(started_at, ?6) ELSE started_at END,
                        job_token_hash = CASE WHEN ?4 IS NULL THEN job_token_hash END,
                        registry_token_hash = CASE WHEN ?4 IS NULL THEN registry_token_hash END
                  WHERE id = ?7",
                params![
                    to.as_str(),
                    error,
                    queued,
                    finished,
                    matches!(to, JobStatus::Waiting | JobStatus::Running) || (finished.is_some() && to != JobStatus::Skipped && to != JobStatus::Cancelled),
                    now,
                    job_id
                ],
            )?;
            if to.is_finished() {
                let leftover = if to == JobStatus::Cancelled { "cancelled" } else { "skipped" };
                tx.execute(
                    "UPDATE run_steps SET status = CASE status WHEN 'running' THEN 'cancelled' ELSE ?1 END,
                            finished_at = ?2
                      WHERE job_id = ?3 AND status IN ('pending', 'running')",
                    params![leftover, now, job_id],
                )?;
            }
            tx.commit()?;
            Ok(true)
        })
        .await
    }

    /// Puts a failed job back in the queue for another attempt.
    pub async fn retry_job(&self, job_id: i64) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE run_steps SET status = 'pending', exit_code = NULL, started_at = NULL, finished_at = NULL
                  WHERE job_id = ?1",
                [job_id],
            )?;
            tx.execute(
                "UPDATE run_jobs SET status = 'queued', attempt = attempt + 1, error = '', runner_id = NULL,
                        queued_at = ?1, started_at = NULL, finished_at = NULL, job_token_hash = NULL,
                        registry_token_hash = NULL
                  WHERE id = ?2",
                params![now_millis(), job_id],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn set_child_run(&self, job_id: i64, child_run_id: i64) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE run_jobs SET child_run_id = ?1 WHERE id = ?2",
                params![child_run_id, job_id],
            )?;
            Ok(())
        })
        .await
    }

    /// Hands the longest-queued job to a runner. Atomic, so two runners never get the same job.
    /// Gives the runner the oldest queued job whose labels it has. `fits(spec)` says whether a
    /// job (by its stored spec) can run on this runner.
    pub async fn claim_job(
        &self,
        runner_id: i64,
        job_token_hash: String,
        fits: impl Fn(&str) -> bool + Send + 'static,
    ) -> Result<Option<(Run, RunJob)>> {
        self.claim_job_with_limit(runner_id, job_token_hash, 0, move |spec, _| fits(spec))
            .await
    }

    /// Claims the oldest queued job `fits` accepts, given its spec and its project's id.
    pub async fn claim_job_with_limit(
        &self,
        runner_id: i64,
        job_token_hash: String,
        default_max_concurrent_runs: i64,
        fits: impl Fn(&str, i64) -> bool + Send + 'static,
    ) -> Result<Option<(Run, RunJob)>> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let candidate: Option<i64> = {
                let mut stmt = tx.prepare(
                    "SELECT j.id, j.spec, rp.project_id
                       FROM run_jobs j
                       JOIN pipeline_runs r ON r.id = j.run_id
                       JOIN repos rp ON rp.id = r.repo_id
                       LEFT JOIN project_quotas pq ON pq.project_id = rp.project_id
                      WHERE j.status = 'queued' AND r.cancel_requested = 0
                        AND (
                            r.status = 'running'
                            OR COALESCE(NULLIF(pq.max_concurrent_runs, 0), ?1) <= 0
                            OR (
                                SELECT COUNT(*) FROM pipeline_runs r2
                                JOIN repos rp2 ON rp2.id = r2.repo_id
                                WHERE rp2.project_id = rp.project_id AND r2.status = 'running'
                            ) < COALESCE(NULLIF(pq.max_concurrent_runs, 0), ?1)
                        )
                      ORDER BY j.queued_at, j.id LIMIT 500",
                )?;
                let mut rows = stmt.query([default_max_concurrent_runs])?;
                let mut found = None;
                while let Some(row) = rows.next()? {
                    if fits(&row.get::<_, String>(1)?, row.get(2)?) {
                        found = Some(row.get(0)?);
                        break;
                    }
                }
                found
            };
            let Some(candidate) = candidate else { return Ok(None) };
            let id: Option<i64> = tx
                .query_row(
                    "UPDATE run_jobs
                        SET status = 'running', runner_id = ?1, job_token_hash = ?2, started_at = ?3, heartbeat_at = ?3
                      WHERE id = ?4 AND status = 'queued'
                      RETURNING id",
                    params![runner_id, job_token_hash, now, candidate],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(id) = id else { return Ok(None) };
            let job = tx.query_row(&format!("{JOB_SELECT} WHERE j.id = ?1"), [id], job_row)?;
            tx.execute(
                "UPDATE pipeline_runs SET status = 'running', started_at = COALESCE(started_at, ?1),
                        runner_id = COALESCE(runner_id, ?2)
                  WHERE id = ?3 AND status IN ('queued', 'running')",
                params![now, runner_id, job.run_id],
            )?;
            let run = tx.query_row(&format!("{RUN_SELECT} WHERE r.id = ?1"), [job.run_id], run_row)?;
            tx.commit()?;
            Ok(Some((run, job)))
        })
        .await
    }

    /// The running job a job token belongs to, and its run. Tokens stop working when the job ends.
    pub async fn job_by_token(&self, token_hash: String) -> Result<(Run, RunJob)> {
        self.call(move |conn| {
            let job = conn
                .query_row(
                    &format!("{JOB_SELECT} WHERE j.job_token_hash = ?1 AND j.status = 'running'"),
                    [token_hash],
                    job_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            let run = conn.query_row(
                &format!("{RUN_SELECT} WHERE r.id = ?1"),
                [job.run_id],
                run_row,
            )?;
            Ok((run, job))
        })
        .await
    }

    /// Records that the runner is alive; returns whether the run was cancelled.
    pub async fn heartbeat(&self, job_id: i64) -> Result<bool> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE run_jobs SET heartbeat_at = ?1 WHERE id = ?2",
                params![now_millis(), job_id],
            )?;
            Ok(conn.query_row(
                "SELECT r.cancel_requested FROM run_jobs j JOIN pipeline_runs r ON r.id = j.run_id WHERE j.id = ?1",
                [job_id],
                |r| r.get(0),
            )?)
        })
        .await
    }

    /// The run-wide index of a job's `local`-th step.
    pub async fn step_index(&self, job_id: i64, local: i64) -> Result<i64> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT idx FROM run_steps WHERE job_id = ?1 ORDER BY idx LIMIT 1 OFFSET ?2",
                params![job_id, local],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn start_step(&self, run_id: i64, idx: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "UPDATE run_steps SET status = 'running', started_at = ?1 WHERE run_id = ?2 AND idx = ?3 AND status = 'pending'",
                params![now_millis(), run_id, idx],
            )?;
            if n == 0 { Err(StoreError::Conflict) } else { Ok(()) }
        })
        .await
    }

    pub async fn finish_step(
        &self,
        run_id: i64,
        idx: i64,
        status: &'static str,
        exit_code: Option<i64>,
    ) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "UPDATE run_steps SET status = ?1, exit_code = ?2, finished_at = ?3
                  WHERE run_id = ?4 AND idx = ?5 AND status IN ('pending', 'running')",
                params![status, exit_code, now_millis(), run_id, idx],
            )?;
            if n == 0 {
                Err(StoreError::Conflict)
            } else {
                Ok(())
            }
        })
        .await
    }

    /// Fails running jobs whose runner has not been heard from since `cutoff`. Returns their
    /// job ids.
    pub async fn expire_stale_jobs(&self, cutoff: i64) -> Result<Vec<i64>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id FROM run_jobs WHERE status = 'running' AND heartbeat_at < ?1",
            )?;
            let ids: Vec<i64> = stmt
                .query_map([cutoff], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            Ok(ids)
        })
        .await
    }

    pub async fn add_approval(
        &self,
        job_id: i64,
        user_id: i64,
        approved: bool,
        comment: String,
    ) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO job_approvals (job_id, user_id, approved, comment, created_at) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (job_id, user_id) DO UPDATE SET approved = excluded.approved,
                    comment = excluded.comment, created_at = excluded.created_at",
                params![job_id, user_id, approved, comment, now_millis()],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn approvals(&self, job_id: i64) -> Result<Vec<JobApproval>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT u.username, a.approved, a.comment, a.created_at FROM job_approvals a
                   JOIN users u ON u.id = a.user_id WHERE a.job_id = ?1 ORDER BY a.created_at",
            )?;
            let rows = stmt.query_map([job_id], |r| {
                Ok(JobApproval {
                    username: r.get(0)?,
                    approved: r.get(1)?,
                    comment: r.get(2)?,
                    created_at: r.get(3)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// Schedules

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PipelineSchedule {
    pub id: i64,
    #[serde(skip)]
    pub repo_id: i64,
    pub name: String,
    pub cron: String,
    pub branch: String,
    pub active: bool,
    pub next_run_at: Option<i64>,
    pub last_run_at: Option<i64>,
    /// The number of the last run it started.
    pub last_run: Option<i64>,
    pub last_error: Option<String>,
    pub created_by: Option<String>,
    pub created_at: i64,
}

const SCHEDULE_SELECT: &str =
    "SELECT s.id, s.repo_id, s.name, s.cron, s.branch, s.active, s.next_run_at,
        s.last_run_at, r.number, s.last_error, u.username, s.created_at
   FROM pipeline_schedules s
   LEFT JOIN pipeline_runs r ON r.id = s.last_run_id
   LEFT JOIN users u ON u.id = s.created_by";

fn schedule_row(r: &Row) -> rusqlite::Result<PipelineSchedule> {
    Ok(PipelineSchedule {
        id: r.get(0)?,
        repo_id: r.get(1)?,
        name: r.get(2)?,
        cron: r.get(3)?,
        branch: r.get(4)?,
        active: r.get(5)?,
        next_run_at: r.get(6)?,
        last_run_at: r.get(7)?,
        last_run: r.get(8)?,
        last_error: r.get(9)?,
        created_by: r.get(10)?,
        created_at: r.get(11)?,
    })
}

pub struct ScheduleFields {
    pub name: String,
    pub cron: String,
    pub branch: String,
    pub active: bool,
    pub next_run_at: Option<i64>,
}

impl Store {
    pub async fn create_schedule(
        &self,
        repo_id: i64,
        f: ScheduleFields,
        by: i64,
    ) -> Result<PipelineSchedule> {
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO pipeline_schedules (repo_id, name, cron, branch, active, next_run_at, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![repo_id, f.name, f.cron, f.branch, f.active, f.next_run_at, by, now_millis()],
            )
            .map_err(super::conflict)?;
            let id = conn.last_insert_rowid();
            Ok(conn.query_row(&format!("{SCHEDULE_SELECT} WHERE s.id = ?1"), [id], schedule_row)?)
        })
        .await
    }

    pub async fn update_schedule(
        &self,
        repo_id: i64,
        id: i64,
        f: ScheduleFields,
    ) -> Result<PipelineSchedule> {
        self.call(move |conn| {
            let n = conn
                .execute(
                    "UPDATE pipeline_schedules SET name = ?1, cron = ?2, branch = ?3, active = ?4, next_run_at = ?5
                      WHERE id = ?6 AND repo_id = ?7",
                    params![f.name, f.cron, f.branch, f.active, f.next_run_at, id, repo_id],
                )
                .map_err(super::conflict)?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(conn.query_row(&format!("{SCHEDULE_SELECT} WHERE s.id = ?1"), [id], schedule_row)?)
        })
        .await
    }

    pub async fn schedules(&self, repo_id: i64) -> Result<Vec<PipelineSchedule>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{SCHEDULE_SELECT} WHERE s.repo_id = ?1 ORDER BY s.name"
            ))?;
            let rows = stmt.query_map([repo_id], schedule_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn schedule(&self, repo_id: i64, id: i64) -> Result<PipelineSchedule> {
        self.call(move |conn| {
            conn.query_row(
                &format!("{SCHEDULE_SELECT} WHERE s.id = ?1 AND s.repo_id = ?2"),
                params![id, repo_id],
                schedule_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn delete_schedule(&self, repo_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            match conn.execute(
                "DELETE FROM pipeline_schedules WHERE id = ?1 AND repo_id = ?2",
                params![id, repo_id],
            )? {
                0 => Err(StoreError::NotFound),
                _ => Ok(()),
            }
        })
        .await
    }

    /// Active schedules whose time has come.
    pub async fn due_schedules(&self, now: i64) -> Result<Vec<PipelineSchedule>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{SCHEDULE_SELECT} WHERE s.active = 1 AND s.next_run_at <= ?1 ORDER BY s.next_run_at LIMIT 100"
            ))?;
            let rows = stmt.query_map([now], schedule_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Records a schedule's run (or why it did not run) and when it runs next.
    pub async fn record_schedule_run(
        &self,
        id: i64,
        run_id: Option<i64>,
        error: Option<String>,
        next_run_at: Option<i64>,
    ) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE pipeline_schedules SET last_run_at = ?1, last_run_id = COALESCE(?2, last_run_id),
                        last_error = ?3, next_run_at = ?4
                  WHERE id = ?5",
                params![now_millis(), run_id, error, next_run_at, id],
            )?;
            Ok(())
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// Secrets

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretMeta {
    pub name: String,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Store {
    pub async fn set_secret(
        &self,
        project_id: i64,
        name: String,
        ciphertext: Vec<u8>,
    ) -> Result<()> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO secrets (project_id, name, ciphertext, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?4)
                 ON CONFLICT (project_id, name) DO UPDATE SET ciphertext = excluded.ciphertext, updated_at = excluded.updated_at",
                params![project_id, name, ciphertext, now],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn list_secrets(&self, project_id: i64) -> Result<Vec<SecretMeta>> {
        self.call(move |conn| {
            let mut stmt =
                conn.prepare("SELECT name, created_at, updated_at FROM secrets WHERE project_id = ?1 ORDER BY name")?;
            let rows = stmt.query_map([project_id], |r| {
                Ok(SecretMeta { name: r.get(0)?, created_at: r.get(1)?, updated_at: r.get(2)? })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn delete_secret(&self, project_id: i64, name: String) -> Result<()> {
        self.call(move |conn| {
            match conn.execute(
                "DELETE FROM secrets WHERE project_id = ?1 AND name = ?2",
                params![project_id, name],
            )? {
                0 => Err(StoreError::NotFound),
                _ => Ok(()),
            }
        })
        .await
    }

    /// The encrypted values of the named secrets that exist.
    pub async fn secret_values(
        &self,
        project_id: i64,
        names: Vec<String>,
    ) -> Result<Vec<(String, Vec<u8>)>> {
        self.call(move |conn| {
            let mut out = Vec::new();
            let mut stmt =
                conn.prepare("SELECT ciphertext FROM secrets WHERE project_id = ?1 AND name = ?2")?;
            for name in names {
                if let Some(ct) = stmt
                    .query_row(params![project_id, name], |r| r.get(0))
                    .optional()?
                {
                    out.push((name, ct));
                }
            }
            Ok(out)
        })
        .await
    }

    /// "project/repo" for a repository.
    pub async fn repo_label(&self, repo_id: i64) -> Result<String> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT p.slug || '/' || r.slug FROM repos r JOIN projects p ON p.id = r.project_id WHERE r.id = ?1",
                [repo_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// The project a repository belongs to.
    pub async fn repo_project_id(&self, repo_id: i64) -> Result<i64> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT project_id FROM repos WHERE id = ?1",
                [repo_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup() -> (tempfile::TempDir, Store, i64, i64) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("t.db")).unwrap();
        let u = s
            .create_user("alice".into(), "a@example.com".into(), "h".into())
            .await
            .unwrap();
        let p = s
            .create_project("p".into(), "P".into(), "".into(), false, u.id)
            .await
            .unwrap();
        let r = s
            .create_repo(p.id, "r".into(), "".into(), "main".into())
            .await
            .unwrap();
        (dir, s, u.id, r.id)
    }

    fn job(name: &str, steps: &[&str]) -> NewJob {
        NewJob {
            name: name.into(),
            group: name.into(),
            kind: "steps",
            spec: "{}".into(),
            steps: steps
                .iter()
                .map(|s| (s.to_string(), "alpine".to_string()))
                .collect(),
        }
    }

    fn new_run(repo_id: i64, ok: bool) -> NewRun {
        NewRun {
            repo_id,
            commit_sha: "abc".into(),
            branch: "main".into(),
            event: "push",
            pr_number: None,
            triggered_by: None,
            config: if ok {
                Ok((
                    "{}".into(),
                    vec![job("a", &["build", "test"]), job("b", &["lint"])],
                ))
            } else {
                Err("bad yaml".into())
            },
            payload: None,
            parent_job_id: None,
        }
    }

    fn manual(repo_id: i64) -> NewRun {
        NewRun {
            event: "manual",
            ..new_run(repo_id, true)
        }
    }

    #[tokio::test]
    async fn automatic_runs_are_not_duplicated() {
        let (_d, s, _user, repo) = setup().await;
        assert!(s.create_run(new_run(repo, true)).await.unwrap().is_some());
        assert!(
            s.create_run(new_run(repo, true)).await.unwrap().is_none(),
            "same commit and branch"
        );
        let other_branch = NewRun {
            branch: "release".into(),
            ..new_run(repo, true)
        };
        assert!(s.create_run(other_branch).await.unwrap().is_some());
        assert!(
            s.create_run(manual(repo)).await.unwrap().is_some(),
            "manual runs always run"
        );
    }

    const PENDING: &[JobStatus] = &[JobStatus::Pending];
    const RUNNING: &[JobStatus] = &[JobStatus::Running];

    #[tokio::test]
    async fn job_lifecycle() {
        let (_d, s, user, repo) = setup().await;
        let runner = s
            .create_runner("r1".into(), "rh".into(), user)
            .await
            .unwrap();
        let bad = s.create_run(new_run(repo, false)).await.unwrap().unwrap();
        assert_eq!((bad.number, bad.status), (1, RunStatus::Error));
        assert!(s.run_jobs(bad.id).await.unwrap().is_empty());
        let run = s.create_run(manual(repo)).await.unwrap().unwrap();
        assert_eq!((run.number, run.status), (2, RunStatus::Queued));
        let jobs = s.run_jobs(run.id).await.unwrap();
        assert_eq!(jobs.len(), 2);
        let steps = s.run_steps(run.id).await.unwrap();
        assert_eq!(
            steps.iter().map(|s| (s.idx, s.job_id)).collect::<Vec<_>>(),
            [(0, jobs[0].id), (1, jobs[0].id), (2, jobs[1].id)]
        );

        // Pending jobs are not claimed; queued ones are, oldest first, and in parallel.
        assert!(
            s.claim_job(runner.id, "x".into(), |_| true)
                .await
                .unwrap()
                .is_none()
        );
        for j in &jobs {
            assert!(
                s.move_job(j.id, PENDING, JobStatus::Queued, String::new())
                    .await
                    .unwrap()
            );
        }
        assert!(
            !s.move_job(jobs[0].id, PENDING, JobStatus::Queued, String::new())
                .await
                .unwrap()
        );
        let (r, a) = s
            .claim_job(runner.id, "ja".into(), |_| true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (r.id, r.status, a.id),
            (run.id, RunStatus::Running, jobs[0].id)
        );
        assert_eq!(a.runner.as_deref(), Some("r1"));
        let (_, b) = s
            .claim_job(runner.id, "jb".into(), |_| true)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(b.id, jobs[1].id);
        assert!(
            s.claim_job(runner.id, "jc".into(), |_| true)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(s.job_by_token("ja".into()).await.unwrap().1.id, a.id);

        // Local step numbers map to run-wide ones.
        assert_eq!(s.step_index(b.id, 0).await.unwrap(), 2);
        assert!(matches!(
            s.step_index(b.id, 1).await,
            Err(StoreError::NotFound)
        ));
        s.start_step(run.id, 0).await.unwrap();
        assert!(matches!(
            s.start_step(run.id, 0).await,
            Err(StoreError::Conflict)
        ));
        s.finish_step(run.id, 0, "failure", Some(2)).await.unwrap();
        s.move_job(a.id, RUNNING, JobStatus::Failure, "boom".into())
            .await
            .unwrap();
        let steps = s.run_steps(run.id).await.unwrap();
        assert_eq!(
            (steps[0].status.as_str(), steps[0].exit_code),
            ("failure", Some(2))
        );
        assert_eq!(steps[1].status, "skipped");
        assert!(
            matches!(s.job_by_token("ja".into()).await, Err(StoreError::NotFound)),
            "token retired"
        );

        // A retry queues the job again with fresh steps.
        s.retry_job(a.id).await.unwrap();
        let again = s.run_job(a.id).await.unwrap();
        assert_eq!((again.status, again.attempt), (JobStatus::Queued, 2));
        assert!(
            s.run_steps(run.id).await.unwrap()[..2]
                .iter()
                .all(|s| s.status == "pending")
        );
        let (_, a2) = s
            .claim_job(runner.id, "ja2".into(), |_| true)
            .await
            .unwrap()
            .unwrap();
        s.move_job(a2.id, RUNNING, JobStatus::Success, String::new())
            .await
            .unwrap();
        s.move_job(b.id, RUNNING, JobStatus::Failure, String::new())
            .await
            .unwrap();
        s.finish_run(run.id, RunStatus::Failure, String::new())
            .await
            .unwrap();
        assert!(matches!(
            s.finish_run(run.id, RunStatus::Success, String::new())
                .await,
            Err(StoreError::Conflict)
        ));

        // Rerunning a finished run starts again what did not succeed.
        s.rerun_unsuccessful(run.id, user, false).await.unwrap();
        let jobs = s.run_jobs(run.id).await.unwrap();
        assert_eq!(
            jobs.iter()
                .map(|j| (j.status, j.attempt))
                .collect::<Vec<_>>(),
            [(JobStatus::Success, 2), (JobStatus::Pending, 2)]
        );
        assert_eq!(
            s.run_by_id(run.id).await.unwrap().status,
            RunStatus::Running
        );
        assert!(matches!(
            s.rerun_unsuccessful(run.id, user, false).await,
            Err(StoreError::Conflict)
        ));
    }

    #[tokio::test]
    async fn cancel_and_expire() {
        let (_d, s, user, repo) = setup().await;
        let runner = s
            .create_runner("r1".into(), "rh".into(), user)
            .await
            .unwrap();
        let run = s.create_run(manual(repo)).await.unwrap().unwrap();
        let jobs = s.run_jobs(run.id).await.unwrap();
        s.move_job(jobs[0].id, PENDING, JobStatus::Queued, String::new())
            .await
            .unwrap();
        let (_, a) = s
            .claim_job(runner.id, "j".into(), |_| true)
            .await
            .unwrap()
            .unwrap();
        assert!(!s.heartbeat(a.id).await.unwrap());
        s.cancel_run(run.id).await.unwrap();
        assert!(s.heartbeat(a.id).await.unwrap(), "runner is told to stop");
        let jobs = s.run_jobs(run.id).await.unwrap();
        assert_eq!(
            jobs.iter().map(|j| j.status).collect::<Vec<_>>(),
            [JobStatus::Running, JobStatus::Cancelled],
            "jobs not yet running are cancelled at once"
        );
        assert_eq!(
            s.expire_stale_jobs(now_millis() + 1000).await.unwrap(),
            [a.id]
        );

        let other = s.create_run(manual(repo)).await.unwrap().unwrap();
        let j = s.run_jobs(other.id).await.unwrap()[0].id;
        s.move_job(j, PENDING, JobStatus::Queued, String::new())
            .await
            .unwrap();
        s.cancel_run(other.id).await.unwrap();
        assert!(
            s.claim_job(runner.id, "k".into(), |_| true)
                .await
                .unwrap()
                .is_none(),
            "cancelled runs are not claimed"
        );
    }

    #[tokio::test]
    async fn schedules() {
        let (_d, s, user, repo) = setup().await;
        let f = |name: &str, next: Option<i64>| ScheduleFields {
            name: name.into(),
            cron: "* * * * *".into(),
            branch: "main".into(),
            active: next.is_some(),
            next_run_at: next,
        };
        let a = s
            .create_schedule(repo, f("nightly", Some(100)), user)
            .await
            .unwrap();
        assert!(matches!(
            s.create_schedule(repo, f("nightly", None), user).await,
            Err(StoreError::Conflict)
        ));
        s.create_schedule(repo, f("off", None), user).await.unwrap();
        s.create_schedule(repo, f("later", Some(10_000)), user)
            .await
            .unwrap();
        let due = s.due_schedules(500).await.unwrap();
        assert_eq!(due.iter().map(|d| d.id).collect::<Vec<_>>(), [a.id]);
        s.record_schedule_run(a.id, None, Some("no branch".into()), Some(20_000))
            .await
            .unwrap();
        assert!(s.due_schedules(500).await.unwrap().is_empty());
        let a = s.schedule(repo, a.id).await.unwrap();
        assert_eq!(a.last_error.as_deref(), Some("no branch"));
        assert_eq!(s.schedules(repo).await.unwrap().len(), 3);
        s.delete_schedule(repo, a.id).await.unwrap();
    }

    #[tokio::test]
    async fn secrets_crud() {
        let (_d, s, _user, repo) = setup().await;
        let project = s.repo_project_id(repo).await.unwrap();
        s.set_secret(project, "A".into(), vec![1]).await.unwrap();
        s.set_secret(project, "A".into(), vec![2]).await.unwrap();
        s.set_secret(project, "B".into(), vec![3]).await.unwrap();
        assert_eq!(s.list_secrets(project).await.unwrap().len(), 2);
        let vals = s
            .secret_values(project, vec!["A".into(), "MISSING".into()])
            .await
            .unwrap();
        assert_eq!(vals, vec![("A".to_string(), vec![2])]);
        s.delete_secret(project, "A".into()).await.unwrap();
        assert!(matches!(
            s.delete_secret(project, "A".into()).await,
            Err(StoreError::NotFound)
        ));
    }
}

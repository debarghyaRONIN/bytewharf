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
}

fn runner_row(r: &Row) -> rusqlite::Result<Runner> {
    Ok(Runner {
        id: r.get(0)?,
        name: r.get(1)?,
        created_at: r.get(2)?,
        last_seen_at: r.get(3)?,
    })
}

impl Store {
    pub async fn create_runner(
        &self,
        name: String,
        token_hash: String,
        created_by: i64,
    ) -> Result<Runner> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO runners (name, token_hash, created_by, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![name, token_hash, created_by, now],
            )
            .map_err(super::conflict)?;
            Ok(Runner { id: conn.last_insert_rowid(), name, created_at: now, last_seen_at: None })
        })
        .await
    }

    pub async fn list_runners(&self) -> Result<Vec<Runner>> {
        self.call(|conn| {
            let mut stmt = conn
                .prepare("SELECT id, name, created_at, last_seen_at FROM runners ORDER BY name")?;
            let rows = stmt.query_map([], runner_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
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
                    "SELECT id, name, created_at, last_seen_at FROM runners WHERE token_hash = ?1",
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
}

pub(super) const RUN_SELECT: &str = "SELECT r.id, r.repo_id, r.number, r.commit_sha, r.branch, r.event, r.pr_number, r.status,
        r.error, r.config, u.username, rn.name, r.cancel_requested, r.created_at, r.started_at, r.finished_at,
        r.payload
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
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunStep {
    pub idx: i64,
    pub name: String,
    pub image: String,
    pub status: String,
    pub exit_code: Option<i64>,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
}

pub struct NewRun {
    pub repo_id: i64,
    pub commit_sha: String,
    pub branch: String,
    pub event: &'static str,
    pub pr_number: Option<i64>,
    pub triggered_by: Option<i64>,
    /// Ok(config JSON and its steps' names and images), or Err(why the pipeline is invalid),
    /// which creates the run already failed so the problem is visible.
    pub config: std::result::Result<(String, Vec<(String, String)>), String>,
    /// The body an inbound trigger was called with.
    pub payload: Option<String>,
}

impl Store {
    /// Creates a run. Automatic runs (anything but manual) are skipped, returning None, when the
    /// same commit already has a run on the same branch: a push and a pull request opening at
    /// once must not both run. The check and insert share one transaction, so they cannot race.
    pub async fn create_run(&self, new: NewRun) -> Result<Option<Run>> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            // A commit runs once per branch for pushes and pull requests; other events always run.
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
            let (status, config, error, steps, finished) = match new.config {
                Ok((config, steps)) => (RunStatus::Queued, config, String::new(), steps, None),
                Err(e) => (RunStatus::Error, "{}".to_string(), e, vec![], Some(now)),
            };
            tx.execute(
                "INSERT INTO pipeline_runs
                    (repo_id, number, commit_sha, branch, event, pr_number, status, config, error, triggered_by,
                     created_at, finished_at, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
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
                    new.payload
                ],
            )?;
            let id = tx.last_insert_rowid();
            for (i, (name, image)) in steps.iter().enumerate() {
                tx.execute(
                    "INSERT INTO run_steps (run_id, idx, name, image) VALUES (?1, ?2, ?3, ?4)",
                    params![id, i as i64, name, image],
                )?;
            }
            let run = tx.query_row(&format!("{RUN_SELECT} WHERE r.id = ?1"), [id], run_row)?;
            tx.commit()?;
            Ok(Some(run))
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
                "SELECT idx, name, image, status, exit_code, started_at, finished_at FROM run_steps
                  WHERE run_id = ?1 ORDER BY idx",
            )?;
            let rows = stmt.query_map([run_id], |r| {
                Ok(RunStep {
                    idx: r.get(0)?,
                    name: r.get(1)?,
                    image: r.get(2)?,
                    status: r.get(3)?,
                    exit_code: r.get(4)?,
                    started_at: r.get(5)?,
                    finished_at: r.get(6)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Hands the oldest queued run to a runner. Atomic, so two runners never get the same run.
    pub async fn claim_run(&self, runner_id: i64, job_token_hash: String) -> Result<Option<Run>> {
        self.call(move |conn| {
            let now = now_millis();
            let id: Option<i64> = conn
                .query_row(
                    "UPDATE pipeline_runs
                        SET status = 'running', runner_id = ?1, job_token_hash = ?2, started_at = ?3, heartbeat_at = ?3
                      WHERE id = (SELECT id FROM pipeline_runs WHERE status = 'queued' ORDER BY id LIMIT 1)
                      RETURNING id",
                    params![runner_id, job_token_hash, now],
                    |r| r.get(0),
                )
                .optional()?;
            match id {
                Some(id) => Ok(Some(conn.query_row(&format!("{RUN_SELECT} WHERE r.id = ?1"), [id], run_row)?)),
                None => Ok(None),
            }
        })
        .await
    }

    /// The running run a job token belongs to. Tokens stop working once the run finishes.
    pub async fn run_by_job_token(&self, token_hash: String) -> Result<Run> {
        self.call(move |conn| {
            conn.query_row(
                &format!("{RUN_SELECT} WHERE r.job_token_hash = ?1 AND r.status = 'running'"),
                [token_hash],
                run_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Records that the runner is alive; returns whether cancellation was requested.
    pub async fn heartbeat(&self, run_id: i64) -> Result<bool> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE pipeline_runs SET heartbeat_at = ?1 WHERE id = ?2",
                params![now_millis(), run_id],
            )?;
            Ok(conn.query_row(
                "SELECT cancel_requested FROM pipeline_runs WHERE id = ?1",
                [run_id],
                |r| r.get(0),
            )?)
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

    /// Ends a running run. Steps that never finished are marked skipped (or cancelled), and the
    /// job token stops working.
    pub async fn finish_run(&self, run_id: i64, status: RunStatus, error: String) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let n = tx.execute(
                "UPDATE pipeline_runs SET status = ?1, error = ?2, finished_at = ?3, job_token_hash = NULL, registry_token_hash = NULL
                  WHERE id = ?4 AND status = 'running'",
                params![status.as_str(), error, now, run_id],
            )?;
            if n == 0 {
                return Err(StoreError::Conflict);
            }
            let leftover = if status == RunStatus::Cancelled { "cancelled" } else { "skipped" };
            tx.execute(
                "UPDATE run_steps SET status = CASE status WHEN 'running' THEN 'cancelled' ELSE ?1 END,
                        finished_at = ?2
                  WHERE run_id = ?3 AND status IN ('pending', 'running')",
                params![leftover, now, run_id],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// Cancels a run: a queued one at once, a running one by asking its runner to stop.
    pub async fn cancel_run(&self, run_id: i64) -> Result<RunStatus> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let status: String =
                tx.query_row("SELECT status FROM pipeline_runs WHERE id = ?1", [run_id], |r| r.get(0)).optional()?.ok_or(StoreError::NotFound)?;
            let status = RunStatus::parse(&status).unwrap_or(RunStatus::Error);
            match status {
                RunStatus::Queued => {
                    tx.execute(
                        "UPDATE pipeline_runs SET status = 'cancelled', finished_at = ?1 WHERE id = ?2",
                        params![now, run_id],
                    )?;
                    tx.execute("UPDATE run_steps SET status = 'cancelled' WHERE run_id = ?1", [run_id])?;
                }
                RunStatus::Running => {
                    tx.execute("UPDATE pipeline_runs SET cancel_requested = 1 WHERE id = ?1", [run_id])?;
                }
                _ => return Err(StoreError::Conflict),
            }
            tx.commit()?;
            Ok(status)
        })
        .await
    }

    /// Fails running runs whose runner has not been heard from since `cutoff`. Returns how many.
    pub async fn expire_stale_runs(&self, cutoff: i64) -> Result<usize> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let ids: Vec<i64> = {
                let mut stmt =
                    tx.prepare("SELECT id FROM pipeline_runs WHERE status = 'running' AND heartbeat_at < ?1")?;
                stmt.query_map([cutoff], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?
            };
            for id in &ids {
                tx.execute(
                    "UPDATE pipeline_runs SET status = 'error', error = 'the runner stopped responding',
                            finished_at = ?1, job_token_hash = NULL, registry_token_hash = NULL WHERE id = ?2",
                    params![now, id],
                )?;
                tx.execute(
                    "UPDATE run_steps SET status = 'cancelled', finished_at = ?1
                      WHERE run_id = ?2 AND status IN ('pending', 'running')",
                    params![now, id],
                )?;
            }
            tx.commit()?;
            Ok(ids.len())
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
                    vec![
                        ("build".into(), "alpine".into()),
                        ("test".into(), "alpine".into()),
                    ],
                ))
            } else {
                Err("bad yaml".into())
            },
            payload: None,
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

    #[tokio::test]
    async fn claim_run_lifecycle() {
        let (_d, s, user, repo) = setup().await;
        let runner = s
            .create_runner("r1".into(), "rh".into(), user)
            .await
            .unwrap();
        let bad = s.create_run(new_run(repo, false)).await.unwrap().unwrap();
        assert_eq!((bad.number, bad.status), (1, RunStatus::Error));
        let run = s.create_run(manual(repo)).await.unwrap().unwrap();
        assert_eq!((run.number, run.status), (2, RunStatus::Queued));

        let claimed = s.claim_run(runner.id, "jh".into()).await.unwrap().unwrap();
        assert_eq!(claimed.id, run.id);
        assert_eq!(claimed.runner.as_deref(), Some("r1"));
        assert!(
            s.claim_run(runner.id, "jh2".into())
                .await
                .unwrap()
                .is_none(),
            "nothing left to claim"
        );
        assert_eq!(s.run_by_job_token("jh".into()).await.unwrap().id, run.id);

        s.start_step(run.id, 0).await.unwrap();
        assert!(
            matches!(s.start_step(run.id, 0).await, Err(StoreError::Conflict)),
            "started twice"
        );
        s.finish_step(run.id, 0, "failure", Some(2)).await.unwrap();
        s.finish_run(run.id, RunStatus::Failure, String::new())
            .await
            .unwrap();

        let steps = s.run_steps(run.id).await.unwrap();
        assert_eq!(
            (steps[0].status.as_str(), steps[0].exit_code),
            ("failure", Some(2))
        );
        assert_eq!(steps[1].status, "skipped");
        assert!(
            matches!(
                s.run_by_job_token("jh".into()).await,
                Err(StoreError::NotFound)
            ),
            "token retired"
        );
        assert!(matches!(
            s.finish_run(run.id, RunStatus::Success, String::new())
                .await,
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
        let queued = s.create_run(manual(repo)).await.unwrap().unwrap();
        assert_eq!(s.cancel_run(queued.id).await.unwrap(), RunStatus::Queued);
        assert_eq!(
            s.run(repo, queued.number).await.unwrap().status,
            RunStatus::Cancelled
        );
        assert!(
            s.claim_run(runner.id, "j".into()).await.unwrap().is_none(),
            "cancelled runs are not claimed"
        );

        let running = s.create_run(manual(repo)).await.unwrap().unwrap();
        s.claim_run(runner.id, "j".into()).await.unwrap().unwrap();
        assert!(!s.heartbeat(running.id).await.unwrap());
        s.cancel_run(running.id).await.unwrap();
        assert!(
            s.heartbeat(running.id).await.unwrap(),
            "runner is told to stop"
        );

        assert_eq!(s.expire_stale_runs(now_millis() + 1000).await.unwrap(), 1);
        let r = s.run(repo, running.number).await.unwrap();
        assert_eq!(r.status, RunStatus::Error);
        assert!(r.error.contains("stopped responding"));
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

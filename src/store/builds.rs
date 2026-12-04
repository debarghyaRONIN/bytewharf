//! Build files (artifacts and cache archives), caches, test results and notifications.

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;

use super::{Result, Store, StoreError, now_millis};

// ---------------------------------------------------------------------------------------------
// Build files

/// A tar archive of one path from a job's workspace, kept as an artifact or as part of a cache.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildFile {
    pub id: i64,
    #[serde(skip)]
    pub run_id: Option<i64>,
    #[serde(skip)]
    pub job_id: Option<i64>,
    /// The job that made it, for artifacts.
    pub job: Option<String>,
    #[serde(skip)]
    pub job_group: Option<String>,
    #[serde(skip)]
    pub cache_id: Option<i64>,
    pub path: String,
    pub size: i64,
    pub sha256: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
}

const FILE_SELECT: &str = "SELECT f.id, f.run_id, f.job_id, j.name, j.grp, f.cache_id, f.path,
        f.size, f.sha256, f.created_at, f.expires_at
   FROM build_files f LEFT JOIN run_jobs j ON j.id = f.job_id";

fn file_row(r: &Row) -> rusqlite::Result<BuildFile> {
    Ok(BuildFile {
        id: r.get(0)?,
        run_id: r.get(1)?,
        job_id: r.get(2)?,
        job: r.get(3)?,
        job_group: r.get(4)?,
        cache_id: r.get(5)?,
        path: r.get(6)?,
        size: r.get(7)?,
        sha256: r.get(8)?,
        created_at: r.get(9)?,
        expires_at: r.get(10)?,
    })
}

/// A file just written to disk, to be recorded.
pub struct NewFile {
    pub path: String,
    pub size: i64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PipelineCache {
    pub id: i64,
    pub key: String,
    pub complete: bool,
    pub size: i64,
    pub created_at: i64,
    pub last_used_at: i64,
}

fn cache_row(r: &Row) -> rusqlite::Result<PipelineCache> {
    Ok(PipelineCache {
        id: r.get(0)?,
        key: r.get(1)?,
        complete: r.get(2)?,
        size: r.get(3)?,
        created_at: r.get(4)?,
        last_used_at: r.get(5)?,
    })
}

const CACHE_COLS: &str = "id, key, complete, size, created_at, last_used_at FROM pipeline_caches";

/// An unfinished cache upload is taken over by another job after this long.
const STALE_UPLOAD_MS: i64 = 60 * 60 * 1000;

impl Store {
    /// Records a job's artifact, replacing an earlier upload of the same path (by an earlier
    /// attempt). Returns the new file's id and the id of the file it replaced, whose archive
    /// should be removed.
    pub async fn add_artifact(
        &self,
        run_id: i64,
        job_id: i64,
        file: NewFile,
        expires_at: i64,
    ) -> Result<(i64, Option<i64>)> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let old: Option<i64> = tx
                .query_row(
                    "DELETE FROM build_files WHERE job_id = ?1 AND path = ?2 RETURNING id",
                    params![job_id, file.path],
                    |r| r.get(0),
                )
                .optional()?;
            tx.execute(
                "INSERT INTO build_files (run_id, job_id, path, size, sha256, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![run_id, job_id, file.path, file.size, file.sha256, now_millis(), expires_at],
            )?;
            let id = tx.last_insert_rowid();
            tx.commit()?;
            Ok((id, old))
        })
        .await
    }

    pub async fn run_artifacts(&self, run_id: i64) -> Result<Vec<BuildFile>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{FILE_SELECT} WHERE f.run_id = ?1 AND f.job_id IS NOT NULL ORDER BY j.idx, f.path"
            ))?;
            let rows = stmt.query_map([run_id], file_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn build_file(&self, id: i64) -> Result<BuildFile> {
        self.call(move |conn| {
            conn.query_row(&format!("{FILE_SELECT} WHERE f.id = ?1"), [id], file_row)
                .optional()?
                .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Drops artifacts past their expiry; returns the ids of the archives to delete.
    pub async fn expire_artifacts(&self, now: i64) -> Result<Vec<i64>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "DELETE FROM build_files WHERE expires_at IS NOT NULL AND expires_at < ?1 RETURNING id",
            )?;
            let rows = stmt.query_map([now], |r| r.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Every recorded archive, to find files on disk that nothing refers to.
    pub async fn build_file_ids(&self) -> Result<std::collections::HashSet<i64>> {
        self.call(|conn| {
            let mut stmt = conn.prepare("SELECT id FROM build_files")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Caches

    /// The complete cache for `key`, or else the newest one whose key starts with one of
    /// `prefixes` (tried in order), with its files. Marks it used.
    pub async fn find_cache(
        &self,
        repo_id: i64,
        key: String,
        prefixes: Vec<String>,
    ) -> Result<Option<(PipelineCache, Vec<BuildFile>)>> {
        self.call(move |conn| {
            let mut found: Option<PipelineCache> = conn
                .query_row(
                    &format!(
                        "SELECT {CACHE_COLS} WHERE repo_id = ?1 AND key = ?2 AND complete = 1"
                    ),
                    params![repo_id, key],
                    cache_row,
                )
                .optional()?;
            for prefix in &prefixes {
                if found.is_some() {
                    break;
                }
                found = conn
                    .query_row(
                        &format!(
                            "SELECT {CACHE_COLS} WHERE repo_id = ?1 AND complete = 1
                               AND substr(key, 1, length(?2)) = ?2
                             ORDER BY created_at DESC, id DESC LIMIT 1"
                        ),
                        params![repo_id, prefix],
                        cache_row,
                    )
                    .optional()?;
            }
            let Some(cache) = found else { return Ok(None) };
            conn.execute(
                "UPDATE pipeline_caches SET last_used_at = ?1 WHERE id = ?2",
                params![now_millis(), cache.id],
            )?;
            let mut stmt = conn.prepare(&format!(
                "{FILE_SELECT} WHERE f.cache_id = ?1 ORDER BY f.path"
            ))?;
            let files = stmt
                .query_map([cache.id], file_row)?
                .collect::<rusqlite::Result<_>>()?;
            Ok(Some((cache, files)))
        })
        .await
    }

    /// Starts saving a cache under `key` for `job_id`. Returns the cache's id, or None when the
    /// key is already saved or another job is saving it.
    pub async fn begin_cache(&self, repo_id: i64, key: String, job_id: i64) -> Result<Option<i64>> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let existing: Option<(i64, bool, Option<i64>, i64)> = tx
                .query_row(
                    "SELECT id, complete, job_id, created_at FROM pipeline_caches
                      WHERE repo_id = ?1 AND key = ?2",
                    params![repo_id, key],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let id = match existing {
                None => {
                    tx.execute(
                        "INSERT INTO pipeline_caches (repo_id, key, job_id, created_at, last_used_at)
                         VALUES (?1, ?2, ?3, ?4, ?4)",
                        params![repo_id, key, job_id, now],
                    )?;
                    Some(tx.last_insert_rowid())
                }
                Some((id, false, owner, created))
                    if owner == Some(job_id) || created < now - STALE_UPLOAD_MS =>
                {
                    // A retried job, or an upload that was abandoned: start over.
                    tx.execute("DELETE FROM build_files WHERE cache_id = ?1", [id])?;
                    tx.execute(
                        "UPDATE pipeline_caches SET job_id = ?1, created_at = ?2, last_used_at = ?2
                          WHERE id = ?3",
                        params![job_id, now, id],
                    )?;
                    Some(id)
                }
                Some(_) => None,
            };
            tx.commit()?;
            Ok(id)
        })
        .await
    }

    /// The cache `job_id` is saving.
    pub async fn uploading_cache(&self, repo_id: i64, job_id: i64) -> Result<i64> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id FROM pipeline_caches WHERE repo_id = ?1 AND job_id = ?2 AND complete = 0",
                params![repo_id, job_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn cache_file_id(&self, cache_id: i64, path: String) -> Result<i64> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id FROM build_files WHERE cache_id = ?1 AND path = ?2",
                params![cache_id, path],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// The repository a cache belongs to.
    pub async fn cache_repo(&self, cache_id: i64) -> Result<i64> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT repo_id FROM pipeline_caches WHERE id = ?1",
                [cache_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Adds one path's archive to a cache being saved; returns a replaced archive's id.
    pub async fn add_cache_file(&self, cache_id: i64, file: NewFile) -> Result<Option<i64>> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let old: Option<i64> = tx
                .query_row(
                    "DELETE FROM build_files WHERE cache_id = ?1 AND path = ?2 RETURNING id",
                    params![cache_id, file.path],
                    |r| r.get(0),
                )
                .optional()?;
            tx.execute(
                "INSERT INTO build_files (cache_id, path, size, sha256, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![cache_id, file.path, file.size, file.sha256, now_millis()],
            )?;
            tx.commit()?;
            Ok(old)
        })
        .await
    }

    /// Marks a cache saved, so later jobs restore it.
    pub async fn complete_cache(&self, cache_id: i64) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE pipeline_caches
                    SET complete = 1, job_id = NULL,
                        size = (SELECT COALESCE(SUM(size), 0) FROM build_files WHERE cache_id = ?1)
                  WHERE id = ?1",
                [cache_id],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn caches(&self, repo_id: i64) -> Result<Vec<PipelineCache>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {CACHE_COLS} WHERE repo_id = ?1 ORDER BY last_used_at DESC"
            ))?;
            let rows = stmt.query_map([repo_id], cache_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Deletes a cache; returns the ids of its archives.
    pub async fn delete_cache(&self, repo_id: i64, id: i64) -> Result<Vec<i64>> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let files: Vec<i64> = {
                let mut stmt = tx.prepare(
                    "SELECT f.id FROM build_files f JOIN pipeline_caches c ON c.id = f.cache_id
                      WHERE c.id = ?1 AND c.repo_id = ?2",
                )?;
                stmt.query_map(params![id, repo_id], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?
            };
            if tx.execute(
                "DELETE FROM pipeline_caches WHERE id = ?1 AND repo_id = ?2",
                params![id, repo_id],
            )? == 0
            {
                return Err(StoreError::NotFound);
            }
            tx.commit()?;
            Ok(files)
        })
        .await
    }

    /// Removes caches unused since `unused_before`, then the least recently used of each
    /// repository until its caches fit in `max_bytes`. Returns the archives to delete.
    pub async fn evict_caches(&self, unused_before: i64, max_bytes: i64) -> Result<Vec<i64>> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let mut doomed: Vec<i64> = {
                let mut stmt =
                    tx.prepare("SELECT id FROM pipeline_caches WHERE last_used_at < ?1")?;
                stmt.query_map([unused_before], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?
            };
            let rows: Vec<(i64, i64, i64)> = {
                let mut stmt = tx.prepare(
                    "SELECT id, repo_id, size FROM pipeline_caches WHERE last_used_at >= ?1
                      ORDER BY repo_id, last_used_at DESC",
                )?;
                stmt.query_map([unused_before], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<rusqlite::Result<_>>()?
            };
            let (mut repo, mut total) = (-1, 0i64);
            for (id, repo_id, size) in rows {
                if repo_id != repo {
                    (repo, total) = (repo_id, 0);
                }
                total += size;
                if total > max_bytes {
                    doomed.push(id);
                }
            }
            let mut files = Vec::new();
            for id in doomed {
                let mut stmt =
                    tx.prepare_cached("DELETE FROM build_files WHERE cache_id = ?1 RETURNING id")?;
                files.extend(
                    stmt.query_map([id], |r| r.get::<_, i64>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?,
                );
                tx.execute("DELETE FROM pipeline_caches WHERE id = ?1", [id])?;
            }
            tx.commit()?;
            Ok(files)
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// Test results

/// One test case's result, parsed from a JUnit XML report.
#[derive(Debug, Clone, PartialEq)]
pub struct NewTestResult {
    pub suite: String,
    pub classname: String,
    pub name: String,
    /// passed, failed, error or skipped.
    pub status: &'static str,
    pub duration_ms: i64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestResult {
    pub id: i64,
    pub job: String,
    pub attempt: i64,
    pub suite: String,
    pub classname: String,
    pub name: String,
    pub status: String,
    pub duration_ms: i64,
    pub message: String,
}

/// A test's result in one run, for its history.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestRun {
    pub run_number: i64,
    pub branch: String,
    pub commit_sha: String,
    pub job: String,
    pub attempt: i64,
    pub status: String,
    pub duration_ms: i64,
    pub message: String,
    pub created_at: i64,
}

/// A test across a repository's recent runs.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestSummary {
    pub classname: String,
    pub name: String,
    pub runs: i64,
    pub failures: i64,
    /// Commits on which the test both passed and failed.
    pub flaky_commits: i64,
    pub avg_duration_ms: i64,
    pub last_status: String,
    pub last_run: i64,
}

impl Store {
    pub async fn add_test_results(
        &self,
        repo_id: i64,
        run_id: i64,
        job_id: i64,
        attempt: i64,
        results: Vec<NewTestResult>,
    ) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO test_results (repo_id, run_id, job_id, attempt, suite, classname,
                            name, status, duration_ms, message, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                )?;
                for t in results {
                    stmt.execute(params![
                        repo_id,
                        run_id,
                        job_id,
                        attempt,
                        t.suite,
                        t.classname,
                        t.name,
                        t.status,
                        t.duration_ms,
                        t.message,
                        now
                    ])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// Every result of a run, all attempts, in report order.
    pub async fn run_tests(&self, run_id: i64) -> Result<Vec<TestResult>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT t.id, j.name, t.attempt, t.suite, t.classname, t.name, t.status,
                        t.duration_ms, t.message
                   FROM test_results t JOIN run_jobs j ON j.id = t.job_id
                  WHERE t.run_id = ?1 ORDER BY t.id",
            )?;
            let rows = stmt.query_map([run_id], |r| {
                Ok(TestResult {
                    id: r.get(0)?,
                    job: r.get(1)?,
                    attempt: r.get(2)?,
                    suite: r.get(3)?,
                    classname: r.get(4)?,
                    name: r.get(5)?,
                    status: r.get(6)?,
                    duration_ms: r.get(7)?,
                    message: r.get(8)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// The tests of a repository's last `runs` runs with test results, worst first.
    pub async fn test_summaries(&self, repo_id: i64, runs: i64) -> Result<Vec<TestSummary>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "WITH recent AS (
                     SELECT DISTINCT run_id FROM test_results WHERE repo_id = ?1
                      ORDER BY run_id DESC LIMIT ?2),
                 res AS (
                     SELECT t.*, r.commit_sha, r.number FROM test_results t
                       JOIN pipeline_runs r ON r.id = t.run_id
                      WHERE t.run_id IN (SELECT run_id FROM recent) AND t.status != 'skipped'),
                 flaky AS (
                     SELECT classname, name, commit_sha FROM res GROUP BY classname, name, commit_sha
                     HAVING SUM(status = 'passed') > 0 AND SUM(status != 'passed') > 0)
                 SELECT res.classname, res.name, COUNT(DISTINCT res.run_id),
                        COUNT(DISTINCT CASE WHEN res.status != 'passed' THEN res.run_id END),
                        (SELECT COUNT(*) FROM flaky f WHERE f.classname = res.classname AND f.name = res.name),
                        CAST(AVG(res.duration_ms) AS INTEGER),
                        (SELECT r2.status FROM res r2 WHERE r2.classname = res.classname AND r2.name = res.name
                          ORDER BY r2.id DESC LIMIT 1),
                        MAX(res.number)
                   FROM res GROUP BY res.classname, res.name
                  ORDER BY 5 DESC, 4 DESC, 1, 2 LIMIT 1000",
            )?;
            let rows = stmt.query_map(params![repo_id, runs], |r| {
                Ok(TestSummary {
                    classname: r.get(0)?,
                    name: r.get(1)?,
                    runs: r.get(2)?,
                    failures: r.get(3)?,
                    flaky_commits: r.get(4)?,
                    avg_duration_ms: r.get(5)?,
                    last_status: r.get(6)?,
                    last_run: r.get(7)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// One test's latest results in a repository, newest first.
    pub async fn test_history(
        &self,
        repo_id: i64,
        classname: String,
        name: String,
    ) -> Result<Vec<TestRun>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT r.number, r.branch, r.commit_sha, j.name, t.attempt, t.status,
                        t.duration_ms, t.message, t.created_at
                   FROM test_results t JOIN pipeline_runs r ON r.id = t.run_id
                   JOIN run_jobs j ON j.id = t.job_id
                  WHERE t.repo_id = ?1 AND t.classname = ?2 AND t.name = ?3
                  ORDER BY t.id DESC LIMIT 100",
            )?;
            let rows = stmt.query_map(params![repo_id, classname, name], |r| {
                Ok(TestRun {
                    run_number: r.get(0)?,
                    branch: r.get(1)?,
                    commit_sha: r.get(2)?,
                    job: r.get(3)?,
                    attempt: r.get(4)?,
                    status: r.get(5)?,
                    duration_ms: r.get(6)?,
                    message: r.get(7)?,
                    created_at: r.get(8)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }
}

impl Store {
    /// The result of the latest finished run on `branch` before run `number`.
    pub async fn previous_run_status(
        &self,
        repo_id: i64,
        branch: String,
        number: i64,
    ) -> Result<Option<super::RunStatus>> {
        self.call(move |conn| {
            let s: Option<String> = conn
                .query_row(
                    "SELECT status FROM pipeline_runs
                      WHERE repo_id = ?1 AND branch = ?2 AND number < ?3
                        AND status IN ('success', 'failure', 'error', 'cancelled')
                      ORDER BY number DESC LIMIT 1",
                    params![repo_id, branch, number],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(s.and_then(|s| super::RunStatus::parse(&s)))
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// Notifications

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Notification {
    pub id: i64,
    pub kind: String,
    pub title: String,
    pub body: String,
    pub link: String,
    pub created_at: i64,
    pub read_at: Option<i64>,
}

/// Notifications older than this are deleted.
const NOTIFICATION_TTL_MS: i64 = 90 * 24 * 60 * 60 * 1000;

impl Store {
    pub async fn notify(
        &self,
        user_ids: Vec<i64>,
        kind: &'static str,
        title: String,
        body: String,
        link: String,
    ) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO notifications (user_id, kind, title, body, link, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?;
                let mut seen = std::collections::HashSet::new();
                for u in user_ids.into_iter().filter(|u| seen.insert(*u)) {
                    stmt.execute(params![u, kind, title, body, link, now])?;
                }
            }
            tx.execute(
                "DELETE FROM notifications WHERE created_at < ?1",
                [now - NOTIFICATION_TTL_MS],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// A user's latest notifications and how many are unread.
    pub async fn notifications(&self, user_id: i64) -> Result<(Vec<Notification>, i64)> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, kind, title, body, link, created_at, read_at FROM notifications
                  WHERE user_id = ?1 ORDER BY id DESC LIMIT 50",
            )?;
            let list = stmt
                .query_map([user_id], |r| {
                    Ok(Notification {
                        id: r.get(0)?,
                        kind: r.get(1)?,
                        title: r.get(2)?,
                        body: r.get(3)?,
                        link: r.get(4)?,
                        created_at: r.get(5)?,
                        read_at: r.get(6)?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
            let unread = conn.query_row(
                "SELECT COUNT(*) FROM notifications WHERE user_id = ?1 AND read_at IS NULL",
                [user_id],
                |r| r.get(0),
            )?;
            Ok((list, unread))
        })
        .await
    }

    /// Marks one notification read, or all of them when `id` is None.
    pub async fn mark_notifications_read(&self, user_id: i64, id: Option<i64>) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE notifications SET read_at = ?1
                  WHERE user_id = ?2 AND read_at IS NULL AND (?3 IS NULL OR id = ?3)",
                params![now_millis(), user_id, id],
            )?;
            Ok(())
        })
        .await
    }
}

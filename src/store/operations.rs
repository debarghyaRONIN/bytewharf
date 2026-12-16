//! Persistence for platform operations: backups, quotas, usage metering, retention policies,
//! and system health checks.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use super::{Result, Store, conflict, now_millis};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupRecord {
    pub id: i64,
    pub filename: String,
    pub kind: String,
    pub repo_id: Option<i64>,
    pub project_slug: String,
    pub repo_slug: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub schema_version: String,
    pub created_by: Option<i64>,
    pub created_at: i64,
    pub notes: String,
}

pub struct NewBackup {
    pub filename: String,
    pub kind: String,
    pub repo_id: Option<i64>,
    pub project_slug: String,
    pub repo_slug: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub schema_version: String,
    pub created_by: Option<i64>,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ProjectQuota {
    pub project_id: i64,
    pub max_repos: i64,
    pub max_storage_bytes: i64,
    pub max_concurrent_runs: i64,
    pub max_workspaces: i64,
    pub default_job_cpus: String,
    pub default_job_memory: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct RetentionPolicy {
    pub project_id: Option<i64>,
    pub pipeline_run_days: i64,
    pub artifact_days: i64,
    pub cache_days: i64,
    pub webhook_delivery_days: i64,
    pub backup_keep_count: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProjectStoreUsage {
    pub project_id: i64,
    pub project_slug: String,
    pub project_name: String,
    pub repos_count: i64,
    pub repo_ids: Vec<i64>,
    pub active_runs_count: i64,
    pub total_runs_count: i64,
    pub workspaces_count: i64,
    pub lfs_bytes: i64,
    pub registry_bytes: i64,
    pub build_files_bytes: i64,
    pub snapshot_bytes: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemDbStats {
    pub migrations: Vec<String>,
    pub schema_version: String,
    pub wal_mode: bool,
    pub foreign_keys: bool,
    pub integrity_ok: bool,
    pub users_count: i64,
    pub projects_count: i64,
    pub repos_count: i64,
    pub total_runners: i64,
    pub online_runners: i64,
    pub paused_runners: i64,
    pub active_webhooks: i64,
    pub pending_deliveries: i64,
    pub failed_deliveries_24h: i64,
    pub enabled_sso_providers: i64,
}

fn backup_from_row(r: &Row) -> rusqlite::Result<BackupRecord> {
    Ok(BackupRecord {
        id: r.get(0)?,
        filename: r.get(1)?,
        kind: r.get(2)?,
        repo_id: r.get(3)?,
        project_slug: r.get(4)?,
        repo_slug: r.get(5)?,
        size_bytes: r.get(6)?,
        sha256: r.get(7)?,
        schema_version: r.get(8)?,
        created_by: r.get(9)?,
        created_at: r.get(10)?,
        notes: r.get(11)?,
    })
}

const BACKUP_COLS: &str = "id, filename, kind, repo_id, project_slug, repo_slug, size_bytes,
    sha256, schema_version, created_by, created_at, notes FROM platform_backups";

impl Store {
    pub async fn create_backup(&self, input: NewBackup) -> Result<BackupRecord> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO platform_backups (
                    filename, kind, repo_id, project_slug, repo_slug, size_bytes,
                    sha256, schema_version, created_by, created_at, notes
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    input.filename,
                    input.kind,
                    input.repo_id,
                    input.project_slug,
                    input.repo_slug,
                    input.size_bytes,
                    input.sha256,
                    input.schema_version,
                    input.created_by,
                    now,
                    input.notes,
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {BACKUP_COLS} WHERE id = ?1"),
                [id],
                backup_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_backups(
        &self,
        kind: Option<String>,
        repo_id: Option<i64>,
    ) -> Result<Vec<BackupRecord>> {
        self.call(move |conn| {
            let sql = match (kind.is_some(), repo_id.is_some()) {
                (true, true) => {
                    format!(
                        "SELECT {BACKUP_COLS} WHERE kind = ?1 AND repo_id = ?2 ORDER BY id DESC"
                    )
                }
                (true, false) => format!("SELECT {BACKUP_COLS} WHERE kind = ?1 ORDER BY id DESC"),
                (false, true) => {
                    format!("SELECT {BACKUP_COLS} WHERE repo_id = ?1 ORDER BY id DESC")
                }
                (false, false) => format!("SELECT {BACKUP_COLS} ORDER BY id DESC"),
            };
            let mut stmt = conn.prepare(&sql)?;
            let rows = match (kind, repo_id) {
                (Some(k), Some(r)) => stmt.query_map(params![k, r], backup_from_row)?,
                (Some(k), None) => stmt.query_map(params![k], backup_from_row)?,
                (None, Some(r)) => stmt.query_map(params![r], backup_from_row)?,
                (None, None) => stmt.query_map([], backup_from_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_backup(&self, id: i64) -> Result<BackupRecord> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {BACKUP_COLS} WHERE id = ?1"),
                [id],
                backup_from_row,
            )
            .optional()?
            .ok_or(super::StoreError::NotFound)
        })
        .await
    }

    pub async fn delete_backup(&self, id: i64) -> Result<BackupRecord> {
        self.call(move |conn| {
            let rec = conn
                .query_row(
                    &format!("SELECT {BACKUP_COLS} WHERE id = ?1"),
                    [id],
                    backup_from_row,
                )
                .optional()?
                .ok_or(super::StoreError::NotFound)?;
            conn.execute("DELETE FROM platform_backups WHERE id = ?1", [id])?;
            Ok(rec)
        })
        .await
    }

    pub async fn prune_excess_backups(&self, keep_count: i64) -> Result<Vec<BackupRecord>> {
        if keep_count <= 0 {
            return Ok(Vec::new());
        }
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {BACKUP_COLS} WHERE kind = 'full' ORDER BY id DESC LIMIT -1 OFFSET ?1"
            ))?;
            let victims: Vec<BackupRecord> = stmt
                .query_map([keep_count], backup_from_row)?
                .collect::<rusqlite::Result<_>>()?;
            for v in &victims {
                conn.execute("DELETE FROM platform_backups WHERE id = ?1", [v.id])?;
            }
            Ok(victims)
        })
        .await
    }

    /// Exports an online, consistent snapshot of the SQLite database using `VACUUM INTO`.
    pub async fn vacuum_into(&self, dest: &Path) -> Result<()> {
        let dest_str = dest.to_string_lossy().into_owned();
        self.call(move |conn| {
            conn.execute("VACUUM INTO ?1", [dest_str])?;
            Ok(())
        })
        .await
    }

    /// Runs integrity_check on a staged SQLite backup file.
    pub async fn verify_sqlite_file(&self, src: &Path) -> Result<bool> {
        let src = src.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let conn = Connection::open(&src)?;
            let status: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
            Ok(status.eq_ignore_ascii_case("ok"))
        })
        .await
        .map_err(|e| super::StoreError::Task(e.to_string()))?
    }

    /// Restores the live database connection in-place from a verified backup file using SQLite's
    /// online backup API.
    pub async fn restore_from_sqlite(&self, src: &Path) -> Result<()> {
        let src = src.to_path_buf();
        self.call(move |conn| {
            let src_conn = Connection::open(&src)?;
            {
                let backup = rusqlite::backup::Backup::new(&src_conn, conn)?;
                backup.run_to_completion(128, std::time::Duration::from_millis(5), None)?;
            }
            conn.pragma_update(None, "foreign_keys", true)?;
            Ok(())
        })
        .await
    }

    /// Flushes the WAL log into the main database file and checks integrity.
    pub async fn maintenance_checkpoint(&self) -> Result<bool> {
        self.call(|conn| {
            let _: (i64, i64, i64) =
                conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
            let ok: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
            Ok(ok.eq_ignore_ascii_case("ok"))
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Project quotas

    pub async fn get_project_quota(&self, project_id: i64) -> Result<Option<ProjectQuota>> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT project_id, max_repos, max_storage_bytes, max_concurrent_runs,
                        max_workspaces, default_job_cpus, default_job_memory, updated_at
                 FROM project_quotas WHERE project_id = ?1",
                [project_id],
                |r| {
                    Ok(ProjectQuota {
                        project_id: r.get(0)?,
                        max_repos: r.get(1)?,
                        max_storage_bytes: r.get(2)?,
                        max_concurrent_runs: r.get(3)?,
                        max_workspaces: r.get(4)?,
                        default_job_cpus: r.get(5)?,
                        default_job_memory: r.get(6)?,
                        updated_at: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    pub async fn set_project_quota(&self, quota: ProjectQuota) -> Result<ProjectQuota> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO project_quotas (
                    project_id, max_repos, max_storage_bytes, max_concurrent_runs,
                    max_workspaces, default_job_cpus, default_job_memory, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT (project_id) DO UPDATE SET
                    max_repos = excluded.max_repos,
                    max_storage_bytes = excluded.max_storage_bytes,
                    max_concurrent_runs = excluded.max_concurrent_runs,
                    max_workspaces = excluded.max_workspaces,
                    default_job_cpus = excluded.default_job_cpus,
                    default_job_memory = excluded.default_job_memory,
                    updated_at = excluded.updated_at",
                params![
                    quota.project_id,
                    quota.max_repos,
                    quota.max_storage_bytes,
                    quota.max_concurrent_runs,
                    quota.max_workspaces,
                    quota.default_job_cpus,
                    quota.default_job_memory,
                    now,
                ],
            )?;
            Ok(ProjectQuota {
                updated_at: now,
                ..quota
            })
        })
        .await
    }

    pub async fn list_project_quotas(&self) -> Result<Vec<ProjectQuota>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(
                "SELECT project_id, max_repos, max_storage_bytes, max_concurrent_runs,
                        max_workspaces, default_job_cpus, default_job_memory, updated_at
                 FROM project_quotas ORDER BY project_id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(ProjectQuota {
                    project_id: r.get(0)?,
                    max_repos: r.get(1)?,
                    max_storage_bytes: r.get(2)?,
                    max_concurrent_runs: r.get(3)?,
                    max_workspaces: r.get(4)?,
                    default_job_cpus: r.get(5)?,
                    default_job_memory: r.get(6)?,
                    updated_at: r.get(7)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Retention policies

    pub async fn get_retention_policy(&self, project_id: Option<i64>) -> Result<RetentionPolicy> {
        self.call(move |conn| {
            let row = match project_id {
                Some(pid) => conn
                    .query_row(
                        "SELECT project_id, pipeline_run_days, artifact_days, cache_days,
                                webhook_delivery_days, backup_keep_count, updated_at
                         FROM retention_policies WHERE project_id = ?1",
                        [pid],
                        |r| {
                            Ok(RetentionPolicy {
                                project_id: r.get(0)?,
                                pipeline_run_days: r.get(1)?,
                                artifact_days: r.get(2)?,
                                cache_days: r.get(3)?,
                                webhook_delivery_days: r.get(4)?,
                                backup_keep_count: r.get(5)?,
                                updated_at: r.get(6)?,
                            })
                        },
                    )
                    .optional()?,
                None => conn
                    .query_row(
                        "SELECT project_id, pipeline_run_days, artifact_days, cache_days,
                                webhook_delivery_days, backup_keep_count, updated_at
                         FROM retention_policies WHERE project_id IS NULL",
                        [],
                        |r| {
                            Ok(RetentionPolicy {
                                project_id: r.get(0)?,
                                pipeline_run_days: r.get(1)?,
                                artifact_days: r.get(2)?,
                                cache_days: r.get(3)?,
                                webhook_delivery_days: r.get(4)?,
                                backup_keep_count: r.get(5)?,
                                updated_at: r.get(6)?,
                            })
                        },
                    )
                    .optional()?,
            };
            Ok(row.unwrap_or(RetentionPolicy {
                project_id,
                ..Default::default()
            }))
        })
        .await
    }

    pub async fn set_retention_policy(&self, policy: RetentionPolicy) -> Result<RetentionPolicy> {
        self.call(move |conn| {
            let now = now_millis();
            match policy.project_id {
                Some(pid) => {
                    conn.execute(
                        "INSERT INTO retention_policies (
                            project_id, pipeline_run_days, artifact_days, cache_days,
                            webhook_delivery_days, backup_keep_count, updated_at
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                         ON CONFLICT (project_id) WHERE project_id IS NOT NULL DO UPDATE SET
                            pipeline_run_days = excluded.pipeline_run_days,
                            artifact_days = excluded.artifact_days,
                            cache_days = excluded.cache_days,
                            webhook_delivery_days = excluded.webhook_delivery_days,
                            backup_keep_count = excluded.backup_keep_count,
                            updated_at = excluded.updated_at",
                        params![
                            pid,
                            policy.pipeline_run_days,
                            policy.artifact_days,
                            policy.cache_days,
                            policy.webhook_delivery_days,
                            policy.backup_keep_count,
                            now,
                        ],
                    )?;
                }
                None => {
                    conn.execute(
                        "DELETE FROM retention_policies WHERE project_id IS NULL",
                        [],
                    )?;
                    conn.execute(
                        "INSERT INTO retention_policies (
                            project_id, pipeline_run_days, artifact_days, cache_days,
                            webhook_delivery_days, backup_keep_count, updated_at
                         ) VALUES (NULL, ?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            policy.pipeline_run_days,
                            policy.artifact_days,
                            policy.cache_days,
                            policy.webhook_delivery_days,
                            policy.backup_keep_count,
                            now,
                        ],
                    )?;
                }
            }
            Ok(RetentionPolicy {
                updated_at: now,
                ..policy
            })
        })
        .await
    }

    pub async fn list_project_retention_policies(&self) -> Result<Vec<RetentionPolicy>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(
                "SELECT project_id, pipeline_run_days, artifact_days, cache_days,
                        webhook_delivery_days, backup_keep_count, updated_at
                 FROM retention_policies WHERE project_id IS NOT NULL ORDER BY project_id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(RetentionPolicy {
                    project_id: r.get(0)?,
                    pipeline_run_days: r.get(1)?,
                    artifact_days: r.get(2)?,
                    cache_days: r.get(3)?,
                    webhook_delivery_days: r.get(4)?,
                    backup_keep_count: r.get(5)?,
                    updated_at: r.get(6)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn prune_finished_runs_before(
        &self,
        cutoff_ms: i64,
        project_id: Option<i64>,
    ) -> Result<(usize, Vec<i64>)> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let run_ids: Vec<i64> = match project_id {
                Some(pid) => {
                    let mut stmt = tx.prepare(
                        "SELECT r.id FROM pipeline_runs r
                         JOIN repos rp ON rp.id = r.repo_id
                         WHERE rp.project_id = ?1
                           AND r.finished_at IS NOT NULL AND r.finished_at < ?2",
                    )?;
                    let ids: Vec<i64> = stmt
                        .query_map(params![pid, cutoff_ms], |r| r.get(0))?
                        .collect::<rusqlite::Result<_>>()?;
                    ids
                }
                None => {
                    let mut stmt = tx.prepare(
                        "SELECT r.id FROM pipeline_runs r
                         JOIN repos rp ON rp.id = r.repo_id
                         WHERE r.finished_at IS NOT NULL AND r.finished_at < ?1
                           AND NOT EXISTS (
                             SELECT 1 FROM retention_policies p
                             WHERE p.project_id = rp.project_id AND p.pipeline_run_days > 0
                           )",
                    )?;
                    let ids: Vec<i64> = stmt
                        .query_map([cutoff_ms], |r| r.get(0))?
                        .collect::<rusqlite::Result<_>>()?;
                    ids
                }
            };
            if run_ids.is_empty() {
                tx.commit()?;
                return Ok((0, Vec::new()));
            }
            let mut file_ids = Vec::new();
            for rid in &run_ids {
                let mut fstmt = tx.prepare("SELECT id FROM build_files WHERE run_id = ?1")?;
                let fids: Vec<i64> = fstmt
                    .query_map([rid], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                file_ids.extend(fids);
                drop(fstmt);
                tx.execute("DELETE FROM pipeline_runs WHERE id = ?1", [rid])?;
            }
            tx.commit()?;
            Ok((run_ids.len(), file_ids))
        })
        .await
    }

    pub async fn prune_artifacts_created_before(
        &self,
        cutoff_ms: i64,
        project_id: Option<i64>,
    ) -> Result<Vec<i64>> {
        self.call(move |conn| {
            let ids: Vec<i64> = match project_id {
                Some(pid) => {
                    let mut stmt = conn.prepare(
                        "SELECT f.id FROM build_files f
                         JOIN pipeline_runs r ON r.id = f.run_id
                         JOIN repos rp ON rp.id = r.repo_id
                         WHERE f.job_id IS NOT NULL AND rp.project_id = ?1 AND f.created_at < ?2",
                    )?;
                    let ids: Vec<i64> = stmt
                        .query_map(params![pid, cutoff_ms], |r| r.get(0))?
                        .collect::<rusqlite::Result<_>>()?;
                    ids
                }
                None => {
                    let mut stmt = conn.prepare(
                        "SELECT f.id FROM build_files f
                         JOIN pipeline_runs r ON r.id = f.run_id
                         JOIN repos rp ON rp.id = r.repo_id
                         WHERE f.job_id IS NOT NULL AND f.created_at < ?1
                           AND NOT EXISTS (
                             SELECT 1 FROM retention_policies p
                             WHERE p.project_id = rp.project_id AND p.artifact_days > 0
                           )",
                    )?;
                    let ids: Vec<i64> = stmt
                        .query_map([cutoff_ms], |r| r.get(0))?
                        .collect::<rusqlite::Result<_>>()?;
                    ids
                }
            };
            for &id in &ids {
                conn.execute("DELETE FROM build_files WHERE id = ?1", [id])?;
            }
            Ok(ids)
        })
        .await
    }

    pub async fn prune_caches_unused_before(
        &self,
        cutoff_ms: i64,
        project_id: Option<i64>,
    ) -> Result<(usize, Vec<i64>)> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let cache_ids: Vec<i64> = match project_id {
                Some(pid) => {
                    let mut stmt = tx.prepare(
                        "SELECT c.id FROM pipeline_caches c
                         JOIN repos rp ON rp.id = c.repo_id
                         WHERE rp.project_id = ?1 AND c.last_used_at < ?2",
                    )?;
                    let ids: Vec<i64> = stmt
                        .query_map(params![pid, cutoff_ms], |r| r.get(0))?
                        .collect::<rusqlite::Result<_>>()?;
                    ids
                }
                None => {
                    let mut stmt = tx.prepare(
                        "SELECT c.id FROM pipeline_caches c
                         JOIN repos rp ON rp.id = c.repo_id
                         WHERE c.last_used_at < ?1
                           AND NOT EXISTS (
                             SELECT 1 FROM retention_policies p
                             WHERE p.project_id = rp.project_id AND p.cache_days > 0
                           )",
                    )?;
                    let ids: Vec<i64> = stmt
                        .query_map([cutoff_ms], |r| r.get(0))?
                        .collect::<rusqlite::Result<_>>()?;
                    ids
                }
            };
            let mut file_ids = Vec::new();
            for &cid in &cache_ids {
                let mut fstmt = tx.prepare("SELECT id FROM build_files WHERE cache_id = ?1")?;
                let fids: Vec<i64> = fstmt
                    .query_map([cid], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                file_ids.extend(fids);
                drop(fstmt);
                tx.execute("DELETE FROM pipeline_caches WHERE id = ?1", [cid])?;
            }
            tx.commit()?;
            Ok((cache_ids.len(), file_ids))
        })
        .await
    }

    pub async fn prune_webhook_deliveries_before(
        &self,
        cutoff_ms: i64,
        project_id: Option<i64>,
    ) -> Result<usize> {
        self.call(move |conn| {
            let count = match project_id {
                Some(pid) => conn.execute(
                    "DELETE FROM webhook_deliveries
                     WHERE created_at < ?1
                       AND webhook_id IN (SELECT id FROM webhooks WHERE project_id = ?2)",
                    params![cutoff_ms, pid],
                )?,
                None => conn.execute(
                    "DELETE FROM webhook_deliveries
                     WHERE created_at < ?1
                       AND webhook_id IN (
                         SELECT w.id FROM webhooks w
                         WHERE NOT EXISTS (
                           SELECT 1 FROM retention_policies p
                           WHERE p.project_id = w.project_id AND p.webhook_delivery_days > 0
                         )
                       )",
                    [cutoff_ms],
                )?,
            };
            Ok(count)
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Usage metering & quota helpers

    pub async fn project_usage_rows(
        &self,
        project_id: Option<i64>,
    ) -> Result<Vec<ProjectStoreUsage>> {
        self.call(move |conn| {
            let sql = if project_id.is_some() {
                "SELECT id, slug, name FROM projects WHERE id = ?1 ORDER BY id"
            } else {
                "SELECT id, slug, name FROM projects ORDER BY id"
            };
            let mut stmt = conn.prepare(sql)?;
            let projects: Vec<(i64, String, String)> = match project_id {
                Some(pid) => stmt
                    .query_map([pid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<rusqlite::Result<_>>()?,
                None => stmt
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                    .collect::<rusqlite::Result<_>>()?,
            };
            let mut out = Vec::with_capacity(projects.len());
            for (pid, slug, name) in projects {
                let mut rstmt =
                    conn.prepare("SELECT id FROM repos WHERE project_id = ?1 ORDER BY id")?;
                let repo_ids: Vec<i64> = rstmt
                    .query_map([pid], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                let repos_count = repo_ids.len() as i64;
                let active_runs_count: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM pipeline_runs r
                     JOIN repos rp ON rp.id = r.repo_id
                     WHERE rp.project_id = ?1 AND r.status IN ('queued', 'running', 'waiting')",
                    [pid],
                    |r| r.get(0),
                )?;
                let total_runs_count: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM pipeline_runs r
                     JOIN repos rp ON rp.id = r.repo_id
                     WHERE rp.project_id = ?1",
                    [pid],
                    |r| r.get(0),
                )?;
                let workspaces_count: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM workspaces w
                     JOIN repos rp ON rp.id = w.repo_id
                     WHERE rp.project_id = ?1 AND w.status != 'deleting'",
                    [pid],
                    |r| r.get(0),
                )?;
                let lfs_bytes: i64 = conn.query_row(
                    "SELECT COALESCE(SUM(o.size), 0) FROM lfs_objects o
                     JOIN repos rp ON rp.id = o.repo_id WHERE rp.project_id = ?1",
                    [pid],
                    |r| r.get(0),
                )?;
                let registry_bytes: i64 = conn.query_row(
                    "SELECT COALESCE(SUM(m.total_size), 0)
                     FROM manifests m JOIN images i ON i.id = m.image_id
                     WHERE i.project_id = ?1",
                    [pid],
                    |r| r.get(0),
                )?;
                let build_files_bytes: i64 = conn.query_row(
                    "SELECT COALESCE(SUM(f.size), 0) FROM build_files f
                     WHERE f.run_id IN (
                         SELECT r.id FROM pipeline_runs r JOIN repos rp ON rp.id = r.repo_id
                         WHERE rp.project_id = ?1
                     ) OR f.cache_id IN (
                         SELECT c.id FROM pipeline_caches c JOIN repos rp ON rp.id = c.repo_id
                         WHERE rp.project_id = ?1
                     )",
                    [pid],
                    |r| r.get(0),
                )?;
                let snapshot_bytes: i64 = conn.query_row(
                    "SELECT COALESCE(SUM(s.size_bytes), 0) FROM workspace_snapshots s
                     JOIN repos rp ON rp.id = s.repo_id
                     WHERE rp.project_id = ?1",
                    [pid],
                    |r| r.get(0),
                )?;
                out.push(ProjectStoreUsage {
                    project_id: pid,
                    project_slug: slug,
                    project_name: name,
                    repos_count,
                    repo_ids,
                    active_runs_count,
                    total_runs_count,
                    workspaces_count,
                    lfs_bytes,
                    registry_bytes,
                    build_files_bytes,
                    snapshot_bytes,
                });
            }
            Ok(out)
        })
        .await
    }

    pub async fn running_runs_in_project(&self, project_id: i64) -> Result<i64> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM pipeline_runs r
                 JOIN repos rp ON rp.id = r.repo_id
                 WHERE rp.project_id = ?1 AND r.status = 'running'",
                [project_id],
                |r| r.get(0),
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn project_lfs_digests(&self, repo_id: i64) -> Result<Vec<(String, i64)>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare("SELECT oid, size FROM lfs_objects WHERE repo_id = ?1")?;
            let rows = stmt.query_map([repo_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn update_repo_metadata(
        &self,
        repo_id: i64,
        description: &str,
        default_branch: &str,
    ) -> Result<()> {
        let description = description.to_string();
        let default_branch = default_branch.to_string();
        self.call(move |conn| {
            conn.execute(
                "UPDATE repos SET description = ?2, default_branch = ?3 WHERE id = ?1",
                params![repo_id, description, default_branch],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn system_db_stats(
        &self,
        online_cutoff_ms: i64,
        day_ago_ms: i64,
    ) -> Result<SystemDbStats> {
        self.call(move |conn| {
            let mut mstmt = conn.prepare("SELECT name FROM schema_migrations ORDER BY name")?;
            let migrations: Vec<String> = mstmt
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            let schema_version = migrations.last().cloned().unwrap_or_default();
            let journal: String = conn.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
            let fk: i64 = conn.pragma_query_value(None, "foreign_keys", |r| r.get(0))?;
            let quick: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
            let users_count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
            let projects_count: i64 = conn.query_row("SELECT COUNT(*) FROM projects", [], |r| r.get(0))?;
            let repos_count: i64 = conn.query_row("SELECT COUNT(*) FROM repos", [], |r| r.get(0))?;
            let total_runners: i64 = conn.query_row("SELECT COUNT(*) FROM runners", [], |r| r.get(0))?;
            let online_runners: i64 = conn.query_row(
                "SELECT COUNT(*) FROM runners WHERE last_seen_at IS NOT NULL AND last_seen_at >= ?1",
                [online_cutoff_ms],
                |r| r.get(0),
            )?;
            let paused_runners: i64 = conn.query_row(
                "SELECT COUNT(*) FROM runners WHERE paused = 1",
                [],
                |r| r.get(0),
            )?;
            let active_webhooks: i64 = conn.query_row(
                "SELECT COUNT(*) FROM webhooks WHERE active = 1",
                [],
                |r| r.get(0),
            )?;
            let pending_deliveries: i64 = conn.query_row(
                "SELECT COUNT(*) FROM webhook_deliveries WHERE status IN ('pending', 'retry')",
                [],
                |r| r.get(0),
            )?;
            let failed_deliveries_24h: i64 = conn.query_row(
                "SELECT COUNT(*) FROM webhook_deliveries WHERE status = 'failed' AND created_at >= ?1",
                [day_ago_ms],
                |r| r.get(0),
            )?;
            let enabled_sso_providers: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sso_providers WHERE enabled = 1",
                [],
                |r| r.get(0),
            )?;
            Ok(SystemDbStats {
                migrations,
                schema_version,
                wal_mode: journal.eq_ignore_ascii_case("wal"),
                foreign_keys: fk != 0,
                integrity_ok: quick.eq_ignore_ascii_case("ok"),
                users_count,
                projects_count,
                repos_count,
                total_runners,
                online_runners,
                paused_runners,
                active_webhooks,
                pending_deliveries,
                failed_deliveries_24h,
                enabled_sso_providers,
            })
        })
        .await
    }
}

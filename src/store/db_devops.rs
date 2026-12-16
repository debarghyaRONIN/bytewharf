//! Persistence for Phase 24 Database DevOps: environments, schema versions, pipelines,
//! deployments, approvals, drift history, and deployment audit trails.

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::{Value, json};

use super::{Result, Store, StoreError, conflict, now_millis};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DbEnvironment {
    pub id: i64,
    pub project_id: i64,
    pub slug: String,
    pub name: String,
    pub dialect: String,
    pub environment_id: Option<i64>,
    pub connection_mode: String,
    pub connection_url: String,
    pub has_credentials: bool,
    pub requires_approval: bool,
    pub auto_rollback: bool,
    pub current_version: String,
    pub schema_snapshot: Value,
    pub status: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DbSchemaVersion {
    pub id: i64,
    pub project_id: i64,
    pub version: String,
    pub name: String,
    pub description: String,
    pub up_sql: String,
    pub down_sql: String,
    pub test_sql: String,
    pub checksum_sha256: String,
    pub validation_status: String,
    pub validation_issues: Value,
    pub allow_destructive: bool,
    pub author_id: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DbPipeline {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub description: String,
    pub stages: Vec<i64>,
    pub require_tests: bool,
    pub stop_on_drift: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DbDeployment {
    pub id: i64,
    pub project_id: i64,
    pub db_env_id: i64,
    pub schema_version_id: i64,
    pub pipeline_id: Option<i64>,
    pub version: String,
    pub direction: String,
    pub status: String,
    pub validation_report: Value,
    pub test_results: Value,
    pub rows_affected: i64,
    pub duration_ms: i64,
    pub error_message: String,
    pub triggered_by: Option<i64>,
    pub approved_by: Option<i64>,
    pub started_at: i64,
    pub finished_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DbDriftEvent {
    pub id: i64,
    pub project_id: i64,
    pub db_env_id: i64,
    pub drifted: bool,
    pub diff: Value,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DbAuditEvent {
    pub id: i64,
    pub project_id: i64,
    pub db_env_id: Option<i64>,
    pub actor_id: Option<i64>,
    pub actor_username: String,
    pub action: String,
    pub target_version: String,
    pub details: Value,
    pub created_at: i64,
}

fn db_env_row(r: &Row) -> rusqlite::Result<DbEnvironment> {
    let snap: String = r.get(12)?;
    Ok(DbEnvironment {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        dialect: r.get(4)?,
        environment_id: r.get(5)?,
        connection_mode: r.get(6)?,
        connection_url: r.get(7)?,
        has_credentials: r.get::<_, i64>(8)? != 0,
        requires_approval: r.get::<_, i64>(9)? != 0,
        auto_rollback: r.get::<_, i64>(10)? != 0,
        current_version: r.get(11)?,
        schema_snapshot: serde_json::from_str(&snap).unwrap_or_else(|_| json!({})),
        status: r.get(13)?,
        created_at: r.get(14)?,
        updated_at: r.get(15)?,
    })
}

fn ver_row(r: &Row) -> rusqlite::Result<DbSchemaVersion> {
    let issues: String = r.get(10)?;
    Ok(DbSchemaVersion {
        id: r.get(0)?,
        project_id: r.get(1)?,
        version: r.get(2)?,
        name: r.get(3)?,
        description: r.get(4)?,
        up_sql: r.get(5)?,
        down_sql: r.get(6)?,
        test_sql: r.get(7)?,
        checksum_sha256: r.get(8)?,
        validation_status: r.get(9)?,
        validation_issues: serde_json::from_str(&issues).unwrap_or(Value::Array(vec![])),
        allow_destructive: r.get::<_, i64>(11)? != 0,
        author_id: r.get(12)?,
        created_at: r.get(13)?,
    })
}

fn pipe_row(r: &Row) -> rusqlite::Result<DbPipeline> {
    let st: String = r.get(4)?;
    Ok(DbPipeline {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        description: r.get(3)?,
        stages: serde_json::from_str(&st).unwrap_or_default(),
        require_tests: r.get::<_, i64>(5)? != 0,
        stop_on_drift: r.get::<_, i64>(6)? != 0,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

fn dep_row_exact(r: &Row) -> rusqlite::Result<DbDeployment> {
    let vr: String = r.get(8)?;
    let tr: String = r.get(9)?;
    Ok(DbDeployment {
        id: r.get(0)?,
        project_id: r.get(1)?,
        db_env_id: r.get(2)?,
        schema_version_id: r.get(3)?,
        pipeline_id: r.get(4)?,
        version: r.get(5)?,
        direction: r.get(6)?,
        status: r.get(7)?,
        validation_report: serde_json::from_str(&vr).unwrap_or_else(|_| json!({})),
        test_results: serde_json::from_str(&tr).unwrap_or_else(|_| json!({})),
        rows_affected: r.get(10)?,
        duration_ms: r.get(11)?,
        error_message: r.get(12)?,
        triggered_by: r.get(13)?,
        approved_by: r.get(14)?,
        started_at: r.get(15)?,
        finished_at: r.get(16)?,
    })
}

const DB_ENV_COLS: &str = "id, project_id, slug, name, dialect, environment_id, connection_mode, connection_url, has_credentials, requires_approval, auto_rollback, current_version, schema_snapshot_json, status, created_at, updated_at";
const DB_VER_COLS: &str = "id, project_id, version, name, description, up_sql, down_sql, test_sql, checksum_sha256, validation_status, validation_issues_json, allow_destructive, author_id, created_at";
const DB_DEP_COLS: &str = "id, project_id, db_env_id, schema_version_id, pipeline_id, version, direction, status, validation_report_json, test_results_json, rows_affected, duration_ms, error_message, triggered_by, approved_by, started_at, finished_at";

impl Store {
    #[allow(clippy::too_many_arguments)]
    pub async fn create_db_environment(
        &self,
        project_id: i64,
        slug: String,
        name: String,
        dialect: String,
        environment_id: Option<i64>,
        connection_mode: String,
        connection_url: String,
        requires_approval: bool,
        auto_rollback: bool,
    ) -> Result<DbEnvironment> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO db_environments (
                    project_id, slug, name, dialect, environment_id, connection_mode,
                    connection_url, requires_approval, auto_rollback, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
                params![
                    project_id,
                    slug,
                    name,
                    dialect,
                    environment_id,
                    connection_mode,
                    connection_url,
                    i64::from(requires_approval),
                    i64::from(auto_rollback),
                    now
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {DB_ENV_COLS} FROM db_environments WHERE id = ?1"),
                [id],
                db_env_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_db_environments(&self, project_id: i64) -> Result<Vec<DbEnvironment>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {DB_ENV_COLS} FROM db_environments WHERE project_id = ?1 ORDER BY id"
            ))?;
            let rows = stmt.query_map([project_id], db_env_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_db_environment(&self, project_id: i64, id: i64) -> Result<DbEnvironment> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {DB_ENV_COLS} FROM db_environments WHERE id = ?1 AND project_id = ?2"
                ),
                params![id, project_id],
                db_env_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn update_db_environment_state(
        &self,
        id: i64,
        current_version: Option<String>,
        schema_snapshot: Option<Value>,
        status: &str,
    ) -> Result<()> {
        let status = status.to_string();
        self.call(move |conn| {
            let now = now_millis();
            let snap_s =
                schema_snapshot.map(|v| serde_json::to_string(&v).unwrap_or_else(|_| "{}".into()));
            conn.execute(
                "UPDATE db_environments SET
                    current_version = COALESCE(?2, current_version),
                    schema_snapshot_json = COALESCE(?3, schema_snapshot_json),
                    status = ?4,
                    updated_at = ?5
                 WHERE id = ?1",
                params![id, current_version, snap_s, status, now],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn delete_db_environment(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM db_environments WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_db_schema_version(
        &self,
        project_id: i64,
        version: String,
        name: String,
        description: String,
        up_sql: String,
        down_sql: String,
        test_sql: String,
        checksum_sha256: String,
        validation_status: String,
        validation_issues: Value,
        allow_destructive: bool,
        author_id: Option<i64>,
    ) -> Result<DbSchemaVersion> {
        self.call(move |conn| {
            let now = now_millis();
            let iss_s = serde_json::to_string(&validation_issues).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO db_schema_versions (
                    project_id, version, name, description, up_sql, down_sql, test_sql,
                    checksum_sha256, validation_status, validation_issues_json, allow_destructive,
                    author_id, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    project_id,
                    version,
                    name,
                    description,
                    up_sql,
                    down_sql,
                    test_sql,
                    checksum_sha256,
                    validation_status,
                    iss_s,
                    i64::from(allow_destructive),
                    author_id,
                    now
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {DB_VER_COLS} FROM db_schema_versions WHERE id = ?1"),
                [id],
                ver_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_db_schema_versions(&self, project_id: i64) -> Result<Vec<DbSchemaVersion>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {DB_VER_COLS} FROM db_schema_versions WHERE project_id = ?1 ORDER BY id DESC"
            ))?;
            let rows = stmt.query_map([project_id], ver_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_db_schema_version(&self, project_id: i64, id: i64) -> Result<DbSchemaVersion> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {DB_VER_COLS} FROM db_schema_versions WHERE id = ?1 AND project_id = ?2"
                ),
                params![id, project_id],
                ver_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn find_db_schema_by_version(
        &self,
        project_id: i64,
        version: &str,
    ) -> Result<DbSchemaVersion> {
        let version = version.to_string();
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {DB_VER_COLS} FROM db_schema_versions WHERE project_id = ?1 AND version = ?2"),
                params![project_id, version],
                ver_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn create_db_pipeline(
        &self,
        project_id: i64,
        name: String,
        description: String,
        stages: Vec<i64>,
        require_tests: bool,
        stop_on_drift: bool,
    ) -> Result<DbPipeline> {
        self.call(move |conn| {
            let now = now_millis();
            let st_s = serde_json::to_string(&stages).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO db_pipelines (project_id, name, description, stages_json, require_tests, stop_on_drift, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                params![project_id, name, description, st_s, i64::from(require_tests), i64::from(stop_on_drift), now],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, name, description, stages_json, require_tests, stop_on_drift, created_at, updated_at
                 FROM db_pipelines WHERE id = ?1",
                [id],
                pipe_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_db_pipelines(&self, project_id: i64) -> Result<Vec<DbPipeline>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, name, description, stages_json, require_tests, stop_on_drift, created_at, updated_at
                 FROM db_pipelines WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], pipe_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_db_pipeline(&self, project_id: i64, id: i64) -> Result<DbPipeline> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, name, description, stages_json, require_tests, stop_on_drift, created_at, updated_at
                 FROM db_pipelines WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
                pipe_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_db_deployment(
        &self,
        project_id: i64,
        db_env_id: i64,
        schema_version_id: i64,
        pipeline_id: Option<i64>,
        version: String,
        direction: &str,
        status: &str,
        validation_report: Value,
        test_results: Value,
        rows_affected: i64,
        duration_ms: i64,
        error_message: String,
        triggered_by: Option<i64>,
        approved_by: Option<i64>,
    ) -> Result<DbDeployment> {
        let direction = direction.to_string();
        let status = status.to_string();
        self.call(move |conn| {
            let now = now_millis();
            let vr_s = serde_json::to_string(&validation_report).unwrap_or_else(|_| "{}".into());
            let tr_s = serde_json::to_string(&test_results).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO db_deployments (
                    project_id, db_env_id, schema_version_id, pipeline_id, version, direction, status,
                    validation_report_json, test_results_json, rows_affected, duration_ms, error_message,
                    triggered_by, approved_by, started_at, finished_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15)",
                params![
                    project_id, db_env_id, schema_version_id, pipeline_id, version, direction, status,
                    vr_s, tr_s, rows_affected, duration_ms, error_message, triggered_by, approved_by, now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {DB_DEP_COLS} FROM db_deployments WHERE id = ?1"),
                [id],
                dep_row_exact,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn get_db_deployment(&self, project_id: i64, id: i64) -> Result<DbDeployment> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {DB_DEP_COLS} FROM db_deployments WHERE id = ?1 AND project_id = ?2"
                ),
                params![id, project_id],
                dep_row_exact,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_db_deployment(
        &self,
        id: i64,
        status: &str,
        rows_affected: i64,
        error_message: String,
        approved_by: Option<i64>,
    ) -> Result<DbDeployment> {
        let status = status.to_string();
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "UPDATE db_deployments SET status = ?2, rows_affected = ?3, error_message = ?4, approved_by = COALESCE(?5, approved_by), finished_at = ?6 WHERE id = ?1",
                params![id, status, rows_affected, error_message, approved_by, now],
            )?;
            conn.query_row(
                &format!("SELECT {DB_DEP_COLS} FROM db_deployments WHERE id = ?1"),
                [id],
                dep_row_exact,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_db_deployments(&self, project_id: i64) -> Result<Vec<DbDeployment>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {DB_DEP_COLS} FROM db_deployments WHERE project_id = ?1 ORDER BY id DESC LIMIT 100"
            ))?;
            let rows = stmt.query_map([project_id], dep_row_exact)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn insert_db_drift_event(
        &self,
        project_id: i64,
        db_env_id: i64,
        drifted: bool,
        diff: Value,
    ) -> Result<DbDriftEvent> {
        self.call(move |conn| {
            let now = now_millis();
            let ds = serde_json::to_string(&diff).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO db_drift_events (project_id, db_env_id, drifted, diff_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![project_id, db_env_id, i64::from(drifted), ds, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, db_env_id, drifted, diff_json, created_at FROM db_drift_events WHERE id = ?1",
                [id],
                |r| {
                    let s: String = r.get(4)?;
                    Ok(DbDriftEvent {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        db_env_id: r.get(2)?,
                        drifted: r.get::<_, i64>(3)? != 0,
                        diff: serde_json::from_str(&s).unwrap_or(Value::Array(vec![])),
                        created_at: r.get(5)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record_db_audit(
        &self,
        project_id: i64,
        db_env_id: Option<i64>,
        actor_id: Option<i64>,
        actor_username: String,
        action: &str,
        target_version: &str,
        details: Value,
    ) -> Result<DbAuditEvent> {
        let action = action.to_string();
        let target_version = target_version.to_string();
        self.call(move |conn| {
            let now = now_millis();
            let ds = serde_json::to_string(&details).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO db_audit_events (project_id, db_env_id, actor_id, actor_username, action, target_version, details_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![project_id, db_env_id, actor_id, actor_username, action, target_version, ds, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, db_env_id, actor_id, actor_username, action, target_version, details_json, created_at
                 FROM db_audit_events WHERE id = ?1",
                [id],
                |r| {
                    let s: String = r.get(7)?;
                    Ok(DbAuditEvent {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        db_env_id: r.get(2)?,
                        actor_id: r.get(3)?,
                        actor_username: r.get(4)?,
                        action: r.get(5)?,
                        target_version: r.get(6)?,
                        details: serde_json::from_str(&s).unwrap_or_else(|_| json!({})),
                        created_at: r.get(8)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_db_audit(&self, project_id: i64) -> Result<Vec<DbAuditEvent>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, db_env_id, actor_id, actor_username, action, target_version, details_json, created_at
                 FROM db_audit_events WHERE project_id = ?1 ORDER BY id DESC LIMIT 200",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                let s: String = r.get(7)?;
                Ok(DbAuditEvent {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    db_env_id: r.get(2)?,
                    actor_id: r.get(3)?,
                    actor_username: r.get(4)?,
                    action: r.get(5)?,
                    target_version: r.get(6)?,
                    details: serde_json::from_str(&s).unwrap_or_else(|_| json!({})),
                    created_at: r.get(8)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }
}

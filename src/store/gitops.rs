//! Persistence for Phase 18 GitOps & Kubernetes CRDs: GitOps apps, sync/drift history,
//! CRD packages/versions/dependencies, CRD cluster installations, and Custom Resources.

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Result, Store, StoreError, conflict, now_millis};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriftItem {
    pub resource: String,
    pub kind: String,
    pub namespace: String,
    pub reason: String,
    #[serde(default)]
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitopsApp {
    pub id: i64,
    pub project_id: i64,
    pub repo_id: i64,
    pub target_id: i64,
    pub environment_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub branch: String,
    pub path: String,
    pub namespace: String,
    pub auto_sync: bool,
    pub prune: bool,
    pub self_heal: bool,
    pub interval_seconds: i64,
    pub sync_status: String,
    pub health_status: String,
    pub last_commit_sha: String,
    pub last_synced_at: Option<i64>,
    pub last_checked_at: Option<i64>,
    pub last_error: String,
    pub drift_summary: Vec<DriftItem>,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct NewGitopsApp {
    pub project_id: i64,
    pub repo_id: i64,
    pub target_id: i64,
    pub environment_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub branch: String,
    pub path: String,
    pub namespace: String,
    pub auto_sync: bool,
    pub prune: bool,
    pub self_heal: bool,
    pub interval_seconds: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GitopsSyncEvent {
    pub id: i64,
    pub app_id: i64,
    pub commit_sha: String,
    pub action: String,
    pub status: String,
    pub resource_count: i64,
    pub drifted_resources: Vec<DriftItem>,
    pub details: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrdDependency {
    pub crd_slug: String,
    pub min_version: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrdPackage {
    pub id: i64,
    pub project_id: i64,
    pub slug: String,
    pub name: String,
    pub group_name: String,
    pub kind: String,
    pub plural: String,
    pub scope: String,
    pub description: String,
    pub latest_version: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrdVersion {
    pub id: i64,
    pub crd_id: i64,
    pub version: String,
    pub crd_yaml: String,
    pub open_api_schema: Value,
    pub dependencies: Vec<CrdDependency>,
    pub validation_ok: bool,
    pub validation_errors: Vec<String>,
    pub published: bool,
    pub created_by: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrdInstallation {
    pub id: i64,
    pub project_id: i64,
    pub crd_id: i64,
    pub crd_slug: String,
    pub target_id: i64,
    pub version: String,
    pub status: String,
    pub last_message: String,
    pub installed_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomResourceRecord {
    pub id: i64,
    pub project_id: i64,
    pub crd_id: i64,
    pub target_id: i64,
    pub namespace: String,
    pub name: String,
    pub cr_yaml: String,
    pub validation_ok: bool,
    pub validation_errors: Vec<String>,
    pub status: String,
    pub last_applied_at: Option<i64>,
    pub last_message: String,
    pub created_at: i64,
    pub updated_at: i64,
}

fn app_from_row(r: &Row) -> rusqlite::Result<GitopsApp> {
    let drift_s: String = r.get(20)?;
    Ok(GitopsApp {
        id: r.get(0)?,
        project_id: r.get(1)?,
        repo_id: r.get(2)?,
        target_id: r.get(3)?,
        environment_id: r.get(4)?,
        slug: r.get(5)?,
        name: r.get(6)?,
        branch: r.get(7)?,
        path: r.get(8)?,
        namespace: r.get(9)?,
        auto_sync: r.get::<_, i64>(10)? != 0,
        prune: r.get::<_, i64>(11)? != 0,
        self_heal: r.get::<_, i64>(12)? != 0,
        interval_seconds: r.get(13)?,
        sync_status: r.get(14)?,
        health_status: r.get(15)?,
        last_commit_sha: r.get(16)?,
        last_synced_at: r.get(17)?,
        last_checked_at: r.get(18)?,
        last_error: r.get(19)?,
        drift_summary: serde_json::from_str(&drift_s).unwrap_or_default(),
        created_at: r.get(21)?,
        updated_at: r.get(22)?,
    })
}

fn sync_event_from_row(r: &Row) -> rusqlite::Result<GitopsSyncEvent> {
    let dr_s: String = r.get(6)?;
    Ok(GitopsSyncEvent {
        id: r.get(0)?,
        app_id: r.get(1)?,
        commit_sha: r.get(2)?,
        action: r.get(3)?,
        status: r.get(4)?,
        resource_count: r.get(5)?,
        drifted_resources: serde_json::from_str(&dr_s).unwrap_or_default(),
        details: r.get(7)?,
        created_at: r.get(8)?,
    })
}

fn crd_from_row(r: &Row) -> rusqlite::Result<CrdPackage> {
    Ok(CrdPackage {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        group_name: r.get(4)?,
        kind: r.get(5)?,
        plural: r.get(6)?,
        scope: r.get(7)?,
        description: r.get(8)?,
        latest_version: r.get(9)?,
        created_at: r.get(10)?,
        updated_at: r.get(11)?,
    })
}

fn crd_ver_from_row(r: &Row) -> rusqlite::Result<CrdVersion> {
    let schema_s: String = r.get(4)?;
    let deps_s: String = r.get(5)?;
    let errs_s: String = r.get(7)?;
    Ok(CrdVersion {
        id: r.get(0)?,
        crd_id: r.get(1)?,
        version: r.get(2)?,
        crd_yaml: r.get(3)?,
        open_api_schema: serde_json::from_str(&schema_s).unwrap_or(Value::Null),
        dependencies: serde_json::from_str(&deps_s).unwrap_or_default(),
        validation_ok: r.get::<_, i64>(6)? != 0,
        validation_errors: serde_json::from_str(&errs_s).unwrap_or_default(),
        published: r.get::<_, i64>(8)? != 0,
        created_by: r.get(9)?,
        created_at: r.get(10)?,
    })
}

fn cr_from_row(r: &Row) -> rusqlite::Result<CustomResourceRecord> {
    let errs_s: String = r.get(8)?;
    Ok(CustomResourceRecord {
        id: r.get(0)?,
        project_id: r.get(1)?,
        crd_id: r.get(2)?,
        target_id: r.get(3)?,
        namespace: r.get(4)?,
        name: r.get(5)?,
        cr_yaml: r.get(6)?,
        validation_ok: r.get::<_, i64>(7)? != 0,
        validation_errors: serde_json::from_str(&errs_s).unwrap_or_default(),
        status: r.get(9)?,
        last_applied_at: r.get(10)?,
        last_message: r.get(11)?,
        created_at: r.get(12)?,
        updated_at: r.get(13)?,
    })
}

const APP_COLS: &str = "id, project_id, repo_id, target_id, environment_id, slug, name, branch,
    path, namespace, auto_sync, prune, self_heal, interval_seconds, sync_status, health_status,
    last_commit_sha, last_synced_at, last_checked_at, last_error, drift_summary_json,
    created_at, updated_at FROM gitops_apps";

impl Store {
    // -----------------------------------------------------------------------------------------
    // GitOps apps & reconciliation

    pub async fn list_gitops_apps(&self, project_id: i64) -> Result<Vec<GitopsApp>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {APP_COLS} WHERE project_id = ?1 ORDER BY name, id"
            ))?;
            let rows = stmt.query_map([project_id], app_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn due_gitops_apps(&self, now_ms: i64) -> Result<Vec<GitopsApp>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {APP_COLS}
                 WHERE auto_sync = 1 AND interval_seconds > 0
                   AND (last_checked_at IS NULL OR last_checked_at + interval_seconds * 1000 <= ?1)"
            ))?;
            let rows = stmt.query_map([now_ms], app_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_gitops_app(&self, project_id: i64, id: i64) -> Result<GitopsApp> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {APP_COLS} WHERE id = ?1 AND project_id = ?2"),
                params![id, project_id],
                app_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn create_gitops_app(&self, input: NewGitopsApp) -> Result<GitopsApp> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO gitops_apps (
                    project_id, repo_id, target_id, environment_id, slug, name, branch, path,
                    namespace, auto_sync, prune, self_heal, interval_seconds, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)",
                params![
                    input.project_id,
                    input.repo_id,
                    input.target_id,
                    input.environment_id,
                    input.slug,
                    input.name,
                    input.branch,
                    input.path,
                    input.namespace,
                    i64::from(input.auto_sync),
                    i64::from(input.prune),
                    i64::from(input.self_heal),
                    input.interval_seconds,
                    now,
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {APP_COLS} WHERE id = ?1"),
                [id],
                app_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_gitops_app(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM gitops_apps WHERE id = ?1 AND project_id = ?2",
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
    pub async fn record_gitops_sync(
        &self,
        app_id: i64,
        commit_sha: String,
        action: &str,
        status: &str,
        resource_count: i64,
        drifted: Vec<DriftItem>,
        details: String,
    ) -> Result<(GitopsApp, GitopsSyncEvent)> {
        let action = action.to_string();
        let status = status.to_string();
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let dr_json = serde_json::to_string(&drifted).unwrap_or_else(|_| "[]".into());
            let (sync_st, health_st, last_err) = match status.as_str() {
                "synced" | "remediated" => ("synced", "healthy", ""),
                "out_of_sync" => ("out_of_sync", "degraded", details.as_str()),
                _ => ("error", "degraded", details.as_str()),
            };
            let synced_at = matches!(status.as_str(), "synced" | "remediated").then_some(now);
            tx.execute(
                "UPDATE gitops_apps SET
                    sync_status = ?2,
                    health_status = ?3,
                    last_commit_sha = CASE WHEN ?4 = '' THEN last_commit_sha ELSE ?4 END,
                    last_synced_at = COALESCE(?5, last_synced_at),
                    last_checked_at = ?6,
                    last_error = ?7,
                    drift_summary_json = ?8,
                    updated_at = ?6
                 WHERE id = ?1",
                params![
                    app_id, sync_st, health_st, commit_sha, synced_at, now, last_err, dr_json
                ],
            )?;
            tx.execute(
                "INSERT INTO gitops_sync_events (
                    app_id, commit_sha, action, status, resource_count,
                    drifted_resources_json, details, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    app_id, commit_sha, action, status, resource_count, dr_json, details, now
                ],
            )?;
            let eid = tx.last_insert_rowid();
            tx.commit()?;
            let app = conn.query_row(&format!("SELECT {APP_COLS} WHERE id = ?1"), [app_id], app_from_row)?;
            let ev = conn.query_row(
                "SELECT id, app_id, commit_sha, action, status, resource_count, drifted_resources_json, details, created_at
                 FROM gitops_sync_events WHERE id = ?1",
                [eid],
                sync_event_from_row,
            )?;
            Ok((app, ev))
        })
        .await
    }

    pub async fn list_gitops_events(&self, app_id: i64) -> Result<Vec<GitopsSyncEvent>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, app_id, commit_sha, action, status, resource_count, drifted_resources_json, details, created_at
                 FROM gitops_sync_events WHERE app_id = ?1 ORDER BY id DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([app_id], sync_event_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // CRD packaging, versions, installations & Custom Resources

    pub async fn list_crds(&self, project_id: i64) -> Result<Vec<CrdPackage>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, slug, name, group_name, kind, plural, scope, description,
                        latest_version, created_at, updated_at
                 FROM crd_packages WHERE project_id = ?1 ORDER BY name, id",
            )?;
            let rows = stmt.query_map([project_id], crd_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_crd(&self, project_id: i64, id: i64) -> Result<CrdPackage> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, slug, name, group_name, kind, plural, scope, description,
                        latest_version, created_at, updated_at
                 FROM crd_packages WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
                crd_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_crd_package_and_version(
        &self,
        project_id: i64,
        slug: String,
        name: String,
        group_name: String,
        kind: String,
        plural: String,
        scope: String,
        description: String,
        version: String,
        crd_yaml: String,
        open_api_schema: Value,
        dependencies: Vec<CrdDependency>,
        validation_ok: bool,
        validation_errors: Vec<String>,
        published: bool,
        created_by: Option<i64>,
    ) -> Result<(CrdPackage, CrdVersion)> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let existing: Option<i64> = tx
                .query_row(
                    "SELECT id FROM crd_packages WHERE project_id = ?1 AND slug = ?2",
                    params![project_id, slug],
                    |r| r.get(0),
                )
                .optional()?;
            let crd_id = match existing {
                Some(id) => {
                    tx.execute(
                        "UPDATE crd_packages SET latest_version = ?2, description = ?3, updated_at = ?4 WHERE id = ?1",
                        params![id, version, description, now],
                    )?;
                    id
                }
                None => {
                    tx.execute(
                        "INSERT INTO crd_packages (
                            project_id, slug, name, group_name, kind, plural, scope, description,
                            latest_version, created_at, updated_at
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
                        params![
                            project_id, slug, name, group_name, kind, plural, scope, description, version, now
                        ],
                    )
                    .map_err(conflict)?;
                    tx.last_insert_rowid()
                }
            };
            let schema_s = serde_json::to_string(&open_api_schema).unwrap_or_else(|_| "{}".into());
            let deps_s = serde_json::to_string(&dependencies).unwrap_or_else(|_| "[]".into());
            let errs_s = serde_json::to_string(&validation_errors).unwrap_or_else(|_| "[]".into());
            tx.execute(
                "INSERT INTO crd_versions (
                    crd_id, version, crd_yaml, open_api_schema_json, dependencies_json,
                    validation_ok, validation_errors_json, published, created_by, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    crd_id,
                    version,
                    crd_yaml,
                    schema_s,
                    deps_s,
                    i64::from(validation_ok),
                    errs_s,
                    i64::from(published),
                    created_by,
                    now,
                ],
            )
            .map_err(conflict)?;
            let vid = tx.last_insert_rowid();
            tx.commit()?;
            let crd = conn.query_row(
                "SELECT id, project_id, slug, name, group_name, kind, plural, scope, description,
                        latest_version, created_at, updated_at
                 FROM crd_packages WHERE id = ?1",
                [crd_id],
                crd_from_row,
            )?;
            let ver = conn.query_row(
                "SELECT id, crd_id, version, crd_yaml, open_api_schema_json, dependencies_json,
                        validation_ok, validation_errors_json, published, created_by, created_at
                 FROM crd_versions WHERE id = ?1",
                [vid],
                crd_ver_from_row,
            )?;
            Ok((crd, ver))
        })
        .await
    }

    pub async fn list_crd_versions(&self, crd_id: i64) -> Result<Vec<CrdVersion>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, crd_id, version, crd_yaml, open_api_schema_json, dependencies_json,
                        validation_ok, validation_errors_json, published, created_by, created_at
                 FROM crd_versions WHERE crd_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([crd_id], crd_ver_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_crd_version(&self, crd_id: i64, version: &str) -> Result<CrdVersion> {
        let version = version.to_string();
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, crd_id, version, crd_yaml, open_api_schema_json, dependencies_json,
                        validation_ok, validation_errors_json, published, created_by, created_at
                 FROM crd_versions WHERE crd_id = ?1 AND version = ?2",
                params![crd_id, version],
                crd_ver_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn publish_crd_version(&self, crd_id: i64, version: &str) -> Result<CrdVersion> {
        let version = version.to_string();
        self.call(move |conn| {
            let n = conn.execute(
                "UPDATE crd_versions SET published = 1 WHERE crd_id = ?1 AND version = ?2",
                params![crd_id, version],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                "SELECT id, crd_id, version, crd_yaml, open_api_schema_json, dependencies_json,
                        validation_ok, validation_errors_json, published, created_by, created_at
                 FROM crd_versions WHERE crd_id = ?1 AND version = ?2",
                params![crd_id, version],
                crd_ver_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_crd_installations(
        &self,
        project_id: i64,
        target_id: Option<i64>,
    ) -> Result<Vec<CrdInstallation>> {
        self.call(move |conn| {
            let mut stmt = match target_id {
                Some(_) => conn.prepare(
                    "SELECT i.id, i.project_id, i.crd_id, c.slug, i.target_id, i.version, i.status, i.last_message, i.installed_at, i.updated_at
                     FROM crd_installations i JOIN crd_packages c ON c.id = i.crd_id
                     WHERE i.project_id = ?1 AND i.target_id = ?2 ORDER BY i.id DESC",
                )?,
                None => conn.prepare(
                    "SELECT i.id, i.project_id, i.crd_id, c.slug, i.target_id, i.version, i.status, i.last_message, i.installed_at, i.updated_at
                     FROM crd_installations i JOIN crd_packages c ON c.id = i.crd_id
                     WHERE i.project_id = ?1 ORDER BY i.id DESC",
                )?,
            };
            let mapper = |r: &Row| {
                Ok(CrdInstallation {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    crd_id: r.get(2)?,
                    crd_slug: r.get(3)?,
                    target_id: r.get(4)?,
                    version: r.get(5)?,
                    status: r.get(6)?,
                    last_message: r.get(7)?,
                    installed_at: r.get(8)?,
                    updated_at: r.get(9)?,
                })
            };
            let rows = match target_id {
                Some(tid) => stmt.query_map(params![project_id, tid], mapper)?,
                None => stmt.query_map([project_id], mapper)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn record_crd_installation(
        &self,
        project_id: i64,
        crd_id: i64,
        target_id: i64,
        version: String,
        status: &str,
        message: String,
    ) -> Result<CrdInstallation> {
        let status = status.to_string();
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO crd_installations (project_id, crd_id, target_id, version, status, last_message, installed_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
                 ON CONFLICT (crd_id, target_id) DO UPDATE SET
                    version = excluded.version,
                    status = excluded.status,
                    last_message = excluded.last_message,
                    updated_at = excluded.updated_at",
                params![project_id, crd_id, target_id, version, status, message, now],
            )?;
            conn.query_row(
                "SELECT i.id, i.project_id, i.crd_id, c.slug, i.target_id, i.version, i.status, i.last_message, i.installed_at, i.updated_at
                 FROM crd_installations i JOIN crd_packages c ON c.id = i.crd_id
                 WHERE i.crd_id = ?1 AND i.target_id = ?2",
                params![crd_id, target_id],
                |r| {
                    Ok(CrdInstallation {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        crd_id: r.get(2)?,
                        crd_slug: r.get(3)?,
                        target_id: r.get(4)?,
                        version: r.get(5)?,
                        status: r.get(6)?,
                        last_message: r.get(7)?,
                        installed_at: r.get(8)?,
                        updated_at: r.get(9)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_crd_package(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM crd_packages WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn list_custom_resources(
        &self,
        project_id: i64,
    ) -> Result<Vec<CustomResourceRecord>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, crd_id, target_id, namespace, name, cr_yaml,
                        validation_ok, validation_errors_json, status, last_applied_at, last_message,
                        created_at, updated_at
                 FROM custom_resources WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], cr_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_custom_resource(
        &self,
        project_id: i64,
        crd_id: i64,
        target_id: i64,
        namespace: String,
        name: String,
        cr_yaml: String,
        validation_ok: bool,
        validation_errors: Vec<String>,
        status: &str,
        applied: bool,
        message: String,
    ) -> Result<CustomResourceRecord> {
        let status = status.to_string();
        self.call(move |conn| {
            let now = now_millis();
            let applied_at = applied.then_some(now);
            let errs_s = serde_json::to_string(&validation_errors).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO custom_resources (
                    project_id, crd_id, target_id, namespace, name, cr_yaml, validation_ok,
                    validation_errors_json, status, last_applied_at, last_message, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)
                 ON CONFLICT (project_id, target_id, crd_id, namespace, name) DO UPDATE SET
                    cr_yaml = excluded.cr_yaml,
                    validation_ok = excluded.validation_ok,
                    validation_errors_json = excluded.validation_errors_json,
                    status = excluded.status,
                    last_applied_at = COALESCE(excluded.last_applied_at, last_applied_at),
                    last_message = excluded.last_message,
                    updated_at = excluded.updated_at",
                params![
                    project_id,
                    crd_id,
                    target_id,
                    namespace,
                    name,
                    cr_yaml,
                    i64::from(validation_ok),
                    errs_s,
                    status,
                    applied_at,
                    message,
                    now,
                ],
            )?;
            conn.query_row(
                "SELECT id, project_id, crd_id, target_id, namespace, name, cr_yaml,
                        validation_ok, validation_errors_json, status, last_applied_at, last_message,
                        created_at, updated_at
                 FROM custom_resources
                 WHERE project_id = ?1 AND target_id = ?2 AND crd_id = ?3 AND namespace = ?4 AND name = ?5",
                params![project_id, target_id, crd_id, namespace, name],
                cr_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }
}

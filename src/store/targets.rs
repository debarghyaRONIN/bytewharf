//! Persistence for Phase 16 Deployment Targets: Kubernetes/Docker/SSH/Cloud targets,
//! Helm releases & revision history, and Kubernetes manifests.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Result, Store, StoreError, conflict, now_millis};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentTarget {
    pub id: i64,
    pub project_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub description: String,
    pub config: Value,
    pub labels: Vec<String>,
    pub has_credentials: bool,
    pub status: String,
    pub status_message: String,
    pub last_checked_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct NewDeploymentTarget {
    pub project_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub description: String,
    pub config: Value,
    pub labels: Vec<String>,
    pub credentials_ciphertext: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HelmRelease {
    pub id: i64,
    pub project_id: i64,
    pub environment_id: Option<i64>,
    pub target_id: i64,
    pub name: String,
    pub namespace: String,
    pub chart: String,
    pub version: String,
    pub values_yaml: String,
    pub env_values: BTreeMap<String, String>,
    pub revision: i64,
    pub status: String,
    pub notes: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HelmRevision {
    pub id: i64,
    pub release_id: i64,
    pub revision: i64,
    pub chart: String,
    pub version: String,
    pub values_yaml: String,
    pub manifest_rendered: String,
    pub action: String,
    pub status: String,
    pub deployed_by: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestIssue {
    pub document: usize,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KubeManifest {
    pub id: i64,
    pub project_id: i64,
    pub environment_id: Option<i64>,
    pub target_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub namespace: String,
    pub manifest_yaml: String,
    pub validation_ok: bool,
    pub validation_errors: Vec<ManifestIssue>,
    pub last_applied_at: Option<i64>,
    pub last_applied_status: String,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct NewKubeManifest {
    pub project_id: i64,
    pub environment_id: Option<i64>,
    pub target_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub namespace: String,
    pub manifest_yaml: String,
    pub validation_ok: bool,
    pub validation_errors: Vec<ManifestIssue>,
}

fn target_from_row(r: &Row) -> rusqlite::Result<DeploymentTarget> {
    let cfg_s: String = r.get(6)?;
    let lbl_s: String = r.get(7)?;
    Ok(DeploymentTarget {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        kind: r.get(4)?,
        description: r.get(5)?,
        config: serde_json::from_str(&cfg_s).unwrap_or(Value::Object(Default::default())),
        labels: serde_json::from_str(&lbl_s).unwrap_or_default(),
        has_credentials: r.get::<_, i64>(8)? != 0,
        status: r.get(9)?,
        status_message: r.get(10)?,
        last_checked_at: r.get(11)?,
        created_at: r.get(12)?,
        updated_at: r.get(13)?,
    })
}

fn helm_from_row(r: &Row) -> rusqlite::Result<HelmRelease> {
    let ev: String = r.get(9)?;
    Ok(HelmRelease {
        id: r.get(0)?,
        project_id: r.get(1)?,
        environment_id: r.get(2)?,
        target_id: r.get(3)?,
        name: r.get(4)?,
        namespace: r.get(5)?,
        chart: r.get(6)?,
        version: r.get(7)?,
        values_yaml: r.get(8)?,
        env_values: serde_json::from_str(&ev).unwrap_or_default(),
        revision: r.get(10)?,
        status: r.get(11)?,
        notes: r.get(12)?,
        created_at: r.get(13)?,
        updated_at: r.get(14)?,
    })
}

fn helm_rev_from_row(r: &Row) -> rusqlite::Result<HelmRevision> {
    Ok(HelmRevision {
        id: r.get(0)?,
        release_id: r.get(1)?,
        revision: r.get(2)?,
        chart: r.get(3)?,
        version: r.get(4)?,
        values_yaml: r.get(5)?,
        manifest_rendered: r.get(6)?,
        action: r.get(7)?,
        status: r.get(8)?,
        deployed_by: r.get(9)?,
        created_at: r.get(10)?,
    })
}

fn manifest_from_row(r: &Row) -> rusqlite::Result<KubeManifest> {
    let errs: String = r.get(9)?;
    Ok(KubeManifest {
        id: r.get(0)?,
        project_id: r.get(1)?,
        environment_id: r.get(2)?,
        target_id: r.get(3)?,
        slug: r.get(4)?,
        name: r.get(5)?,
        namespace: r.get(6)?,
        manifest_yaml: r.get(7)?,
        validation_ok: r.get::<_, i64>(8)? != 0,
        validation_errors: serde_json::from_str(&errs).unwrap_or_default(),
        last_applied_at: r.get(10)?,
        last_applied_status: r.get(11)?,
        created_at: r.get(12)?,
        updated_at: r.get(13)?,
    })
}

const TARGET_COLS: &str = "id, project_id, slug, name, kind, description, config_json, labels_json,
    has_credentials, status, status_message, last_checked_at, created_at, updated_at
    FROM deployment_targets";

const HELM_COLS: &str =
    "id, project_id, environment_id, target_id, name, namespace, chart, version,
    values_yaml, env_values_json, revision, status, notes, created_at, updated_at
    FROM helm_releases";

const MANIFEST_COLS: &str = "id, project_id, environment_id, target_id, slug, name, namespace,
    manifest_yaml, validation_ok, validation_errors_json, last_applied_at, last_applied_status,
    created_at, updated_at FROM kubernetes_manifests";

impl Store {
    // -----------------------------------------------------------------------------------------
    // Deployment targets

    pub async fn list_deployment_targets(
        &self,
        project_id: Option<i64>,
        include_org: bool,
    ) -> Result<Vec<DeploymentTarget>> {
        self.call(move |conn| {
            let mut stmt = match (project_id, include_org) {
                (Some(_), true) => conn.prepare(&format!(
                    "SELECT {TARGET_COLS} WHERE project_id IS NULL OR project_id = ?1 ORDER BY name, id"
                ))?,
                (Some(_), false) => conn.prepare(&format!(
                    "SELECT {TARGET_COLS} WHERE project_id = ?1 ORDER BY name, id"
                ))?,
                (None, _) => conn.prepare(&format!(
                    "SELECT {TARGET_COLS} WHERE project_id IS NULL ORDER BY name, id"
                ))?,
            };
            let rows = match project_id {
                Some(pid) => stmt.query_map([pid], target_from_row)?,
                None => stmt.query_map([], target_from_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_deployment_target(&self, id: i64) -> Result<DeploymentTarget> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {TARGET_COLS} WHERE id = ?1"),
                [id],
                target_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn target_credentials(&self, id: i64) -> Result<Vec<u8>> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT credentials_ciphertext FROM deployment_targets WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn create_deployment_target(
        &self,
        input: NewDeploymentTarget,
    ) -> Result<(DeploymentTarget, bool)> {
        self.call(move |conn| {
            let now = now_millis();
            let cfg = serde_json::to_string(&input.config).unwrap_or_else(|_| "{}".into());
            let lbls = serde_json::to_string(&input.labels).unwrap_or_else(|_| "[]".into());
            let has_creds = input
                .credentials_ciphertext
                .as_ref()
                .is_some_and(|c| !c.is_empty());
            let cipher = input.credentials_ciphertext.unwrap_or_default();
            conn.execute(
                "INSERT INTO deployment_targets (
                    project_id, slug, name, kind, description, config_json, labels_json,
                    credentials_ciphertext, has_credentials, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
                params![
                    input.project_id,
                    input.slug,
                    input.name,
                    input.kind,
                    input.description,
                    cfg,
                    lbls,
                    cipher,
                    i64::from(has_creds),
                    now,
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            let t = conn.query_row(
                &format!("SELECT {TARGET_COLS} WHERE id = ?1"),
                [id],
                target_from_row,
            )?;
            Ok((t, has_creds))
        })
        .await
    }

    pub async fn set_target_credentials(&self, id: i64, cipher: Vec<u8>) -> Result<()> {
        let has = !cipher.is_empty();
        self.call(move |conn| {
            conn.execute(
                "UPDATE deployment_targets SET credentials_ciphertext = ?2, has_credentials = ?3 WHERE id = ?1",
                params![id, cipher, i64::from(has)],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn update_deployment_target(
        &self,
        id: i64,
        input: NewDeploymentTarget,
    ) -> Result<DeploymentTarget> {
        self.call(move |conn| {
            let now = now_millis();
            let cfg = serde_json::to_string(&input.config).unwrap_or_else(|_| "{}".into());
            let lbls = serde_json::to_string(&input.labels).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "UPDATE deployment_targets SET
                    name = ?2, description = ?3, config_json = ?4, labels_json = ?5, updated_at = ?6
                 WHERE id = ?1",
                params![id, input.name, input.description, cfg, lbls, now],
            )?;
            if let Some(c) = input.credentials_ciphertext {
                conn.execute(
                    "UPDATE deployment_targets SET credentials_ciphertext = ?2, has_credentials = ?3 WHERE id = ?1",
                    params![id, c, i64::from(!c.is_empty())],
                )?;
            }
            conn.query_row(&format!("SELECT {TARGET_COLS} WHERE id = ?1"), [id], target_from_row)
                .map_err(Into::into)
        })
        .await
    }

    pub async fn record_target_health(
        &self,
        id: i64,
        status: &str,
        message: String,
    ) -> Result<DeploymentTarget> {
        let status = status.to_string();
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "UPDATE deployment_targets SET status = ?2, status_message = ?3, last_checked_at = ?4 WHERE id = ?1",
                params![id, status, message, now],
            )?;
            conn.query_row(&format!("SELECT {TARGET_COLS} WHERE id = ?1"), [id], target_from_row)
                .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_deployment_target(&self, id: i64, project_id: Option<i64>) -> Result<()> {
        self.call(move |conn| {
            let n = match project_id {
                Some(pid) => conn.execute(
                    "DELETE FROM deployment_targets WHERE id = ?1 AND project_id = ?2",
                    params![id, pid],
                )?,
                None => conn.execute(
                    "DELETE FROM deployment_targets WHERE id = ?1 AND project_id IS NULL",
                    [id],
                )?,
            };
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Helm releases & revisions

    pub async fn list_helm_releases(&self, project_id: i64) -> Result<Vec<HelmRelease>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {HELM_COLS} WHERE project_id = ?1 ORDER BY id DESC"
            ))?;
            let rows = stmt.query_map([project_id], helm_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_helm_release(&self, project_id: i64, id: i64) -> Result<HelmRelease> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {HELM_COLS} WHERE id = ?1 AND project_id = ?2"),
                params![id, project_id],
                helm_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn helm_release_revisions(&self, release_id: i64) -> Result<Vec<HelmRevision>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, release_id, revision, chart, version, values_yaml, manifest_rendered,
                        action, status, deployed_by, created_at
                 FROM helm_release_revisions WHERE release_id = ?1 ORDER BY revision DESC",
            )?;
            let rows = stmt.query_map([release_id], helm_rev_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn install_helm_release(
        &self,
        project_id: i64,
        environment_id: Option<i64>,
        target_id: i64,
        name: String,
        namespace: String,
        chart: String,
        version: String,
        values_yaml: String,
        env_values: BTreeMap<String, String>,
        rendered_manifest: String,
        notes: String,
        deployed_by: Option<i64>,
    ) -> Result<HelmRelease> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let ev_json = serde_json::to_string(&env_values).unwrap_or_else(|_| "{}".into());
            tx.execute(
                "INSERT INTO helm_releases (
                    project_id, environment_id, target_id, name, namespace, chart, version,
                    values_yaml, env_values_json, revision, status, notes, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, 'installed', ?10, ?11, ?11)",
                params![
                    project_id,
                    environment_id,
                    target_id,
                    name,
                    namespace,
                    chart,
                    version,
                    values_yaml,
                    ev_json,
                    notes,
                    now,
                ],
            )
            .map_err(conflict)?;
            let rel_id = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO helm_release_revisions (
                    release_id, revision, chart, version, values_yaml, manifest_rendered,
                    action, status, deployed_by, created_at
                 ) VALUES (?1, 1, ?2, ?3, ?4, ?5, 'install', 'installed', ?6, ?7)",
                params![
                    rel_id,
                    chart,
                    version,
                    values_yaml,
                    rendered_manifest,
                    deployed_by,
                    now
                ],
            )?;
            tx.commit()?;
            conn.query_row(
                &format!("SELECT {HELM_COLS} WHERE id = ?1"),
                [rel_id],
                helm_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn advance_helm_release(
        &self,
        id: i64,
        environment_id: Option<i64>,
        chart: String,
        version: String,
        values_yaml: String,
        env_values: BTreeMap<String, String>,
        rendered_manifest: String,
        action: &str,
        status: &str,
        notes: String,
        deployed_by: Option<i64>,
    ) -> Result<HelmRelease> {
        let action = action.to_string();
        let status = status.to_string();
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let next_rev: i64 = tx.query_row(
                "SELECT revision + 1 FROM helm_releases WHERE id = ?1",
                [id],
                |r| r.get(0),
            )?;
            let ev_json = serde_json::to_string(&env_values).unwrap_or_else(|_| "{}".into());
            tx.execute(
                "UPDATE helm_releases SET
                    environment_id = COALESCE(?2, environment_id),
                    chart = ?3, version = ?4, values_yaml = ?5, env_values_json = ?6,
                    revision = ?7, status = ?8, notes = ?9, updated_at = ?10
                 WHERE id = ?1",
                params![
                    id,
                    environment_id,
                    chart,
                    version,
                    values_yaml,
                    ev_json,
                    next_rev,
                    status,
                    notes,
                    now,
                ],
            )?;
            tx.execute(
                "INSERT INTO helm_release_revisions (
                    release_id, revision, chart, version, values_yaml, manifest_rendered,
                    action, status, deployed_by, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    id,
                    next_rev,
                    chart,
                    version,
                    values_yaml,
                    rendered_manifest,
                    action,
                    status,
                    deployed_by,
                    now,
                ],
            )?;
            tx.commit()?;
            conn.query_row(
                &format!("SELECT {HELM_COLS} WHERE id = ?1"),
                [id],
                helm_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_helm_release(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM helm_releases WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Kubernetes manifests

    pub async fn list_kube_manifests(&self, project_id: i64) -> Result<Vec<KubeManifest>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {MANIFEST_COLS} WHERE project_id = ?1 ORDER BY id DESC"
            ))?;
            let rows = stmt.query_map([project_id], manifest_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_kube_manifest(&self, project_id: i64, id: i64) -> Result<KubeManifest> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {MANIFEST_COLS} WHERE id = ?1 AND project_id = ?2"),
                params![id, project_id],
                manifest_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn create_kube_manifest(&self, input: NewKubeManifest) -> Result<KubeManifest> {
        self.call(move |conn| {
            let now = now_millis();
            let errs =
                serde_json::to_string(&input.validation_errors).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO kubernetes_manifests (
                    project_id, environment_id, target_id, slug, name, namespace,
                    manifest_yaml, validation_ok, validation_errors_json, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
                params![
                    input.project_id,
                    input.environment_id,
                    input.target_id,
                    input.slug,
                    input.name,
                    input.namespace,
                    input.manifest_yaml,
                    i64::from(input.validation_ok),
                    errs,
                    now,
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {MANIFEST_COLS} WHERE id = ?1"),
                [id],
                manifest_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn update_kube_manifest(
        &self,
        id: i64,
        input: NewKubeManifest,
    ) -> Result<KubeManifest> {
        self.call(move |conn| {
            let now = now_millis();
            let errs = serde_json::to_string(&input.validation_errors).unwrap_or_else(|_| "[]".into());
            let n = conn.execute(
                "UPDATE kubernetes_manifests SET
                    environment_id = ?3, target_id = ?4, name = ?5, namespace = ?6,
                    manifest_yaml = ?7, validation_ok = ?8, validation_errors_json = ?9, updated_at = ?10
                 WHERE id = ?1 AND project_id = ?2",
                params![
                    id,
                    input.project_id,
                    input.environment_id,
                    input.target_id,
                    input.name,
                    input.namespace,
                    input.manifest_yaml,
                    i64::from(input.validation_ok),
                    errs,
                    now,
                ],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(&format!("SELECT {MANIFEST_COLS} WHERE id = ?1"), [id], manifest_from_row)
                .map_err(Into::into)
        })
        .await
    }

    pub async fn record_manifest_apply(&self, id: i64, status: String) -> Result<KubeManifest> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "UPDATE kubernetes_manifests SET last_applied_at = ?2, last_applied_status = ?3 WHERE id = ?1",
                params![id, now, status],
            )?;
            conn.query_row(&format!("SELECT {MANIFEST_COLS} WHERE id = ?1"), [id], manifest_from_row)
                .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_kube_manifest(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM kubernetes_manifests WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }
}

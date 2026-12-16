//! Secret connectors (Vault, AWS Secrets Manager, Azure Key Vault) and secret versioning,
//! rotation, and access policies.

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use super::{Result, Store, StoreError, conflict, now_millis};

const MS_PER_DAY: i64 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct SecretPolicy {
    /// Repository slugs (globs allowed) that may read this secret; empty means all in project.
    pub repos: Vec<String>,
    /// Branch names (globs allowed) that may read this secret; empty means all branches.
    pub branches: Vec<String>,
    /// Pipeline trigger events (`push`, `pull_request`, `schedule`, `manual`, `merge_queue`,
    /// `webhook`, `pipeline`); empty means all events.
    pub events: Vec<String>,
    /// Whether `pull_request` runs may read this secret.
    #[serde(default = "default_true")]
    pub allow_pull_requests: bool,
}

fn default_true() -> bool {
    true
}

impl SecretPolicy {
    pub fn allows(&self, repo_slug: &str, branch: &str, event: &str) -> bool {
        if !self.allow_pull_requests && event == "pull_request" {
            return false;
        }
        if !self.repos.is_empty()
            && !self
                .repos
                .iter()
                .any(|p| crate::pipeline::glob_match(p, repo_slug))
        {
            return false;
        }
        if !self.branches.is_empty()
            && !self
                .branches
                .iter()
                .any(|p| crate::pipeline::glob_match(p, branch))
        {
            return false;
        }
        if !self.events.is_empty() && !self.events.iter().any(|e| e == event) {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretConnector {
    pub id: i64,
    pub project_id: Option<i64>,
    pub scope: &'static str,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub auth_mode: String,
    pub config: serde_json::Value,
    #[serde(skip)]
    pub secret: Option<Vec<u8>>,
    pub has_secret: bool,
    pub enabled: bool,
    pub last_tested_at: Option<i64>,
    pub last_status: Option<String>,
    pub last_error: String,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct ConnectorInput {
    pub project_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub auth_mode: String,
    pub config: serde_json::Value,
    /// `None` keeps the stored secret on update.
    pub secret: Option<Vec<u8>>,
    pub enabled: bool,
}

const CONNECTOR_COLUMNS: &str =
    "id, project_id, slug, name, kind, auth_mode, config, secret, enabled,
    last_tested_at, last_status, last_error, created_at, updated_at";

fn connector_row(r: &Row) -> rusqlite::Result<SecretConnector> {
    let project_id: Option<i64> = r.get(1)?;
    let secret: Option<Vec<u8>> = r.get(7)?;
    Ok(SecretConnector {
        id: r.get(0)?,
        project_id,
        scope: if project_id.is_some() {
            "project"
        } else {
            "org"
        },
        slug: r.get(2)?,
        name: r.get(3)?,
        kind: r.get(4)?,
        auth_mode: r.get(5)?,
        config: serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or_default(),
        has_secret: secret.as_ref().is_some_and(|s| !s.is_empty()),
        secret,
        enabled: r.get(8)?,
        last_tested_at: r.get(9)?,
        last_status: r.get(10)?,
        last_error: r.get(11)?,
        created_at: r.get(12)?,
        updated_at: r.get(13)?,
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretVersionMeta {
    pub version: i64,
    pub note: String,
    pub created_by: String,
    pub created_at: i64,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretDetailMeta {
    pub name: String,
    pub current_version: i64,
    pub version_count: i64,
    pub rotate_every_days: Option<i64>,
    pub rotated_at: Option<i64>,
    pub next_rotation_at: Option<i64>,
    pub rotation_due: bool,
    pub connector: Option<String>,
    pub connector_id: Option<i64>,
    pub external_ref: String,
    pub policy: SecretPolicy,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Stored secret data resolved for pipeline execution.
pub struct ResolvedStoredSecret {
    pub name: String,
    pub ciphertext: Vec<u8>,
    pub connector: Option<SecretConnector>,
    pub external_ref: String,
    pub policy: SecretPolicy,
}

pub struct SecretUpsert {
    pub project_id: i64,
    pub name: String,
    /// When `Some`, inserts a new version and activates it.
    pub ciphertext: Option<Vec<u8>>,
    pub note: String,
    pub actor: String,
    /// `None` keeps existing; `Some(None)` clears schedule; `Some(Some(days))` sets schedule.
    pub rotate_every_days: Option<Option<i64>>,
    /// `None` keeps existing; `Some(None)` clears connector; `Some(Some(id))` sets connector.
    pub connector_id: Option<Option<i64>>,
    pub external_ref: Option<String>,
    pub policy: Option<SecretPolicy>,
}

fn next_rotation(base_ms: i64, days: Option<i64>) -> Option<i64> {
    days.filter(|&d| d > 0).map(|d| base_ms + d * MS_PER_DAY)
}

impl Store {
    pub async fn list_connectors(&self, project_id: Option<i64>) -> Result<Vec<SecretConnector>> {
        self.call(move |conn| {
            let mut stmt = match project_id {
                Some(_) => conn.prepare(&format!(
                    "SELECT {CONNECTOR_COLUMNS} FROM secret_connectors
                      WHERE project_id = ?1 OR project_id IS NULL
                      ORDER BY project_id IS NULL, name"
                ))?,
                None => conn.prepare(&format!(
                    "SELECT {CONNECTOR_COLUMNS} FROM secret_connectors
                      WHERE project_id IS NULL ORDER BY name"
                ))?,
            };
            let rows = match project_id {
                Some(pid) => stmt.query_map([pid], connector_row)?,
                None => stmt.query_map([], connector_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn connector(&self, id: i64) -> Result<SecretConnector> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {CONNECTOR_COLUMNS} FROM secret_connectors WHERE id = ?1"),
                [id],
                connector_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn connector_for_project(
        &self,
        project_id: i64,
        slug: String,
    ) -> Result<SecretConnector> {
        self.call(move |conn| {
            // Project connector overrides org connector with the same slug.
            conn.query_row(
                &format!(
                    "SELECT {CONNECTOR_COLUMNS} FROM secret_connectors
                      WHERE slug = ?1 AND (project_id = ?2 OR project_id IS NULL)
                      ORDER BY project_id IS NULL ASC LIMIT 1"
                ),
                params![slug, project_id],
                connector_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn save_connector(
        &self,
        id: Option<i64>,
        scope_project: Option<i64>,
        c: ConnectorInput,
    ) -> Result<SecretConnector> {
        let id = self
            .call(move |conn| {
                let now = now_millis();
                let config = c.config.to_string();
                match id {
                    Some(id) => {
                        let n = conn
                            .execute(
                                "UPDATE secret_connectors
                                    SET slug = ?1, name = ?2, auth_mode = ?3, config = ?4,
                                        secret = COALESCE(?5, secret), enabled = ?6, updated_at = ?7
                                  WHERE id = ?8 AND project_id IS ?9",
                                params![
                                    c.slug,
                                    c.name,
                                    c.auth_mode,
                                    config,
                                    c.secret,
                                    c.enabled,
                                    now,
                                    id,
                                    scope_project
                                ],
                            )
                            .map_err(conflict)?;
                        if n == 0 {
                            return Err(StoreError::NotFound);
                        }
                        Ok(id)
                    }
                    None => {
                        conn.execute(
                            "INSERT INTO secret_connectors
                                (project_id, slug, name, kind, auth_mode, config, secret, enabled, created_at, updated_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                            params![
                                c.project_id,
                                c.slug,
                                c.name,
                                c.kind,
                                c.auth_mode,
                                config,
                                c.secret,
                                c.enabled,
                                now
                            ],
                        )
                        .map_err(conflict)?;
                        Ok(conn.last_insert_rowid())
                    }
                }
            })
            .await?;
        self.connector(id).await
    }

    pub async fn delete_connector(&self, id: i64, scope_project: Option<i64>) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM secret_connectors WHERE id = ?1 AND project_id IS ?2",
                params![id, scope_project],
            )?;
            if n == 0 {
                Err(StoreError::NotFound)
            } else {
                Ok(())
            }
        })
        .await
    }

    pub async fn record_connector_test(
        &self,
        id: i64,
        ok: bool,
        error: String,
    ) -> Result<SecretConnector> {
        self.call(move |conn| {
            let status = if ok { "ok" } else { "error" };
            let n = conn.execute(
                "UPDATE secret_connectors
                    SET last_tested_at = ?1, last_status = ?2, last_error = ?3
                  WHERE id = ?4",
                params![now_millis(), status, error, id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await?;
        self.connector(id).await
    }

    pub async fn upsert_secret_v2(&self, u: SecretUpsert) -> Result<SecretDetailMeta> {
        let project_id = u.project_id;
        let name = u.name.clone();
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            struct ExistingSecret {
                rotate_every_days: Option<i64>,
                rotated_at: Option<i64>,
                connector_id: Option<i64>,
                external_ref: String,
                policy: String,
            }
            let existing: Option<ExistingSecret> = tx
                .query_row(
                    "SELECT rotate_every_days, rotated_at, connector_id, external_ref, policy
                       FROM secrets WHERE project_id = ?1 AND name = ?2",
                    params![u.project_id, u.name],
                    |r| {
                        Ok(ExistingSecret {
                            rotate_every_days: r.get(0)?,
                            rotated_at: r.get(1)?,
                            connector_id: r.get(2)?,
                            external_ref: r.get(3)?,
                            policy: r.get(4)?,
                        })
                    },
                )
                .optional()?;

            let rotate_days = match u.rotate_every_days {
                Some(d) => d.filter(|&x| x > 0),
                None => existing.as_ref().and_then(|e| e.rotate_every_days),
            };
            let connector_id = match u.connector_id {
                Some(c) => c,
                None => existing.as_ref().and_then(|e| e.connector_id),
            };
            let external_ref = u.external_ref.unwrap_or_else(|| {
                existing
                    .as_ref()
                    .map_or_else(String::new, |e| e.external_ref.clone())
            });
            let policy_json = match u.policy {
                Some(p) => serde_json::to_string(&p).unwrap_or_else(|_| "{}".into()),
                None => existing
                    .as_ref()
                    .map_or_else(|| "{}".into(), |e| e.policy.clone()),
            };

            match existing {
                None => {
                    let ct = u.ciphertext.unwrap_or_default();
                    if ct.is_empty() && connector_id.is_none() {
                        return Err(StoreError::NotFound);
                    }
                    let next_rot = next_rotation(now, rotate_days);
                    tx.execute(
                        "INSERT INTO secrets
                            (project_id, name, ciphertext, created_at, updated_at, current_version,
                             rotate_every_days, rotated_at, next_rotation_at, connector_id, external_ref, policy)
                         VALUES (?1, ?2, ?3, ?4, ?4, 1, ?5, ?4, ?6, ?7, ?8, ?9)",
                        params![
                            u.project_id,
                            u.name,
                            ct,
                            now,
                            rotate_days,
                            next_rot,
                            connector_id,
                            external_ref,
                            policy_json
                        ],
                    )?;
                    if !ct.is_empty() {
                        let note = if u.note.is_empty() {
                            "Initial version".to_string()
                        } else {
                            u.note
                        };
                        tx.execute(
                            "INSERT INTO secret_versions
                                (project_id, name, version, ciphertext, note, created_by, created_at)
                             VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6)",
                            params![u.project_id, u.name, ct, note, u.actor, now],
                        )?;
                    }
                }
                Some(prev) => {
                    if let Some(ct) = u.ciphertext {
                        let max_ver: i64 = tx.query_row(
                            "SELECT COALESCE(MAX(version), 0) FROM secret_versions
                              WHERE project_id = ?1 AND name = ?2",
                            params![u.project_id, u.name],
                            |r| r.get(0),
                        )?;
                        let next_ver = max_ver + 1;
                        let next_rot = next_rotation(now, rotate_days);
                        let note = if u.note.is_empty() {
                            format!("Version {next_ver}")
                        } else {
                            u.note
                        };
                        tx.execute(
                            "INSERT INTO secret_versions
                                (project_id, name, version, ciphertext, note, created_by, created_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                            params![u.project_id, u.name, next_ver, ct, note, u.actor, now],
                        )?;
                        tx.execute(
                            "UPDATE secrets
                                SET ciphertext = ?1, updated_at = ?2, current_version = ?3,
                                    rotate_every_days = ?4, rotated_at = ?2, next_rotation_at = ?5,
                                    connector_id = ?6, external_ref = ?7, policy = ?8
                              WHERE project_id = ?9 AND name = ?10",
                            params![
                                ct,
                                now,
                                next_ver,
                                rotate_days,
                                next_rot,
                                connector_id,
                                external_ref,
                                policy_json,
                                u.project_id,
                                u.name
                            ],
                        )?;
                    } else {
                        let base = prev.rotated_at.unwrap_or(now);
                        let next_rot = next_rotation(base, rotate_days);
                        tx.execute(
                            "UPDATE secrets
                                SET updated_at = ?1, rotate_every_days = ?2, next_rotation_at = ?3,
                                    connector_id = ?4, external_ref = ?5, policy = ?6
                              WHERE project_id = ?7 AND name = ?8",
                            params![
                                now,
                                rotate_days,
                                next_rot,
                                connector_id,
                                external_ref,
                                policy_json,
                                u.project_id,
                                u.name
                            ],
                        )?;
                    }
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await?;
        self.secret_meta(project_id, name).await
    }

    pub async fn touch_secret_rotation(
        &self,
        project_id: i64,
        name: String,
    ) -> Result<SecretDetailMeta> {
        let name_ret = name.clone();
        self.call(move |conn| {
            let now = now_millis();
            let days: Option<i64> = conn
                .query_row(
                    "SELECT rotate_every_days FROM secrets WHERE project_id = ?1 AND name = ?2",
                    params![project_id, name],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            let next_rot = next_rotation(now, days);
            conn.execute(
                "UPDATE secrets SET rotated_at = ?1, next_rotation_at = ?2, updated_at = ?1
                  WHERE project_id = ?3 AND name = ?4",
                params![now, next_rot, project_id, name],
            )?;
            Ok(())
        })
        .await?;
        self.secret_meta(project_id, name_ret).await
    }

    pub async fn secret_meta(&self, project_id: i64, name: String) -> Result<SecretDetailMeta> {
        self.call(move |conn| {
            let now = now_millis();
            conn.query_row(
                "SELECT s.name, s.current_version,
                        (SELECT COUNT(*) FROM secret_versions v WHERE v.project_id = s.project_id AND v.name = s.name),
                        s.rotate_every_days, s.rotated_at, s.next_rotation_at,
                        sc.slug, s.connector_id, s.external_ref, s.policy, s.created_at, s.updated_at
                   FROM secrets s
                   LEFT JOIN secret_connectors sc ON sc.id = s.connector_id
                  WHERE s.project_id = ?1 AND s.name = ?2",
                params![project_id, name],
                |r| secret_detail_row(r, now),
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn list_secret_details(&self, project_id: i64) -> Result<Vec<SecretDetailMeta>> {
        self.call(move |conn| {
            let now = now_millis();
            let mut stmt = conn.prepare(
                "SELECT s.name, s.current_version,
                        (SELECT COUNT(*) FROM secret_versions v WHERE v.project_id = s.project_id AND v.name = s.name),
                        s.rotate_every_days, s.rotated_at, s.next_rotation_at,
                        sc.slug, s.connector_id, s.external_ref, s.policy, s.created_at, s.updated_at
                   FROM secrets s
                   LEFT JOIN secret_connectors sc ON sc.id = s.connector_id
                  WHERE s.project_id = ?1
                  ORDER BY s.name",
            )?;
            let rows = stmt.query_map([project_id], |r| secret_detail_row(r, now))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn list_secret_versions(
        &self,
        project_id: i64,
        name: String,
    ) -> Result<Vec<SecretVersionMeta>> {
        self.call(move |conn| {
            let current: i64 = conn
                .query_row(
                    "SELECT current_version FROM secrets WHERE project_id = ?1 AND name = ?2",
                    params![project_id, name],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            let mut stmt = conn.prepare(
                "SELECT version, note, created_by, created_at
                   FROM secret_versions
                  WHERE project_id = ?1 AND name = ?2
                  ORDER BY version DESC",
            )?;
            let rows = stmt.query_map(params![project_id, name], |r| {
                let version: i64 = r.get(0)?;
                Ok(SecretVersionMeta {
                    version,
                    note: r.get(1)?,
                    created_by: r.get(2)?,
                    created_at: r.get(3)?,
                    active: version == current,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn rollback_secret(
        &self,
        project_id: i64,
        name: String,
        version: i64,
    ) -> Result<SecretDetailMeta> {
        let name_ret = name.clone();
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let ct: Vec<u8> = tx
                .query_row(
                    "SELECT ciphertext FROM secret_versions
                      WHERE project_id = ?1 AND name = ?2 AND version = ?3",
                    params![project_id, name, version],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            let now = now_millis();
            let n = tx.execute(
                "UPDATE secrets SET ciphertext = ?1, current_version = ?2, updated_at = ?3
                  WHERE project_id = ?4 AND name = ?5",
                params![ct, version, now, project_id, name],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            tx.commit()?;
            Ok(())
        })
        .await?;
        self.secret_meta(project_id, name_ret).await
    }

    pub async fn delete_secret_v2(&self, project_id: i64, name: String) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let n = tx.execute(
                "DELETE FROM secrets WHERE project_id = ?1 AND name = ?2",
                params![project_id, name],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            tx.execute(
                "DELETE FROM secret_versions WHERE project_id = ?1 AND name = ?2",
                params![project_id, name],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn resolve_stored_secrets(
        &self,
        project_id: i64,
        names: Vec<String>,
    ) -> Result<Vec<ResolvedStoredSecret>> {
        self.call(move |conn| {
            let mut out = Vec::new();
            for name in names {
                let row: Option<(Vec<u8>, Option<i64>, String, String)> = conn
                    .query_row(
                        "SELECT ciphertext, connector_id, external_ref, policy
                           FROM secrets WHERE project_id = ?1 AND name = ?2",
                        params![project_id, name],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()?;
                let Some((ciphertext, connector_id, external_ref, policy_str)) = row else {
                    continue;
                };
                let connector = match connector_id {
                    Some(cid) => conn
                        .query_row(
                            &format!(
                                "SELECT {CONNECTOR_COLUMNS} FROM secret_connectors WHERE id = ?1"
                            ),
                            [cid],
                            connector_row,
                        )
                        .optional()?,
                    None => None,
                };
                let policy: SecretPolicy = serde_json::from_str(&policy_str).unwrap_or_default();
                out.push(ResolvedStoredSecret {
                    name,
                    ciphertext,
                    connector,
                    external_ref,
                    policy,
                });
            }
            Ok(out)
        })
        .await
    }
}

fn secret_detail_row(r: &Row, now: i64) -> rusqlite::Result<SecretDetailMeta> {
    let next_rotation_at: Option<i64> = r.get(5)?;
    let policy_str: String = r.get(9)?;
    Ok(SecretDetailMeta {
        name: r.get(0)?,
        current_version: r.get(1)?,
        version_count: r.get(2)?,
        rotate_every_days: r.get(3)?,
        rotated_at: r.get(4)?,
        next_rotation_at,
        rotation_due: next_rotation_at.is_some_and(|t| t <= now),
        connector: r.get(6)?,
        connector_id: r.get(7)?,
        external_ref: r.get(8)?,
        policy: serde_json::from_str(&policy_str).unwrap_or_default(),
        created_at: r.get(10)?,
        updated_at: r.get(11)?,
    })
}

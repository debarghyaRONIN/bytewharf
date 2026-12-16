//! Persistence for Phase 15 Continuous Delivery: environment groups, environments,
//! environment-scoped encrypted secrets, deployment freeze windows, deployment templates,
//! multi-environment deployment pipelines, deployments, and deployment approvals.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use super::{Result, Store, StoreError, conflict, now_millis};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentGroup {
    pub id: i64,
    pub project_id: i64,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ProtectionRules {
    pub min_approvals: u32,
    pub required_approvers: Vec<String>,
    pub allowed_branches: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Environment {
    pub id: i64,
    pub project_id: i64,
    pub group_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub tier: String,
    pub url: String,
    pub description: String,
    pub protection_rules: ProtectionRules,
    pub variables: BTreeMap<String, String>,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct NewEnvironment {
    pub project_id: i64,
    pub group_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub tier: String,
    pub url: String,
    pub description: String,
    pub protection_rules: ProtectionRules,
    pub variables: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentSecretMeta {
    pub name: String,
    pub updated_at: i64,
}

pub struct EncryptedEnvSecret {
    pub name: String,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FreezeWindow {
    pub id: i64,
    pub project_id: Option<i64>,
    pub name: String,
    pub description: String,
    pub environment_pattern: String,
    pub starts_at: i64,
    pub ends_at: i64,
    pub active: bool,
    pub created_by: Option<i64>,
    pub created_at: i64,
}

pub struct NewFreezeWindow {
    pub project_id: Option<i64>,
    pub name: String,
    pub description: String,
    pub environment_pattern: String,
    pub starts_at: i64,
    pub ends_at: i64,
    pub active: bool,
    pub created_by: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentTemplate {
    pub id: i64,
    pub project_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub strategy: String,
    pub steps_script: String,
    pub variables: BTreeMap<String, String>,
    pub min_approvals: u32,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct NewDeploymentTemplate {
    pub project_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub strategy: String,
    pub steps_script: String,
    pub variables: BTreeMap<String, String>,
    pub min_approvals: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PipelineStage {
    pub environment_slug: String,
    #[serde(default)]
    pub auto_promote: bool,
    #[serde(default)]
    pub template_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentPipeline {
    pub id: i64,
    pub project_id: i64,
    pub slug: String,
    pub name: String,
    pub repo_id: Option<i64>,
    pub description: String,
    pub stages: Vec<PipelineStage>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Deployment {
    pub id: i64,
    pub project_id: i64,
    pub repo_id: Option<i64>,
    pub environment_id: i64,
    pub environment_slug: String,
    pub environment_name: String,
    pub environment_tier: String,
    pub template_id: Option<i64>,
    pub pipeline_id: Option<i64>,
    pub stage_index: i64,
    pub run_id: Option<i64>,
    pub job_id: Option<i64>,
    pub number: i64,
    pub release_ref: String,
    pub commit_sha: String,
    pub strategy: String,
    pub status: String,
    pub summary: String,
    pub variables: BTreeMap<String, String>,
    pub rolled_back_from_id: Option<i64>,
    pub triggered_by: Option<i64>,
    pub triggered_by_username: Option<String>,
    pub created_at: i64,
    pub started_at: Option<i64>,
    pub finished_at: Option<i64>,
}

pub struct NewDeployment {
    pub project_id: i64,
    pub repo_id: Option<i64>,
    pub environment_id: i64,
    pub template_id: Option<i64>,
    pub pipeline_id: Option<i64>,
    pub stage_index: i64,
    pub run_id: Option<i64>,
    pub job_id: Option<i64>,
    pub release_ref: String,
    pub commit_sha: String,
    pub strategy: String,
    pub status: String,
    pub summary: String,
    pub variables: BTreeMap<String, String>,
    pub rolled_back_from_id: Option<i64>,
    pub triggered_by: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentApproval {
    pub id: i64,
    pub deployment_id: i64,
    pub user_id: i64,
    pub username: String,
    pub decision: String,
    pub comment: String,
    pub created_at: i64,
}

fn group_from_row(r: &Row) -> rusqlite::Result<EnvironmentGroup> {
    Ok(EnvironmentGroup {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        description: r.get(4)?,
        created_at: r.get(5)?,
    })
}

fn env_from_row(r: &Row) -> rusqlite::Result<Environment> {
    let rules_json: String = r.get(8)?;
    let vars_json: String = r.get(9)?;
    Ok(Environment {
        id: r.get(0)?,
        project_id: r.get(1)?,
        group_id: r.get(2)?,
        slug: r.get(3)?,
        name: r.get(4)?,
        tier: r.get(5)?,
        url: r.get(6)?,
        description: r.get(7)?,
        protection_rules: serde_json::from_str(&rules_json).unwrap_or_default(),
        variables: serde_json::from_str(&vars_json).unwrap_or_default(),
        created_at: r.get(10)?,
        updated_at: r.get(11)?,
    })
}

fn freeze_from_row(r: &Row) -> rusqlite::Result<FreezeWindow> {
    Ok(FreezeWindow {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        description: r.get(3)?,
        environment_pattern: r.get(4)?,
        starts_at: r.get(5)?,
        ends_at: r.get(6)?,
        active: r.get::<_, i64>(7)? != 0,
        created_by: r.get(8)?,
        created_at: r.get(9)?,
    })
}

fn template_from_row(r: &Row) -> rusqlite::Result<DeploymentTemplate> {
    let vars_json: String = r.get(7)?;
    Ok(DeploymentTemplate {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        description: r.get(4)?,
        strategy: r.get(5)?,
        steps_script: r.get(6)?,
        variables: serde_json::from_str(&vars_json).unwrap_or_default(),
        min_approvals: r.get(8)?,
        created_at: r.get(9)?,
        updated_at: r.get(10)?,
    })
}

fn pipeline_from_row(r: &Row) -> rusqlite::Result<DeploymentPipeline> {
    let stages_json: String = r.get(6)?;
    Ok(DeploymentPipeline {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        repo_id: r.get(4)?,
        description: r.get(5)?,
        stages: serde_json::from_str(&stages_json).unwrap_or_default(),
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

fn deployment_from_row(r: &Row) -> rusqlite::Result<Deployment> {
    let vars_json: String = r.get(18)?;
    Ok(Deployment {
        id: r.get(0)?,
        project_id: r.get(1)?,
        repo_id: r.get(2)?,
        environment_id: r.get(3)?,
        environment_slug: r.get(4)?,
        environment_name: r.get(5)?,
        environment_tier: r.get(6)?,
        template_id: r.get(7)?,
        pipeline_id: r.get(8)?,
        stage_index: r.get(9)?,
        run_id: r.get(10)?,
        job_id: r.get(11)?,
        number: r.get(12)?,
        release_ref: r.get(13)?,
        commit_sha: r.get(14)?,
        strategy: r.get(15)?,
        status: r.get(16)?,
        summary: r.get(17)?,
        variables: serde_json::from_str(&vars_json).unwrap_or_default(),
        rolled_back_from_id: r.get(19)?,
        triggered_by: r.get(20)?,
        triggered_by_username: r.get(21)?,
        created_at: r.get(22)?,
        started_at: r.get(23)?,
        finished_at: r.get(24)?,
    })
}

const ENV_COLS: &str = "id, project_id, group_id, slug, name, tier, url, description,
    protection_rules_json, variables_json, created_at, updated_at FROM environments";

const DEPLOYMENT_SELECT: &str = "SELECT d.id, d.project_id, d.repo_id, d.environment_id,
    e.slug, e.name, e.tier, d.template_id, d.pipeline_id, d.stage_index, d.run_id, d.job_id,
    d.number, d.release_ref, d.commit_sha, d.strategy, d.status, d.summary, d.variables_json,
    d.rolled_back_from_id, d.triggered_by, u.username, d.created_at, d.started_at, d.finished_at
    FROM deployments d
    JOIN environments e ON e.id = d.environment_id
    LEFT JOIN users u ON u.id = d.triggered_by";

impl Store {
    // -----------------------------------------------------------------------------------------
    // Environment groups

    pub async fn list_environment_groups(&self, project_id: i64) -> Result<Vec<EnvironmentGroup>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, slug, name, description, created_at
                 FROM environment_groups WHERE project_id = ?1 ORDER BY name, id",
            )?;
            let rows = stmt.query_map([project_id], group_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn create_environment_group(
        &self,
        project_id: i64,
        slug: String,
        name: String,
        description: String,
    ) -> Result<EnvironmentGroup> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO environment_groups (project_id, slug, name, description, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![project_id, slug, name, description, now],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, slug, name, description, created_at
                 FROM environment_groups WHERE id = ?1",
                [id],
                group_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn update_environment_group(
        &self,
        id: i64,
        project_id: i64,
        name: String,
        description: String,
    ) -> Result<EnvironmentGroup> {
        self.call(move |conn| {
            let changed = conn.execute(
                "UPDATE environment_groups SET name = ?3, description = ?4
                 WHERE id = ?1 AND project_id = ?2",
                params![id, project_id, name, description],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                "SELECT id, project_id, slug, name, description, created_at
                 FROM environment_groups WHERE id = ?1",
                [id],
                group_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_environment_group(&self, id: i64, project_id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM environment_groups WHERE id = ?1 AND project_id = ?2",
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
    // Environments & environment secrets

    pub async fn list_environments(&self, project_id: i64) -> Result<Vec<Environment>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {ENV_COLS} WHERE project_id = ?1 ORDER BY name, id"
            ))?;
            let rows = stmt.query_map([project_id], env_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_environment(&self, project_id: i64, id: i64) -> Result<Environment> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {ENV_COLS} WHERE id = ?1 AND project_id = ?2"),
                params![id, project_id],
                env_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn get_environment_by_slug(
        &self,
        project_id: i64,
        slug: &str,
    ) -> Result<Environment> {
        let slug = slug.to_string();
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {ENV_COLS} WHERE project_id = ?1 AND slug = ?2"),
                params![project_id, slug],
                env_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn create_environment(&self, input: NewEnvironment) -> Result<Environment> {
        self.call(move |conn| {
            let now = now_millis();
            let rules_json =
                serde_json::to_string(&input.protection_rules).unwrap_or_else(|_| "{}".into());
            let vars_json = serde_json::to_string(&input.variables).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO environments (
                    project_id, group_id, slug, name, tier, url, description,
                    protection_rules_json, variables_json, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
                params![
                    input.project_id,
                    input.group_id,
                    input.slug,
                    input.name,
                    input.tier,
                    input.url,
                    input.description,
                    rules_json,
                    vars_json,
                    now,
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {ENV_COLS} WHERE id = ?1"),
                [id],
                env_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn update_environment(&self, id: i64, input: NewEnvironment) -> Result<Environment> {
        self.call(move |conn| {
            let now = now_millis();
            let rules_json =
                serde_json::to_string(&input.protection_rules).unwrap_or_else(|_| "{}".into());
            let vars_json = serde_json::to_string(&input.variables).unwrap_or_else(|_| "{}".into());
            let n = conn.execute(
                "UPDATE environments SET
                    group_id = ?3, name = ?4, tier = ?5, url = ?6, description = ?7,
                    protection_rules_json = ?8, variables_json = ?9, updated_at = ?10
                 WHERE id = ?1 AND project_id = ?2",
                params![
                    id,
                    input.project_id,
                    input.group_id,
                    input.name,
                    input.tier,
                    input.url,
                    input.description,
                    rules_json,
                    vars_json,
                    now,
                ],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                &format!("SELECT {ENV_COLS} WHERE id = ?1"),
                [id],
                env_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_environment(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM environments WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn list_env_secrets(
        &self,
        environment_id: i64,
    ) -> Result<Vec<EnvironmentSecretMeta>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT name, updated_at FROM environment_secrets WHERE environment_id = ?1 ORDER BY name",
            )?;
            let rows = stmt.query_map([environment_id], |r| {
                Ok(EnvironmentSecretMeta {
                    name: r.get(0)?,
                    updated_at: r.get(1)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn set_env_secret(&self, environment_id: i64, sec: EncryptedEnvSecret) -> Result<()> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO environment_secrets (environment_id, name, nonce, ciphertext, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (environment_id, name) DO UPDATE SET
                    nonce = excluded.nonce,
                    ciphertext = excluded.ciphertext,
                    updated_at = excluded.updated_at",
                params![environment_id, sec.name, sec.nonce, sec.ciphertext, now],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn delete_env_secret(&self, environment_id: i64, name: String) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM environment_secrets WHERE environment_id = ?1 AND name = ?2",
                params![environment_id, name],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn encrypted_env_secrets(
        &self,
        environment_id: i64,
    ) -> Result<Vec<EncryptedEnvSecret>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT name, nonce, ciphertext FROM environment_secrets WHERE environment_id = ?1",
            )?;
            let rows = stmt.query_map([environment_id], |r| {
                Ok(EncryptedEnvSecret {
                    name: r.get(0)?,
                    nonce: r.get(1)?,
                    ciphertext: r.get(2)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Deployment freeze windows

    pub async fn list_freeze_windows(&self, project_id: Option<i64>) -> Result<Vec<FreezeWindow>> {
        self.call(move |conn| {
            let mut stmt = match project_id {
                Some(_) => conn.prepare(
                    "SELECT id, project_id, name, description, environment_pattern, starts_at, ends_at, active, created_by, created_at
                     FROM deployment_freeze_windows
                     WHERE project_id IS NULL OR project_id = ?1
                     ORDER BY id DESC",
                )?,
                None => conn.prepare(
                    "SELECT id, project_id, name, description, environment_pattern, starts_at, ends_at, active, created_by, created_at
                     FROM deployment_freeze_windows
                     WHERE project_id IS NULL
                     ORDER BY id DESC",
                )?,
            };
            let rows = match project_id {
                Some(pid) => stmt.query_map([pid], freeze_from_row)?,
                None => stmt.query_map([], freeze_from_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn create_freeze_window(&self, input: NewFreezeWindow) -> Result<FreezeWindow> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO deployment_freeze_windows (
                    project_id, name, description, environment_pattern, starts_at, ends_at,
                    active, created_by, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    input.project_id,
                    input.name,
                    input.description,
                    input.environment_pattern,
                    input.starts_at,
                    input.ends_at,
                    i64::from(input.active),
                    input.created_by,
                    now,
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, name, description, environment_pattern, starts_at, ends_at, active, created_by, created_at
                 FROM deployment_freeze_windows WHERE id = ?1",
                [id],
                freeze_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn update_freeze_window(
        &self,
        id: i64,
        project_id: Option<i64>,
        input: NewFreezeWindow,
    ) -> Result<FreezeWindow> {
        self.call(move |conn| {
            let n = match project_id {
                Some(pid) => conn.execute(
                    "UPDATE deployment_freeze_windows SET
                        name = ?3, description = ?4, environment_pattern = ?5,
                        starts_at = ?6, ends_at = ?7, active = ?8
                     WHERE id = ?1 AND project_id = ?2",
                    params![
                        id,
                        pid,
                        input.name,
                        input.description,
                        input.environment_pattern,
                        input.starts_at,
                        input.ends_at,
                        i64::from(input.active),
                    ],
                )?,
                None => conn.execute(
                    "UPDATE deployment_freeze_windows SET
                        name = ?2, description = ?3, environment_pattern = ?4,
                        starts_at = ?5, ends_at = ?6, active = ?7
                     WHERE id = ?1 AND project_id IS NULL",
                    params![
                        id,
                        input.name,
                        input.description,
                        input.environment_pattern,
                        input.starts_at,
                        input.ends_at,
                        i64::from(input.active),
                    ],
                )?,
            };
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                "SELECT id, project_id, name, description, environment_pattern, starts_at, ends_at, active, created_by, created_at
                 FROM deployment_freeze_windows WHERE id = ?1",
                [id],
                freeze_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_freeze_window(&self, id: i64, project_id: Option<i64>) -> Result<()> {
        self.call(move |conn| {
            let n = match project_id {
                Some(pid) => conn.execute(
                    "DELETE FROM deployment_freeze_windows WHERE id = ?1 AND project_id = ?2",
                    params![id, pid],
                )?,
                None => conn.execute(
                    "DELETE FROM deployment_freeze_windows WHERE id = ?1 AND project_id IS NULL",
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
    // Deployment templates

    pub async fn list_deployment_templates(
        &self,
        project_id: Option<i64>,
    ) -> Result<Vec<DeploymentTemplate>> {
        self.call(move |conn| {
            let mut stmt = match project_id {
                Some(_) => conn.prepare(
                    "SELECT id, project_id, slug, name, description, strategy, steps_script,
                            variables_json, min_approvals, created_at, updated_at
                     FROM deployment_templates
                     WHERE project_id IS NULL OR project_id = ?1
                     ORDER BY project_id IS NOT NULL, name",
                )?,
                None => conn.prepare(
                    "SELECT id, project_id, slug, name, description, strategy, steps_script,
                            variables_json, min_approvals, created_at, updated_at
                     FROM deployment_templates WHERE project_id IS NULL ORDER BY name",
                )?,
            };
            let rows = match project_id {
                Some(pid) => stmt.query_map([pid], template_from_row)?,
                None => stmt.query_map([], template_from_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_deployment_template(&self, id: i64) -> Result<DeploymentTemplate> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, slug, name, description, strategy, steps_script,
                        variables_json, min_approvals, created_at, updated_at
                 FROM deployment_templates WHERE id = ?1",
                [id],
                template_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn create_deployment_template(
        &self,
        input: NewDeploymentTemplate,
    ) -> Result<DeploymentTemplate> {
        self.call(move |conn| {
            let now = now_millis();
            let vars_json = serde_json::to_string(&input.variables).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO deployment_templates (
                    project_id, slug, name, description, strategy, steps_script,
                    variables_json, min_approvals, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                params![
                    input.project_id,
                    input.slug,
                    input.name,
                    input.description,
                    input.strategy,
                    input.steps_script,
                    vars_json,
                    input.min_approvals,
                    now,
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, slug, name, description, strategy, steps_script,
                        variables_json, min_approvals, created_at, updated_at
                 FROM deployment_templates WHERE id = ?1",
                [id],
                template_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn update_deployment_template(
        &self,
        id: i64,
        project_id: Option<i64>,
        input: NewDeploymentTemplate,
    ) -> Result<DeploymentTemplate> {
        self.call(move |conn| {
            let now = now_millis();
            let vars_json = serde_json::to_string(&input.variables).unwrap_or_else(|_| "{}".into());
            let n = match project_id {
                Some(pid) => conn.execute(
                    "UPDATE deployment_templates SET
                        name = ?3, description = ?4, strategy = ?5, steps_script = ?6,
                        variables_json = ?7, min_approvals = ?8, updated_at = ?9
                     WHERE id = ?1 AND project_id = ?2",
                    params![
                        id,
                        pid,
                        input.name,
                        input.description,
                        input.strategy,
                        input.steps_script,
                        vars_json,
                        input.min_approvals,
                        now,
                    ],
                )?,
                None => conn.execute(
                    "UPDATE deployment_templates SET
                        name = ?2, description = ?3, strategy = ?4, steps_script = ?5,
                        variables_json = ?6, min_approvals = ?7, updated_at = ?8
                     WHERE id = ?1 AND project_id IS NULL",
                    params![
                        id,
                        input.name,
                        input.description,
                        input.strategy,
                        input.steps_script,
                        vars_json,
                        input.min_approvals,
                        now,
                    ],
                )?,
            };
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                "SELECT id, project_id, slug, name, description, strategy, steps_script,
                        variables_json, min_approvals, created_at, updated_at
                 FROM deployment_templates WHERE id = ?1",
                [id],
                template_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_deployment_template(&self, id: i64, project_id: Option<i64>) -> Result<()> {
        self.call(move |conn| {
            let n = match project_id {
                Some(pid) => conn.execute(
                    "DELETE FROM deployment_templates WHERE id = ?1 AND project_id = ?2",
                    params![id, pid],
                )?,
                None => conn.execute(
                    "DELETE FROM deployment_templates WHERE id = ?1 AND project_id IS NULL",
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
    // Multi-environment deployment pipelines

    pub async fn list_deployment_pipelines(
        &self,
        project_id: i64,
    ) -> Result<Vec<DeploymentPipeline>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, slug, name, repo_id, description, stages_json, created_at, updated_at
                 FROM deployment_pipelines WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], pipeline_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_deployment_pipeline(
        &self,
        project_id: i64,
        id: i64,
    ) -> Result<DeploymentPipeline> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, slug, name, repo_id, description, stages_json, created_at, updated_at
                 FROM deployment_pipelines WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
                pipeline_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn create_deployment_pipeline(
        &self,
        project_id: i64,
        slug: String,
        name: String,
        repo_id: Option<i64>,
        description: String,
        stages: Vec<PipelineStage>,
    ) -> Result<DeploymentPipeline> {
        self.call(move |conn| {
            let now = now_millis();
            let stages_json = serde_json::to_string(&stages).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO deployment_pipelines (
                    project_id, slug, name, repo_id, description, stages_json, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                params![project_id, slug, name, repo_id, description, stages_json, now],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, slug, name, repo_id, description, stages_json, created_at, updated_at
                 FROM deployment_pipelines WHERE id = ?1",
                [id],
                pipeline_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_deployment_pipeline(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM deployment_pipelines WHERE id = ?1 AND project_id = ?2",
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
    // Deployments & approvals

    pub async fn create_deployment(&self, input: NewDeployment) -> Result<Deployment> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let next_num: i64 = tx.query_row(
                "SELECT COALESCE(MAX(number), 0) + 1 FROM deployments WHERE project_id = ?1",
                [input.project_id],
                |r| r.get(0),
            )?;
            let started_at = matches!(input.status.as_str(), "in_progress" | "succeeded")
                .then_some(now);
            let finished_at = matches!(input.status.as_str(), "succeeded" | "failed" | "cancelled")
                .then_some(now);
            let vars_json = serde_json::to_string(&input.variables).unwrap_or_else(|_| "{}".into());
            tx.execute(
                "INSERT INTO deployments (
                    project_id, repo_id, environment_id, template_id, pipeline_id, stage_index,
                    run_id, job_id, number, release_ref, commit_sha, strategy, status, summary,
                    variables_json, rolled_back_from_id, triggered_by, created_at, started_at, finished_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
                params![
                    input.project_id,
                    input.repo_id,
                    input.environment_id,
                    input.template_id,
                    input.pipeline_id,
                    input.stage_index,
                    input.run_id,
                    input.job_id,
                    next_num,
                    input.release_ref,
                    input.commit_sha,
                    input.strategy,
                    input.status,
                    input.summary,
                    vars_json,
                    input.rolled_back_from_id,
                    input.triggered_by,
                    now,
                    started_at,
                    finished_at,
                ],
            )?;
            let id = tx.last_insert_rowid();
            tx.commit()?;
            conn.query_row(&format!("{DEPLOYMENT_SELECT} WHERE d.id = ?1"), [id], deployment_from_row)
                .map_err(Into::into)
        })
        .await
    }

    pub async fn list_deployments(
        &self,
        project_id: i64,
        environment_id: Option<i64>,
    ) -> Result<Vec<Deployment>> {
        self.call(move |conn| {
            let mut stmt = match environment_id {
                Some(_) => conn.prepare(&format!(
                    "{DEPLOYMENT_SELECT} WHERE d.project_id = ?1 AND d.environment_id = ?2 ORDER BY d.id DESC LIMIT 200"
                ))?,
                None => conn.prepare(&format!(
                    "{DEPLOYMENT_SELECT} WHERE d.project_id = ?1 ORDER BY d.id DESC LIMIT 200"
                ))?,
            };
            let rows = match environment_id {
                Some(eid) => stmt.query_map(params![project_id, eid], deployment_from_row)?,
                None => stmt.query_map([project_id], deployment_from_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_deployment(&self, project_id: i64, id: i64) -> Result<Deployment> {
        self.call(move |conn| {
            conn.query_row(
                &format!("{DEPLOYMENT_SELECT} WHERE d.id = ?1 AND d.project_id = ?2"),
                params![id, project_id],
                deployment_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn deployment_by_job(&self, job_id: i64) -> Result<Option<Deployment>> {
        self.call(move |conn| {
            conn.query_row(
                &format!("{DEPLOYMENT_SELECT} WHERE d.job_id = ?1"),
                [job_id],
                deployment_from_row,
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    pub async fn update_deployment_status(
        &self,
        id: i64,
        status: &str,
        summary: Option<String>,
    ) -> Result<Deployment> {
        let status = status.to_string();
        self.call(move |conn| {
            let now = now_millis();
            let started = matches!(status.as_str(), "in_progress" | "queued").then_some(now);
            let finished = matches!(
                status.as_str(),
                "succeeded" | "failed" | "cancelled" | "rolled_back"
            )
            .then_some(now);
            conn.execute(
                "UPDATE deployments SET
                    status = ?2,
                    summary = COALESCE(?3, summary),
                    started_at = COALESCE(started_at, ?4),
                    finished_at = COALESCE(?5, finished_at)
                 WHERE id = ?1",
                params![id, status, summary, started, finished],
            )?;
            conn.query_row(
                &format!("{DEPLOYMENT_SELECT} WHERE d.id = ?1"),
                [id],
                deployment_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn previous_succeeded_deployment(
        &self,
        environment_id: i64,
        before_id: i64,
    ) -> Result<Option<Deployment>> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "{DEPLOYMENT_SELECT}
                     WHERE d.environment_id = ?1 AND d.id < ?2 AND d.status = 'succeeded'
                     ORDER BY d.id DESC LIMIT 1"
                ),
                params![environment_id, before_id],
                deployment_from_row,
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    pub async fn record_deployment_approval(
        &self,
        deployment_id: i64,
        user_id: i64,
        username: String,
        decision: String,
        comment: String,
    ) -> Result<Vec<DeploymentApproval>> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO deployment_approvals (deployment_id, user_id, username, decision, comment, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (deployment_id, user_id) DO UPDATE SET
                    decision = excluded.decision,
                    comment = excluded.comment,
                    created_at = excluded.created_at",
                params![deployment_id, user_id, username, decision, comment, now],
            )?;
            let mut stmt = conn.prepare(
                "SELECT id, deployment_id, user_id, username, decision, comment, created_at
                 FROM deployment_approvals WHERE deployment_id = ?1 ORDER BY id",
            )?;
            let rows = stmt.query_map([deployment_id], |r| {
                Ok(DeploymentApproval {
                    id: r.get(0)?,
                    deployment_id: r.get(1)?,
                    user_id: r.get(2)?,
                    username: r.get(3)?,
                    decision: r.get(4)?,
                    comment: r.get(5)?,
                    created_at: r.get(6)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn deployment_approvals(
        &self,
        deployment_id: i64,
    ) -> Result<Vec<DeploymentApproval>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, deployment_id, user_id, username, decision, comment, created_at
                 FROM deployment_approvals WHERE deployment_id = ?1 ORDER BY id",
            )?;
            let rows = stmt.query_map([deployment_id], |r| {
                Ok(DeploymentApproval {
                    id: r.get(0)?,
                    deployment_id: r.get(1)?,
                    user_id: r.get(2)?,
                    username: r.get(3)?,
                    decision: r.get(4)?,
                    comment: r.get(5)?,
                    created_at: r.get(6)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }
}

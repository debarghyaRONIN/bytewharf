//! Persistence for Phase 23 Infrastructure as Code: modules & versions, templates, workspaces &
//! locking, encrypted/plain variables, immutable TF v4 state snapshots, plan/apply/destroy/
//! rollback runs, tracked multi-cloud resources, and IaC policy rules.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::{Value, json};

use super::{Result, Store, StoreError, conflict, now_millis};
use crate::iac::{DesiredResource, PlanSummary};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IacModule {
    pub id: i64,
    pub project_id: i64,
    pub namespace: String,
    pub name: String,
    pub provider: String,
    pub engine: String,
    pub description: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IacModuleVersion {
    pub id: i64,
    pub module_id: i64,
    pub version: String,
    pub readme: String,
    pub definition_hcl: String,
    pub inputs: Value,
    pub outputs: Value,
    pub resources: Value,
    pub sha256: String,
    pub published_by: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IacTemplate {
    pub id: i64,
    pub project_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub engine: String,
    pub cloud_provider: String,
    pub definition_hcl: String,
    pub default_variables: Value,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IacWorkspace {
    pub id: i64,
    pub project_id: i64,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub engine: String,
    pub cloud_providers: Vec<String>,
    pub repo_id: Option<i64>,
    pub branch: String,
    pub working_dir: String,
    pub inline_hcl: String,
    pub template_id: Option<i64>,
    pub environment_id: Option<i64>,
    pub auto_apply: bool,
    pub requires_approval: bool,
    pub status: String,
    pub lock_id: String,
    pub locked_by: String,
    pub locked_at: Option<i64>,
    pub current_state_serial: i64,
    pub last_run_id: Option<i64>,
    pub last_drift_check_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewIacWorkspace {
    pub project_id: i64,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub engine: String,
    pub cloud_providers: Vec<String>,
    pub repo_id: Option<i64>,
    pub branch: String,
    pub working_dir: String,
    pub inline_hcl: String,
    pub template_id: Option<i64>,
    pub environment_id: Option<i64>,
    pub auto_apply: bool,
    pub requires_approval: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IacVariableView {
    pub id: i64,
    pub workspace_id: i64,
    pub key: String,
    pub value: String,
    #[serde(skip)]
    pub cipher: Vec<u8>,
    pub is_secret: bool,
    pub category: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IacStateVersion {
    pub id: i64,
    pub workspace_id: i64,
    pub serial: i64,
    pub run_id: Option<i64>,
    pub lineage: String,
    pub resources_count: i64,
    pub outputs: Value,
    pub state: Value,
    pub sha256: String,
    pub created_by: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IacRun {
    pub id: i64,
    pub workspace_id: i64,
    pub project_id: i64,
    pub operation: String,
    pub engine: String,
    pub commit_sha: String,
    pub status: String,
    pub add_count: i64,
    pub change_count: i64,
    pub destroy_count: i64,
    pub monthly_cost_before: f64,
    pub monthly_cost_after: f64,
    pub monthly_cost_delta: f64,
    pub policy_passed: bool,
    pub policy_violations: Value,
    pub plan_summary: Value,
    pub log_text: String,
    pub target_state_serial: Option<i64>,
    pub triggered_by: Option<i64>,
    pub approved_by: Option<i64>,
    pub started_at: i64,
    pub finished_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IacResourceRecord {
    pub id: i64,
    pub workspace_id: i64,
    pub address: String,
    pub resource_type: String,
    pub name: String,
    pub provider_name: String,
    pub cloud_provider: String,
    pub region: String,
    pub attributes: BTreeMap<String, Value>,
    pub status: String,
    pub estimated_monthly_cost: f64,
    pub last_synced_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IacPolicy {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub enabled: bool,
    pub max_monthly_cost_usd: f64,
    pub max_monthly_delta_usd: f64,
    pub block_destroy: bool,
    pub forbid_public_ingress: bool,
    pub require_encryption: bool,
    pub allowed_clouds: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

fn mod_row(r: &Row) -> rusqlite::Result<IacModule> {
    Ok(IacModule {
        id: r.get(0)?,
        project_id: r.get(1)?,
        namespace: r.get(2)?,
        name: r.get(3)?,
        provider: r.get(4)?,
        engine: r.get(5)?,
        description: r.get(6)?,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

fn mod_ver_row(r: &Row) -> rusqlite::Result<IacModuleVersion> {
    let i: String = r.get(5)?;
    let o: String = r.get(6)?;
    let res: String = r.get(7)?;
    Ok(IacModuleVersion {
        id: r.get(0)?,
        module_id: r.get(1)?,
        version: r.get(2)?,
        readme: r.get(3)?,
        definition_hcl: r.get(4)?,
        inputs: serde_json::from_str(&i).unwrap_or(Value::Array(vec![])),
        outputs: serde_json::from_str(&o).unwrap_or(Value::Array(vec![])),
        resources: serde_json::from_str(&res).unwrap_or(Value::Array(vec![])),
        sha256: r.get(8)?,
        published_by: r.get(9)?,
        created_at: r.get(10)?,
    })
}

fn tpl_row(r: &Row) -> rusqlite::Result<IacTemplate> {
    let dv: String = r.get(8)?;
    Ok(IacTemplate {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        description: r.get(4)?,
        engine: r.get(5)?,
        cloud_provider: r.get(6)?,
        definition_hcl: r.get(7)?,
        default_variables: serde_json::from_str(&dv).unwrap_or_else(|_| json!({})),
        created_at: r.get(9)?,
        updated_at: r.get(10)?,
    })
}

fn ws_row(r: &Row) -> rusqlite::Result<IacWorkspace> {
    let cp: String = r.get(6)?;
    Ok(IacWorkspace {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        description: r.get(4)?,
        engine: r.get(5)?,
        cloud_providers: serde_json::from_str(&cp).unwrap_or_default(),
        repo_id: r.get(7)?,
        branch: r.get(8)?,
        working_dir: r.get(9)?,
        inline_hcl: r.get(10)?,
        template_id: r.get(11)?,
        environment_id: r.get(12)?,
        auto_apply: r.get::<_, i64>(13)? != 0,
        requires_approval: r.get::<_, i64>(14)? != 0,
        status: r.get(15)?,
        lock_id: r.get(16)?,
        locked_by: r.get(17)?,
        locked_at: r.get(18)?,
        current_state_serial: r.get(19)?,
        last_run_id: r.get(20)?,
        last_drift_check_at: r.get(21)?,
        created_at: r.get(22)?,
        updated_at: r.get(23)?,
    })
}

fn state_row(r: &Row) -> rusqlite::Result<IacStateVersion> {
    let outs: String = r.get(5)?;
    let st: String = r.get(6)?;
    Ok(IacStateVersion {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        serial: r.get(2)?,
        run_id: r.get(3)?,
        lineage: r.get(4)?,
        resources_count: r.get(7)?,
        outputs: serde_json::from_str(&outs).unwrap_or_else(|_| json!({})),
        state: serde_json::from_str(&st).unwrap_or_else(|_| json!({})),
        sha256: r.get(8)?,
        created_by: r.get(9)?,
        created_at: r.get(10)?,
    })
}

fn run_row(r: &Row) -> rusqlite::Result<IacRun> {
    let pv: String = r.get(14)?;
    let ps: String = r.get(15)?;
    Ok(IacRun {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        project_id: r.get(2)?,
        operation: r.get(3)?,
        engine: r.get(4)?,
        commit_sha: r.get(5)?,
        status: r.get(6)?,
        add_count: r.get(7)?,
        change_count: r.get(8)?,
        destroy_count: r.get(9)?,
        monthly_cost_before: r.get(10)?,
        monthly_cost_after: r.get(11)?,
        monthly_cost_delta: r.get(12)?,
        policy_passed: r.get::<_, i64>(13)? != 0,
        policy_violations: serde_json::from_str(&pv).unwrap_or(Value::Array(vec![])),
        plan_summary: serde_json::from_str(&ps).unwrap_or_else(|_| json!({})),
        log_text: r.get(16)?,
        target_state_serial: r.get(17)?,
        triggered_by: r.get(18)?,
        approved_by: r.get(19)?,
        started_at: r.get(20)?,
        finished_at: r.get(21)?,
    })
}

fn resource_row(r: &Row) -> rusqlite::Result<IacResourceRecord> {
    let attrs: String = r.get(8)?;
    Ok(IacResourceRecord {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        address: r.get(2)?,
        resource_type: r.get(3)?,
        name: r.get(4)?,
        provider_name: r.get(5)?,
        cloud_provider: r.get(6)?,
        region: r.get(7)?,
        attributes: serde_json::from_str(&attrs).unwrap_or_default(),
        status: r.get(9)?,
        estimated_monthly_cost: r.get(10)?,
        last_synced_at: r.get(11)?,
    })
}

fn iac_policy_row(r: &Row) -> rusqlite::Result<IacPolicy> {
    let ac: String = r.get(9)?;
    Ok(IacPolicy {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        enabled: r.get::<_, i64>(3)? != 0,
        max_monthly_cost_usd: r.get(4)?,
        max_monthly_delta_usd: r.get(5)?,
        block_destroy: r.get::<_, i64>(6)? != 0,
        forbid_public_ingress: r.get::<_, i64>(7)? != 0,
        require_encryption: r.get::<_, i64>(8)? != 0,
        allowed_clouds: serde_json::from_str(&ac).unwrap_or_default(),
        created_at: r.get(10)?,
        updated_at: r.get(11)?,
    })
}

const WS_COLS: &str = "id, project_id, slug, name, description, engine, cloud_providers_json, repo_id, branch, working_dir, inline_hcl, template_id, environment_id, auto_apply, requires_approval, status, lock_id, locked_by, locked_at, current_state_serial, last_run_id, last_drift_check_at, created_at, updated_at";
const RUN_COLS: &str = "id, workspace_id, project_id, operation, engine, commit_sha, status, add_count, change_count, destroy_count, monthly_cost_before, monthly_cost_after, monthly_cost_delta, policy_passed, policy_violations_json, plan_summary_json, log_text, target_state_serial, triggered_by, approved_by, started_at, finished_at";

impl Store {
    // -----------------------------------------------------------------------------------------
    // Modules & Versioning

    #[allow(clippy::too_many_arguments)]
    pub async fn create_or_get_iac_module(
        &self,
        project_id: i64,
        namespace: String,
        name: String,
        provider: String,
        engine: String,
        description: String,
    ) -> Result<IacModule> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO iac_modules (project_id, namespace, name, provider, engine, description, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
                 ON CONFLICT (project_id, namespace, name, provider) DO UPDATE SET
                    description = CASE WHEN excluded.description = '' THEN iac_modules.description ELSE excluded.description END,
                    updated_at = excluded.updated_at",
                params![project_id, namespace, name, provider, engine, description, now],
            )?;
            conn.query_row(
                "SELECT id, project_id, namespace, name, provider, engine, description, created_at, updated_at
                 FROM iac_modules WHERE project_id = ?1 AND namespace = ?2 AND name = ?3 AND provider = ?4",
                params![project_id, namespace, name, provider],
                mod_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn add_iac_module_version(
        &self,
        module_id: i64,
        version: String,
        readme: String,
        definition_hcl: String,
        inputs: Value,
        outputs: Value,
        resources: Value,
        sha256: String,
        published_by: Option<i64>,
    ) -> Result<IacModuleVersion> {
        self.call(move |conn| {
            let now = now_millis();
            let i_s = serde_json::to_string(&inputs).unwrap_or_else(|_| "[]".into());
            let o_s = serde_json::to_string(&outputs).unwrap_or_else(|_| "[]".into());
            let r_s = serde_json::to_string(&resources).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO iac_module_versions (module_id, version, readme, definition_hcl, inputs_json, outputs_json, resources_json, sha256, published_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![module_id, version, readme, definition_hcl, i_s, o_s, r_s, sha256, published_by, now],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, module_id, version, readme, definition_hcl, inputs_json, outputs_json, resources_json, sha256, published_by, created_at
                 FROM iac_module_versions WHERE id = ?1",
                [id],
                mod_ver_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_iac_modules(&self, project_id: i64) -> Result<Vec<IacModule>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, namespace, name, provider, engine, description, created_at, updated_at
                 FROM iac_modules WHERE project_id = ?1 ORDER BY namespace, name",
            )?;
            let rows = stmt.query_map([project_id], mod_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_iac_module(&self, project_id: i64, id: i64) -> Result<IacModule> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, namespace, name, provider, engine, description, created_at, updated_at
                 FROM iac_modules WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
                mod_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn find_iac_module_by_coords(
        &self,
        project_id: i64,
        ns: &str,
        name: &str,
        provider: &str,
    ) -> Result<IacModule> {
        let ns = ns.to_string();
        let name = name.to_string();
        let provider = provider.to_string();
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, namespace, name, provider, engine, description, created_at, updated_at
                 FROM iac_modules WHERE project_id = ?1 AND namespace = ?2 AND name = ?3 AND provider = ?4",
                params![project_id, ns, name, provider],
                mod_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn list_iac_module_versions(&self, module_id: i64) -> Result<Vec<IacModuleVersion>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, module_id, version, readme, definition_hcl, inputs_json, outputs_json, resources_json, sha256, published_by, created_at
                 FROM iac_module_versions WHERE module_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([module_id], mod_ver_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn delete_iac_module(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM iac_modules WHERE id = ?1 AND project_id = ?2",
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
    // Templates

    pub async fn list_iac_templates(&self, project_id: Option<i64>) -> Result<Vec<IacTemplate>> {
        self.call(move |conn| {
            let mut stmt = match project_id {
                Some(_) => conn.prepare(
                    "SELECT id, project_id, slug, name, description, engine, cloud_provider, definition_hcl, default_variables_json, created_at, updated_at
                     FROM iac_templates WHERE project_id IS NULL OR project_id = ?1 ORDER BY name",
                )?,
                None => conn.prepare(
                    "SELECT id, project_id, slug, name, description, engine, cloud_provider, definition_hcl, default_variables_json, created_at, updated_at
                     FROM iac_templates WHERE project_id IS NULL ORDER BY name",
                )?,
            };
            let rows = match project_id {
                Some(pid) => stmt.query_map([pid], tpl_row)?,
                None => stmt.query_map([], tpl_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_iac_template(&self, id: i64) -> Result<IacTemplate> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, slug, name, description, engine, cloud_provider, definition_hcl, default_variables_json, created_at, updated_at
                 FROM iac_templates WHERE id = ?1",
                [id],
                tpl_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_iac_template(
        &self,
        project_id: Option<i64>,
        slug: String,
        name: String,
        description: String,
        engine: String,
        cloud_provider: String,
        definition_hcl: String,
        default_variables: Value,
    ) -> Result<IacTemplate> {
        self.call(move |conn| {
            let now = now_millis();
            let dv = serde_json::to_string(&default_variables).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO iac_templates (project_id, slug, name, description, engine, cloud_provider, definition_hcl, default_variables_json, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                params![project_id, slug, name, description, engine, cloud_provider, definition_hcl, dv, now],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, slug, name, description, engine, cloud_provider, definition_hcl, default_variables_json, created_at, updated_at
                 FROM iac_templates WHERE id = ?1",
                [id],
                tpl_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_iac_template(&self, id: i64, project_id: Option<i64>) -> Result<()> {
        self.call(move |conn| {
            let n = match project_id {
                Some(pid) => conn.execute(
                    "DELETE FROM iac_templates WHERE id = ?1 AND project_id = ?2",
                    params![id, pid],
                )?,
                None => conn.execute(
                    "DELETE FROM iac_templates WHERE id = ?1 AND project_id IS NULL",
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
    // Workspaces, Locks & Variables

    pub async fn create_iac_workspace(&self, w: NewIacWorkspace) -> Result<IacWorkspace> {
        self.call(move |conn| {
            let now = now_millis();
            let cp =
                serde_json::to_string(&w.cloud_providers).unwrap_or_else(|_| "[\"aws\"]".into());
            conn.execute(
                "INSERT INTO iac_workspaces (
                    project_id, slug, name, description, engine, cloud_providers_json, repo_id,
                    branch, working_dir, inline_hcl, template_id, environment_id, auto_apply,
                    requires_approval, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15)",
                params![
                    w.project_id,
                    w.slug,
                    w.name,
                    w.description,
                    w.engine,
                    cp,
                    w.repo_id,
                    w.branch,
                    w.working_dir,
                    w.inline_hcl,
                    w.template_id,
                    w.environment_id,
                    i64::from(w.auto_apply),
                    i64::from(w.requires_approval),
                    now
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {WS_COLS} FROM iac_workspaces WHERE id = ?1"),
                [id],
                ws_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_iac_workspaces(&self, project_id: i64) -> Result<Vec<IacWorkspace>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {WS_COLS} FROM iac_workspaces WHERE project_id = ?1 ORDER BY name, id"
            ))?;
            let rows = stmt.query_map([project_id], ws_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_iac_workspace(&self, project_id: i64, id: i64) -> Result<IacWorkspace> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {WS_COLS} FROM iac_workspaces WHERE id = ?1 AND project_id = ?2"),
                params![id, project_id],
                ws_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn get_iac_workspace_by_slug(
        &self,
        project_id: i64,
        slug: &str,
    ) -> Result<IacWorkspace> {
        let slug = slug.to_string();
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {WS_COLS} FROM iac_workspaces WHERE project_id = ?1 AND slug = ?2"
                ),
                params![project_id, slug],
                ws_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn delete_iac_workspace(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM iac_workspaces WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn lock_iac_workspace(
        &self,
        workspace_id: i64,
        lock_id: String,
        locked_by: String,
    ) -> Result<bool> {
        self.call(move |conn| {
            let now = now_millis();
            let n = conn.execute(
                "UPDATE iac_workspaces SET lock_id = ?2, locked_by = ?3, locked_at = ?4, status = 'locked', updated_at = ?4
                 WHERE id = ?1 AND lock_id = ''",
                params![workspace_id, lock_id, locked_by, now],
            )?;
            Ok(n > 0)
        })
        .await
    }

    pub async fn unlock_iac_workspace(
        &self,
        workspace_id: i64,
        lock_id: Option<&str>,
    ) -> Result<bool> {
        let lock_id = lock_id.map(str::to_string);
        self.call(move |conn| {
            let now = now_millis();
            let n = match lock_id {
                Some(lid) => conn.execute(
                    "UPDATE iac_workspaces SET lock_id = '', locked_by = '', locked_at = NULL, status = 'idle', updated_at = ?3
                     WHERE id = ?1 AND (lock_id = ?2 OR lock_id = '')",
                    params![workspace_id, lid, now],
                )?,
                None => conn.execute(
                    "UPDATE iac_workspaces SET lock_id = '', locked_by = '', locked_at = NULL, status = 'idle', updated_at = ?2
                     WHERE id = ?1",
                    params![workspace_id, now],
                )?,
            };
            Ok(n > 0)
        })
        .await
    }

    pub async fn set_iac_variable(
        &self,
        workspace_id: i64,
        key: String,
        value_plain: String,
        value_ciphertext: Vec<u8>,
        is_secret: bool,
        category: String,
    ) -> Result<()> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO iac_workspace_variables (workspace_id, key, value_plain, value_ciphertext, is_secret, category, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (workspace_id, key, category) DO UPDATE SET
                    value_plain = excluded.value_plain,
                    value_ciphertext = excluded.value_ciphertext,
                    is_secret = excluded.is_secret,
                    updated_at = excluded.updated_at",
                params![workspace_id, key, value_plain, value_ciphertext, i64::from(is_secret), category, now],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn list_iac_variables(&self, workspace_id: i64) -> Result<Vec<IacVariableView>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, workspace_id, key, value_plain, value_ciphertext, is_secret, category, updated_at
                 FROM iac_workspace_variables WHERE workspace_id = ?1 ORDER BY category, key",
            )?;
            let rows = stmt.query_map([workspace_id], |r| {
                let sec = r.get::<_, i64>(5)? != 0;
                Ok(IacVariableView {
                    id: r.get(0)?,
                    workspace_id: r.get(1)?,
                    key: r.get(2)?,
                    value: if sec { "********".into() } else { r.get(3)? },
                    cipher: r.get(4)?,
                    is_secret: sec,
                    category: r.get(6)?,
                    updated_at: r.get(7)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn delete_iac_variable(&self, workspace_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM iac_workspace_variables WHERE id = ?1 AND workspace_id = ?2",
                params![id, workspace_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Runs, State Snapshots, Tracked Resources & Policies

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_iac_run(
        &self,
        workspace_id: i64,
        project_id: i64,
        operation: &str,
        engine: &str,
        commit_sha: &str,
        status: &str,
        plan: &PlanSummary,
        policy_passed: bool,
        policy_violations: Value,
        log_text: &str,
        target_state_serial: Option<i64>,
        triggered_by: Option<i64>,
    ) -> Result<IacRun> {
        let operation = operation.to_string();
        let engine = engine.to_string();
        let commit_sha = commit_sha.to_string();
        let status = status.to_string();
        let plan_summary = serde_json::to_value(plan).unwrap_or_else(|_| json!({}));
        let log_text = log_text.to_string();
        let add_count = plan.add_count;
        let change_count = plan.change_count;
        let destroy_count = plan.destroy_count;
        let monthly_cost_before = plan.monthly_cost_before;
        let monthly_cost_after = plan.monthly_cost_after;
        let monthly_cost_delta = plan.monthly_cost_delta;

        self.call(move |conn| {
            let now = now_millis();
            let pv_s = serde_json::to_string(&policy_violations).unwrap_or_else(|_| "[]".into());
            let ps_s = serde_json::to_string(&plan_summary).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO iac_runs (
                    workspace_id, project_id, operation, engine, commit_sha, status,
                    add_count, change_count, destroy_count, monthly_cost_before,
                    monthly_cost_after, monthly_cost_delta, policy_passed, policy_violations_json,
                    plan_summary_json, log_text, target_state_serial, triggered_by, started_at, finished_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?19)",
                params![
                    workspace_id, project_id, operation, engine, commit_sha, status,
                    add_count, change_count, destroy_count, monthly_cost_before,
                    monthly_cost_after, monthly_cost_delta, i64::from(policy_passed), pv_s,
                    ps_s, log_text, target_state_serial, triggered_by, now
                ],
            )?;
            let id = conn.last_insert_rowid();
            let ws_status = match status.as_str() {
                "awaiting_approval" => "awaiting_approval",
                "applied" | "rolled_back" => "applied",
                "policy_blocked" | "failed" => "failed",
                _ => "planned",
            };
            conn.execute(
                "UPDATE iac_workspaces SET last_run_id = ?2, status = ?3, updated_at = ?4 WHERE id = ?1",
                params![workspace_id, id, ws_status, now],
            )?;
            conn.query_row(
                &format!("SELECT {RUN_COLS} FROM iac_runs WHERE id = ?1"),
                [id],
                run_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn update_iac_run_status(
        &self,
        project_id: i64,
        run_id: i64,
        status: &str,
        approved_by: Option<i64>,
        target_state_serial: Option<i64>,
    ) -> Result<IacRun> {
        let status = status.to_string();
        self.call(move |conn| {
            let now = now_millis();
            let n = conn.execute(
                "UPDATE iac_runs SET
                    status = ?3,
                    approved_by = COALESCE(?4, approved_by),
                    target_state_serial = COALESCE(?5, target_state_serial),
                    finished_at = ?6
                 WHERE id = ?1 AND project_id = ?2",
                params![
                    run_id,
                    project_id,
                    status,
                    approved_by,
                    target_state_serial,
                    now
                ],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                &format!("SELECT {RUN_COLS} FROM iac_runs WHERE id = ?1"),
                [run_id],
                run_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_iac_runs(&self, workspace_id: i64) -> Result<Vec<IacRun>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {RUN_COLS} FROM iac_runs WHERE workspace_id = ?1 ORDER BY id DESC LIMIT 100"
            ))?;
            let rows = stmt.query_map([workspace_id], run_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_iac_run(&self, project_id: i64, run_id: i64) -> Result<IacRun> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {RUN_COLS} FROM iac_runs WHERE id = ?1 AND project_id = ?2"),
                params![run_id, project_id],
                run_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn save_iac_state_snapshot(
        &self,
        workspace_id: i64,
        run_id: Option<i64>,
        serial: i64,
        lineage: String,
        resources: Vec<DesiredResource>,
        outputs: Value,
        state: Value,
        sha256: String,
        created_by: Option<i64>,
    ) -> Result<IacStateVersion> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let os = serde_json::to_string(&outputs).unwrap_or_else(|_| "{}".into());
            let ss = serde_json::to_string(&state).unwrap_or_else(|_| "{}".into());
            let rcount = resources.len() as i64;
            tx.execute(
                "INSERT INTO iac_state_versions (workspace_id, serial, run_id, lineage, resources_count, outputs_json, state_json, sha256, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![workspace_id, serial, run_id, lineage, rcount, os, ss, sha256, created_by, now],
            )?;
            let sv_id = tx.last_insert_rowid();

            tx.execute("DELETE FROM iac_resources WHERE workspace_id = ?1", [workspace_id])?;
            for r in resources {
                let attrs = serde_json::to_string(&r.attributes).unwrap_or_else(|_| "{}".into());
                tx.execute(
                    "INSERT INTO iac_resources (workspace_id, address, resource_type, name, provider_name, cloud_provider, region, attributes_json, status, estimated_monthly_cost, last_synced_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'active', ?9, ?10)",
                    params![workspace_id, r.address, r.resource_type, r.name, r.provider_name, r.cloud_provider, r.region, attrs, r.estimated_monthly_cost, now],
                )?;
            }

            tx.execute(
                "UPDATE iac_workspaces SET current_state_serial = ?2, status = 'applied', updated_at = ?3 WHERE id = ?1",
                params![workspace_id, serial, now],
            )?;
            tx.commit()?;

            conn.query_row(
                "SELECT id, workspace_id, serial, run_id, lineage, outputs_json, state_json, resources_count, sha256, created_by, created_at
                 FROM iac_state_versions WHERE id = ?1",
                [sv_id],
                state_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_iac_states(&self, workspace_id: i64) -> Result<Vec<IacStateVersion>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, workspace_id, serial, run_id, lineage, outputs_json, state_json, resources_count, sha256, created_by, created_at
                 FROM iac_state_versions WHERE workspace_id = ?1 ORDER BY serial DESC",
            )?;
            let rows = stmt.query_map([workspace_id], state_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_iac_state_by_serial(
        &self,
        workspace_id: i64,
        serial: i64,
    ) -> Result<IacStateVersion> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, workspace_id, serial, run_id, lineage, outputs_json, state_json, resources_count, sha256, created_by, created_at
                 FROM iac_state_versions WHERE workspace_id = ?1 AND serial = ?2",
                params![workspace_id, serial],
                state_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn list_iac_resources(
        &self,
        project_id: i64,
        workspace_id: Option<i64>,
    ) -> Result<Vec<IacResourceRecord>> {
        self.call(move |conn| {
            let cols = "r.id, r.workspace_id, r.address, r.resource_type, r.name, r.provider_name, r.cloud_provider, r.region, r.attributes_json, r.status, r.estimated_monthly_cost, r.last_synced_at
                        FROM iac_resources r JOIN iac_workspaces w ON w.id = r.workspace_id";
            let mut stmt = match workspace_id {
                Some(_) => conn.prepare(&format!("SELECT {cols} WHERE w.project_id = ?1 AND r.workspace_id = ?2 ORDER BY r.address"))?,
                None => conn.prepare(&format!("SELECT {cols} WHERE w.project_id = ?1 ORDER BY r.cloud_provider, r.address"))?,
            };
            let rows = match workspace_id {
                Some(wid) => stmt.query_map(params![project_id, wid], resource_row)?,
                None => stmt.query_map([project_id], resource_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn mark_iac_workspace_drifted(
        &self,
        workspace_id: i64,
        drifted_addrs: Vec<String>,
    ) -> Result<()> {
        self.call(move |conn| {
            let now = now_millis();
            let ws_st = if drifted_addrs.is_empty() { "applied" } else { "drifted" };
            conn.execute(
                "UPDATE iac_workspaces SET status = ?2, last_drift_check_at = ?3, updated_at = ?3 WHERE id = ?1",
                params![workspace_id, ws_st, now],
            )?;
            conn.execute(
                "UPDATE iac_resources SET status = 'active' WHERE workspace_id = ?1",
                [workspace_id],
            )?;
            for addr in drifted_addrs {
                conn.execute(
                    "UPDATE iac_resources SET status = 'drifted' WHERE workspace_id = ?1 AND address = ?2",
                    params![workspace_id, addr],
                )?;
            }
            Ok(())
        })
        .await
    }

    pub async fn list_iac_policies(&self, project_id: i64) -> Result<Vec<IacPolicy>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, name, enabled, max_monthly_cost_usd, max_monthly_delta_usd, block_destroy, forbid_public_ingress, require_encryption, allowed_clouds_json, created_at, updated_at
                 FROM iac_policies WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], iac_policy_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_iac_policy(
        &self,
        project_id: i64,
        name: String,
        enabled: bool,
        max_monthly_cost_usd: f64,
        max_monthly_delta_usd: f64,
        block_destroy: bool,
        forbid_public_ingress: bool,
        require_encryption: bool,
        allowed_clouds: Vec<String>,
    ) -> Result<IacPolicy> {
        self.call(move |conn| {
            let now = now_millis();
            let ac = serde_json::to_string(&allowed_clouds).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO iac_policies (project_id, name, enabled, max_monthly_cost_usd, max_monthly_delta_usd, block_destroy, forbid_public_ingress, require_encryption, allowed_clouds_json, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
                params![
                    project_id, name, i64::from(enabled), max_monthly_cost_usd, max_monthly_delta_usd,
                    i64::from(block_destroy), i64::from(forbid_public_ingress), i64::from(require_encryption), ac, now
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, name, enabled, max_monthly_cost_usd, max_monthly_delta_usd, block_destroy, forbid_public_ingress, require_encryption, allowed_clouds_json, created_at, updated_at
                 FROM iac_policies WHERE id = ?1",
                [id],
                iac_policy_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_iac_policy(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM iac_policies WHERE id = ?1 AND project_id = ?2",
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

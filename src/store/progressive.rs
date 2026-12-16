//! Persistence for Phase 17 Progressive Delivery: rollout strategies, canary/blue-green/rolling
//! rollouts, and verification health/metric checks.

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use super::{Result, Store, StoreError, conflict, now_millis};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RolloutStep {
    pub weight: u32,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub pause_approval: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthCheckSpec {
    pub name: String,
    /// `http_health` or `kubernetes_rollout`.
    pub kind: String,
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_status")]
    pub expected_status: u16,
    #[serde(default)]
    pub max_latency_ms: u64,
    #[serde(default)]
    pub namespace: String,
    #[serde(default)]
    pub workload: String,
}

fn default_status() -> u16 {
    200
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricRuleSpec {
    pub name: String,
    /// HTTP JSON endpoint returning metric fields, or inline metric sample lookup.
    pub url: String,
    pub json_key: String,
    #[serde(default)]
    pub max_threshold: Option<f64>,
    #[serde(default)]
    pub min_threshold: Option<f64>,
    #[serde(default)]
    pub unit: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RolloutStrategy {
    pub id: i64,
    pub project_id: i64,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub description: String,
    pub steps: Vec<RolloutStep>,
    pub health_checks: Vec<HealthCheckSpec>,
    pub metrics_rules: Vec<MetricRuleSpec>,
    pub auto_rollback: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct NewRolloutStrategy {
    pub project_id: i64,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub description: String,
    pub steps: Vec<RolloutStep>,
    pub health_checks: Vec<HealthCheckSpec>,
    pub metrics_rules: Vec<MetricRuleSpec>,
    pub auto_rollback: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rollout {
    pub id: i64,
    pub project_id: i64,
    pub deployment_id: i64,
    pub environment_id: i64,
    pub target_id: Option<i64>,
    pub strategy_id: Option<i64>,
    pub strategy_kind: String,
    pub release_ref: String,
    pub status: String,
    pub current_step: i64,
    pub total_steps: i64,
    pub current_weight: i64,
    pub active_slot: String,
    pub candidate_slot: String,
    pub steps: Vec<RolloutStep>,
    pub health_checks: Vec<HealthCheckSpec>,
    pub metrics_rules: Vec<MetricRuleSpec>,
    pub auto_rollback: bool,
    pub summary: String,
    pub started_at: i64,
    pub updated_at: i64,
    pub finished_at: Option<i64>,
}

pub struct NewRollout {
    pub project_id: i64,
    pub deployment_id: i64,
    pub environment_id: i64,
    pub target_id: Option<i64>,
    pub strategy_id: Option<i64>,
    pub strategy_kind: String,
    pub release_ref: String,
    pub status: String,
    pub current_step: i64,
    pub total_steps: i64,
    pub current_weight: i64,
    pub active_slot: String,
    pub candidate_slot: String,
    pub steps: Vec<RolloutStep>,
    pub health_checks: Vec<HealthCheckSpec>,
    pub metrics_rules: Vec<MetricRuleSpec>,
    pub auto_rollback: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentVerification {
    pub id: i64,
    pub rollout_id: i64,
    pub step_index: i64,
    pub check_name: String,
    pub check_kind: String,
    pub status: String,
    pub value: f64,
    pub threshold: f64,
    pub unit: String,
    pub latency_ms: i64,
    pub details: String,
    pub checked_at: i64,
}

pub struct NewVerification {
    pub rollout_id: i64,
    pub step_index: i64,
    pub check_name: String,
    pub check_kind: String,
    pub status: String,
    pub value: f64,
    pub threshold: f64,
    pub unit: String,
    pub latency_ms: i64,
    pub details: String,
}

fn strategy_from_row(r: &Row) -> rusqlite::Result<RolloutStrategy> {
    let steps_s: String = r.get(6)?;
    let hc_s: String = r.get(7)?;
    let mr_s: String = r.get(8)?;
    Ok(RolloutStrategy {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        kind: r.get(4)?,
        description: r.get(5)?,
        steps: serde_json::from_str(&steps_s).unwrap_or_default(),
        health_checks: serde_json::from_str(&hc_s).unwrap_or_default(),
        metrics_rules: serde_json::from_str(&mr_s).unwrap_or_default(),
        auto_rollback: r.get::<_, i64>(9)? != 0,
        created_at: r.get(10)?,
        updated_at: r.get(11)?,
    })
}

fn rollout_from_row(r: &Row) -> rusqlite::Result<Rollout> {
    let steps_s: String = r.get(14)?;
    let hc_s: String = r.get(15)?;
    let mr_s: String = r.get(16)?;
    Ok(Rollout {
        id: r.get(0)?,
        project_id: r.get(1)?,
        deployment_id: r.get(2)?,
        environment_id: r.get(3)?,
        target_id: r.get(4)?,
        strategy_id: r.get(5)?,
        strategy_kind: r.get(6)?,
        release_ref: r.get(7)?,
        status: r.get(8)?,
        current_step: r.get(9)?,
        total_steps: r.get(10)?,
        current_weight: r.get(11)?,
        active_slot: r.get(12)?,
        candidate_slot: r.get(13)?,
        steps: serde_json::from_str(&steps_s).unwrap_or_default(),
        health_checks: serde_json::from_str(&hc_s).unwrap_or_default(),
        metrics_rules: serde_json::from_str(&mr_s).unwrap_or_default(),
        auto_rollback: r.get::<_, i64>(17)? != 0,
        summary: r.get(18)?,
        started_at: r.get(19)?,
        updated_at: r.get(20)?,
        finished_at: r.get(21)?,
    })
}

fn verif_from_row(r: &Row) -> rusqlite::Result<DeploymentVerification> {
    Ok(DeploymentVerification {
        id: r.get(0)?,
        rollout_id: r.get(1)?,
        step_index: r.get(2)?,
        check_name: r.get(3)?,
        check_kind: r.get(4)?,
        status: r.get(5)?,
        value: r.get(6)?,
        threshold: r.get(7)?,
        unit: r.get(8)?,
        latency_ms: r.get(9)?,
        details: r.get(10)?,
        checked_at: r.get(11)?,
    })
}

const STRAT_COLS: &str = "id, project_id, slug, name, kind, description, steps_json,
    health_checks_json, metrics_rules_json, auto_rollback, created_at, updated_at
    FROM rollout_strategies";

const ROLLOUT_COLS: &str = "id, project_id, deployment_id, environment_id, target_id, strategy_id,
    strategy_kind, release_ref, status, current_step, total_steps, current_weight, active_slot,
    candidate_slot, steps_json, health_checks_json, metrics_rules_json, auto_rollback, summary,
    started_at, updated_at, finished_at FROM rollouts";

impl Store {
    pub async fn list_rollout_strategies(&self, project_id: i64) -> Result<Vec<RolloutStrategy>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {STRAT_COLS} WHERE project_id = ?1 ORDER BY name, id"
            ))?;
            let rows = stmt.query_map([project_id], strategy_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_rollout_strategy(&self, project_id: i64, id: i64) -> Result<RolloutStrategy> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {STRAT_COLS} WHERE id = ?1 AND project_id = ?2"),
                params![id, project_id],
                strategy_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn create_rollout_strategy(
        &self,
        input: NewRolloutStrategy,
    ) -> Result<RolloutStrategy> {
        self.call(move |conn| {
            let now = now_millis();
            let s_json = serde_json::to_string(&input.steps).unwrap_or_else(|_| "[]".into());
            let hc_json =
                serde_json::to_string(&input.health_checks).unwrap_or_else(|_| "[]".into());
            let mr_json =
                serde_json::to_string(&input.metrics_rules).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO rollout_strategies (
                    project_id, slug, name, kind, description, steps_json,
                    health_checks_json, metrics_rules_json, auto_rollback, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
                params![
                    input.project_id,
                    input.slug,
                    input.name,
                    input.kind,
                    input.description,
                    s_json,
                    hc_json,
                    mr_json,
                    i64::from(input.auto_rollback),
                    now,
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {STRAT_COLS} WHERE id = ?1"),
                [id],
                strategy_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_rollout_strategy(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM rollout_strategies WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn last_active_slot(&self, environment_id: i64) -> Result<String> {
        self.call(move |conn| {
            let slot: Option<String> = conn
                .query_row(
                    "SELECT active_slot FROM rollouts
                     WHERE environment_id = ?1 AND strategy_kind = 'blue_green' AND status = 'promoted'
                     ORDER BY id DESC LIMIT 1",
                    [environment_id],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(slot.unwrap_or_else(|| "blue".into()))
        })
        .await
    }

    pub async fn create_rollout(&self, input: NewRollout) -> Result<Rollout> {
        self.call(move |conn| {
            let now = now_millis();
            let s_json = serde_json::to_string(&input.steps).unwrap_or_else(|_| "[]".into());
            let hc_json = serde_json::to_string(&input.health_checks).unwrap_or_else(|_| "[]".into());
            let mr_json = serde_json::to_string(&input.metrics_rules).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO rollouts (
                    project_id, deployment_id, environment_id, target_id, strategy_id,
                    strategy_kind, release_ref, status, current_step, total_steps,
                    current_weight, active_slot, candidate_slot, steps_json,
                    health_checks_json, metrics_rules_json, auto_rollback, summary,
                    started_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?19)",
                params![
                    input.project_id,
                    input.deployment_id,
                    input.environment_id,
                    input.target_id,
                    input.strategy_id,
                    input.strategy_kind,
                    input.release_ref,
                    input.status,
                    input.current_step,
                    input.total_steps,
                    input.current_weight,
                    input.active_slot,
                    input.candidate_slot,
                    s_json,
                    hc_json,
                    mr_json,
                    i64::from(input.auto_rollback),
                    input.summary,
                    now,
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(&format!("SELECT {ROLLOUT_COLS} WHERE id = ?1"), [id], rollout_from_row)
                .map_err(Into::into)
        })
        .await
    }

    pub async fn list_rollouts(&self, project_id: i64) -> Result<Vec<Rollout>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {ROLLOUT_COLS} WHERE project_id = ?1 ORDER BY id DESC LIMIT 100"
            ))?;
            let rows = stmt.query_map([project_id], rollout_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_rollout(&self, project_id: i64, id: i64) -> Result<Rollout> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {ROLLOUT_COLS} WHERE id = ?1 AND project_id = ?2"),
                params![id, project_id],
                rollout_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn update_rollout_state(
        &self,
        id: i64,
        status: &str,
        current_step: i64,
        current_weight: i64,
        active_slot: &str,
        summary: String,
    ) -> Result<Rollout> {
        let status = status.to_string();
        let active_slot = active_slot.to_string();
        self.call(move |conn| {
            let now = now_millis();
            let finished =
                matches!(status.as_str(), "promoted" | "failed" | "rolled_back").then_some(now);
            conn.execute(
                "UPDATE rollouts SET
                    status = ?2,
                    current_step = ?3,
                    current_weight = ?4,
                    active_slot = ?5,
                    summary = ?6,
                    updated_at = ?7,
                    finished_at = COALESCE(?8, finished_at)
                 WHERE id = ?1",
                params![
                    id,
                    status,
                    current_step,
                    current_weight,
                    active_slot,
                    summary,
                    now,
                    finished
                ],
            )?;
            conn.query_row(
                &format!("SELECT {ROLLOUT_COLS} WHERE id = ?1"),
                [id],
                rollout_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn record_verification(
        &self,
        input: NewVerification,
    ) -> Result<DeploymentVerification> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO deployment_verifications (
                    rollout_id, step_index, check_name, check_kind, status, value,
                    threshold, unit, latency_ms, details, checked_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    input.rollout_id,
                    input.step_index,
                    input.check_name,
                    input.check_kind,
                    input.status,
                    input.value,
                    input.threshold,
                    input.unit,
                    input.latency_ms,
                    input.details,
                    now,
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, rollout_id, step_index, check_name, check_kind, status, value,
                        threshold, unit, latency_ms, details, checked_at
                 FROM deployment_verifications WHERE id = ?1",
                [id],
                verif_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn rollout_verifications(
        &self,
        rollout_id: i64,
    ) -> Result<Vec<DeploymentVerification>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, rollout_id, step_index, check_name, check_kind, status, value,
                        threshold, unit, latency_ms, details, checked_at
                 FROM deployment_verifications WHERE rollout_id = ?1 ORDER BY id DESC LIMIT 200",
            )?;
            let rows = stmt.query_map([rollout_id], verif_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }
}

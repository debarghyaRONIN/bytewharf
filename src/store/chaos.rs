//! Store operations for Phase 27: chaos engineering and resilience testing.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Result, Store, StoreError, now_millis};
use crate::chaos::BlastPolicyConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChaosBlastPolicy {
    pub project_id: i64,
    pub max_blast_radius_pct: i64,
    pub max_affected_targets: i64,
    pub block_production_without_approval: bool,
    pub require_steady_state_hypothesis: bool,
    pub updated_by: Option<i64>,
    pub updated_at: i64,
}

impl From<&ChaosBlastPolicy> for BlastPolicyConfig {
    fn from(p: &ChaosBlastPolicy) -> Self {
        Self {
            max_blast_radius_pct: p.max_blast_radius_pct,
            max_affected_targets: p.max_affected_targets,
            block_production_without_approval: p.block_production_without_approval,
            require_steady_state_hypothesis: p.require_steady_state_hypothesis,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChaosExperiment {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub description: String,
    pub target_kind: String,
    pub fault_type: String,
    pub environment_id: Option<i64>,
    pub environment_name: String,
    pub target_selector: Value,
    pub fault_params: Value,
    pub hypothesis: Value,
    pub blast_radius_pct: i64,
    pub max_affected_targets: i64,
    pub abort_on_breach: bool,
    pub schedule_cron: String,
    pub next_run_at: Option<i64>,
    pub enabled: bool,
    pub created_by: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct NewChaosExperiment {
    pub project_id: i64,
    pub name: String,
    pub description: String,
    pub target_kind: String,
    pub fault_type: String,
    pub environment_id: Option<i64>,
    pub environment_name: String,
    pub target_selector: Value,
    pub fault_params: Value,
    pub hypothesis: Value,
    pub blast_radius_pct: i64,
    pub max_affected_targets: i64,
    pub abort_on_breach: bool,
    pub schedule_cron: String,
    pub next_run_at: Option<i64>,
    pub enabled: bool,
    pub created_by: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChaosGameDay {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub description: String,
    pub experiment_ids: Vec<i64>,
    pub status: String,
    pub created_by: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChaosExperimentRun {
    pub id: i64,
    pub project_id: i64,
    pub experiment_id: i64,
    pub gameday_id: Option<i64>,
    pub trigger_kind: String,
    pub status: String,
    pub pre_steady_state_ok: bool,
    pub during_steady_state_ok: bool,
    pub post_steady_state_ok: bool,
    pub rollback_triggered: bool,
    pub rollback_reason: String,
    pub affected_targets: i64,
    pub resilience_score: f64,
    pub metrics: Vec<Value>,
    pub events: Vec<Value>,
    pub triggered_by: Option<i64>,
    pub started_at: i64,
    pub finished_at: Option<i64>,
}

pub struct NewChaosRun {
    pub project_id: i64,
    pub experiment_id: i64,
    pub gameday_id: Option<i64>,
    pub trigger_kind: String,
    pub status: String,
    pub pre_steady_state_ok: bool,
    pub during_steady_state_ok: bool,
    pub post_steady_state_ok: bool,
    pub rollback_triggered: bool,
    pub rollback_reason: String,
    pub affected_targets: i64,
    pub resilience_score: f64,
    pub metrics: Vec<Value>,
    pub events: Vec<Value>,
    pub triggered_by: Option<i64>,
    pub started_at: i64,
    pub finished_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChaosResilienceReport {
    pub total_experiments: i64,
    pub scheduled_experiments: i64,
    pub total_runs: i64,
    pub completed_runs: i64,
    pub rolled_back_runs: i64,
    pub average_resilience_score: f64,
    pub resilience_grade: String,
    pub steady_state_pass_rate_pct: f64,
    pub by_target_kind: BTreeMap<String, i64>,
    pub gamedays_count: i64,
}

fn exp_row(r: &Row) -> rusqlite::Result<ChaosExperiment> {
    let sel_s: String = r.get(8)?;
    let par_s: String = r.get(9)?;
    let hyp_s: String = r.get(10)?;
    Ok(ChaosExperiment {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        description: r.get(3)?,
        target_kind: r.get(4)?,
        fault_type: r.get(5)?,
        environment_id: r.get(6)?,
        environment_name: r.get(7)?,
        target_selector: serde_json::from_str(&sel_s).unwrap_or_else(|_| json!({})),
        fault_params: serde_json::from_str(&par_s).unwrap_or_else(|_| json!({})),
        hypothesis: serde_json::from_str(&hyp_s).unwrap_or_else(|_| json!({})),
        blast_radius_pct: r.get(11)?,
        max_affected_targets: r.get(12)?,
        abort_on_breach: r.get::<_, i64>(13)? != 0,
        schedule_cron: r.get(14)?,
        next_run_at: r.get(15)?,
        enabled: r.get::<_, i64>(16)? != 0,
        created_by: r.get(17)?,
        created_at: r.get(18)?,
        updated_at: r.get(19)?,
    })
}

fn run_row(r: &Row) -> rusqlite::Result<ChaosExperimentRun> {
    let m_s: String = r.get(13)?;
    let e_s: String = r.get(14)?;
    Ok(ChaosExperimentRun {
        id: r.get(0)?,
        project_id: r.get(1)?,
        experiment_id: r.get(2)?,
        gameday_id: r.get(3)?,
        trigger_kind: r.get(4)?,
        status: r.get(5)?,
        pre_steady_state_ok: r.get::<_, i64>(6)? != 0,
        during_steady_state_ok: r.get::<_, i64>(7)? != 0,
        post_steady_state_ok: r.get::<_, i64>(8)? != 0,
        rollback_triggered: r.get::<_, i64>(9)? != 0,
        rollback_reason: r.get(10)?,
        affected_targets: r.get(11)?,
        resilience_score: r.get(12)?,
        metrics: serde_json::from_str(&m_s).unwrap_or_default(),
        events: serde_json::from_str(&e_s).unwrap_or_default(),
        triggered_by: r.get(15)?,
        started_at: r.get(16)?,
        finished_at: r.get(17)?,
    })
}

fn gd_row(r: &Row) -> rusqlite::Result<ChaosGameDay> {
    let ids_s: String = r.get(4)?;
    Ok(ChaosGameDay {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        description: r.get(3)?,
        experiment_ids: serde_json::from_str(&ids_s).unwrap_or_default(),
        status: r.get(5)?,
        created_by: r.get(6)?,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

const EXP_COLS: &str = "id, project_id, name, description, target_kind, fault_type, environment_id, environment_name, target_selector_json, fault_params_json, hypothesis_json, blast_radius_pct, max_affected_targets, abort_on_breach, schedule_cron, next_run_at, enabled, created_by, created_at, updated_at";
const RUN_COLS: &str = "id, project_id, experiment_id, gameday_id, trigger_kind, status, pre_steady_state_ok, during_steady_state_ok, post_steady_state_ok, rollback_triggered, rollback_reason, affected_targets, resilience_score, metrics_json, events_json, triggered_by, started_at, finished_at";

impl Store {
    pub async fn get_chaos_blast_policy(&self, project_id: i64) -> Result<ChaosBlastPolicy> {
        self.call(move |conn| {
            let row = conn
                .query_row(
                    "SELECT project_id, max_blast_radius_pct, max_affected_targets, block_production_without_approval, require_steady_state_hypothesis, updated_by, updated_at
                     FROM chaos_blast_policies WHERE project_id = ?1",
                    [project_id],
                    |r| {
                        Ok(ChaosBlastPolicy {
                            project_id: r.get(0)?,
                            max_blast_radius_pct: r.get(1)?,
                            max_affected_targets: r.get(2)?,
                            block_production_without_approval: r.get::<_, i64>(3)? != 0,
                            require_steady_state_hypothesis: r.get::<_, i64>(4)? != 0,
                            updated_by: r.get(5)?,
                            updated_at: r.get(6)?,
                        })
                    },
                )
                .optional()?;
            Ok(row.unwrap_or_else(|| {
                let def = BlastPolicyConfig::default();
                ChaosBlastPolicy {
                    project_id,
                    max_blast_radius_pct: def.max_blast_radius_pct,
                    max_affected_targets: def.max_affected_targets,
                    block_production_without_approval: def.block_production_without_approval,
                    require_steady_state_hypothesis: def.require_steady_state_hypothesis,
                    updated_by: None,
                    updated_at: 0,
                }
            }))
        })
        .await
    }

    pub async fn set_chaos_blast_policy(
        &self,
        project_id: i64,
        cfg: BlastPolicyConfig,
        updated_by: Option<i64>,
    ) -> Result<ChaosBlastPolicy> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO chaos_blast_policies (project_id, max_blast_radius_pct, max_affected_targets, block_production_without_approval, require_steady_state_hypothesis, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(project_id) DO UPDATE SET
                   max_blast_radius_pct = excluded.max_blast_radius_pct,
                   max_affected_targets = excluded.max_affected_targets,
                   block_production_without_approval = excluded.block_production_without_approval,
                   require_steady_state_hypothesis = excluded.require_steady_state_hypothesis,
                   updated_by = excluded.updated_by,
                   updated_at = excluded.updated_at",
                params![
                    project_id,
                    cfg.max_blast_radius_pct.clamp(1, 100),
                    cfg.max_affected_targets.max(1),
                    i64::from(cfg.block_production_without_approval),
                    i64::from(cfg.require_steady_state_hypothesis),
                    updated_by,
                    now
                ],
            )?;
            Ok(ChaosBlastPolicy {
                project_id,
                max_blast_radius_pct: cfg.max_blast_radius_pct.clamp(1, 100),
                max_affected_targets: cfg.max_affected_targets.max(1),
                block_production_without_approval: cfg.block_production_without_approval,
                require_steady_state_hypothesis: cfg.require_steady_state_hypothesis,
                updated_by,
                updated_at: now,
            })
        })
        .await
    }

    pub async fn create_chaos_experiment(
        &self,
        input: NewChaosExperiment,
    ) -> Result<ChaosExperiment> {
        self.call(move |conn| {
            let now = now_millis();
            let sel_s =
                serde_json::to_string(&input.target_selector).unwrap_or_else(|_| "{}".into());
            let par_s = serde_json::to_string(&input.fault_params).unwrap_or_else(|_| "{}".into());
            let hyp_s = serde_json::to_string(&input.hypothesis).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO chaos_experiments (project_id, name, description, target_kind, fault_type, environment_id, environment_name, target_selector_json, fault_params_json, hypothesis_json, blast_radius_pct, max_affected_targets, abort_on_breach, schedule_cron, next_run_at, enabled, created_by, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?18)",
                params![
                    input.project_id,
                    input.name,
                    input.description,
                    input.target_kind,
                    input.fault_type,
                    input.environment_id,
                    input.environment_name,
                    sel_s,
                    par_s,
                    hyp_s,
                    input.blast_radius_pct,
                    input.max_affected_targets,
                    i64::from(input.abort_on_breach),
                    input.schedule_cron,
                    input.next_run_at,
                    i64::from(input.enabled),
                    input.created_by,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {EXP_COLS} FROM chaos_experiments WHERE id = ?1"),
                [id],
                exp_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_chaos_experiments(&self, project_id: i64) -> Result<Vec<ChaosExperiment>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {EXP_COLS} FROM chaos_experiments WHERE project_id = ?1 ORDER BY id DESC"
            ))?;
            let rows = stmt.query_map([project_id], exp_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_chaos_experiment(&self, project_id: i64, id: i64) -> Result<ChaosExperiment> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {EXP_COLS} FROM chaos_experiments WHERE project_id = ?1 AND id = ?2"
                ),
                params![project_id, id],
                exp_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn schedule_chaos_experiment(
        &self,
        project_id: i64,
        id: i64,
        schedule_cron: String,
        next_run_at: Option<i64>,
    ) -> Result<ChaosExperiment> {
        self.call(move |conn| {
            let now = now_millis();
            let changed = conn.execute(
                "UPDATE chaos_experiments SET schedule_cron = ?1, next_run_at = ?2, updated_at = ?3
                 WHERE project_id = ?4 AND id = ?5",
                params![schedule_cron, next_run_at, now, project_id, id],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                &format!("SELECT {EXP_COLS} FROM chaos_experiments WHERE id = ?1"),
                [id],
                exp_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_chaos_experiment(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let changed = conn.execute(
                "DELETE FROM chaos_experiments WHERE project_id = ?1 AND id = ?2",
                params![project_id, id],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn create_chaos_run(&self, run: NewChaosRun) -> Result<ChaosExperimentRun> {
        self.call(move |conn| {
            let m_s = serde_json::to_string(&run.metrics).unwrap_or_else(|_| "[]".into());
            let e_s = serde_json::to_string(&run.events).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO chaos_experiment_runs (project_id, experiment_id, gameday_id, trigger_kind, status, pre_steady_state_ok, during_steady_state_ok, post_steady_state_ok, rollback_triggered, rollback_reason, affected_targets, resilience_score, metrics_json, events_json, triggered_by, started_at, finished_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
                params![
                    run.project_id,
                    run.experiment_id,
                    run.gameday_id,
                    run.trigger_kind,
                    run.status,
                    i64::from(run.pre_steady_state_ok),
                    i64::from(run.during_steady_state_ok),
                    i64::from(run.post_steady_state_ok),
                    i64::from(run.rollback_triggered),
                    run.rollback_reason,
                    run.affected_targets,
                    run.resilience_score,
                    m_s,
                    e_s,
                    run.triggered_by,
                    run.started_at,
                    run.finished_at
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {RUN_COLS} FROM chaos_experiment_runs WHERE id = ?1"),
                [id],
                run_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_chaos_runs(&self, project_id: i64) -> Result<Vec<ChaosExperimentRun>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {RUN_COLS} FROM chaos_experiment_runs WHERE project_id = ?1 ORDER BY id DESC LIMIT 100"
            ))?;
            let rows = stmt.query_map([project_id], run_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_chaos_run(&self, project_id: i64, run_id: i64) -> Result<ChaosExperimentRun> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {RUN_COLS} FROM chaos_experiment_runs WHERE project_id = ?1 AND id = ?2"
                ),
                params![project_id, run_id],
                run_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn update_chaos_run(
        &self,
        updated: ChaosExperimentRun,
    ) -> Result<ChaosExperimentRun> {
        self.call(move |conn| {
            let m_s = serde_json::to_string(&updated.metrics).unwrap_or_else(|_| "[]".into());
            let e_s = serde_json::to_string(&updated.events).unwrap_or_else(|_| "[]".into());
            let changed = conn.execute(
                "UPDATE chaos_experiment_runs
                 SET status = ?1, during_steady_state_ok = ?2, post_steady_state_ok = ?3,
                     rollback_triggered = ?4, rollback_reason = ?5, resilience_score = ?6,
                     metrics_json = ?7, events_json = ?8, finished_at = ?9
                 WHERE project_id = ?10 AND id = ?11",
                params![
                    updated.status,
                    i64::from(updated.during_steady_state_ok),
                    i64::from(updated.post_steady_state_ok),
                    i64::from(updated.rollback_triggered),
                    updated.rollback_reason,
                    updated.resilience_score,
                    m_s,
                    e_s,
                    updated.finished_at,
                    updated.project_id,
                    updated.id
                ],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                &format!("SELECT {RUN_COLS} FROM chaos_experiment_runs WHERE id = ?1"),
                [updated.id],
                run_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn create_chaos_gameday(
        &self,
        project_id: i64,
        name: String,
        description: String,
        experiment_ids: Vec<i64>,
        created_by: Option<i64>,
    ) -> Result<ChaosGameDay> {
        self.call(move |conn| {
            let now = now_millis();
            let ids_s = serde_json::to_string(&experiment_ids).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO chaos_gamedays (project_id, name, description, experiment_ids_json, status, created_by, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 'ready', ?5, ?6, ?6)",
                params![project_id, name, description, ids_s, created_by, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, name, description, experiment_ids_json, status, created_by, created_at, updated_at
                 FROM chaos_gamedays WHERE id = ?1",
                [id],
                gd_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_chaos_gamedays(&self, project_id: i64) -> Result<Vec<ChaosGameDay>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, name, description, experiment_ids_json, status, created_by, created_at, updated_at
                 FROM chaos_gamedays WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], gd_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_chaos_gameday(&self, project_id: i64, id: i64) -> Result<ChaosGameDay> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, name, description, experiment_ids_json, status, created_by, created_at, updated_at
                 FROM chaos_gamedays WHERE project_id = ?1 AND id = ?2",
                params![project_id, id],
                gd_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn chaos_resilience_report(&self, project_id: i64) -> Result<ChaosResilienceReport> {
        self.call(move |conn| {
            let total_experiments: i64 = conn.query_row(
                "SELECT COUNT(*) FROM chaos_experiments WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            let scheduled_experiments: i64 = conn.query_row(
                "SELECT COUNT(*) FROM chaos_experiments WHERE project_id = ?1 AND schedule_cron != ''",
                [project_id],
                |r| r.get(0),
            )?;
            let gamedays_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM chaos_gamedays WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            let mut by_target_kind = BTreeMap::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT target_kind, COUNT(*) FROM chaos_experiments WHERE project_id = ?1 GROUP BY target_kind",
                )?;
                let rows = stmt.query_map([project_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })?;
                for row in rows.flatten() {
                    by_target_kind.insert(row.0, row.1);
                }
            }
            let total_runs: i64 = conn.query_row(
                "SELECT COUNT(*) FROM chaos_experiment_runs WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            let completed_runs: i64 = conn.query_row(
                "SELECT COUNT(*) FROM chaos_experiment_runs WHERE project_id = ?1 AND status = 'completed'",
                [project_id],
                |r| r.get(0),
            )?;
            let rolled_back_runs: i64 = conn.query_row(
                "SELECT COUNT(*) FROM chaos_experiment_runs WHERE project_id = ?1 AND rollback_triggered = 1",
                [project_id],
                |r| r.get(0),
            )?;
            let ss_ok_runs: i64 = conn.query_row(
                "SELECT COUNT(*) FROM chaos_experiment_runs WHERE project_id = ?1 AND pre_steady_state_ok = 1 AND during_steady_state_ok = 1 AND post_steady_state_ok = 1",
                [project_id],
                |r| r.get(0),
            )?;
            let avg_score: f64 = conn
                .query_row(
                    "SELECT COALESCE(AVG(resilience_score), 100.0) FROM chaos_experiment_runs WHERE project_id = ?1",
                    [project_id],
                    |r| r.get(0),
                )
                .unwrap_or(100.0);
            let avg_rounded = (avg_score * 100.0).round() / 100.0;
            let grade = match avg_rounded {
                s if s >= 90.0 => "A",
                s if s >= 80.0 => "B",
                s if s >= 70.0 => "C",
                s if s >= 60.0 => "D",
                _ => "F",
            };
            let pass_rate = if total_runs > 0 {
                ((ss_ok_runs as f64 / total_runs as f64) * 10000.0).round() / 100.0
            } else {
                100.0
            };
            Ok(ChaosResilienceReport {
                total_experiments,
                scheduled_experiments,
                total_runs,
                completed_runs,
                rolled_back_runs,
                average_resilience_score: avg_rounded,
                resilience_grade: grade.to_string(),
                steady_state_pass_rate_pct: pass_rate,
                by_target_kind,
                gamedays_count,
            })
        })
        .await
    }
}

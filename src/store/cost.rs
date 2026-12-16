//! Store operations for Phase 30: cloud, Kubernetes & AI cost management.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Result, Store, StoreError, now_millis};
use crate::cost::{
    detect_cost_anomaly, estimate_llm_cost_usd, forecast_monthly_spend, recommend_for_utilization,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CostRecord {
    pub id: i64,
    pub project_id: i64,
    pub provider: String,
    pub service_name: String,
    pub team: String,
    pub environment: String,
    pub namespace: String,
    pub cluster: String,
    pub cost_center: String,
    pub amount_usd: f64,
    pub usage_hours: f64,
    pub cpu_pct: f64,
    pub memory_pct: f64,
    pub resource_id: String,
    pub labels: Value,
    pub period_date: String,
    pub created_at: i64,
}

pub struct NewCostRecord {
    pub project_id: i64,
    pub provider: String,
    pub service_name: String,
    pub team: String,
    pub environment: String,
    pub namespace: String,
    pub cluster: String,
    pub cost_center: String,
    pub amount_usd: f64,
    pub usage_hours: f64,
    pub cpu_pct: f64,
    pub memory_pct: f64,
    pub resource_id: String,
    pub labels: Value,
    pub period_date: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CostBudget {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub scope_kind: String,
    pub scope_value: String,
    pub monthly_limit_usd: f64,
    pub alert_at_pct: f64,
    pub current_spend_usd: f64,
    pub forecast_usd: f64,
    pub status: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CostBudgetAlert {
    pub id: i64,
    pub project_id: i64,
    pub budget_id: i64,
    pub severity: String,
    pub message: String,
    pub spend_usd: f64,
    pub limit_usd: f64,
    pub triggered_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CostAnomaly {
    pub id: i64,
    pub project_id: i64,
    pub provider: String,
    pub service_name: String,
    pub period_date: String,
    pub expected_usd: f64,
    pub actual_usd: f64,
    pub deviation_pct: f64,
    pub status: String,
    pub detected_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CostRecommendation {
    pub id: i64,
    pub project_id: i64,
    pub resource_id: String,
    pub provider: String,
    pub kind: String,
    pub summary: String,
    pub estimated_save_usd: f64,
    pub status: String,
    pub action_taken: String,
    pub created_at: i64,
    pub applied_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiUsageCost {
    pub id: i64,
    pub project_id: i64,
    pub provider: String,
    pub model: String,
    pub feature_name: String,
    pub team: String,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub gpu_hours: f64,
    pub cost_usd: f64,
    pub created_at: i64,
}

pub struct NewAiUsageCost {
    pub project_id: i64,
    pub provider: String,
    pub model: String,
    pub feature_name: String,
    pub team: String,
    pub prompt_tokens: i64,
    pub completion_tokens: i64,
    pub gpu_hours: f64,
    pub explicit_cost_usd: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CostDashboard {
    pub total_cloud_spend_usd: f64,
    pub total_ai_spend_usd: f64,
    pub combined_spend_usd: f64,
    pub forecasted_month_usd: f64,
    pub potential_savings_usd: f64,
    pub open_anomalies: i64,
    pub active_budget_alerts: i64,
    pub by_provider: BTreeMap<String, f64>,
    pub by_team: BTreeMap<String, f64>,
    pub by_ai_model: BTreeMap<String, f64>,
    pub chargeback_rows: Vec<Value>,
}

fn cost_row(r: &Row) -> rusqlite::Result<CostRecord> {
    let ls: String = r.get(14)?;
    Ok(CostRecord {
        id: r.get(0)?,
        project_id: r.get(1)?,
        provider: r.get(2)?,
        service_name: r.get(3)?,
        team: r.get(4)?,
        environment: r.get(5)?,
        namespace: r.get(6)?,
        cluster: r.get(7)?,
        cost_center: r.get(8)?,
        amount_usd: r.get(9)?,
        usage_hours: r.get(10)?,
        cpu_pct: r.get(11)?,
        memory_pct: r.get(12)?,
        resource_id: r.get(13)?,
        labels: serde_json::from_str(&ls).unwrap_or_else(|_| json!({})),
        period_date: r.get(15)?,
        created_at: r.get(16)?,
    })
}

fn budget_row(r: &Row) -> rusqlite::Result<CostBudget> {
    Ok(CostBudget {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        scope_kind: r.get(3)?,
        scope_value: r.get(4)?,
        monthly_limit_usd: r.get(5)?,
        alert_at_pct: r.get(6)?,
        current_spend_usd: r.get(7)?,
        forecast_usd: r.get(8)?,
        status: r.get(9)?,
        created_at: r.get(10)?,
        updated_at: r.get(11)?,
    })
}

impl Store {
    /// Records cloud/k8s usage cost, runs anomaly detection vs prior records for the same
    /// provider+service, and generates idle/rightsizing optimization recommendations if needed.
    pub async fn ingest_cost_record(&self, input: NewCostRecord) -> Result<CostRecord> {
        self.call(move |conn| {
            let now = now_millis();
            // Gather historical amounts for anomaly baseline before insert
            let mut baseline = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT amount_usd FROM cost_records
                     WHERE project_id = ?1 AND provider = ?2 AND service_name = ?3
                     ORDER BY id DESC LIMIT 14",
                )?;
                let rows = stmt.query_map(
                    params![input.project_id, input.provider, input.service_name],
                    |r| r.get::<_, f64>(0),
                )?;
                for v in rows.flatten() {
                    baseline.push(v);
                }
            }

            let ls = serde_json::to_string(&input.labels).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO cost_records (project_id, provider, service_name, team, environment, namespace, cluster, cost_center, amount_usd, usage_hours, cpu_pct, memory_pct, resource_id, labels_json, period_date, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                params![
                    input.project_id,
                    input.provider,
                    input.service_name,
                    input.team,
                    input.environment,
                    input.namespace,
                    input.cluster,
                    input.cost_center,
                    input.amount_usd,
                    input.usage_hours,
                    input.cpu_pct,
                    input.memory_pct,
                    input.resource_id,
                    ls,
                    input.period_date,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();

            let anom = detect_cost_anomaly(&baseline, input.amount_usd);
            if anom.is_anomaly {
                let _ = conn.execute(
                    "INSERT INTO cost_anomalies (project_id, provider, service_name, period_date, expected_usd, actual_usd, deviation_pct, status, detected_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'open', ?8)",
                    params![
                        input.project_id,
                        input.provider,
                        input.service_name,
                        input.period_date,
                        anom.expected_usd,
                        input.amount_usd,
                        anom.deviation_pct,
                        now
                    ],
                );
            }

            let res_label = if input.resource_id.is_empty() {
                format!("{}/{}", input.provider, input.service_name)
            } else {
                input.resource_id.clone()
            };
            if let Some((rec_kind, summary, save)) = recommend_for_utilization(
                &input.provider,
                &res_label,
                input.amount_usd,
                input.cpu_pct,
                input.memory_pct,
            ) {
                let _ = conn.execute(
                    "INSERT INTO cost_recommendations (project_id, resource_id, provider, kind, summary, estimated_save_usd, status, action_taken, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'open', '', ?7)",
                    params![
                        input.project_id,
                        res_label,
                        input.provider,
                        rec_kind,
                        summary,
                        save,
                        now
                    ],
                );
            }

            conn.query_row(
                "SELECT id, project_id, provider, service_name, team, environment, namespace, cluster, cost_center, amount_usd, usage_hours, cpu_pct, memory_pct, resource_id, labels_json, period_date, created_at
                 FROM cost_records WHERE id = ?1",
                [id],
                cost_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_cost_records(
        &self,
        project_id: i64,
        provider: Option<String>,
    ) -> Result<Vec<CostRecord>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, provider, service_name, team, environment, namespace, cluster, cost_center, amount_usd, usage_hours, cpu_pct, memory_pct, resource_id, labels_json, period_date, created_at
                 FROM cost_records WHERE project_id = ?1 AND (?2 IS NULL OR provider = ?2)
                 ORDER BY id DESC LIMIT 200",
            )?;
            let rows = stmt.query_map(params![project_id, provider], cost_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn record_ai_usage_cost(&self, input: NewAiUsageCost) -> Result<AiUsageCost> {
        self.call(move |conn| {
            let now = now_millis();
            let cost = input.explicit_cost_usd.unwrap_or_else(|| {
                estimate_llm_cost_usd(
                    &input.model,
                    input.prompt_tokens,
                    input.completion_tokens,
                    input.gpu_hours,
                )
            });
            conn.execute(
                "INSERT INTO ai_usage_costs (project_id, provider, model, feature_name, team, prompt_tokens, completion_tokens, gpu_hours, cost_usd, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    input.project_id,
                    input.provider,
                    input.model,
                    input.feature_name,
                    input.team,
                    input.prompt_tokens.max(0),
                    input.completion_tokens.max(0),
                    input.gpu_hours.max(0.0),
                    cost,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, provider, model, feature_name, team, prompt_tokens, completion_tokens, gpu_hours, cost_usd, created_at
                 FROM ai_usage_costs WHERE id = ?1",
                [id],
                |r| {
                    Ok(AiUsageCost {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        provider: r.get(2)?,
                        model: r.get(3)?,
                        feature_name: r.get(4)?,
                        team: r.get(5)?,
                        prompt_tokens: r.get(6)?,
                        completion_tokens: r.get(7)?,
                        gpu_hours: r.get(8)?,
                        cost_usd: r.get(9)?,
                        created_at: r.get(10)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_ai_usage_costs(&self, project_id: i64) -> Result<Vec<AiUsageCost>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, provider, model, feature_name, team, prompt_tokens, completion_tokens, gpu_hours, cost_usd, created_at
                 FROM ai_usage_costs WHERE project_id = ?1 ORDER BY id DESC LIMIT 200",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                Ok(AiUsageCost {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    provider: r.get(2)?,
                    model: r.get(3)?,
                    feature_name: r.get(4)?,
                    team: r.get(5)?,
                    prompt_tokens: r.get(6)?,
                    completion_tokens: r.get(7)?,
                    gpu_hours: r.get(8)?,
                    cost_usd: r.get(9)?,
                    created_at: r.get(10)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn create_cost_budget(
        &self,
        project_id: i64,
        name: String,
        scope_kind: String,
        scope_value: String,
        monthly_limit_usd: f64,
        alert_at_pct: f64,
    ) -> Result<CostBudget> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO cost_budgets (project_id, name, scope_kind, scope_value, monthly_limit_usd, alert_at_pct, current_spend_usd, forecast_usd, status, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0.0, 0.0, 'ok', ?7, ?7)",
                params![
                    project_id,
                    name,
                    scope_kind,
                    scope_value,
                    monthly_limit_usd.max(1.0),
                    alert_at_pct.clamp(1.0, 200.0),
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, name, scope_kind, scope_value, monthly_limit_usd, alert_at_pct, current_spend_usd, forecast_usd, status, created_at, updated_at
                 FROM cost_budgets WHERE id = ?1",
                [id],
                budget_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_cost_budgets(&self, project_id: i64) -> Result<Vec<CostBudget>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, name, scope_kind, scope_value, monthly_limit_usd, alert_at_pct, current_spend_usd, forecast_usd, status, created_at, updated_at
                 FROM cost_budgets WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], budget_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn evaluate_cost_budgets(
        &self,
        project_id: i64,
        day_of_month: i64,
    ) -> Result<Vec<CostBudgetAlert>> {
        self.call(move |conn| {
            let now = now_millis();
            let budgets: Vec<CostBudget> = {
                let mut stmt = conn.prepare(
                    "SELECT id, project_id, name, scope_kind, scope_value, monthly_limit_usd, alert_at_pct, current_spend_usd, forecast_usd, status, created_at, updated_at
                     FROM cost_budgets WHERE project_id = ?1",
                )?;
                let rows = stmt.query_map([project_id], budget_row)?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            let mut new_alerts = Vec::new();
            for b in budgets {
                let cloud: f64 = match b.scope_kind.as_str() {
                    "provider" => conn.query_row(
                        "SELECT COALESCE(SUM(amount_usd), 0.0) FROM cost_records WHERE project_id = ?1 AND provider = ?2",
                        params![project_id, b.scope_value],
                        |r| r.get(0),
                    )?,
                    "team" => conn.query_row(
                        "SELECT COALESCE(SUM(amount_usd), 0.0) FROM cost_records WHERE project_id = ?1 AND team = ?2",
                        params![project_id, b.scope_value],
                        |r| r.get(0),
                    )?,
                    "ai" => 0.0,
                    _ => conn.query_row(
                        "SELECT COALESCE(SUM(amount_usd), 0.0) FROM cost_records WHERE project_id = ?1",
                        [project_id],
                        |r| r.get(0),
                    )?,
                };
                let ai: f64 = if b.scope_kind == "team" {
                    conn.query_row(
                        "SELECT COALESCE(SUM(cost_usd), 0.0) FROM ai_usage_costs WHERE project_id = ?1 AND team = ?2",
                        params![project_id, b.scope_value],
                        |r| r.get(0),
                    )?
                } else if b.scope_kind == "provider" {
                    0.0
                } else {
                    conn.query_row(
                        "SELECT COALESCE(SUM(cost_usd), 0.0) FROM ai_usage_costs WHERE project_id = ?1",
                        [project_id],
                        |r| r.get(0),
                    )?
                };
                let spend = ((cloud + ai) * 100.0).round() / 100.0;
                let forecast = forecast_monthly_spend(spend, day_of_month);
                let pct = (spend / b.monthly_limit_usd.max(0.01)) * 100.0;
                let status = if pct >= 100.0 {
                    "exceeded"
                } else if pct >= b.alert_at_pct {
                    "warning"
                } else {
                    "ok"
                };
                conn.execute(
                    "UPDATE cost_budgets SET current_spend_usd = ?1, forecast_usd = ?2, status = ?3, updated_at = ?4
                     WHERE id = ?5",
                    params![spend, forecast, status, now, b.id],
                )?;
                if status != "ok" {
                    let msg = format!(
                        "Budget '{}' {status}: ${spend:.2} spent ({pct:.1}% of ${:.2})",
                        b.name, b.monthly_limit_usd
                    );
                    conn.execute(
                        "INSERT INTO cost_budget_alerts (project_id, budget_id, severity, message, spend_usd, limit_usd, triggered_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        params![
                            project_id,
                            b.id,
                            if status == "exceeded" { "critical" } else { "warning" },
                            msg,
                            spend,
                            b.monthly_limit_usd,
                            now
                        ],
                    )?;
                    let aid = conn.last_insert_rowid();
                    new_alerts.push(CostBudgetAlert {
                        id: aid,
                        project_id,
                        budget_id: b.id,
                        severity: if status == "exceeded" {
                            "critical".into()
                        } else {
                            "warning".into()
                        },
                        message: msg,
                        spend_usd: spend,
                        limit_usd: b.monthly_limit_usd,
                        triggered_at: now,
                    });
                }
            }
            Ok(new_alerts)
        })
        .await
    }

    pub async fn list_cost_anomalies(&self, project_id: i64) -> Result<Vec<CostAnomaly>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, provider, service_name, period_date, expected_usd, actual_usd, deviation_pct, status, detected_at
                 FROM cost_anomalies WHERE project_id = ?1 ORDER BY id DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                Ok(CostAnomaly {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    provider: r.get(2)?,
                    service_name: r.get(3)?,
                    period_date: r.get(4)?,
                    expected_usd: r.get(5)?,
                    actual_usd: r.get(6)?,
                    deviation_pct: r.get(7)?,
                    status: r.get(8)?,
                    detected_at: r.get(9)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn list_cost_recommendations(
        &self,
        project_id: i64,
    ) -> Result<Vec<CostRecommendation>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, resource_id, provider, kind, summary, estimated_save_usd, status, action_taken, created_at, applied_at
                 FROM cost_recommendations WHERE project_id = ?1 ORDER BY estimated_save_usd DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                Ok(CostRecommendation {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    resource_id: r.get(2)?,
                    provider: r.get(3)?,
                    kind: r.get(4)?,
                    summary: r.get(5)?,
                    estimated_save_usd: r.get(6)?,
                    status: r.get(7)?,
                    action_taken: r.get(8)?,
                    created_at: r.get(9)?,
                    applied_at: r.get(10)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn apply_cost_recommendation(
        &self,
        project_id: i64,
        id: i64,
        action_taken: String,
    ) -> Result<CostRecommendation> {
        self.call(move |conn| {
            let now = now_millis();
            let changed = conn.execute(
                "UPDATE cost_recommendations SET status = 'applied', action_taken = ?1, applied_at = ?2
                 WHERE project_id = ?3 AND id = ?4",
                params![action_taken, now, project_id, id],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                "SELECT id, project_id, resource_id, provider, kind, summary, estimated_save_usd, status, action_taken, created_at, applied_at
                 FROM cost_recommendations WHERE id = ?1",
                [id],
                |r| {
                    Ok(CostRecommendation {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        resource_id: r.get(2)?,
                        provider: r.get(3)?,
                        kind: r.get(4)?,
                        summary: r.get(5)?,
                        estimated_save_usd: r.get(6)?,
                        status: r.get(7)?,
                        action_taken: r.get(8)?,
                        created_at: r.get(9)?,
                        applied_at: r.get(10)?,
                    })
                },
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn cost_dashboard(&self, project_id: i64) -> Result<CostDashboard> {
        self.call(move |conn| {
            let mut by_provider: BTreeMap<String, f64> = BTreeMap::new();
            let mut by_team: BTreeMap<String, f64> = BTreeMap::new();
            let mut total_cloud_spend_usd = 0.0f64;
            {
                let mut stmt = conn.prepare(
                    "SELECT provider, team, amount_usd FROM cost_records WHERE project_id = ?1",
                )?;
                let rows = stmt.query_map([project_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, f64>(2)?,
                    ))
                })?;
                for row in rows.flatten() {
                    total_cloud_spend_usd += row.2;
                    *by_provider.entry(row.0).or_insert(0.0) += row.2;
                    *by_team.entry(row.1).or_insert(0.0) += row.2;
                }
            }
            let mut total_ai_spend_usd = 0.0f64;
            let mut by_ai_model: BTreeMap<String, f64> = BTreeMap::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT model, team, cost_usd FROM ai_usage_costs WHERE project_id = ?1",
                )?;
                let rows = stmt.query_map([project_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, f64>(2)?,
                    ))
                })?;
                for row in rows.flatten() {
                    total_ai_spend_usd += row.2;
                    *by_ai_model.entry(row.0).or_insert(0.0) += row.2;
                    *by_team.entry(row.1).or_insert(0.0) += row.2;
                }
            }
            let round2 = |v: f64| (v * 100.0).round() / 100.0;
            let combined = round2(total_cloud_spend_usd + total_ai_spend_usd);
            let mut chargeback_rows = Vec::new();
            for (team, spend) in &by_team {
                let share = if combined > 0.0 {
                    round2((*spend / combined) * 100.0)
                } else {
                    0.0
                };
                chargeback_rows.push(json!({
                    "team": team,
                    "spendUsd": round2(*spend),
                    "sharePct": share,
                }));
            }
            let potential_savings_usd: f64 = conn
                .query_row(
                    "SELECT COALESCE(SUM(estimated_save_usd), 0.0) FROM cost_recommendations WHERE project_id = ?1 AND status = 'open'",
                    [project_id],
                    |r| r.get(0),
                )
                .unwrap_or(0.0);
            let open_anomalies: i64 = conn.query_row(
                "SELECT COUNT(*) FROM cost_anomalies WHERE project_id = ?1 AND status = 'open'",
                [project_id],
                |r| r.get(0),
            )?;
            let active_budget_alerts: i64 = conn.query_row(
                "SELECT COUNT(*) FROM cost_budget_alerts WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            Ok(CostDashboard {
                total_cloud_spend_usd: round2(total_cloud_spend_usd),
                total_ai_spend_usd: round2(total_ai_spend_usd),
                combined_spend_usd: combined,
                forecasted_month_usd: forecast_monthly_spend(combined, 15),
                potential_savings_usd: round2(potential_savings_usd),
                open_anomalies,
                active_budget_alerts,
                by_provider,
                by_team,
                by_ai_model,
                chargeback_rows,
            })
        })
        .await
    }
}

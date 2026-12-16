//! Store operations for Phase 31: engineering insights, DORA metrics, build/deploy analytics,
//! repository/team productivity, bottleneck detection, KPI tracking & custom reporting.

use std::collections::BTreeMap;

use rusqlite::{Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Result, Store, now_millis};
use crate::insights::{
    DoraMetrics, classify_dora_tier, identify_bottlenecks, percentile_ms, render_insight_markdown,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InsightKpi {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub metric_key: String,
    pub target_value: f64,
    pub comparator: String,
    pub team: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InsightReport {
    pub id: i64,
    pub project_id: i64,
    pub title: String,
    pub window_days: i64,
    pub summary: Value,
    pub markdown: String,
    pub created_by: Option<i64>,
    pub created_at: i64,
}

pub struct NewExternalSignal {
    pub project_id: i64,
    pub source: String,
    pub kind: String,
    pub team: String,
    pub status: String,
    pub duration_ms: i64,
    pub occurred_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalSignal {
    pub id: i64,
    pub project_id: i64,
    pub source: String,
    pub kind: String,
    pub team: String,
    pub status: String,
    pub duration_ms: i64,
    pub occurred_at: i64,
}

fn kpi_row(r: &Row) -> rusqlite::Result<InsightKpi> {
    Ok(InsightKpi {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        metric_key: r.get(3)?,
        target_value: r.get(4)?,
        comparator: r.get(5)?,
        team: r.get(6)?,
        created_at: r.get(7)?,
    })
}

fn sig_row(r: &Row) -> rusqlite::Result<ExternalSignal> {
    Ok(ExternalSignal {
        id: r.get(0)?,
        project_id: r.get(1)?,
        source: r.get(2)?,
        kind: r.get(3)?,
        team: r.get(4)?,
        status: r.get(5)?,
        duration_ms: r.get(6)?,
        occurred_at: r.get(7)?,
    })
}

impl Store {
    pub async fn ingest_insight_signal(&self, input: NewExternalSignal) -> Result<ExternalSignal> {
        self.call(move |conn| {
            let ts = input.occurred_at.unwrap_or_else(now_millis);
            conn.execute(
                "INSERT INTO insight_external_signals (project_id, source, kind, team, status, duration_ms, occurred_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    input.project_id,
                    input.source,
                    input.kind,
                    input.team,
                    input.status,
                    input.duration_ms.max(0),
                    ts
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, source, kind, team, status, duration_ms, occurred_at
                 FROM insight_external_signals WHERE id = ?1",
                [id],
                sig_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn create_insight_kpi(
        &self,
        project_id: i64,
        name: String,
        metric_key: String,
        target_value: f64,
        comparator: String,
        team: String,
    ) -> Result<InsightKpi> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO insight_kpis (project_id, name, metric_key, target_value, comparator, team, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![project_id, name, metric_key, target_value, comparator, team, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, name, metric_key, target_value, comparator, team, created_at
                 FROM insight_kpis WHERE id = ?1",
                [id],
                kpi_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_insight_kpis(&self, project_id: i64) -> Result<Vec<InsightKpi>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, name, metric_key, target_value, comparator, team, created_at
                 FROM insight_kpis WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], kpi_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Computes live DORA, CI build/pipeline, deployment, PR productivity & bottleneck insights
    /// across Bytewharf native tables + cross-platform external signals.
    pub async fn compute_engineering_insights(
        &self,
        project_id: i64,
        window_days: i64,
    ) -> Result<Value> {
        self.call(move |conn| {
            let days = window_days.clamp(1, 365);
            let cutoff = now_millis() - days * 86_400_000;
            let round2 = |v: f64| (v * 100.0).round() / 100.0;

            // Deployments (native + external signals)
            let mut dep_total = 0i64;
            let mut dep_failed = 0i64;
            let mut lead_ms_samples = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT status, created_at, COALESCE(finished_at, created_at)
                     FROM deployments WHERE project_id = ?1 AND created_at >= ?2",
                )?;
                let rows = stmt.query_map(params![project_id, cutoff], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })?;
                for row in rows.flatten() {
                    dep_total += 1;
                    if matches!(row.0.as_str(), "failed" | "rolled_back") {
                        dep_failed += 1;
                    }
                    lead_ms_samples.push((row.2 - row.1).max(0));
                }
            }
            {
                let mut stmt = conn.prepare(
                    "SELECT status, duration_ms FROM insight_external_signals
                     WHERE project_id = ?1 AND kind = 'deployment' AND occurred_at >= ?2",
                )?;
                let rows = stmt.query_map(params![project_id, cutoff], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })?;
                for row in rows.flatten() {
                    dep_total += 1;
                    if row.0 != "ok" {
                        dep_failed += 1;
                    }
                    if row.1 > 0 {
                        lead_ms_samples.push(row.1);
                    }
                }
            }

            // PR merge cycle time & throughput
            let mut merged_prs = 0i64;
            let mut pr_cycle_hours = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT p.created_at, COALESCE(p.closed_at, p.updated_at)
                     FROM pull_requests p JOIN repos r ON r.id = p.repo_id
                     WHERE r.project_id = ?1 AND p.state = 'merged' AND p.created_at >= ?2",
                )?;
                let rows = stmt.query_map(params![project_id, cutoff], |r| {
                    Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                })?;
                for row in rows.flatten() {
                    merged_prs += 1;
                    pr_cycle_hours.push((row.1 - row.0).max(0) as f64 / 3_600_000.0);
                }
            }
            {
                let mut stmt = conn.prepare(
                    "SELECT duration_ms FROM insight_external_signals
                     WHERE project_id = ?1 AND kind = 'pr_merged' AND occurred_at >= ?2",
                )?;
                let rows = stmt.query_map(params![project_id, cutoff], |r| r.get::<_, i64>(0))?;
                for d in rows.flatten() {
                    merged_prs += 1;
                    pr_cycle_hours.push(d.max(0) as f64 / 3_600_000.0);
                    lead_ms_samples.push(d.max(0));
                }
            }

            // MTTR from obs_incidents + external incident signals
            let mut inc_mttr_ms = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT mttr_ms FROM obs_incidents
                     WHERE project_id = ?1 AND mttr_ms IS NOT NULL AND triggered_at >= ?2",
                )?;
                let rows = stmt.query_map(params![project_id, cutoff], |r| r.get::<_, i64>(0))?;
                for m in rows.flatten() {
                    inc_mttr_ms.push(m);
                }
            }
            {
                let mut stmt = conn.prepare(
                    "SELECT duration_ms FROM insight_external_signals
                     WHERE project_id = ?1 AND kind = 'incident' AND occurred_at >= ?2",
                )?;
                let rows = stmt.query_map(params![project_id, cutoff], |r| r.get::<_, i64>(0))?;
                for m in rows.flatten() {
                    if m > 0 {
                        inc_mttr_ms.push(m);
                    }
                }
            }

            let deploy_freq_per_day = round2(dep_total as f64 / days as f64);
            let avg_lead_hours = if !lead_ms_samples.is_empty() {
                round2(
                    lead_ms_samples.iter().sum::<i64>() as f64
                        / lead_ms_samples.len() as f64
                        / 3_600_000.0,
                )
            } else {
                0.0
            };
            let change_failure_pct = if dep_total > 0 {
                round2((dep_failed as f64 / dep_total as f64) * 100.0)
            } else {
                0.0
            };
            let mttr_hours = if !inc_mttr_ms.is_empty() {
                round2(
                    inc_mttr_ms.iter().sum::<i64>() as f64
                        / inc_mttr_ms.len() as f64
                        / 3_600_000.0,
                )
            } else {
                0.0
            };
            let tier = if dep_total == 0 {
                "Low"
            } else {
                classify_dora_tier(
                    deploy_freq_per_day,
                    avg_lead_hours,
                    change_failure_pct,
                    mttr_hours,
                )
            };

            let dora = DoraMetrics {
                deployments_total: dep_total,
                deployment_frequency_per_day: deploy_freq_per_day,
                lead_time_for_changes_hours: avg_lead_hours,
                change_failure_rate_pct: change_failure_pct,
                mttr_hours,
                dora_tier: tier.into(),
                window_days: days,
            };

            // Pipeline & build performance analytics
            let mut build_total = 0i64;
            let mut build_ok = 0i64;
            let mut build_durations = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT pr.status, COALESCE(pr.started_at, pr.created_at), COALESCE(pr.finished_at, pr.created_at)
                     FROM pipeline_runs pr JOIN repos r ON r.id = pr.repo_id
                     WHERE r.project_id = ?1 AND pr.created_at >= ?2",
                )?;
                let rows = stmt.query_map(params![project_id, cutoff], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })?;
                for row in rows.flatten() {
                    build_total += 1;
                    if row.0 == "success" {
                        build_ok += 1;
                    }
                    build_durations.push((row.2 - row.1).max(0));
                }
            }
            {
                let mut stmt = conn.prepare(
                    "SELECT status, duration_ms FROM insight_external_signals
                     WHERE project_id = ?1 AND kind = 'build' AND occurred_at >= ?2",
                )?;
                let rows = stmt.query_map(params![project_id, cutoff], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })?;
                for row in rows.flatten() {
                    build_total += 1;
                    if row.0 == "ok" {
                        build_ok += 1;
                    }
                    build_durations.push(row.1.max(0));
                }
            }
            let build_success_pct = if build_total > 0 {
                round2((build_ok as f64 / build_total as f64) * 100.0)
            } else {
                100.0
            };

            // Job-level bottleneck stats
            let mut slow_jobs = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT j.name,
                            CAST(AVG(MAX(COALESCE(j.finished_at, 0) - COALESCE(j.started_at, 0), 0)) AS INTEGER),
                            SUM(CASE WHEN j.status IN ('failure', 'error') THEN 1 ELSE 0 END) * 100.0 / COUNT(*)
                     FROM run_jobs j
                     JOIN pipeline_runs pr ON pr.id = j.run_id
                     JOIN repos r ON r.id = pr.repo_id
                     WHERE r.project_id = ?1 AND pr.created_at >= ?2
                     GROUP BY j.name",
                )?;
                let rows = stmt.query_map(params![project_id, cutoff], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, f64>(2)?,
                    ))
                })?;
                for row in rows.flatten() {
                    slow_jobs.push(row);
                }
            }
            let avg_pr_cycle = if !pr_cycle_hours.is_empty() {
                round2(pr_cycle_hours.iter().sum::<f64>() / pr_cycle_hours.len() as f64)
            } else {
                0.0
            };
            let bottlenecks =
                identify_bottlenecks(&slow_jobs, avg_pr_cycle, change_failure_pct);

            // Team breakdown from external signals + pipeline/PR activity
            let mut by_team: BTreeMap<String, i64> = BTreeMap::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT team, COUNT(*) FROM insight_external_signals
                     WHERE project_id = ?1 AND occurred_at >= ?2 GROUP BY team",
                )?;
                let rows = stmt.query_map(params![project_id, cutoff], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })?;
                for row in rows.flatten() {
                    by_team.insert(row.0, row.1);
                }
            }

            // KPI evaluations
            let kpis = {
                let mut stmt = conn.prepare(
                    "SELECT id, project_id, name, metric_key, target_value, comparator, team, created_at
                     FROM insight_kpis WHERE project_id = ?1",
                )?;
                let rows = stmt.query_map([project_id], kpi_row)?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            let kpi_status: Vec<Value> = kpis
                .into_iter()
                .map(|k| {
                    let actual = match k.metric_key.as_str() {
                        "deploy_freq_per_day" => dora.deployment_frequency_per_day,
                        "lead_time_hours" => dora.lead_time_for_changes_hours,
                        "change_failure_pct" => dora.change_failure_rate_pct,
                        "mttr_hours" => dora.mttr_hours,
                        "build_pass_pct" => build_success_pct,
                        _ => 0.0,
                    };
                    let met = if k.comparator == "lte" {
                        actual <= k.target_value
                    } else {
                        actual >= k.target_value
                    };
                    json!({
                        "id": k.id,
                        "name": k.name,
                        "metricKey": k.metric_key,
                        "targetValue": k.target_value,
                        "actualValue": actual,
                        "comparator": k.comparator,
                        "met": met,
                    })
                })
                .collect();

            Ok(json!({
                "dora": dora,
                "builds": {
                    "totalRuns": build_total,
                    "successfulRuns": build_ok,
                    "pipelineSuccessPct": build_success_pct,
                    "p50DurationMs": percentile_ms(&build_durations, 0.5),
                    "p95DurationMs": percentile_ms(&build_durations, 0.95),
                },
                "productivity": {
                    "mergedPrs": merged_prs,
                    "avgPrCycleHours": avg_pr_cycle,
                    "teamActivity": by_team,
                },
                "bottlenecks": bottlenecks,
                "kpis": kpi_status,
            }))
        })
        .await
    }

    pub async fn create_insight_report(
        &self,
        project_id: i64,
        title: String,
        window_days: i64,
        created_by: Option<i64>,
    ) -> Result<InsightReport> {
        let computed = self
            .compute_engineering_insights(project_id, window_days)
            .await?;
        let dora: DoraMetrics =
            serde_json::from_value(computed["dora"].clone()).unwrap_or_else(|_| DoraMetrics {
                deployments_total: 0,
                deployment_frequency_per_day: 0.0,
                lead_time_for_changes_hours: 0.0,
                change_failure_rate_pct: 0.0,
                mttr_hours: 0.0,
                dora_tier: "Low".into(),
                window_days,
            });
        let md = render_insight_markdown(&title, &dora, &computed["builds"]);
        let sum = computed.clone();
        self.call(move |conn| {
            let now = now_millis();
            let ss = serde_json::to_string(&sum).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO insight_reports (project_id, title, window_days, summary_json, markdown, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![project_id, title, window_days, ss, md, created_by, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, title, window_days, summary_json, markdown, created_by, created_at
                 FROM insight_reports WHERE id = ?1",
                [id],
                |r| {
                    let s_s: String = r.get(4)?;
                    Ok(InsightReport {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        title: r.get(2)?,
                        window_days: r.get(3)?,
                        summary: serde_json::from_str(&s_s).unwrap_or_else(|_| json!({})),
                        markdown: r.get(5)?,
                        created_by: r.get(6)?,
                        created_at: r.get(7)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_insight_reports(&self, project_id: i64) -> Result<Vec<InsightReport>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, title, window_days, summary_json, markdown, created_by, created_at
                 FROM insight_reports WHERE project_id = ?1 ORDER BY id DESC LIMIT 50",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                let s_s: String = r.get(4)?;
                Ok(InsightReport {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    title: r.get(2)?,
                    window_days: r.get(3)?,
                    summary: serde_json::from_str(&s_s).unwrap_or_else(|_| json!({})),
                    markdown: r.get(5)?,
                    created_by: r.get(6)?,
                    created_at: r.get(7)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }
}

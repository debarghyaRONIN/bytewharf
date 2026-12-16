//! Store operations for Phase 28: observability, tracing, continuous error tracking, SLOs,
//! alert rules, notifications, incident correlation, and MTTR analytics.

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Result, Store, StoreError, now_millis};
use crate::observability::{correlate_incident_signals, evaluate_slo};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObsIntegration {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub kind: String,
    pub category: String,
    pub endpoint_url: String,
    pub status: String,
    pub status_message: String,
    pub enabled: bool,
    pub last_checked_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObsLogEntry {
    pub id: i64,
    pub project_id: i64,
    pub service: String,
    pub environment: String,
    pub level: String,
    pub message: String,
    pub trace_id: String,
    pub span_id: String,
    pub attributes: Value,
    pub timestamp_ms: i64,
}

pub struct NewObsLog {
    pub service: String,
    pub environment: String,
    pub level: String,
    pub message: String,
    pub trace_id: String,
    pub span_id: String,
    pub attributes: Value,
    pub timestamp_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObsMetricPoint {
    pub id: i64,
    pub project_id: i64,
    pub kind: String,
    pub service: String,
    pub environment: String,
    pub metric_name: String,
    pub value: f64,
    pub unit: String,
    pub labels: Value,
    pub timestamp_ms: i64,
}

pub struct NewObsMetric {
    pub kind: String,
    pub service: String,
    pub environment: String,
    pub metric_name: String,
    pub value: f64,
    pub unit: String,
    pub labels: Value,
    pub timestamp_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObsSpan {
    pub id: i64,
    pub project_id: i64,
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: String,
    pub service: String,
    pub operation: String,
    pub status: String,
    pub duration_ms: i64,
    pub attributes: Value,
    pub started_at: i64,
}

pub struct NewObsSpan {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: String,
    pub service: String,
    pub operation: String,
    pub status: String,
    pub duration_ms: i64,
    pub attributes: Value,
    pub started_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObsErrorIssue {
    pub id: i64,
    pub project_id: i64,
    pub fingerprint: String,
    pub service: String,
    pub error_type: String,
    pub sample_message: String,
    pub stack_trace: String,
    pub environment: String,
    pub release_sha: String,
    pub status: String,
    pub occurrences: i64,
    pub regression_count: i64,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
}

pub struct NewObsError {
    pub project_id: i64,
    pub fingerprint: String,
    pub service: String,
    pub error_type: String,
    pub sample_message: String,
    pub stack_trace: String,
    pub environment: String,
    pub release_sha: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObsSlo {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub service: String,
    pub sli_type: String,
    pub target_pct: f64,
    pub window_days: i64,
    pub good_events: i64,
    pub total_events: i64,
    pub current_sli_pct: f64,
    pub error_budget_remaining_pct: f64,
    pub burn_rate: f64,
    pub sla_compliant: bool,
    pub updated_at: i64,
}

pub struct NewObsSlo {
    pub project_id: i64,
    pub name: String,
    pub service: String,
    pub sli_type: String,
    pub target_pct: f64,
    pub window_days: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObsAlertRule {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub service: String,
    pub metric_name: String,
    pub comparator: String,
    pub threshold: f64,
    pub severity: String,
    pub notify_channel: String,
    pub auto_open_incident: bool,
    pub enabled: bool,
    pub created_at: i64,
}

pub struct NewObsAlertRule {
    pub project_id: i64,
    pub name: String,
    pub service: String,
    pub metric_name: String,
    pub comparator: String,
    pub threshold: f64,
    pub severity: String,
    pub notify_channel: String,
    pub auto_open_incident: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObsAlert {
    pub id: i64,
    pub project_id: i64,
    pub rule_id: i64,
    pub status: String,
    pub metric_value: f64,
    pub message: String,
    pub notified: bool,
    pub fired_at: i64,
    pub resolved_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObsIncident {
    pub id: i64,
    pub project_id: i64,
    pub title: String,
    pub service: String,
    pub severity: String,
    pub status: String,
    pub summary: String,
    pub root_cause: Value,
    pub correlated_refs: Vec<Value>,
    pub triggered_at: i64,
    pub acknowledged_at: Option<i64>,
    pub resolved_at: Option<i64>,
    pub mttr_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReliabilityDashboard {
    pub total_logs: i64,
    pub error_logs: i64,
    pub total_metrics: i64,
    pub traces_count: i64,
    pub open_errors: i64,
    pub regressed_errors: i64,
    pub total_slos: i64,
    pub slos_compliant: i64,
    pub firing_alerts: i64,
    pub open_incidents: i64,
    pub resolved_incidents: i64,
    pub avg_mttr_ms: i64,
    pub failure_rate_pct: f64,
    pub pipeline_failure_rate_pct: f64,
    pub integrations_count: i64,
}

fn int_row(r: &Row) -> rusqlite::Result<ObsIntegration> {
    Ok(ObsIntegration {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        kind: r.get(3)?,
        category: r.get(4)?,
        endpoint_url: r.get(5)?,
        status: r.get(6)?,
        status_message: r.get(7)?,
        enabled: r.get::<_, i64>(8)? != 0,
        last_checked_at: r.get(9)?,
        created_at: r.get(10)?,
    })
}

fn log_row(r: &Row) -> rusqlite::Result<ObsLogEntry> {
    let a_s: String = r.get(8)?;
    Ok(ObsLogEntry {
        id: r.get(0)?,
        project_id: r.get(1)?,
        service: r.get(2)?,
        environment: r.get(3)?,
        level: r.get(4)?,
        message: r.get(5)?,
        trace_id: r.get(6)?,
        span_id: r.get(7)?,
        attributes: serde_json::from_str(&a_s).unwrap_or_else(|_| json!({})),
        timestamp_ms: r.get(9)?,
    })
}

fn metric_row(r: &Row) -> rusqlite::Result<ObsMetricPoint> {
    let l_s: String = r.get(8)?;
    Ok(ObsMetricPoint {
        id: r.get(0)?,
        project_id: r.get(1)?,
        kind: r.get(2)?,
        service: r.get(3)?,
        environment: r.get(4)?,
        metric_name: r.get(5)?,
        value: r.get(6)?,
        unit: r.get(7)?,
        labels: serde_json::from_str(&l_s).unwrap_or_else(|_| json!({})),
        timestamp_ms: r.get(9)?,
    })
}

fn span_row(r: &Row) -> rusqlite::Result<ObsSpan> {
    let a_s: String = r.get(9)?;
    Ok(ObsSpan {
        id: r.get(0)?,
        project_id: r.get(1)?,
        trace_id: r.get(2)?,
        span_id: r.get(3)?,
        parent_span_id: r.get(4)?,
        service: r.get(5)?,
        operation: r.get(6)?,
        status: r.get(7)?,
        duration_ms: r.get(8)?,
        attributes: serde_json::from_str(&a_s).unwrap_or_else(|_| json!({})),
        started_at: r.get(10)?,
    })
}

fn err_row(r: &Row) -> rusqlite::Result<ObsErrorIssue> {
    Ok(ObsErrorIssue {
        id: r.get(0)?,
        project_id: r.get(1)?,
        fingerprint: r.get(2)?,
        service: r.get(3)?,
        error_type: r.get(4)?,
        sample_message: r.get(5)?,
        stack_trace: r.get(6)?,
        environment: r.get(7)?,
        release_sha: r.get(8)?,
        status: r.get(9)?,
        occurrences: r.get(10)?,
        regression_count: r.get(11)?,
        first_seen_at: r.get(12)?,
        last_seen_at: r.get(13)?,
    })
}

fn slo_row(r: &Row) -> rusqlite::Result<ObsSlo> {
    Ok(ObsSlo {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        service: r.get(3)?,
        sli_type: r.get(4)?,
        target_pct: r.get(5)?,
        window_days: r.get(6)?,
        good_events: r.get(7)?,
        total_events: r.get(8)?,
        current_sli_pct: r.get(9)?,
        error_budget_remaining_pct: r.get(10)?,
        burn_rate: r.get(11)?,
        sla_compliant: r.get::<_, i64>(12)? != 0,
        updated_at: r.get(13)?,
    })
}

fn rule_row(r: &Row) -> rusqlite::Result<ObsAlertRule> {
    Ok(ObsAlertRule {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        service: r.get(3)?,
        metric_name: r.get(4)?,
        comparator: r.get(5)?,
        threshold: r.get(6)?,
        severity: r.get(7)?,
        notify_channel: r.get(8)?,
        auto_open_incident: r.get::<_, i64>(9)? != 0,
        enabled: r.get::<_, i64>(10)? != 0,
        created_at: r.get(11)?,
    })
}

fn alert_row(r: &Row) -> rusqlite::Result<ObsAlert> {
    Ok(ObsAlert {
        id: r.get(0)?,
        project_id: r.get(1)?,
        rule_id: r.get(2)?,
        status: r.get(3)?,
        metric_value: r.get(4)?,
        message: r.get(5)?,
        notified: r.get::<_, i64>(6)? != 0,
        fired_at: r.get(7)?,
        resolved_at: r.get(8)?,
    })
}

fn inc_row(r: &Row) -> rusqlite::Result<ObsIncident> {
    let rc_s: String = r.get(7)?;
    let cr_s: String = r.get(8)?;
    Ok(ObsIncident {
        id: r.get(0)?,
        project_id: r.get(1)?,
        title: r.get(2)?,
        service: r.get(3)?,
        severity: r.get(4)?,
        status: r.get(5)?,
        summary: r.get(6)?,
        root_cause: serde_json::from_str(&rc_s).unwrap_or_else(|_| json!({})),
        correlated_refs: serde_json::from_str(&cr_s).unwrap_or_default(),
        triggered_at: r.get(9)?,
        acknowledged_at: r.get(10)?,
        resolved_at: r.get(11)?,
        mttr_ms: r.get(12)?,
    })
}

impl Store {
    pub async fn create_obs_integration(
        &self,
        project_id: i64,
        name: String,
        kind: String,
        category: String,
        endpoint_url: String,
    ) -> Result<ObsIntegration> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO obs_integrations (project_id, name, kind, category, endpoint_url, status, status_message, enabled, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'configured', '', 1, ?6)",
                params![project_id, name, kind, category, endpoint_url, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, name, kind, category, endpoint_url, status, status_message, enabled, last_checked_at, created_at
                 FROM obs_integrations WHERE id = ?1",
                [id],
                int_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_obs_integrations(&self, project_id: i64) -> Result<Vec<ObsIntegration>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, name, kind, category, endpoint_url, status, status_message, enabled, last_checked_at, created_at
                 FROM obs_integrations WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], int_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_obs_integration(&self, project_id: i64, id: i64) -> Result<ObsIntegration> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, name, kind, category, endpoint_url, status, status_message, enabled, last_checked_at, created_at
                 FROM obs_integrations WHERE project_id = ?1 AND id = ?2",
                params![project_id, id],
                int_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn update_obs_integration_status(
        &self,
        project_id: i64,
        id: i64,
        status: String,
        message: String,
    ) -> Result<ObsIntegration> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "UPDATE obs_integrations SET status = ?1, status_message = ?2, last_checked_at = ?3
                 WHERE project_id = ?4 AND id = ?5",
                params![status, message, now, project_id, id],
            )?;
            conn.query_row(
                "SELECT id, project_id, name, kind, category, endpoint_url, status, status_message, enabled, last_checked_at, created_at
                 FROM obs_integrations WHERE id = ?1",
                [id],
                int_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn ingest_obs_logs(&self, project_id: i64, items: Vec<NewObsLog>) -> Result<i64> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let mut count = 0i64;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO obs_logs (project_id, service, environment, level, message, trace_id, span_id, attributes_json, timestamp_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                )?;
                for item in items {
                    let a_s =
                        serde_json::to_string(&item.attributes).unwrap_or_else(|_| "{}".into());
                    stmt.execute(params![
                        project_id,
                        item.service,
                        item.environment,
                        item.level,
                        item.message,
                        item.trace_id,
                        item.span_id,
                        a_s,
                        item.timestamp_ms
                    ])?;
                    count += 1;
                }
            }
            tx.commit()?;
            Ok(count)
        })
        .await
    }

    pub async fn query_obs_logs(
        &self,
        project_id: i64,
        service: Option<String>,
        level: Option<String>,
        trace_id: Option<String>,
        search: Option<String>,
    ) -> Result<Vec<ObsLogEntry>> {
        self.call(move |conn| {
            let like = search.map(|s| format!("%{s}%"));
            let mut stmt = conn.prepare(
                "SELECT id, project_id, service, environment, level, message, trace_id, span_id, attributes_json, timestamp_ms
                 FROM obs_logs
                 WHERE project_id = ?1
                   AND (?2 IS NULL OR service = ?2)
                   AND (?3 IS NULL OR level = ?3)
                   AND (?4 IS NULL OR trace_id = ?4)
                   AND (?5 IS NULL OR message LIKE ?5)
                 ORDER BY timestamp_ms DESC, id DESC LIMIT 200",
            )?;
            let rows = stmt.query_map(params![project_id, service, level, trace_id, like], log_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn ingest_obs_metrics(
        &self,
        project_id: i64,
        items: Vec<NewObsMetric>,
    ) -> Result<i64> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let mut count = 0i64;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO obs_metrics (project_id, kind, service, environment, metric_name, value, unit, labels_json, timestamp_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                )?;
                for m in items {
                    let l_s = serde_json::to_string(&m.labels).unwrap_or_else(|_| "{}".into());
                    stmt.execute(params![
                        project_id,
                        m.kind,
                        m.service,
                        m.environment,
                        m.metric_name,
                        m.value,
                        m.unit,
                        l_s,
                        m.timestamp_ms
                    ])?;
                    count += 1;
                }
            }
            tx.commit()?;
            Ok(count)
        })
        .await
    }

    pub async fn list_obs_metrics(
        &self,
        project_id: i64,
        kind: Option<String>,
        service: Option<String>,
    ) -> Result<Vec<ObsMetricPoint>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, kind, service, environment, metric_name, value, unit, labels_json, timestamp_ms
                 FROM obs_metrics
                 WHERE project_id = ?1
                   AND (?2 IS NULL OR kind = ?2)
                   AND (?3 IS NULL OR service = ?3)
                 ORDER BY timestamp_ms DESC, id DESC LIMIT 200",
            )?;
            let rows = stmt.query_map(params![project_id, kind, service], metric_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn ingest_obs_spans(&self, project_id: i64, spans: Vec<NewObsSpan>) -> Result<i64> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let mut count = 0i64;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO obs_spans (project_id, trace_id, span_id, parent_span_id, service, operation, status, duration_ms, attributes_json, started_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )?;
                for s in spans {
                    let a_s =
                        serde_json::to_string(&s.attributes).unwrap_or_else(|_| "{}".into());
                    stmt.execute(params![
                        project_id,
                        s.trace_id,
                        s.span_id,
                        s.parent_span_id,
                        s.service,
                        s.operation,
                        s.status,
                        s.duration_ms,
                        a_s,
                        s.started_at
                    ])?;
                    count += 1;
                }
            }
            tx.commit()?;
            Ok(count)
        })
        .await
    }

    pub async fn list_obs_traces(&self, project_id: i64) -> Result<Vec<Value>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT trace_id, COUNT(*), MAX(duration_ms), SUM(CASE WHEN status = 'error' THEN 1 ELSE 0 END), MIN(started_at)
                 FROM obs_spans WHERE project_id = ?1
                 GROUP BY trace_id ORDER BY 5 DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                Ok(json!({
                    "traceId": r.get::<_, String>(0)?,
                    "spanCount": r.get::<_, i64>(1)?,
                    "maxDurationMs": r.get::<_, i64>(2)?,
                    "errorSpans": r.get::<_, i64>(3)?,
                    "startedAt": r.get::<_, i64>(4)?,
                }))
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_obs_trace(&self, project_id: i64, trace_id: String) -> Result<Vec<ObsSpan>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, trace_id, span_id, parent_span_id, service, operation, status, duration_ms, attributes_json, started_at
                 FROM obs_spans WHERE project_id = ?1 AND trace_id = ?2 ORDER BY started_at ASC, id ASC",
            )?;
            let rows = stmt.query_map(params![project_id, trace_id], span_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn record_obs_error(&self, err: NewObsError) -> Result<ObsErrorIssue> {
        self.call(move |conn| {
            let now = now_millis();
            let existing: Option<(i64, String)> = conn
                .query_row(
                    "SELECT id, status FROM obs_error_issues WHERE project_id = ?1 AND fingerprint = ?2",
                    params![err.project_id, err.fingerprint],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((id, prev_status)) = existing {
                let regressed = prev_status == "resolved";
                conn.execute(
                    "UPDATE obs_error_issues
                     SET occurrences = occurrences + 1,
                         regression_count = regression_count + ?1,
                         status = CASE WHEN ?1 = 1 THEN 'regressed' ELSE status END,
                         sample_message = ?2,
                         release_sha = CASE WHEN ?3 != '' THEN ?3 ELSE release_sha END,
                         last_seen_at = ?4
                     WHERE id = ?5",
                    params![
                        i64::from(regressed),
                        err.sample_message,
                        err.release_sha,
                        now,
                        id
                    ],
                )?;
                conn.query_row(
                    "SELECT id, project_id, fingerprint, service, error_type, sample_message, stack_trace, environment, release_sha, status, occurrences, regression_count, first_seen_at, last_seen_at
                     FROM obs_error_issues WHERE id = ?1",
                    [id],
                    err_row,
                )
                .map_err(Into::into)
            } else {
                conn.execute(
                    "INSERT INTO obs_error_issues (project_id, fingerprint, service, error_type, sample_message, stack_trace, environment, release_sha, status, occurrences, regression_count, first_seen_at, last_seen_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'open', 1, 0, ?9, ?9)",
                    params![
                        err.project_id,
                        err.fingerprint,
                        err.service,
                        err.error_type,
                        err.sample_message,
                        err.stack_trace,
                        err.environment,
                        err.release_sha,
                        now
                    ],
                )?;
                let id = conn.last_insert_rowid();
                conn.query_row(
                    "SELECT id, project_id, fingerprint, service, error_type, sample_message, stack_trace, environment, release_sha, status, occurrences, regression_count, first_seen_at, last_seen_at
                     FROM obs_error_issues WHERE id = ?1",
                    [id],
                    err_row,
                )
                .map_err(Into::into)
            }
        })
        .await
    }

    pub async fn list_obs_errors(&self, project_id: i64) -> Result<Vec<ObsErrorIssue>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, fingerprint, service, error_type, sample_message, stack_trace, environment, release_sha, status, occurrences, regression_count, first_seen_at, last_seen_at
                 FROM obs_error_issues WHERE project_id = ?1 ORDER BY last_seen_at DESC LIMIT 200",
            )?;
            let rows = stmt.query_map([project_id], err_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn update_obs_error_status(
        &self,
        project_id: i64,
        id: i64,
        status: String,
    ) -> Result<ObsErrorIssue> {
        self.call(move |conn| {
            let changed = conn.execute(
                "UPDATE obs_error_issues SET status = ?1 WHERE project_id = ?2 AND id = ?3",
                params![status, project_id, id],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                "SELECT id, project_id, fingerprint, service, error_type, sample_message, stack_trace, environment, release_sha, status, occurrences, regression_count, first_seen_at, last_seen_at
                 FROM obs_error_issues WHERE id = ?1",
                [id],
                err_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn create_obs_slo(&self, input: NewObsSlo) -> Result<ObsSlo> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO obs_slos (project_id, name, service, sli_type, target_pct, window_days, good_events, total_events, current_sli_pct, error_budget_remaining_pct, burn_rate, sla_compliant, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, 100.0, 100.0, 0.0, 1, ?7)",
                params![
                    input.project_id,
                    input.name,
                    input.service,
                    input.sli_type,
                    input.target_pct.clamp(50.0, 99.999),
                    input.window_days.clamp(1, 365),
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, name, service, sli_type, target_pct, window_days, good_events, total_events, current_sli_pct, error_budget_remaining_pct, burn_rate, sla_compliant, updated_at
                 FROM obs_slos WHERE id = ?1",
                [id],
                slo_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_obs_slos(&self, project_id: i64) -> Result<Vec<ObsSlo>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, name, service, sli_type, target_pct, window_days, good_events, total_events, current_sli_pct, error_budget_remaining_pct, burn_rate, sla_compliant, updated_at
                 FROM obs_slos WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], slo_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn record_obs_slo_events(
        &self,
        project_id: i64,
        id: i64,
        add_good: i64,
        add_total: i64,
    ) -> Result<ObsSlo> {
        self.call(move |conn| {
            let current = conn
                .query_row(
                    "SELECT id, project_id, name, service, sli_type, target_pct, window_days, good_events, total_events, current_sli_pct, error_budget_remaining_pct, burn_rate, sla_compliant, updated_at
                     FROM obs_slos WHERE project_id = ?1 AND id = ?2",
                    params![project_id, id],
                    slo_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            let new_total = (current.total_events + add_total.max(0)).max(0);
            let new_good = (current.good_events + add_good.max(0)).clamp(0, new_total);
            let eval = evaluate_slo(current.target_pct, new_good, new_total);
            let now = now_millis();
            conn.execute(
                "UPDATE obs_slos
                 SET good_events = ?1, total_events = ?2, current_sli_pct = ?3,
                     error_budget_remaining_pct = ?4, burn_rate = ?5, sla_compliant = ?6, updated_at = ?7
                 WHERE id = ?8",
                params![
                    new_good,
                    new_total,
                    eval.current_sli_pct,
                    eval.error_budget_remaining_pct,
                    eval.burn_rate,
                    i64::from(eval.sla_compliant),
                    now,
                    id
                ],
            )?;
            conn.query_row(
                "SELECT id, project_id, name, service, sli_type, target_pct, window_days, good_events, total_events, current_sli_pct, error_budget_remaining_pct, burn_rate, sla_compliant, updated_at
                 FROM obs_slos WHERE id = ?1",
                [id],
                slo_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn create_obs_alert_rule(&self, input: NewObsAlertRule) -> Result<ObsAlertRule> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO obs_alert_rules (project_id, name, service, metric_name, comparator, threshold, severity, notify_channel, auto_open_incident, enabled, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10)",
                params![
                    input.project_id,
                    input.name,
                    input.service,
                    input.metric_name,
                    input.comparator,
                    input.threshold,
                    input.severity,
                    input.notify_channel,
                    i64::from(input.auto_open_incident),
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, name, service, metric_name, comparator, threshold, severity, notify_channel, auto_open_incident, enabled, created_at
                 FROM obs_alert_rules WHERE id = ?1",
                [id],
                rule_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_obs_alert_rules(&self, project_id: i64) -> Result<Vec<ObsAlertRule>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, name, service, metric_name, comparator, threshold, severity, notify_channel, auto_open_incident, enabled, created_at
                 FROM obs_alert_rules WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], rule_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn latest_metric_value(
        &self,
        project_id: i64,
        metric_name: String,
        service: String,
    ) -> Result<Option<f64>> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT value FROM obs_metrics
                 WHERE project_id = ?1 AND metric_name = ?2 AND (?3 = '' OR service = ?3)
                 ORDER BY timestamp_ms DESC, id DESC LIMIT 1",
                params![project_id, metric_name, service],
                |r| r.get(0),
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    pub async fn fire_obs_alert(
        &self,
        project_id: i64,
        rule_id: i64,
        metric_value: f64,
        message: String,
        notified: bool,
    ) -> Result<ObsAlert> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO obs_alerts (project_id, rule_id, status, metric_value, message, notified, fired_at)
                 VALUES (?1, ?2, 'firing', ?3, ?4, ?5, ?6)",
                params![project_id, rule_id, metric_value, message, i64::from(notified), now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, rule_id, status, metric_value, message, notified, fired_at, resolved_at
                 FROM obs_alerts WHERE id = ?1",
                [id],
                alert_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_obs_alerts(&self, project_id: i64) -> Result<Vec<ObsAlert>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, rule_id, status, metric_value, message, notified, fired_at, resolved_at
                 FROM obs_alerts WHERE project_id = ?1 ORDER BY fired_at DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([project_id], alert_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn create_obs_incident(
        &self,
        project_id: i64,
        title: String,
        service: String,
        severity: String,
        summary: String,
    ) -> Result<ObsIncident> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO obs_incidents (project_id, title, service, severity, status, summary, root_cause_json, correlated_refs_json, triggered_at)
                 VALUES (?1, ?2, ?3, ?4, 'triggered', ?5, '{}', '[]', ?6)",
                params![project_id, title, service, severity, summary, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, title, service, severity, status, summary, root_cause_json, correlated_refs_json, triggered_at, acknowledged_at, resolved_at, mttr_ms
                 FROM obs_incidents WHERE id = ?1",
                [id],
                inc_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_obs_incidents(&self, project_id: i64) -> Result<Vec<ObsIncident>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, title, service, severity, status, summary, root_cause_json, correlated_refs_json, triggered_at, acknowledged_at, resolved_at, mttr_ms
                 FROM obs_incidents WHERE project_id = ?1 ORDER BY triggered_at DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([project_id], inc_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn update_obs_incident_status(
        &self,
        project_id: i64,
        id: i64,
        status: String,
        summary: Option<String>,
    ) -> Result<ObsIncident> {
        self.call(move |conn| {
            let current = conn
                .query_row(
                    "SELECT id, project_id, title, service, severity, status, summary, root_cause_json, correlated_refs_json, triggered_at, acknowledged_at, resolved_at, mttr_ms
                     FROM obs_incidents WHERE project_id = ?1 AND id = ?2",
                    params![project_id, id],
                    inc_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            let now = now_millis();
            let ack = if status == "acknowledged" || status == "investigating" || status == "resolved" {
                Some(current.acknowledged_at.unwrap_or(now))
            } else {
                current.acknowledged_at
            };
            let resolved_at = if status == "resolved" {
                Some(current.resolved_at.unwrap_or(now))
            } else {
                None
            };
            let mttr = resolved_at.map(|r| (r - current.triggered_at).max(1));
            let sum = summary.unwrap_or(current.summary);
            conn.execute(
                "UPDATE obs_incidents
                 SET status = ?1, summary = ?2, acknowledged_at = ?3, resolved_at = ?4, mttr_ms = ?5
                 WHERE id = ?6",
                params![status, sum, ack, resolved_at, mttr, id],
            )?;
            conn.query_row(
                "SELECT id, project_id, title, service, severity, status, summary, root_cause_json, correlated_refs_json, triggered_at, acknowledged_at, resolved_at, mttr_ms
                 FROM obs_incidents WHERE id = ?1",
                [id],
                inc_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn correlate_obs_incident(&self, project_id: i64, id: i64) -> Result<ObsIncident> {
        self.call(move |conn| {
            let current = conn
                .query_row(
                    "SELECT id, project_id, title, service, severity, status, summary, root_cause_json, correlated_refs_json, triggered_at, acknowledged_at, resolved_at, mttr_ms
                     FROM obs_incidents WHERE project_id = ?1 AND id = ?2",
                    params![project_id, id],
                    inc_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;

            let mut recent_deps = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT id, release_ref, status FROM deployments WHERE project_id = ?1 ORDER BY id DESC LIMIT 3",
                )?;
                if let Ok(rows) = stmt.query_map([project_id], |r| {
                    Ok(json!({
                        "deploymentId": r.get::<_, i64>(0)?,
                        "releaseRef": r.get::<_, String>(1)?,
                        "status": r.get::<_, String>(2)?,
                    }))
                }) {
                    for row in rows.flatten() {
                        recent_deps.push(row);
                    }
                }
            }
            let mut failed_pipes = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT pr.id, pr.number, pr.status FROM pipeline_runs pr
                     JOIN repos rp ON rp.id = pr.repo_id
                     WHERE rp.project_id = ?1 AND pr.status = 'failed' ORDER BY pr.id DESC LIMIT 3",
                )?;
                if let Ok(rows) = stmt.query_map([project_id], |r| {
                    Ok(json!({
                        "runId": r.get::<_, i64>(0)?,
                        "number": r.get::<_, i64>(1)?,
                        "status": r.get::<_, String>(2)?,
                    }))
                }) {
                    for row in rows.flatten() {
                        failed_pipes.push(row);
                    }
                }
            }
            let mut open_errors = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT fingerprint, error_type, occurrences, status FROM obs_error_issues
                     WHERE project_id = ?1 AND status IN ('open', 'regressed') ORDER BY last_seen_at DESC LIMIT 3",
                )?;
                let rows = stmt.query_map([project_id], |r| {
                    Ok(json!({
                        "fingerprint": r.get::<_, String>(0)?,
                        "errorType": r.get::<_, String>(1)?,
                        "occurrences": r.get::<_, i64>(2)?,
                        "status": r.get::<_, String>(3)?,
                    }))
                })?;
                for row in rows.flatten() {
                    open_errors.push(row);
                }
            }
            let mut err_spans = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT trace_id, operation, duration_ms FROM obs_spans
                     WHERE project_id = ?1 AND status = 'error' ORDER BY id DESC LIMIT 3",
                )?;
                let rows = stmt.query_map([project_id], |r| {
                    Ok(json!({
                        "traceId": r.get::<_, String>(0)?,
                        "operation": r.get::<_, String>(1)?,
                        "durationMs": r.get::<_, i64>(2)?,
                    }))
                })?;
                for row in rows.flatten() {
                    err_spans.push(row);
                }
            }
            let mut firing_alerts = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT id, rule_id, message FROM obs_alerts
                     WHERE project_id = ?1 AND status = 'firing' ORDER BY id DESC LIMIT 3",
                )?;
                let rows = stmt.query_map([project_id], |r| {
                    Ok(json!({
                        "alertId": r.get::<_, i64>(0)?,
                        "ruleId": r.get::<_, i64>(1)?,
                        "message": r.get::<_, String>(2)?,
                    }))
                })?;
                for row in rows.flatten() {
                    firing_alerts.push(row);
                }
            }

            let (rc, refs) = correlate_incident_signals(
                &current.service,
                &recent_deps,
                &failed_pipes,
                &open_errors,
                &err_spans,
                &firing_alerts,
            );
            let rc_s = serde_json::to_string(&rc).unwrap_or_else(|_| "{}".into());
            let cr_s = serde_json::to_string(&refs).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "UPDATE obs_incidents SET root_cause_json = ?1, correlated_refs_json = ?2 WHERE id = ?3",
                params![rc_s, cr_s, id],
            )?;
            conn.query_row(
                "SELECT id, project_id, title, service, severity, status, summary, root_cause_json, correlated_refs_json, triggered_at, acknowledged_at, resolved_at, mttr_ms
                 FROM obs_incidents WHERE id = ?1",
                [id],
                inc_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn reliability_dashboard(&self, project_id: i64) -> Result<ReliabilityDashboard> {
        self.call(move |conn| {
            let total_logs: i64 = conn.query_row(
                "SELECT COUNT(*) FROM obs_logs WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            let error_logs: i64 = conn.query_row(
                "SELECT COUNT(*) FROM obs_logs WHERE project_id = ?1 AND level = 'error'",
                [project_id],
                |r| r.get(0),
            )?;
            let total_metrics: i64 = conn.query_row(
                "SELECT COUNT(*) FROM obs_metrics WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            let traces_count: i64 = conn.query_row(
                "SELECT COUNT(DISTINCT trace_id) FROM obs_spans WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            let open_errors: i64 = conn.query_row(
                "SELECT COUNT(*) FROM obs_error_issues WHERE project_id = ?1 AND status IN ('open', 'regressed')",
                [project_id],
                |r| r.get(0),
            )?;
            let regressed_errors: i64 = conn.query_row(
                "SELECT COUNT(*) FROM obs_error_issues WHERE project_id = ?1 AND regression_count > 0",
                [project_id],
                |r| r.get(0),
            )?;
            let total_slos: i64 = conn.query_row(
                "SELECT COUNT(*) FROM obs_slos WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            let slos_compliant: i64 = conn.query_row(
                "SELECT COUNT(*) FROM obs_slos WHERE project_id = ?1 AND sla_compliant = 1",
                [project_id],
                |r| r.get(0),
            )?;
            let firing_alerts: i64 = conn.query_row(
                "SELECT COUNT(*) FROM obs_alerts WHERE project_id = ?1 AND status = 'firing'",
                [project_id],
                |r| r.get(0),
            )?;
            let open_incidents: i64 = conn.query_row(
                "SELECT COUNT(*) FROM obs_incidents WHERE project_id = ?1 AND status != 'resolved'",
                [project_id],
                |r| r.get(0),
            )?;
            let resolved_incidents: i64 = conn.query_row(
                "SELECT COUNT(*) FROM obs_incidents WHERE project_id = ?1 AND status = 'resolved'",
                [project_id],
                |r| r.get(0),
            )?;
            let avg_mttr_ms: i64 = conn
                .query_row(
                    "SELECT CAST(COALESCE(AVG(mttr_ms), 0) AS INTEGER) FROM obs_incidents WHERE project_id = ?1 AND mttr_ms IS NOT NULL",
                    [project_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let failure_rate_pct = if total_logs > 0 {
                ((error_logs as f64 / total_logs as f64) * 10000.0).round() / 100.0
            } else {
                0.0
            };
            let pipe_counts: (i64, i64) = conn
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(CASE WHEN pr.status = 'failed' THEN 1 ELSE 0 END), 0)
                     FROM pipeline_runs pr JOIN repos rp ON rp.id = pr.repo_id
                     WHERE rp.project_id = ?1",
                    [project_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap_or((0, 0));
            let pipeline_failure_rate_pct = if pipe_counts.0 > 0 {
                ((pipe_counts.1 as f64 / pipe_counts.0 as f64) * 10000.0).round() / 100.0
            } else {
                0.0
            };
            let integrations_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM obs_integrations WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            Ok(ReliabilityDashboard {
                total_logs,
                error_logs,
                total_metrics,
                traces_count,
                open_errors,
                regressed_errors,
                total_slos,
                slos_compliant,
                firing_alerts,
                open_incidents,
                resolved_incidents,
                avg_mttr_ms,
                failure_rate_pct,
                pipeline_failure_rate_pct,
                integrations_count,
            })
        })
        .await
    }
}

//! Store operations for Phase 34: DAST, API security posture, AI firewall, RASP & runtime threats.

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Result, Store, now_millis};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DastScanRecord {
    pub id: i64,
    pub project_id: i64,
    pub target_url: String,
    pub profile: String,
    pub status: String,
    pub findings_count: i64,
    pub critical_count: i64,
    pub high_count: i64,
    pub findings: Value,
    pub started_at: i64,
    pub finished_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiSecurityEndpoint {
    pub id: i64,
    pub project_id: i64,
    pub method: String,
    pub path_pattern: String,
    pub auth_required: bool,
    pub rate_limited: bool,
    pub schema_validated: bool,
    pub tls_enforced: bool,
    pub pii_exposed: bool,
    pub posture_score: f64,
    pub risk_level: String,
    pub issues: Value,
    pub last_tested_at: Option<i64>,
    pub created_at: i64,
}

pub struct NewApiSecurityEndpoint {
    pub project_id: i64,
    pub method: String,
    pub path_pattern: String,
    pub auth_required: bool,
    pub rate_limited: bool,
    pub schema_validated: bool,
    pub tls_enforced: bool,
    pub pii_exposed: bool,
    pub posture_score: f64,
    pub risk_level: String,
    pub issues: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiFirewallPolicy {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub mode: String,
    pub block_prompt_injection: bool,
    pub block_pii_leak: bool,
    pub block_secret_leak: bool,
    pub blocked_topics: Value,
    pub enabled: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeThreatEvent {
    pub id: i64,
    pub project_id: i64,
    pub sensor_kind: String,
    pub threat_type: String,
    pub severity: String,
    pub action: String,
    pub source_ip: String,
    pub target: String,
    pub excerpt: String,
    pub rule_matched: String,
    pub detected_at: i64,
}

pub struct NewRuntimeThreat {
    pub project_id: i64,
    pub sensor_kind: String,
    pub threat_type: String,
    pub severity: String,
    pub action: String,
    pub source_ip: String,
    pub target: String,
    pub excerpt: String,
    pub rule_matched: String,
}

fn dast_row(r: &Row) -> rusqlite::Result<DastScanRecord> {
    let fs: String = r.get(8)?;
    Ok(DastScanRecord {
        id: r.get(0)?,
        project_id: r.get(1)?,
        target_url: r.get(2)?,
        profile: r.get(3)?,
        status: r.get(4)?,
        findings_count: r.get(5)?,
        critical_count: r.get(6)?,
        high_count: r.get(7)?,
        findings: serde_json::from_str(&fs).unwrap_or_else(|_| json!([])),
        started_at: r.get(9)?,
        finished_at: r.get(10)?,
    })
}

fn api_row(r: &Row) -> rusqlite::Result<ApiSecurityEndpoint> {
    let is: String = r.get(11)?;
    Ok(ApiSecurityEndpoint {
        id: r.get(0)?,
        project_id: r.get(1)?,
        method: r.get(2)?,
        path_pattern: r.get(3)?,
        auth_required: r.get::<_, i64>(4)? != 0,
        rate_limited: r.get::<_, i64>(5)? != 0,
        schema_validated: r.get::<_, i64>(6)? != 0,
        tls_enforced: r.get::<_, i64>(7)? != 0,
        pii_exposed: r.get::<_, i64>(8)? != 0,
        posture_score: r.get(9)?,
        risk_level: r.get(10)?,
        issues: serde_json::from_str(&is).unwrap_or_else(|_| json!([])),
        last_tested_at: r.get(12)?,
        created_at: r.get(13)?,
    })
}

impl Store {
    pub async fn record_dast_scan(
        &self,
        project_id: i64,
        target_url: String,
        profile: String,
        findings: Vec<Value>,
        started_at: i64,
    ) -> Result<DastScanRecord> {
        self.call(move |conn| {
            let now = now_millis();
            let count = findings.len() as i64;
            let crit = findings
                .iter()
                .filter(|f| f["severity"] == "critical")
                .count() as i64;
            let high = findings.iter().filter(|f| f["severity"] == "high").count() as i64;
            let fs = serde_json::to_string(&findings).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO dast_scans (project_id, target_url, profile, status, findings_count, critical_count, high_count, findings_json, started_at, finished_at)
                 VALUES (?1, ?2, ?3, 'completed', ?4, ?5, ?6, ?7, ?8, ?9)",
                params![project_id, target_url, profile, count, crit, high, fs, started_at, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, target_url, profile, status, findings_count, critical_count, high_count, findings_json, started_at, finished_at
                 FROM dast_scans WHERE id = ?1",
                [id],
                dast_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_dast_scans(&self, project_id: i64) -> Result<Vec<DastScanRecord>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, target_url, profile, status, findings_count, critical_count, high_count, findings_json, started_at, finished_at
                 FROM dast_scans WHERE project_id = ?1 ORDER BY id DESC LIMIT 50",
            )?;
            let rows = stmt.query_map([project_id], dast_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn upsert_api_endpoint(
        &self,
        ep: NewApiSecurityEndpoint,
    ) -> Result<ApiSecurityEndpoint> {
        self.call(move |conn| {
            let now = now_millis();
            let is = serde_json::to_string(&ep.issues).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO api_security_endpoints (project_id, method, path_pattern, auth_required, rate_limited, schema_validated, tls_enforced, pii_exposed, posture_score, risk_level, issues_json, last_tested_at, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)
                 ON CONFLICT(project_id, method, path_pattern) DO UPDATE SET
                   auth_required = excluded.auth_required,
                   rate_limited = excluded.rate_limited,
                   schema_validated = excluded.schema_validated,
                   tls_enforced = excluded.tls_enforced,
                   pii_exposed = excluded.pii_exposed,
                   posture_score = excluded.posture_score,
                   risk_level = excluded.risk_level,
                   issues_json = excluded.issues_json,
                   last_tested_at = excluded.last_tested_at",
                params![
                    ep.project_id,
                    ep.method,
                    ep.path_pattern,
                    i64::from(ep.auth_required),
                    i64::from(ep.rate_limited),
                    i64::from(ep.schema_validated),
                    i64::from(ep.tls_enforced),
                    i64::from(ep.pii_exposed),
                    ep.posture_score,
                    ep.risk_level,
                    is,
                    now
                ],
            )?;
            conn.query_row(
                "SELECT id, project_id, method, path_pattern, auth_required, rate_limited, schema_validated, tls_enforced, pii_exposed, posture_score, risk_level, issues_json, last_tested_at, created_at
                 FROM api_security_endpoints WHERE project_id = ?1 AND method = ?2 AND path_pattern = ?3",
                params![ep.project_id, ep.method, ep.path_pattern],
                api_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_api_endpoints(&self, project_id: i64) -> Result<Vec<ApiSecurityEndpoint>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, method, path_pattern, auth_required, rate_limited, schema_validated, tls_enforced, pii_exposed, posture_score, risk_level, issues_json, last_tested_at, created_at
                 FROM api_security_endpoints WHERE project_id = ?1 ORDER BY posture_score ASC, id DESC",
            )?;
            let rows = stmt.query_map([project_id], api_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn upsert_ai_firewall_policy(
        &self,
        project_id: i64,
        name: String,
        mode: String,
        block_prompt_injection: bool,
        block_pii_leak: bool,
        block_secret_leak: bool,
    ) -> Result<AiFirewallPolicy> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO ai_firewall_policies (project_id, name, mode, block_prompt_injection, block_pii_leak, block_secret_leak, blocked_topics_json, enabled, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, '[]', 1, ?7)
                 ON CONFLICT(project_id, name) DO UPDATE SET
                   mode = excluded.mode,
                   block_prompt_injection = excluded.block_prompt_injection,
                   block_pii_leak = excluded.block_pii_leak,
                   block_secret_leak = excluded.block_secret_leak,
                   updated_at = excluded.updated_at",
                params![
                    project_id,
                    name,
                    mode,
                    i64::from(block_prompt_injection),
                    i64::from(block_pii_leak),
                    i64::from(block_secret_leak),
                    now
                ],
            )?;
            conn.query_row(
                "SELECT id, project_id, name, mode, block_prompt_injection, block_pii_leak, block_secret_leak, blocked_topics_json, enabled, updated_at
                 FROM ai_firewall_policies WHERE project_id = ?1 AND name = ?2",
                params![project_id, name],
                |r| {
                    let ts: String = r.get(7)?;
                    Ok(AiFirewallPolicy {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        name: r.get(2)?,
                        mode: r.get(3)?,
                        block_prompt_injection: r.get::<_, i64>(4)? != 0,
                        block_pii_leak: r.get::<_, i64>(5)? != 0,
                        block_secret_leak: r.get::<_, i64>(6)? != 0,
                        blocked_topics: serde_json::from_str(&ts).unwrap_or_else(|_| json!([])),
                        enabled: r.get::<_, i64>(8)? != 0,
                        updated_at: r.get(9)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn get_active_ai_firewall_policy(
        &self,
        project_id: i64,
    ) -> Result<Option<AiFirewallPolicy>> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, name, mode, block_prompt_injection, block_pii_leak, block_secret_leak, blocked_topics_json, enabled, updated_at
                 FROM ai_firewall_policies WHERE project_id = ?1 AND enabled = 1 ORDER BY updated_at DESC LIMIT 1",
                [project_id],
                |r| {
                    let ts: String = r.get(7)?;
                    Ok(AiFirewallPolicy {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        name: r.get(2)?,
                        mode: r.get(3)?,
                        block_prompt_injection: r.get::<_, i64>(4)? != 0,
                        block_pii_leak: r.get::<_, i64>(5)? != 0,
                        block_secret_leak: r.get::<_, i64>(6)? != 0,
                        blocked_topics: serde_json::from_str(&ts).unwrap_or_else(|_| json!([])),
                        enabled: r.get::<_, i64>(8)? != 0,
                        updated_at: r.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
        })
        .await
    }

    pub async fn record_runtime_threat(&self, t: NewRuntimeThreat) -> Result<RuntimeThreatEvent> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO runtime_threats (project_id, sensor_kind, threat_type, severity, action, source_ip, target, excerpt, rule_matched, detected_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    t.project_id,
                    t.sensor_kind,
                    t.threat_type,
                    t.severity,
                    t.action,
                    t.source_ip,
                    t.target,
                    t.excerpt,
                    t.rule_matched,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, sensor_kind, threat_type, severity, action, source_ip, target, excerpt, rule_matched, detected_at
                 FROM runtime_threats WHERE id = ?1",
                [id],
                |r| {
                    Ok(RuntimeThreatEvent {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        sensor_kind: r.get(2)?,
                        threat_type: r.get(3)?,
                        severity: r.get(4)?,
                        action: r.get(5)?,
                        source_ip: r.get(6)?,
                        target: r.get(7)?,
                        excerpt: r.get(8)?,
                        rule_matched: r.get(9)?,
                        detected_at: r.get(10)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_runtime_threats(&self, project_id: i64) -> Result<Vec<RuntimeThreatEvent>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, sensor_kind, threat_type, severity, action, source_ip, target, excerpt, rule_matched, detected_at
                 FROM runtime_threats WHERE project_id = ?1 ORDER BY id DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                Ok(RuntimeThreatEvent {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    sensor_kind: r.get(2)?,
                    threat_type: r.get(3)?,
                    severity: r.get(4)?,
                    action: r.get(5)?,
                    source_ip: r.get(6)?,
                    target: r.get(7)?,
                    excerpt: r.get(8)?,
                    rule_matched: r.get(9)?,
                    detected_at: r.get(10)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn appsec_posture_summary(&self, project_id: i64) -> Result<Value> {
        self.call(move |conn| {
            let dast_scans: i64 = conn.query_row(
                "SELECT COUNT(*) FROM dast_scans WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            let avg_api_posture: f64 = conn
                .query_row(
                    "SELECT COALESCE(AVG(posture_score), 100.0) FROM api_security_endpoints WHERE project_id = ?1",
                    [project_id],
                    |r| r.get(0),
                )
                .unwrap_or(100.0);
            let blocked_threats: i64 = conn.query_row(
                "SELECT COUNT(*) FROM runtime_threats WHERE project_id = ?1 AND action = 'blocked'",
                [project_id],
                |r| r.get(0),
            )?;
            let prompt_injections_blocked: i64 = conn.query_row(
                "SELECT COUNT(*) FROM runtime_threats WHERE project_id = ?1 AND threat_type = 'prompt_injection'",
                [project_id],
                |r| r.get(0),
            )?;
            let ai_policies: i64 = conn.query_row(
                "SELECT COUNT(*) FROM ai_firewall_policies WHERE project_id = ?1 AND enabled = 1",
                [project_id],
                |r| r.get(0),
            )?;
            Ok(json!({
                "dastScans": dast_scans,
                "avgApiPostureScore": (avg_api_posture * 100.0).round() / 100.0,
                "blockedThreats": blocked_threats,
                "promptInjectionsBlocked": prompt_injections_blocked,
                "aiFirewallPoliciesActive": ai_policies,
                "aiPostureScore": if ai_policies > 0 { 95.0 } else { 60.0 },
            }))
        })
        .await
    }
}

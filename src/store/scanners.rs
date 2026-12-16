//! Persistence for Phase 22 Security Scanning & Findings: scanner integrations, STO scan runs,
//! normalized deduplicated findings with priority scoring & remediation, security policies,
//! compliance reports, and security audit trails.

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::Value;

use super::{Result, Store, StoreError, conflict, now_millis};
use crate::scanners::{RawFinding, score_priority};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannerIntegration {
    pub id: i64,
    pub project_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub tool: String,
    pub category: String,
    pub endpoint_url: String,
    pub username: String,
    pub has_credentials: bool,
    pub enabled: bool,
    pub status: String,
    pub status_message: String,
    pub last_checked_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewScannerIntegration {
    pub project_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub tool: String,
    pub category: String,
    pub endpoint_url: String,
    pub username: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityPolicy {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub enabled: bool,
    pub max_critical: i64,
    pub max_high: i64,
    pub max_medium: i64,
    pub block_secrets: bool,
    pub denied_licenses: Vec<String>,
    pub enforce_on_pr: bool,
    pub enforce_on_cd: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewSecurityPolicy {
    pub project_id: i64,
    pub name: String,
    pub enabled: bool,
    pub max_critical: i64,
    pub max_high: i64,
    pub max_medium: i64,
    pub block_secrets: bool,
    pub denied_licenses: Vec<String>,
    pub enforce_on_pr: bool,
    pub enforce_on_cd: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityScanRun {
    pub id: i64,
    pub project_id: i64,
    pub repo_id: Option<i64>,
    pub commit_sha: String,
    pub branch: String,
    pub image_ref: String,
    pub scanners: Vec<String>,
    pub trigger_source: String,
    pub status: String,
    pub total_findings: i64,
    pub new_findings: i64,
    pub deduplicated_count: i64,
    pub critical_count: i64,
    pub high_count: i64,
    pub medium_count: i64,
    pub low_count: i64,
    pub risk_score: f64,
    pub policy_passed: bool,
    pub policy_summary: Value,
    pub triggered_by: Option<i64>,
    pub started_at: i64,
    pub finished_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityFinding {
    pub id: i64,
    pub project_id: i64,
    pub repo_id: Option<i64>,
    pub latest_run_id: Option<i64>,
    pub fingerprint: String,
    pub category: String,
    pub scanner: String,
    pub rule_id: String,
    pub cwe_or_cve: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub priority_score: f64,
    pub priority_tier: String,
    pub file_path: String,
    pub start_line: i64,
    pub end_line: i64,
    pub snippet: String,
    pub component_name: String,
    pub component_version: String,
    pub license_id: String,
    pub fixed_version: String,
    pub remediation_summary: String,
    pub remediation_patch: String,
    pub status: String,
    pub assignee_id: Option<i64>,
    pub resolution_note: String,
    pub sla_due_at: Option<i64>,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
    pub resolved_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityAuditEvent {
    pub id: i64,
    pub project_id: i64,
    pub actor_id: Option<i64>,
    pub actor_username: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub details: Value,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityComplianceReport {
    pub id: i64,
    pub project_id: i64,
    pub framework: String,
    pub overall_status: String,
    pub pass_rate: f64,
    pub controls_passed: i64,
    pub controls_total: i64,
    pub report: Value,
    pub generated_by: Option<i64>,
    pub created_at: i64,
}

fn scanner_row(r: &Row) -> rusqlite::Result<ScannerIntegration> {
    Ok(ScannerIntegration {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        tool: r.get(4)?,
        category: r.get(5)?,
        endpoint_url: r.get(6)?,
        username: r.get(7)?,
        has_credentials: r.get::<_, i64>(8)? != 0,
        enabled: r.get::<_, i64>(9)? != 0,
        status: r.get(10)?,
        status_message: r.get(11)?,
        last_checked_at: r.get(12)?,
        created_at: r.get(13)?,
        updated_at: r.get(14)?,
    })
}

fn policy_row(r: &Row) -> rusqlite::Result<SecurityPolicy> {
    let lic_s: String = r.get(8)?;
    Ok(SecurityPolicy {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        enabled: r.get::<_, i64>(3)? != 0,
        max_critical: r.get(4)?,
        max_high: r.get(5)?,
        max_medium: r.get(6)?,
        block_secrets: r.get::<_, i64>(7)? != 0,
        denied_licenses: serde_json::from_str(&lic_s).unwrap_or_default(),
        enforce_on_pr: r.get::<_, i64>(9)? != 0,
        enforce_on_cd: r.get::<_, i64>(10)? != 0,
        created_at: r.get(11)?,
        updated_at: r.get(12)?,
    })
}

fn scan_run_row_exact(r: &Row) -> rusqlite::Result<SecurityScanRun> {
    let sc_s: String = r.get(6)?;
    let pol_s: String = r.get(18)?;
    Ok(SecurityScanRun {
        id: r.get(0)?,
        project_id: r.get(1)?,
        repo_id: r.get(2)?,
        commit_sha: r.get(3)?,
        branch: r.get(4)?,
        image_ref: r.get(5)?,
        scanners: serde_json::from_str(&sc_s).unwrap_or_default(),
        trigger_source: r.get(7)?,
        status: r.get(8)?,
        total_findings: r.get(9)?,
        new_findings: r.get(10)?,
        deduplicated_count: r.get(11)?,
        critical_count: r.get(12)?,
        high_count: r.get(13)?,
        medium_count: r.get(14)?,
        low_count: r.get(15)?,
        risk_score: r.get(16)?,
        policy_passed: r.get::<_, i64>(17)? != 0,
        policy_summary: serde_json::from_str(&pol_s).unwrap_or(Value::Array(vec![])),
        triggered_by: r.get(19)?,
        started_at: r.get(20)?,
        finished_at: r.get(21)?,
    })
}

fn finding_row(r: &Row) -> rusqlite::Result<SecurityFinding> {
    Ok(SecurityFinding {
        id: r.get(0)?,
        project_id: r.get(1)?,
        repo_id: r.get(2)?,
        latest_run_id: r.get(3)?,
        fingerprint: r.get(4)?,
        category: r.get(5)?,
        scanner: r.get(6)?,
        rule_id: r.get(7)?,
        cwe_or_cve: r.get(8)?,
        title: r.get(9)?,
        description: r.get(10)?,
        severity: r.get(11)?,
        priority_score: r.get(12)?,
        priority_tier: r.get(13)?,
        file_path: r.get(14)?,
        start_line: r.get(15)?,
        end_line: r.get(16)?,
        snippet: r.get(17)?,
        component_name: r.get(18)?,
        component_version: r.get(19)?,
        license_id: r.get(20)?,
        fixed_version: r.get(21)?,
        remediation_summary: r.get(22)?,
        remediation_patch: r.get(23)?,
        status: r.get(24)?,
        assignee_id: r.get(25)?,
        resolution_note: r.get(26)?,
        sla_due_at: r.get(27)?,
        first_seen_at: r.get(28)?,
        last_seen_at: r.get(29)?,
        resolved_at: r.get(30)?,
    })
}

fn sec_audit_row(r: &Row) -> rusqlite::Result<SecurityAuditEvent> {
    let ds: String = r.get(7)?;
    Ok(SecurityAuditEvent {
        id: r.get(0)?,
        project_id: r.get(1)?,
        actor_id: r.get(2)?,
        actor_username: r.get(3)?,
        action: r.get(4)?,
        target_type: r.get(5)?,
        target_id: r.get(6)?,
        details: serde_json::from_str(&ds).unwrap_or(Value::Object(Default::default())),
        created_at: r.get(8)?,
    })
}

fn compliance_row(r: &Row) -> rusqlite::Result<SecurityComplianceReport> {
    let rpt: String = r.get(7)?;
    Ok(SecurityComplianceReport {
        id: r.get(0)?,
        project_id: r.get(1)?,
        framework: r.get(2)?,
        overall_status: r.get(3)?,
        pass_rate: r.get(4)?,
        controls_passed: r.get(5)?,
        controls_total: r.get(6)?,
        report: serde_json::from_str(&rpt).unwrap_or(Value::Object(Default::default())),
        generated_by: r.get(8)?,
        created_at: r.get(9)?,
    })
}

const FINDING_COLS: &str = "id, project_id, repo_id, latest_run_id, fingerprint, category, scanner, rule_id, cwe_or_cve, title, description, severity, priority_score, priority_tier, file_path, start_line, end_line, snippet, component_name, component_version, license_id, fixed_version, remediation_summary, remediation_patch, status, assignee_id, resolution_note, sla_due_at, first_seen_at, last_seen_at, resolved_at";
const SCAN_RUN_COLS: &str = "id, project_id, repo_id, commit_sha, branch, image_ref, scanners_json, trigger_source, status, total_findings, new_findings, deduplicated_count, critical_count, high_count, medium_count, low_count, risk_score, policy_passed, policy_summary_json, triggered_by, started_at, finished_at";

impl Store {
    // -----------------------------------------------------------------------------------------
    // Scanner Integrations

    pub async fn list_scanner_integrations(
        &self,
        project_id: Option<i64>,
        include_org: bool,
    ) -> Result<Vec<ScannerIntegration>> {
        self.call(move |conn| {
            let cols = "id, project_id, slug, name, tool, category, endpoint_url, username, has_credentials, enabled, status, status_message, last_checked_at, created_at, updated_at FROM security_scanner_integrations";
            let mut stmt = match (project_id, include_org) {
                (Some(_), true) => conn.prepare(&format!("SELECT {cols} WHERE project_id IS NULL OR project_id = ?1 ORDER BY name, id"))?,
                (Some(_), false) => conn.prepare(&format!("SELECT {cols} WHERE project_id = ?1 ORDER BY name, id"))?,
                (None, _) => conn.prepare(&format!("SELECT {cols} WHERE project_id IS NULL ORDER BY name, id"))?,
            };
            let rows = match project_id {
                Some(pid) => stmt.query_map([pid], scanner_row)?,
                None => stmt.query_map([], scanner_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_scanner_integration(&self, id: i64) -> Result<ScannerIntegration> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, slug, name, tool, category, endpoint_url, username, has_credentials, enabled, status, status_message, last_checked_at, created_at, updated_at
                 FROM security_scanner_integrations WHERE id = ?1",
                [id],
                scanner_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn scanner_integration_credentials(&self, id: i64) -> Result<Vec<u8>> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT credentials_ciphertext FROM security_scanner_integrations WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn create_scanner_integration(
        &self,
        n: NewScannerIntegration,
    ) -> Result<ScannerIntegration> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO security_scanner_integrations (
                    project_id, slug, name, tool, category, endpoint_url, username, enabled, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                params![n.project_id, n.slug, n.name, n.tool, n.category, n.endpoint_url, n.username, i64::from(n.enabled), now],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, slug, name, tool, category, endpoint_url, username, has_credentials, enabled, status, status_message, last_checked_at, created_at, updated_at
                 FROM security_scanner_integrations WHERE id = ?1",
                [id],
                scanner_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn set_scanner_integration_credentials(
        &self,
        id: i64,
        cipher: Vec<u8>,
    ) -> Result<()> {
        let has = !cipher.is_empty();
        self.call(move |conn| {
            conn.execute(
                "UPDATE security_scanner_integrations SET credentials_ciphertext = ?2, has_credentials = ?3 WHERE id = ?1",
                params![id, cipher, i64::from(has)],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn record_scanner_integration_health(
        &self,
        id: i64,
        status: &str,
        msg: String,
    ) -> Result<ScannerIntegration> {
        let status = status.to_string();
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "UPDATE security_scanner_integrations SET status = ?2, status_message = ?3, last_checked_at = ?4 WHERE id = ?1",
                params![id, status, msg, now],
            )?;
            conn.query_row(
                "SELECT id, project_id, slug, name, tool, category, endpoint_url, username, has_credentials, enabled, status, status_message, last_checked_at, created_at, updated_at
                 FROM security_scanner_integrations WHERE id = ?1",
                [id],
                scanner_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_scanner_integration(&self, id: i64, project_id: Option<i64>) -> Result<()> {
        self.call(move |conn| {
            let n = match project_id {
                Some(pid) => conn.execute(
                    "DELETE FROM security_scanner_integrations WHERE id = ?1 AND project_id = ?2",
                    params![id, pid],
                )?,
                None => conn.execute(
                    "DELETE FROM security_scanner_integrations WHERE id = ?1 AND project_id IS NULL",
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
    // Security Policies

    pub async fn list_security_policies(&self, project_id: i64) -> Result<Vec<SecurityPolicy>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, name, enabled, max_critical, max_high, max_medium, block_secrets, denied_licenses_json, enforce_on_pr, enforce_on_cd, created_at, updated_at
                 FROM security_policies WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], policy_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn create_security_policy(&self, p: NewSecurityPolicy) -> Result<SecurityPolicy> {
        self.call(move |conn| {
            let now = now_millis();
            let lic = serde_json::to_string(&p.denied_licenses).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO security_policies (
                    project_id, name, enabled, max_critical, max_high, max_medium, block_secrets, denied_licenses_json, enforce_on_pr, enforce_on_cd, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
                params![
                    p.project_id,
                    p.name,
                    i64::from(p.enabled),
                    p.max_critical,
                    p.max_high,
                    p.max_medium,
                    i64::from(p.block_secrets),
                    lic,
                    i64::from(p.enforce_on_pr),
                    i64::from(p.enforce_on_cd),
                    now
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, name, enabled, max_critical, max_high, max_medium, block_secrets, denied_licenses_json, enforce_on_pr, enforce_on_cd, created_at, updated_at
                 FROM security_policies WHERE id = ?1",
                [id],
                policy_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_security_policy(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM security_policies WHERE id = ?1 AND project_id = ?2",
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
    // STO Scan Runs & Deduplicated Findings

    #[allow(clippy::too_many_arguments)]
    pub async fn record_security_scan_run(
        &self,
        project_id: i64,
        repo_id: Option<i64>,
        commit_sha: String,
        branch: String,
        image_ref: String,
        scanners: Vec<String>,
        trigger_source: String,
        triggered_by: Option<i64>,
        raw_findings: Vec<RawFinding>,
        policy_passed: bool,
        policy_summary: Value,
    ) -> Result<SecurityScanRun> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let sc_s = serde_json::to_string(&scanners).unwrap_or_else(|_| "[]".into());
            let pol_s = serde_json::to_string(&policy_summary).unwrap_or_else(|_| "[]".into());
            let run_status = if policy_passed { "passed" } else { "blocked" };

            tx.execute(
                "INSERT INTO security_scan_runs (
                    project_id, repo_id, commit_sha, branch, image_ref, scanners_json, trigger_source,
                    status, policy_passed, policy_summary_json, triggered_by, started_at, finished_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
                params![
                    project_id, repo_id, commit_sha, branch, image_ref, sc_s, trigger_source,
                    run_status, i64::from(policy_passed), pol_s, triggered_by, now
                ],
            )?;
            let run_id = tx.last_insert_rowid();

            let mut seen_in_batch = std::collections::HashSet::new();
            let mut new_count = 0i64;
            let mut dedup_count = 0i64;
            let mut crit = 0i64;
            let mut high = 0i64;
            let mut med = 0i64;
            let mut low = 0i64;
            let mut total_score = 0.0f64;

            for f in &raw_findings {
                if !seen_in_batch.insert(f.fingerprint.clone()) {
                    dedup_count += 1;
                    continue;
                }
                match f.severity.as_str() {
                    "critical" => crit += 1,
                    "high" => high += 1,
                    "medium" => med += 1,
                    _ => low += 1,
                }
                total_score += f.priority_score;

                let existing: Option<(i64, String)> = tx
                    .query_row(
                        "SELECT id, status FROM security_findings WHERE project_id = ?1 AND fingerprint = ?2",
                        params![project_id, f.fingerprint],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;

                match existing {
                    Some((fid, st)) => {
                        dedup_count += 1;
                        let next_status = if st == "resolved" { "open" } else { st.as_str() };
                        tx.execute(
                            "UPDATE security_findings SET
                                repo_id = COALESCE(?2, repo_id),
                                latest_run_id = ?3,
                                priority_score = ?4,
                                priority_tier = ?5,
                                start_line = ?6,
                                end_line = ?7,
                                status = ?8,
                                resolved_at = CASE WHEN ?8 = 'open' THEN NULL ELSE resolved_at END,
                                last_seen_at = ?9
                             WHERE id = ?1",
                            params![
                                fid,
                                repo_id,
                                run_id,
                                f.priority_score,
                                f.priority_tier,
                                f.start_line,
                                f.end_line,
                                next_status,
                                now
                            ],
                        )?;
                    }
                    None => {
                        new_count += 1;
                        let (_, _, sla_ms) = score_priority(
                            &f.severity,
                            &f.category,
                            !f.remediation_patch.is_empty(),
                            false,
                        );
                        tx.execute(
                            "INSERT INTO security_findings (
                                project_id, repo_id, latest_run_id, fingerprint, category, scanner,
                                rule_id, cwe_or_cve, title, description, severity, priority_score,
                                priority_tier, file_path, start_line, end_line, snippet,
                                component_name, component_version, license_id, fixed_version,
                                remediation_summary, remediation_patch, status, sla_due_at,
                                first_seen_at, last_seen_at
                             ) VALUES (
                                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                                ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, 'open', ?24, ?25, ?25
                             )",
                            params![
                                project_id,
                                repo_id,
                                run_id,
                                f.fingerprint,
                                f.category,
                                f.scanner,
                                f.rule_id,
                                f.cwe_or_cve,
                                f.title,
                                f.description,
                                f.severity,
                                f.priority_score,
                                f.priority_tier,
                                f.file_path,
                                f.start_line,
                                f.end_line,
                                f.snippet,
                                f.component_name,
                                f.component_version,
                                f.license_id,
                                f.fixed_version,
                                f.remediation_summary,
                                f.remediation_patch,
                                now + sla_ms,
                                now
                            ],
                        )?;
                    }
                }
            }

            let unique_total = seen_in_batch.len() as i64;
            let risk_score = (total_score / (unique_total.max(1) as f64)).min(100.0);
            tx.execute(
                "UPDATE security_scan_runs SET
                    total_findings = ?2, new_findings = ?3, deduplicated_count = ?4,
                    critical_count = ?5, high_count = ?6, medium_count = ?7, low_count = ?8,
                    risk_score = ?9
                 WHERE id = ?1",
                params![run_id, unique_total, new_count, dedup_count, crit, high, med, low, risk_score],
            )?;
            tx.commit()?;

            conn.query_row(
                &format!("SELECT {SCAN_RUN_COLS} FROM security_scan_runs WHERE id = ?1"),
                [run_id],
                scan_run_row_exact,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_security_scan_runs(&self, project_id: i64) -> Result<Vec<SecurityScanRun>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {SCAN_RUN_COLS} FROM security_scan_runs WHERE project_id = ?1 ORDER BY id DESC LIMIT 100"
            ))?;
            let rows = stmt.query_map([project_id], scan_run_row_exact)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn list_security_findings(
        &self,
        project_id: i64,
        category: Option<String>,
        severity: Option<String>,
        status: Option<String>,
    ) -> Result<Vec<SecurityFinding>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {FINDING_COLS}
                 FROM security_findings
                 WHERE project_id = ?1
                   AND (?2 IS NULL OR category = ?2)
                   AND (?3 IS NULL OR severity = ?3)
                   AND (?4 IS NULL OR status = ?4)
                 ORDER BY priority_score DESC, id DESC LIMIT 500"
            ))?;
            let rows =
                stmt.query_map(params![project_id, category, severity, status], finding_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_security_finding(&self, project_id: i64, id: i64) -> Result<SecurityFinding> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {FINDING_COLS} FROM security_findings WHERE id = ?1 AND project_id = ?2"
                ),
                params![id, project_id],
                finding_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_security_finding(
        &self,
        project_id: i64,
        id: i64,
        status: Option<String>,
        priority_tier: Option<String>,
        priority_score: Option<f64>,
        assignee_id: Option<i64>,
        resolution_note: Option<String>,
    ) -> Result<SecurityFinding> {
        self.call(move |conn| {
            let now = now_millis();
            let resolved_at = status.as_deref().and_then(|s| {
                if matches!(s, "resolved" | "suppressed" | "false_positive") {
                    Some(now)
                } else {
                    None
                }
            });
            let n = conn.execute(
                "UPDATE security_findings SET
                    status = COALESCE(?3, status),
                    priority_tier = COALESCE(?4, priority_tier),
                    priority_score = COALESCE(?5, priority_score),
                    assignee_id = COALESCE(?6, assignee_id),
                    resolution_note = COALESCE(?7, resolution_note),
                    resolved_at = CASE WHEN ?3 IS NULL THEN resolved_at ELSE ?8 END
                 WHERE id = ?1 AND project_id = ?2",
                params![
                    id,
                    project_id,
                    status,
                    priority_tier,
                    priority_score,
                    assignee_id,
                    resolution_note,
                    resolved_at
                ],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                &format!("SELECT {FINDING_COLS} FROM security_findings WHERE id = ?1"),
                [id],
                finding_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Audit Trail & Compliance Reports

    #[allow(clippy::too_many_arguments)]
    pub async fn record_security_audit(
        &self,
        project_id: i64,
        actor_id: Option<i64>,
        actor_username: String,
        action: &str,
        target_type: &str,
        target_id: &str,
        details: Value,
    ) -> Result<SecurityAuditEvent> {
        let action = action.to_string();
        let target_type = target_type.to_string();
        let target_id = target_id.to_string();
        self.call(move |conn| {
            let now = now_millis();
            let ds = serde_json::to_string(&details).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO security_audit_events (project_id, actor_id, actor_username, action, target_type, target_id, details_json, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![project_id, actor_id, actor_username, action, target_type, target_id, ds, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, actor_id, actor_username, action, target_type, target_id, details_json, created_at
                 FROM security_audit_events WHERE id = ?1",
                [id],
                sec_audit_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_security_audit(&self, project_id: i64) -> Result<Vec<SecurityAuditEvent>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, actor_id, actor_username, action, target_type, target_id, details_json, created_at
                 FROM security_audit_events WHERE project_id = ?1 ORDER BY id DESC LIMIT 200",
            )?;
            let rows = stmt.query_map([project_id], sec_audit_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_compliance_report(
        &self,
        project_id: i64,
        framework: &str,
        overall_status: &str,
        pass_rate: f64,
        controls_passed: i64,
        controls_total: i64,
        report: Value,
        generated_by: Option<i64>,
    ) -> Result<SecurityComplianceReport> {
        let framework = framework.to_string();
        let overall_status = overall_status.to_string();
        self.call(move |conn| {
            let now = now_millis();
            let rs = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO security_compliance_reports (
                    project_id, framework, overall_status, pass_rate, controls_passed, controls_total, report_json, generated_by, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![project_id, framework, overall_status, pass_rate, controls_passed, controls_total, rs, generated_by, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, framework, overall_status, pass_rate, controls_passed, controls_total, report_json, generated_by, created_at
                 FROM security_compliance_reports WHERE id = ?1",
                [id],
                compliance_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_compliance_reports(
        &self,
        project_id: i64,
    ) -> Result<Vec<SecurityComplianceReport>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, framework, overall_status, pass_rate, controls_passed, controls_total, report_json, generated_by, created_at
                 FROM security_compliance_reports WHERE project_id = ?1 ORDER BY id DESC LIMIT 50",
            )?;
            let rows = stmt.query_map([project_id], compliance_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_compliance_report(
        &self,
        project_id: i64,
        id: i64,
    ) -> Result<SecurityComplianceReport> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, framework, overall_status, pass_rate, controls_passed, controls_total, report_json, generated_by, created_at
                 FROM security_compliance_reports WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
                compliance_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }
}

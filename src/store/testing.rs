//! Store operations for Phase 26: testing and quality (test environments, API/UI/Browser/E2E
//! suites, suite runs, case executions, coverage reports, flakiness detection, quarantines, and
//! failure clusters).

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Result, Store, StoreError, now_millis};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestEnvironment {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub kind: String,
    pub base_url: String,
    pub branch: String,
    pub commit_sha: String,
    pub status: String,
    pub env_vars: Value,
    pub ttl_minutes: i64,
    pub expires_at: i64,
    pub created_by: Option<i64>,
    pub created_at: i64,
    pub torn_down_at: Option<i64>,
}

pub struct NewTestEnvironment {
    pub project_id: i64,
    pub name: String,
    pub kind: String,
    pub base_url: String,
    pub branch: String,
    pub commit_sha: String,
    pub env_vars: Value,
    pub ttl_minutes: i64,
    pub created_by: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestSuite {
    pub id: i64,
    pub project_id: i64,
    pub repo_id: Option<i64>,
    pub name: String,
    pub kind: String,
    pub description: String,
    pub config: Value,
    pub schedule_cron: String,
    pub timeout_ms: i64,
    pub retries: i64,
    pub enabled: bool,
    pub created_by: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct NewTestSuite {
    pub project_id: i64,
    pub repo_id: Option<i64>,
    pub name: String,
    pub kind: String,
    pub description: String,
    pub config: Value,
    pub schedule_cron: String,
    pub timeout_ms: i64,
    pub retries: i64,
    pub enabled: bool,
    pub created_by: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestSuiteRun {
    pub id: i64,
    pub project_id: i64,
    pub suite_id: i64,
    pub test_env_id: Option<i64>,
    pub trigger_kind: String,
    pub commit_sha: String,
    pub branch: String,
    pub browser: String,
    pub viewport: String,
    pub status: String,
    pub total_cases: i64,
    pub passed_cases: i64,
    pub failed_cases: i64,
    pub skipped_cases: i64,
    pub duration_ms: i64,
    pub summary: Value,
    pub trace: Value,
    pub triggered_by: Option<i64>,
    pub started_at: i64,
    pub finished_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestCaseExecution {
    pub id: i64,
    pub project_id: i64,
    pub suite_run_id: i64,
    pub suite_id: i64,
    pub case_name: String,
    pub kind: String,
    pub status: String,
    pub attempt: i64,
    pub duration_ms: i64,
    pub error_message: String,
    pub failure_signature: String,
    pub failure_category: String,
    pub details: Value,
    pub created_at: i64,
}

pub struct NewTestCaseExec {
    pub case_name: String,
    pub kind: String,
    pub status: String,
    pub attempt: i64,
    pub duration_ms: i64,
    pub error_message: String,
    pub failure_signature: String,
    pub failure_category: String,
    pub details: Value,
}

pub struct NewTestSuiteRun {
    pub project_id: i64,
    pub suite_id: i64,
    pub test_env_id: Option<i64>,
    pub trigger_kind: String,
    pub commit_sha: String,
    pub branch: String,
    pub browser: String,
    pub viewport: String,
    pub status: String,
    pub total_cases: i64,
    pub passed_cases: i64,
    pub failed_cases: i64,
    pub skipped_cases: i64,
    pub duration_ms: i64,
    pub summary: Value,
    pub trace: Value,
    pub triggered_by: Option<i64>,
    pub started_at: i64,
    pub finished_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageReport {
    pub id: i64,
    pub project_id: i64,
    pub repo_id: Option<i64>,
    pub run_id: Option<i64>,
    pub branch: String,
    pub commit_sha: String,
    pub format: String,
    pub lines_total: i64,
    pub lines_covered: i64,
    pub branches_total: i64,
    pub branches_covered: i64,
    pub functions_total: i64,
    pub functions_covered: i64,
    pub line_pct: f64,
    pub branch_pct: f64,
    pub function_pct: f64,
    pub min_threshold_pct: f64,
    pub gate_passed: bool,
    pub delta_line_pct: f64,
    pub files: Value,
    pub created_by: Option<i64>,
    pub created_at: i64,
}

pub struct NewCoverageReport {
    pub project_id: i64,
    pub repo_id: Option<i64>,
    pub run_id: Option<i64>,
    pub branch: String,
    pub commit_sha: String,
    pub format: String,
    pub lines_total: i64,
    pub lines_covered: i64,
    pub branches_total: i64,
    pub branches_covered: i64,
    pub functions_total: i64,
    pub functions_covered: i64,
    pub line_pct: f64,
    pub branch_pct: f64,
    pub function_pct: f64,
    pub min_threshold_pct: f64,
    pub gate_passed: bool,
    pub files: Value,
    pub created_by: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestFailureCluster {
    pub id: i64,
    pub project_id: i64,
    pub signature: String,
    pub category: String,
    pub sample_message: String,
    pub test_name: String,
    pub suite_kind: String,
    pub occurrence_count: i64,
    pub first_commit_sha: String,
    pub last_commit_sha: String,
    pub status: String,
    pub remediation_hint: String,
    pub issue_ref: String,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
}

pub struct NewFailureClusterObs {
    pub project_id: i64,
    pub signature: String,
    pub category: String,
    pub sample_message: String,
    pub test_name: String,
    pub suite_kind: String,
    pub commit_sha: String,
    pub remediation_hint: String,
}

pub struct NewTestQuarantine {
    pub project_id: i64,
    pub test_key: String,
    pub suite_name: String,
    pub reason: String,
    pub flake_rate: f64,
    pub quarantined: bool,
    pub quarantined_by: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestQuarantine {
    pub id: i64,
    pub project_id: i64,
    pub test_key: String,
    pub suite_name: String,
    pub reason: String,
    pub flake_rate: f64,
    pub quarantined: bool,
    pub quarantined_by: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlakyTestReportEntry {
    pub test_key: String,
    pub source: String,
    pub total_runs: i64,
    pub passes: i64,
    pub failures: i64,
    pub flip_count: i64,
    pub flake_rate: f64,
    pub last_status: String,
    pub quarantined: bool,
    pub quarantine_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestingDashboardSummary {
    pub active_environments: i64,
    pub total_suites: i64,
    pub total_runs: i64,
    pub pass_rate_pct: f64,
    pub latest_line_coverage_pct: Option<f64>,
    pub latest_coverage_gate_passed: Option<bool>,
    pub open_failure_clusters: i64,
    pub flaky_tests_count: i64,
    pub quarantined_count: i64,
}

fn env_row(r: &Row) -> rusqlite::Result<TestEnvironment> {
    let vars_s: String = r.get(8)?;
    Ok(TestEnvironment {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        kind: r.get(3)?,
        base_url: r.get(4)?,
        branch: r.get(5)?,
        commit_sha: r.get(6)?,
        status: r.get(7)?,
        env_vars: serde_json::from_str(&vars_s).unwrap_or_else(|_| json!({})),
        ttl_minutes: r.get(9)?,
        expires_at: r.get(10)?,
        created_by: r.get(11)?,
        created_at: r.get(12)?,
        torn_down_at: r.get(13)?,
    })
}

fn suite_row(r: &Row) -> rusqlite::Result<TestSuite> {
    let cfg_s: String = r.get(6)?;
    Ok(TestSuite {
        id: r.get(0)?,
        project_id: r.get(1)?,
        repo_id: r.get(2)?,
        name: r.get(3)?,
        kind: r.get(4)?,
        description: r.get(5)?,
        config: serde_json::from_str(&cfg_s).unwrap_or_else(|_| json!({})),
        schedule_cron: r.get(7)?,
        timeout_ms: r.get(8)?,
        retries: r.get(9)?,
        enabled: r.get::<_, i64>(10)? != 0,
        created_by: r.get(11)?,
        created_at: r.get(12)?,
        updated_at: r.get(13)?,
    })
}

fn run_row(r: &Row) -> rusqlite::Result<TestSuiteRun> {
    let sum_s: String = r.get(15)?;
    let tr_s: String = r.get(16)?;
    Ok(TestSuiteRun {
        id: r.get(0)?,
        project_id: r.get(1)?,
        suite_id: r.get(2)?,
        test_env_id: r.get(3)?,
        trigger_kind: r.get(4)?,
        commit_sha: r.get(5)?,
        branch: r.get(6)?,
        browser: r.get(7)?,
        viewport: r.get(8)?,
        status: r.get(9)?,
        total_cases: r.get(10)?,
        passed_cases: r.get(11)?,
        failed_cases: r.get(12)?,
        skipped_cases: r.get(13)?,
        duration_ms: r.get(14)?,
        summary: serde_json::from_str(&sum_s).unwrap_or_else(|_| json!({})),
        trace: serde_json::from_str(&tr_s).unwrap_or_else(|_| json!([])),
        triggered_by: r.get(17)?,
        started_at: r.get(18)?,
        finished_at: r.get(19)?,
    })
}

fn case_row(r: &Row) -> rusqlite::Result<TestCaseExecution> {
    let det_s: String = r.get(12)?;
    Ok(TestCaseExecution {
        id: r.get(0)?,
        project_id: r.get(1)?,
        suite_run_id: r.get(2)?,
        suite_id: r.get(3)?,
        case_name: r.get(4)?,
        kind: r.get(5)?,
        status: r.get(6)?,
        attempt: r.get(7)?,
        duration_ms: r.get(8)?,
        error_message: r.get(9)?,
        failure_signature: r.get(10)?,
        failure_category: r.get(11)?,
        details: serde_json::from_str(&det_s).unwrap_or_else(|_| json!({})),
        created_at: r.get(13)?,
    })
}

fn cov_row(r: &Row) -> rusqlite::Result<CoverageReport> {
    let files_s: String = r.get(19)?;
    Ok(CoverageReport {
        id: r.get(0)?,
        project_id: r.get(1)?,
        repo_id: r.get(2)?,
        run_id: r.get(3)?,
        branch: r.get(4)?,
        commit_sha: r.get(5)?,
        format: r.get(6)?,
        lines_total: r.get(7)?,
        lines_covered: r.get(8)?,
        branches_total: r.get(9)?,
        branches_covered: r.get(10)?,
        functions_total: r.get(11)?,
        functions_covered: r.get(12)?,
        line_pct: r.get(13)?,
        branch_pct: r.get(14)?,
        function_pct: r.get(15)?,
        min_threshold_pct: r.get(16)?,
        gate_passed: r.get::<_, i64>(17)? != 0,
        delta_line_pct: r.get(18)?,
        files: serde_json::from_str(&files_s).unwrap_or_else(|_| json!([])),
        created_by: r.get(20)?,
        created_at: r.get(21)?,
    })
}

fn cluster_row(r: &Row) -> rusqlite::Result<TestFailureCluster> {
    Ok(TestFailureCluster {
        id: r.get(0)?,
        project_id: r.get(1)?,
        signature: r.get(2)?,
        category: r.get(3)?,
        sample_message: r.get(4)?,
        test_name: r.get(5)?,
        suite_kind: r.get(6)?,
        occurrence_count: r.get(7)?,
        first_commit_sha: r.get(8)?,
        last_commit_sha: r.get(9)?,
        status: r.get(10)?,
        remediation_hint: r.get(11)?,
        issue_ref: r.get(12)?,
        first_seen_at: r.get(13)?,
        last_seen_at: r.get(14)?,
    })
}

fn quarantine_row(r: &Row) -> rusqlite::Result<TestQuarantine> {
    Ok(TestQuarantine {
        id: r.get(0)?,
        project_id: r.get(1)?,
        test_key: r.get(2)?,
        suite_name: r.get(3)?,
        reason: r.get(4)?,
        flake_rate: r.get(5)?,
        quarantined: r.get::<_, i64>(6)? != 0,
        quarantined_by: r.get(7)?,
        created_at: r.get(8)?,
        updated_at: r.get(9)?,
    })
}

const ENV_COLS: &str = "id, project_id, name, kind, base_url, branch, commit_sha, status, env_vars_json, ttl_minutes, expires_at, created_by, created_at, torn_down_at";
const SUITE_COLS: &str = "id, project_id, repo_id, name, kind, description, config_json, schedule_cron, timeout_ms, retries, enabled, created_by, created_at, updated_at";
const RUN_COLS: &str = "id, project_id, suite_id, test_env_id, trigger_kind, commit_sha, branch, browser, viewport, status, total_cases, passed_cases, failed_cases, skipped_cases, duration_ms, summary_json, trace_json, triggered_by, started_at, finished_at";
const COV_COLS: &str = "id, project_id, repo_id, run_id, branch, commit_sha, format, lines_total, lines_covered, branches_total, branches_covered, functions_total, functions_covered, line_pct, branch_pct, function_pct, min_threshold_pct, gate_passed, delta_line_pct, files_json, created_by, created_at";

impl Store {
    pub async fn create_test_environment(
        &self,
        input: NewTestEnvironment,
    ) -> Result<TestEnvironment> {
        self.call(move |conn| {
            let now = now_millis();
            let expires_at = now + input.ttl_minutes.max(1) * 60_000;
            let vars_s = serde_json::to_string(&input.env_vars).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO test_environments (project_id, name, kind, base_url, branch, commit_sha, status, env_vars_json, ttl_minutes, expires_at, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'ready', ?7, ?8, ?9, ?10, ?11)",
                params![
                    input.project_id,
                    input.name,
                    input.kind,
                    input.base_url,
                    input.branch,
                    input.commit_sha,
                    vars_s,
                    input.ttl_minutes.max(1),
                    expires_at,
                    input.created_by,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {ENV_COLS} FROM test_environments WHERE id = ?1"),
                [id],
                env_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_test_environments(&self, project_id: i64) -> Result<Vec<TestEnvironment>> {
        self.call(move |conn| {
            let now = now_millis();
            let _ = conn.execute(
                "UPDATE test_environments SET status = 'expired'
                 WHERE project_id = ?1 AND status = 'ready' AND expires_at < ?2",
                params![project_id, now],
            );
            let mut stmt = conn.prepare(&format!(
                "SELECT {ENV_COLS} FROM test_environments WHERE project_id = ?1 ORDER BY id DESC"
            ))?;
            let rows = stmt.query_map([project_id], env_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_test_environment(&self, project_id: i64, id: i64) -> Result<TestEnvironment> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {ENV_COLS} FROM test_environments WHERE project_id = ?1 AND id = ?2"
                ),
                params![project_id, id],
                env_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn teardown_test_environment(
        &self,
        project_id: i64,
        id: i64,
    ) -> Result<TestEnvironment> {
        self.call(move |conn| {
            let now = now_millis();
            let changed = conn.execute(
                "UPDATE test_environments SET status = 'torn_down', torn_down_at = ?1
                 WHERE project_id = ?2 AND id = ?3",
                params![now, project_id, id],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                &format!("SELECT {ENV_COLS} FROM test_environments WHERE id = ?1"),
                [id],
                env_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_test_environment(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let changed = conn.execute(
                "DELETE FROM test_environments WHERE project_id = ?1 AND id = ?2",
                params![project_id, id],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn create_test_suite(&self, input: NewTestSuite) -> Result<TestSuite> {
        self.call(move |conn| {
            let now = now_millis();
            let cfg_s = serde_json::to_string(&input.config).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO test_suites (project_id, repo_id, name, kind, description, config_json, schedule_cron, timeout_ms, retries, enabled, created_by, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
                params![
                    input.project_id,
                    input.repo_id,
                    input.name,
                    input.kind,
                    input.description,
                    cfg_s,
                    input.schedule_cron,
                    input.timeout_ms.max(100),
                    input.retries.clamp(0, 5),
                    i64::from(input.enabled),
                    input.created_by,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {SUITE_COLS} FROM test_suites WHERE id = ?1"),
                [id],
                suite_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_test_suites(&self, project_id: i64) -> Result<Vec<TestSuite>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {SUITE_COLS} FROM test_suites WHERE project_id = ?1 ORDER BY id DESC"
            ))?;
            let rows = stmt.query_map([project_id], suite_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_test_suite(&self, project_id: i64, id: i64) -> Result<TestSuite> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {SUITE_COLS} FROM test_suites WHERE project_id = ?1 AND id = ?2"),
                params![project_id, id],
                suite_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn update_test_suite(
        &self,
        project_id: i64,
        id: i64,
        description: Option<String>,
        config: Option<Value>,
        retries: Option<i64>,
        enabled: Option<bool>,
    ) -> Result<TestSuite> {
        self.call(move |conn| {
            let now = now_millis();
            let current = conn
                .query_row(
                    &format!(
                        "SELECT {SUITE_COLS} FROM test_suites WHERE project_id = ?1 AND id = ?2"
                    ),
                    params![project_id, id],
                    suite_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            let desc = description.unwrap_or(current.description);
            let cfg = config.unwrap_or(current.config);
            let cfg_s = serde_json::to_string(&cfg).unwrap_or_else(|_| "{}".into());
            let ret = retries.unwrap_or(current.retries).clamp(0, 5);
            let en = enabled.unwrap_or(current.enabled);
            conn.execute(
                "UPDATE test_suites SET description = ?1, config_json = ?2, retries = ?3, enabled = ?4, updated_at = ?5
                 WHERE id = ?6",
                params![desc, cfg_s, ret, i64::from(en), now, id],
            )?;
            conn.query_row(
                &format!("SELECT {SUITE_COLS} FROM test_suites WHERE id = ?1"),
                [id],
                suite_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_test_suite(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let changed = conn.execute(
                "DELETE FROM test_suites WHERE project_id = ?1 AND id = ?2",
                params![project_id, id],
            )?;
            if changed == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn record_test_suite_run(
        &self,
        run_in: NewTestSuiteRun,
        cases: Vec<NewTestCaseExec>,
    ) -> Result<(TestSuiteRun, Vec<TestCaseExecution>)> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let sum_s = serde_json::to_string(&run_in.summary).unwrap_or_else(|_| "{}".into());
            let tr_s = serde_json::to_string(&run_in.trace).unwrap_or_else(|_| "[]".into());
            tx.execute(
                "INSERT INTO test_suite_runs (project_id, suite_id, test_env_id, trigger_kind, commit_sha, branch, browser, viewport, status, total_cases, passed_cases, failed_cases, skipped_cases, duration_ms, summary_json, trace_json, triggered_by, started_at, finished_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                params![
                    run_in.project_id,
                    run_in.suite_id,
                    run_in.test_env_id,
                    run_in.trigger_kind,
                    run_in.commit_sha,
                    run_in.branch,
                    run_in.browser,
                    run_in.viewport,
                    run_in.status,
                    run_in.total_cases,
                    run_in.passed_cases,
                    run_in.failed_cases,
                    run_in.skipped_cases,
                    run_in.duration_ms,
                    sum_s,
                    tr_s,
                    run_in.triggered_by,
                    run_in.started_at,
                    run_in.finished_at
                ],
            )?;
            let run_id = tx.last_insert_rowid();
            let now = now_millis();
            for c in cases {
                let det_s = serde_json::to_string(&c.details).unwrap_or_else(|_| "{}".into());
                tx.execute(
                    "INSERT INTO test_case_executions (project_id, suite_run_id, suite_id, case_name, kind, status, attempt, duration_ms, error_message, failure_signature, failure_category, details_json, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    params![
                        run_in.project_id,
                        run_id,
                        run_in.suite_id,
                        c.case_name,
                        c.kind,
                        c.status,
                        c.attempt,
                        c.duration_ms,
                        c.error_message,
                        c.failure_signature,
                        c.failure_category,
                        det_s,
                        now
                    ],
                )?;
            }
            let saved_run = tx.query_row(
                &format!("SELECT {RUN_COLS} FROM test_suite_runs WHERE id = ?1"),
                [run_id],
                run_row,
            )?;
            let saved_cases = {
                let mut stmt = tx.prepare(
                    "SELECT id, project_id, suite_run_id, suite_id, case_name, kind, status, attempt, duration_ms, error_message, failure_signature, failure_category, details_json, created_at
                     FROM test_case_executions WHERE suite_run_id = ?1 ORDER BY id",
                )?;
                let rows = stmt.query_map([run_id], case_row)?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            tx.commit()?;
            Ok((saved_run, saved_cases))
        })
        .await
    }

    pub async fn list_test_suite_runs(&self, project_id: i64) -> Result<Vec<TestSuiteRun>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {RUN_COLS} FROM test_suite_runs WHERE project_id = ?1 ORDER BY id DESC LIMIT 100"
            ))?;
            let rows = stmt.query_map([project_id], run_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_test_suite_run(
        &self,
        project_id: i64,
        run_id: i64,
    ) -> Result<(TestSuiteRun, Vec<TestCaseExecution>)> {
        self.call(move |conn| {
            let run = conn
                .query_row(
                    &format!(
                        "SELECT {RUN_COLS} FROM test_suite_runs WHERE project_id = ?1 AND id = ?2"
                    ),
                    params![project_id, run_id],
                    run_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            let mut stmt = conn.prepare(
                "SELECT id, project_id, suite_run_id, suite_id, case_name, kind, status, attempt, duration_ms, error_message, failure_signature, failure_category, details_json, created_at
                 FROM test_case_executions WHERE suite_run_id = ?1 ORDER BY id",
            )?;
            let cases = stmt
                .query_map([run_id], case_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok((run, cases))
        })
        .await
    }

    pub async fn upsert_failure_cluster(
        &self,
        obs: NewFailureClusterObs,
    ) -> Result<TestFailureCluster> {
        self.call(move |conn| {
            let now = now_millis();
            let existing: Option<i64> = conn
                .query_row(
                    "SELECT id FROM test_failure_clusters WHERE project_id = ?1 AND signature = ?2",
                    params![obs.project_id, obs.signature],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(cid) = existing {
                conn.execute(
                    "UPDATE test_failure_clusters
                     SET occurrence_count = occurrence_count + 1,
                         last_commit_sha = CASE WHEN ?1 != '' THEN ?1 ELSE last_commit_sha END,
                         sample_message = ?2,
                         last_seen_at = ?3
                     WHERE id = ?4",
                    params![obs.commit_sha, obs.sample_message, now, cid],
                )?;
                conn.query_row(
                    "SELECT id, project_id, signature, category, sample_message, test_name, suite_kind, occurrence_count, first_commit_sha, last_commit_sha, status, remediation_hint, issue_ref, first_seen_at, last_seen_at
                     FROM test_failure_clusters WHERE id = ?1",
                    [cid],
                    cluster_row,
                )
                .map_err(Into::into)
            } else {
                conn.execute(
                    "INSERT INTO test_failure_clusters (project_id, signature, category, sample_message, test_name, suite_kind, occurrence_count, first_commit_sha, last_commit_sha, status, remediation_hint, issue_ref, first_seen_at, last_seen_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?7, 'open', ?8, '', ?9, ?9)",
                    params![
                        obs.project_id,
                        obs.signature,
                        obs.category,
                        obs.sample_message,
                        obs.test_name,
                        obs.suite_kind,
                        obs.commit_sha,
                        obs.remediation_hint,
                        now
                    ],
                )?;
                let id = conn.last_insert_rowid();
                conn.query_row(
                    "SELECT id, project_id, signature, category, sample_message, test_name, suite_kind, occurrence_count, first_commit_sha, last_commit_sha, status, remediation_hint, issue_ref, first_seen_at, last_seen_at
                     FROM test_failure_clusters WHERE id = ?1",
                    [id],
                    cluster_row,
                )
                .map_err(Into::into)
            }
        })
        .await
    }

    pub async fn list_failure_clusters(&self, project_id: i64) -> Result<Vec<TestFailureCluster>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, signature, category, sample_message, test_name, suite_kind, occurrence_count, first_commit_sha, last_commit_sha, status, remediation_hint, issue_ref, first_seen_at, last_seen_at
                 FROM test_failure_clusters WHERE project_id = ?1 ORDER BY last_seen_at DESC LIMIT 200",
            )?;
            let rows = stmt.query_map([project_id], cluster_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn update_failure_cluster(
        &self,
        project_id: i64,
        id: i64,
        status: String,
        issue_ref: Option<String>,
    ) -> Result<TestFailureCluster> {
        self.call(move |conn| {
            let changed = match issue_ref {
                Some(ref ir) => conn.execute(
                    "UPDATE test_failure_clusters SET status = ?1, issue_ref = ?2 WHERE project_id = ?3 AND id = ?4",
                    params![status, ir, project_id, id],
                )?,
                None => conn.execute(
                    "UPDATE test_failure_clusters SET status = ?1 WHERE project_id = ?2 AND id = ?3",
                    params![status, project_id, id],
                )?,
            };
            if changed == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                "SELECT id, project_id, signature, category, sample_message, test_name, suite_kind, occurrence_count, first_commit_sha, last_commit_sha, status, remediation_hint, issue_ref, first_seen_at, last_seen_at
                 FROM test_failure_clusters WHERE id = ?1",
                [id],
                cluster_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn create_coverage_report(&self, input: NewCoverageReport) -> Result<CoverageReport> {
        self.call(move |conn| {
            let now = now_millis();
            let prev_pct: Option<f64> = conn
                .query_row(
                    "SELECT line_pct FROM coverage_reports
                     WHERE project_id = ?1 AND branch = ?2
                     ORDER BY id DESC LIMIT 1",
                    params![input.project_id, input.branch],
                    |r| r.get(0),
                )
                .optional()?
                .or_else(|| {
                    conn.query_row(
                        "SELECT line_pct FROM coverage_reports WHERE project_id = ?1 ORDER BY id DESC LIMIT 1",
                        [input.project_id],
                        |r| r.get(0),
                    )
                    .optional()
                    .ok()
                    .flatten()
                });
            let delta = prev_pct
                .map(|p| ((input.line_pct - p) * 100.0).round() / 100.0)
                .unwrap_or(0.0);
            let files_s = serde_json::to_string(&input.files).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO coverage_reports (project_id, repo_id, run_id, branch, commit_sha, format, lines_total, lines_covered, branches_total, branches_covered, functions_total, functions_covered, line_pct, branch_pct, function_pct, min_threshold_pct, gate_passed, delta_line_pct, files_json, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
                params![
                    input.project_id,
                    input.repo_id,
                    input.run_id,
                    input.branch,
                    input.commit_sha,
                    input.format,
                    input.lines_total,
                    input.lines_covered,
                    input.branches_total,
                    input.branches_covered,
                    input.functions_total,
                    input.functions_covered,
                    input.line_pct,
                    input.branch_pct,
                    input.function_pct,
                    input.min_threshold_pct,
                    i64::from(input.gate_passed),
                    delta,
                    files_s,
                    input.created_by,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {COV_COLS} FROM coverage_reports WHERE id = ?1"),
                [id],
                cov_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_coverage_reports(&self, project_id: i64) -> Result<Vec<CoverageReport>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {COV_COLS} FROM coverage_reports WHERE project_id = ?1 ORDER BY id DESC LIMIT 50"
            ))?;
            let rows = stmt.query_map([project_id], cov_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_coverage_report(&self, project_id: i64, id: i64) -> Result<CoverageReport> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {COV_COLS} FROM coverage_reports WHERE project_id = ?1 AND id = ?2"
                ),
                params![project_id, id],
                cov_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn set_test_quarantine(&self, input: NewTestQuarantine) -> Result<TestQuarantine> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO test_quarantines (project_id, test_key, suite_name, reason, flake_rate, quarantined, quarantined_by, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
                 ON CONFLICT(project_id, test_key) DO UPDATE SET
                   suite_name = CASE WHEN excluded.suite_name != '' THEN excluded.suite_name ELSE test_quarantines.suite_name END,
                   reason = excluded.reason,
                   flake_rate = excluded.flake_rate,
                   quarantined = excluded.quarantined,
                   quarantined_by = excluded.quarantined_by,
                   updated_at = excluded.updated_at",
                params![
                    input.project_id,
                    input.test_key,
                    input.suite_name,
                    input.reason,
                    input.flake_rate,
                    i64::from(input.quarantined),
                    input.quarantined_by,
                    now
                ],
            )?;
            conn.query_row(
                "SELECT id, project_id, test_key, suite_name, reason, flake_rate, quarantined, quarantined_by, created_at, updated_at
                 FROM test_quarantines WHERE project_id = ?1 AND test_key = ?2",
                params![input.project_id, input.test_key],
                quarantine_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_test_quarantines(&self, project_id: i64) -> Result<Vec<TestQuarantine>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, test_key, suite_name, reason, flake_rate, quarantined, quarantined_by, created_at, updated_at
                 FROM test_quarantines WHERE project_id = ?1 ORDER BY updated_at DESC",
            )?;
            let rows = stmt.query_map([project_id], quarantine_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Computes flakiness across both Phase 26 test executions and CI `test_results`.
    pub async fn project_flakiness_report(
        &self,
        project_id: i64,
    ) -> Result<Vec<FlakyTestReportEntry>> {
        self.call(move |conn| {
            let mut qmap: BTreeMap<String, TestQuarantine> = BTreeMap::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT id, project_id, test_key, suite_name, reason, flake_rate, quarantined, quarantined_by, created_at, updated_at
                     FROM test_quarantines WHERE project_id = ?1",
                )?;
                let rows = stmt.query_map([project_id], quarantine_row)?;
                for q in rows.flatten() {
                    qmap.insert(q.test_key.clone(), q);
                }
            }

            // Collect ordered outcomes (key, source, status)
            let mut histories: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT e.case_name, e.status FROM test_case_executions e
                     WHERE e.project_id = ?1 AND e.status != 'skipped'
                     ORDER BY e.id ASC",
                )?;
                let rows = stmt.query_map([project_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?;
                for row in rows.flatten() {
                    histories
                        .entry((row.0, "suite".into()))
                        .or_default()
                        .push(row.1);
                }
            }
            {
                let mut stmt = conn.prepare(
                    "SELECT CASE WHEN t.classname != '' THEN t.classname || '::' || t.name ELSE t.name END, t.status
                     FROM test_results t
                     JOIN repos rp ON rp.id = t.repo_id
                     WHERE rp.project_id = ?1 AND t.status != 'skipped'
                     ORDER BY t.id ASC",
                )?;
                let rows = stmt.query_map([project_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?;
                for row in rows.flatten() {
                    histories
                        .entry((row.0, "ci".into()))
                        .or_default()
                        .push(row.1);
                }
            }

            let mut out = Vec::new();
            for ((key, source), statuses) in histories {
                let total = statuses.len() as i64;
                if total == 0 {
                    continue;
                }
                let passes = statuses.iter().filter(|s| s.as_str() == "passed").count() as i64;
                let failures = total - passes;
                let mut flips = 0i64;
                for w in statuses.windows(2) {
                    let p0 = w[0] == "passed";
                    let p1 = w[1] == "passed";
                    if p0 != p1 {
                        flips += 1;
                    }
                }
                let flake_rate = if total > 1 {
                    ((flips as f64 / (total - 1) as f64) * 10000.0).round() / 100.0
                } else {
                    0.0
                };
                let last_status = statuses.last().cloned().unwrap_or_default();
                let q = qmap.get(&key);
                if flips > 0 || failures > 0 || q.is_some_and(|x| x.quarantined) {
                    out.push(FlakyTestReportEntry {
                        test_key: key,
                        source,
                        total_runs: total,
                        passes,
                        failures,
                        flip_count: flips,
                        flake_rate,
                        last_status,
                        quarantined: q.is_some_and(|x| x.quarantined),
                        quarantine_reason: q.map(|x| x.reason.clone()).unwrap_or_default(),
                    });
                }
            }
            out.sort_by(|a, b| {
                b.flip_count
                    .cmp(&a.flip_count)
                    .then_with(|| b.failures.cmp(&a.failures))
                    .then_with(|| a.test_key.cmp(&b.test_key))
            });
            Ok(out)
        })
        .await
    }

    pub async fn testing_dashboard_summary(
        &self,
        project_id: i64,
    ) -> Result<TestingDashboardSummary> {
        let flakiness = self.project_flakiness_report(project_id).await?;
        let flaky_tests_count = flakiness.iter().filter(|f| f.flip_count > 0).count() as i64;
        self.call(move |conn| {
            let now = now_millis();
            let active_environments: i64 = conn.query_row(
                "SELECT COUNT(*) FROM test_environments WHERE project_id = ?1 AND status = 'ready' AND expires_at >= ?2",
                params![project_id, now],
                |r| r.get(0),
            )?;
            let total_suites: i64 = conn.query_row(
                "SELECT COUNT(*) FROM test_suites WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            let total_runs: i64 = conn.query_row(
                "SELECT COUNT(*) FROM test_suite_runs WHERE project_id = ?1",
                [project_id],
                |r| r.get(0),
            )?;
            let passed_runs: i64 = conn.query_row(
                "SELECT COUNT(*) FROM test_suite_runs WHERE project_id = ?1 AND status = 'passed'",
                [project_id],
                |r| r.get(0),
            )?;
            let pass_rate_pct = if total_runs > 0 {
                ((passed_runs as f64 / total_runs as f64) * 10000.0).round() / 100.0
            } else {
                100.0
            };
            let latest_cov: Option<(f64, i64)> = conn
                .query_row(
                    "SELECT line_pct, gate_passed FROM coverage_reports WHERE project_id = ?1 ORDER BY id DESC LIMIT 1",
                    [project_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let open_failure_clusters: i64 = conn.query_row(
                "SELECT COUNT(*) FROM test_failure_clusters WHERE project_id = ?1 AND status IN ('open', 'investigating')",
                [project_id],
                |r| r.get(0),
            )?;
            let quarantined_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM test_quarantines WHERE project_id = ?1 AND quarantined = 1",
                [project_id],
                |r| r.get(0),
            )?;
            Ok(TestingDashboardSummary {
                active_environments,
                total_suites,
                total_runs,
                pass_rate_pct,
                latest_line_coverage_pct: latest_cov.map(|c| c.0),
                latest_coverage_gate_passed: latest_cov.map(|c| c.1 != 0),
                open_failure_clusters,
                flaky_tests_count,
                quarantined_count,
            })
        })
        .await
    }
}

//! HTTP handlers for Phase 26: testing and quality (test environments, API/UI/Browser/E2E
//! test suites & live execution, coverage ingestion & gating, flakiness & quarantine, failure
//! analysis & triage).

use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::{ApiResult, load_project};
use super::{ApiError, AppState, CurrentUser, JsonBody};
use crate::access::Perm;
use crate::gitrepo::resolve_url;
use crate::store::{
    CoverageReport, FlakyTestReportEntry, NewCoverageReport, NewFailureClusterObs, NewTestCaseExec,
    NewTestEnvironment, NewTestQuarantine, NewTestSuite, NewTestSuiteRun, TestEnvironment,
    TestFailureCluster, TestQuarantine, TestSuite, TestSuiteRun, now_millis,
};
use crate::testing::{
    classify_failure, evaluate_browser_html, normalize_failure_signature, parse_coverage_report,
    validate_api_assertions,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateEnvInput {
    pub name: String,
    #[serde(default = "default_env_kind")]
    pub kind: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default)]
    pub commit_sha: String,
    #[serde(default = "default_obj")]
    pub env_vars: Value,
    #[serde(default = "default_ttl")]
    pub ttl_minutes: i64,
}

fn default_env_kind() -> String {
    "ephemeral_preview".into()
}
fn default_branch() -> String {
    "main".into()
}
fn default_obj() -> Value {
    json!({})
}
fn default_ttl() -> i64 {
    120
}
fn default_true() -> bool {
    true
}
fn default_timeout() -> i64 {
    15_000
}
fn default_browser() -> String {
    "chromium".into()
}
fn default_viewport() -> String {
    "1280x720".into()
}

pub async fn list_environments(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<TestEnvironment>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_test_environments(project.id).await?))
}

pub async fn create_environment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateEnvInput>,
) -> ApiResult<(StatusCode, Json<TestEnvironment>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let name = input.name.trim();
    if name.is_empty() || name.len() > 80 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "environment name must be 1..80 characters",
        ));
    }
    let kind = input.kind.trim().to_ascii_lowercase();
    if !matches!(
        kind.as_str(),
        "ephemeral_preview" | "container_compose" | "k8s_namespace" | "mock_sandbox"
    ) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "kind must be ephemeral_preview, container_compose, k8s_namespace or mock_sandbox",
        ));
    }
    let env = state
        .store
        .create_test_environment(NewTestEnvironment {
            project_id: project.id,
            name: name.to_string(),
            kind,
            base_url: input.base_url.trim().to_string(),
            branch: input.branch.trim().to_string(),
            commit_sha: input.commit_sha.trim().to_string(),
            env_vars: input.env_vars,
            ttl_minutes: input.ttl_minutes,
            created_by: user.0.as_ref().map(|u| u.id),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(env)))
}

pub async fn teardown_environment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<TestEnvironment>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    Ok(Json(
        state
            .store
            .teardown_test_environment(project.id, id)
            .await?,
    ))
}

pub async fn delete_environment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    state.store.delete_test_environment(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSuiteInput {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub repo_id: Option<i64>,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_obj")]
    pub config: Value,
    #[serde(default)]
    pub schedule_cron: String,
    #[serde(default = "default_timeout")]
    pub timeout_ms: i64,
    #[serde(default)]
    pub retries: i64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

pub async fn list_suites(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<TestSuite>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_test_suites(project.id).await?))
}

pub async fn create_suite(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateSuiteInput>,
) -> ApiResult<(StatusCode, Json<TestSuite>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let name = input.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "suite name must be 1..100 characters",
        ));
    }
    let kind = input.kind.trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "api" | "ui" | "browser" | "e2e") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "kind must be api, ui, browser or e2e",
        ));
    }
    if let Some(rid) = input.repo_id {
        let r = state.store.repo(rid).await?;
        if r.project_id != project.id {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "repository does not belong to this project",
            ));
        }
    }
    let suite = state
        .store
        .create_test_suite(NewTestSuite {
            project_id: project.id,
            repo_id: input.repo_id,
            name: name.to_string(),
            kind,
            description: input.description,
            config: input.config,
            schedule_cron: input.schedule_cron,
            timeout_ms: input.timeout_ms,
            retries: input.retries,
            enabled: input.enabled,
            created_by: user.0.as_ref().map(|u| u.id),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(suite)))
}

pub async fn get_suite(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<TestSuite>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.get_test_suite(project.id, id).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateSuiteInput {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub config: Option<Value>,
    #[serde(default)]
    pub retries: Option<i64>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

pub async fn update_suite(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<UpdateSuiteInput>,
) -> ApiResult<Json<TestSuite>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    Ok(Json(
        state
            .store
            .update_test_suite(
                project.id,
                id,
                input.description,
                input.config,
                input.retries,
                input.enabled,
            )
            .await?,
    ))
}

pub async fn delete_suite(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    state.store.delete_test_suite(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunSuiteInput {
    #[serde(default)]
    pub test_env_id: Option<i64>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default)]
    pub commit_sha: String,
    #[serde(default = "default_browser")]
    pub browser: String,
    #[serde(default = "default_viewport")]
    pub viewport: String,
    #[serde(default = "default_true")]
    pub skip_quarantined: bool,
    #[serde(default)]
    pub simulate_outcomes: Option<Vec<SimulatedCaseOutcome>>,
}

#[derive(Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SimulatedCaseOutcome {
    pub name: String,
    pub status: String,
    #[serde(default)]
    pub message: String,
}

async fn fetch_safe_http(
    state: &AppState,
    url: &str,
    method: &str,
    headers_val: Option<&Value>,
    body_val: Option<&Value>,
    timeout_ms: i64,
) -> Result<(u16, Vec<(String, String)>, String, i64), String> {
    let resolved = resolve_url(url, state.config.remotes_allow_private).await?;
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(timeout_ms.clamp(250, 60_000) as u64))
        .user_agent("Bytewharf-Testing/1");
    if let Some((host, addrs)) = &resolved {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    let client = builder.build().map_err(|e| format!("http client: {e}"))?;
    let req_method = reqwest::Method::from_bytes(method.to_ascii_uppercase().as_bytes())
        .map_err(|e| format!("invalid HTTP method: {e}"))?;
    let mut req = client.request(req_method, url);
    if let Some(hobj) = headers_val.and_then(|v| v.as_object()) {
        for (k, v) in hobj {
            if let Some(vs) = v.as_str() {
                req = req.header(k.as_str(), vs);
            }
        }
    }
    if let Some(body) = body_val
        && !body.is_null()
    {
        req = req.json(body);
    }
    let t0 = Instant::now();
    let resp = req
        .send()
        .await
        .map_err(|e| format!("connection error: {e}"))?;
    let elapsed = t0.elapsed().as_millis() as i64;
    let status = resp.status().as_u16();
    let hdrs = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect::<Vec<_>>();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("failed reading response body: {e}"))?;
    Ok((status, hdrs, text, elapsed))
}

fn resolve_target_url(base_url: &str, step: &Value) -> Option<String> {
    if let Some(u) = step.get("url").and_then(|v| v.as_str())
        && !u.trim().is_empty()
    {
        return Some(u.trim().to_string());
    }
    if let Some(p) = step.get("path").and_then(|v| v.as_str())
        && !base_url.trim().is_empty()
    {
        let base = base_url.trim_end_matches('/');
        let path = if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        };
        return Some(format!("{base}{path}"));
    }
    None
}

async fn execute_single_step(
    state: &AppState,
    default_kind: &str,
    base_url: &str,
    step: &Value,
    timeout_ms: i64,
    browser: &str,
    viewport: &str,
) -> (Result<Value, String>, i64) {
    let step_kind = step
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or(default_kind);

    if step_kind == "api" {
        if let Some(mock) = step.get("mockResponse") {
            let status = mock.get("status").and_then(|v| v.as_u64()).unwrap_or(200) as u16;
            let body = mock
                .get("body")
                .map(|b| {
                    if let Some(s) = b.as_str() {
                        s.to_string()
                    } else {
                        b.to_string()
                    }
                })
                .unwrap_or_default();
            let res = validate_api_assertions(status, 1, &[], &body, step);
            return (res, 1);
        }
        let Some(url) = resolve_target_url(base_url, step) else {
            return (Err("API step missing url or baseUrl+path".into()), 0);
        };
        let method = step.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
        match fetch_safe_http(
            state,
            &url,
            method,
            step.get("headers"),
            step.get("body"),
            timeout_ms,
        )
        .await
        {
            Ok((status, hdrs, body, elapsed)) => (
                validate_api_assertions(status, elapsed, &hdrs, &body, step),
                elapsed,
            ),
            Err(e) => (Err(e), 0),
        }
    } else {
        // Browser / UI step
        let t0 = Instant::now();
        let html_result = if let Some(inline_html) = step.get("html").and_then(|v| v.as_str()) {
            Ok((inline_html.to_string(), 0i64))
        } else if let Some(url) = resolve_target_url(base_url, step) {
            fetch_safe_http(state, &url, "GET", step.get("headers"), None, timeout_ms)
                .await
                .and_then(|(status, _, body, elapsed)| {
                    if status >= 400 {
                        Err(format!("browser navigation got HTTP {status} from {url}"))
                    } else {
                        Ok((body, elapsed))
                    }
                })
        } else {
            Err("browser/UI step requires html or url/path with baseUrl".into())
        };
        match html_result {
            Ok((html, fetch_ms)) => {
                let res = evaluate_browser_html(&html, step).map(|mut details| {
                    if let Some(obj) = details.as_object_mut() {
                        obj.insert("browser".into(), json!(browser));
                        obj.insert("viewport".into(), json!(viewport));
                    }
                    details
                });
                let total_ms = fetch_ms.max(t0.elapsed().as_millis() as i64);
                (res, total_ms)
            }
            Err(e) => (Err(e), t0.elapsed().as_millis() as i64),
        }
    }
}

pub async fn run_suite(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<RunSuiteInput>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let suite = state.store.get_test_suite(project.id, id).await?;
    if !suite.enabled {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "test suite is disabled",
        ));
    }

    let mut base_url = input.base_url.clone().unwrap_or_default();
    if let Some(env_id) = input.test_env_id {
        let env = state.store.get_test_environment(project.id, env_id).await?;
        if env.status == "torn_down" {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "target test environment has already been torn down",
            ));
        }
        if base_url.is_empty() {
            base_url = env.base_url.clone();
        }
    } else if let Some(cfg_url) = suite.config.get("baseUrl").and_then(|v| v.as_str())
        && base_url.is_empty()
    {
        base_url = cfg_url.to_string();
    }

    let quarantines = state.store.list_test_quarantines(project.id).await?;
    let cases_cfg: Vec<Value> =
        if let Some(arr) = suite.config.get("cases").and_then(|v| v.as_array()) {
            arr.clone()
        } else if let Some(steps) = suite.config.get("steps").and_then(|v| v.as_array()) {
            vec![json!({
                "name": suite.name,
                "kind": suite.kind,
                "steps": steps,
            })]
        } else {
            vec![json!({
                "name": suite.name,
                "kind": suite.kind,
                "steps": [suite.config],
            })]
        };

    let started_at = now_millis();
    let max_attempts = (suite.retries + 1).clamp(1, 5);
    let mut execs: Vec<NewTestCaseExec> = Vec::new();
    let mut trace_events: Vec<Value> = Vec::new();
    let mut passed_cases = 0i64;
    let mut failed_cases = 0i64;
    let mut skipped_cases = 0i64;

    for (idx, case_val) in cases_cfg.iter().enumerate() {
        let case_name = case_val
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("{}#{}", suite.name, idx + 1));
        let case_kind = case_val
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or(&suite.kind)
            .to_string();

        let is_quarantined = quarantines
            .iter()
            .any(|q| q.quarantined && q.test_key == case_name);
        if is_quarantined && input.skip_quarantined {
            skipped_cases += 1;
            execs.push(NewTestCaseExec {
                case_name: case_name.clone(),
                kind: case_kind,
                status: "skipped".into(),
                attempt: 1,
                duration_ms: 0,
                error_message: "quarantined flaky test skipped".into(),
                failure_signature: String::new(),
                failure_category: String::new(),
                details: json!({ "quarantined": true }),
            });
            continue;
        }

        // Optional simulated outcome (for deterministic chaos/flakiness verification)
        if let Some(sim) = input
            .simulate_outcomes
            .as_ref()
            .and_then(|list| list.iter().find(|s| s.name == case_name))
        {
            let st = sim.status.to_ascii_lowercase();
            let err_msg = if st == "passed" {
                String::new()
            } else {
                sim.message.clone()
            };
            let (sig, cat, hint) = if st == "passed" {
                (String::new(), String::new(), "")
            } else {
                let (c, h) = classify_failure(&err_msg, Some(&case_kind));
                (
                    normalize_failure_signature(&case_name, &err_msg),
                    c.to_string(),
                    h,
                )
            };
            if st == "passed" {
                passed_cases += 1;
            } else {
                failed_cases += 1;
                let _ = state
                    .store
                    .upsert_failure_cluster(NewFailureClusterObs {
                        project_id: project.id,
                        signature: sig.clone(),
                        category: cat.clone(),
                        sample_message: err_msg.clone(),
                        test_name: case_name.clone(),
                        suite_kind: case_kind.clone(),
                        commit_sha: input.commit_sha.clone(),
                        remediation_hint: hint.to_string(),
                    })
                    .await;
            }
            execs.push(NewTestCaseExec {
                case_name: case_name.clone(),
                kind: case_kind,
                status: st,
                attempt: 1,
                duration_ms: 5,
                error_message: err_msg,
                failure_signature: sig,
                failure_category: cat,
                details: json!({ "simulated": true }),
            });
            continue;
        }

        let steps: Vec<Value> = if let Some(s) = case_val.get("steps").and_then(|v| v.as_array()) {
            s.clone()
        } else {
            vec![case_val.clone()]
        };

        let mut final_passed = false;
        for attempt in 1..=max_attempts {
            let mut case_err: Option<String> = None;
            let mut case_ms = 0i64;
            let mut step_logs = Vec::new();
            for (sidx, step) in steps.iter().enumerate() {
                let step_label = step
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("step-{}", sidx + 1));
                let (res, ms) = execute_single_step(
                    &state,
                    &case_kind,
                    &base_url,
                    step,
                    suite.timeout_ms,
                    &input.browser,
                    &input.viewport,
                )
                .await;
                case_ms += ms;
                match res {
                    Ok(info) => {
                        let ev = json!({
                            "case": case_name,
                            "step": step_label,
                            "attempt": attempt,
                            "status": "passed",
                            "durationMs": ms,
                            "info": info,
                        });
                        step_logs.push(ev.clone());
                        trace_events.push(ev);
                    }
                    Err(err) => {
                        let ev = json!({
                            "case": case_name,
                            "step": step_label,
                            "attempt": attempt,
                            "status": "failed",
                            "durationMs": ms,
                            "error": err,
                        });
                        step_logs.push(ev.clone());
                        trace_events.push(ev);
                        case_err = Some(err);
                        break;
                    }
                }
            }
            if let Some(err_msg) = case_err {
                let sig = normalize_failure_signature(&case_name, &err_msg);
                let (cat, hint) = classify_failure(&err_msg, Some(&case_kind));
                execs.push(NewTestCaseExec {
                    case_name: case_name.clone(),
                    kind: case_kind.clone(),
                    status: "failed".into(),
                    attempt,
                    duration_ms: case_ms,
                    error_message: err_msg.clone(),
                    failure_signature: sig.clone(),
                    failure_category: cat.to_string(),
                    details: json!({ "steps": step_logs }),
                });
                if attempt == max_attempts {
                    failed_cases += 1;
                    let _ = state
                        .store
                        .upsert_failure_cluster(NewFailureClusterObs {
                            project_id: project.id,
                            signature: sig,
                            category: cat.to_string(),
                            sample_message: err_msg,
                            test_name: case_name.clone(),
                            suite_kind: case_kind.clone(),
                            commit_sha: input.commit_sha.clone(),
                            remediation_hint: hint.to_string(),
                        })
                        .await;
                }
            } else {
                execs.push(NewTestCaseExec {
                    case_name: case_name.clone(),
                    kind: case_kind.clone(),
                    status: "passed".into(),
                    attempt,
                    duration_ms: case_ms,
                    error_message: String::new(),
                    failure_signature: String::new(),
                    failure_category: String::new(),
                    details: json!({ "steps": step_logs }),
                });
                final_passed = true;
                break;
            }
        }
        if final_passed {
            passed_cases += 1;
        }
    }

    let finished_at = now_millis();
    let total_cases = passed_cases + failed_cases + skipped_cases;
    let status = if failed_cases > 0 { "failed" } else { "passed" };
    let duration_ms = (finished_at - started_at).max(0);
    let (run, recorded_cases) = state
        .store
        .record_test_suite_run(
            NewTestSuiteRun {
                project_id: project.id,
                suite_id: suite.id,
                test_env_id: input.test_env_id,
                trigger_kind: "manual".into(),
                commit_sha: input.commit_sha,
                branch: input.branch,
                browser: input.browser,
                viewport: input.viewport,
                status: status.into(),
                total_cases,
                passed_cases,
                failed_cases,
                skipped_cases,
                duration_ms,
                summary: json!({
                    "suiteName": suite.name,
                    "kind": suite.kind,
                    "baseUrl": base_url,
                }),
                trace: Value::Array(trace_events),
                triggered_by: user.0.as_ref().map(|u| u.id),
                started_at,
                finished_at,
            },
            execs,
        )
        .await?;

    Ok(Json(json!({ "run": run, "cases": recorded_cases })))
}

pub async fn list_runs(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<TestSuiteRun>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_test_suite_runs(project.id).await?))
}

pub async fn get_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let (run, cases) = state.store.get_test_suite_run(project.id, id).await?;
    Ok(Json(json!({ "run": run, "cases": cases })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngestCoverageInput {
    #[serde(default = "default_lcov")]
    pub format: String,
    pub payload: String,
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default)]
    pub commit_sha: String,
    #[serde(default)]
    pub repo_id: Option<i64>,
    #[serde(default)]
    pub run_id: Option<i64>,
    #[serde(default)]
    pub min_threshold_pct: f64,
}

fn default_lcov() -> String {
    "lcov".into()
}

pub async fn list_coverage(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<CoverageReport>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_coverage_reports(project.id).await?))
}

pub async fn ingest_coverage(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<IngestCoverageInput>,
) -> ApiResult<(StatusCode, Json<CoverageReport>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    if let Some(rid) = input.repo_id {
        let r = state.store.repo(rid).await?;
        if r.project_id != project.id {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "repository does not belong to this project",
            ));
        }
    }
    let parsed = parse_coverage_report(&input.format, &input.payload)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let threshold = input.min_threshold_pct.clamp(0.0, 100.0);
    let gate_passed = parsed.line_pct >= threshold;
    let files_val = serde_json::to_value(&parsed.files).unwrap_or_else(|_| json!([]));
    let report = state
        .store
        .create_coverage_report(NewCoverageReport {
            project_id: project.id,
            repo_id: input.repo_id,
            run_id: input.run_id,
            branch: input.branch,
            commit_sha: input.commit_sha,
            format: parsed.format,
            lines_total: parsed.lines_total,
            lines_covered: parsed.lines_covered,
            branches_total: parsed.branches_total,
            branches_covered: parsed.branches_covered,
            functions_total: parsed.functions_total,
            functions_covered: parsed.functions_covered,
            line_pct: parsed.line_pct,
            branch_pct: parsed.branch_pct,
            function_pct: parsed.function_pct,
            min_threshold_pct: threshold,
            gate_passed,
            files: files_val,
            created_by: user.0.as_ref().map(|u| u.id),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(report)))
}

pub async fn get_coverage(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<CoverageReport>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.get_coverage_report(project.id, id).await?))
}

pub async fn list_flakiness(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<FlakyTestReportEntry>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state.store.project_flakiness_report(project.id).await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuarantineInput {
    pub test_key: String,
    #[serde(default)]
    pub suite_name: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub flake_rate: f64,
    #[serde(default = "default_true")]
    pub quarantined: bool,
}

pub async fn set_quarantine(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<QuarantineInput>,
) -> ApiResult<Json<TestQuarantine>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    if input.test_key.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "testKey is required",
        ));
    }
    Ok(Json(
        state
            .store
            .set_test_quarantine(NewTestQuarantine {
                project_id: project.id,
                test_key: input.test_key.trim().to_string(),
                suite_name: input.suite_name,
                reason: input.reason,
                flake_rate: input.flake_rate,
                quarantined: input.quarantined,
                quarantined_by: user.0.as_ref().map(|u| u.id),
            })
            .await?,
    ))
}

pub async fn list_quarantines(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<TestQuarantine>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_test_quarantines(project.id).await?))
}

pub async fn list_failures(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<TestFailureCluster>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_failure_clusters(project.id).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TriageFailureInput {
    pub status: String,
    #[serde(default)]
    pub issue_ref: Option<String>,
}

pub async fn update_failure(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<TriageFailureInput>,
) -> ApiResult<Json<TestFailureCluster>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let status = input.status.trim().to_ascii_lowercase();
    if !matches!(
        status.as_str(),
        "open" | "investigating" | "known_issue" | "resolved"
    ) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "status must be open, investigating, known_issue or resolved",
        ));
    }
    Ok(Json(
        state
            .store
            .update_failure_cluster(project.id, id, status, input.issue_ref)
            .await?,
    ))
}

pub async fn testing_dashboard(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let summary = state.store.testing_dashboard_summary(project.id).await?;
    Ok(Json(
        serde_json::to_value(summary).map_err(ApiError::internal)?,
    ))
}

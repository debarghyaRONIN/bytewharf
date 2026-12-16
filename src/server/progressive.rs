//! HTTP handlers for Phase 17 Progressive Delivery: rollout strategies (canary, blue-green,
//! rolling), step-wise traffic/batch progression, HTTP & Kubernetes workload health verification,
//! continuous verification metrics, and automated rollback.

use std::collections::BTreeMap;
use std::time::Instant;

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::api::{ApiResult, char_len, load_project, require_user};
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_slug};
use crate::access::Perm;
use crate::connectors::pinned_client;
use crate::store::{
    DeploymentVerification, HealthCheckSpec, MetricRuleSpec, NewDeployment, NewRollout,
    NewRolloutStrategy, NewVerification, Rollout, RolloutStep, RolloutStrategy,
};

fn valid_kind(k: &str) -> bool {
    matches!(k, "canary" | "blue_green" | "rolling")
}

fn default_steps(kind: &str) -> Vec<RolloutStep> {
    match kind {
        "canary" => vec![
            RolloutStep {
                weight: 10,
                label: "canary-10".into(),
                pause_approval: false,
            },
            RolloutStep {
                weight: 25,
                label: "canary-25".into(),
                pause_approval: false,
            },
            RolloutStep {
                weight: 50,
                label: "canary-50".into(),
                pause_approval: false,
            },
            RolloutStep {
                weight: 100,
                label: "promote".into(),
                pause_approval: false,
            },
        ],
        "blue_green" => vec![
            RolloutStep {
                weight: 0,
                label: "preview".into(),
                pause_approval: false,
            },
            RolloutStep {
                weight: 100,
                label: "swap".into(),
                pause_approval: false,
            },
        ],
        _ => vec![
            RolloutStep {
                weight: 33,
                label: "batch-1".into(),
                pause_approval: false,
            },
            RolloutStep {
                weight: 66,
                label: "batch-2".into(),
                pause_approval: false,
            },
            RolloutStep {
                weight: 100,
                label: "batch-3".into(),
                pause_approval: false,
            },
        ],
    }
}

fn validate_steps(steps: &[RolloutStep]) -> ApiResult<()> {
    if steps.is_empty() || steps.len() > 20 {
        return Err(ApiError::bad_request("steps must have 1-20 entries"));
    }
    for s in steps {
        if s.weight > 100 {
            return Err(ApiError::bad_request("step weight must be 0-100"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Strategies

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StrategyInput {
    pub slug: Option<String>,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub steps: Vec<RolloutStep>,
    #[serde(default)]
    pub health_checks: Vec<HealthCheckSpec>,
    #[serde(default)]
    pub metrics_rules: Vec<MetricRuleSpec>,
    #[serde(default = "yes")]
    pub auto_rollback: bool,
}

fn yes() -> bool {
    true
}

pub async fn list_strategies(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<RolloutStrategy>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(state.store.list_rollout_strategies(project.id).await?))
}

pub async fn create_strategy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<StrategyInput>,
) -> ApiResult<(StatusCode, Json<RolloutStrategy>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    if !valid_kind(&input.kind) {
        return Err(ApiError::bad_request(
            "kind must be canary, blue_green, or rolling",
        ));
    }
    let name = input.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    let slug = input
        .slug
        .unwrap_or_else(|| name.to_ascii_lowercase().replace(' ', "-"));
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request("invalid strategy slug"));
    }
    let steps = if input.steps.is_empty() {
        default_steps(&input.kind)
    } else {
        input.steps
    };
    validate_steps(&steps)?;
    let s = state
        .store
        .create_rollout_strategy(NewRolloutStrategy {
            project_id: project.id,
            slug,
            name,
            kind: input.kind,
            description: input.description.trim().to_string(),
            steps,
            health_checks: input.health_checks,
            metrics_rules: input.metrics_rules,
            auto_rollback: input.auto_rollback,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(s)))
}

pub async fn delete_strategy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    state.store.delete_rollout_strategy(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Rollouts & verification

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RolloutDetail {
    #[serde(flatten)]
    pub rollout: Rollout,
    pub verifications: Vec<DeploymentVerification>,
}

async fn rollout_detail(state: &AppState, r: Rollout) -> ApiResult<RolloutDetail> {
    let verifications = state.store.rollout_verifications(r.id).await?;
    Ok(RolloutDetail {
        rollout: r,
        verifications,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateRolloutInput {
    pub environment: String,
    #[serde(default)]
    pub strategy_id: Option<i64>,
    #[serde(default)]
    pub strategy_kind: Option<String>,
    #[serde(default)]
    pub target_id: Option<i64>,
    #[serde(default = "main_ref")]
    pub release_ref: String,
    #[serde(default)]
    pub steps: Vec<RolloutStep>,
    #[serde(default)]
    pub health_checks: Vec<HealthCheckSpec>,
    #[serde(default)]
    pub metrics_rules: Vec<MetricRuleSpec>,
    #[serde(default)]
    pub auto_rollback: Option<bool>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub verify_immediately: bool,
}

fn main_ref() -> String {
    "main".into()
}

pub async fn list_rollouts(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<Rollout>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(state.store.list_rollouts(project.id).await?))
}

pub async fn get_rollout(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<RolloutDetail>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let r = state.store.get_rollout(project.id, id).await?;
    Ok(Json(rollout_detail(&state, r).await?))
}

pub async fn create_rollout(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<CreateRolloutInput>,
) -> ApiResult<(StatusCode, Json<RolloutDetail>)> {
    let actor = require_user(&user)?.clone();
    let (project, access) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    super::cd::require_direct_deploy_allowed(
        &state,
        project.id,
        &input.environment,
        &actor,
        &access,
    )
    .await?;
    let env = state
        .store
        .get_environment_by_slug(project.id, &input.environment)
        .await
        .map_err(|_| {
            ApiError::bad_request(format!("environment {:?} not found", input.environment))
        })?;
    if let Some(tid) = input.target_id {
        super::targets::load_project_target(&state, project.id, tid, true).await?;
    }
    if let Some(freeze) = super::cd::find_active_freeze(&state, project.id, &env.slug).await? {
        return Err(ApiError::new(
            StatusCode::LOCKED,
            format!("rollout blocked by freeze window {:?}", freeze.name),
        ));
    }

    let strat = match input.strategy_id {
        Some(sid) => Some(state.store.get_rollout_strategy(project.id, sid).await?),
        None => None,
    };
    let kind = input
        .strategy_kind
        .or_else(|| strat.as_ref().map(|s| s.kind.clone()))
        .unwrap_or_else(|| "canary".into());
    if !valid_kind(&kind) {
        return Err(ApiError::bad_request(
            "strategyKind must be canary, blue_green, or rolling",
        ));
    }
    let steps = if !input.steps.is_empty() {
        input.steps
    } else if let Some(s) = &strat {
        s.steps.clone()
    } else {
        default_steps(&kind)
    };
    validate_steps(&steps)?;
    let health_checks = if !input.health_checks.is_empty() {
        input.health_checks
    } else {
        strat
            .as_ref()
            .map(|s| s.health_checks.clone())
            .unwrap_or_default()
    };
    let metrics_rules = if !input.metrics_rules.is_empty() {
        input.metrics_rules
    } else {
        strat
            .as_ref()
            .map(|s| s.metrics_rules.clone())
            .unwrap_or_default()
    };
    let auto_rollback = input
        .auto_rollback
        .unwrap_or_else(|| strat.as_ref().is_none_or(|s| s.auto_rollback));

    let (active_slot, candidate_slot) = if kind == "blue_green" {
        let cur = state.store.last_active_slot(env.id).await?;
        let cand = if cur == "blue" { "green" } else { "blue" };
        (cur, cand.to_string())
    } else {
        (String::new(), String::new())
    };
    let init_weight = i64::from(steps[0].weight);

    let dep = state
        .store
        .create_deployment(NewDeployment {
            project_id: project.id,
            repo_id: None,
            environment_id: env.id,
            template_id: None,
            pipeline_id: None,
            stage_index: 0,
            run_id: None,
            job_id: None,
            release_ref: input.release_ref.clone(),
            commit_sha: String::new(),
            strategy: kind.clone(),
            status: "in_progress".into(),
            summary: input.summary.clone(),
            variables: BTreeMap::new(),
            rolled_back_from_id: None,
            triggered_by: Some(actor.id),
        })
        .await?;

    let mut rollout = state
        .store
        .create_rollout(NewRollout {
            project_id: project.id,
            deployment_id: dep.id,
            environment_id: env.id,
            target_id: input.target_id,
            strategy_id: strat.map(|s| s.id),
            strategy_kind: kind,
            release_ref: input.release_ref,
            status: "running".into(),
            current_step: 0,
            total_steps: steps.len() as i64,
            current_weight: init_weight,
            active_slot,
            candidate_slot,
            steps,
            health_checks,
            metrics_rules,
            auto_rollback,
            summary: input.summary,
        })
        .await?;

    if input.verify_immediately {
        let (next, _) = run_checks_and_maybe_rollback(&state, rollout).await?;
        rollout = next;
    }

    Ok((
        StatusCode::CREATED,
        Json(rollout_detail(&state, rollout).await?),
    ))
}

async fn run_one_health_check(
    state: &AppState,
    rollout: &Rollout,
    hc: &HealthCheckSpec,
) -> NewVerification {
    let allow = state.config.remotes_allow_private;
    let started = Instant::now();
    match hc.kind.as_str() {
        "kubernetes_rollout" => {
            let Some(tid) = rollout.target_id else {
                return NewVerification {
                    rollout_id: rollout.id,
                    step_index: rollout.current_step,
                    check_name: hc.name.clone(),
                    check_kind: "kubernetes_rollout".into(),
                    status: "fail".into(),
                    value: 0.0,
                    threshold: 1.0,
                    unit: "replicas".into(),
                    latency_ms: started.elapsed().as_millis() as i64,
                    details: "kubernetes_rollout check requires rollout.targetId".into(),
                };
            };
            let ns_ok = hc.namespace.is_empty() || crate::targets::valid_kube_name(&hc.namespace);
            let target =
                match super::targets::load_project_target(state, rollout.project_id, tid, true)
                    .await
                    .map_err(|e| e.message().to_string())
                    .and_then(|t| {
                        if ns_ok && crate::targets::valid_kube_name(&hc.workload) {
                            Ok(t)
                        } else {
                            Err("namespace and workload must be Kubernetes names".to_string())
                        }
                    }) {
                    Ok(t) => t,
                    Err(e) => {
                        return NewVerification {
                            rollout_id: rollout.id,
                            step_index: rollout.current_step,
                            check_name: hc.name.clone(),
                            check_kind: "kubernetes_rollout".into(),
                            status: "fail".into(),
                            value: 0.0,
                            threshold: 1.0,
                            unit: "replicas".into(),
                            latency_ms: started.elapsed().as_millis() as i64,
                            details: e.to_string(),
                        };
                    }
                };
            let creds = super::targets::load_target_creds(state, tid)
                .await
                .unwrap_or_default();
            let api_url = target
                .config
                .get("apiUrl")
                .and_then(|v| v.as_str())
                .map(|s| s.trim_end_matches('/'))
                .unwrap_or("");
            let ns = if hc.namespace.is_empty() {
                "default"
            } else {
                hc.namespace.as_str()
            };
            let wl = &hc.workload;
            let url = format!("{api_url}/apis/apps/v1/namespaces/{ns}/deployments/{wl}/status");
            let res = async {
                let client = pinned_client(&url, allow).await.map_err(|e| e.0)?;
                let mut req = client.get(&url);
                if !creds.token.is_empty() {
                    req = req.bearer_auth(&creds.token);
                }
                let resp = req.send().await.map_err(|e| e.to_string())?;
                if !resp.status().is_success() {
                    return Err(format!("HTTP {}", resp.status()));
                }
                resp.json::<Value>().await.map_err(|e| e.to_string())
            }
            .await;
            let latency_ms = started.elapsed().as_millis() as i64;
            match res {
                Ok(body) => {
                    let desired = body
                        .get("spec")
                        .and_then(|s| s.get("replicas"))
                        .and_then(|r| r.as_f64())
                        .unwrap_or(1.0);
                    let ready = body
                        .get("status")
                        .and_then(|s| s.get("readyReplicas"))
                        .and_then(|r| r.as_f64())
                        .unwrap_or(0.0);
                    let ok = ready >= desired;
                    NewVerification {
                        rollout_id: rollout.id,
                        step_index: rollout.current_step,
                        check_name: hc.name.clone(),
                        check_kind: "kubernetes_rollout".into(),
                        status: if ok { "pass" } else { "fail" }.into(),
                        value: ready,
                        threshold: desired,
                        unit: "replicas".into(),
                        latency_ms,
                        details: format!("ready {ready} / desired {desired} ({wl})"),
                    }
                }
                Err(e) => NewVerification {
                    rollout_id: rollout.id,
                    step_index: rollout.current_step,
                    check_name: hc.name.clone(),
                    check_kind: "kubernetes_rollout".into(),
                    status: "fail".into(),
                    value: 0.0,
                    threshold: 1.0,
                    unit: "replicas".into(),
                    latency_ms,
                    details: e,
                },
            }
        }
        _ => {
            let res = async {
                let client = pinned_client(&hc.url, allow).await.map_err(|e| e.0)?;
                client.get(&hc.url).send().await.map_err(|e| e.to_string())
            }
            .await;
            let latency_ms = started.elapsed().as_millis() as i64;
            match res {
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    let status_ok = code == hc.expected_status;
                    let lat_ok = hc.max_latency_ms == 0 || latency_ms <= hc.max_latency_ms as i64;
                    let ok = status_ok && lat_ok;
                    NewVerification {
                        rollout_id: rollout.id,
                        step_index: rollout.current_step,
                        check_name: hc.name.clone(),
                        check_kind: "http_health".into(),
                        status: if ok { "pass" } else { "fail" }.into(),
                        value: f64::from(code),
                        threshold: f64::from(hc.expected_status),
                        unit: "http_status".into(),
                        latency_ms,
                        details: format!("HTTP {code} in {latency_ms}ms"),
                    }
                }
                Err(e) => NewVerification {
                    rollout_id: rollout.id,
                    step_index: rollout.current_step,
                    check_name: hc.name.clone(),
                    check_kind: "http_health".into(),
                    status: "fail".into(),
                    value: 0.0,
                    threshold: f64::from(hc.expected_status),
                    unit: "http_status".into(),
                    latency_ms,
                    details: e,
                },
            }
        }
    }
}

async fn run_one_metric_rule(
    state: &AppState,
    rollout: &Rollout,
    mr: &MetricRuleSpec,
) -> NewVerification {
    let allow = state.config.remotes_allow_private;
    let started = Instant::now();
    let res = async {
        let client = pinned_client(&mr.url, allow).await.map_err(|e| e.0)?;
        let resp = client
            .get(&mr.url)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        resp.json::<Value>().await.map_err(|e| e.to_string())
    }
    .await;
    let latency_ms = started.elapsed().as_millis() as i64;
    let threshold = mr.max_threshold.or(mr.min_threshold).unwrap_or(0.0);
    match res {
        Ok(json) => {
            let val = json.get(&mr.json_key).and_then(|v| v.as_f64());
            match val {
                Some(v) => {
                    let max_ok = mr.max_threshold.is_none_or(|m| v <= m);
                    let min_ok = mr.min_threshold.is_none_or(|m| v >= m);
                    let ok = max_ok && min_ok;
                    NewVerification {
                        rollout_id: rollout.id,
                        step_index: rollout.current_step,
                        check_name: mr.name.clone(),
                        check_kind: "verification_metric".into(),
                        status: if ok { "pass" } else { "fail" }.into(),
                        value: v,
                        threshold,
                        unit: mr.unit.clone(),
                        latency_ms,
                        details: format!("{}={v} (limit {threshold})", mr.json_key),
                    }
                }
                None => NewVerification {
                    rollout_id: rollout.id,
                    step_index: rollout.current_step,
                    check_name: mr.name.clone(),
                    check_kind: "verification_metric".into(),
                    status: "fail".into(),
                    value: 0.0,
                    threshold,
                    unit: mr.unit.clone(),
                    latency_ms,
                    details: format!("metric key {:?} missing or non-numeric", mr.json_key),
                },
            }
        }
        Err(e) => NewVerification {
            rollout_id: rollout.id,
            step_index: rollout.current_step,
            check_name: mr.name.clone(),
            check_kind: "verification_metric".into(),
            status: "fail".into(),
            value: 0.0,
            threshold,
            unit: mr.unit.clone(),
            latency_ms,
            details: e,
        },
    }
}

async fn run_checks_and_maybe_rollback(
    state: &AppState,
    mut rollout: Rollout,
) -> ApiResult<(Rollout, bool)> {
    let mut all_passed = true;
    let mut failure_reason = String::new();
    for hc in &rollout.health_checks {
        let v = run_one_health_check(state, &rollout, hc).await;
        if v.status == "fail" && all_passed {
            all_passed = false;
            failure_reason = format!("{} failed: {}", v.check_name, v.details);
        }
        state.store.record_verification(v).await?;
    }
    for mr in &rollout.metrics_rules {
        let v = run_one_metric_rule(state, &rollout, mr).await;
        if v.status == "fail" && all_passed {
            all_passed = false;
            failure_reason = format!("{} failed: {}", v.check_name, v.details);
        }
        state.store.record_verification(v).await?;
    }

    if !all_passed {
        if rollout.auto_rollback {
            let reason = format!("Automated rollback: {failure_reason}");
            rollout = state
                .store
                .update_rollout_state(
                    rollout.id,
                    "rolled_back",
                    rollout.current_step,
                    0,
                    &rollout.active_slot,
                    reason.clone(),
                )
                .await?;
            let dep = state
                .store
                .update_deployment_status(rollout.deployment_id, "rolled_back", Some(reason))
                .await?;
            super::events::emit_deployment(state, &dep, "auto_rolled_back");
        } else {
            rollout = state
                .store
                .update_rollout_state(
                    rollout.id,
                    "failed",
                    rollout.current_step,
                    rollout.current_weight,
                    &rollout.active_slot,
                    failure_reason.clone(),
                )
                .await?;
            let dep = state
                .store
                .update_deployment_status(rollout.deployment_id, "failed", Some(failure_reason))
                .await?;
            super::events::emit_deployment(state, &dep, "failed");
        }
    }
    Ok((rollout, all_passed))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyRolloutResponse {
    pub all_passed: bool,
    #[serde(flatten)]
    pub detail: RolloutDetail,
}

pub async fn verify_rollout(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<VerifyRolloutResponse>> {
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let rollout = state.store.get_rollout(project.id, id).await?;
    if !matches!(rollout.status.as_str(), "running" | "verifying" | "paused") {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "rollout has already finished",
        ));
    }
    let (updated, all_passed) = run_checks_and_maybe_rollback(&state, rollout).await?;
    Ok(Json(VerifyRolloutResponse {
        all_passed,
        detail: rollout_detail(&state, updated).await?,
    }))
}

pub async fn advance_rollout(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<RolloutDetail>> {
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let rollout = state.store.get_rollout(project.id, id).await?;
    if !matches!(rollout.status.as_str(), "running" | "verifying" | "paused") {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "rollout has already finished",
        ));
    }

    let (rollout, ok) = run_checks_and_maybe_rollback(&state, rollout).await?;
    if !ok {
        return Ok(Json(rollout_detail(&state, rollout).await?));
    }

    let next_step = rollout.current_step + 1;
    let updated = if next_step >= rollout.total_steps {
        let final_slot = if rollout.strategy_kind == "blue_green" {
            rollout.candidate_slot.clone()
        } else {
            rollout.active_slot.clone()
        };
        let r = state
            .store
            .update_rollout_state(
                rollout.id,
                "promoted",
                rollout.total_steps - 1,
                100,
                &final_slot,
                "All verification gates passed; promoted to 100%".into(),
            )
            .await?;
        let dep = state
            .store
            .update_deployment_status(
                r.deployment_id,
                "succeeded",
                Some("Progressive rollout promoted cleanly".into()),
            )
            .await?;
        super::events::emit_deployment(&state, &dep, "succeeded");
        r
    } else {
        let idx = usize::try_from(next_step).unwrap_or(0);
        let step = &rollout.steps[idx];
        let is_final =
            next_step == rollout.total_steps - 1 && step.weight == 100 && !step.pause_approval;
        if is_final {
            let final_slot = if rollout.strategy_kind == "blue_green" {
                rollout.candidate_slot.clone()
            } else {
                rollout.active_slot.clone()
            };
            let r = state
                .store
                .update_rollout_state(
                    rollout.id,
                    "promoted",
                    next_step,
                    100,
                    &final_slot,
                    "All steps passed; promoted to 100%".into(),
                )
                .await?;
            let dep = state
                .store
                .update_deployment_status(
                    r.deployment_id,
                    "succeeded",
                    Some("Progressive rollout promoted cleanly".into()),
                )
                .await?;
            super::events::emit_deployment(&state, &dep, "succeeded");
            r
        } else {
            let next_status = if step.pause_approval {
                "paused"
            } else {
                "running"
            };
            state
                .store
                .update_rollout_state(
                    rollout.id,
                    next_status,
                    next_step,
                    i64::from(step.weight),
                    &rollout.active_slot,
                    format!(
                        "Step {}/{}: weight {}%",
                        next_step + 1,
                        rollout.total_steps,
                        step.weight
                    ),
                )
                .await?
        }
    };
    Ok(Json(rollout_detail(&state, updated).await?))
}

pub async fn pause_rollout(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<RolloutDetail>> {
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let r = state.store.get_rollout(project.id, id).await?;
    let updated = state
        .store
        .update_rollout_state(
            r.id,
            "paused",
            r.current_step,
            r.current_weight,
            &r.active_slot,
            "Paused by operator".into(),
        )
        .await?;
    Ok(Json(rollout_detail(&state, updated).await?))
}

pub async fn rollback_rollout(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<RolloutDetail>> {
    let (project, _) = load_project(&state, &user, &project, Perm::PipelinesRun).await?;
    let r = state.store.get_rollout(project.id, id).await?;
    let updated = state
        .store
        .update_rollout_state(
            r.id,
            "rolled_back",
            r.current_step,
            0,
            &r.active_slot,
            "Manual rollout rollback".into(),
        )
        .await?;
    let dep = state
        .store
        .update_deployment_status(
            updated.deployment_id,
            "rolled_back",
            Some("Rollout rolled back".into()),
        )
        .await?;
    super::events::emit_deployment(&state, &dep, "rolled_back");
    Ok(Json(rollout_detail(&state, updated).await?))
}

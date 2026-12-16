//! HTTP handlers for Phase 27: chaos engineering and resilience testing.

use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::{ApiResult, load_project};
use super::{ApiError, AppState, CurrentUser, JsonBody};
use crate::access::Perm;
use crate::chaos::{
    BlastPolicyConfig, build_fault_plan, check_blast_radius, compute_resilience_score,
    evaluate_steady_state_metrics, validate_target_and_fault,
};
use crate::cron::Schedule;
use crate::gitrepo::resolve_url;
use crate::store::{
    ChaosBlastPolicy, ChaosExperiment, ChaosExperimentRun, ChaosGameDay, NewChaosExperiment,
    NewChaosRun, now_millis,
};

fn default_env_name() -> String {
    "staging".into()
}
fn default_obj() -> Value {
    json!({})
}
fn default_blast_pct() -> i64 {
    10
}
fn default_max_targets() -> i64 {
    1
}
fn default_true() -> bool {
    true
}

pub async fn get_blast_policy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<ChaosBlastPolicy>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.get_chaos_blast_policy(project.id).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateBlastPolicyInput {
    pub max_blast_radius_pct: i64,
    pub max_affected_targets: i64,
    #[serde(default = "default_true")]
    pub block_production_without_approval: bool,
    #[serde(default = "default_true")]
    pub require_steady_state_hypothesis: bool,
}

pub async fn update_blast_policy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<UpdateBlastPolicyInput>,
) -> ApiResult<Json<ChaosBlastPolicy>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    let cfg = BlastPolicyConfig {
        max_blast_radius_pct: input.max_blast_radius_pct,
        max_affected_targets: input.max_affected_targets,
        block_production_without_approval: input.block_production_without_approval,
        require_steady_state_hypothesis: input.require_steady_state_hypothesis,
    };
    Ok(Json(
        state
            .store
            .set_chaos_blast_policy(project.id, cfg, user.0.as_ref().map(|u| u.id))
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateExperimentInput {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub target_kind: String,
    pub fault_type: String,
    #[serde(default)]
    pub environment_id: Option<i64>,
    #[serde(default = "default_env_name")]
    pub environment_name: String,
    #[serde(default = "default_obj")]
    pub target_selector: Value,
    #[serde(default = "default_obj")]
    pub fault_params: Value,
    #[serde(default = "default_obj")]
    pub hypothesis: Value,
    #[serde(default = "default_blast_pct")]
    pub blast_radius_pct: i64,
    #[serde(default = "default_max_targets")]
    pub max_affected_targets: i64,
    #[serde(default = "default_true")]
    pub abort_on_breach: bool,
    #[serde(default)]
    pub schedule_cron: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

pub async fn list_experiments(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ChaosExperiment>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_chaos_experiments(project.id).await?))
}

pub async fn create_experiment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateExperimentInput>,
) -> ApiResult<(StatusCode, Json<ChaosExperiment>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let name = input.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "experiment name must be 1..100 characters",
        ));
    }
    let tk = input.target_kind.trim().to_ascii_lowercase();
    let ft = input.fault_type.trim().to_ascii_lowercase();
    validate_target_and_fault(&tk, &ft).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;

    let mut next_run_at = None;
    let cron_trimmed = input.schedule_cron.trim().to_string();
    if !cron_trimmed.is_empty() {
        let sched = Schedule::parse(&cron_trimmed)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, format!("invalid cron: {e}")))?;
        next_run_at = sched.next_after(now_millis());
    }

    let exp = state
        .store
        .create_chaos_experiment(NewChaosExperiment {
            project_id: project.id,
            name: name.to_string(),
            description: input.description,
            target_kind: tk,
            fault_type: ft,
            environment_id: input.environment_id,
            environment_name: input.environment_name.trim().to_string(),
            target_selector: input.target_selector,
            fault_params: input.fault_params,
            hypothesis: input.hypothesis,
            blast_radius_pct: input.blast_radius_pct,
            max_affected_targets: input.max_affected_targets,
            abort_on_breach: input.abort_on_breach,
            schedule_cron: cron_trimmed,
            next_run_at,
            enabled: input.enabled,
            created_by: user.0.as_ref().map(|u| u.id),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(exp)))
}

pub async fn get_experiment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<ChaosExperiment>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state.store.get_chaos_experiment(project.id, id).await?,
    ))
}

pub async fn delete_experiment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    state.store.delete_chaos_experiment(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScheduleInput {
    pub schedule_cron: String,
}

pub async fn schedule_experiment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<ScheduleInput>,
) -> ApiResult<Json<ChaosExperiment>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let cron_trimmed = input.schedule_cron.trim().to_string();
    let next_run_at = if cron_trimmed.is_empty() {
        None
    } else {
        let sched = Schedule::parse(&cron_trimmed)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, format!("invalid cron: {e}")))?;
        sched.next_after(now_millis())
    };
    Ok(Json(
        state
            .store
            .schedule_chaos_experiment(project.id, id, cron_trimmed, next_run_at)
            .await?,
    ))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunExperimentInput {
    #[serde(default)]
    pub approved: bool,
    #[serde(default)]
    pub keep_running: bool,
    #[serde(default)]
    pub simulate_during_error_rate_pct: Option<f64>,
    #[serde(default)]
    pub simulate_during_latency_ms: Option<i64>,
    #[serde(default)]
    pub simulate_during_availability_pct: Option<f64>,
}

async fn probe_hypothesis(
    state: &AppState,
    hypothesis: &Value,
    sim_lat: Option<i64>,
    sim_err: Option<f64>,
    sim_avail: Option<f64>,
) -> (bool, String, Value) {
    let mut http_status = None;
    let mut latency_ms = sim_lat.unwrap_or(25);
    let mut err_rate = sim_err.unwrap_or(0.0);
    let mut avail = sim_avail.unwrap_or(100.0);

    if let Some(url) = hypothesis
        .get("probeUrl")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let resolved = match resolve_url(url, state.config.remotes_allow_private).await {
            Ok(r) => r,
            Err(e) => {
                return (
                    false,
                    e.clone(),
                    json!({ "probeUrl": url, "error": e, "latencyMs": 0 }),
                );
            }
        };
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .user_agent("Bytewharf-Chaos-Probe/1");
        if let Some((host, addrs)) = &resolved {
            builder = builder.resolve_to_addrs(host, addrs);
        }
        if let Ok(client) = builder.build() {
            let t0 = Instant::now();
            match client.get(url).send().await {
                Ok(resp) => {
                    let measured = t0.elapsed().as_millis() as i64;
                    if sim_lat.is_none() {
                        latency_ms = measured;
                    }
                    let code = resp.status().as_u16();
                    http_status = Some(code);
                    if code >= 500 && sim_err.is_none() {
                        err_rate = 100.0;
                        avail = 0.0;
                    }
                }
                Err(e) => {
                    return (
                        false,
                        format!("probe request failed: {e}"),
                        json!({ "probeUrl": url, "error": e.to_string(), "latencyMs": latency_ms }),
                    );
                }
            }
        }
    }

    let check = evaluate_steady_state_metrics(hypothesis, http_status, latency_ms, err_rate, avail);
    let sample = json!({
        "ts": now_millis(),
        "httpStatus": http_status,
        "latencyMs": latency_ms,
        "errorRatePct": err_rate,
        "availabilityPct": avail,
        "steadyStateOk": check.is_ok(),
    });
    match check {
        Ok(()) => (true, String::new(), sample),
        Err(reason) => (false, reason, sample),
    }
}

async fn execute_chaos_experiment(
    state: &AppState,
    exp: &ChaosExperiment,
    gameday_id: Option<i64>,
    trigger_kind: &str,
    input: &RunExperimentInput,
    user_id: Option<i64>,
) -> ApiResult<ChaosExperimentRun> {
    let policy = state.store.get_chaos_blast_policy(exp.project_id).await?;
    let policy_cfg = BlastPolicyConfig::from(&policy);
    check_blast_radius(
        &policy_cfg,
        &exp.environment_name,
        exp.blast_radius_pct,
        exp.max_affected_targets,
        &exp.hypothesis,
        input.approved,
    )
    .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;

    let started_at = now_millis();
    let plan = build_fault_plan(
        &exp.target_kind,
        &exp.fault_type,
        &exp.target_selector,
        &exp.fault_params,
    );
    let mut events = Vec::new();
    let mut metrics = Vec::new();

    // 1. Pre-fault steady-state check
    let (pre_ok, pre_reason, pre_sample) =
        probe_hypothesis(state, &exp.hypothesis, None, None, None).await;
    metrics.push(json!({ "phase": "pre", "sample": pre_sample }));
    events.push(json!({
        "ts": now_millis(),
        "phase": "pre_steady_state",
        "ok": pre_ok,
        "detail": if pre_ok { "pre-fault hypothesis verified".into() } else { pre_reason.clone() },
    }));

    if !pre_ok {
        let (score, _) = compute_resilience_score(false, false, true, false, 0.0);
        let run = state
            .store
            .create_chaos_run(NewChaosRun {
                project_id: exp.project_id,
                experiment_id: exp.id,
                gameday_id,
                trigger_kind: trigger_kind.into(),
                status: "failed".into(),
                pre_steady_state_ok: false,
                during_steady_state_ok: false,
                post_steady_state_ok: true,
                rollback_triggered: false,
                rollback_reason: format!("pre-check failed: {pre_reason}"),
                affected_targets: 0,
                resilience_score: score,
                metrics,
                events,
                triggered_by: user_id,
                started_at,
                finished_at: Some(now_millis()),
            })
            .await?;
        return Ok(run);
    }

    // 2. Inject fault
    events.push(json!({
        "ts": now_millis(),
        "phase": "fault_injected",
        "plan": plan,
        "affectedTargets": exp.max_affected_targets,
    }));

    if input.keep_running {
        let run = state
            .store
            .create_chaos_run(NewChaosRun {
                project_id: exp.project_id,
                experiment_id: exp.id,
                gameday_id,
                trigger_kind: trigger_kind.into(),
                status: "running".into(),
                pre_steady_state_ok: true,
                during_steady_state_ok: true,
                post_steady_state_ok: true,
                rollback_triggered: false,
                rollback_reason: String::new(),
                affected_targets: exp.max_affected_targets,
                resilience_score: 100.0,
                metrics,
                events,
                triggered_by: user_id,
                started_at,
                finished_at: None,
            })
            .await?;
        return Ok(run);
    }

    // 3. During-fault steady-state monitoring
    let (during_ok, during_reason, during_sample) = probe_hypothesis(
        state,
        &exp.hypothesis,
        input.simulate_during_latency_ms,
        input.simulate_during_error_rate_pct,
        input.simulate_during_availability_pct,
    )
    .await;
    let err_rate = during_sample
        .get("errorRatePct")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    metrics.push(json!({ "phase": "during", "sample": during_sample }));
    events.push(json!({
        "ts": now_millis(),
        "phase": "during_steady_state",
        "ok": during_ok,
        "detail": if during_ok { "steady state held under fault".into() } else { during_reason.clone() },
    }));

    let rollback_triggered = !during_ok && exp.abort_on_breach;
    let rollback_reason = if rollback_triggered {
        events.push(json!({
            "ts": now_millis(),
            "phase": "rollback",
            "cmd": plan.get("rollbackCmd").cloned().unwrap_or(json!("")),
            "reason": during_reason,
        }));
        during_reason.clone()
    } else {
        events.push(json!({
            "ts": now_millis(),
            "phase": "fault_reverted",
            "cmd": plan.get("rollbackCmd").cloned().unwrap_or(json!("")),
        }));
        String::new()
    };

    // 4. Post-fault steady-state verification
    let (post_ok, post_reason, post_sample) =
        probe_hypothesis(state, &exp.hypothesis, None, None, None).await;
    metrics.push(json!({ "phase": "post", "sample": post_sample }));
    events.push(json!({
        "ts": now_millis(),
        "phase": "post_steady_state",
        "ok": post_ok,
        "detail": if post_ok { "post-fault steady state recovered".into() } else { post_reason },
    }));

    let status = if rollback_triggered {
        "rolled_back"
    } else if !during_ok || !post_ok {
        "failed"
    } else {
        "completed"
    };
    let (score, _) =
        compute_resilience_score(pre_ok, during_ok, post_ok, rollback_triggered, err_rate);

    let run = state
        .store
        .create_chaos_run(NewChaosRun {
            project_id: exp.project_id,
            experiment_id: exp.id,
            gameday_id,
            trigger_kind: trigger_kind.into(),
            status: status.into(),
            pre_steady_state_ok: pre_ok,
            during_steady_state_ok: during_ok,
            post_steady_state_ok: post_ok,
            rollback_triggered,
            rollback_reason,
            affected_targets: exp.max_affected_targets,
            resilience_score: score,
            metrics,
            events,
            triggered_by: user_id,
            started_at,
            finished_at: Some(now_millis()),
        })
        .await?;
    Ok(run)
}

pub async fn run_experiment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<RunExperimentInput>,
) -> ApiResult<Json<ChaosExperimentRun>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let exp = state.store.get_chaos_experiment(project.id, id).await?;
    let run = execute_chaos_experiment(
        &state,
        &exp,
        None,
        "manual",
        &input,
        user.0.as_ref().map(|u| u.id),
    )
    .await?;
    Ok(Json(run))
}

pub async fn list_runs(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ChaosExperimentRun>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_chaos_runs(project.id).await?))
}

pub async fn get_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<ChaosExperimentRun>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.get_chaos_run(project.id, id).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MonitorSampleInput {
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub latency_ms: i64,
    #[serde(default)]
    pub error_rate_pct: f64,
    #[serde(default = "default_avail")]
    pub availability_pct: f64,
}
fn default_avail() -> f64 {
    100.0
}

pub async fn push_run_sample(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<MonitorSampleInput>,
) -> ApiResult<Json<ChaosExperimentRun>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let mut run = state.store.get_chaos_run(project.id, id).await?;
    if run.status != "running" {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "experiment run is not active",
        ));
    }
    let exp = state
        .store
        .get_chaos_experiment(project.id, run.experiment_id)
        .await?;
    let check = evaluate_steady_state_metrics(
        &exp.hypothesis,
        input.http_status,
        input.latency_ms,
        input.error_rate_pct,
        input.availability_pct,
    );
    let ok = check.is_ok();
    run.metrics.push(json!({
        "phase": "monitor",
        "ts": now_millis(),
        "latencyMs": input.latency_ms,
        "errorRatePct": input.error_rate_pct,
        "availabilityPct": input.availability_pct,
        "steadyStateOk": ok,
    }));
    if let Err(reason) = check {
        run.during_steady_state_ok = false;
        run.events.push(json!({
            "ts": now_millis(),
            "phase": "steady_state_breach",
            "reason": reason,
        }));
        if exp.abort_on_breach {
            run.rollback_triggered = true;
            run.rollback_reason = reason;
            run.status = "rolled_back".into();
            run.finished_at = Some(now_millis());
            let (score, _) = compute_resilience_score(
                run.pre_steady_state_ok,
                false,
                true,
                true,
                input.error_rate_pct,
            );
            run.resilience_score = score;
        }
    }
    Ok(Json(state.store.update_chaos_run(run).await?))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RollbackInput {
    #[serde(default)]
    pub reason: String,
}

pub async fn rollback_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<RollbackInput>,
) -> ApiResult<Json<ChaosExperimentRun>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let mut run = state.store.get_chaos_run(project.id, id).await?;
    let reason = if input.reason.trim().is_empty() {
        "manual operator rollback".to_string()
    } else {
        input.reason.trim().to_string()
    };
    run.rollback_triggered = true;
    run.rollback_reason = reason.clone();
    run.status = "rolled_back".into();
    run.finished_at = Some(now_millis());
    run.events.push(json!({
        "ts": now_millis(),
        "phase": "manual_rollback",
        "reason": reason,
    }));
    let (score, _) = compute_resilience_score(
        run.pre_steady_state_ok,
        run.during_steady_state_ok,
        run.post_steady_state_ok,
        true,
        0.0,
    );
    run.resilience_score = score;
    Ok(Json(state.store.update_chaos_run(run).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateGameDayInput {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub experiment_ids: Vec<i64>,
}

pub async fn list_gamedays(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ChaosGameDay>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_chaos_gamedays(project.id).await?))
}

pub async fn create_gameday(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateGameDayInput>,
) -> ApiResult<(StatusCode, Json<ChaosGameDay>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    if input.name.trim().is_empty() || input.experiment_ids.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "name and non-empty experimentIds are required",
        ));
    }
    for eid in &input.experiment_ids {
        state.store.get_chaos_experiment(project.id, *eid).await?;
    }
    let gd = state
        .store
        .create_chaos_gameday(
            project.id,
            input.name.trim().to_string(),
            input.description,
            input.experiment_ids,
            user.0.as_ref().map(|u| u.id),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(gd)))
}

pub async fn run_gameday(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let gd = state.store.get_chaos_gameday(project.id, id).await?;
    let mut runs = Vec::new();
    let uid = user.0.as_ref().map(|u| u.id);
    let default_in = RunExperimentInput::default();
    for eid in &gd.experiment_ids {
        let exp = state.store.get_chaos_experiment(project.id, *eid).await?;
        let r = execute_chaos_experiment(&state, &exp, Some(gd.id), "gameday", &default_in, uid)
            .await?;
        runs.push(r);
    }
    Ok(Json(json!({ "gameday": gd, "runs": runs })))
}

pub async fn resilience_report(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let rep = state.store.chaos_resilience_report(project.id).await?;
    Ok(Json(serde_json::to_value(rep).map_err(ApiError::internal)?))
}

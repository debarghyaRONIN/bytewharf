//! HTTP handlers for Phase 25 Feature Flags & Experiments.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::api::{ApiResult, char_len, load_project};
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_slug};
use crate::access::Perm;
use crate::auth::{hash_token, new_token};
use crate::feature_flags::{
    EvalContext, EvalResult, ExperimentComparison, SegmentRule, TargetingRule, UserTarget,
    Variation, compare_experiment, evaluate_flag,
};
use crate::store::{
    Experiment, FeatureFlag, FlagChangeRequest, FlagEnvConfig, FlagSdkKey, FlagSegment,
    FlagSnapshot, now_millis,
};

// -------------------------------------------------------------------------------------------------
// Helpers

fn parse_variations(v: &Value) -> Vec<Variation> {
    serde_json::from_value(v.clone()).unwrap_or_default()
}

fn parse_targets(v: &Value) -> Vec<UserTarget> {
    serde_json::from_value(v.clone()).unwrap_or_default()
}

fn parse_rules(v: &Value) -> Vec<TargetingRule> {
    serde_json::from_value(v.clone()).unwrap_or_default()
}

fn parse_seg_rules(v: &Value) -> Vec<SegmentRule> {
    serde_json::from_value(v.clone()).unwrap_or_default()
}

async fn segment_map(
    state: &AppState,
    project_id: i64,
) -> ApiResult<BTreeMap<String, (Vec<String>, Vec<String>, Vec<SegmentRule>)>> {
    let segs = state.store.list_flag_segments(project_id).await?;
    Ok(segs
        .into_iter()
        .map(|s| (s.key, (s.included, s.excluded, parse_seg_rules(&s.rules))))
        .collect())
}

// -------------------------------------------------------------------------------------------------
// Segments

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SegmentInput {
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub rules: Vec<SegmentRule>,
    #[serde(default)]
    pub included: Vec<String>,
    #[serde(default)]
    pub excluded: Vec<String>,
}

pub async fn list_segments(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<FlagSegment>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_flag_segments(project.id).await?))
}

pub async fn create_segment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<SegmentInput>,
) -> ApiResult<(StatusCode, Json<FlagSegment>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let key = input.key.trim().to_ascii_lowercase();
    if !valid_slug(&key) || input.name.trim().is_empty() {
        return Err(ApiError::bad_request("valid segment key and name required"));
    }
    let seg = state
        .store
        .create_flag_segment(
            project.id,
            key,
            input.name.trim().to_string(),
            input.description.trim().to_string(),
            serde_json::to_value(input.rules).unwrap_or(json!([])),
            input.included,
            input.excluded,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(seg)))
}

pub async fn delete_segment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    state.store.delete_flag_segment(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// -------------------------------------------------------------------------------------------------
// Feature Flags, Targeting, Progressive Rollout, Snapshots & Lifecycle

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateFlagInput {
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_bool_kind")]
    pub kind: String,
    #[serde(default)]
    pub variations: Option<Vec<Variation>>,
    #[serde(default)]
    pub default_variation: Option<String>,
    #[serde(default)]
    pub is_permanent: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_bool_kind() -> String {
    "boolean".into()
}

pub async fn list_flags(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<FeatureFlag>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_feature_flags(project.id).await?))
}

pub async fn create_flag(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateFlagInput>,
) -> ApiResult<(StatusCode, Json<FeatureFlag>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let key = input.key.trim().to_ascii_lowercase();
    if !valid_slug(&key) || input.name.trim().is_empty() || char_len(&input.name) > 100 {
        return Err(ApiError::bad_request("valid flag key and name required"));
    }
    if !matches!(
        input.kind.as_str(),
        "boolean" | "string" | "number" | "json"
    ) {
        return Err(ApiError::bad_request("invalid flag kind"));
    }
    let vars = input.variations.unwrap_or_else(|| {
        vec![
            Variation {
                name: "on".into(),
                value: json!(true),
            },
            Variation {
                name: "off".into(),
                value: json!(false),
            },
        ]
    });
    let def_var = input
        .default_variation
        .unwrap_or_else(|| vars.last().map_or_else(|| "off".into(), |v| v.name.clone()));
    let flag = state
        .store
        .create_feature_flag(
            project.id,
            key,
            input.name.trim().to_string(),
            input.description.trim().to_string(),
            input.kind,
            serde_json::to_value(vars).unwrap_or(json!([])),
            def_var,
            input.is_permanent,
            input.tags,
            user.0.as_ref().map(|u| u.id),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(flag)))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlagDetail {
    pub flag: FeatureFlag,
    pub environments: Vec<FlagEnvConfig>,
    pub snapshots: Vec<FlagSnapshot>,
}

pub async fn get_flag(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<FlagDetail>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let flag = state.store.get_feature_flag(project.id, id).await?;
    let environments = state.store.list_flag_env_configs(flag.id).await?;
    let mut snapshots = Vec::new();
    for e in &environments {
        snapshots.extend(
            state
                .store
                .list_flag_snapshots(flag.id, &e.environment)
                .await?,
        );
    }
    Ok(Json(FlagDetail {
        flag,
        environments,
        snapshots,
    }))
}

pub async fn delete_flag(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    state.store.delete_feature_flag(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvRulePatch {
    pub enabled: bool,
    #[serde(default = "default_off")]
    pub off_variation: String,
    #[serde(default)]
    pub fallthrough: Value,
    #[serde(default)]
    pub targets: Value,
    #[serde(default)]
    pub rules: Value,
    #[serde(default)]
    pub progressive: Value,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub require_approval: bool,
    #[serde(default)]
    pub scheduled_at: Option<i64>,
}

fn default_off() -> String {
    "off".into()
}

pub async fn update_flag_environment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id, env)): Path<(String, i64, String)>,
    JsonBody(patch): JsonBody<EnvRulePatch>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let flag = state.store.get_feature_flag(project.id, id).await?;
    let env_name = env.trim().to_ascii_lowercase();
    let uid = user.0.as_ref().map(|u| u.id);

    if patch.require_approval || patch.scheduled_at.is_some() {
        let st = if patch.require_approval {
            "pending_approval"
        } else {
            "scheduled"
        };
        let cr = state
            .store
            .create_flag_change_request(crate::store::NewFlagChangeRequest {
                project_id: project.id,
                flag_id: flag.id,
                environment: env_name.clone(),
                title: format!("Update {} in {env_name}", flag.key),
                scheduled_at: patch.scheduled_at,
                patch: serde_json::to_value(&patch).unwrap_or(json!({})),
                status: st.to_string(),
                requested_by: uid,
            })
            .await?;
        return Ok(Json(json!({ "changeRequest": cr, "applied": false })));
    }

    let ft = if patch.fallthrough.is_null() {
        json!({ "variation": "on" })
    } else {
        patch.fallthrough
    };
    let tg = if patch.targets.is_null() {
        json!([])
    } else {
        patch.targets
    };
    let rl = if patch.rules.is_null() {
        json!([])
    } else {
        patch.rules
    };
    let pr = if patch.progressive.is_null() {
        json!({})
    } else {
        patch.progressive
    };

    let cfg = state
        .store
        .upsert_flag_env_config(
            flag.id,
            env_name,
            patch.enabled,
            patch.off_variation,
            ft,
            tg,
            rl,
            pr,
            if patch.note.is_empty() {
                "direct update".into()
            } else {
                patch.note
            },
            uid,
        )
        .await?;
    Ok(Json(json!({ "config": cfg, "applied": true })))
}

pub async fn advance_progressive_flag(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id, env)): Path<(String, i64, String)>,
) -> ApiResult<Json<FlagEnvConfig>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let flag = state.store.get_feature_flag(project.id, id).await?;
    let env_name = env.trim().to_ascii_lowercase();
    let cfg = state
        .store
        .get_flag_env_config(flag.id, &env_name)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "flag env config not found"))?;

    let steps = cfg
        .progressive
        .get("steps")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_f64()).collect::<Vec<_>>())
        .filter(|a| !a.is_empty())
        .unwrap_or_else(|| vec![10.0, 25.0, 50.0, 100.0]);
    let idx = cfg
        .progressive
        .get("stepIndex")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let next_idx = (idx + 1).min(steps.len() - 1);
    let pct = steps[next_idx];
    let target_var = cfg
        .progressive
        .get("targetVariation")
        .and_then(|v| v.as_str())
        .unwrap_or("on")
        .to_string();
    let rest_var = flag.default_variation.clone();

    let ft = json!({
        "rollout": [
            { "variation": target_var, "weight": pct },
            { "variation": rest_var, "weight": (100.0 - pct).max(0.0) }
        ]
    });
    let prog = json!({
        "steps": steps,
        "stepIndex": next_idx,
        "currentPercent": pct,
        "targetVariation": target_var,
    });
    let updated = state
        .store
        .upsert_flag_env_config(
            flag.id,
            env_name,
            true,
            cfg.off_variation,
            ft,
            cfg.targets,
            cfg.rules,
            prog,
            format!("progressive advance to {pct}%"),
            user.0.as_ref().map(|u| u.id),
        )
        .await?;
    Ok(Json(updated))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RollbackFlagInput {
    pub version: i64,
}

pub async fn rollback_flag_env(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id, env)): Path<(String, i64, String)>,
    JsonBody(input): JsonBody<RollbackFlagInput>,
) -> ApiResult<Json<FlagEnvConfig>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let flag = state.store.get_feature_flag(project.id, id).await?;
    let env_name = env.trim().to_ascii_lowercase();
    let snaps = state.store.list_flag_snapshots(flag.id, &env_name).await?;
    let snap = snaps
        .into_iter()
        .find(|s| s.version == input.version)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "snapshot version not found"))?;
    let c = snap.config;
    let updated = state
        .store
        .upsert_flag_env_config(
            flag.id,
            env_name,
            c.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
            c.get("offVariation")
                .and_then(|v| v.as_str())
                .unwrap_or(&flag.default_variation)
                .to_string(),
            c.get("fallthrough").cloned().unwrap_or_else(|| json!({})),
            c.get("targets").cloned().unwrap_or(json!([])),
            c.get("rules").cloned().unwrap_or(json!([])),
            c.get("progressive").cloned().unwrap_or_else(|| json!({})),
            format!("rollback to snapshot v{}", input.version),
            user.0.as_ref().map(|u| u.id),
        )
        .await?;
    Ok(Json(updated))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LifecycleInput {
    pub status: String,
}

pub async fn set_flag_lifecycle(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<LifecycleInput>,
) -> ApiResult<Json<FeatureFlag>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if !matches!(
        input.status.as_str(),
        "active" | "paused" | "archived" | "stale"
    ) {
        return Err(ApiError::bad_request("invalid lifecycle status"));
    }
    Ok(Json(
        state
            .store
            .set_flag_lifecycle(project.id, id, &input.status)
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CleanupFlagsInput {
    #[serde(default)]
    pub archive: bool,
}

pub async fn cleanup_stale_flags(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    body: Option<Json<CleanupFlagsInput>>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let archive = body.is_some_and(|b| b.archive);
    let affected = state.store.cleanup_stale_flags(project.id, archive).await?;
    Ok(Json(json!({ "affected": affected, "archived": archive })))
}

// -------------------------------------------------------------------------------------------------
// Change Requests (Approvals + Scheduled Changes)

pub async fn list_change_requests(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<FlagChangeRequest>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state.store.list_flag_change_requests(project.id).await?,
    ))
}

pub async fn approve_change_request(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, cr_id)): Path<(String, i64)>,
) -> ApiResult<Json<FlagChangeRequest>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesApprove).await?;
    let cr = state
        .store
        .get_flag_change_request(project.id, cr_id)
        .await?;
    let p = cr.patch;
    let uid = user.0.as_ref().map(|u| u.id);
    state
        .store
        .upsert_flag_env_config(
            cr.flag_id,
            cr.environment.clone(),
            p.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
            p.get("offVariation")
                .and_then(|v| v.as_str())
                .unwrap_or("off")
                .to_string(),
            p.get("fallthrough")
                .cloned()
                .filter(|v| !v.is_null())
                .unwrap_or_else(|| json!({ "variation": "on" })),
            p.get("targets")
                .cloned()
                .filter(|v| !v.is_null())
                .unwrap_or(json!([])),
            p.get("rules")
                .cloned()
                .filter(|v| !v.is_null())
                .unwrap_or(json!([])),
            p.get("progressive")
                .cloned()
                .filter(|v| !v.is_null())
                .unwrap_or_else(|| json!({})),
            format!("approved change request #{}", cr.id),
            uid,
        )
        .await?;
    Ok(Json(
        state
            .store
            .update_flag_change_request_status(cr.id, "applied", uid, Some(now_millis()))
            .await?,
    ))
}

pub async fn reject_change_request(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, cr_id)): Path<(String, i64)>,
) -> ApiResult<Json<FlagChangeRequest>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesApprove).await?;
    let cr = state
        .store
        .get_flag_change_request(project.id, cr_id)
        .await?;
    Ok(Json(
        state
            .store
            .update_flag_change_request_status(
                cr.id,
                "rejected",
                user.0.as_ref().map(|u| u.id),
                None,
            )
            .await?,
    ))
}

// -------------------------------------------------------------------------------------------------
// SDK Keys, SDK Config Endpoint & Evaluation / Event Tracking APIs

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSdkKeyInput {
    pub environment: String,
    pub name: String,
}

pub async fn list_sdk_keys(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<FlagSdkKey>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_flag_sdk_keys(project.id).await?))
}

pub async fn create_sdk_key(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateSdkKeyInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if input.environment.trim().is_empty() || input.name.trim().is_empty() {
        return Err(ApiError::bad_request("environment and name are required"));
    }
    let (raw, hash) = new_token("bwsdk_");
    let prefix = raw.chars().take(12).collect::<String>();
    let rec = state
        .store
        .create_flag_sdk_key(
            project.id,
            input.environment.trim().to_ascii_lowercase(),
            input.name.trim().to_string(),
            prefix,
            hash,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "sdkKey": rec, "secret": raw })),
    ))
}

async fn resolve_sdk_key(state: &AppState, headers: &HeaderMap) -> Result<FlagSdkKey, ApiError> {
    let raw = headers
        .get("x-sdk-key")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Bearer "))
        })
        .map(str::trim)
        .filter(|s| s.starts_with("bwsdk_"))
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "valid bwsdk_ key required"))?;
    state
        .store
        .find_sdk_key_by_hash(&hash_token(raw))
        .await
        .map_err(|_| ApiError::new(StatusCode::UNAUTHORIZED, "invalid SDK key"))
}

pub async fn sdk_config(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let key = resolve_sdk_key(&state, &headers).await?;
    let flags = state.store.list_feature_flags(key.project_id).await?;
    let segments = state.store.list_flag_segments(key.project_id).await?;
    let mut flag_payloads = Vec::new();
    for f in flags {
        if f.lifecycle_status == "archived" {
            continue;
        }
        let cfg = state
            .store
            .get_flag_env_config(f.id, &key.environment)
            .await?;
        flag_payloads.push(json!({ "flag": f, "config": cfg }));
    }
    Ok(Json(json!({
        "environment": key.environment,
        "flags": flag_payloads,
        "segments": segments,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvaluateInput {
    #[serde(default)]
    pub flag_key: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    pub user_key: String,
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub record_exposure: bool,
}

fn default_true() -> bool {
    true
}

async fn evaluate_project_flags(
    state: &AppState,
    project_id: i64,
    env_name: &str,
    flag_key_filter: Option<&str>,
    ctx: &EvalContext,
    record_exposure: bool,
) -> ApiResult<Vec<EvalResult>> {
    let flags = state.store.list_feature_flags(project_id).await?;
    let segs = segment_map(state, project_id).await?;
    let mut out = Vec::new();
    for f in flags {
        if let Some(fk) = flag_key_filter
            && f.key != fk
        {
            continue;
        }
        let variations = parse_variations(&f.variations);
        let cfg = state.store.get_flag_env_config(f.id, env_name).await?;
        let res = match cfg {
            Some(c) if f.lifecycle_status == "active" => evaluate_flag(
                &f.key,
                &variations,
                c.enabled,
                &c.off_variation,
                &parse_targets(&c.targets),
                &parse_rules(&c.rules),
                &c.fallthrough,
                &segs,
                ctx,
            ),
            _ => evaluate_flag(
                &f.key,
                &variations,
                false,
                &f.default_variation,
                &[],
                &[],
                &json!({}),
                &segs,
                ctx,
            ),
        };
        if record_exposure {
            let _ = state
                .store
                .record_flag_event(
                    project_id,
                    f.id,
                    env_name,
                    &ctx.user_key,
                    &res.variation,
                    "exposure",
                    "",
                    1.0,
                )
                .await;
        }
        out.push(res);
    }
    Ok(out)
}

pub async fn sdk_evaluate(
    State(state): State<AppState>,
    headers: HeaderMap,
    JsonBody(input): JsonBody<EvaluateInput>,
) -> ApiResult<Json<Value>> {
    let key = resolve_sdk_key(&state, &headers).await?;
    let ctx = EvalContext {
        user_key: input.user_key,
        attributes: input.attributes,
    };
    let results = evaluate_project_flags(
        &state,
        key.project_id,
        &key.environment,
        input.flag_key.as_deref(),
        &ctx,
        input.record_exposure,
    )
    .await?;
    Ok(Json(
        json!({ "environment": key.environment, "results": results }),
    ))
}

pub async fn project_evaluate(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<EvaluateInput>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let env_name = input
        .environment
        .as_deref()
        .unwrap_or("production")
        .trim()
        .to_ascii_lowercase();
    let ctx = EvalContext {
        user_key: input.user_key,
        attributes: input.attributes,
    };
    let results = evaluate_project_flags(
        &state,
        project.id,
        &env_name,
        input.flag_key.as_deref(),
        &ctx,
        input.record_exposure,
    )
    .await?;
    Ok(Json(json!({ "environment": env_name, "results": results })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrackEventInput {
    pub flag_key: String,
    #[serde(default)]
    pub environment: Option<String>,
    pub user_key: String,
    pub variation: String,
    #[serde(default = "default_metric")]
    pub metric_name: String,
    #[serde(default = "default_one")]
    pub metric_value: f64,
}

fn default_metric() -> String {
    "conversion".into()
}
fn default_one() -> f64 {
    1.0
}

pub async fn sdk_track(
    State(state): State<AppState>,
    headers: HeaderMap,
    JsonBody(input): JsonBody<TrackEventInput>,
) -> ApiResult<StatusCode> {
    let key = resolve_sdk_key(&state, &headers).await?;
    let env_name = input
        .environment
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&key.environment);
    let flag = state
        .store
        .find_feature_flag_by_key(key.project_id, &input.flag_key)
        .await?;
    state
        .store
        .record_flag_event(
            key.project_id,
            flag.id,
            env_name,
            &input.user_key,
            &input.variation,
            "conversion",
            &input.metric_name,
            input.metric_value,
        )
        .await?;
    Ok(StatusCode::ACCEPTED)
}

// -------------------------------------------------------------------------------------------------
// Analytics & A/B Experiments

#[derive(Deserialize)]
pub struct EnvQuery {
    #[serde(default)]
    pub environment: Option<String>,
}

pub async fn flag_analytics(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    Query(q): Query<EnvQuery>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let flag = state.store.get_feature_flag(project.id, id).await?;
    let rows = state
        .store
        .flag_variation_counts(flag.id, q.environment)
        .await?;
    let mut breakdown: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
    for (var, kind, cnt) in rows {
        breakdown.entry(var).or_default().insert(kind, cnt);
    }
    Ok(Json(json!({
        "flagKey": flag.key,
        "evaluationsCount": flag.evaluations_count,
        "lastEvaluatedAt": flag.last_evaluated_at,
        "breakdown": breakdown,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateExperimentInput {
    pub flag_id: i64,
    pub environment: String,
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub hypothesis: String,
    #[serde(default = "default_metric")]
    pub primary_metric: String,
    #[serde(default = "default_off")]
    pub control_variation: String,
    #[serde(default = "default_on")]
    pub treatment_variation: String,
    #[serde(default = "default_hundred")]
    pub traffic_percent: i64,
}

fn default_on() -> String {
    "on".into()
}
fn default_hundred() -> i64 {
    100
}

pub async fn list_experiments(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<Experiment>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_experiments(project.id).await?))
}

pub async fn create_experiment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateExperimentInput>,
) -> ApiResult<(StatusCode, Json<Experiment>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let flag = state
        .store
        .get_feature_flag(project.id, input.flag_id)
        .await?;
    let key = input.key.trim().to_ascii_lowercase();
    if !valid_slug(&key) || input.name.trim().is_empty() {
        return Err(ApiError::bad_request(
            "valid experiment key and name required",
        ));
    }
    let exp = state
        .store
        .create_experiment(
            project.id,
            flag.id,
            input.environment.trim().to_ascii_lowercase(),
            key,
            input.name.trim().to_string(),
            input.hypothesis.trim().to_string(),
            input.primary_metric.trim().to_string(),
            input.control_variation,
            input.treatment_variation,
            input.traffic_percent.clamp(1, 100),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(exp)))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExperimentDetail {
    pub experiment: Experiment,
    pub comparison: ExperimentComparison,
}

pub async fn get_experiment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<ExperimentDetail>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let exp = state.store.get_experiment(project.id, id).await?;
    let counts = state
        .store
        .flag_variation_counts(exp.flag_id, Some(exp.environment.clone()))
        .await?;
    let get_cnt = |var: &str, kind: &str| -> i64 {
        counts
            .iter()
            .filter(|(v, k, _)| v == var && k == kind)
            .map(|(_, _, c)| *c)
            .sum()
    };
    let comp = compare_experiment(
        &exp.control_variation,
        get_cnt(&exp.control_variation, "exposure"),
        get_cnt(&exp.control_variation, "conversion"),
        &exp.treatment_variation,
        get_cnt(&exp.treatment_variation, "exposure"),
        get_cnt(&exp.treatment_variation, "conversion"),
    );
    Ok(Json(ExperimentDetail {
        experiment: exp,
        comparison: comp,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompleteExperimentInput {
    pub winner_variation: String,
    #[serde(default = "default_true")]
    pub rollout_winner: bool,
}

pub async fn complete_experiment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<CompleteExperimentInput>,
) -> ApiResult<Json<Experiment>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let exp = state
        .store
        .complete_experiment(project.id, id, input.winner_variation.clone())
        .await?;
    if input.rollout_winner {
        let uid = user.0.as_ref().map(|u| u.id);
        let _ = state
            .store
            .upsert_flag_env_config(
                exp.flag_id,
                exp.environment.clone(),
                true,
                exp.control_variation.clone(),
                json!({ "variation": input.winner_variation }),
                json!([]),
                json!([]),
                json!({}),
                format!("experiment {} winner rollout", exp.key),
                uid,
            )
            .await?;
    }
    Ok(Json(exp))
}

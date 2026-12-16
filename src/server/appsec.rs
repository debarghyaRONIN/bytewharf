//! HTTP handlers for Phase 34: Application & AI security (DAST, API posture, RASP, AI firewall).

use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::{ApiResult, load_project};
use super::{ApiError, AppState, CurrentUser, JsonBody};
use crate::access::Perm;
use crate::appsec::{
    analyze_dast_response, evaluate_api_posture, inspect_ai_prompt, inspect_runtime_request,
};
use crate::gitrepo::resolve_url;
use crate::store::{
    AiFirewallPolicy, ApiSecurityEndpoint, DastScanRecord, NewApiSecurityEndpoint,
    NewRuntimeThreat, RuntimeThreatEvent, now_millis,
};

fn default_profile() -> String {
    "standard".into()
}
fn default_true() -> bool {
    true
}
fn default_mode() -> String {
    "block".into()
}

pub async fn posture_summary(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.appsec_posture_summary(project.id).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunDastInput {
    pub target_url: String,
    #[serde(default = "default_profile")]
    pub profile: String,
}

pub async fn list_dast(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<DastScanRecord>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_dast_scans(project.id).await?))
}

pub async fn run_dast(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<RunDastInput>,
) -> ApiResult<(StatusCode, Json<DastScanRecord>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let started_at = now_millis();
    let url = input.target_url.trim();
    let resolved = resolve_url(url, state.config.remotes_allow_private)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(6))
        .user_agent("Bytewharf-DAST/1");
    if let Some((host, addrs)) = &resolved {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    let client = builder.build().map_err(ApiError::internal)?;

    let probe = "<script>bw-dast</script>";
    let sep = if url.contains('?') { '&' } else { '?' };
    let probe_url = format!("{url}{sep}q=%3Cscript%3Ebw-dast%3C%2Fscript%3E");
    let resp =
        client.get(&probe_url).send().await.map_err(|e| {
            ApiError::new(StatusCode::BAD_GATEWAY, format!("DAST target failed: {e}"))
        })?;
    let status = resp.status().as_u16();
    let hdrs: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().into(), v.to_str().unwrap_or("").into()))
        .collect();
    let body = resp.text().await.unwrap_or_default();
    let findings = analyze_dast_response(url, status, &hdrs, &body, Some(probe));
    let saved = state
        .store
        .record_dast_scan(project.id, url.into(), input.profile, findings, started_at)
        .await?;
    Ok((StatusCode::CREATED, Json(saved)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpsertApiEndpointInput {
    pub method: String,
    pub path_pattern: String,
    #[serde(default = "default_true")]
    pub auth_required: bool,
    #[serde(default = "default_true")]
    pub rate_limited: bool,
    #[serde(default = "default_true")]
    pub schema_validated: bool,
    #[serde(default = "default_true")]
    pub tls_enforced: bool,
    #[serde(default)]
    pub pii_exposed: bool,
}

pub async fn list_api_posture(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ApiSecurityEndpoint>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_api_endpoints(project.id).await?))
}

pub async fn register_api_posture(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<UpsertApiEndpointInput>,
) -> ApiResult<(StatusCode, Json<ApiSecurityEndpoint>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let (score, risk, issues) = evaluate_api_posture(
        input.auth_required,
        input.rate_limited,
        input.schema_validated,
        input.tls_enforced,
        input.pii_exposed,
    );
    let ep = state
        .store
        .upsert_api_endpoint(NewApiSecurityEndpoint {
            project_id: project.id,
            method: input.method.trim().to_ascii_uppercase(),
            path_pattern: input.path_pattern.trim().to_string(),
            auth_required: input.auth_required,
            rate_limited: input.rate_limited,
            schema_validated: input.schema_validated,
            tls_enforced: input.tls_enforced,
            pii_exposed: input.pii_exposed,
            posture_score: score,
            risk_level: risk,
            issues: json!(issues),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(ep)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AiPolicyInput {
    pub name: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default = "default_true")]
    pub block_prompt_injection: bool,
    #[serde(default = "default_true")]
    pub block_pii_leak: bool,
    #[serde(default = "default_true")]
    pub block_secret_leak: bool,
}

pub async fn upsert_ai_policy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<AiPolicyInput>,
) -> ApiResult<Json<AiFirewallPolicy>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    Ok(Json(
        state
            .store
            .upsert_ai_firewall_policy(
                project.id,
                input.name,
                input.mode,
                input.block_prompt_injection,
                input.block_pii_leak,
                input.block_secret_leak,
            )
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InspectPayloadInput {
    pub kind: String, // rasp | ai_prompt
    pub payload: String,
    #[serde(default)]
    pub source_ip: String,
    #[serde(default)]
    pub target: String,
}

pub async fn inspect_runtime(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<InspectPayloadInput>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let res = if input.kind == "ai_prompt" {
        let pol = state
            .store
            .get_active_ai_firewall_policy(project.id)
            .await?;
        let (mode, bi, bp, bs) = match pol {
            Some(p) => (
                p.mode,
                p.block_prompt_injection,
                p.block_pii_leak,
                p.block_secret_leak,
            ),
            None => ("block".into(), true, true, true),
        };
        inspect_ai_prompt(&input.payload, &mode, bi, bs, bp)
    } else {
        inspect_runtime_request(&input.payload)
    };
    if res.detected {
        let _ = state
            .store
            .record_runtime_threat(NewRuntimeThreat {
                project_id: project.id,
                sensor_kind: if input.kind == "ai_prompt" {
                    "ai_firewall".into()
                } else {
                    "rasp".into()
                },
                threat_type: res.threat_type.clone(),
                severity: res.severity.clone(),
                action: res.action.clone(),
                source_ip: input.source_ip,
                target: input.target,
                excerpt: input.payload.chars().take(160).collect(),
                rule_matched: res.rule_matched.clone(),
            })
            .await;
    }
    Ok(Json(serde_json::to_value(res).map_err(ApiError::internal)?))
}

pub async fn list_threats(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<RuntimeThreatEvent>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_runtime_threats(project.id).await?))
}

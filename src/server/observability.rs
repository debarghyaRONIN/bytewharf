//! HTTP handlers for Phase 28: observability and reliability.

use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::{ApiResult, load_project};
use super::{ApiError, AppState, CurrentUser, JsonBody};
use crate::access::Perm;
use crate::gitrepo::resolve_url;
use crate::observability::{evaluate_alert_condition, normalize_error_fingerprint};
use crate::store::{
    NewObsAlertRule, NewObsError, NewObsLog, NewObsMetric, NewObsSlo, NewObsSpan, ObsAlert,
    ObsAlertRule, ObsErrorIssue, ObsIncident, ObsIntegration, ObsLogEntry, ObsMetricPoint, ObsSlo,
    ObsSpan, now_millis,
};

fn default_env() -> String {
    "production".into()
}
fn default_level() -> String {
    "info".into()
}
fn default_obj() -> Value {
    json!({})
}
fn default_kind_apm() -> String {
    "apm".into()
}

pub async fn dashboard(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let rep = state.store.reliability_dashboard(project.id).await?;
    Ok(Json(serde_json::to_value(rep).map_err(ApiError::internal)?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateIntegrationInput {
    pub name: String,
    pub kind: String,
    #[serde(default = "default_cat")]
    pub category: String,
    #[serde(default)]
    pub endpoint_url: String,
}
fn default_cat() -> String {
    "monitoring".into()
}

pub async fn list_integrations(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ObsIntegration>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_obs_integrations(project.id).await?))
}

pub async fn create_integration(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateIntegrationInput>,
) -> ApiResult<(StatusCode, Json<ObsIntegration>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    let kind = input.kind.trim().to_ascii_lowercase();
    if !matches!(
        kind.as_str(),
        "prometheus" | "datadog" | "grafana" | "otlp" | "pagerduty" | "opsgenie" | "webhook"
    ) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "kind must be prometheus, datadog, grafana, otlp, pagerduty, opsgenie or webhook",
        ));
    }
    let integ = state
        .store
        .create_obs_integration(
            project.id,
            input.name.trim().to_string(),
            kind,
            input.category.trim().to_ascii_lowercase(),
            input.endpoint_url.trim().to_string(),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(integ)))
}

pub async fn test_integration(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<ObsIntegration>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    let integ = state.store.get_obs_integration(project.id, id).await?;
    if integ.endpoint_url.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "integration endpointUrl is empty",
        ));
    }
    let resolved = resolve_url(&integ.endpoint_url, state.config.remotes_allow_private)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5));
    if let Some((host, addrs)) = &resolved {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    let client = builder.build().map_err(ApiError::internal)?;
    let (status, msg) = match client.get(&integ.endpoint_url).send().await {
        Ok(r) if r.status().is_success() => ("healthy".into(), format!("HTTP {}", r.status())),
        Ok(r) => ("unhealthy".into(), format!("HTTP {}", r.status())),
        Err(e) => ("unreachable".into(), e.to_string()),
    };
    Ok(Json(
        state
            .store
            .update_obs_integration_status(project.id, id, status, msg)
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogQuery {
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub level: Option<String>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngestLogItem {
    pub service: String,
    #[serde(default = "default_env")]
    pub environment: String,
    #[serde(default = "default_level")]
    pub level: String,
    pub message: String,
    #[serde(default)]
    pub trace_id: String,
    #[serde(default)]
    pub span_id: String,
    #[serde(default = "default_obj")]
    pub attributes: Value,
    #[serde(default)]
    pub timestamp_ms: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngestLogsInput {
    pub logs: Vec<IngestLogItem>,
}

pub async fn query_logs(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    Query(q): Query<LogQuery>,
) -> ApiResult<Json<Vec<ObsLogEntry>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .query_obs_logs(project.id, q.service, q.level, q.trace_id, q.q)
            .await?,
    ))
}

pub async fn ingest_logs(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<IngestLogsInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let now = now_millis();
    let items = input
        .logs
        .into_iter()
        .map(|l| NewObsLog {
            service: l.service,
            environment: l.environment,
            level: l.level.to_ascii_lowercase(),
            message: l.message,
            trace_id: l.trace_id,
            span_id: l.span_id,
            attributes: l.attributes,
            timestamp_ms: l.timestamp_ms.unwrap_or(now),
        })
        .collect();
    let inserted = state.store.ingest_obs_logs(project.id, items).await?;
    Ok((StatusCode::CREATED, Json(json!({ "ingested": inserted }))))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricQuery {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngestMetricItem {
    #[serde(default = "default_kind_apm")]
    pub kind: String,
    pub service: String,
    #[serde(default = "default_env")]
    pub environment: String,
    pub metric_name: String,
    pub value: f64,
    #[serde(default)]
    pub unit: String,
    #[serde(default = "default_obj")]
    pub labels: Value,
    #[serde(default)]
    pub timestamp_ms: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngestMetricsInput {
    pub metrics: Vec<IngestMetricItem>,
}

pub async fn query_metrics(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    Query(q): Query<MetricQuery>,
) -> ApiResult<Json<Vec<ObsMetricPoint>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .list_obs_metrics(project.id, q.kind, q.service)
            .await?,
    ))
}

pub async fn ingest_metrics(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<IngestMetricsInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let now = now_millis();
    let items = input
        .metrics
        .into_iter()
        .map(|m| NewObsMetric {
            kind: m.kind,
            service: m.service,
            environment: m.environment,
            metric_name: m.metric_name,
            value: m.value,
            unit: m.unit,
            labels: m.labels,
            timestamp_ms: m.timestamp_ms.unwrap_or(now),
        })
        .collect();
    let inserted = state.store.ingest_obs_metrics(project.id, items).await?;
    Ok((StatusCode::CREATED, Json(json!({ "ingested": inserted }))))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngestSpanItem {
    pub trace_id: String,
    pub span_id: String,
    #[serde(default)]
    pub parent_span_id: String,
    pub service: String,
    pub operation: String,
    #[serde(default = "default_span_status")]
    pub status: String,
    #[serde(default)]
    pub duration_ms: i64,
    #[serde(default = "default_obj")]
    pub attributes: Value,
    #[serde(default)]
    pub started_at: Option<i64>,
}
fn default_span_status() -> String {
    "ok".into()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngestSpansInput {
    pub spans: Vec<IngestSpanItem>,
}

pub async fn list_traces(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<Value>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_obs_traces(project.id).await?))
}

pub async fn ingest_spans(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<IngestSpansInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let now = now_millis();
    let items = input
        .spans
        .into_iter()
        .map(|s| NewObsSpan {
            trace_id: s.trace_id,
            span_id: s.span_id,
            parent_span_id: s.parent_span_id,
            service: s.service,
            operation: s.operation,
            status: s.status.to_ascii_lowercase(),
            duration_ms: s.duration_ms.max(0),
            attributes: s.attributes,
            started_at: s.started_at.unwrap_or(now),
        })
        .collect();
    let inserted = state.store.ingest_obs_spans(project.id, items).await?;
    Ok((StatusCode::CREATED, Json(json!({ "ingested": inserted }))))
}

pub async fn get_trace(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, trace_id)): Path<(String, String)>,
) -> ApiResult<Json<Vec<ObsSpan>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.get_obs_trace(project.id, trace_id).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordErrorInput {
    pub service: String,
    pub error_type: String,
    pub message: String,
    #[serde(default)]
    pub stack_trace: String,
    #[serde(default = "default_env")]
    pub environment: String,
    #[serde(default)]
    pub release_sha: String,
}

pub async fn list_errors(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ObsErrorIssue>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_obs_errors(project.id).await?))
}

pub async fn record_error(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<RecordErrorInput>,
) -> ApiResult<(StatusCode, Json<ObsErrorIssue>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let fp = normalize_error_fingerprint(&input.service, &input.error_type, &input.message);
    let issue = state
        .store
        .record_obs_error(NewObsError {
            project_id: project.id,
            fingerprint: fp,
            service: input.service,
            error_type: input.error_type,
            sample_message: input.message,
            stack_trace: input.stack_trace,
            environment: input.environment,
            release_sha: input.release_sha,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(issue)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateErrorInput {
    pub status: String,
}

pub async fn update_error(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<UpdateErrorInput>,
) -> ApiResult<Json<ObsErrorIssue>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let status = input.status.trim().to_ascii_lowercase();
    if !matches!(
        status.as_str(),
        "open" | "resolved" | "ignored" | "regressed"
    ) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "status must be open, resolved, ignored or regressed",
        ));
    }
    Ok(Json(
        state
            .store
            .update_obs_error_status(project.id, id, status)
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSloInput {
    pub name: String,
    pub service: String,
    #[serde(default = "default_sli")]
    pub sli_type: String,
    #[serde(default = "default_target")]
    pub target_pct: f64,
    #[serde(default = "default_window")]
    pub window_days: i64,
}
fn default_sli() -> String {
    "availability".into()
}
fn default_target() -> f64 {
    99.9
}
fn default_window() -> i64 {
    30
}

pub async fn list_slos(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ObsSlo>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_obs_slos(project.id).await?))
}

pub async fn create_slo(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateSloInput>,
) -> ApiResult<(StatusCode, Json<ObsSlo>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let slo = state
        .store
        .create_obs_slo(NewObsSlo {
            project_id: project.id,
            name: input.name.trim().to_string(),
            service: input.service.trim().to_string(),
            sli_type: input.sli_type,
            target_pct: input.target_pct,
            window_days: input.window_days,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(slo)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordSloInput {
    pub good_events: i64,
    pub total_events: i64,
}

pub async fn record_slo_events(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<RecordSloInput>,
) -> ApiResult<Json<ObsSlo>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    Ok(Json(
        state
            .store
            .record_obs_slo_events(project.id, id, input.good_events, input.total_events)
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateAlertRuleInput {
    pub name: String,
    #[serde(default)]
    pub service: String,
    pub metric_name: String,
    #[serde(default = "default_comp")]
    pub comparator: String,
    pub threshold: f64,
    #[serde(default = "default_sev")]
    pub severity: String,
    #[serde(default = "default_chan")]
    pub notify_channel: String,
    #[serde(default)]
    pub auto_open_incident: bool,
}
fn default_comp() -> String {
    "gt".into()
}
fn default_sev() -> String {
    "high".into()
}
fn default_chan() -> String {
    "default".into()
}

pub async fn list_alert_rules(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ObsAlertRule>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_obs_alert_rules(project.id).await?))
}

pub async fn create_alert_rule(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateAlertRuleInput>,
) -> ApiResult<(StatusCode, Json<ObsAlertRule>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let rule = state
        .store
        .create_obs_alert_rule(NewObsAlertRule {
            project_id: project.id,
            name: input.name.trim().to_string(),
            service: input.service.trim().to_string(),
            metric_name: input.metric_name.trim().to_string(),
            comparator: input.comparator,
            threshold: input.threshold,
            severity: input.severity,
            notify_channel: input.notify_channel,
            auto_open_incident: input.auto_open_incident,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(rule)))
}

pub async fn list_alerts(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ObsAlert>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_obs_alerts(project.id).await?))
}

pub async fn evaluate_alerts(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let rules = state.store.list_obs_alert_rules(project.id).await?;
    let mut fired = Vec::new();
    let mut opened_incidents = Vec::new();

    for r in rules.into_iter().filter(|x| x.enabled) {
        if let Some(val) = state
            .store
            .latest_metric_value(project.id, r.metric_name.clone(), r.service.clone())
            .await?
            && evaluate_alert_condition(val, &r.comparator, r.threshold)
        {
            let msg = format!(
                "Alert '{}' triggered: {} = {} ({} {})",
                r.name, r.metric_name, val, r.comparator, r.threshold
            );
            let alert = state
                .store
                .fire_obs_alert(project.id, r.id, val, msg.clone(), true)
                .await?;
            fired.push(alert);
            if r.auto_open_incident {
                let inc = state
                    .store
                    .create_obs_incident(
                        project.id,
                        format!("Incident: {}", r.name),
                        r.service.clone(),
                        if r.severity == "critical" {
                            "sev1".into()
                        } else {
                            "sev2".into()
                        },
                        msg,
                    )
                    .await?;
                let correlated = state
                    .store
                    .correlate_obs_incident(project.id, inc.id)
                    .await?;
                opened_incidents.push(correlated);
            }
        }
    }
    Ok(Json(json!({
        "firedAlerts": fired,
        "openedIncidents": opened_incidents,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateIncidentInput {
    pub title: String,
    #[serde(default)]
    pub service: String,
    #[serde(default = "default_inc_sev")]
    pub severity: String,
    #[serde(default)]
    pub summary: String,
}
fn default_inc_sev() -> String {
    "sev2".into()
}

pub async fn list_incidents(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ObsIncident>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_obs_incidents(project.id).await?))
}

pub async fn create_incident(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateIncidentInput>,
) -> ApiResult<(StatusCode, Json<ObsIncident>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let inc = state
        .store
        .create_obs_incident(
            project.id,
            input.title.trim().to_string(),
            input.service.trim().to_string(),
            input.severity,
            input.summary,
        )
        .await?;
    let correlated = state
        .store
        .correlate_obs_incident(project.id, inc.id)
        .await?;
    Ok((StatusCode::CREATED, Json(correlated)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateIncidentInput {
    pub status: String,
    #[serde(default)]
    pub summary: Option<String>,
}

pub async fn update_incident(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<UpdateIncidentInput>,
) -> ApiResult<Json<ObsIncident>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let st = input.status.trim().to_ascii_lowercase();
    if !matches!(
        st.as_str(),
        "triggered" | "acknowledged" | "investigating" | "resolved"
    ) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "status must be triggered, acknowledged, investigating or resolved",
        ));
    }
    Ok(Json(
        state
            .store
            .update_obs_incident_status(project.id, id, st, input.summary)
            .await?,
    ))
}

pub async fn correlate_incident(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<ObsIncident>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    Ok(Json(
        state.store.correlate_obs_incident(project.id, id).await?,
    ))
}

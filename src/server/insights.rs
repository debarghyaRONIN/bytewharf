//! HTTP handlers for Phase 31: engineering insights & DORA metrics.

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::Value;

use super::api::{ApiResult, load_project};
use super::{AppState, CurrentUser, JsonBody};
use crate::access::Perm;
use crate::store::{ExternalSignal, InsightKpi, InsightReport, NewExternalSignal};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowQuery {
    #[serde(default = "default_window")]
    pub window_days: i64,
}
fn default_window() -> i64 {
    30
}

pub async fn dashboard(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    Query(q): Query<WindowQuery>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .compute_engineering_insights(project.id, q.window_days)
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngestSignalInput {
    pub source: String,
    pub kind: String,
    #[serde(default = "default_team")]
    pub team: String,
    #[serde(default = "default_ok")]
    pub status: String,
    #[serde(default)]
    pub duration_ms: i64,
    #[serde(default)]
    pub occurred_at: Option<i64>,
}
fn default_team() -> String {
    "platform".into()
}
fn default_ok() -> String {
    "ok".into()
}

pub async fn ingest_signal(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<IngestSignalInput>,
) -> ApiResult<(StatusCode, Json<ExternalSignal>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let sig = state
        .store
        .ingest_insight_signal(NewExternalSignal {
            project_id: project.id,
            source: input.source,
            kind: input.kind,
            team: input.team,
            status: input.status,
            duration_ms: input.duration_ms,
            occurred_at: input.occurred_at,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(sig)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateKpiInput {
    pub name: String,
    pub metric_key: String,
    pub target_value: f64,
    #[serde(default = "default_gte")]
    pub comparator: String,
    #[serde(default = "default_all")]
    pub team: String,
}
fn default_gte() -> String {
    "gte".into()
}
fn default_all() -> String {
    "all".into()
}

pub async fn list_kpis(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<InsightKpi>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_insight_kpis(project.id).await?))
}

pub async fn create_kpi(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateKpiInput>,
) -> ApiResult<(StatusCode, Json<InsightKpi>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    let kpi = state
        .store
        .create_insight_kpi(
            project.id,
            input.name,
            input.metric_key,
            input.target_value,
            input.comparator,
            input.team,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(kpi)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateReportInput {
    pub title: String,
    #[serde(default = "default_window")]
    pub window_days: i64,
}

pub async fn list_reports(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<InsightReport>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_insight_reports(project.id).await?))
}

pub async fn create_report(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateReportInput>,
) -> ApiResult<(StatusCode, Json<InsightReport>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let rep = state
        .store
        .create_insight_report(
            project.id,
            input.title,
            input.window_days,
            user.0.as_ref().map(|u| u.id),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(rep)))
}

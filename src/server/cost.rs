//! HTTP handlers for Phase 30: cloud, Kubernetes & AI cost management.

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::{ApiResult, load_project};
use super::{ApiError, AppState, CurrentUser, JsonBody};
use crate::access::Perm;
use crate::store::{
    AiUsageCost, CostAnomaly, CostBudget, CostRecommendation, CostRecord, NewAiUsageCost,
    NewCostRecord,
};

fn default_team() -> String {
    "platform".into()
}
fn default_env() -> String {
    "production".into()
}
fn default_util() -> f64 {
    50.0
}
fn default_obj() -> Value {
    json!({})
}
fn default_date() -> String {
    "2026-12-16".into()
}

pub async fn dashboard(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let dash = state.store.cost_dashboard(project.id).await?;
    Ok(Json(
        serde_json::to_value(dash).map_err(ApiError::internal)?,
    ))
}

#[derive(Deserialize)]
pub struct CostQuery {
    #[serde(default)]
    pub provider: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngestCostInput {
    pub provider: String,
    pub service_name: String,
    #[serde(default = "default_team")]
    pub team: String,
    #[serde(default = "default_env")]
    pub environment: String,
    #[serde(default)]
    pub namespace: String,
    #[serde(default)]
    pub cluster: String,
    #[serde(default)]
    pub cost_center: String,
    pub amount_usd: f64,
    #[serde(default)]
    pub usage_hours: f64,
    #[serde(default = "default_util")]
    pub cpu_pct: f64,
    #[serde(default = "default_util")]
    pub memory_pct: f64,
    #[serde(default)]
    pub resource_id: String,
    #[serde(default = "default_obj")]
    pub labels: Value,
    #[serde(default = "default_date")]
    pub period_date: String,
}

pub async fn list_records(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    Query(q): Query<CostQuery>,
) -> ApiResult<Json<Vec<CostRecord>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .list_cost_records(project.id, q.provider)
            .await?,
    ))
}

pub async fn ingest_record(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<IngestCostInput>,
) -> ApiResult<(StatusCode, Json<CostRecord>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let prov = input.provider.trim().to_ascii_lowercase();
    if !matches!(prov.as_str(), "aws" | "azure" | "gcp" | "kubernetes" | "ai") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "provider must be aws, azure, gcp, kubernetes or ai",
        ));
    }
    let rec = state
        .store
        .ingest_cost_record(NewCostRecord {
            project_id: project.id,
            provider: prov,
            service_name: input.service_name.trim().to_string(),
            team: input.team,
            environment: input.environment,
            namespace: input.namespace,
            cluster: input.cluster,
            cost_center: input.cost_center,
            amount_usd: input.amount_usd.max(0.0),
            usage_hours: input.usage_hours.max(0.0),
            cpu_pct: input.cpu_pct.clamp(0.0, 100.0),
            memory_pct: input.memory_pct.clamp(0.0, 100.0),
            resource_id: input.resource_id,
            labels: input.labels,
            period_date: input.period_date,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(rec)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordAiCostInput {
    pub provider: String,
    pub model: String,
    #[serde(default = "default_feat")]
    pub feature_name: String,
    #[serde(default = "default_team")]
    pub team: String,
    #[serde(default)]
    pub prompt_tokens: i64,
    #[serde(default)]
    pub completion_tokens: i64,
    #[serde(default)]
    pub gpu_hours: f64,
    #[serde(default)]
    pub cost_usd: Option<f64>,
}
fn default_feat() -> String {
    "assistant".into()
}

pub async fn list_ai_costs(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<AiUsageCost>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_ai_usage_costs(project.id).await?))
}

pub async fn record_ai_cost(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<RecordAiCostInput>,
) -> ApiResult<(StatusCode, Json<AiUsageCost>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let item = state
        .store
        .record_ai_usage_cost(NewAiUsageCost {
            project_id: project.id,
            provider: input.provider.trim().to_ascii_lowercase(),
            model: input.model.trim().to_string(),
            feature_name: input.feature_name,
            team: input.team,
            prompt_tokens: input.prompt_tokens,
            completion_tokens: input.completion_tokens,
            gpu_hours: input.gpu_hours,
            explicit_cost_usd: input.cost_usd,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(item)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateBudgetInput {
    pub name: String,
    #[serde(default = "default_scope")]
    pub scope_kind: String,
    #[serde(default)]
    pub scope_value: String,
    pub monthly_limit_usd: f64,
    #[serde(default = "default_alert_pct")]
    pub alert_at_pct: f64,
}
fn default_scope() -> String {
    "project".into()
}
fn default_alert_pct() -> f64 {
    80.0
}

pub async fn list_budgets(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<CostBudget>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_cost_budgets(project.id).await?))
}

pub async fn create_budget(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateBudgetInput>,
) -> ApiResult<(StatusCode, Json<CostBudget>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    let b = state
        .store
        .create_cost_budget(
            project.id,
            input.name.trim().to_string(),
            input.scope_kind,
            input.scope_value,
            input.monthly_limit_usd,
            input.alert_at_pct,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(b)))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvalBudgetsInput {
    #[serde(default = "default_dom")]
    pub day_of_month: i64,
}
fn default_dom() -> i64 {
    15
}

pub async fn evaluate_budgets(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<EvalBudgetsInput>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let alerts = state
        .store
        .evaluate_cost_budgets(project.id, input.day_of_month)
        .await?;
    let budgets = state.store.list_cost_budgets(project.id).await?;
    Ok(Json(json!({ "alerts": alerts, "budgets": budgets })))
}

pub async fn list_anomalies(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<CostAnomaly>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_cost_anomalies(project.id).await?))
}

pub async fn list_recommendations(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<CostRecommendation>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state.store.list_cost_recommendations(project.id).await?,
    ))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplyRecInput {
    #[serde(default)]
    pub action: String,
}

pub async fn apply_recommendation(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<ApplyRecInput>,
) -> ApiResult<Json<CostRecommendation>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let act = if input.action.trim().is_empty() {
        "automated_shutdown_scheduled".into()
    } else {
        input.action.trim().to_string()
    };
    Ok(Json(
        state
            .store
            .apply_cost_recommendation(project.id, id, act)
            .await?,
    ))
}

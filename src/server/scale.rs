//! HTTP handlers for Phase 36: enterprise HA, horizontal scaling, distributed execution,
//! multi-region replication, disaster recovery failover, and compliance reporting.

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::ApiResult;
use super::{ApiError, AppState, CurrentUser, JsonBody};
use crate::access::Perm;
use crate::store::{
    ClusterRegion, DrFailoverDrill, EnterpriseComplianceReport, HaClusterNode, NewClusterRegion,
    ScalingPolicy,
};

async fn require_org_admin(state: &AppState, user: &CurrentUser) -> ApiResult<i64> {
    let u = user
        .0
        .as_ref()
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "authentication required"))?;
    if !u.is_admin {
        let perms = state.store.org_perms(u.id).await?;
        if !perms.has(Perm::OrgSettingsManage) {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "admin required"));
        }
    }
    Ok(u.id)
}

fn default_region() -> String {
    "us-east-1".into()
}
fn default_zone() -> String {
    "a".into()
}
fn default_cap() -> i64 {
    10
}

pub async fn overview(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Value>> {
    require_org_admin(&state, &user).await?;
    let nodes = state.store.list_ha_nodes().await?;
    let policies = state.store.list_scaling_policies().await?;
    let regions = state.store.list_cluster_regions().await?;
    let reports = state.store.list_enterprise_compliance_reports().await?;
    Ok(Json(json!({
        "nodes": nodes,
        "policies": policies,
        "regions": regions,
        "complianceReports": reports,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeHeartbeatInput {
    pub node_id: String,
    #[serde(default = "default_region")]
    pub region: String,
    #[serde(default = "default_zone")]
    pub zone: String,
    #[serde(default)]
    pub endpoint_url: String,
    #[serde(default = "default_cap")]
    pub capacity: i64,
    #[serde(default)]
    pub active_tasks: i64,
}

pub async fn list_nodes(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<HaClusterNode>>> {
    require_org_admin(&state, &user).await?;
    Ok(Json(state.store.list_ha_nodes().await?))
}

pub async fn heartbeat_node(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<NodeHeartbeatInput>,
) -> ApiResult<(StatusCode, Json<HaClusterNode>)> {
    require_org_admin(&state, &user).await?;
    let node = state
        .store
        .upsert_ha_node(
            input.node_id.trim().to_string(),
            input.region,
            input.zone,
            input.endpoint_url,
            input.capacity,
            input.active_tasks,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(node)))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ElectLeaderInput {
    #[serde(default)]
    pub node_id: Option<String>,
}

pub async fn elect_leader(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<ElectLeaderInput>,
) -> ApiResult<Json<HaClusterNode>> {
    require_org_admin(&state, &user).await?;
    Ok(Json(state.store.elect_ha_leader(input.node_id).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScalingPolicyInput {
    pub name: String,
    #[serde(default = "default_pool")]
    pub target_pool: String,
    #[serde(default = "default_min")]
    pub min_replicas: i64,
    #[serde(default = "default_cap")]
    pub max_replicas: i64,
    #[serde(default = "default_ratio")]
    pub target_queue_ratio: f64,
}
fn default_pool() -> String {
    "runners".into()
}
fn default_min() -> i64 {
    1
}
fn default_ratio() -> f64 {
    2.0
}

pub async fn list_scaling(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<ScalingPolicy>>> {
    require_org_admin(&state, &user).await?;
    Ok(Json(state.store.list_scaling_policies().await?))
}

pub async fn upsert_scaling(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<ScalingPolicyInput>,
) -> ApiResult<(StatusCode, Json<ScalingPolicy>)> {
    require_org_admin(&state, &user).await?;
    let p = state
        .store
        .upsert_scaling_policy(
            input.name,
            input.target_pool,
            input.min_replicas,
            input.max_replicas,
            input.target_queue_ratio,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(p)))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvalScaleInput {
    #[serde(default)]
    pub queued_tasks: Option<i64>,
}

pub async fn evaluate_scaling(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<EvalScaleInput>,
) -> ApiResult<Json<Vec<Value>>> {
    require_org_admin(&state, &user).await?;
    Ok(Json(
        state
            .store
            .evaluate_horizontal_scaling(input.queued_tasks)
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpsertRegionInput {
    pub region_code: String,
    pub display_name: String,
    #[serde(default = "default_rep_role")]
    pub role: String,
    #[serde(default)]
    pub endpoint_url: String,
    #[serde(default)]
    pub replication_lag_ms: i64,
    #[serde(default = "default_rpo")]
    pub rpo_target_sec: i64,
    #[serde(default = "default_rto")]
    pub rto_target_sec: i64,
}
fn default_rep_role() -> String {
    "read_replica".into()
}
fn default_rpo() -> i64 {
    60
}
fn default_rto() -> i64 {
    300
}

pub async fn list_regions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<ClusterRegion>>> {
    require_org_admin(&state, &user).await?;
    Ok(Json(state.store.list_cluster_regions().await?))
}

pub async fn upsert_region(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<UpsertRegionInput>,
) -> ApiResult<(StatusCode, Json<ClusterRegion>)> {
    require_org_admin(&state, &user).await?;
    let r = state
        .store
        .upsert_cluster_region(NewClusterRegion {
            region_code: input.region_code.trim().to_string(),
            display_name: input.display_name,
            role: input.role,
            endpoint_url: input.endpoint_url,
            replication_lag_ms: input.replication_lag_ms,
            rpo_target_sec: input.rpo_target_sec,
            rto_target_sec: input.rto_target_sec,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(r)))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FailoverInput {
    #[serde(default)]
    pub notes: String,
}

pub async fn region_failover(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(region_code): Path<String>,
    JsonBody(input): JsonBody<FailoverInput>,
) -> ApiResult<Json<DrFailoverDrill>> {
    let uid = require_org_admin(&state, &user).await?;
    Ok(Json(
        state
            .store
            .promote_region_failover(region_code, input.notes, Some(uid))
            .await?,
    ))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DispatchInput {
    #[serde(default)]
    pub preferred_region: Option<String>,
}

pub async fn dispatch_work(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<DispatchInput>,
) -> ApiResult<Json<Value>> {
    require_org_admin(&state, &user).await?;
    Ok(Json(
        state
            .store
            .dispatch_distributed_work(input.preferred_region)
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GenComplianceInput {
    #[serde(default = "default_fw")]
    pub framework: String,
}
fn default_fw() -> String {
    "soc2".into()
}

pub async fn list_compliance(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<EnterpriseComplianceReport>>> {
    require_org_admin(&state, &user).await?;
    Ok(Json(
        state.store.list_enterprise_compliance_reports().await?,
    ))
}

pub async fn generate_compliance(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<GenComplianceInput>,
) -> ApiResult<(StatusCode, Json<EnterpriseComplianceReport>)> {
    let uid = require_org_admin(&state, &user).await?;
    let rep = state
        .store
        .generate_enterprise_compliance_report(input.framework, Some(uid))
        .await?;
    Ok((StatusCode::CREATED, Json(rep)))
}

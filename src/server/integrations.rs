//! HTTP handlers for Phase 33: external platform integrations, service orchestration, GraphQL,
//! OpenAPI discovery, and Terraform provider discovery/schema.

use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::{ApiResult, load_project};
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_slug};
use crate::access::Perm;
use crate::gitrepo::resolve_url;
use crate::integrations::{
    execute_graphql_query, format_provider_payload, openapi_descriptor,
    terraform_provider_descriptor, valid_provider,
};
use crate::store::{
    IntegrationDelivery, IntegrationOrchestration, NewIntegrationDelivery, NewPlatformIntegration,
    PlatformIntegration,
};

fn integ_secret_context(slug: &str) -> String {
    format!("platform-integration:{slug}")
}

fn default_category() -> String {
    "custom".into()
}
fn default_auth_kind() -> String {
    "bearer".into()
}
fn default_obj() -> Value {
    json!({})
}

pub async fn list_integrations(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<PlatformIntegration>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state.store.list_platform_integrations(project.id).await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreatePlatformIntegrationInput {
    pub slug: String,
    pub name: String,
    pub provider: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default = "default_auth_kind")]
    pub auth_kind: String,
    #[serde(default)]
    pub token_or_secret: String,
    #[serde(default = "default_obj")]
    pub config: Value,
}

pub async fn create_integration(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreatePlatformIntegrationInput>,
) -> ApiResult<(StatusCode, Json<PlatformIntegration>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    let slug = input.slug.trim().to_ascii_lowercase();
    if !valid_slug(&slug) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid slug"));
    }
    let provider = input.provider.trim().to_ascii_lowercase();
    if !valid_provider(&provider) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "unsupported integration provider",
        ));
    }
    let cipher = if input.token_or_secret.is_empty() {
        Vec::new()
    } else {
        state.secrets.seal(
            input.token_or_secret.as_bytes(),
            &integ_secret_context(&slug),
        )
    };
    let integ = state
        .store
        .create_platform_integration(NewPlatformIntegration {
            project_id: Some(project.id),
            slug,
            name: input.name.trim().to_string(),
            provider,
            category: input.category.trim().to_ascii_lowercase(),
            base_url: input.base_url.trim().to_string(),
            auth_kind: input.auth_kind,
            secret_ciphertext: cipher,
            config: input.config,
            created_by: user.0.as_ref().map(|u| u.id),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(integ)))
}

async fn build_safe_client(state: &AppState, url: &str) -> Result<reqwest::Client, String> {
    let resolved = resolve_url(url, state.config.remotes_allow_private).await?;
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(6))
        .user_agent("Bytewharf-Integration/1");
    if let Some((host, addrs)) = &resolved {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    builder.build().map_err(|e| format!("http client: {e}"))
}

pub async fn check_health(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<PlatformIntegration>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    let (integ, _) = state
        .store
        .get_platform_integration_with_secret(project.id, id)
        .await?;
    if integ.base_url.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "integration baseUrl is required for health check",
        ));
    }
    let client = build_safe_client(&state, &integ.base_url)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let (status, msg) = match client.get(&integ.base_url).send().await {
        Ok(r) if r.status().is_success() => ("healthy".into(), format!("HTTP {}", r.status())),
        Ok(r) => ("unhealthy".into(), format!("HTTP {}", r.status())),
        Err(e) => ("unreachable".into(), e.to_string()),
    };
    Ok(Json(
        state
            .store
            .update_platform_integration_health(project.id, id, status, msg)
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DispatchInput {
    #[serde(default = "default_act")]
    pub action_kind: String,
    #[serde(default)]
    pub path: String,
    #[serde(default = "default_obj")]
    pub params: Value,
    #[serde(default)]
    pub orchestration_id: Option<i64>,
}
fn default_act() -> String {
    "webhook".into()
}

pub async fn dispatch_action(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<DispatchInput>,
) -> ApiResult<Json<IntegrationDelivery>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let (integ, cipher) = state
        .store
        .get_platform_integration_with_secret(project.id, id)
        .await?;
    let base = integ.base_url.trim_end_matches('/');
    let target_url = if input.path.trim().is_empty() {
        base.to_string()
    } else {
        format!("{base}/{}", input.path.trim_start_matches('/'))
    };
    let client = build_safe_client(&state, &target_url)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let payload = format_provider_payload(&integ.provider, &input.action_kind, &input.params);
    let mut req = client.post(&target_url).json(&payload);
    if !cipher.is_empty()
        && let Ok(raw) = state
            .secrets
            .open(&cipher, &integ_secret_context(&integ.slug))
        && let Ok(secret_str) = String::from_utf8(raw)
    {
        req = req.bearer_auth(secret_str);
    }

    let t0 = Instant::now();
    let (code, ok, excerpt) = match req.send().await {
        Ok(resp) => {
            let st = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            (
                st.as_u16() as i64,
                st.is_success(),
                txt.chars().take(240).collect(),
            )
        }
        Err(e) => (0, false, e.to_string()),
    };
    let dur = t0.elapsed().as_millis() as i64;
    let delivery = state
        .store
        .record_integration_delivery(NewIntegrationDelivery {
            project_id: Some(project.id),
            integration_id: integ.id,
            orchestration_id: input.orchestration_id,
            action_kind: input.action_kind,
            target_url,
            status_code: code,
            success: ok,
            response_excerpt: excerpt,
            duration_ms: dur,
        })
        .await?;
    Ok(Json(delivery))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateOrchInput {
    pub integration_id: i64,
    pub name: String,
    pub event_trigger: String,
    pub action_kind: String,
    #[serde(default = "default_obj")]
    pub payload_template: Value,
}

pub async fn list_orchestrations(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<IntegrationOrchestration>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .list_integration_orchestrations(project.id)
            .await?,
    ))
}

pub async fn create_orchestration(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateOrchInput>,
) -> ApiResult<(StatusCode, Json<IntegrationOrchestration>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    state
        .store
        .get_platform_integration_with_secret(project.id, input.integration_id)
        .await?;
    let orch = state
        .store
        .create_integration_orchestration(
            project.id,
            input.integration_id,
            input.name,
            input.event_trigger,
            input.action_kind,
            input.payload_template,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(orch)))
}

pub async fn list_deliveries(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<IntegrationDelivery>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state.store.list_integration_deliveries(project.id).await?,
    ))
}

pub async fn openapi_json() -> Json<Value> {
    Json(openapi_descriptor())
}

pub async fn terraform_well_known() -> Json<Value> {
    Json(json!({
        "providers.v1": "/api/v1/terraform/providers/v1/"
    }))
}

pub async fn terraform_provider_schema() -> Json<Value> {
    Json(terraform_provider_descriptor())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GraphqlInput {
    pub query: String,
    #[serde(default)]
    pub project_slug: Option<String>,
}

pub async fn graphql_endpoint(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<GraphqlInput>,
) -> ApiResult<Json<Value>> {
    let mut proj_vals = Vec::new();
    let mut rel_vals = Vec::new();
    let mut cat_vals = Vec::new();

    if let Some(ref slug) = input.project_slug {
        let (project, _) = load_project(&state, &user, slug, Perm::Read).await?;
        proj_vals.push(serde_json::to_value(&project).map_err(ApiError::internal)?);
        let rels = state.store.list_releases(project.id).await?;
        for r in rels {
            rel_vals.push(serde_json::to_value(r).map_err(ApiError::internal)?);
        }
        let cats = state
            .store
            .list_catalog_entities(project.id, None, None, None, None)
            .await?;
        for c in cats {
            cat_vals.push(serde_json::to_value(c).map_err(ApiError::internal)?);
        }
    } else if let Some(u) = user.0.as_ref() {
        let projects = state.store.list_visible_projects(u.id, u.is_admin).await?;
        for p in projects {
            proj_vals.push(serde_json::to_value(p).map_err(ApiError::internal)?);
        }
    }

    Ok(Json(execute_graphql_query(
        &input.query,
        &proj_vals,
        &rel_vals,
        &cat_vals,
    )))
}

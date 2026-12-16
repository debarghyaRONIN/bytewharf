//! HTTP handlers for Phase 29: internal developer portal.

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::{ApiResult, load_project};
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_slug};
use crate::access::Perm;
use crate::portal::{analyze_dependency_graph, render_golden_path};
use crate::store::{
    CatalogDependency, CatalogEntity, NewCatalogEntity, NewPortalTemplate, NewPortalWorkflowRun,
    OnboardingTask, PortalTemplate, ScorecardEvalRecord, ScorecardRule,
};

fn default_kind_svc() -> String {
    "service".into()
}
fn default_lifecycle() -> String {
    "production".into()
}
fn default_tier() -> String {
    "tier-2".into()
}
fn default_arr() -> Value {
    json!([])
}
fn default_obj() -> Value {
    json!({})
}
fn default_true() -> bool {
    true
}

pub async fn analytics(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let a = state.store.portal_analytics(project.id).await?;
    Ok(Json(serde_json::to_value(a).map_err(ApiError::internal)?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogQuery {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub owner_team: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
}

pub async fn list_catalog(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    Query(q): Query<CatalogQuery>,
) -> ApiResult<Json<Vec<CatalogEntity>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .list_catalog_entities(project.id, q.kind, q.tier, q.owner_team, q.q)
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateEntityInput {
    pub slug: String,
    pub name: String,
    #[serde(default = "default_kind_svc")]
    pub kind: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub owner_team: String,
    #[serde(default = "default_lifecycle")]
    pub lifecycle: String,
    #[serde(default = "default_tier")]
    pub tier: String,
    #[serde(default)]
    pub repo_id: Option<i64>,
    #[serde(default)]
    pub endpoint_url: String,
    #[serde(default)]
    pub docs_markdown: String,
    #[serde(default = "default_arr")]
    pub tags: Value,
    #[serde(default = "default_arr")]
    pub links: Value,
    #[serde(default = "default_obj")]
    pub metadata: Value,
}

pub async fn create_entity(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateEntityInput>,
) -> ApiResult<(StatusCode, Json<CatalogEntity>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::CodeWrite).await?;
    let slug = input.slug.trim().to_ascii_lowercase();
    if !valid_slug(&slug) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid entity slug",
        ));
    }
    let kind = input.kind.trim().to_ascii_lowercase();
    if !matches!(
        kind.as_str(),
        "service" | "api" | "website" | "library" | "database" | "queue"
    ) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "kind must be service, api, website, library, database or queue",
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
    let ent = state
        .store
        .create_catalog_entity(NewCatalogEntity {
            project_id: project.id,
            slug,
            name: input.name.trim().to_string(),
            kind,
            description: input.description,
            owner_team: input.owner_team,
            owner_user_id: user.0.as_ref().map(|u| u.id),
            lifecycle: input.lifecycle,
            tier: input.tier,
            repo_id: input.repo_id,
            endpoint_url: input.endpoint_url,
            docs_markdown: input.docs_markdown,
            tags: input.tags,
            links: input.links,
            metadata: input.metadata,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(ent)))
}

pub async fn get_entity(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<CatalogEntity>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.get_catalog_entity(project.id, id).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateDocsInput {
    pub docs_markdown: String,
}

pub async fn update_entity_docs(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<UpdateDocsInput>,
) -> ApiResult<Json<CatalogEntity>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::CodeWrite).await?;
    Ok(Json(
        state
            .store
            .update_catalog_entity_docs(project.id, id, input.docs_markdown)
            .await?,
    ))
}

pub async fn delete_entity(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    state.store.delete_catalog_entity(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddDepInput {
    pub target_entity_id: i64,
    #[serde(default = "default_rel")]
    pub relation: String,
    #[serde(default)]
    pub notes: String,
}
fn default_rel() -> String {
    "depends_on".into()
}

pub async fn list_dependencies(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let _ = state.store.get_catalog_entity(project.id, id).await?;
    let deps = state.store.list_catalog_dependencies(project.id).await?;
    let edges: Vec<(i64, i64, String)> = deps
        .iter()
        .map(|d| (d.source_entity_id, d.target_entity_id, d.relation.clone()))
        .collect();
    let graph = analyze_dependency_graph(id, &edges);
    Ok(Json(json!({ "dependencies": deps, "graph": graph })))
}

pub async fn add_dependency(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<AddDepInput>,
) -> ApiResult<(StatusCode, Json<CatalogDependency>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::CodeWrite).await?;
    if id == input.target_entity_id {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "an entity cannot depend on itself",
        ));
    }
    state.store.get_catalog_entity(project.id, id).await?;
    state
        .store
        .get_catalog_entity(project.id, input.target_entity_id)
        .await?;
    let dep = state
        .store
        .add_catalog_dependency(
            project.id,
            id,
            input.target_entity_id,
            input.relation,
            input.notes,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(dep)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateTemplateInput {
    pub slug: String,
    pub name: String,
    #[serde(default = "default_kind_svc")]
    pub category: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub is_golden_path: bool,
    #[serde(default = "default_arr")]
    pub parameters: Value,
    #[serde(default = "default_obj")]
    pub blueprint: Value,
}

pub async fn list_templates(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<PortalTemplate>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_portal_templates(project.id).await?))
}

pub async fn create_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateTemplateInput>,
) -> ApiResult<(StatusCode, Json<PortalTemplate>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::CodeWrite).await?;
    let slug = input.slug.trim().to_ascii_lowercase();
    if !valid_slug(&slug) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid template slug",
        ));
    }
    let tpl = state
        .store
        .create_portal_template(NewPortalTemplate {
            project_id: project.id,
            slug,
            name: input.name.trim().to_string(),
            category: input.category,
            description: input.description,
            is_golden_path: input.is_golden_path,
            parameters: input.parameters,
            blueprint: input.blueprint,
            created_by: user.0.as_ref().map(|u| u.id),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(tpl)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecuteTemplateInput {
    #[serde(default = "default_obj")]
    pub params: Value,
    #[serde(default = "default_true")]
    pub register_entity: bool,
}

pub async fn execute_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<ExecuteTemplateInput>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let tpl = state.store.get_portal_template(project.id, id).await?;
    let rendered = render_golden_path(&tpl.slug, &tpl.blueprint, &input.params);
    let mut created_entity: Option<CatalogEntity> = None;

    if input.register_entity {
        let svc_name = rendered["serviceName"]
            .as_str()
            .unwrap_or(&tpl.slug)
            .to_string();
        let slug: String = svc_name
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let owner = rendered["ownerTeam"]
            .as_str()
            .unwrap_or("platform-eng")
            .to_string();
        let docs = rendered["generatedFiles"]["README.md"]
            .as_str()
            .unwrap_or("")
            .to_string();
        if let Ok(ent) = state
            .store
            .create_catalog_entity(NewCatalogEntity {
                project_id: project.id,
                slug,
                name: svc_name,
                kind: if tpl.category == "infrastructure" {
                    "database".into()
                } else {
                    "service".into()
                },
                description: format!("Scaffolded via Golden Path template '{}'", tpl.name),
                owner_team: owner,
                owner_user_id: user.0.as_ref().map(|u| u.id),
                lifecycle: "production".into(),
                tier: "tier-2".into(),
                repo_id: None,
                endpoint_url: input
                    .params
                    .get("endpointUrl")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                docs_markdown: docs,
                tags: json!([tpl.category, "golden-path"]),
                links: json!([]),
                metadata: json!({ "template": tpl.slug }),
            })
            .await
        {
            created_entity = Some(ent);
        }
    }

    let wf = state
        .store
        .record_portal_workflow(NewPortalWorkflowRun {
            project_id: project.id,
            template_id: tpl.id,
            entity_id: created_entity.as_ref().map(|e| e.id),
            kind: tpl.category,
            params: input.params,
            output: rendered,
            duration_ms: 12,
            triggered_by: user.0.as_ref().map(|u| u.id),
        })
        .await?;
    Ok(Json(json!({ "workflow": wf, "entity": created_entity })))
}

pub async fn list_workflows(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let runs = state.store.list_portal_workflows(project.id).await?;
    Ok(Json(
        serde_json::to_value(runs).map_err(ApiError::internal)?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateRuleInput {
    pub name: String,
    #[serde(default = "default_rel_cat")]
    pub category: String,
    pub check_kind: String,
    #[serde(default = "default_weight")]
    pub weight: i64,
    #[serde(default = "default_true")]
    pub required: bool,
}
fn default_rel_cat() -> String {
    "reliability".into()
}
fn default_weight() -> i64 {
    25
}

pub async fn list_scorecard_rules(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ScorecardRule>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_scorecard_rules(project.id).await?))
}

pub async fn create_scorecard_rule(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateRuleInput>,
) -> ApiResult<(StatusCode, Json<ScorecardRule>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    if !matches!(
        input.check_kind.as_str(),
        "has_owner" | "has_docs" | "has_endpoint" | "tier1_slo" | "security_clean" | "has_repo"
    ) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid checkKind"));
    }
    let rule = state
        .store
        .create_scorecard_rule(
            project.id,
            input.name.trim().to_string(),
            input.category,
            input.check_kind,
            input.weight,
            input.required,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(rule)))
}

pub async fn evaluate_entity_scorecard(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<ScorecardEvalRecord>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    Ok(Json(
        state
            .store
            .evaluate_entity_scorecard(project.id, id)
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateOnboardingInput {
    pub title: String,
    #[serde(default = "default_setup")]
    pub category: String,
    #[serde(default)]
    pub description: String,
}
fn default_setup() -> String {
    "setup".into()
}

pub async fn list_onboarding(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<OnboardingTask>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_onboarding_tasks(project.id).await?))
}

pub async fn create_onboarding(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateOnboardingInput>,
) -> ApiResult<(StatusCode, Json<OnboardingTask>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::CodeWrite).await?;
    let task = state
        .store
        .create_onboarding_task(
            project.id,
            user.0.as_ref().map(|u| u.id),
            input.title.trim().to_string(),
            input.category,
            input.description,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(task)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToggleOnboardingInput {
    pub completed: bool,
}

pub async fn update_onboarding(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<ToggleOnboardingInput>,
) -> ApiResult<Json<OnboardingTask>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .complete_onboarding_task(project.id, id, input.completed)
            .await?,
    ))
}

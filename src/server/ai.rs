//! HTTP handlers for Phase 35: AI & autonomous delivery, Marketplace, HITL, Knowledge Graph,
//! Execution Policies & MCP Server endpoint (`/api/v1/mcp`).

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::{ApiResult, load_project};
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_slug};
use crate::access::Perm;
use crate::ai::{
    AgentPolicyRules, evaluate_agent_guardrails, marketplace_catalog, mcp_tools_manifest,
    synthesize_sdlc_agent,
};
use crate::store::{
    AiAgentAuditEvent, AiAgentDef, AiAgentPolicy, AiAgentRun, AiMcpServer, NewAiAgentDef,
    NewAiAgentRun, now_millis,
};

fn default_scopes() -> Vec<String> {
    vec!["read".into(), "analyze".into(), "suggest".into()]
}
fn default_true() -> bool {
    true
}
fn default_env() -> String {
    "staging".into()
}
fn default_action() -> String {
    "analyze".into()
}
fn default_arr() -> Value {
    json!([])
}

pub async fn marketplace() -> Json<Vec<Value>> {
    Json(marketplace_catalog())
}

pub async fn get_policy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<AiAgentPolicy>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.get_ai_agent_policy(project.id).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateAgentPolicyInput {
    pub allow_auto_deploy: bool,
    pub allow_auto_rollback: bool,
    pub allow_code_patches: bool,
    pub require_human_approval_for_prod: bool,
    #[serde(default = "default_max_act")]
    pub max_actions_per_run: i64,
    #[serde(default = "default_scopes")]
    pub allowed_scopes: Vec<String>,
}
fn default_max_act() -> i64 {
    5
}

pub async fn update_policy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<UpdateAgentPolicyInput>,
) -> ApiResult<Json<AiAgentPolicy>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    let rules = AgentPolicyRules {
        allow_auto_deploy: input.allow_auto_deploy,
        allow_auto_rollback: input.allow_auto_rollback,
        allow_code_patches: input.allow_code_patches,
        require_human_approval_for_prod: input.require_human_approval_for_prod,
        max_actions_per_run: input.max_actions_per_run,
        allowed_scopes: input.allowed_scopes,
    };
    Ok(Json(
        state
            .store
            .set_ai_agent_policy(project.id, rules, user.0.as_ref().map(|u| u.id))
            .await?,
    ))
}

pub async fn list_agents(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<AiAgentDef>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_ai_agents(project.id).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateAgentInput {
    pub slug: String,
    pub name: String,
    pub role_kind: String,
    #[serde(default = "default_src")]
    pub source: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_scopes")]
    pub allowed_scopes: Vec<String>,
    #[serde(default = "default_true")]
    pub requires_approval: bool,
    #[serde(default)]
    pub endpoint_url: String,
}
fn default_src() -> String {
    "custom".into()
}

pub async fn create_agent(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateAgentInput>,
) -> ApiResult<(StatusCode, Json<AiAgentDef>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    let slug = input.slug.trim().to_ascii_lowercase();
    if !valid_slug(&slug) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid agent slug"));
    }
    let agent = state
        .store
        .install_or_create_ai_agent(NewAiAgentDef {
            project_id: project.id,
            slug,
            name: input.name.trim().to_string(),
            role_kind: input.role_kind,
            source: input.source,
            description: input.description,
            allowed_scopes: input.allowed_scopes,
            requires_approval: input.requires_approval,
            endpoint_url: input.endpoint_url,
            created_by: user.0.as_ref().map(|u| u.id),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(agent)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunAgentInput {
    pub agent_slug: String,
    pub prompt: String,
    #[serde(default = "default_action")]
    pub action: String,
    #[serde(default = "default_env")]
    pub target_env: String,
}

async fn execute_agent_internal(
    state: &AppState,
    project_id: i64,
    agent_slug: &str,
    prompt: &str,
    action: &str,
    target_env: &str,
    user_id: Option<i64>,
) -> ApiResult<AiAgentRun> {
    let policy = state.store.get_ai_agent_policy(project_id).await?;
    let policy_rules = AgentPolicyRules::from(&policy);
    let agent = state
        .store
        .find_ai_agent_by_slug(project_id, agent_slug.into())
        .await
        .ok();
    let (agent_id, role_kind, scopes, req_app) = match &agent {
        Some(a) => (
            Some(a.id),
            a.role_kind.clone(),
            a.allowed_scopes.clone(),
            a.requires_approval,
        ),
        None => (
            None,
            if agent_slug == "assistant" {
                "assistant".into()
            } else {
                agent_slug.into()
            },
            policy.allowed_scopes.clone(),
            false,
        ),
    };

    let (permitted, needs_hil, reason) =
        evaluate_agent_guardrails(&policy_rules, &scopes, action, target_env, req_app);
    let ctx = state.store.retrieve_sdlc_context(project_id).await?;
    let (md, proposed) = synthesize_sdlc_agent(&role_kind, prompt, &ctx);

    let (status, finished_at) = if !permitted {
        ("blocked_policy", Some(now_millis()))
    } else if needs_hil {
        ("pending_approval", None)
    } else {
        ("completed", Some(now_millis()))
    };

    let run = state
        .store
        .record_ai_agent_run(
            NewAiAgentRun {
                project_id,
                agent_id,
                agent_slug: agent_slug.into(),
                task_kind: action.into(),
                prompt: prompt.into(),
                target_env: target_env.into(),
                context: ctx,
                status: status.into(),
                output_markdown: md,
                proposed_actions: Value::Array(proposed),
                created_by: user_id,
                finished_at,
            },
            status.into(),
            reason,
        )
        .await?;
    Ok(run)
}

pub async fn invoke_agent(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<RunAgentInput>,
) -> ApiResult<Json<AiAgentRun>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let run = execute_agent_internal(
        &state,
        project.id,
        input.agent_slug.trim(),
        input.prompt.trim(),
        input.action.trim(),
        input.target_env.trim(),
        user.0.as_ref().map(|u| u.id),
    )
    .await?;
    Ok(Json(run))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApproveRunInput {
    pub approved: bool,
}

pub async fn approve_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<ApproveRunInput>,
) -> ApiResult<Json<AiAgentRun>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesApprove).await?;
    Ok(Json(
        state
            .store
            .approve_ai_agent_run(
                project.id,
                id,
                user.0.as_ref().map(|u| u.id),
                input.approved,
            )
            .await?,
    ))
}

pub async fn list_runs(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<AiAgentRun>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_ai_agent_runs(project.id).await?))
}

pub async fn list_audit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<AiAgentAuditEvent>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::AuditRead).await?;
    Ok(Json(state.store.list_ai_agent_audit(project.id).await?))
}

pub async fn knowledge_graph(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.retrieve_sdlc_context(project.id).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddGraphEdgeInput {
    pub from_key: String,
    pub to_key: String,
    pub relation: String,
}

pub async fn add_graph_edge(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<AddGraphEdgeInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    state
        .store
        .upsert_sdlc_graph_edge(project.id, input.from_key, input.to_key, input.relation)
        .await?;
    Ok((StatusCode::CREATED, Json(json!({ "ok": true }))))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterMcpInput {
    pub slug: String,
    pub name: String,
    #[serde(default = "default_tp")]
    pub transport: String,
    #[serde(default)]
    pub endpoint_url: String,
    #[serde(default = "default_arr")]
    pub tools: Value,
}
fn default_tp() -> String {
    "http".into()
}

pub async fn list_mcp_servers(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<AiMcpServer>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_mcp_servers(project.id).await?))
}

pub async fn register_mcp_server(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<RegisterMcpInput>,
) -> ApiResult<(StatusCode, Json<AiMcpServer>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    let slug = input.slug.trim().to_ascii_lowercase();
    if !valid_slug(&slug) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "invalid MCP slug"));
    }
    let srv = state
        .store
        .register_mcp_server(
            project.id,
            slug,
            input.name,
            input.transport,
            input.endpoint_url,
            input.tools,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(srv)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpRpcRequest {
    pub jsonrpc: Option<String>,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default = "default_arr")]
    pub params: Value,
}

pub async fn mcp_rpc(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(req): JsonBody<McpRpcRequest>,
) -> ApiResult<Json<Value>> {
    let _ = &req.jsonrpc;
    let id = req.id.unwrap_or_else(|| json!(1));
    let result = match req.method.as_str() {
        "initialize" => json!({
            "protocolVersion": "2024-11-05",
            "serverInfo": { "name": "bytewharf-mcp", "version": "1.0.0" },
            "capabilities": { "tools": {} }
        }),
        "tools/list" => json!({ "tools": mcp_tools_manifest() }),
        "tools/call" => {
            let name = req
                .params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let slug = args
                .get("projectSlug")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let (project, _) = load_project(&state, &user, slug, Perm::Read).await?;
            match name {
                "query_sdlc_graph" => {
                    let ctx = state.store.retrieve_sdlc_context(project.id).await?;
                    json!({ "content": [{ "type": "text", "text": ctx.to_string() }] })
                }
                "run_autonomous_agent" => {
                    let (project, _) =
                        load_project(&state, &user, slug, Perm::PipelinesRun).await?;
                    let agent_slug = args
                        .get("agentSlug")
                        .and_then(|v| v.as_str())
                        .unwrap_or("assistant");
                    let prompt = args.get("prompt").and_then(|v| v.as_str()).unwrap_or("");
                    let run = execute_agent_internal(
                        &state,
                        project.id,
                        agent_slug,
                        prompt,
                        "analyze",
                        "staging",
                        user.0.as_ref().map(|u| u.id),
                    )
                    .await?;
                    json!({ "content": [{ "type": "text", "text": run.output_markdown }] })
                }
                other => {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        format!("unknown MCP tool '{other}'"),
                    ));
                }
            }
        }
        other => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("unsupported MCP method '{other}'"),
            ));
        }
    };
    Ok(Json(
        json!({ "jsonrpc": "2.0", "id": id, "result": result }),
    ))
}

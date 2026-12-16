//! Store operations for Phase 35: AI & autonomous software delivery, MCP registry, agent
//! marketplace, execution policies, human-in-the-loop approvals, auditing & SDLC knowledge graph.

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Result, Store, StoreError, now_millis};
use crate::ai::AgentPolicyRules;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiAgentPolicy {
    pub project_id: i64,
    pub allow_auto_deploy: bool,
    pub allow_auto_rollback: bool,
    pub allow_code_patches: bool,
    pub require_human_approval_for_prod: bool,
    pub max_actions_per_run: i64,
    pub allowed_scopes: Vec<String>,
    pub updated_at: i64,
}

impl From<&AiAgentPolicy> for AgentPolicyRules {
    fn from(p: &AiAgentPolicy) -> Self {
        Self {
            allow_auto_deploy: p.allow_auto_deploy,
            allow_auto_rollback: p.allow_auto_rollback,
            allow_code_patches: p.allow_code_patches,
            require_human_approval_for_prod: p.require_human_approval_for_prod,
            max_actions_per_run: p.max_actions_per_run,
            allowed_scopes: p.allowed_scopes.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiAgentDef {
    pub id: i64,
    pub project_id: i64,
    pub slug: String,
    pub name: String,
    pub role_kind: String,
    pub source: String,
    pub description: String,
    pub allowed_scopes: Vec<String>,
    pub requires_approval: bool,
    pub endpoint_url: String,
    pub enabled: bool,
    pub created_at: i64,
}

pub struct NewAiAgentDef {
    pub project_id: i64,
    pub slug: String,
    pub name: String,
    pub role_kind: String,
    pub source: String,
    pub description: String,
    pub allowed_scopes: Vec<String>,
    pub requires_approval: bool,
    pub endpoint_url: String,
    pub created_by: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiAgentRun {
    pub id: i64,
    pub project_id: i64,
    pub agent_id: Option<i64>,
    pub agent_slug: String,
    pub task_kind: String,
    pub prompt: String,
    pub target_env: String,
    pub context: Value,
    pub status: String,
    pub output_markdown: String,
    pub proposed_actions: Value,
    pub approved_by: Option<i64>,
    pub created_by: Option<i64>,
    pub created_at: i64,
    pub finished_at: Option<i64>,
}

pub struct NewAiAgentRun {
    pub project_id: i64,
    pub agent_id: Option<i64>,
    pub agent_slug: String,
    pub task_kind: String,
    pub prompt: String,
    pub target_env: String,
    pub context: Value,
    pub status: String,
    pub output_markdown: String,
    pub proposed_actions: Value,
    pub created_by: Option<i64>,
    pub finished_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiAgentAuditEvent {
    pub id: i64,
    pub project_id: i64,
    pub run_id: Option<i64>,
    pub agent_slug: String,
    pub actor_id: Option<i64>,
    pub action: String,
    pub decision: String,
    pub detail: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiMcpServer {
    pub id: i64,
    pub project_id: i64,
    pub slug: String,
    pub name: String,
    pub transport: String,
    pub endpoint_url: String,
    pub tools: Value,
    pub status: String,
    pub created_at: i64,
}

fn agent_row(r: &Row) -> rusqlite::Result<AiAgentDef> {
    let sc_s: String = r.get(7)?;
    Ok(AiAgentDef {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        role_kind: r.get(4)?,
        source: r.get(5)?,
        description: r.get(6)?,
        allowed_scopes: serde_json::from_str(&sc_s).unwrap_or_default(),
        requires_approval: r.get::<_, i64>(8)? != 0,
        endpoint_url: r.get(9)?,
        enabled: r.get::<_, i64>(10)? != 0,
        created_at: r.get(11)?,
    })
}

fn run_row(r: &Row) -> rusqlite::Result<AiAgentRun> {
    let ctx_s: String = r.get(7)?;
    let act_s: String = r.get(10)?;
    Ok(AiAgentRun {
        id: r.get(0)?,
        project_id: r.get(1)?,
        agent_id: r.get(2)?,
        agent_slug: r.get(3)?,
        task_kind: r.get(4)?,
        prompt: r.get(5)?,
        target_env: r.get(6)?,
        context: serde_json::from_str(&ctx_s).unwrap_or_else(|_| json!({})),
        status: r.get(8)?,
        output_markdown: r.get(9)?,
        proposed_actions: serde_json::from_str(&act_s).unwrap_or_else(|_| json!([])),
        approved_by: r.get(11)?,
        created_by: r.get(12)?,
        created_at: r.get(13)?,
        finished_at: r.get(14)?,
    })
}

impl Store {
    pub async fn get_ai_agent_policy(&self, project_id: i64) -> Result<AiAgentPolicy> {
        self.call(move |conn| {
            let row = conn
                .query_row(
                    "SELECT project_id, allow_auto_deploy, allow_auto_rollback, allow_code_patches, require_human_approval_for_prod, max_actions_per_run, allowed_scopes_json, updated_at
                     FROM ai_agent_policies WHERE project_id = ?1",
                    [project_id],
                    |r| {
                        let ss: String = r.get(6)?;
                        Ok(AiAgentPolicy {
                            project_id: r.get(0)?,
                            allow_auto_deploy: r.get::<_, i64>(1)? != 0,
                            allow_auto_rollback: r.get::<_, i64>(2)? != 0,
                            allow_code_patches: r.get::<_, i64>(3)? != 0,
                            require_human_approval_for_prod: r.get::<_, i64>(4)? != 0,
                            max_actions_per_run: r.get(5)?,
                            allowed_scopes: serde_json::from_str(&ss).unwrap_or_default(),
                            updated_at: r.get(7)?,
                        })
                    },
                )
                .optional()?;
            Ok(row.unwrap_or_else(|| {
                let d = AgentPolicyRules::default();
                AiAgentPolicy {
                    project_id,
                    allow_auto_deploy: d.allow_auto_deploy,
                    allow_auto_rollback: d.allow_auto_rollback,
                    allow_code_patches: d.allow_code_patches,
                    require_human_approval_for_prod: d.require_human_approval_for_prod,
                    max_actions_per_run: d.max_actions_per_run,
                    allowed_scopes: d.allowed_scopes,
                    updated_at: 0,
                }
            }))
        })
        .await
    }

    pub async fn set_ai_agent_policy(
        &self,
        project_id: i64,
        rules: AgentPolicyRules,
        updated_by: Option<i64>,
    ) -> Result<AiAgentPolicy> {
        self.call(move |conn| {
            let now = now_millis();
            let ss = serde_json::to_string(&rules.allowed_scopes).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO ai_agent_policies (project_id, allow_auto_deploy, allow_auto_rollback, allow_code_patches, require_human_approval_for_prod, max_actions_per_run, allowed_scopes_json, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(project_id) DO UPDATE SET
                   allow_auto_deploy = excluded.allow_auto_deploy,
                   allow_auto_rollback = excluded.allow_auto_rollback,
                   allow_code_patches = excluded.allow_code_patches,
                   require_human_approval_for_prod = excluded.require_human_approval_for_prod,
                   max_actions_per_run = excluded.max_actions_per_run,
                   allowed_scopes_json = excluded.allowed_scopes_json,
                   updated_by = excluded.updated_by,
                   updated_at = excluded.updated_at",
                params![
                    project_id,
                    i64::from(rules.allow_auto_deploy),
                    i64::from(rules.allow_auto_rollback),
                    i64::from(rules.allow_code_patches),
                    i64::from(rules.require_human_approval_for_prod),
                    rules.max_actions_per_run.max(1),
                    ss,
                    updated_by,
                    now
                ],
            )?;
            Ok(AiAgentPolicy {
                project_id,
                allow_auto_deploy: rules.allow_auto_deploy,
                allow_auto_rollback: rules.allow_auto_rollback,
                allow_code_patches: rules.allow_code_patches,
                require_human_approval_for_prod: rules.require_human_approval_for_prod,
                max_actions_per_run: rules.max_actions_per_run.max(1),
                allowed_scopes: rules.allowed_scopes,
                updated_at: now,
            })
        })
        .await
    }

    pub async fn install_or_create_ai_agent(&self, input: NewAiAgentDef) -> Result<AiAgentDef> {
        self.call(move |conn| {
            let now = now_millis();
            let ss = serde_json::to_string(&input.allowed_scopes).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO ai_agents (project_id, slug, name, role_kind, source, description, allowed_scopes_json, requires_approval, endpoint_url, enabled, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10, ?11)",
                params![
                    input.project_id,
                    input.slug,
                    input.name,
                    input.role_kind,
                    input.source,
                    input.description,
                    ss,
                    i64::from(input.requires_approval),
                    input.endpoint_url,
                    input.created_by,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, slug, name, role_kind, source, description, allowed_scopes_json, requires_approval, endpoint_url, enabled, created_at
                 FROM ai_agents WHERE id = ?1",
                [id],
                agent_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_ai_agents(&self, project_id: i64) -> Result<Vec<AiAgentDef>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, slug, name, role_kind, source, description, allowed_scopes_json, requires_approval, endpoint_url, enabled, created_at
                 FROM ai_agents WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], agent_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn find_ai_agent_by_slug(&self, project_id: i64, slug: String) -> Result<AiAgentDef> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, slug, name, role_kind, source, description, allowed_scopes_json, requires_approval, endpoint_url, enabled, created_at
                 FROM ai_agents WHERE project_id = ?1 AND slug = ?2",
                params![project_id, slug],
                agent_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Retrieves live cross-module SDLC context and updates SDLC knowledge graph nodes/edges.
    pub async fn retrieve_sdlc_context(&self, project_id: i64) -> Result<Value> {
        self.call(move |conn| {
            let now = now_millis();
            let open_vulns: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM security_findings WHERE project_id = ?1 AND status = 'open' AND severity IN ('critical', 'high')",
                    [project_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let open_inc: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM obs_incidents WHERE project_id = ?1 AND status != 'resolved'",
                    [project_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let stale_flags: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM feature_flags WHERE project_id = ?1 AND lifecycle_status = 'stale'",
                    [project_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let pot_savings: f64 = conn
                .query_row(
                    "SELECT COALESCE(SUM(estimated_save_usd), 0.0) FROM cost_recommendations WHERE project_id = ?1 AND status = 'open'",
                    [project_id],
                    |r| r.get(0),
                )
                .unwrap_or(0.0);

            // Sync catalog entities & repos into SDLC Knowledge Graph
            {
                let mut stmt = conn.prepare(
                    "SELECT slug, name, kind FROM catalog_entities WHERE project_id = ?1",
                )?;
                if let Ok(rows) = stmt.query_map([project_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                }) {
                    for row in rows.flatten() {
                        let key = format!("entity:{}", row.0);
                        let _ = conn.execute(
                            "INSERT INTO sdlc_graph_nodes (project_id, node_key, kind, label, metadata_json, updated_at)
                             VALUES (?1, ?2, ?3, ?4, '{}', ?5)
                             ON CONFLICT(project_id, node_key) DO UPDATE SET label = excluded.label, updated_at = excluded.updated_at",
                            params![project_id, key, row.2, row.1, now],
                        );
                    }
                }
            }

            let mut nodes = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT node_key, kind, label, metadata_json FROM sdlc_graph_nodes WHERE project_id = ?1 ORDER BY id DESC LIMIT 100",
                )?;
                let rows = stmt.query_map([project_id], |r| {
                    Ok(json!({
                        "key": r.get::<_, String>(0)?,
                        "kind": r.get::<_, String>(1)?,
                        "label": r.get::<_, String>(2)?,
                    }))
                })?;
                for row in rows.flatten() {
                    nodes.push(row);
                }
            }
            let mut edges = Vec::new();
            {
                let mut stmt = conn.prepare(
                    "SELECT from_key, to_key, relation FROM sdlc_graph_edges WHERE project_id = ?1 LIMIT 200",
                )?;
                let rows = stmt.query_map([project_id], |r| {
                    Ok(json!({
                        "from": r.get::<_, String>(0)?,
                        "to": r.get::<_, String>(1)?,
                        "relation": r.get::<_, String>(2)?,
                    }))
                })?;
                for row in rows.flatten() {
                    edges.push(row);
                }
            }

            Ok(json!({
                "openCriticalHighVulns": open_vulns,
                "openIncidents": open_inc,
                "staleFlags": stale_flags,
                "potentialSavingsUsd": pot_savings,
                "graphNodesCount": nodes.len(),
                "graphNodes": nodes,
                "graphEdges": edges,
            }))
        })
        .await
    }

    pub async fn upsert_sdlc_graph_edge(
        &self,
        project_id: i64,
        from_key: String,
        to_key: String,
        relation: String,
    ) -> Result<()> {
        self.call(move |conn| {
            let now = now_millis();
            for key in [&from_key, &to_key] {
                let kind = key.split(':').next().unwrap_or("resource");
                conn.execute(
                    "INSERT OR IGNORE INTO sdlc_graph_nodes (project_id, node_key, kind, label, metadata_json, updated_at)
                     VALUES (?1, ?2, ?3, ?2, '{}', ?4)",
                    params![project_id, key, kind, now],
                )?;
            }
            conn.execute(
                "INSERT OR IGNORE INTO sdlc_graph_edges (project_id, from_key, to_key, relation, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![project_id, from_key, to_key, relation, now],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn record_ai_agent_run(
        &self,
        run_in: NewAiAgentRun,
        audit_decision: String,
        audit_detail: String,
    ) -> Result<AiAgentRun> {
        self.call(move |conn| {
            let now = now_millis();
            let cs = serde_json::to_string(&run_in.context).unwrap_or_else(|_| "{}".into());
            let ps =
                serde_json::to_string(&run_in.proposed_actions).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO ai_agent_runs (project_id, agent_id, agent_slug, task_kind, prompt, target_env, context_json, status, output_markdown, proposed_actions_json, created_by, created_at, finished_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    run_in.project_id,
                    run_in.agent_id,
                    run_in.agent_slug,
                    run_in.task_kind,
                    run_in.prompt,
                    run_in.target_env,
                    cs,
                    run_in.status,
                    run_in.output_markdown,
                    ps,
                    run_in.created_by,
                    now,
                    run_in.finished_at
                ],
            )?;
            let id = conn.last_insert_rowid();
            let _ = conn.execute(
                "INSERT INTO ai_agent_audit (project_id, run_id, agent_slug, actor_id, action, decision, detail, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    run_in.project_id,
                    id,
                    run_in.agent_slug,
                    run_in.created_by,
                    run_in.task_kind,
                    audit_decision,
                    audit_detail,
                    now
                ],
            );
            conn.query_row(
                "SELECT id, project_id, agent_id, agent_slug, task_kind, prompt, target_env, context_json, status, output_markdown, proposed_actions_json, approved_by, created_by, created_at, finished_at
                 FROM ai_agent_runs WHERE id = ?1",
                [id],
                run_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn approve_ai_agent_run(
        &self,
        project_id: i64,
        run_id: i64,
        approver_id: Option<i64>,
        approved: bool,
    ) -> Result<AiAgentRun> {
        self.call(move |conn| {
            let now = now_millis();
            let status = if approved { "approved" } else { "rejected" };
            let changed = conn.execute(
                "UPDATE ai_agent_runs SET status = ?1, approved_by = ?2, finished_at = ?3
                 WHERE project_id = ?4 AND id = ?5 AND status = 'pending_approval'",
                params![status, approver_id, now, project_id, run_id],
            )?;
            if changed == 0 {
                return Err(StoreError::Conflict);
            }
            let slug: String = conn.query_row(
                "SELECT agent_slug FROM ai_agent_runs WHERE id = ?1",
                [run_id],
                |r| r.get(0),
            )?;
            let _ = conn.execute(
                "INSERT INTO ai_agent_audit (project_id, run_id, agent_slug, actor_id, action, decision, detail, created_at)
                 VALUES (?1, ?2, ?3, ?4, 'hitl_review', ?5, 'human operator decision', ?6)",
                params![project_id, run_id, slug, approver_id, status, now],
            );
            conn.query_row(
                "SELECT id, project_id, agent_id, agent_slug, task_kind, prompt, target_env, context_json, status, output_markdown, proposed_actions_json, approved_by, created_by, created_at, finished_at
                 FROM ai_agent_runs WHERE id = ?1",
                [run_id],
                run_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_ai_agent_runs(&self, project_id: i64) -> Result<Vec<AiAgentRun>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, agent_id, agent_slug, task_kind, prompt, target_env, context_json, status, output_markdown, proposed_actions_json, approved_by, created_by, created_at, finished_at
                 FROM ai_agent_runs WHERE project_id = ?1 ORDER BY id DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([project_id], run_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn list_ai_agent_audit(&self, project_id: i64) -> Result<Vec<AiAgentAuditEvent>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, run_id, agent_slug, actor_id, action, decision, detail, created_at
                 FROM ai_agent_audit WHERE project_id = ?1 ORDER BY id DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                Ok(AiAgentAuditEvent {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    run_id: r.get(2)?,
                    agent_slug: r.get(3)?,
                    actor_id: r.get(4)?,
                    action: r.get(5)?,
                    decision: r.get(6)?,
                    detail: r.get(7)?,
                    created_at: r.get(8)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn register_mcp_server(
        &self,
        project_id: i64,
        slug: String,
        name: String,
        transport: String,
        endpoint_url: String,
        tools: Value,
    ) -> Result<AiMcpServer> {
        self.call(move |conn| {
            let now = now_millis();
            let ts = serde_json::to_string(&tools).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO ai_mcp_servers (project_id, slug, name, transport, endpoint_url, tools_json, status, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'configured', ?7)",
                params![project_id, slug, name, transport, endpoint_url, ts, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, slug, name, transport, endpoint_url, tools_json, status, created_at
                 FROM ai_mcp_servers WHERE id = ?1",
                [id],
                |r| {
                    let tj: String = r.get(6)?;
                    Ok(AiMcpServer {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        slug: r.get(2)?,
                        name: r.get(3)?,
                        transport: r.get(4)?,
                        endpoint_url: r.get(5)?,
                        tools: serde_json::from_str(&tj).unwrap_or_else(|_| json!([])),
                        status: r.get(7)?,
                        created_at: r.get(8)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_mcp_servers(&self, project_id: i64) -> Result<Vec<AiMcpServer>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, slug, name, transport, endpoint_url, tools_json, status, created_at
                 FROM ai_mcp_servers WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                let tj: String = r.get(6)?;
                Ok(AiMcpServer {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    slug: r.get(2)?,
                    name: r.get(3)?,
                    transport: r.get(4)?,
                    endpoint_url: r.get(5)?,
                    tools: serde_json::from_str(&tj).unwrap_or_else(|_| json!([])),
                    status: r.get(7)?,
                    created_at: r.get(8)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }
}

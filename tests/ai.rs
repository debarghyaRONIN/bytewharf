//! End-to-end tests of Phase 35 AI & Autonomous Delivery:
//! - Agent Marketplace catalog, installation & custom agent registration
//! - Permission boundary enforcement, human-in-the-loop (HITL) approvals & agent audit logs
//! - SDLC knowledge graph + cross-module context retrieval
//! - Model Context Protocol (MCP) JSON-RPC server (`initialize`, `tools/list`, `tools/call`)

use bytewharf::config::Config;
use bytewharf::server::{AppState, router};
use bytewharf::store::Store;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

struct Env {
    url: String,
    _dir: tempfile::TempDir,
}

async fn start() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let config = Config::for_tests(dir.path(), &url, true);
    let store = Store::open(&config.database_path()).unwrap();
    let state = AppState::new(config, store).unwrap();
    let app = router(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env { url, _dir: dir }
}

fn browser() -> Client {
    Client::builder().cookie_store(true).build().unwrap()
}

impl Env {
    async fn call(
        &self,
        c: &Client,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = c.request(method.parse().unwrap(), format!("{}{path}", self.url));
        req = match body {
            Some(b) => req.json(&b),
            None => req.header("X-Bytewharf-Request", "1"),
        };
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let bytes = resp.bytes().await.unwrap();
        let val = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()))
        };
        (status, val)
    }
}

#[tokio::test]
async fn ai_marketplace_policies_hitl_knowledge_graph_and_mcp_end_to_end() {
    let env = start().await;
    let c = browser();

    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({ "username": "ai_ops", "email": "ai@example.com", "password": "ai-password-1" })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");
    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects",
            Some(json!({ "name": "Autonomous Ops", "slug": "auto-ops", "isPublic": false })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");

    // 1. Browse Marketplace & install SRE agent + configure strict execution policy
    let (st, mkt) = env.call(&c, "GET", "/api/v1/ai/marketplace", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(mkt.as_array().unwrap().len() >= 5);

    let (st, sre) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/auto-ops/ai/agents",
            Some(json!({
                "slug": "sre-investigator",
                "name": "Autonomous SRE Agent",
                "roleKind": "sre_agent",
                "source": "marketplace",
                "allowedScopes": ["read", "analyze", "rollback"],
                "requiresApproval": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(sre["slug"], "sre-investigator");

    // 2. Build SDLC knowledge graph + cross-module signals (incident + catalog entity)
    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/auto-ops/observability/incidents",
            Some(json!({ "title": "Checkout DB pool saturation", "service": "checkout", "severity": "sev1" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/auto-ops/ai/graph",
            Some(json!({
                "fromKey": "service:checkout",
                "toKey": "db:orders-pg",
                "relation": "reads_from"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // 3. Policy enforcement: out-of-scope 'patch' on read/rollback agent -> blocked_policy
    let (st, blocked) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/auto-ops/ai/run",
            Some(json!({
                "agentSlug": "sre-investigator",
                "prompt": "Rewrite checkout SQL module",
                "action": "patch",
                "targetEnv": "staging"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(blocked["status"], "blocked_policy");

    // Production rollback triggers HITL pending_approval -> human approves -> audited
    let (st, pending) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/auto-ops/ai/run",
            Some(json!({
                "agentSlug": "sre-investigator",
                "prompt": "Investigate checkout DB pool saturation and prepare rollback",
                "action": "rollback",
                "targetEnv": "production"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pending["status"], "pending_approval");
    assert_eq!(pending["context"]["openIncidents"], 1);
    assert!(
        pending["outputMarkdown"]
            .as_str()
            .unwrap()
            .contains("Open Incidents: **1**")
    );
    let run_id = pending["id"].as_i64().unwrap();

    let (st, approved) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/auto-ops/ai/runs/{run_id}/approve"),
            Some(json!({ "approved": true })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(approved["status"], "approved");

    let (st, audit) = env
        .call(&c, "GET", "/api/v1/projects/auto-ops/ai/audit", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(audit.as_array().unwrap().len() >= 3);

    // 4. Register external MCP server + invoke Bytewharf built-in MCP JSON-RPC endpoint
    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/auto-ops/ai/mcp-servers",
            Some(json!({
                "slug": "github-mcp",
                "name": "GitHub MCP",
                "transport": "http",
                "endpointUrl": "https://mcp.github.example/v1",
                "tools": ["list_prs", "get_diff"]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, mcp_init) = env
        .call(
            &c,
            "POST",
            "/api/v1/mcp",
            Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mcp_init["result"]["serverInfo"]["name"], "bytewharf-mcp");

    let (st, mcp_call) = env
        .call(
            &c,
            "POST",
            "/api/v1/mcp",
            Some(json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "query_sdlc_graph",
                    "arguments": { "projectSlug": "auto-ops" }
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        mcp_call["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("openIncidents")
    );
}

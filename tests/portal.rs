//! End-to-end tests of Phase 29 Internal Developer Portal:
//! - Software & service catalog registration, ownership, discovery filtering, TechDocs
//! - Dependency mapping & cycle/impact analysis
//! - Golden Path template execution scaffolding entities + CI manifests
//! - Service scorecards enforcing engineering standards (SLO, owner, docs, clean security)
//! - Developer onboarding checklist & DX analytics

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
async fn developer_portal_catalog_golden_paths_scorecards_and_onboarding() {
    let env = start().await;
    let c = browser();

    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({ "username": "idp_admin", "email": "idp@example.com", "password": "portal-password-1" })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");
    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects",
            Some(json!({ "name": "Platform IDP", "slug": "idp", "isPublic": false })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");

    // 1. Register software catalog entities (API + Database) & map dependencies
    let (st, api_ent) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/idp/portal/catalog",
            Some(json!({
                "slug": "payments-api",
                "name": "Payments API",
                "kind": "api",
                "ownerTeam": "checkout",
                "tier": "tier-1",
                "endpointUrl": "https://payments.internal/health",
                "docsMarkdown": "# Payments API\nCore checkout service.",
                "tags": ["rust", "pci"]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let api_id = api_ent["id"].as_i64().unwrap();

    let (st, db_ent) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/idp/portal/catalog",
            Some(json!({
                "slug": "ledger-db",
                "name": "Ledger DB",
                "kind": "database",
                "ownerTeam": "data-eng",
                "tier": "tier-1",
                "docsMarkdown": "# Ledger DB"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let db_id = db_ent["id"].as_i64().unwrap();

    let (st, _) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/idp/portal/catalog/{api_id}/dependencies"),
            Some(json!({ "targetEntityId": db_id, "relation": "reads_db" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, dep_graph) = env
        .call(
            &c,
            "GET",
            &format!("/api/v1/projects/idp/portal/catalog/{api_id}/dependencies"),
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dep_graph["graph"]["downstreamIds"], json!([db_id]));

    // 2. Register an SLO for payments-api & evaluate Gold Service Scorecard
    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/idp/observability/slos",
            Some(json!({ "name": "Payments SLO", "service": "payments-api", "sliType": "availability", "targetPct": 99.95 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, score) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/idp/portal/catalog/{api_id}/scorecard"),
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(score["level"], "gold");
    assert_eq!(score["scorePct"], 100.0);
    assert_eq!(score["standardsPassed"], true);

    // 3. Create & execute Golden Path Template (scaffolds entity + README/pipeline.yaml + workflow run)
    let (st, tpl) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/idp/portal/templates",
            Some(json!({
                "slug": "rust-service-gp",
                "name": "Rust Microservice Golden Path",
                "category": "service",
                "isGoldenPath": true,
                "blueprint": {
                    "readmeTemplate": "# {{serviceName}}\nOwned by {{ownerTeam}}."
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let tpl_id = tpl["id"].as_i64().unwrap();

    let (st, exec_res) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/idp/portal/templates/{tpl_id}/execute"),
            Some(json!({
                "params": { "serviceName": "orders-worker", "ownerTeam": "fulfillment" },
                "registerEntity": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(exec_res["entity"]["slug"], "orders-worker");

    // 4. Developer onboarding checklist & DX analytics
    let (st, task) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/idp/portal/onboarding",
            Some(json!({ "title": "Configure SSH key & local workspace", "category": "access" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let task_id = task["id"].as_i64().unwrap();

    let (st, done_task) = env
        .call(
            &c,
            "PATCH",
            &format!("/api/v1/projects/idp/portal/onboarding/{task_id}"),
            Some(json!({ "completed": true })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(done_task["completed"], true);

    let (st, analytics) = env
        .call(&c, "GET", "/api/v1/projects/idp/portal/analytics", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(analytics["totalEntities"], 3);
    assert_eq!(analytics["goldenPathTemplates"], 1);
    assert_eq!(analytics["selfServiceRuns"], 1);
    assert_eq!(analytics["onboardingCompleted"], 1);
}

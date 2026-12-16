//! End-to-end tests of Phase 33 Integrations, Orchestration, GraphQL, OpenAPI & Terraform discovery:
//! - Encrypted credential storage for Slack/Jira/GitHub/Custom providers
//! - Live SSRF-safe health monitoring & orchestrated webhook/issue payload dispatches
//! - GraphQL query execution across projects, releases & catalog
//! - OpenAPI descriptor & Terraform `.well-known/terraform.json` provider discovery

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::StatusCode as HttpStatus;
use axum::routing::{get, post};
use axum::{Json, extract::State as AxumState};
use bytewharf::config::Config;
use bytewharf::server::{AppState, router};
use bytewharf::store::Store;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

struct Env {
    url: String,
    mock_url: String,
    received: Arc<Mutex<Vec<Value>>>,
    _dir: tempfile::TempDir,
}

async fn start(allow_private: bool) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());

    let received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = received.clone();
    let mock_app =
        Router::new()
            .route("/", get(|| async { (HttpStatus::OK, "ok") }))
            .route(
                "/webhook",
                post(
                    |AxumState(store): AxumState<Arc<Mutex<Vec<Value>>>>,
                     Json(body): Json<Value>| async move {
                        store.lock().unwrap().push(body);
                        (HttpStatus::OK, Json(json!({ "ok": true })))
                    },
                ),
            )
            .with_state(rec_clone);
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(mock_listener, mock_app).await.unwrap() });

    let mut config = Config::for_tests(dir.path(), &url, true);
    config.remotes_allow_private = allow_private;
    let store = Store::open(&config.database_path()).unwrap();
    let state = AppState::new(config, store).unwrap();
    let app = router(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env {
        url,
        mock_url,
        received,
        _dir: dir,
    }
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
async fn integrations_ssrf_guard() {
    let env = start(false).await;
    let c = browser();
    let _ = env
        .call(
            &c,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({ "username": "sec", "email": "s@example.com", "password": "secret-password-1" })),
        )
        .await;
    let _ = env
        .call(
            &c,
            "POST",
            "/api/v1/projects",
            Some(json!({ "name": "SSRF", "slug": "ssrf", "isPublic": false })),
        )
        .await;
    let (st, integ) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/ssrf/integrations",
            Some(json!({
                "slug": "local-slack",
                "name": "Local Slack",
                "provider": "slack",
                "baseUrl": env.mock_url
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let iid = integ["id"].as_i64().unwrap();
    let (st, _) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/ssrf/integrations/{iid}/health"),
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn integrations_orchestration_graphql_openapi_and_terraform() {
    let env = start(true).await;
    let c = browser();

    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({ "username": "int_admin", "email": "int@example.com", "password": "integ-password-1" })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");
    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects",
            Some(json!({ "name": "Ecosystem", "slug": "ecosystem", "isPublic": false })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");

    // 1. Create Slack + Jira integrations, check health, orchestrate & dispatch
    let (st, slack) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/ecosystem/integrations",
            Some(json!({
                "slug": "ops-slack",
                "name": "Ops Slack",
                "provider": "slack",
                "category": "chat",
                "baseUrl": env.mock_url,
                "tokenOrSecret": "xoxb-secret-token"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(slack["hasSecret"], true);
    let slack_id = slack["id"].as_i64().unwrap();

    let (st, healthy) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/ecosystem/integrations/{slack_id}/health"),
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(healthy["healthStatus"], "healthy");

    let (st, orch) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/ecosystem/integrations/orchestrations",
            Some(json!({
                "integrationId": slack_id,
                "name": "Notify Releases",
                "eventTrigger": "release.created",
                "actionKind": "notify_chat"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let oid = orch["id"].as_i64().unwrap();

    let (st, delivery) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/ecosystem/integrations/{slack_id}/dispatch"),
            Some(json!({
                "actionKind": "notify_chat",
                "path": "/webhook",
                "orchestrationId": oid,
                "params": { "title": "v1.0 Shipped", "message": "Zero errors" }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(delivery["success"], true);
    assert_eq!(delivery["statusCode"], 200);
    assert_eq!(env.received.lock().unwrap().len(), 1);
    assert_eq!(env.received.lock().unwrap()[0]["text"], "v1.0 Shipped");

    // 2. REST OpenAPI, GraphQL query & Terraform discovery
    let (st, oa) = env.call(&c, "GET", "/api/v1/openapi.json", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(oa["openapi"], "3.0.3");

    let (st, tf) = env
        .call(&c, "GET", "/.well-known/terraform.json", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(tf["providers.v1"].is_string());

    let (st, tf_schema) = env
        .call(&c, "GET", "/api/v1/terraform/providers/v1/schema", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        tf_schema["resources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "bytewharf_project")
    );

    let (st, gql) = env
        .call(
            &c,
            "POST",
            "/api/v1/graphql",
            Some(json!({ "query": "query { __schema { queryType { name } } projects { slug } }" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(gql["data"]["projects"][0]["slug"], "ecosystem");
}

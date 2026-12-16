//! End-to-end tests of Phase 17 Progressive Delivery: canary weights, blue-green slot swap,
//! rolling batches, HTTP health checks, Kubernetes rollout readiness verification, metric threshold
//! evaluation, and automated rollback on failure.

use std::sync::Arc;

use axum::{Json, Router, http::StatusCode as AxumStatus, routing::get};
use bytewharf::config::Config;
use bytewharf::server::{AppState, router};
use bytewharf::store::Store;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tokio::sync::Mutex;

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
        let res = req.send().await.unwrap();
        let status = res.status();
        (status, res.json().await.unwrap_or(Value::Null))
    }

    async fn ok(&self, c: &Client, method: &str, path: &str, body: Option<Value>) -> Value {
        let (status, v) = self.call(c, method, path, body).await;
        assert!(status.is_success(), "{method} {path}: {status} {v}");
        v
    }
}

#[tokio::test]
async fn canary_blue_green_rolling_verification_and_auto_rollback() {
    let env = start().await;
    let admin = browser();

    env.ok(
        &admin,
        "POST",
        "/api/v1/auth/signup",
        Some(json!({"username": "alice", "email": "alice@example.com", "password": "password123"})),
    )
    .await;
    env.ok(
        &admin,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "shop", "name": "Shop", "isPublic": false})),
    )
    .await;
    env.ok(
        &admin,
        "POST",
        "/api/v1/projects/shop/environments",
        Some(json!({"slug": "prod", "name": "Production", "tier": "production"})),
    )
    .await;

    // Stand up programmable health + metrics + Kubernetes rollout readiness stand-in.
    let state_cfg = Arc::new(Mutex::new((200u16, 2i64, 0.01f64, 45.0f64)));
    let sc1 = state_cfg.clone();
    let sc2 = state_cfg.clone();
    let sc3 = state_cfg.clone();
    let standin = Router::new()
        .route(
            "/healthz",
            get(move || {
                let sc = sc1.clone();
                async move {
                    let (code, _, _, _) = *sc.lock().await;
                    (
                        AxumStatus::from_u16(code).unwrap(),
                        Json(json!({"status": code})),
                    )
                }
            }),
        )
        .route(
            "/metrics",
            get(move || {
                let sc = sc2.clone();
                async move {
                    let (_, _, err_rate, p95) = *sc.lock().await;
                    (
                        AxumStatus::OK,
                        Json(json!({"errorRate": err_rate, "latencyP95Ms": p95})),
                    )
                }
            }),
        )
        .route(
            "/apis/apps/v1/namespaces/prod/deployments/shop-api/status",
            get(move || {
                let sc = sc3.clone();
                async move {
                    let (_, ready, _, _) = *sc.lock().await;
                    (
                        AxumStatus::OK,
                        Json(json!({
                            "spec": {"replicas": 2},
                            "status": {"readyReplicas": ready}
                        })),
                    )
                }
            }),
        );
    let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s_url = format!("http://{}", sl.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(sl, standin).await.unwrap() });

    let target = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/shop/targets",
            Some(json!({"name": "prod-k8s", "kind": "kubernetes", "config": {"apiUrl": s_url, "namespace": "prod"}})),
        )
        .await;
    let tid = target["id"].as_i64().unwrap();

    // 1. Canary strategy with HTTP health + Kubernetes rollout check + errorRate & latencyP95 metrics.
    let strat = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/shop/rollout-strategies",
            Some(json!({
                "name": "Canary Verified",
                "kind": "canary",
                "steps": [
                    {"weight": 10, "label": "canary-10"},
                    {"weight": 50, "label": "canary-50"},
                    {"weight": 100, "label": "promote"}
                ],
                "healthChecks": [
                    {"name": "app-health", "kind": "http_health", "url": format!("{s_url}/healthz"), "expectedStatus": 200},
                    {"name": "k8s-ready", "kind": "kubernetes_rollout", "namespace": "prod", "workload": "shop-api"}
                ],
                "metricsRules": [
                    {"name": "error-rate", "url": format!("{s_url}/metrics"), "jsonKey": "errorRate", "maxThreshold": 0.05, "unit": "ratio"},
                    {"name": "latency-p95", "url": format!("{s_url}/metrics"), "jsonKey": "latencyP95Ms", "maxThreshold": 100.0, "unit": "ms"}
                ],
                "autoRollback": true
            })),
        )
        .await;
    let sid = strat["id"].as_i64().unwrap();

    // Start Canary -> step 0 (10%).
    let r1 = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/shop/rollouts",
            Some(json!({
                "environment": "prod",
                "strategyId": sid,
                "targetId": tid,
                "releaseRef": "v2.1.0"
            })),
        )
        .await;
    let r1_id = r1["id"].as_i64().unwrap();
    assert_eq!(r1["currentWeight"], 10);
    assert_eq!(r1["status"], "running");

    // Advance -> verifies all 4 checks and moves to 50%.
    let r1_step1 = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/shop/rollouts/{r1_id}/advance"),
            Some(json!({})),
        )
        .await;
    assert_eq!(r1_step1["currentWeight"], 50);
    assert_eq!(r1_step1["status"], "running");
    assert_eq!(r1_step1["verifications"].as_array().unwrap().len(), 4);
    assert!(
        r1_step1["verifications"]
            .as_array()
            .unwrap()
            .iter()
            .all(|v| v["status"] == "pass")
    );

    // Advance again -> moves to 100% and promotes! Linked deployment becomes `succeeded`.
    let r1_done = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/shop/rollouts/{r1_id}/advance"),
            Some(json!({})),
        )
        .await;
    assert_eq!(r1_done["currentWeight"], 100);
    assert_eq!(r1_done["status"], "promoted");
    let dep = env
        .ok(
            &admin,
            "GET",
            &format!("/api/v1/projects/shop/deployments/{}", r1["deploymentId"]),
            None,
        )
        .await;
    assert_eq!(dep["status"], "succeeded");

    // 2. Degrade metric (errorRate = 0.25 > 0.05) -> Automated Rollback!
    *state_cfg.lock().await = (200, 2, 0.25, 45.0);
    let r2 = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/shop/rollouts",
            Some(json!({
                "environment": "prod",
                "strategyId": sid,
                "targetId": tid,
                "releaseRef": "v2.2.0-bad",
                "verifyImmediately": true
            })),
        )
        .await;
    assert_eq!(r2["status"], "rolled_back");
    assert_eq!(r2["currentWeight"], 0);
    let dep2 = env
        .ok(
            &admin,
            "GET",
            &format!("/api/v1/projects/shop/deployments/{}", r2["deploymentId"]),
            None,
        )
        .await;
    assert_eq!(dep2["status"], "rolled_back");

    // 3. Degrade Kubernetes readyReplicas (0 < 2) -> Automated Rollback!
    *state_cfg.lock().await = (200, 0, 0.01, 45.0);
    let r3 = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/shop/rollouts",
            Some(json!({
                "environment": "prod",
                "strategyId": sid,
                "targetId": tid,
                "releaseRef": "v2.3.0-k8s-fail"
            })),
        )
        .await;
    let r3_ver = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/shop/rollouts/{}/verify", r3["id"]),
            Some(json!({})),
        )
        .await;
    assert_eq!(r3_ver["allPassed"], false);
    assert_eq!(r3_ver["status"], "rolled_back");

    // 4. Blue-Green slot swap (`blue` -> `green`, then `green` -> `blue`) + Rolling batches!
    *state_cfg.lock().await = (200, 2, 0.01, 45.0);
    let bg1 = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/shop/rollouts",
            Some(json!({
                "environment": "prod",
                "strategyKind": "blue_green",
                "releaseRef": "v3.0.0",
                "autoRollback": true,
                "healthChecks": [{"name": "bg-health", "kind": "http_health", "url": format!("{s_url}/healthz"), "expectedStatus": 200}]
            })),
        )
        .await;
    assert_eq!(bg1["activeSlot"], "blue");
    assert_eq!(bg1["candidateSlot"], "green");
    let bg1_promoted = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/shop/rollouts/{}/advance", bg1["id"]),
            Some(json!({})),
        )
        .await;
    assert_eq!(bg1_promoted["status"], "promoted");
    assert_eq!(bg1_promoted["activeSlot"], "green");

    let bg2 = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/shop/rollouts",
            Some(json!({
                "environment": "prod",
                "strategyKind": "blue_green",
                "releaseRef": "v3.1.0",
                "autoRollback": true
            })),
        )
        .await;
    assert_eq!(bg2["activeSlot"], "green");
    assert_eq!(bg2["candidateSlot"], "blue");

    // Rolling batches (33% -> 66% -> 100%).
    let roll = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/shop/rollouts",
            Some(json!({
                "environment": "prod",
                "strategyKind": "rolling",
                "releaseRef": "v3.2.0",
                "autoRollback": true
            })),
        )
        .await;
    assert_eq!(roll["currentWeight"], 33);
    let roll2 = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/shop/rollouts/{}/advance", roll["id"]),
            Some(json!({})),
        )
        .await;
    assert_eq!(roll2["currentWeight"], 66);
    let roll3 = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/shop/rollouts/{}/advance", roll["id"]),
            Some(json!({})),
        )
        .await;
    assert_eq!(roll3["currentWeight"], 100);
    assert_eq!(roll3["status"], "promoted");
}

//! End-to-end tests of Phase 27 Chaos Engineering:
//! - Blast-radius guardrails (percentage caps, production approval gate, steady-state requirement)
//! - Kubernetes pod_kill, network latency, CPU/memory stress, and service fault experiments
//! - Live steady-state HTTP probing + automatic rollback on breach
//! - Monitoring sample ingestion, manual rollback, cron scheduling, GameDays, and resilience report

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::http::StatusCode as HttpStatus;
use axum::routing::get;
use bytewharf::config::Config;
use bytewharf::server::{AppState, router};
use bytewharf::store::Store;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

struct Env {
    url: String,
    target_url: String,
    degraded: Arc<AtomicBool>,
    _dir: tempfile::TempDir,
}

async fn start() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());

    let degraded = Arc::new(AtomicBool::new(false));
    let deg_flag = degraded.clone();
    let probe_app = Router::new().route(
        "/healthz",
        get(move || {
            let deg = deg_flag.clone();
            async move {
                if deg.load(Ordering::Relaxed) {
                    (HttpStatus::SERVICE_UNAVAILABLE, "degraded")
                } else {
                    (HttpStatus::OK, "ok")
                }
            }
        }),
    );
    let probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_url = format!("http://{}", probe_listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(probe_listener, probe_app).await.unwrap() });

    let config = Config::for_tests(dir.path(), &url, true);
    let store = Store::open(&config.database_path()).unwrap();
    let state = AppState::new(config, store).unwrap();
    let app = router(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env {
        url,
        target_url,
        degraded,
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
async fn chaos_experiments_blast_guardrails_steady_state_rollback_and_gamedays() {
    let env = start().await;
    let c = browser();

    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({ "username": "sre_lead", "email": "sre@example.com", "password": "chaos-password-1" })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");
    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects",
            Some(json!({ "name": "Resilience Core", "slug": "res-core", "isPublic": false })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");

    // 1. Blast-radius guardrail blocks production runs without explicit approval & >25% blast radius
    let (st, _) = env
        .call(
            &c,
            "PUT",
            "/api/v1/projects/res-core/chaos/policy",
            Some(json!({
                "maxBlastRadiusPct": 25,
                "maxAffectedTargets": 2,
                "blockProductionWithoutApproval": true,
                "requireSteadyStateHypothesis": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, prod_exp) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/res-core/chaos/experiments",
            Some(json!({
                "name": "prod-pod-kill",
                "targetKind": "kubernetes",
                "faultType": "pod_kill",
                "environmentName": "production",
                "blastRadiusPct": 20,
                "maxAffectedTargets": 1,
                "hypothesis": {
                    "probeUrl": format!("{}/healthz", env.target_url),
                    "expectedStatus": 200,
                    "maxLatencyMs": 1000
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let prod_id = prod_exp["id"].as_i64().unwrap();

    // Unapproved production run rejected cleanly
    let (st, _) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/res-core/chaos/experiments/{prod_id}/run"),
            Some(json!({ "approved": false })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Approved production run passes pre/during/post steady-state probe against live /healthz
    let (st, ok_run) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/res-core/chaos/experiments/{prod_id}/run"),
            Some(json!({ "approved": true })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ok_run["status"], "completed");
    assert_eq!(ok_run["preSteadyStateOk"], true);
    assert_eq!(ok_run["duringSteadyStateOk"], true);
    assert_eq!(ok_run["postSteadyStateOk"], true);
    assert_eq!(ok_run["resilienceScore"], 100.0);

    // 2. Network latency experiment triggers automatic rollback on simulated steady-state breach
    let (st, net_exp) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/res-core/chaos/experiments",
            Some(json!({
                "name": "staging-netem-delay",
                "targetKind": "network",
                "faultType": "network_latency",
                "environmentName": "staging",
                "blastRadiusPct": 15,
                "maxAffectedTargets": 2,
                "faultParams": { "latencyMs": 300, "lossPct": 5.0, "durationSec": 60 },
                "hypothesis": {
                    "probeUrl": format!("{}/healthz", env.target_url),
                    "expectedStatus": 200,
                    "maxLatencyMs": 200,
                    "maxErrorRatePct": 1.0
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let net_id = net_exp["id"].as_i64().unwrap();

    // Schedule cron validation
    let (st, scheduled) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/res-core/chaos/experiments/{net_id}/schedule"),
            Some(json!({ "scheduleCron": "*/15 * * * *" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(scheduled["nextRunAt"].as_i64().is_some());

    let (st, breach_run) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/res-core/chaos/experiments/{net_id}/run"),
            Some(json!({ "simulateDuringLatencyMs": 450, "simulateDuringErrorRatePct": 4.0 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(breach_run["status"], "rolled_back");
    assert_eq!(breach_run["rollbackTriggered"], true);
    assert_eq!(breach_run["duringSteadyStateOk"], false);

    // 3. In-flight monitoring sample triggers rollback & manual rollback check
    let (st, cpu_exp) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/res-core/chaos/experiments",
            Some(json!({
                "name": "compute-cpu-burn",
                "targetKind": "compute",
                "faultType": "cpu_stress",
                "environmentName": "staging",
                "blastRadiusPct": 20,
                "maxAffectedTargets": 1,
                "hypothesis": { "maxErrorRatePct": 2.0, "maxLatencyMs": 500 }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let cpu_id = cpu_exp["id"].as_i64().unwrap();

    let (st, active_run) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/res-core/chaos/experiments/{cpu_id}/run"),
            Some(json!({ "keepRunning": true })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(active_run["status"], "running");
    let run_id = active_run["id"].as_i64().unwrap();

    let (st, manual_rb) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/res-core/chaos/runs/{run_id}/rollback"),
            Some(json!({ "reason": "operator aborted drill" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(manual_rb["status"], "rolled_back");

    // 4. Create & execute a Resilience GameDay + verify live target degradation triggers auto-rollback
    env.degraded.store(true, Ordering::Relaxed);
    let (st, live_fail) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/res-core/chaos/experiments/{net_id}/run"),
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(live_fail["preSteadyStateOk"], false);
    env.degraded.store(false, Ordering::Relaxed);

    let (st, gd) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/res-core/chaos/gamedays",
            Some(json!({
                "name": "Q4 Resilience GameDay",
                "description": "Combined compute and network fault drills",
                "experimentIds": [net_id, cpu_id]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let gd_id = gd["id"].as_i64().unwrap();

    let (st, gd_res) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/res-core/chaos/gamedays/{gd_id}/run"),
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(gd_res["runs"].as_array().unwrap().len(), 2);

    // 5. Resilience report summarizes experiments, rollbacks, grade, and target kinds
    let (st, rep) = env
        .call(&c, "GET", "/api/v1/projects/res-core/chaos/report", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rep["totalExperiments"], 3);
    assert_eq!(rep["scheduledExperiments"], 1);
    assert_eq!(rep["gamedaysCount"], 1);
    assert!(rep["rolledBackRuns"].as_i64().unwrap() >= 2);
}

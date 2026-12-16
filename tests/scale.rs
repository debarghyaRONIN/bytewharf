//! End-to-end tests of Phase 36 Scale & Resilience:
//! - High-availability node heartbeats & leader election
//! - Horizontal autoscaling policy evaluation & region-aware distributed work routing
//! - Multi-region replication registry & live DR failover promotion drill
//! - Enterprise compliance report verifying HA, DR, backups, and audit chain integrity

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
async fn ha_autoscaling_multiregion_dr_failover_and_compliance_end_to_end() {
    let env = start().await;
    let c = browser();

    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({ "username": "platform_admin", "email": "admin@example.com", "password": "scale-password-1" })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");

    // 1. Register HA nodes across regions, elect standby -> leader, & dispatch region-aware work
    let (st, n1) = env
        .call(
            &c,
            "POST",
            "/api/v1/admin/scale/nodes",
            Some(json!({ "nodeId": "ctrl-us-1", "region": "us-east-1", "capacity": 10, "activeTasks": 2 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(n1["role"], "leader");

    let (st, n2) = env
        .call(
            &c,
            "POST",
            "/api/v1/admin/scale/nodes",
            Some(json!({ "nodeId": "ctrl-eu-1", "region": "eu-west-1", "capacity": 10, "activeTasks": 1 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(n2["role"], "standby");

    let (st, routed) = env
        .call(
            &c,
            "POST",
            "/api/v1/admin/scale/dispatch",
            Some(json!({ "preferredRegion": "eu-west-1" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(routed["assignedNodeId"], "ctrl-eu-1");

    let (st, elected) = env
        .call(
            &c,
            "POST",
            "/api/v1/admin/scale/nodes/elect",
            Some(json!({ "nodeId": "ctrl-eu-1" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(elected["role"], "leader");

    // 2. Horizontal autoscaling policy evaluation
    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/admin/scale/autoscaling",
            Some(json!({ "name": "ci-workers", "targetPool": "runners", "minReplicas": 1, "maxReplicas": 10, "targetQueueRatio": 2.0 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, scaled) = env
        .call(
            &c,
            "POST",
            "/api/v1/admin/scale/autoscaling/evaluate",
            Some(json!({ "queuedTasks": 9 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(scaled[0]["desiredReplicas"], 5);
    assert_eq!(scaled[0]["action"], "scale_out");

    // 3. Multi-region setup, point-in-time backup & live DR failover drill
    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/admin/scale/regions",
            Some(json!({ "regionCode": "us-east-1", "displayName": "US East Primary", "role": "primary", "replicationLagMs": 0 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/admin/scale/regions",
            Some(json!({ "regionCode": "eu-west-1", "displayName": "EU West Standby", "role": "failover", "replicationLagMs": 2000 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // Create a platform backup & execute DR failover to eu-west-1
    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/admin/backups",
            Some(json!({ "notes": "pre-dr-drill" })),
        )
        .await;
    assert!(st.is_success(), "backup failed: {st}");

    let (st, drill) = env
        .call(
            &c,
            "POST",
            "/api/v1/admin/scale/regions/eu-west-1/failover",
            Some(json!({ "notes": "Quarterly DR test" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(drill["status"], "passed");
    assert_eq!(drill["fromRegion"], "us-east-1");
    assert_eq!(drill["toRegion"], "eu-west-1");

    // 4. Generate Enterprise SOC2 Compliance Report -> all controls pass (100%)
    let (st, rep) = env
        .call(
            &c,
            "POST",
            "/api/v1/admin/scale/compliance",
            Some(json!({ "framework": "soc2" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(rep["overallStatus"], "compliant");
    assert_eq!(rep["scorePct"], 100.0);
}

//! End-to-end tests of Phase 30 Cloud & AI Cost Management:
//! - Multi-cloud (AWS/Azure/GCP) & Kubernetes container cost ingestion and team attribution
//! - Statistical cost anomaly detection & idle/over-provisioned optimization shutdown actions
//! - AI / LLM token & GPU usage cost attribution
//! - Budget limits, linear forecasting, threshold alerts, and chargeback/showback dashboard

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
async fn cloud_kubernetes_ai_costs_anomalies_budgets_and_optimization() {
    let env = start().await;
    let c = browser();

    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({ "username": "finops", "email": "finops@example.com", "password": "cost-password-1" })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");
    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects",
            Some(json!({ "name": "FinOps Hub", "slug": "finops", "isPublic": false })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");

    // 1. Ingest AWS, GCP, Kubernetes & idle EC2 cost records (and trigger cost anomaly on AWS EC2)
    for (provider, svc, team, amt, cpu, mem, rid) in [
        ("aws", "ec2", "core", 50.0, 45.0, 50.0, "i-prod-01"),
        ("aws", "ec2", "core", 48.0, 40.0, 45.0, "i-prod-02"),
        ("aws", "ec2", "core", 180.0, 2.0, 5.0, "i-idle-99"),
        (
            "kubernetes",
            "eks",
            "payments",
            90.0,
            12.0,
            15.0,
            "ns/payments",
        ),
        ("gcp", "bigquery", "data", 65.0, 60.0, 70.0, "bq-slot-1"),
    ] {
        let (st, _) = env
            .call(
                &c,
                "POST",
                "/api/v1/projects/finops/cost/records",
                Some(json!({
                    "provider": provider,
                    "serviceName": svc,
                    "team": team,
                    "amountUsd": amt,
                    "cpuPct": cpu,
                    "memoryPct": mem,
                    "resourceId": rid
                })),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED);
    }

    // Verify anomaly detected on the $180 AWS EC2 spike vs ~$49 baseline
    let (st, anomalies) = env
        .call(&c, "GET", "/api/v1/projects/finops/cost/anomalies", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(anomalies.as_array().unwrap().len(), 1);
    assert!(anomalies[0]["deviationPct"].as_f64().unwrap() > 100.0);

    // Verify idle & k8s recommendations generated and apply idle shutdown
    let (st, recs) = env
        .call(
            &c,
            "GET",
            "/api/v1/projects/finops/cost/recommendations",
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let recs_arr = recs.as_array().unwrap();
    assert!(recs_arr.len() >= 2);
    let idle = recs_arr
        .iter()
        .find(|r| r["kind"] == "idle_shutdown")
        .expect("idle shutdown recommendation");
    let rec_id = idle["id"].as_i64().unwrap();

    let (st, applied) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/finops/cost/recommendations/{rec_id}/apply"),
            Some(json!({ "action": "auto_stop_ec2_schedule" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(applied["status"], "applied");

    // 2. Track AI / LLM token & GPU costs
    let (st, ai_rec) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/finops/cost/ai",
            Some(json!({
                "provider": "anthropic",
                "model": "claude-3-5-sonnet",
                "featureName": "code-review-agent",
                "team": "core",
                "promptTokens": 100_000,
                "completionTokens": 20_000
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert!(ai_rec["costUsd"].as_f64().unwrap() > 0.5);

    // 3. Create budget, evaluate spend & forecast, and trigger budget alert
    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/finops/cost/budgets",
            Some(json!({
                "name": "Monthly Cloud + AI Cap",
                "scopeKind": "project",
                "monthlyLimitUsd": 400.0,
                "alertAtPct": 80.0
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, budget_eval) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/finops/cost/budgets/evaluate",
            Some(json!({ "dayOfMonth": 15 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(budget_eval["alerts"].as_array().unwrap().len(), 1);
    assert_eq!(budget_eval["budgets"][0]["status"], "exceeded");

    // 4. Unified chargeback / FinOps dashboard
    let (st, dash) = env
        .call(&c, "GET", "/api/v1/projects/finops/cost/dashboard", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dash["openAnomalies"], 1);
    assert_eq!(dash["activeBudgetAlerts"], 1);
    assert!(dash["chargebackRows"].as_array().unwrap().len() >= 3);
}

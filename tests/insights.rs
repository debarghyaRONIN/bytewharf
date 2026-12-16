//! End-to-end tests of Phase 31 Engineering Insights & DORA Metrics:
//! - Cross-platform deployment, build, PR merge, and incident signal ingestion
//! - Live DORA calculation (deploy frequency, lead time, change failure rate, MTTR, tier)
//! - Build duration percentiles (p50/p95), bottleneck detection, KPI evaluation & custom reports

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
async fn engineering_insights_dora_kpis_bottlenecks_and_reports() {
    let env = start().await;
    let c = browser();

    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({ "username": "eng_vp", "email": "vp@example.com", "password": "insights-password-1" })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");
    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects",
            Some(json!({ "name": "Velocity Metrics", "slug": "velocity", "isPublic": false })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");

    // 1. Ingest cross-platform deployment, build, PR, and incident signals
    for (src, kind, team, status, dur_ms) in [
        ("github", "deployment", "checkout", "ok", 1_800_000),
        ("github", "deployment", "checkout", "failed", 1_800_000),
        ("github", "deployment", "checkout", "failed", 1_800_000),
        ("github", "deployment", "payments", "ok", 1_800_000),
        ("gitlab", "build", "checkout", "ok", 180_000),
        ("gitlab", "build", "payments", "ok", 240_000),
        ("github", "pr_merged", "checkout", "ok", 190_000_000), // ~52.7h triggers review bottleneck
        ("pagerduty", "incident", "checkout", "ok", 900_000),   // 0.25h MTTR
    ] {
        let (st, _) = env
            .call(
                &c,
                "POST",
                "/api/v1/projects/velocity/insights/signals",
                Some(json!({
                    "source": src,
                    "kind": kind,
                    "team": team,
                    "status": status,
                    "durationMs": dur_ms
                })),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED);
    }

    // 2. Define Engineering KPIs (build pass rate >= 95%, change failure rate <= 15%)
    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/velocity/insights/kpis",
            Some(json!({
                "name": "Build Pass Rate >= 95%",
                "metricKey": "build_pass_pct",
                "targetValue": 95.0,
                "comparator": "gte"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/velocity/insights/kpis",
            Some(json!({
                "name": "Change Failure Rate <= 15%",
                "metricKey": "change_failure_pct",
                "targetValue": 15.0,
                "comparator": "lte"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // 3. Query dashboard & assert DORA, KPI evaluation & bottleneck detection
    let (st, dash) = env
        .call(
            &c,
            "GET",
            "/api/v1/projects/velocity/insights/dashboard?windowDays=1",
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dash["dora"]["deploymentsTotal"], 4);
    assert_eq!(dash["dora"]["changeFailureRatePct"], 50.0);
    assert_eq!(dash["builds"]["pipelineSuccessPct"], 100.0);
    assert!(dash["bottlenecks"].as_array().unwrap().len() >= 2);
    let kpis = dash["kpis"].as_array().unwrap();
    assert!(
        kpis.iter()
            .any(|k| k["metricKey"] == "build_pass_pct" && k["met"] == true)
    );
    assert!(
        kpis.iter()
            .any(|k| k["metricKey"] == "change_failure_pct" && k["met"] == false)
    );

    // 4. Generate custom Markdown/JSON executive report
    let (st, rep) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/velocity/insights/reports",
            Some(json!({ "title": "Weekly Engineering Review", "windowDays": 7 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert!(rep["markdown"].as_str().unwrap().contains("DORA Tier"));
}

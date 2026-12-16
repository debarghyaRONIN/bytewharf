//! End-to-end tests of Phase 28 Observability & Reliability:
//! - Monitoring & incident integrations with live HTTP health checks
//! - Centralized logs, APM/infra metrics, and distributed trace span waterfall
//! - Continuous error tracking with deduplicated fingerprints + regression detection
//! - SLO/SLI/SLA error budget + burn-rate math, alert evaluation auto-opening correlated incidents, and MTTR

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
    prom_url: String,
    _dir: tempfile::TempDir,
}

async fn start() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());

    let prom_app = Router::new().route("/-/healthy", get(|| async { (HttpStatus::OK, "ok") }));
    let prom_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prom_url = format!("http://{}", prom_listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(prom_listener, prom_app).await.unwrap() });

    let config = Config::for_tests(dir.path(), &url, true);
    let store = Store::open(&config.database_path()).unwrap();
    let state = AppState::new(config, store).unwrap();
    let app = router(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env {
        url,
        prom_url,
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
async fn observability_logs_traces_errors_slos_alerts_and_incident_mttr() {
    let env = start().await;
    let c = browser();

    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({ "username": "obs_admin", "email": "obs@example.com", "password": "obs-password-1" })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");
    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects",
            Some(json!({ "name": "Core Telemetry", "slug": "telemetry", "isPublic": false })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");

    // 1. Monitoring integration + health check
    let (st, integ) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/telemetry/observability/integrations",
            Some(json!({
                "name": "Prometheus Main",
                "kind": "prometheus",
                "category": "monitoring",
                "endpointUrl": format!("{}/-/healthy", env.prom_url)
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let iid = integ["id"].as_i64().unwrap();

    let (st, tested) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/telemetry/observability/integrations/{iid}/test"),
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tested["status"], "healthy");

    // 2. Centralized logs, APM/infra metrics & OTLP trace waterfall
    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/telemetry/observability/logs",
            Some(json!({
                "logs": [
                    { "service": "checkout", "level": "info", "message": "started checkout", "traceId": "trace-abc" },
                    { "service": "checkout", "level": "error", "message": "DB deadlock on order #99", "traceId": "trace-abc" }
                ]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, err_logs) = env
        .call(
            &c,
            "GET",
            "/api/v1/projects/telemetry/observability/logs?level=error&q=deadlock",
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(err_logs.as_array().unwrap().len(), 1);

    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/telemetry/observability/traces",
            Some(json!({
                "spans": [
                    { "traceId": "trace-abc", "spanId": "sp-1", "service": "gateway", "operation": "POST /checkout", "status": "error", "durationMs": 420 },
                    { "traceId": "trace-abc", "spanId": "sp-2", "parentSpanId": "sp-1", "service": "checkout", "operation": "sql.commit", "status": "error", "durationMs": 395 }
                ]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, waterfall) = env
        .call(
            &c,
            "GET",
            "/api/v1/projects/telemetry/observability/traces/trace-abc",
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(waterfall.as_array().unwrap().len(), 2);

    // 3. Error tracking grouping + resolve + regression detection
    let (st, e1) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/telemetry/observability/errors",
            Some(json!({ "service": "checkout", "errorType": "DeadlockError", "message": "Order 101 deadlocked" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let eid = e1["id"].as_i64().unwrap();

    let (st, _) = env
        .call(
            &c,
            "PATCH",
            &format!("/api/v1/projects/telemetry/observability/errors/{eid}"),
            Some(json!({ "status": "resolved" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, regressed) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/telemetry/observability/errors",
            Some(json!({ "service": "checkout", "errorType": "DeadlockError", "message": "Order 888 deadlocked" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(regressed["id"], eid);
    assert_eq!(regressed["status"], "regressed");
    assert_eq!(regressed["regressionCount"], 1);

    // 4. SLO error budget + alert rule triggering correlated incident + MTTR tracking
    let (st, slo) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/telemetry/observability/slos",
            Some(json!({ "name": "Checkout Availability", "service": "checkout", "sliType": "availability", "targetPct": 99.9 })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let slo_id = slo["id"].as_i64().unwrap();

    let (st, slo_upd) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/telemetry/observability/slos/{slo_id}/record"),
            Some(json!({ "goodEvents": 995, "totalEvents": 1000 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(slo_upd["slaCompliant"], false);
    assert_eq!(slo_upd["burnRate"], 5.0);

    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/telemetry/observability/metrics",
            Some(json!({
                "metrics": [
                    { "kind": "apm", "service": "checkout", "metricName": "http_error_rate_pct", "value": 8.5, "unit": "%" }
                ]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/telemetry/observability/alert-rules",
            Some(json!({
                "name": "Checkout Error Spike",
                "service": "checkout",
                "metricName": "http_error_rate_pct",
                "comparator": "gt",
                "threshold": 5.0,
                "severity": "critical",
                "autoOpenIncident": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, eval_res) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/telemetry/observability/alerts/evaluate",
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(eval_res["firedAlerts"].as_array().unwrap().len(), 1);
    let incs = eval_res["openedIncidents"].as_array().unwrap();
    assert_eq!(incs.len(), 1);
    let inc_id = incs[0]["id"].as_i64().unwrap();
    assert!(incs[0]["rootCause"]["signalsCorrelated"].as_i64().unwrap() >= 2);

    // Resolve incident and verify MTTR & dashboard reliability counts
    let (st, resolved_inc) = env
        .call(
            &c,
            "PATCH",
            &format!("/api/v1/projects/telemetry/observability/incidents/{inc_id}"),
            Some(
                json!({ "status": "resolved", "summary": "Rolled back checkout DB pool timeout" }),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(resolved_inc["mttrMs"].as_i64().unwrap() >= 1);

    let (st, dash) = env
        .call(
            &c,
            "GET",
            "/api/v1/projects/telemetry/observability/dashboard",
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dash["totalLogs"], 2);
    assert_eq!(dash["tracesCount"], 1);
    assert_eq!(dash["regressedErrors"], 1);
    assert_eq!(dash["resolvedIncidents"], 1);
}

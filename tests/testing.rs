//! End-to-end tests of Phase 26 Testing and Quality:
//! - Test environment provisioning, lease status, and teardown
//! - Real HTTP API, Browser/UI DOM + accessibility, and multi-step E2E test suite execution
//! - LCOV & Cobertura test coverage ingestion, delta calculation, and threshold gating
//! - Flakiness detection, retry flip tracking, quarantine enforcement, and failure clustering/triage

use axum::Router;
use axum::response::{Html, Json};
use axum::routing::get;
use bytewharf::config::Config;
use bytewharf::server::{AppState, router};
use bytewharf::store::Store;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

struct Env {
    url: String,
    target_url: String,
    _dir: tempfile::TempDir,
}

async fn start() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());

    // Local mock preview target server for API + Browser/UI/E2E suite execution
    let target_app = Router::new()
        .route(
            "/api/orders",
            get(|| async { Json(json!({ "ok": true, "orders": [{ "id": "ord-1", "total": 42 }] })) }),
        )
        .route(
            "/app",
            get(|| async {
                Html(r#"<!doctype html><html lang="en"><head><title>Storefront App</title></head><body><h1 data-testid="hero">Welcome</h1><img src="/hero.png" alt="hero banner"/></body></html>"#)
            }),
        )
        .route(
            "/broken-a11y",
            get(|| async {
                Html(r#"<html><head><title>Broken</title></head><body><img src="/no-alt.png"/></body></html>"#)
            }),
        );
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_url = format!("http://{}", target_listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(target_listener, target_app).await.unwrap() });

    let config = Config::for_tests(dir.path(), &url, true);
    let store = Store::open(&config.database_path()).unwrap();
    let state = AppState::new(config, store).unwrap();
    let app = router(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env {
        url,
        target_url,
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
async fn testing_suites_environments_coverage_flakiness_and_failure_clusters() {
    let env = start().await;
    let c = browser();

    // Sign up admin user & create project
    let (st, reg_val) = env
        .call(
            &c,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({ "username": "qa_admin", "email": "qa@example.com", "password": "secret-password-1" })),
        )
        .await;
    assert!(st.is_success(), "signup failed: {st} {reg_val}");

    let (st, proj_val) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects",
            Some(json!({ "name": "Quality Lab", "slug": "qa-lab", "isPublic": false })),
        )
        .await;
    assert!(st.is_success(), "create project failed: {st} {proj_val}");

    // 1. Provision an ephemeral test environment pointing at the local preview target
    let (st, test_env) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/qa-lab/testing/environments",
            Some(json!({
                "name": "pr-101-preview",
                "kind": "ephemeral_preview",
                "baseUrl": env.target_url,
                "branch": "feat/checkout",
                "commitSha": "abc101",
                "ttlMinutes": 60
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let test_env_id = test_env["id"].as_i64().unwrap();
    assert_eq!(test_env["status"], "ready");

    // 2. Create and run a multi-step E2E suite combining real API + Browser/UI + a11y checks
    let (st, e2e_suite) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/qa-lab/testing/suites",
            Some(json!({
                "name": "checkout-e2e",
                "kind": "e2e",
                "description": "End-to-end API + Storefront DOM/a11y verification",
                "retries": 1,
                "config": {
                    "cases": [
                        {
                            "name": "orders_and_storefront_flow",
                            "steps": [
                                {
                                    "name": "fetch-orders-api",
                                    "kind": "api",
                                    "method": "GET",
                                    "path": "/api/orders",
                                    "expectedStatus": 200,
                                    "maxLatencyMs": 2000,
                                    "jsonAssertions": [
                                        { "path": "ok", "equals": true },
                                        { "path": "orders[0].id", "equals": "ord-1" }
                                    ]
                                },
                                {
                                    "name": "render-storefront-dom",
                                    "kind": "browser",
                                    "path": "/app",
                                    "assertTitleContains": "Storefront",
                                    "assertSelector": "[data-testid=\"hero\"]",
                                    "assertText": "Welcome",
                                    "checkAccessibility": true
                                }
                            ]
                        }
                    ]
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let e2e_suite_id = e2e_suite["id"].as_i64().unwrap();

    let (st, run_resp) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/qa-lab/testing/suites/{e2e_suite_id}/run"),
            Some(json!({
                "testEnvId": test_env_id,
                "branch": "feat/checkout",
                "commitSha": "abc101",
                "browser": "chromium",
                "viewport": "1280x720"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(run_resp["run"]["status"], "passed");
    assert_eq!(run_resp["run"]["passedCases"], 1);
    assert_eq!(run_resp["run"]["trace"].as_array().unwrap().len(), 2);

    // 3. Create & run a UI/a11y suite against /broken-a11y -> detects a11y failure + clusters root cause
    let (st, ui_suite) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/qa-lab/testing/suites",
            Some(json!({
                "name": "a11y-audit",
                "kind": "ui",
                "config": {
                    "cases": [
                        {
                            "name": "storefront_a11y_check",
                            "kind": "ui",
                            "path": "/broken-a11y",
                            "checkAccessibility": true
                        }
                    ]
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let ui_suite_id = ui_suite["id"].as_i64().unwrap();

    let (st, fail_run) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/qa-lab/testing/suites/{ui_suite_id}/run"),
            Some(json!({
                "testEnvId": test_env_id,
                "commitSha": "bad202",
                "browser": "firefox",
                "viewport": "390x844"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(fail_run["run"]["status"], "failed");
    assert_eq!(fail_run["cases"][0]["failureCategory"], "a11y_violation");

    // Verify failure cluster tracked firstCommitSha and can be triaged
    let (st, clusters) = env
        .call(&c, "GET", "/api/v1/projects/qa-lab/testing/failures", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let cl_arr = clusters.as_array().unwrap();
    assert_eq!(cl_arr.len(), 1);
    assert_eq!(cl_arr[0]["firstCommitSha"], "bad202");
    assert_eq!(cl_arr[0]["category"], "a11y_violation");
    let cl_id = cl_arr[0]["id"].as_i64().unwrap();

    let (st, triaged) = env
        .call(
            &c,
            "PATCH",
            &format!("/api/v1/projects/qa-lab/testing/failures/{cl_id}"),
            Some(json!({ "status": "known_issue", "issueRef": "QA-404" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(triaged["status"], "known_issue");
    assert_eq!(triaged["issueRef"], "QA-404");

    // 4. Coverage reporting (LCOV baseline + Cobertura gate failure & delta)
    let (st, cov1) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/qa-lab/testing/coverage",
            Some(json!({
                "format": "lcov",
                "branch": "main",
                "commitSha": "abc100",
                "minThresholdPct": 80.0,
                "payload": "SF:src/orders.rs\nLF:20\nLH:18\nBRF:4\nBRH:4\nend_of_record\n"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(cov1["linePct"], 90.0);
    assert_eq!(cov1["gatePassed"], true);

    let (st, cov2) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/qa-lab/testing/coverage",
            Some(json!({
                "format": "cobertura",
                "branch": "main",
                "commitSha": "abc105",
                "minThresholdPct": 80.0,
                "payload": "<coverage><packages><package><classes><class filename=\"src/orders.rs\"><lines><line number=\"1\" hits=\"1\"/><line number=\"2\" hits=\"0\"/></lines></class></classes></package></packages></coverage>"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(cov2["linePct"], 50.0);
    assert_eq!(cov2["gatePassed"], false);
    assert_eq!(cov2["deltaLinePct"], -40.0);

    // 5. Flakiness detection across runs + quarantine skip enforcement
    let (st, flaky_suite) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/qa-lab/testing/suites",
            Some(json!({
                "name": "race-condition-check",
                "kind": "api",
                "config": {
                    "cases": [{ "name": "flaky_cache_lookup", "mockResponse": { "status": 200 } }]
                }
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let flaky_id = flaky_suite["id"].as_i64().unwrap();

    // Alternate pass -> fail -> pass to generate flips
    for outcome in [
        ("passed", ""),
        ("failed", "timeout waiting for lock"),
        ("passed", ""),
    ] {
        let (st, _) = env
            .call(
                &c,
                "POST",
                &format!("/api/v1/projects/qa-lab/testing/suites/{flaky_id}/run"),
                Some(json!({
                    "simulateOutcomes": [{ "name": "flaky_cache_lookup", "status": outcome.0, "message": outcome.1 }]
                })),
            )
            .await;
        assert_eq!(st, StatusCode::OK);
    }

    let (st, flaky_list) = env
        .call(&c, "GET", "/api/v1/projects/qa-lab/testing/flakiness", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let entry = flaky_list
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["testKey"] == "flaky_cache_lookup")
        .expect("flaky_cache_lookup reported");
    assert!(entry["flipCount"].as_i64().unwrap() >= 2);
    assert!(entry["flakeRate"].as_f64().unwrap() > 0.0);

    // Quarantine flaky_cache_lookup and verify next suite run skips it cleanly
    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/qa-lab/testing/quarantine",
            Some(json!({
                "testKey": "flaky_cache_lookup",
                "suiteName": "race-condition-check",
                "reason": "timing race in CI cache",
                "flakeRate": entry["flakeRate"],
                "quarantined": true
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, qrun) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/qa-lab/testing/suites/{flaky_id}/run"),
            Some(json!({ "skipQuarantined": true })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(qrun["run"]["skippedCases"], 1);

    // 6. Teardown environment & verify summary dashboard
    let (st, torn) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/qa-lab/testing/environments/{test_env_id}/teardown"),
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(torn["status"], "torn_down");

    let (st, dash) = env
        .call(&c, "GET", "/api/v1/projects/qa-lab/testing/dashboard", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(dash["totalSuites"], 3);
    assert_eq!(dash["quarantinedCount"], 1);
    assert!(dash["flakyTestsCount"].as_i64().unwrap() >= 1);
}

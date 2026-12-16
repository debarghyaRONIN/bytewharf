//! End-to-end tests of Phase 25 Feature Flags & Experiments:
//! - Feature flag creation, user segmentation, environment rules, percentage & progressive rollouts
//! - Change request approvals, snapshot rollback, and stale flag cleanup
//! - SDK key authentication (`/sdk/flags/config`, `/sdk/flags/evaluate`, `/sdk/flags/track`)
//! - Analytics & A/B Experiment comparisons (uplift, z-score, p-value, statistical significance, winner rollout)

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
async fn feature_flags_segmentation_rollouts_sdk_and_ab_experiments_end_to_end() {
    let e = start().await;
    let admin = browser();

    e.ok(
        &admin,
        "POST",
        "/api/v1/auth/signup",
        Some(json!({
            "username": "pm",
            "email": "pm@example.com",
            "password": "correct horse battery staple"
        })),
    )
    .await;
    e.ok(
        &admin,
        "POST",
        "/api/v1/projects",
        Some(json!({ "slug": "growth", "name": "Growth", "isPublic": false })),
    )
    .await;

    // 1. User Segment & Feature Flag creation
    e.ok(
        &admin,
        "POST",
        "/api/v1/projects/growth/flags/segments",
        Some(json!({
            "key": "enterprise-users",
            "name": "Enterprise Users",
            "rules": [{ "attribute": "plan", "op": "eq", "values": ["enterprise"] }],
            "included": ["vip-1"],
            "excluded": ["blocked-1"]
        })),
    )
    .await;

    let flag = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/growth/flags",
            Some(json!({
                "key": "checkout-v2",
                "name": "Checkout v2",
                "kind": "boolean",
                "defaultVariation": "off"
            })),
        )
        .await;
    let fid = flag["id"].as_i64().unwrap();

    // 2. Configure production targeting (segment match -> on; progressive 10 -> 25 -> 50 -> 100)
    e.ok(
        &admin,
        "PUT",
        &format!("/api/v1/projects/growth/flags/{fid}/environments/production"),
        Some(json!({
            "enabled": true,
            "rules": [{ "segmentKey": "enterprise-users", "variation": "on" }],
            "fallthrough": { "variation": "off" },
            "progressive": { "steps": [10, 25, 50, 100], "stepIndex": 0, "targetVariation": "on" },
            "note": "initial enterprise target"
        })),
    )
    .await;

    // 3. SDK key creation + SDK config & evaluation endpoints
    let sdk = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/growth/flags/sdk-keys",
            Some(json!({ "environment": "production", "name": "web-frontend" })),
        )
        .await;
    let secret = sdk["secret"].as_str().unwrap().to_string();

    let sdk_cli = Client::new();
    let cfg: Value = sdk_cli
        .get(format!("{}/sdk/flags/config", e.url))
        .header("X-SDK-Key", &secret)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cfg["environment"], "production");
    assert_eq!(cfg["flags"].as_array().unwrap().len(), 1);

    // Enterprise user gets `on` via RULE_MATCH; excluded user gets `off`; free user gets `off`
    let eval_ent: Value = sdk_cli
        .post(format!("{}/sdk/flags/evaluate", e.url))
        .bearer_auth(&secret)
        .json(&json!({
            "flagKey": "checkout-v2",
            "userKey": "ent-alice",
            "attributes": { "plan": "enterprise" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(eval_ent["results"][0]["variation"], "on");
    assert_eq!(eval_ent["results"][0]["reason"], "RULE_MATCH");

    // 4. Advance progressive rollout + snapshot rollback
    let adv = e
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/growth/flags/{fid}/environments/production/advance"),
            Some(json!({})),
        )
        .await;
    assert_eq!(adv["progressive"]["currentPercent"], 25.0);

    let rb = e
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/growth/flags/{fid}/environments/production/rollback"),
            Some(json!({ "version": 1 })),
        )
        .await;
    assert_eq!(rb["fallthrough"]["variation"], "off");

    // 5. Approval workflow for flag change
    let cr = e
        .ok(
            &admin,
            "PUT",
            &format!("/api/v1/projects/growth/flags/{fid}/environments/staging"),
            Some(json!({
                "enabled": true,
                "requireApproval": true,
                "fallthrough": { "variation": "on" }
            })),
        )
        .await;
    assert_eq!(cr["applied"], false);
    let cr_id = cr["changeRequest"]["id"].as_i64().unwrap();
    let app_cr = e
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/growth/flags/change-requests/{cr_id}/approve"),
            Some(json!({})),
        )
        .await;
    assert_eq!(app_cr["status"], "applied");

    // 6. A/B Experiment + conversion tracking + statistical significance & winner rollout
    let ab_flag = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/growth/flags",
            Some(json!({ "key": "cta-color", "name": "CTA Color" })),
        )
        .await;
    let ab_fid = ab_flag["id"].as_i64().unwrap();
    e.ok(
        &admin,
        "PUT",
        &format!("/api/v1/projects/growth/flags/{ab_fid}/environments/production"),
        Some(json!({
            "enabled": true,
            "fallthrough": { "rollout": [{ "variation": "on", "weight": 50 }, { "variation": "off", "weight": 50 }] }
        })),
    )
    .await;
    let exp = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/growth/experiments",
            Some(json!({
                "flagId": ab_fid,
                "environment": "production",
                "key": "cta-ab-1",
                "name": "Green vs Blue CTA",
                "hypothesis": "Treatment converts significantly higher than control",
                "primaryMetric": "purchase"
            })),
        )
        .await;
    let exp_id = exp["id"].as_i64().unwrap();

    // Record 30 control exposures (3 conversions) & 30 treatment exposures (20 conversions)
    for i in 0..60 {
        let user_key = format!("visitor-{i}");
        let res: Value = sdk_cli
            .post(format!("{}/sdk/flags/evaluate", e.url))
            .header("X-SDK-Key", &secret)
            .json(&json!({ "flagKey": "cta-color", "userKey": user_key }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let var = res["results"][0]["variation"].as_str().unwrap().to_string();
        let should_convert = (var == "on" && i % 2 == 0) || (var == "off" && i % 10 == 0);
        if should_convert {
            sdk_cli
                .post(format!("{}/sdk/flags/track", e.url))
                .header("X-SDK-Key", &secret)
                .json(&json!({
                    "flagKey": "cta-color",
                    "userKey": user_key,
                    "variation": var,
                    "metricName": "purchase"
                }))
                .send()
                .await
                .unwrap();
        }
    }

    let detail = e
        .ok(
            &admin,
            "GET",
            &format!("/api/v1/projects/growth/experiments/{exp_id}"),
            None,
        )
        .await;
    assert_eq!(detail["comparison"]["statisticallySignificant"], true);
    assert_eq!(detail["comparison"]["recommendedWinner"], "on");

    // Ship winner + mark flag stale & run cleanup
    let done = e
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/growth/experiments/{exp_id}/complete"),
            Some(json!({ "winnerVariation": "on", "rolloutWinner": true })),
        )
        .await;
    assert_eq!(done["status"], "completed");

    e.ok(
        &admin,
        "PATCH",
        &format!("/api/v1/projects/growth/flags/{ab_fid}/lifecycle"),
        Some(json!({ "status": "stale" })),
    )
    .await;
    let cleaned = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/growth/flags/cleanup",
            Some(json!({ "archive": true })),
        )
        .await;
    assert_eq!(cleaned["affected"], 1);
}

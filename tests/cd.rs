//! End-to-end tests of Phase 15 Continuous Delivery: environment groups, environments,
//! environment-scoped encrypted secrets, deployment templates, freeze windows, approvals,
//! multi-environment deployment pipelines, manual rollback, CI environment binding, and
//! deployment notifications/webhooks.

use std::sync::Arc;

use axum::{Router, body::Bytes, http::StatusCode as AxumStatus, routing::post};
use bytewharf::config::Config;
use bytewharf::server::{AppState, router, webhook_maintenance};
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
    tokio::spawn(webhook_maintenance(state.clone()));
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

    async fn status(
        &self,
        c: &Client,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> StatusCode {
        self.call(c, method, path, body).await.0
    }
}

#[tokio::test]
async fn environments_pipelines_approvals_freezes_and_rollback() {
    let env = start().await;
    let admin = browser();
    let releaser = browser();

    env.ok(
        &admin,
        "POST",
        "/api/v1/auth/signup",
        Some(json!({"username": "alice", "email": "alice@example.com", "password": "password123"})),
    )
    .await;
    env.ok(
        &releaser,
        "POST",
        "/api/v1/auth/signup",
        Some(json!({"username": "bob", "email": "bob@example.com", "password": "password123"})),
    )
    .await;

    env.ok(
        &admin,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "web", "name": "Web App", "isPublic": false})),
    )
    .await;
    // Grant bob Maintainer role on project `web`.
    env.ok(
        &admin,
        "POST",
        "/api/v1/projects/web/access",
        Some(json!({"user": "bob", "role": "maintainer"})),
    )
    .await;

    // 1. Environment groups + 3 tier environments.
    let grp = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/web/environment-groups",
            Some(json!({"name": "US Cloud", "description": "North America clusters"})),
        )
        .await;
    let gid = grp["id"].as_i64().unwrap();

    env.ok(
        &admin,
        "POST",
        "/api/v1/projects/web/environments",
        Some(json!({
            "slug": "dev",
            "name": "Development",
            "tier": "development",
            "url": "https://dev.web.local",
            "groupId": gid,
            "variables": {"LOG_LEVEL": "debug"}
        })),
    )
    .await;
    let stg = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/web/environments",
            Some(json!({
                "slug": "staging",
                "name": "Staging",
                "tier": "staging",
                "url": "https://staging.web.local",
                "groupId": gid,
                "variables": {"LOG_LEVEL": "info", "APP_ENV": "staging"}
            })),
        )
        .await;
    let stg_id = stg["id"].as_i64().unwrap();
    // Set an environment-scoped encrypted secret on staging and verify plaintext is never returned.
    assert_eq!(
        env.status(
            &admin,
            "PUT",
            &format!("/api/v1/projects/web/environments/{stg_id}/secrets/DEPLOY_KEY"),
            Some(json!({"value": "super-secret-stg-key"})),
        )
        .await,
        StatusCode::NO_CONTENT
    );
    let stg_get = env
        .ok(
            &admin,
            "GET",
            &format!("/api/v1/projects/web/environments/{stg_id}"),
            None,
        )
        .await;
    assert_eq!(stg_get["secretNames"][0]["name"], "DEPLOY_KEY");
    assert!(!stg_get.to_string().contains("super-secret-stg-key"));

    env.ok(
        &admin,
        "POST",
        "/api/v1/projects/web/environments",
        Some(json!({
            "slug": "production",
            "name": "Production",
            "tier": "production",
            "url": "https://web.example.com",
            "groupId": gid,
            "protectionRules": {
                "minApprovals": 1,
                "requiredApprovers": ["alice"],
                "allowedBranches": ["main", "release/*"]
            },
            "variables": {"APP_ENV": "production"}
        })),
    )
    .await;

    // Disallowed branch blocked by protection rules.
    assert_eq!(
        env.status(
            &admin,
            "POST",
            "/api/v1/projects/web/deployments",
            Some(json!({"environment": "production", "releaseRef": "feature/wip"})),
        )
        .await,
        StatusCode::FORBIDDEN
    );

    // 2. Deployment template + Multi-environment deployment pipeline.
    let tpl = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/web/deployment-templates",
            Some(json!({
                "name": "Zero Downtime",
                "strategy": "rolling",
                "stepsScript": "deploy-ctl rollout",
                "variables": {"ROLLOUT_BATCH": "25%"},
                "minApprovals": 0
            })),
        )
        .await;
    let tpl_id = tpl["id"].as_i64().unwrap();

    let pipe = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/web/deployment-pipelines",
            Some(json!({
                "name": "Release Train",
                "stages": [
                    {"environmentSlug": "dev", "autoPromote": true, "templateId": tpl_id},
                    {"environmentSlug": "staging", "autoPromote": true, "templateId": tpl_id},
                    {"environmentSlug": "production", "autoPromote": false, "templateId": tpl_id}
                ]
            })),
        )
        .await;
    let pipe_id = pipe["id"].as_i64().unwrap();

    // Trigger pipeline -> creates deployment #1 in 'dev' (in_progress).
    let d1 = env
        .ok(
            &releaser,
            "POST",
            &format!("/api/v1/projects/web/deployment-pipelines/{pipe_id}/trigger"),
            Some(json!({"releaseRef": "release/1.0", "commitSha": "aaaa1111", "summary": "v1.0"})),
        )
        .await;
    assert_eq!(d1["environmentSlug"], "dev");
    assert_eq!(d1["status"], "in_progress");
    assert_eq!(d1["strategy"], "rolling");

    // Completing dev succeeds and automatically promotes to staging!
    env.ok(
        &releaser,
        "POST",
        &format!("/api/v1/projects/web/deployments/{}/complete", d1["id"]),
        Some(json!({"status": "succeeded"})),
    )
    .await;
    let list_stg = env
        .ok(
            &admin,
            "GET",
            "/api/v1/projects/web/deployments?environment=staging",
            None,
        )
        .await;
    assert_eq!(list_stg.as_array().unwrap().len(), 1);
    let d2_id = list_stg[0]["id"].as_i64().unwrap();
    assert_eq!(list_stg[0]["status"], "in_progress");

    // Completing staging does NOT auto-promote to production (autoPromote=false).
    env.ok(
        &releaser,
        "POST",
        &format!("/api/v1/projects/web/deployments/{d2_id}/complete"),
        Some(json!({"status": "succeeded"})),
    )
    .await;
    let list_prod_before = env
        .ok(
            &admin,
            "GET",
            "/api/v1/projects/web/deployments?environment=production",
            None,
        )
        .await;
    assert_eq!(list_prod_before.as_array().unwrap().len(), 0);

    // Promote manually to production -> enters pending_approval!
    let d3 = env
        .ok(
            &releaser,
            "POST",
            &format!("/api/v1/projects/web/deployments/{d2_id}/promote"),
            Some(json!({})),
        )
        .await;
    assert_eq!(d3["environmentSlug"], "production");
    assert_eq!(d3["status"], "pending_approval");
    assert_eq!(d3["requiredApprovals"], 1);
    let d3_id = d3["id"].as_i64().unwrap();

    // Non-required approver bob cannot approve production (403).
    assert_eq!(
        env.status(
            &releaser,
            "POST",
            &format!("/api/v1/projects/web/deployments/{d3_id}/approve"),
            Some(json!({"comment": "me"})),
        )
        .await,
        StatusCode::FORBIDDEN
    );

    // 3. Activate freeze window matching `prod*`: blocks approval and new deployments (423 Locked).
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let freeze = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/web/freeze-windows",
            Some(json!({
                "name": "Black Friday Freeze",
                "environmentPattern": "prod*",
                "startsAt": now_ms - 60_000,
                "endsAt": now_ms + 3_600_000,
                "active": true
            })),
        )
        .await;
    let freeze_id = freeze["id"].as_i64().unwrap();
    assert_eq!(
        env.status(
            &admin,
            "POST",
            &format!("/api/v1/projects/web/deployments/{d3_id}/approve"),
            Some(json!({"comment": "try during freeze"})),
        )
        .await,
        StatusCode::LOCKED
    );

    // Remove freeze window -> Alice approves production and completes v1.0!
    assert_eq!(
        env.status(
            &admin,
            "DELETE",
            &format!("/api/v1/projects/web/freeze-windows/{freeze_id}"),
            None,
        )
        .await,
        StatusCode::NO_CONTENT
    );
    let d3_approved = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/web/deployments/{d3_id}/approve"),
            Some(json!({"comment": "LGTM"})),
        )
        .await;
    assert_eq!(d3_approved["status"], "in_progress");
    env.ok(
        &releaser,
        "POST",
        &format!("/api/v1/projects/web/deployments/{d3_id}/complete"),
        Some(json!({"status": "succeeded"})),
    )
    .await;

    // 4. Deploy v2.0 -> approve -> complete -> then Manual Rollback back to v1.0!
    let v2 = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/web/deployments",
            Some(json!({"environment": "production", "releaseRef": "release/2.0", "summary": "v2.0"})),
        )
        .await;
    let v2_id = v2["id"].as_i64().unwrap();
    env.ok(
        &admin,
        "POST",
        &format!("/api/v1/projects/web/deployments/{v2_id}/approve"),
        Some(json!({})),
    )
    .await;
    env.ok(
        &admin,
        "POST",
        &format!("/api/v1/projects/web/deployments/{v2_id}/complete"),
        Some(json!({"status": "failed", "summary": "health check error"})),
    )
    .await;

    let rb = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/web/deployments/{v2_id}/rollback"),
            Some(json!({})),
        )
        .await;
    assert_eq!(rb["releaseRef"], "release/1.0");
    assert_eq!(rb["rolledBackFromId"], d3_id);
    assert_eq!(rb["status"], "pending_approval");
    let v2_after = env
        .ok(
            &admin,
            "GET",
            &format!("/api/v1/projects/web/deployments/{v2_id}"),
            None,
        )
        .await;
    assert_eq!(v2_after["status"], "rolled_back");
}

#[tokio::test]
async fn ci_pipeline_environment_injection_and_notifications() {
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
        Some(json!({"slug": "svc", "name": "Service", "isPublic": false})),
    )
    .await;
    env.ok(
        &admin,
        "POST",
        "/api/v1/projects/svc/repos",
        Some(json!({"slug": "api"})),
    )
    .await;

    // Stand up a local webhook receiver subscribed to `deployment` events.
    let events: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let events_ref = events.clone();
    let hook_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_url = format!("http://{}/hook", hook_listener.local_addr().unwrap());
    let hook_app = Router::new().route(
        "/hook",
        post(move |body: Bytes| {
            let events = events_ref.clone();
            async move {
                if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                    events.lock().await.push(v);
                }
                AxumStatus::OK
            }
        }),
    );
    tokio::spawn(async move { axum::serve(hook_listener, hook_app).await.unwrap() });
    env.ok(
        &admin,
        "POST",
        "/api/v1/projects/svc/webhooks",
        Some(json!({"url": hook_url, "events": ["deployment"], "secret": "whsec", "active": true})),
    )
    .await;

    // Create `staging` environment with variable & encrypted secret.
    let stg = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/svc/environments",
            Some(json!({
                "slug": "staging",
                "name": "Staging",
                "tier": "staging",
                "url": "https://stg.svc.internal",
                "variables": {"CLUSTER": "stg-1"}
            })),
        )
        .await;
    let stg_id = stg["id"].as_i64().unwrap();
    assert_eq!(
        env.status(
            &admin,
            "PUT",
            &format!("/api/v1/projects/svc/environments/{stg_id}/secrets/KUBE_TOKEN"),
            Some(json!({"value": "tok-xyz"})),
        )
        .await,
        StatusCode::NO_CONTENT
    );

    // Commit `.bytewharf/pipeline.yaml` with `environment: staging` on deploy job.
    let pipeline = "image: alpine:3\njobs:\n  deploy:\n    environment: staging\n    runs_on: [linux]\n    steps:\n      - name: deploy\n        run: echo deploying\n";
    env.ok(
        &admin,
        "PUT",
        "/api/v1/projects/svc/repos/api/files",
        Some(json!({
            "branch": "main",
            "path": ".bytewharf/pipeline.yaml",
            "content": pipeline,
            "message": "add cd pipeline"
        })),
    )
    .await;

    // Claim job via runner: environment URL, vars, and decrypted environment secret arrive!
    let runner_reg = env
        .ok(
            &admin,
            "POST",
            "/api/v1/admin/runners",
            Some(json!({"name": "cd-runner"})),
        )
        .await;
    let r_token = runner_reg["token"].as_str().unwrap().to_string();
    let r_http = Client::new();
    let claim = r_http
        .post(format!("{}/api/v1/runner/claim", env.url))
        .bearer_auth(&r_token)
        .header("X-Bytewharf-Request", "1")
        .json(&json!({"labels": ["linux"], "version": "1.0", "capacity": 1}))
        .send()
        .await
        .unwrap();
    assert_eq!(claim.status(), StatusCode::OK);
    let job: Value = claim.json().await.unwrap();
    assert_eq!(job["steps"][0]["env"]["BYTEWHARF_ENVIRONMENT"], "staging");
    assert_eq!(
        job["steps"][0]["env"]["BYTEWHARF_ENVIRONMENT_URL"],
        "https://stg.svc.internal"
    );
    assert_eq!(job["steps"][0]["env"]["CLUSTER"], "stg-1");
    assert_eq!(job["steps"][0]["secrets"]["KUBE_TOKEN"], "tok-xyz");

    // Run step 0 and finish job -> tracked deployment transitions to `succeeded`.
    let jt = job["jobToken"].as_str().unwrap();
    r_http
        .post(format!("{}/api/v1/runner/job/steps/0/start", env.url))
        .bearer_auth(jt)
        .header("X-Bytewharf-Request", "1")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    r_http
        .post(format!("{}/api/v1/runner/job/steps/0/finish", env.url))
        .bearer_auth(jt)
        .header("X-Bytewharf-Request", "1")
        .json(&json!({"status": "success", "exitCode": 0}))
        .send()
        .await
        .unwrap();
    let fin = r_http
        .post(format!("{}/api/v1/runner/job/finish", env.url))
        .bearer_auth(jt)
        .header("X-Bytewharf-Request", "1")
        .json(&json!({"status": "success"}))
        .send()
        .await
        .unwrap();
    assert!(fin.status().is_success());

    let deps = env
        .ok(&admin, "GET", "/api/v1/projects/svc/deployments", None)
        .await;
    assert_eq!(deps.as_array().unwrap().len(), 1);
    assert_eq!(deps[0]["status"], "succeeded");
    assert_eq!(deps[0]["environmentSlug"], "staging");

    // Wait briefly for in-app notification & webhook delivery.
    let notifs = env
        .ok(&admin, "GET", "/api/v1/user/notifications", None)
        .await;
    assert!(
        notifs["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["kind"] == "deployment"),
        "expected deployment notification: {notifs}"
    );
    for _ in 0..30 {
        if !events.lock().await.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let delivered = events.lock().await;
    assert!(
        delivered.iter().any(|e| e["event"] == "deployment"),
        "expected deployment webhook event, got: {delivered:?}"
    );
}

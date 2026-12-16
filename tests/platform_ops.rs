//! End-to-end tests of Phase 14: platform & repository backups/restoration, data retention
//! policies, usage metering, resource quotas, concurrent execution caps, resource isolation,
//! system health, maintenance mode, and deployment manifests.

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

async fn setup_users(env: &Env) -> (Client, Client) {
    let admin = browser();
    let dev = browser();
    env.ok(
        &admin,
        "POST",
        "/api/v1/auth/signup",
        Some(json!({"username": "admin", "email": "admin@example.com", "password": "password123"})),
    )
    .await;
    env.ok(
        &dev,
        "POST",
        "/api/v1/auth/signup",
        Some(json!({"username": "dev", "email": "dev@example.com", "password": "password123"})),
    )
    .await;
    (admin, dev)
}

#[tokio::test]
async fn quotas_concurrency_isolation_and_metering() {
    let env = start().await;
    let (admin, dev) = setup_users(&env).await;

    // Anonymous health probe works and reports ok.
    let (h_status, h_body) = env.call(&dev, "GET", "/healthz", None).await;
    assert_eq!(h_status, StatusCode::OK);
    assert_eq!(h_body["status"], "ok");
    assert_eq!(h_body["databaseOk"], true);
    assert_eq!(h_body["gitOk"], true);
    assert_eq!(
        env.status(&dev, "GET", "/api/v1/health", None).await,
        StatusCode::OK
    );

    // Non-admin cannot access system ops endpoints.
    assert_eq!(
        env.status(&dev, "GET", "/api/v1/admin/system", None).await,
        StatusCode::FORBIDDEN
    );

    // Admin inspects system health, WAL checkpoint, and deployment manifests.
    let sys = env.ok(&admin, "GET", "/api/v1/admin/system", None).await;
    assert_eq!(sys["status"], "ok");
    assert_eq!(sys["db"]["integrityOk"], true);
    assert_eq!(sys["auditIntact"], true);
    assert!(sys["upgrade"]["checklist"].as_array().unwrap().len() >= 3);

    let vac = env
        .ok(
            &admin,
            "POST",
            "/api/v1/admin/system/vacuum",
            Some(json!({})),
        )
        .await;
    assert_eq!(vac["integrityOk"], true);

    let manifests = env
        .ok(&admin, "GET", "/api/v1/admin/deployment", None)
        .await;
    assert!(
        manifests["kubernetes"]
            .as_str()
            .unwrap()
            .contains("StatefulSet")
    );
    assert!(
        manifests["dockerCompose"]
            .as_str()
            .unwrap()
            .contains("bytewharf-runner")
    );
    assert!(manifests["systemd"].as_str().unwrap().contains("ExecStart"));

    // Create project & primary repository.
    env.ok(
        &admin,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "ops", "name": "Ops Project", "isPublic": false})),
    )
    .await;
    env.ok(
        &admin,
        "POST",
        "/api/v1/projects/ops/repos",
        Some(json!({"slug": "app"})),
    )
    .await;

    // Commit a pipeline file without explicit job resources.
    let pipeline_yml = "image: alpine:3\njobs:\n  build:\n    runs_on: [linux]\n    steps:\n      - name: echo\n        run: echo ok\n";
    env.ok(
        &admin,
        "PUT",
        "/api/v1/projects/ops/repos/app/files",
        Some(json!({
            "branch": "main",
            "path": ".bytewharf/pipeline.yaml",
            "content": pipeline_yml,
            "message": "add pipeline"
        })),
    )
    .await;

    // Set project quotas: maxRepos = 1, maxConcurrentRuns = 2 (briefly to queue 2 runs),
    // and resource isolation defaults.
    env.ok(
        &admin,
        "PUT",
        "/api/v1/admin/quotas/ops",
        Some(json!({
            "maxRepos": 1,
            "maxStorageBytes": 0,
            "maxConcurrentRuns": 2,
            "maxWorkspaces": 1,
            "defaultJobCpus": "1.5",
            "defaultJobMemory": "1536m"
        })),
    )
    .await;

    // 2nd repository in 'ops' is blocked by maxRepos = 1.
    let s = env
        .status(
            &admin,
            "POST",
            "/api/v1/projects/ops/repos",
            Some(json!({"slug": "second"})),
        )
        .await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);

    // Committing `.bytewharf/pipeline.yaml` triggers run #1 automatically on push.
    // Start 1 more manual run (#2), then verify a 3rd active run is rejected (limit 2).
    env.ok(
        &admin,
        "POST",
        "/api/v1/projects/ops/repos/app/runs",
        Some(json!({"branch": "main"})),
    )
    .await;
    // 3rd run is rejected cleanly (limit 2).
    assert_eq!(
        env.status(
            &admin,
            "POST",
            "/api/v1/projects/ops/repos/app/runs",
            Some(json!({"branch": "main"})),
        )
        .await,
        StatusCode::TOO_MANY_REQUESTS
    );

    // Tighten maxConcurrentRuns to 1 so runner scheduler only runs 1 at a time!
    env.ok(
        &admin,
        "PUT",
        "/api/v1/admin/quotas/ops",
        Some(json!({
            "maxRepos": 1,
            "maxStorageBytes": 0,
            "maxConcurrentRuns": 1,
            "maxWorkspaces": 1,
            "defaultJobCpus": "1.5",
            "defaultJobMemory": "1536m"
        })),
    )
    .await;

    // Register runner and claim job 1.
    let runner_reg = env
        .ok(
            &admin,
            "POST",
            "/api/v1/admin/runners",
            Some(json!({"name": "ops-runner"})),
        )
        .await;
    let runner_token = runner_reg["token"].as_str().unwrap().to_string();

    let runner_http = Client::new();
    let claim1 = runner_http
        .post(format!("{}/api/v1/runner/claim", env.url))
        .bearer_auth(&runner_token)
        .header("X-Bytewharf-Request", "1")
        .json(&json!({"labels": ["linux"], "version": "1.0", "capacity": 2}))
        .send()
        .await
        .unwrap();
    assert_eq!(claim1.status(), StatusCode::OK);
    let job1: Value = claim1.json().await.unwrap();
    // Resource isolation defaults injected automatically!
    assert_eq!(job1["resources"]["cpus"], "1.5");
    assert_eq!(job1["resources"]["memory"], "1536m");

    // Polling again while run 1 is running returns 204 because maxConcurrentRuns=1!
    let claim_blocked = runner_http
        .post(format!("{}/api/v1/runner/claim", env.url))
        .bearer_auth(&runner_token)
        .header("X-Bytewharf-Request", "1")
        .json(&json!({"labels": ["linux"], "version": "1.0", "capacity": 2}))
        .send()
        .await
        .unwrap();
    assert_eq!(claim_blocked.status(), StatusCode::NO_CONTENT);

    // Finish job 1.
    let jt1 = job1["jobToken"].as_str().unwrap();
    let res_fin = runner_http
        .post(format!("{}/api/v1/runner/job/finish", env.url))
        .bearer_auth(jt1)
        .header("X-Bytewharf-Request", "1")
        .json(&json!({"status": "success"}))
        .send()
        .await
        .unwrap();
    assert!(res_fin.status().is_success());

    // Now run 2 can be claimed!
    let claim2 = runner_http
        .post(format!("{}/api/v1/runner/claim", env.url))
        .bearer_auth(&runner_token)
        .header("X-Bytewharf-Request", "1")
        .json(&json!({"labels": ["linux"], "version": "1.0", "capacity": 2}))
        .send()
        .await
        .unwrap();
    assert_eq!(claim2.status(), StatusCode::OK);

    // Check usage metering on project & org.
    let proj_usage = env
        .ok(&admin, "GET", "/api/v1/projects/ops/usage", None)
        .await;
    assert_eq!(proj_usage["reposCount"], 1);
    assert!(proj_usage["gitBytes"].as_i64().unwrap() > 0);
    assert_eq!(proj_usage["quota"]["maxRepos"], 1);
    assert_eq!(proj_usage["quota"]["defaultJobCpus"], "1.5");

    let org_usage = env.ok(&admin, "GET", "/api/v1/admin/usage", None).await;
    assert_eq!(org_usage["totals"]["projects"], 1);
    assert_eq!(org_usage["totals"]["repos"], 1);

    // Toggle maintenance mode: health becomes "maintenance" and mutations return 503.
    env.ok(
        &admin,
        "POST",
        "/api/v1/admin/system/maintenance",
        Some(json!({"maintenanceMode": true})),
    )
    .await;
    let h_maint = env.ok(&dev, "GET", "/healthz", None).await;
    assert_eq!(h_maint["status"], "maintenance");
    assert_eq!(
        env.status(
            &admin,
            "POST",
            "/api/v1/projects/ops/repos/app/runs",
            Some(json!({"branch": "main"})),
        )
        .await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    env.ok(
        &admin,
        "POST",
        "/api/v1/admin/system/maintenance",
        Some(json!({"maintenanceMode": false})),
    )
    .await;
}

#[tokio::test]
async fn backups_restoration_and_retention() {
    let env = start().await;
    let (admin, _) = setup_users(&env).await;

    env.ok(
        &admin,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "vault", "name": "Vault Project", "isPublic": false})),
    )
    .await;
    env.ok(
        &admin,
        "POST",
        "/api/v1/projects/vault/repos",
        Some(json!({"slug": "core"})),
    )
    .await;

    // Commit v1 of README.md.
    env.ok(
        &admin,
        "PUT",
        "/api/v1/projects/vault/repos/core/files",
        Some(json!({
            "branch": "main",
            "path": "README.md",
            "content": "version-one\n",
            "message": "commit v1"
        })),
    )
    .await;

    // 1. Repository backup -> mutate -> restore.
    let repo_bkp = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/vault/repos/core/backups",
            Some(json!({"notes": "before refactor"})),
        )
        .await;
    let rb_id = repo_bkp["id"].as_i64().unwrap();
    assert_eq!(repo_bkp["kind"], "repo");
    assert!(repo_bkp["sizeBytes"].as_i64().unwrap() > 0);

    // Download works.
    let dl = admin
        .get(format!(
            "{}/api/v1/projects/vault/repos/core/backups/{rb_id}/download",
            env.url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), StatusCode::OK);
    let tar_bytes = dl.bytes().await.unwrap();
    assert!(tar_bytes.len() >= 1024);

    // Mutate repository with v2 & extra file.
    env.ok(
        &admin,
        "PUT",
        "/api/v1/projects/vault/repos/core/files",
        Some(json!({
            "branch": "main",
            "path": "extra.txt",
            "content": "should-disappear\n",
            "message": "commit v2"
        })),
    )
    .await;

    // Restore repository backup and verify extra.txt is gone & README.md is intact.
    let repo_restored = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/vault/repos/core/backups/{rb_id}/restore"),
            Some(json!({})),
        )
        .await;
    assert_eq!(repo_restored["restored"], true);
    let readme = env
        .ok(
            &admin,
            "GET",
            "/api/v1/projects/vault/repos/core/file?ref=main&path=README.md",
            None,
        )
        .await;
    assert_eq!(readme["content"], "version-one\n");
    assert_eq!(
        env.status(
            &admin,
            "GET",
            "/api/v1/projects/vault/repos/core/file?ref=main&path=extra.txt",
            None,
        )
        .await,
        StatusCode::NOT_FOUND
    );

    // 2. Full platform backup -> verify -> mutate platform -> restore platform.
    let full_bkp = env
        .ok(
            &admin,
            "POST",
            "/api/v1/admin/backups",
            Some(json!({"notes": "golden baseline"})),
        )
        .await;
    let fb_id = full_bkp["id"].as_i64().unwrap();
    assert_eq!(full_bkp["kind"], "full");

    let verified = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/admin/backups/{fb_id}/verify"),
            Some(json!({})),
        )
        .await;
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["sha256Match"], true);
    assert_eq!(verified["databaseIntegrityOk"], true);

    // Create a new project & commit after the baseline backup.
    env.ok(
        &admin,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "ephemeral", "name": "Temp"})),
    )
    .await;
    assert_eq!(
        env.status(&admin, "GET", "/api/v1/projects/ephemeral", None)
            .await,
        StatusCode::OK
    );

    // Restore full backup -> 'ephemeral' disappears and 'vault/core' remains intact.
    let plat_restored = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/admin/backups/{fb_id}/restore"),
            Some(json!({})),
        )
        .await;
    assert_eq!(plat_restored["restored"], true);
    assert_eq!(
        env.status(&admin, "GET", "/api/v1/projects/ephemeral", None)
            .await,
        StatusCode::NOT_FOUND
    );
    let readme_after = env
        .ok(
            &admin,
            "GET",
            "/api/v1/projects/vault/repos/core/file?ref=main&path=README.md",
            None,
        )
        .await;
    assert_eq!(readme_after["content"], "version-one\n");

    // 3. Retention policy backupKeepCount = 1 prunes older full backups.
    env.ok(
        &admin,
        "PUT",
        "/api/v1/admin/retention",
        Some(json!({
            "pipelineRunDays": 30,
            "artifactDays": 14,
            "cacheDays": 14,
            "webhookDeliveryDays": 7,
            "backupKeepCount": 1
        })),
    )
    .await;
    env.ok(
        &admin,
        "POST",
        "/api/v1/admin/backups",
        Some(json!({"notes": "second"})),
    )
    .await;
    let list = env.ok(&admin, "GET", "/api/v1/admin/backups", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["notes"], "second");

    let sweep = env
        .ok(
            &admin,
            "POST",
            "/api/v1/admin/retention/run",
            Some(json!({})),
        )
        .await;
    assert!(sweep.get("deletedRuns").is_some());
}

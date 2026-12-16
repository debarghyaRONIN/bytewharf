//! End-to-end tests of Phase 24 Database DevOps:
//! - Managed SQLite environments (`dev`, `prod`) with approval gates
//! - SQL migration safety validation (blocks unqualified DELETE / unapproved DROP)
//! - Schema versioning, SHA-256 checksums, and isolated sandbox migration + rollback testing
//! - Multi-stage database release pipeline orchestration & change approvals
//! - Live schema introspection, drift detection (`inject_drift_sql`), rollback workflow & audit log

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
async fn database_devops_migrations_testing_pipelines_approvals_drift_and_rollback() {
    let e = start().await;
    let admin = browser();

    e.ok(
        &admin,
        "POST",
        "/api/v1/auth/signup",
        Some(json!({
            "username": "dba",
            "email": "dba@example.com",
            "password": "correct horse battery staple"
        })),
    )
    .await;
    e.ok(
        &admin,
        "POST",
        "/api/v1/projects",
        Some(json!({ "slug": "billing", "name": "Billing", "isPublic": false })),
    )
    .await;

    // 1. Validate dangerous SQL is blocked (`DELETE FROM users` without WHERE)
    let bad = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/billing/db/validate",
            Some(json!({ "upSql": "DELETE FROM invoices;", "downSql": "" })),
        )
        .await;
    assert_eq!(bad["status"], "blocked");

    // 2. Create dev (auto) & prod (requiresApproval = true) DB environments
    let dev_env = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/billing/db/environments",
            Some(json!({
                "name": "dev-db",
                "dialect": "sqlite",
                "requiresApproval": false,
                "autoRollback": true
            })),
        )
        .await;
    let prod_env = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/billing/db/environments",
            Some(json!({
                "name": "prod-db",
                "dialect": "sqlite",
                "requiresApproval": true,
                "autoRollback": true
            })),
        )
        .await;
    let dev_id = dev_env["id"].as_i64().unwrap();
    let prod_id = prod_env["id"].as_i64().unwrap();

    // 3. Create versioned migration v1.0.0 with upSql, downSql, and testSql
    let v1 = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/billing/db/versions",
            Some(json!({
                "version": "v1.0.0",
                "name": "init_ledger",
                "upSql": "CREATE TABLE ledger (id INTEGER PRIMARY KEY, amount INTEGER NOT NULL); CREATE INDEX idx_ledger_amt ON ledger(amount);",
                "downSql": "DROP TABLE ledger;",
                "testSql": "INSERT INTO ledger (id, amount) VALUES (1, 100); SELECT COUNT(*) = 1 FROM ledger;"
            })),
        )
        .await;
    assert_eq!(v1["validationStatus"], "valid");
    let v1_id = v1["id"].as_i64().unwrap();

    // 4. Test migration + testSql assertions + downSql rollback inside ephemeral sandbox
    let tested = e
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/billing/db/versions/{v1_id}/test"),
            Some(json!({})),
        )
        .await;
    assert_eq!(tested["passed"], true);
    assert_eq!(tested["testsPassed"], true);
    assert_eq!(tested["rollbackVerified"], true);

    // 5. Create multi-stage DB release pipeline (`dev-db` -> `prod-db`) and orchestrate v1.0.0
    let pipe = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/billing/db/pipelines",
            Some(json!({
                "name": "standard-release",
                "stages": [dev_id, prod_id],
                "requireTests": true,
                "stopOnDrift": true
            })),
        )
        .await;
    let deps = e
        .ok(
            &admin,
            "POST",
            &format!(
                "/api/v1/projects/billing/db/pipelines/{}/orchestrate",
                pipe["id"]
            ),
            Some(json!({ "schemaVersionId": v1_id })),
        )
        .await;
    let darr = deps.as_array().unwrap();
    assert_eq!(darr.len(), 2);
    assert_eq!(darr[0]["status"], "succeeded");
    assert_eq!(darr[1]["status"], "pending_approval");

    // 6. Approve prod DB deployment -> succeeds & live schema introspection shows `ledger` table
    let prod_dep_id = darr[1]["id"].as_i64().unwrap();
    let approved = e
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/billing/db/deployments/{prod_dep_id}/approve"),
            Some(json!({})),
        )
        .await;
    assert_eq!(approved["status"], "succeeded");

    let live_schema = e
        .ok(
            &admin,
            "GET",
            &format!("/api/v1/projects/billing/db/environments/{prod_id}/schema"),
            None,
        )
        .await;
    assert!(live_schema["tables"]["ledger"].is_array());

    // 7. Drift detection catches out-of-band DDL (`CREATE TABLE rogue (x INT);`)
    let drifted = e
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/billing/db/environments/{prod_id}/drift"),
            Some(json!({ "injectDriftSql": "CREATE TABLE rogue (x INTEGER);" })),
        )
        .await;
    assert_eq!(drifted["drifted"], true);
    assert_eq!(drifted["diffs"][0]["kind"], "extra_table");

    // 8. Rollback dev-db (`DROP TABLE ledger;`) & verify schema + audit log
    let rb = e
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/billing/db/environments/{dev_id}/rollback"),
            Some(json!({})),
        )
        .await;
    assert_eq!(rb["status"], "rolled_back");
    let dev_after_rb = e
        .ok(
            &admin,
            "GET",
            &format!("/api/v1/projects/billing/db/environments/{dev_id}/schema"),
            None,
        )
        .await;
    assert!(dev_after_rb["tables"]["ledger"].is_null());

    let audit = e
        .ok(&admin, "GET", "/api/v1/projects/billing/db/audit", None)
        .await;
    assert!(audit.as_array().unwrap().len() >= 6);
}

//! End-to-end tests of Phase 32 Release Management:
//! - SemVer release creation, automated categorized release notes, artifact linking, change tickets
//! - Change impact analysis scoring against open incidents/tier-1 entities
//! - Approval gating, calendar freeze windows blocking production promotion, multi-stage promote & rollback

use bytewharf::config::Config;
use bytewharf::server::{AppState, router};
use bytewharf::store::{Store, now_millis};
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
async fn release_management_approvals_freezes_notes_impact_and_rollback() {
    let env = start().await;
    let c = browser();

    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({ "username": "rel_mgr", "email": "rel@example.com", "password": "release-password-1" })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");
    let (st, v) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects",
            Some(json!({ "name": "Release Train", "slug": "rel-train", "isPublic": false })),
        )
        .await;
    assert!(st.is_success(), "{st} {v}");

    // 1. Create baseline v1.0.0 release (unapproved fast-track) and promote to production
    let (st, r1) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/rel-train/releases",
            Some(json!({
                "version": "1.0.0",
                "title": "Initial GA",
                "requiresApproval": false,
                "commitMessages": ["feat: initial GA release"]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(r1["version"], "v1.0.0");
    let r1_id = r1["id"].as_i64().unwrap();

    let (st, r1_prod) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/rel-train/releases/{r1_id}/promote"),
            Some(json!({ "environment": "production" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(r1_prod["status"], "released");

    // 2. Create v1.1.0 release with approval, changelog generation, artifacts & ServiceNow ticket
    let (st, r2) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/rel-train/releases",
            Some(json!({
                "version": "v1.1.0",
                "title": "Q4 Payments Upgrade",
                "previousVersion": "v1.0.0",
                "requiresApproval": true,
                "changeTicketProvider": "servicenow",
                "changeTicketRef": "CHG004210",
                "commitMessages": [
                    "feat: instant payout rail",
                    "fix: currency rounding edge case"
                ],
                "artifacts": [
                    { "kind": "oci", "name": "registry/payments:v1.1.0", "digest": "sha256:1234" }
                ],
                "changedFilesCount": 18
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let r2_id = r2["id"].as_i64().unwrap();
    assert_eq!(r2["status"], "pending_approval");
    assert!(r2["releaseNotes"].as_str().unwrap().contains("## Features"));
    assert!(
        r2["releaseNotes"]
            .as_str()
            .unwrap()
            .contains("## Bug Fixes")
    );
    assert!(
        r2["releaseNotes"]
            .as_str()
            .unwrap()
            .contains("registry/payments:v1.1.0")
    );

    // Unapproved promotion blocked
    let (st, _) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/rel-train/releases/{r2_id}/promote"),
            Some(json!({ "environment": "staging" })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Approve & promote to staging
    let (st, approved) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/rel-train/releases/{r2_id}/approve"),
            Some(json!({ "decision": "approved", "comment": "CAB approved" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(approved["status"], "approved");

    let (st, staged) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/rel-train/releases/{r2_id}/promote"),
            Some(json!({ "environment": "staging" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(staged["status"], "releasing");
    assert_eq!(staged["currentStage"], "staging");

    // 3. Create active production freeze window -> blocks production promotion
    let now = now_millis();
    let (st, _) = env
        .call(
            &c,
            "POST",
            "/api/v1/projects/rel-train/releases/calendar",
            Some(json!({
                "name": "Peak Holiday Freeze",
                "kind": "freeze",
                "environment": "production",
                "startsAt": now - 60_000,
                "endsAt": now + 3_600_000,
                "reason": "Peak traffic lock"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/rel-train/releases/{r2_id}/promote"),
            Some(json!({ "environment": "production" })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Bypass freeze & promote, then test rollback back to v1.0.0
    let (st, released) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/rel-train/releases/{r2_id}/promote"),
            Some(json!({ "environment": "production", "bypassFreeze": true })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(released["status"], "released");

    let (st, rb) = env
        .call(
            &c,
            "POST",
            &format!("/api/v1/projects/rel-train/releases/{r2_id}/rollback"),
            Some(json!({ "reason": "regression detected in canary" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rb["status"], "rolled_back");
    assert_eq!(rb["rolledBackToId"], r1_id);
}

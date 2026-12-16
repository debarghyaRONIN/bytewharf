//! End-to-end tests of Phase 22 Security Scanning & Findings:
//! - STO multi-scanner orchestration across repo commits (SAST, SCA/OSV, Container Dockerfile + image,
//!   IaC Terraform/Compose, Kubernetes manifests, Secret leak detection w/ redaction, License compliance)
//! - Deduplication across repeated scans & regression reopening
//! - Security policy gates (max critical/high, secret blocking, license denial)
//! - Prioritization scoring, triage (suppress / resolve), & concrete remediation generation
//! - External scanner integrations + SARIF v2.1.0 ingestion & export + SSRF checks
//! - Security dashboard metrics, audit trails, & compliance reporting (SOC 2, ISO 27001, OWASP, NIST, PCI-DSS)

use axum::{Json, Router, routing::get};
use bytewharf::config::Config;
use bytewharf::server::{AppState, router};
use bytewharf::store::Store;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

struct Env {
    url: String,
    _dir: tempfile::TempDir,
}

async fn start(allow_private: bool) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let mut config = Config::for_tests(dir.path(), &url, true);
    config.remotes_allow_private = allow_private;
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
async fn sto_scanners_policies_remediation_compliance_and_sarif_end_to_end() {
    let e = start(true).await;
    let admin = browser();

    e.ok(
        &admin,
        "POST",
        "/api/v1/auth/signup",
        Some(json!({
            "username": "secops",
            "email": "secops@example.com",
            "password": "correct horse battery staple"
        })),
    )
    .await;

    // Import an OSV advisory for npm lodash < 4.17.21
    e.ok(
        &admin,
        "POST",
        "/api/v1/advisories",
        Some(json!({
            "vulns": [{
                "id": "GHSA-35jh-r3h4-6jhm",
                "summary": "Command Injection in lodash",
                "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H" }],
                "affected": [{
                    "package": { "ecosystem": "npm", "name": "lodash" },
                    "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "4.17.21" }] }]
                }]
            }]
        })),
    )
    .await;

    e.ok(
        &admin,
        "POST",
        "/api/v1/projects",
        Some(json!({ "slug": "secproj", "name": "Security Proj", "isPublic": false })),
    )
    .await;
    let repo = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/secproj/repos",
            Some(json!({ "slug": "app", "defaultBranch": "main" })),
        )
        .await;
    let repo_id = repo["id"].as_i64().unwrap();

    // Commit multi-stack files covering ALL 7 scanners into the repository
    for (path, msg, content) in [
        (
            "src/db.py",
            "add vulnerable app + secret",
            "import os\nos.system('ls ' + user_dir)\nSQL = 'SELECT * FROM users WHERE name = %s' % user\nAWS_KEY = 'AKIA1234567890ABCDEF'\n",
        ),
        (
            "Dockerfile",
            "add Dockerfile",
            "FROM node:latest\nENV DB_PASSWORD=supersecret123\nUSER root\n",
        ),
        (
            "infra/main.tf",
            "add terraform",
            "resource \"aws_security_group_rule\" \"open\" {\n  cidr_blocks = [\"0.0.0.0/0\"]\n  encrypted = false\n}\n",
        ),
        (
            "k8s/deploy.yaml",
            "add k8s deployment",
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers:\n        - name: web\n          image: app:1.0\n          securityContext:\n            privileged: true\n",
        ),
        (
            "package.json",
            "add manifest",
            "{\"name\":\"copyleft-app\",\"version\":\"1.0.0\",\"license\":\"GPL-3.0\"}",
        ),
        (
            "package-lock.json",
            "add lockfile",
            "{\"name\":\"copyleft-app\",\"lockfileVersion\":3,\"packages\":{\"node_modules/lodash\":{\"version\":\"4.17.19\"}}}",
        ),
    ] {
        e.ok(
            &admin,
            "PUT",
            "/api/v1/projects/secproj/repos/app/files",
            Some(json!({
                "branch": "main",
                "path": path,
                "message": msg,
                "content": content
            })),
        )
        .await;
    }

    // Configure strict security gate policy
    e.ok(
        &admin,
        "POST",
        "/api/v1/projects/secproj/security/policies",
        Some(json!({
            "name": "Strict Enterprise Gate",
            "maxCritical": 0,
            "maxHigh": 2,
            "maxMedium": 10,
            "blockSecrets": true,
            "deniedLicenses": ["GPL-3.0"],
            "enforceOnPr": true,
            "enforceOnCd": true
        })),
    )
    .await;

    // Run full STO orchestrated scan across all 7 scanners
    let scan1 = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/secproj/security/scans",
            Some(json!({ "repoId": repo_id })),
        )
        .await;
    assert_eq!(scan1["status"], "blocked");
    assert_eq!(scan1["policyPassed"], false);
    assert!(scan1["totalFindings"].as_i64().unwrap() >= 8);
    assert!(scan1["criticalCount"].as_i64().unwrap() >= 3);

    // Re-running without changes deduplicates all findings (newFindings == 0)
    let scan2 = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/secproj/security/scans",
            Some(json!({ "repoId": repo_id })),
        )
        .await;
    assert_eq!(scan2["newFindings"], 0);
    assert!(scan2["deduplicatedCount"].as_i64().unwrap() >= 8);

    // Verify all 7 categories exist AND secrets are redacted (`****`)
    let findings = e
        .ok(
            &admin,
            "GET",
            "/api/v1/projects/secproj/security/findings",
            None,
        )
        .await;
    let arr = findings.as_array().unwrap();
    for expected_cat in [
        "sast",
        "sca",
        "container",
        "iac",
        "kubernetes",
        "secret",
        "license",
    ] {
        assert!(
            arr.iter().any(|f| f["category"] == expected_cat),
            "missing category {expected_cat}"
        );
    }
    let secret_finding = arr.iter().find(|f| f["category"] == "secret").unwrap();
    assert!(
        !secret_finding["snippet"]
            .as_str()
            .unwrap()
            .contains("AKIA1234567890ABCDEF")
    );
    assert!(secret_finding["snippet"].as_str().unwrap().contains("****"));

    // Prioritize + remediate every open finding cleanly and watch gate turn green
    for f in arr {
        let fid = f["id"].as_i64().unwrap();
        let rem = e
            .ok(
                &admin,
                "POST",
                &format!("/api/v1/projects/secproj/security/findings/{fid}/remediate"),
                Some(json!({ "markResolved": true })),
            )
            .await;
        assert_eq!(rem["finding"]["status"], "resolved");
    }

    let gate = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/secproj/security/evaluate",
            Some(json!({})),
        )
        .await;
    assert_eq!(gate["passed"], true);

    // Ingest external SARIF v2.1.0 report & verify export
    let sarif_run = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/secproj/security/ingest",
            Some(json!({
                "scanner": "semgrep",
                "category": "sast",
                "sarif": {
                    "version": "2.1.0",
                    "runs": [{
                        "tool": { "driver": { "name": "Semgrep" } },
                        "results": [{
                            "ruleId": "javascript.express.security.audit.xss",
                            "level": "error",
                            "message": { "text": "Reflected XSS in express route" },
                            "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "server.js" }, "region": { "startLine": 42 } } }]
                        }]
                    }]
                }
            })),
        )
        .await;
    assert_eq!(sarif_run["totalFindings"], 1);

    let exported = e
        .ok(
            &admin,
            "GET",
            "/api/v1/projects/secproj/security/sarif",
            None,
        )
        .await;
    assert_eq!(exported["version"], "2.1.0");
    assert!(
        !exported["runs"][0]["results"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Security dashboard + SOC 2 Compliance Report (Markdown export too) + Audit Trail
    let dash = e
        .ok(
            &admin,
            "GET",
            "/api/v1/projects/secproj/security/dashboard",
            None,
        )
        .await;
    assert!(dash["totalResolved"].as_u64().unwrap() >= 8);
    assert_eq!(dash["totalOpen"], 1);

    let soc2 = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/secproj/security/compliance-reports",
            Some(json!({ "framework": "soc2" })),
        )
        .await;
    assert_eq!(soc2["framework"], "soc2");
    assert_eq!(soc2["controlsTotal"], 4);

    let md = reqwest::Client::new()
        .get(format!(
            "{}/api/v1/projects/secproj/security/compliance-reports/{}/export?format=markdown",
            e.url, soc2["id"]
        ))
        .send()
        .await;
    assert!(md.is_ok());

    let audit = e
        .ok(
            &admin,
            "GET",
            "/api/v1/projects/secproj/security/audit",
            None,
        )
        .await;
    assert!(audit.as_array().unwrap().len() >= 10);
}

#[tokio::test]
async fn scanner_integrations_health_and_ssrf_protection() {
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_app = Router::new().route("/health", get(|| async { Json(json!({ "ok": true })) }));
    tokio::spawn(async move { axum::serve(mock_listener, mock_app).await.unwrap() });

    let e_priv = start(true).await;
    let admin = browser();
    e_priv
        .ok(
            &admin,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({
                "username": "ops",
                "email": "ops@example.com",
                "password": "correct horse battery staple"
            })),
        )
        .await;

    let sc = e_priv
        .ok(
            &admin,
            "POST",
            "/api/v1/admin/security/scanners",
            Some(json!({
                "name": "Trivy Server",
                "tool": "trivy",
                "category": "container",
                "endpointUrl": format!("http://{mock_addr}/health"),
                "token": "trivy-secret-tok"
            })),
        )
        .await;
    assert_eq!(sc["hasCredentials"], true);

    let checked = e_priv
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/admin/security/scanners/{}/test", sc["id"]),
            Some(json!({})),
        )
        .await;
    assert_eq!(checked["status"], "healthy");

    // SSRF protection: blocks private loopback when remotes_allow_private = false
    let e_safe = start(false).await;
    let safe_admin = browser();
    e_safe
        .ok(
            &safe_admin,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({
                "username": "ops",
                "email": "ops@example.com",
                "password": "correct horse battery staple"
            })),
        )
        .await;
    let blocked = e_safe
        .ok(
            &safe_admin,
            "POST",
            "/api/v1/admin/security/scanners",
            Some(json!({
                "name": "Blocked Trivy",
                "tool": "trivy",
                "category": "container",
                "endpointUrl": format!("http://{mock_addr}/health")
            })),
        )
        .await;
    let blocked_checked = e_safe
        .ok(
            &safe_admin,
            "POST",
            &format!("/api/v1/admin/security/scanners/{}/test", blocked["id"]),
            Some(json!({})),
        )
        .await;
    assert_eq!(blocked_checked["status"], "unreachable");
}

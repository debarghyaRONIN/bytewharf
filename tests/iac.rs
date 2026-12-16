//! End-to-end tests of Phase 23 Infrastructure as Code:
//! - Private Module Registry & Versioning (+ native Terraform registry discovery protocol)
//! - Infrastructure Templates (org & project)
//! - Multi-engine workspaces: Terraform, OpenTofu, Terragrunt, AWS CDK, Ansible
//! - Encrypted/plain workspace variables, locking/unlocking, & Terraform HTTP Remote State backend
//! - Plan/Apply/Destroy, Cloud Cost Estimation, Policy Guardrails (budget, public ingress, destroy),
//!   Approval workflows, State versioning, Rollback, Drift Detection & Remediation, Multi-cloud tracking

use bytewharf::config::Config;
use bytewharf::server::{AppState, router};
use bytewharf::store::Store;
use reqwest::{Client, Method, StatusCode};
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
async fn multi_engine_iac_modules_policies_drift_rollback_and_tfstate_end_to_end() {
    let e = start().await;
    let admin = browser();

    e.ok(
        &admin,
        "POST",
        "/api/v1/auth/signup",
        Some(json!({
            "username": "infraops",
            "email": "infraops@example.com",
            "password": "correct horse battery staple"
        })),
    )
    .await;
    e.ok(
        &admin,
        "POST",
        "/api/v1/projects",
        Some(json!({ "slug": "cloud", "name": "Cloud Platform", "isPublic": false })),
    )
    .await;

    // 1. Publish private Terraform module & query native registry protocol
    e.ok(
        &admin,
        "POST",
        "/api/v1/projects/cloud/iac/modules",
        Some(json!({
            "namespace": "acme",
            "name": "eks-cluster",
            "provider": "aws",
            "engine": "terraform",
            "version": "1.2.0",
            "definitionHcl": "resource \"aws_eks_cluster\" \"main\" {\n  region = \"us-east-1\"\n}\n"
        })),
    )
    .await;
    let mod_vers = e
        .ok(
            &admin,
            "GET",
            "/iac-registry/cloud/modules/acme/eks-cluster/aws/versions",
            None,
        )
        .await;
    assert_eq!(mod_vers["modules"][0]["versions"][0]["version"], "1.2.0");

    // 2. Create org template using OpenTofu across AWS + GCP (multi-cloud)
    let tpl = e
        .ok(
            &admin,
            "POST",
            "/api/v1/admin/iac/templates",
            Some(json!({
                "name": "Multi-Cloud Stack",
                "engine": "opentofu",
                "cloudProvider": "multi-cloud",
                "definitionHcl": "resource \"aws_instance\" \"api\" {\n  instance_type = \"t3.medium\"\n  count = 2\n  encrypted = true\n  region = var.aws_region\n}\nresource \"google_container_cluster\" \"gke\" {\n  region = \"us-central1\"\n}\n",
                "defaultVariables": { "aws_region": "us-west-2" }
            })),
        )
        .await;

    // 3. Configure IaC policy guardrail ($200/mo budget cap, forbid 0.0.0.0/0, block destroy)
    e.ok(
        &admin,
        "POST",
        "/api/v1/projects/cloud/iac/policies",
        Some(json!({
            "name": "Budget & Security Guardrail",
            "maxMonthlyCostUsd": 200.0,
            "maxMonthlyDeltaUsd": 200.0,
            "blockDestroy": true,
            "forbidPublicIngress": true,
            "requireEncryption": true,
            "allowedClouds": ["aws", "gcp", "azure", "kubernetes", "custom"]
        })),
    )
    .await;

    // 4. Create OpenTofu workspace from template with approval required
    let ws = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/cloud/iac/workspaces",
            Some(json!({
                "name": "prod-stack",
                "templateId": tpl["id"],
                "cloudProviders": ["aws", "gcp"],
                "requiresApproval": true,
                "autoApply": false
            })),
        )
        .await;
    let ws_id = ws["id"].as_i64().unwrap();

    // Policy blocks an expensive + public ingress override
    let blocked = e
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/cloud/iac/workspaces/{ws_id}/plan"),
            Some(json!({
                "inlineHcl": "resource \"aws_instance\" \"huge\" {\n  instance_type = \"m5.xlarge\"\n  count = 3\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\n",
                "apply": true
            })),
        )
        .await;
    assert_eq!(blocked["status"], "policy_blocked");
    assert_eq!(blocked["policyPassed"], false);

    // Valid apply enters awaiting_approval, then admin approves -> creates state serial #1
    let pending = e
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/cloud/iac/workspaces/{ws_id}/plan"),
            Some(json!({ "apply": true })),
        )
        .await;
    assert_eq!(pending["status"], "awaiting_approval");
    assert_eq!(pending["addCount"], 2);
    assert!(pending["monthlyCostAfter"].as_f64().unwrap() > 100.0);

    let applied = e
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/cloud/iac/runs/{}/approve", pending["id"]),
            Some(json!({})),
        )
        .await;
    assert_eq!(applied["status"], "applied");
    assert_eq!(applied["targetStateSerial"], 1);

    // 5. Drift detection + remediation
    let drift = e
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/cloud/iac/workspaces/{ws_id}/drift"),
            Some(json!({ "observedResources": [] })),
        )
        .await;
    assert_eq!(drift["drifted"], true);
    let rem = e
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/cloud/iac/workspaces/{ws_id}/remediate"),
            Some(json!({})),
        )
        .await;
    assert_eq!(rem["status"], "applied");
    assert_eq!(rem["targetStateSerial"], 2);

    // 6. Rollback to state serial #1
    let rb = e
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/cloud/iac/workspaces/{ws_id}/rollback"),
            Some(json!({ "targetSerial": 1 })),
        )
        .await;
    assert_eq!(rb["status"], "rolled_back");
    assert_eq!(rb["targetStateSerial"], 3);

    // 7. Create additional workspaces across Terragrunt, AWS CDK, and Ansible engines
    for (name, eng, def) in [
        (
            "tg-net",
            "terragrunt",
            "terraform {\n  source = \"tfr:///acme/vpc\"\n}\ninputs = { region = \"us-east-1\" }\n",
        ),
        ("cdk-data", "cdk", "new s3.Bucket(this, 'DataLake', {});\n"),
        (
            "ans-base",
            "ansible",
            "- hosts: web\n  tasks:\n    - name: install nginx\n      apt: name=nginx\n",
        ),
    ] {
        let w = e
            .ok(
                &admin,
                "POST",
                "/api/v1/projects/cloud/iac/workspaces",
                Some(json!({
                    "name": name,
                    "engine": eng,
                    "inlineHcl": def,
                    "requiresApproval": false,
                    "autoApply": true
                })),
            )
            .await;
        let run = e
            .ok(
                &admin,
                "POST",
                &format!("/api/v1/projects/cloud/iac/workspaces/{}/plan", w["id"]),
                Some(json!({ "apply": true })),
            )
            .await;
        assert_eq!(run["status"], "applied", "engine {eng} failed");
    }

    // 8. Multi-cloud resource summary sees all managed resources
    let summary = e
        .ok(&admin, "GET", "/api/v1/projects/cloud/iac/resources", None)
        .await;
    assert!(summary["totalResources"].as_u64().unwrap() >= 5);
    assert!(summary["totalMonthlyCostUsd"].as_f64().unwrap() > 120.0);

    // 9. Terraform HTTP Remote State LOCK / POST / GET / UNLOCK
    let lock_res = admin
        .request(
            Method::from_bytes(b"LOCK").unwrap(),
            format!("{}/pkg/cloud/tfstate/prod-stack?ID=lock-99", e.url),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(lock_res.status(), StatusCode::OK);
    let get_state = admin
        .get(format!("{}/pkg/cloud/tfstate/prod-stack", e.url))
        .send()
        .await
        .unwrap();
    assert_eq!(get_state.status(), StatusCode::OK);
    let state_json: Value = get_state.json().await.unwrap();
    assert_eq!(state_json["version"], 4);
    let unlock_res = admin
        .request(
            Method::from_bytes(b"UNLOCK").unwrap(),
            format!("{}/pkg/cloud/tfstate/prod-stack?ID=lock-99", e.url),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(unlock_res.status(), StatusCode::OK);
}

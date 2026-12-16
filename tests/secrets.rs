//! End-to-end tests of Phase 12: secret versioning & rollback, rotation schedules, secret access
//! policies, integration auth management, and external connectors (HashiCorp Vault, AWS Secrets
//! Manager, and Azure Key Vault) against local stand-in servers.

use std::collections::HashMap;

use bytewharf::config::Config;
use bytewharf::server::{AppState, pipeline_maintenance, router};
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
    tokio::spawn(pipeline_maintenance(state.clone()));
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

    async fn signup(&self, name: &str) -> Client {
        let c = browser();
        self.ok(
            &c,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({"username": name, "email": format!("{name}@example.com"), "password": "long enough password"})),
        )
        .await;
        c
    }
}

async fn claim_one(env: &Env, runner_token: &str) -> (StatusCode, Value) {
    let res = Client::new()
        .post(format!("{}/api/v1/runner/claim", env.url))
        .bearer_auth(runner_token)
        .json(&json!({"labels": [], "version": "test", "capacity": 2}))
        .send()
        .await
        .unwrap();
    let s = res.status();
    (s, res.json().await.unwrap_or(Value::Null))
}

async fn finish_job(env: &Env, claimed: &Value) {
    let jt = claimed["jobToken"].as_str().unwrap();
    let c = Client::new();
    let r = c
        .post(format!("{}/api/v1/runner/job/steps/0/start", env.url))
        .bearer_auth(jt)
        .header("X-Bytewharf-Request", "1")
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    let r = c
        .post(format!("{}/api/v1/runner/job/steps/0/finish", env.url))
        .bearer_auth(jt)
        .json(&json!({"status": "success", "exitCode": 0}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    let r = c
        .post(format!("{}/api/v1/runner/job/finish", env.url))
        .bearer_auth(jt)
        .json(&json!({"status": "success", "error": ""}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
}

// ---------------------------------------------------------------------------------------------
// Stand-in external secret backends

async fn fake_vault() -> String {
    use axum::extract::Path;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new()
        .route(
            "/v1/auth/approle/login",
            post(|headers: HeaderMap, axum::Json(body): axum::Json<Value>| async move {
                assert_eq!(headers.get("x-vault-namespace").and_then(|v| v.to_str().ok()), Some("eng"));
                if body["role_id"] == "my-role" && body["secret_id"] == "my-secret-id" {
                    (StatusCode::OK, axum::Json(json!({"auth": {"client_token": "vt-approle"}})))
                } else {
                    (StatusCode::FORBIDDEN, axum::Json(json!({"errors": ["bad role"]})))
                }
            }),
        )
        .route(
            "/v1/auth/token/lookup-self",
            get(|headers: HeaderMap| async move {
                let tok = headers.get("x-vault-token").and_then(|v| v.to_str().ok());
                if matches!(tok, Some("vt-approle" | "vt-direct")) {
                    StatusCode::OK
                } else {
                    StatusCode::FORBIDDEN
                }
            }),
        )
        .route(
            "/v1/secret/data/{*path}",
            get(|Path(path): Path<String>, headers: HeaderMap| async move {
                let tok = headers.get("x-vault-token").and_then(|v| v.to_str().ok());
                if !matches!(tok, Some("vt-approle" | "vt-direct")) {
                    return (StatusCode::FORBIDDEN, axum::Json(json!({})));
                }
                if path == "app/prod" {
                    (
                        StatusCode::OK,
                        axum::Json(json!({"data": {"data": {"api_key": "vault-s3cret-99", "mode": "live"}}})),
                    )
                } else {
                    (StatusCode::NOT_FOUND, axum::Json(json!({})))
                }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

async fn fake_aws() -> String {
    use axum::body::Bytes;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().route(
        "/",
        post(|headers: HeaderMap, raw: Bytes| async move {
            assert_eq!(
                headers.get("content-type").and_then(|v| v.to_str().ok()),
                Some("application/x-amz-json-1.1")
            );
            let body: Value = serde_json::from_slice(&raw).unwrap();
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(
                auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIATEST/")
                    && auth.contains("/us-east-1/secretsmanager/aws4_request")
                    && auth.contains("SignedHeaders=")
                    && auth.contains("Signature="),
                "bad SigV4 header: {auth}"
            );
            assert!(headers.contains_key("x-amz-date"));
            let target = headers
                .get("x-amz-target")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            match target {
                "secretsmanager.ListSecrets" => {
                    (StatusCode::OK, axum::Json(json!({"SecretList": []})))
                }
                "secretsmanager.GetSecretValue" => {
                    if body["SecretId"] == "prod/db" {
                        (
                            StatusCode::OK,
                            axum::Json(json!({"SecretString": r#"{"password":"aws-db-pass-77"}"#})),
                        )
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            axum::Json(json!({"__type": "ResourceNotFoundException"})),
                        )
                    }
                }
                _ => (StatusCode::BAD_REQUEST, axum::Json(json!({}))),
            }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

async fn fake_azure() -> String {
    use axum::extract::{Form, Path, Query};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new()
        .route(
            "/oauth2/token",
            post(|Form(f): Form<HashMap<String, String>>| async move {
                assert_eq!(
                    f.get("grant_type").map(String::as_str),
                    Some("client_credentials")
                );
                assert_eq!(f.get("client_id").map(String::as_str), Some("az-client"));
                assert_eq!(
                    f.get("client_secret").map(String::as_str),
                    Some("az-secret")
                );
                assert_eq!(
                    f.get("scope").map(String::as_str),
                    Some("https://vault.azure.net/.default")
                );
                axum::Json(json!({"access_token": "az-tok-1", "token_type": "Bearer"}))
            }),
        )
        .route(
            "/secrets",
            get(
                |headers: HeaderMap, Query(q): Query<HashMap<String, String>>| async move {
                    assert_eq!(
                        headers.get("authorization").and_then(|v| v.to_str().ok()),
                        Some("Bearer az-tok-1")
                    );
                    assert_eq!(q.get("api-version").map(String::as_str), Some("7.4"));
                    (StatusCode::OK, axum::Json(json!({"value": []})))
                },
            ),
        )
        .route(
            "/secrets/{name}",
            get(|Path(name): Path<String>, headers: HeaderMap| async move {
                assert_eq!(
                    headers.get("authorization").and_then(|v| v.to_str().ok()),
                    Some("Bearer az-tok-1")
                );
                if name == "tls-cert" {
                    (
                        StatusCode::OK,
                        axum::Json(json!({"value": "azure-cert-55"})),
                    )
                } else {
                    (StatusCode::NOT_FOUND, axum::Json(json!({})))
                }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

#[tokio::test]
async fn versioning_rotation_policies_and_connectors() {
    let env = start(true).await;
    let root = env.signup("root").await;
    env.ok(
        &root,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "app"})),
    )
    .await;
    env.ok(
        &root,
        "POST",
        "/api/v1/projects/app/repos",
        Some(json!({"slug": "api"})),
    )
    .await;
    env.ok(
        &root,
        "POST",
        "/api/v1/projects/app/repos",
        Some(json!({"slug": "web"})),
    )
    .await;
    let runner_tok = env
        .ok(
            &root,
            "POST",
            "/api/v1/admin/runners",
            Some(json!({"name": "r1"})),
        )
        .await["token"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Secret versioning, rotation & rollback.
    env.ok(
        &root,
        "PUT",
        "/api/v1/projects/app/secrets/API_KEY",
        Some(json!({"value": "val-v1", "note": "first", "rotateEveryDays": 30})),
    )
    .await;
    env.ok(
        &root,
        "PUT",
        "/api/v1/projects/app/secrets/API_KEY",
        Some(json!({"value": "val-v2", "note": "second"})),
    )
    .await;
    let r3 = env
        .ok(
            &root,
            "POST",
            "/api/v1/projects/app/secrets/API_KEY/rotate",
            Some(json!({"generate": true, "note": "auto"})),
        )
        .await;
    assert_eq!(r3["currentVersion"], 3);
    assert_eq!(r3["rotateEveryDays"], 30);
    assert!(r3["nextRotationAt"].is_i64());

    let versions = env
        .ok(
            &root,
            "GET",
            "/api/v1/projects/app/secrets/API_KEY/versions",
            None,
        )
        .await;
    let arr = versions.as_array().unwrap();
    assert_eq!(arr.len(), 3);
    assert_eq!(arr[0]["version"], 3);
    assert_eq!(arr[0]["active"], true);
    assert!(!versions.to_string().contains("val-v1"));
    assert!(!versions.to_string().contains("val-v2"));

    let rolled = env
        .ok(
            &root,
            "POST",
            "/api/v1/projects/app/secrets/API_KEY/rollback",
            Some(json!({"version": 1})),
        )
        .await;
    assert_eq!(rolled["currentVersion"], 1);

    // 2. External connectors: Vault (org), AWS Secrets Manager (project), Azure Key Vault (project).
    let vault_url = fake_vault().await;
    let vault = env
        .ok(
            &root,
            "POST",
            "/api/v1/admin/connectors",
            Some(json!({
                "slug": "corp-vault",
                "name": "Corp Vault",
                "kind": "vault",
                "authMode": "approle",
                "secret": "my-secret-id",
                "config": {"address": vault_url, "namespace": "eng", "mount": "secret", "kvVersion": 2, "roleId": "my-role"}
            })),
        )
        .await;
    let vault_test = env
        .ok(
            &root,
            "POST",
            &format!("/api/v1/admin/connectors/{}/test", vault["id"]),
            None,
        )
        .await;
    assert_eq!(vault_test["ok"], true);
    assert_eq!(vault_test["connector"]["lastStatus"], "ok");

    let aws_url = fake_aws().await;
    let aws = env
        .ok(
            &root,
            "POST",
            "/api/v1/projects/app/connectors",
            Some(json!({
                "slug": "prod-aws",
                "name": "Prod AWS",
                "kind": "aws_secrets_manager",
                "authMode": "access_key",
                "secret": "aws-secret-key",
                "config": {"region": "us-east-1", "endpoint": aws_url, "accessKeyId": "AKIATEST"}
            })),
        )
        .await;
    let aws_test = env
        .ok(
            &root,
            "POST",
            &format!("/api/v1/projects/app/connectors/{}/test", aws["id"]),
            None,
        )
        .await;
    assert_eq!(aws_test["ok"], true);

    let azure_url = fake_azure().await;
    let azure = env
        .ok(
            &root,
            "POST",
            "/api/v1/projects/app/connectors",
            Some(json!({
                "slug": "prod-azure",
                "name": "Prod Azure",
                "kind": "azure_key_vault",
                "authMode": "client_credentials",
                "secret": "az-secret",
                "config": {
                    "vaultUrl": azure_url,
                    "tenantId": "t1",
                    "clientId": "az-client",
                    "tokenEndpoint": format!("{azure_url}/oauth2/token")
                }
            })),
        )
        .await;
    let azure_test = env
        .ok(
            &root,
            "POST",
            &format!("/api/v1/projects/app/connectors/{}/test", azure["id"]),
            None,
        )
        .await;
    assert_eq!(azure_test["ok"], true);

    // Project lists both org and project connectors.
    let proj_conns = env
        .ok(&root, "GET", "/api/v1/projects/app/connectors", None)
        .await;
    assert_eq!(proj_conns.as_array().unwrap().len(), 3);

    // 3. Bind external secrets & configure a policy-restricted secret.
    env.ok(
        &root,
        "PUT",
        "/api/v1/projects/app/secrets/VAULT_KEY",
        Some(json!({"connector": "corp-vault", "externalRef": "app/prod#api_key"})),
    )
    .await;
    env.ok(
        &root,
        "PUT",
        "/api/v1/projects/app/secrets/AWS_PASS",
        Some(json!({"connector": "prod-aws", "externalRef": "prod/db#password"})),
    )
    .await;
    env.ok(
        &root,
        "PUT",
        "/api/v1/projects/app/secrets/AZURE_CERT",
        Some(json!({"connector": "prod-azure", "externalRef": "tls-cert"})),
    )
    .await;
    env.ok(
        &root,
        "PUT",
        "/api/v1/projects/app/secrets/PROD_ONLY",
        Some(json!({
            "value": "prod-secret-value",
            "policy": {
                "repos": ["api"],
                "branches": ["main", "release/*"],
                "events": ["push"],
                "allowPullRequests": false
            }
        })),
    )
    .await;

    // 4. Pipeline on `api` / `main` receives rolled-back local secret, all 3 external secrets, and PROD_ONLY.
    let pipeline = r#"
steps:
  - name: deploy
    image: alpine:3
    secrets: [API_KEY, VAULT_KEY, AWS_PASS, AZURE_CERT, PROD_ONLY]
    run: echo ok
"#;
    env.ok(
        &root,
        "PUT",
        "/api/v1/projects/app/repos/api/files",
        Some(json!({"branch": "main", "path": ".bytewharf/pipeline.yaml", "content": pipeline, "message": "ci"})),
    )
    .await;

    let (status, claimed) = claim_one(&env, &runner_tok).await;
    assert_eq!(status, StatusCode::OK, "claim failed: {claimed}");
    let injected = &claimed["steps"][0]["secrets"];
    assert_eq!(injected["API_KEY"], "val-v1");
    assert_eq!(injected["VAULT_KEY"], "vault-s3cret-99");
    assert_eq!(injected["AWS_PASS"], "aws-db-pass-77");
    assert_eq!(injected["AZURE_CERT"], "azure-cert-55");
    assert_eq!(injected["PROD_ONLY"], "prod-secret-value");
    finish_job(&env, &claimed).await;

    // 5. Policy refuses `PROD_ONLY` on a feature branch or in another repository.
    env.ok(
        &root,
        "PUT",
        "/api/v1/projects/app/repos/api/files",
        Some(json!({
            "branch": "main",
            "newBranch": "feat-1",
            "path": "README.md",
            "content": "hi",
            "message": "branch"
        })),
    )
    .await;
    let (status, err) = claim_one(&env, &runner_tok).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "expected policy refusal: {err}"
    );
    assert!(err["error"].as_str().unwrap().contains("PROD_ONLY"));

    env.ok(
        &root,
        "PUT",
        "/api/v1/projects/app/repos/web/files",
        Some(json!({"branch": "main", "path": ".bytewharf/pipeline.yaml", "content": pipeline, "message": "ci"})),
    )
    .await;
    let (status, err) = claim_one(&env, &runner_tok).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "expected repo policy refusal: {err}"
    );
}

#[tokio::test]
async fn connector_ssrf_blocked_when_private_disallowed() {
    let env = start(false).await;
    let root = env.signup("root").await;
    let status = env
        .status(
            &root,
            "POST",
            "/api/v1/admin/connectors",
            Some(json!({
                "slug": "bad-vault",
                "name": "Local Vault",
                "kind": "vault",
                "authMode": "token",
                "secret": "tok",
                "config": {"address": "https://127.0.0.1:8200"}
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let conns = env.ok(&root, "GET", "/api/v1/admin/connectors", None).await;
    let id = conns[0]["id"].as_i64().unwrap();
    let res = env
        .ok(
            &root,
            "POST",
            &format!("/api/v1/admin/connectors/{id}/test"),
            None,
        )
        .await;
    assert_eq!(res["ok"], false);
    assert_eq!(res["connector"]["lastStatus"], "error");
}

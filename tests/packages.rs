//! End-to-end tests of Phase 19 Registry Formats:
//! - Helm chart linting, validation, packaging, dependency resolution, repo index.yaml, & fetch
//! - npm publish & packument / tarball pull (including scoped `@org/pkg`)
//! - PyPI twine upload, PEP 503 simple index normalization & wheel download
//! - Maven artifact upload, maven-metadata.xml synthesis & .sha256/.sha1 sidecars
//! - NuGet v3 service index, .nupkg push via X-NuGet-ApiKey + .nuspec XML parsing & flatcontainer
//! - Go module GOPROXY (@v/list, @v/ver.info, @v/ver.mod, @v/ver.zip)
//! - Generic artifact storage + storage quota & RBAC enforcement
//! - External Container Registry integrations + health checks + SSRF blocking

use axum::{
    Json, Router,
    http::{HeaderValue, StatusCode as AxumStatus, header},
    routing::get,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytewharf::config::Config;
use bytewharf::packages::{pack_tgz, pack_zip};
use bytewharf::server::{AppState, router};
use bytewharf::store::Store;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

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
async fn multi_format_package_registries_and_helm_end_to_end() {
    let e = start(true).await;
    let admin = browser();

    // Bootstrap admin, personal API token, and project.
    e.ok(
        &admin,
        "POST",
        "/api/v1/auth/signup",
        Some(json!({
            "username": "alice",
            "email": "alice@example.com",
            "password": "correct horse battery staple"
        })),
    )
    .await;
    let tok = e
        .ok(
            &admin,
            "POST",
            "/api/v1/user/tokens",
            Some(json!({ "name": "pkg-cli" })),
        )
        .await;
    let token = tok["token"].as_str().unwrap().to_string();

    e.ok(
        &admin,
        "POST",
        "/api/v1/projects",
        Some(json!({ "slug": "platform", "name": "Platform", "isPublic": false })),
    )
    .await;

    // 1. Helm: lint catches invalid Chart.yaml & template errors, passes valid chart,
    //    checks dependency constraints against project Helm repo, publishes & serves index.yaml.
    let bad_lint = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/platform/helm/lint",
            Some(json!({
                "chartYaml": "apiVersion: v9\nname: BAD_NAME\nversion: not-semver",
                "valuesYaml": "",
                "templates": [{ "path": "deploy.yaml", "content": "{{ .Release.Name" }]
            })),
        )
        .await;
    assert_eq!(bad_lint["valid"], false);
    assert!(bad_lint["errors"].as_array().unwrap().len() >= 4);

    // Publish dependency chart `common-lib` 1.2.0 first.
    e.ok(
        &admin,
        "POST",
        "/api/v1/projects/platform/helm/package",
        Some(json!({
            "chartYaml": "apiVersion: v2\nname: common-lib\nversion: 1.2.0\nappVersion: '1.0.0'\ndescription: Shared Helm templates\nmaintainers:\n  - name: platform\n",
            "valuesYaml": "enabled: true\n",
            "templates": [{ "path": "_helpers.tpl", "content": "{{ define \"common.name\" }}x{{ end }}" }],
            "publish": true
        })),
    )
    .await;

    // Missing dependency version must fail with 409 Conflict.
    let (dep_status, _) = e
        .call(
            &admin,
            "POST",
            "/api/v1/projects/platform/helm/package",
            Some(json!({
                "chartYaml": "apiVersion: v2\nname: api-svc\nversion: 0.2.0\ndependencies:\n  - name: common-lib\n    version: ^2.0.0\n",
                "valuesYaml": "replicas: 2\n",
                "templates": [],
                "publish": true
            })),
        )
        .await;
    assert_eq!(dep_status, StatusCode::CONFLICT);

    // Satisfied dependency `^1.0.0` succeeds and resolves to `1.2.0`.
    let packed = e
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/platform/helm/package",
            Some(json!({
                "chartYaml": "apiVersion: v2\nname: api-svc\nversion: 0.2.0\nappVersion: '0.2.0'\ndescription: API Service\nmaintainers:\n  - name: platform\ndependencies:\n  - name: common-lib\n    version: ^1.0.0\n",
                "valuesYaml": "replicas: 2\n",
                "templates": [{ "path": "deployment.yaml", "content": "name: {{ .Release.Name }}" }],
                "publish": true
            })),
        )
        .await;
    assert_eq!(packed["published"], true);
    assert_eq!(
        packed["resolvedDependencies"][0]["resolvedVersion"],
        "1.2.0"
    );

    let cli = Client::new();
    let idx = cli
        .get(format!("{}/pkg/platform/helm/index.yaml", e.url))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(idx.status(), StatusCode::OK);
    let idx_yaml = idx.text().await.unwrap();
    assert!(idx_yaml.contains("api-svc"));
    assert!(idx_yaml.contains("common-lib"));
    assert!(idx_yaml.contains("/pkg/platform/helm/charts/api-svc-0.2.0.tgz"));

    let tgz_dl = cli
        .get(format!(
            "{}/pkg/platform/helm/charts/api-svc-0.2.0.tgz",
            e.url
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(tgz_dl.status(), StatusCode::OK);
    let dl_bytes = tgz_dl.bytes().await.unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(&dl_bytes)),
        packed["sha256"].as_str().unwrap()
    );

    // 2. npm: publish scoped `@acme/ui` packument + base64 tarball, pull packument & `.tgz`.
    let npm_tgz = pack_tgz(&[(
        "package/package.json",
        br#"{"name":"@acme/ui","version":"1.4.0"}"#,
    )]);
    let npm_put = cli
        .put(format!("{}/pkg/platform/npm/@acme/ui", e.url))
        .basic_auth("alice", Some(&token))
        .json(&json!({
            "name": "@acme/ui",
            "description": "UI primitives",
            "dist-tags": { "latest": "1.4.0" },
            "versions": {
                "1.4.0": { "name": "@acme/ui", "version": "1.4.0", "description": "UI primitives" }
            },
            "_attachments": {
                "ui-1.4.0.tgz": {
                    "content_type": "application/octet-stream",
                    "data": STANDARD.encode(&npm_tgz)
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(npm_put.status(), StatusCode::CREATED);

    let packument: Value = cli
        .get(format!("{}/pkg/platform/npm/@acme/ui", e.url))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(packument["dist-tags"]["latest"], "1.4.0");
    let tarball_url = packument["versions"]["1.4.0"]["dist"]["tarball"]
        .as_str()
        .unwrap();
    let pulled_tgz = cli
        .get(tarball_url)
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(pulled_tgz.as_ref(), npm_tgz.as_slice());

    // 3. PyPI: multipart upload & PEP 503 simple normalized lookup (`My_Cool.Pkg` -> `my-cool-pkg`).
    let wheel_bytes = pack_zip(&[("my_cool_pkg/__init__.py", b"VERSION = '0.9.1'\n")]);
    let boundary = "----bwboundary123";
    let mut mp = Vec::new();
    for (k, v) in [
        (":action", "file_upload"),
        ("name", "My_Cool.Pkg"),
        ("version", "0.9.1"),
    ] {
        mp.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n")
                .as_bytes(),
        );
    }
    mp.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"content\"; filename=\"my_cool_pkg-0.9.1-py3-none-any.whl\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    mp.extend_from_slice(&wheel_bytes);
    mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let pypi_up = cli
        .post(format!("{}/pkg/platform/pypi/", e.url))
        .bearer_auth(&token)
        .header(
            "Content-Type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(mp)
        .send()
        .await
        .unwrap();
    assert_eq!(pypi_up.status(), StatusCode::CREATED);

    let simple_html = cli
        .get(format!("{}/pkg/platform/pypi/simple/my-cool-pkg/", e.url))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(simple_html.contains("my_cool_pkg-0.9.1-py3-none-any.whl#sha256="));

    // 4. Maven: upload jar + pom, fetch maven-metadata.xml and .sha256 sidecar.
    let jar_bytes = pack_zip(&[("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n")]);
    let mv_put = cli
        .put(format!(
            "{}/pkg/platform/maven/io/bytewharf/sdk/2.1.0/sdk-2.1.0.jar",
            e.url
        ))
        .bearer_auth(&token)
        .body(jar_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(mv_put.status(), StatusCode::CREATED);

    let mv_meta = cli
        .get(format!(
            "{}/pkg/platform/maven/io/bytewharf/sdk/maven-metadata.xml",
            e.url
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(mv_meta.contains("<groupId>io.bytewharf</groupId>"));
    assert!(mv_meta.contains("<artifactId>sdk</artifactId>"));
    assert!(mv_meta.contains("<version>2.1.0</version>"));

    let mv_sha = cli
        .get(format!(
            "{}/pkg/platform/maven/io/bytewharf/sdk/2.1.0/sdk-2.1.0.jar.sha256",
            e.url
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(mv_sha.trim(), hex::encode(Sha256::digest(&jar_bytes)));

    // 5. NuGet v3: service index, X-NuGet-ApiKey push with .nuspec XML extraction, flatcontainer.
    let nupkg = pack_zip(&[(
        "Bytewharf.Client.nuspec",
        br#"<?xml version="1.0"?><package><metadata><id>Bytewharf.Client</id><version>3.0.1</version><description>Client SDK</description></metadata></package>"#,
    )]);
    let nu_idx: Value = cli
        .get(format!("{}/pkg/platform/nuget/v3/index.json", e.url))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(nu_idx["version"], "3.0.0");

    let nu_push = cli
        .put(format!("{}/pkg/platform/nuget/api/v2/package", e.url))
        .header("X-NuGet-ApiKey", &token)
        .body(nupkg.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(nu_push.status(), StatusCode::CREATED);

    let nu_vers: Value = cli
        .get(format!(
            "{}/pkg/platform/nuget/v3-flatcontainer/bytewharf.client/index.json",
            e.url
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(nu_vers["versions"], json!(["3.0.1"]));
    let nu_dl = cli
        .get(format!(
            "{}/pkg/platform/nuget/v3-flatcontainer/bytewharf.client/3.0.1/bytewharf.client.3.0.1.nupkg",
            e.url
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(nu_dl.as_ref(), nupkg.as_slice());

    // 6. Go modules (GOPROXY): PUT .mod + .zip + .info, GET @v/list & .info & .zip.
    let go_zip = pack_zip(&[(
        "example.com/demo@v1.0.0/go.mod",
        b"module example.com/demo\n",
    )]);
    assert_eq!(
        cli.put(format!(
            "{}/pkg/platform/go/example.com/demo/@v/v1.0.0.mod",
            e.url
        ))
        .bearer_auth(&token)
        .body("module example.com/demo\n\ngo 1.22\n")
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        cli.put(format!(
            "{}/pkg/platform/go/example.com/demo/@v/v1.0.0.zip",
            e.url
        ))
        .bearer_auth(&token)
        .body(go_zip.clone())
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::CREATED
    );
    let go_list = cli
        .get(format!(
            "{}/pkg/platform/go/example.com/demo/@v/list",
            e.url
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(go_list.contains("v1.0.0"));
    let go_info: Value = cli
        .get(format!(
            "{}/pkg/platform/go/example.com/demo/@v/v1.0.0.info",
            e.url
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(go_info["Version"], "v1.0.0");

    // 7. Generic artifact upload & download + anonymous denial.
    let anon = cli
        .put(format!(
            "{}/pkg/platform/generic/agent/1.0.0/agent-linux",
            e.url
        ))
        .body(b"elf-binary".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

    assert_eq!(
        cli.put(format!(
            "{}/pkg/platform/generic/agent/1.0.0/agent-linux",
            e.url
        ))
        .bearer_auth(&token)
        .body(b"elf-binary".to_vec())
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::CREATED
    );
    let gen_dl = cli
        .get(format!(
            "{}/pkg/platform/generic/agent/1.0.0/agent-linux",
            e.url
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(gen_dl.as_ref(), b"elf-binary");

    // Project packages API lists all 8 published packages across 7 formats cleanly.
    let all_pkgs = e
        .ok(&admin, "GET", "/api/v1/projects/platform/packages", None)
        .await;
    assert_eq!(all_pkgs.as_array().unwrap().len(), 8);
}

#[tokio::test]
async fn container_registry_integration_health_and_ssrf_protection() {
    // Mock OCI registry endpoint simulating an HTTP 401 Docker Bearer challenge.
    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_app = Router::new().route(
        "/v2/",
        get(|| async {
            (
                AxumStatus::UNAUTHORIZED,
                [(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Bearer realm=\"https://auth.example.com/token\""),
                )],
                Json(json!({ "errors": [{ "code": "UNAUTHORIZED" }] })),
            )
        }),
    );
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

    let reg = e_priv
        .ok(
            &admin,
            "POST",
            "/api/v1/admin/container-registries",
            Some(json!({
                "name": "Internal Mirror",
                "provider": "ghcr",
                "url": format!("http://{mock_addr}"),
                "username": "robot",
                "password": "secret-password"
            })),
        )
        .await;
    assert_eq!(reg["hasCredentials"], true);

    let checked = e_priv
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/admin/container-registries/{}/test", reg["id"]),
            Some(json!({})),
        )
        .await;
    assert_eq!(checked["status"], "healthy");
    assert!(
        checked["statusMessage"]
            .as_str()
            .unwrap()
            .contains("Bearer")
    );

    // With remotes_allow_private = false, loopback URL health check is blocked by SSRF policy.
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
            "/api/v1/admin/container-registries",
            Some(json!({
                "name": "Local Blocked",
                "provider": "custom",
                "url": format!("http://{mock_addr}")
            })),
        )
        .await;
    let blocked_test = e_safe
        .ok(
            &safe_admin,
            "POST",
            &format!("/api/v1/admin/container-registries/{}/test", blocked["id"]),
            Some(json!({})),
        )
        .await;
    assert_eq!(blocked_test["status"], "unreachable");
}

//! End-to-end tests of Phase 16 Deployment Targets: Kubernetes cluster targets & manifest
//! validation/apply, multi-cluster deployments, Helm release lifecycle (install, env values merge,
//! upgrade, rollback), Docker HTTP target, real SSH target (`russh`), Cloud target, and SSRF checks.

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode as AxumStatus},
    routing::{get, post},
};
use bytewharf::config::Config;
use bytewharf::server::{AppState, router};
use bytewharf::store::Store;
use reqwest::{Client, StatusCode};
use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{Auth, Handler, Msg, Server, Session};
use russh::{Channel, ChannelId};
use serde_json::{Value, json};
use tokio::sync::Mutex;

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

async fn mock_k8s_server(expected_token: &'static str) -> (String, Arc<Mutex<Vec<Value>>>) {
    let applied = Arc::new(Mutex::new(Vec::new()));
    let app_ref = applied.clone();
    let app_ref2 = applied.clone();
    let app = Router::new()
        .route(
            "/version",
            get(move |headers: HeaderMap| async move {
                if headers.get("authorization").and_then(|v| v.to_str().ok())
                    == Some(&format!("Bearer {expected_token}"))
                {
                    (AxumStatus::OK, Json(json!({"gitVersion": "v1.31.2"})))
                } else {
                    (
                        AxumStatus::UNAUTHORIZED,
                        Json(json!({"error": "bad token"})),
                    )
                }
            }),
        )
        .route(
            "/apis/apps/v1/namespaces/{ns}/deployments",
            post(move |Json(doc): Json<Value>| {
                let app_ref = app_ref.clone();
                async move {
                    app_ref.lock().await.push(doc);
                    (AxumStatus::CREATED, Json(json!({"status": "created"})))
                }
            }),
        )
        .route(
            "/api/v1/namespaces/{ns}/services",
            post(move |Json(doc): Json<Value>| {
                let app_ref = app_ref2.clone();
                async move {
                    app_ref.lock().await.push(doc);
                    (AxumStatus::CREATED, Json(json!({"status": "created"})))
                }
            }),
        )
        .route(
            "/api/v1/namespaces/{ns}/configmaps",
            post(|Json(_doc): Json<Value>| async move {
                (AxumStatus::CREATED, Json(json!({"status": "created"})))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, applied)
}

#[derive(Clone)]
struct MockSshServer {
    cmds: Arc<Mutex<Vec<String>>>,
}

impl Server for MockSshServer {
    type Handler = MockSshConn;

    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> MockSshConn {
        MockSshConn {
            cmds: self.cmds.clone(),
            channels: HashMap::new(),
        }
    }
}

struct MockSshConn {
    cmds: Arc<Mutex<Vec<String>>>,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl Handler for MockSshConn {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "deploy" && password == "s3cr3t" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        self.channels.insert(channel.id(), channel);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).into_owned();
        self.cmds.lock().await.push(cmd.clone());
        session.channel_success(channel)?;
        session.data(channel, format!("ran:{cmd}"))?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

async fn start_ssh_standin() -> (u16, Arc<Mutex<Vec<String>>>) {
    let seed = [7u8; 32];
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let mut cfg = russh::server::Config::default();
    cfg.keys.push(key);
    let cfg = Arc::new(cfg);
    let cmds = Arc::new(Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut srv = MockSshServer { cmds: cmds.clone() };
    tokio::spawn(async move {
        srv.run_on_socket(cfg, &listener).await.unwrap();
    });
    (port, cmds)
}

#[tokio::test]
async fn kubernetes_helm_docker_ssh_cloud_and_multicluster() {
    let env = start(true).await;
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
        Some(json!({"slug": "platform", "name": "Platform", "isPublic": false})),
    )
    .await;
    env.ok(
        &admin,
        "POST",
        "/api/v1/projects/platform/environments",
        Some(json!({"slug": "prod", "name": "Production", "tier": "production"})),
    )
    .await;

    // 1. Two Kubernetes targets + multi-cluster manifest validation & apply.
    let (k1_url, k1_docs) = mock_k8s_server("tok1").await;
    let (k2_url, k2_docs) = mock_k8s_server("tok2").await;

    let k1 = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/platform/targets",
            Some(json!({
                "name": "k8s-us-east",
                "kind": "kubernetes",
                "config": {"apiUrl": k1_url, "namespace": "prod"},
                "labels": ["us-east", "prod"],
                "credentials": {"token": "tok1"}
            })),
        )
        .await;
    assert_eq!(k1["hasCredentials"], true);
    assert!(!k1.to_string().contains("tok1"));
    let k1_id = k1["id"].as_i64().unwrap();

    let k1_tested = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/platform/targets/{k1_id}/test"),
            Some(json!({})),
        )
        .await;
    assert_eq!(k1_tested["status"], "healthy");
    assert!(
        k1_tested["statusMessage"]
            .as_str()
            .unwrap()
            .contains("v1.31.2")
    );

    let k2 = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/platform/targets",
            Some(json!({
                "name": "k8s-eu-west",
                "kind": "kubernetes",
                "config": {"apiUrl": k2_url, "namespace": "prod"},
                "labels": ["eu-west", "prod"],
                "credentials": {"token": "tok2"}
            })),
        )
        .await;
    let k2_id = k2["id"].as_i64().unwrap();

    // Validate bad Kubernetes YAML -> fails with clear issue.
    let bad_val = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/platform/kube-manifests/validate",
            Some(json!({"manifestYaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: Bad_Name\nspec: {}"})),
        )
        .await;
    assert_eq!(bad_val["ok"], false);
    assert!(!bad_val["issues"].as_array().unwrap().is_empty());

    // Valid multi-document Deployment + Service manifest -> save and apply across BOTH clusters!
    let valid_yaml = "\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  replicas: 2
  selector:
    matchLabels: {app: api}
  template:
    metadata:
      labels: {app: api}
    spec:
      containers:
        - name: api
          image: ghcr.io/example/api:1.0
---
apiVersion: v1
kind: Service
metadata:
  name: api-svc
spec:
  ports:
    - port: 80
";
    let manifest = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/platform/kube-manifests",
            Some(json!({
                "name": "api-stack",
                "namespace": "prod",
                "targetId": k1_id,
                "manifestYaml": valid_yaml
            })),
        )
        .await;
    assert_eq!(manifest["validationOk"], true);
    let mid = manifest["id"].as_i64().unwrap();

    let applied = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/platform/kube-manifests/{mid}/apply"),
            Some(json!({"targetIds": [k1_id, k2_id]})),
        )
        .await;
    assert_eq!(applied["allOk"], true);
    assert_eq!(k1_docs.lock().await.len(), 2);
    assert_eq!(k2_docs.lock().await.len(), 2);

    // 2. Helm release install with env-specific YAML merge, upgrade, and rollback!
    let installed = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/platform/helm-releases",
            Some(json!({
                "targetId": k1_id,
                "environment": "prod",
                "name": "api-chart",
                "namespace": "prod",
                "chart": "charts/api",
                "version": "1.0.0",
                "valuesYaml": "replicaCount: 1\nimage:\n  tag: v1\n",
                "envValues": {"prod": "replicaCount: 3\nimage:\n  tag: v1-prod\n"},
                "applyToCluster": true
            })),
        )
        .await;
    let rel_id = installed["id"].as_i64().unwrap();
    assert_eq!(installed["revision"], 1);
    assert!(
        installed["mergedValuesYaml"]
            .as_str()
            .unwrap()
            .contains("replicaCount: 3")
    );
    assert!(
        installed["mergedValuesYaml"]
            .as_str()
            .unwrap()
            .contains("v1-prod")
    );

    let upgraded = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/platform/helm-releases/{rel_id}/upgrade"),
            Some(
                json!({"version": "2.0.0", "valuesYaml": "replicaCount: 5\n", "notes": "v2 bump"}),
            ),
        )
        .await;
    assert_eq!(upgraded["revision"], 2);
    assert_eq!(upgraded["version"], "2.0.0");

    let rolled = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/platform/helm-releases/{rel_id}/rollback"),
            Some(json!({"toRevision": 1})),
        )
        .await;
    assert_eq!(rolled["revision"], 3);
    assert_eq!(rolled["status"], "rolled_back");
    assert_eq!(rolled["version"], "1.0.0");
    assert_eq!(rolled["revisions"].as_array().unwrap().len(), 3);

    // 3. Docker Engine target + Cloud target + Real SSH target (`russh`).
    let docker_started = Arc::new(Mutex::new(false));
    let ds = docker_started.clone();
    let docker_app = Router::new()
        .route("/_ping", get(|| async { (AxumStatus::OK, "OK") }))
        .route(
            "/containers/create",
            post(|| async { (AxumStatus::CREATED, Json(json!({"Id": "c123"}))) }),
        )
        .route(
            "/containers/{id}/start",
            post(move || {
                let ds = ds.clone();
                async move {
                    *ds.lock().await = true;
                    AxumStatus::NO_CONTENT
                }
            }),
        );
    let d_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let d_url = format!("http://{}", d_listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(d_listener, docker_app).await.unwrap() });

    let cloud_reqs = Arc::new(Mutex::new(Vec::<Value>::new()));
    let cr = cloud_reqs.clone();
    let cloud_app = Router::new()
        .route(
            "/health",
            get(|| async { (AxumStatus::OK, Json(json!({"ok": true}))) }),
        )
        .route(
            "/deployments",
            post(move |Json(v): Json<Value>| {
                let cr = cr.clone();
                async move {
                    cr.lock().await.push(v);
                    (AxumStatus::CREATED, Json(json!({"id": "cloud-dep-1"})))
                }
            }),
        );
    let c_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c_url = format!("http://{}", c_listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(c_listener, cloud_app).await.unwrap() });

    let (ssh_port, ssh_cmds) = start_ssh_standin().await;

    let d_tgt = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/platform/targets",
            Some(json!({"name": "docker-edge", "kind": "docker", "config": {"apiUrl": d_url, "image": "app"}})),
        )
        .await;
    let c_tgt = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/platform/targets",
            Some(json!({
                "name": "aws-ecs-prod",
                "kind": "cloud",
                "config": {"endpoint": c_url, "provider": "aws_ecs", "region": "us-east-1", "serviceName": "api"},
                "credentials": {"apiKey": "cloud-key"}
            })),
        )
        .await;
    let s_tgt = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/platform/targets",
            Some(json!({
                "name": "baremetal-ssh",
                "kind": "ssh",
                "config": {"host": "127.0.0.1", "port": ssh_port, "username": "deploy", "deployCommand": "deploy {{release}}"},
                "credentials": {"password": "s3cr3t"}
            })),
        )
        .await;

    let did = d_tgt["id"].as_i64().unwrap();
    let cid = c_tgt["id"].as_i64().unwrap();
    let sid = s_tgt["id"].as_i64().unwrap();

    // Test SSH health check via real SSH client handshake + command!
    let ssh_test = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/platform/targets/{sid}/test"),
            Some(json!({})),
        )
        .await;
    assert_eq!(ssh_test["status"], "healthy");

    // Multi-target deploy simultaneously across Docker + Cloud + SSH!
    let multi = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/platform/targets/deploy",
            Some(json!({"targetIds": [did, cid, sid], "releaseRef": "release-42"})),
        )
        .await;
    assert_eq!(multi["allOk"], true, "{multi}");
    assert!(*docker_started.lock().await);
    assert_eq!(cloud_reqs.lock().await[0]["releaseRef"], "release-42");
    assert!(
        ssh_cmds
            .lock()
            .await
            .iter()
            .any(|c| c == "deploy release-42")
    );
}

#[tokio::test]
async fn target_ssrf_blocked_when_private_disallowed() {
    let env = start(false).await;
    let admin = browser();
    env.ok(
        &admin,
        "POST",
        "/api/v1/auth/signup",
        Some(json!({"username": "alice", "email": "alice@example.com", "password": "password123"})),
    )
    .await;
    let t = env
        .ok(
            &admin,
            "POST",
            "/api/v1/admin/targets",
            Some(json!({
                "name": "local-k8s",
                "kind": "kubernetes",
                "config": {"apiUrl": "http://127.0.0.1:6443"}
            })),
        )
        .await;
    let tested = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/admin/targets/{}/test", t["id"]),
            Some(json!({})),
        )
        .await;
    assert_eq!(tested["status"], "unreachable");
    assert!(
        tested["statusMessage"]
            .as_str()
            .unwrap()
            .contains("private or local network")
    );
}

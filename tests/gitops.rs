//! End-to-end tests of Phase 18 GitOps & Kubernetes resources: GitOps repository sync,
//! drift detection, continuous reconciliation, manifest remediation, Kubernetes CRD packaging,
//! publishing, versioning, dependency checks, schema validation, installation/upgrade, and
//! Custom Resource deployment.

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    Json, Router,
    extract::Path as AxumPath,
    http::StatusCode as AxumStatus,
    routing::{get, post, put},
};
use bytewharf::config::Config;
use bytewharf::server::{AppState, gitops_maintenance, router};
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
    tokio::spawn(gitops_maintenance(state.clone()));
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

async fn stateful_k8s_server() -> (String, Arc<Mutex<HashMap<String, Value>>>) {
    let objects: Arc<Mutex<HashMap<String, Value>>> = Arc::new(Mutex::new(HashMap::new()));
    let o_get = objects.clone();
    let o_post = objects.clone();
    let o_put = objects.clone();
    let o_crd_post = objects.clone();
    let o_crd_put = objects.clone();
    let o_cr_post = objects.clone();

    let app = Router::new()
        .route(
            "/version",
            get(|| async { Json(json!({"gitVersion": "v1.31.2"})) }),
        )
        .route(
            "/apis/apps/v1/namespaces/{ns}/deployments",
            post(
                move |AxumPath(ns): AxumPath<String>, Json(doc): Json<Value>| {
                    let store = o_post.clone();
                    async move {
                        let name = doc["metadata"]["name"].as_str().unwrap().to_string();
                        let key = format!("deployment:{ns}:{name}");
                        let mut map = store.lock().await;
                        if map.contains_key(&key) {
                            return (
                                AxumStatus::CONFLICT,
                                Json(json!({"reason": "AlreadyExists"})),
                            );
                        }
                        map.insert(key, doc);
                        (AxumStatus::CREATED, Json(json!({"status": "created"})))
                    }
                },
            ),
        )
        .route(
            "/apis/apps/v1/namespaces/{ns}/deployments/{name}",
            get(move |AxumPath((ns, name)): AxumPath<(String, String)>| {
                let store = o_get.clone();
                async move {
                    let key = format!("deployment:{ns}:{name}");
                    match store.lock().await.get(&key).cloned() {
                        Some(v) => (AxumStatus::OK, Json(v)),
                        None => (AxumStatus::NOT_FOUND, Json(json!({"reason": "NotFound"}))),
                    }
                }
            })
            .put(
                move |AxumPath((ns, name)): AxumPath<(String, String)>, Json(doc): Json<Value>| {
                    let store = o_put.clone();
                    async move {
                        store
                            .lock()
                            .await
                            .insert(format!("deployment:{ns}:{name}"), doc);
                        (AxumStatus::OK, Json(json!({"status": "updated"})))
                    }
                },
            ),
        )
        .route(
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            post(move |Json(doc): Json<Value>| {
                let store = o_crd_post.clone();
                async move {
                    let name = doc["metadata"]["name"].as_str().unwrap().to_string();
                    let key = format!("crd:{name}");
                    let mut map = store.lock().await;
                    if map.contains_key(&key) {
                        return (
                            AxumStatus::CONFLICT,
                            Json(json!({"reason": "AlreadyExists"})),
                        );
                    }
                    map.insert(key, doc);
                    (AxumStatus::CREATED, Json(json!({"status": "created"})))
                }
            }),
        )
        .route(
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{name}",
            put(
                move |AxumPath(name): AxumPath<String>, Json(doc): Json<Value>| {
                    let store = o_crd_put.clone();
                    async move {
                        store.lock().await.insert(format!("crd:{name}"), doc);
                        (AxumStatus::OK, Json(json!({"status": "updated"})))
                    }
                },
            ),
        )
        .route(
            "/apis/{group}/{ver}/namespaces/{ns}/{plural}",
            post(
                move |AxumPath((_g, _v, ns, plural)): AxumPath<(
                    String,
                    String,
                    String,
                    String,
                )>,
                      Json(doc): Json<Value>| {
                    let store = o_cr_post.clone();
                    async move {
                        let name = doc["metadata"]["name"].as_str().unwrap().to_string();
                        store
                            .lock()
                            .await
                            .insert(format!("cr:{plural}:{ns}:{name}"), doc);
                        (AxumStatus::CREATED, Json(json!({"status": "created"})))
                    }
                },
            ),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, objects)
}

#[tokio::test]
async fn gitops_sync_drift_remediation_and_crds() {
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
        Some(json!({"slug": "infra", "name": "Infrastructure", "isPublic": false})),
    )
    .await;
    let repo = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/infra/repos",
            Some(json!({"slug": "gitops-repo"})),
        )
        .await;
    let repo_id = repo["id"].as_i64().unwrap();

    let (k8s_url, k8s_state) = stateful_k8s_server().await;
    let target = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/infra/targets",
            Some(json!({"name": "prod-cluster", "kind": "kubernetes", "config": {"apiUrl": k8s_url, "namespace": "default"}})),
        )
        .await;
    let tid = target["id"].as_i64().unwrap();

    // Commit manifest under manifests/web.yaml in gitops-repo.
    let manifest_yaml = "\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: 3
  selector:
    matchLabels: {app: web}
  template:
    metadata:
      labels: {app: web}
    spec:
      containers:
        - name: web
          image: nginx:1.27
";
    env.ok(
        &admin,
        "PUT",
        "/api/v1/projects/infra/repos/gitops-repo/files",
        Some(json!({
            "branch": "main",
            "path": "manifests/web.yaml",
            "content": manifest_yaml,
            "message": "add web manifest"
        })),
    )
    .await;

    // 1. Create GitOps app and sync from Git repo -> cluster state matches Git.
    let app = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/infra/gitops-apps",
            Some(json!({
                "name": "web-app",
                "repoId": repo_id,
                "targetId": tid,
                "branch": "main",
                "path": "manifests",
                "namespace": "default",
                "autoSync": false,
                "selfHeal": true
            })),
        )
        .await;
    let app_id = app["id"].as_i64().unwrap();

    let synced = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/infra/gitops-apps/{app_id}/sync"),
            Some(json!({})),
        )
        .await;
    assert_eq!(synced["app"]["syncStatus"], "synced");
    assert_eq!(
        k8s_state.lock().await["deployment:default:web"]["spec"]["replicas"],
        3
    );

    // 2. Simulate out-of-band drift in the live cluster (replicas changed from 3 to 1!).
    k8s_state
        .lock()
        .await
        .get_mut("deployment:default:web")
        .unwrap()["spec"]["replicas"] = json!(1);

    let drifted = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/infra/gitops-apps/{app_id}/drift"),
            Some(json!({})),
        )
        .await;
    assert_eq!(drifted["app"]["syncStatus"], "out_of_sync");
    assert_eq!(
        drifted["event"]["driftedResources"][0]["fields"][0],
        "spec.replicas"
    );

    // 3. Remediate drift -> cluster returns to desired replicas=3!
    let rem = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/infra/gitops-apps/{app_id}/remediate"),
            Some(json!({})),
        )
        .await;
    assert_eq!(rem["app"]["syncStatus"], "synced");
    assert_eq!(rem["event"]["status"], "remediated");
    assert_eq!(
        k8s_state.lock().await["deployment:default:web"]["spec"]["replicas"],
        3
    );

    // 4. Kubernetes CRD Packaging, Publishing, Versioning, Dependency Check & Custom Resources.
    let base_crd_yaml = "\
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: clusterpolicies.ops.example.com
spec:
  group: ops.example.com
  names:
    kind: ClusterPolicy
    plural: clusterpolicies
  scope: Cluster
  versions:
    - name: v1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
          properties:
            spec:
              type: object
              required: [mode]
              properties:
                mode: {type: string}
";
    let base_crd = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/infra/crds",
            Some(json!({
                "slug": "base-policy",
                "name": "Base Policy CRD",
                "version": "1.0.0",
                "crdYaml": base_crd_yaml,
                "publish": true
            })),
        )
        .await;
    let base_id = base_crd["package"]["id"].as_i64().unwrap();

    let widget_crd_yaml = "\
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: webwidgets.apps.example.com
spec:
  group: apps.example.com
  names:
    kind: WebWidget
    plural: webwidgets
  scope: Namespaced
  versions:
    - name: v1
      served: true
      storage: true
      schema:
        openAPIV3Schema:
          type: object
          required: [spec]
          properties:
            spec:
              type: object
              required: [replicas, domain]
              properties:
                replicas: {type: integer}
                domain: {type: string}
";
    let widget_crd = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/infra/crds",
            Some(json!({
                "slug": "web-widget",
                "name": "WebWidget CRD",
                "version": "1.0.0",
                "crdYaml": widget_crd_yaml,
                "dependencies": [{"crdSlug": "base-policy", "minVersion": "1.0.0"}],
                "publish": false
            })),
        )
        .await;
    let widget_id = widget_crd["package"]["id"].as_i64().unwrap();

    // Publish version & download YAML bundle.
    let pub_v = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/infra/crds/{widget_id}/versions/1.0.0/publish"),
            Some(json!({})),
        )
        .await;
    assert_eq!(pub_v["published"], true);
    let dl = admin
        .get(format!(
            "{}/api/v1/projects/infra/crds/{widget_id}/versions/1.0.0/download",
            env.url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), StatusCode::OK);

    // Installing widget_crd before its dependency base-policy fails with 409 Conflict!
    assert_eq!(
        env.status(
            &admin,
            "POST",
            &format!("/api/v1/projects/infra/crds/{widget_id}/install"),
            Some(json!({"targetId": tid})),
        )
        .await,
        StatusCode::CONFLICT
    );

    // Install base-policy, then install web-widget v1.0.0 -> succeeds!
    let inst_base = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/infra/crds/{base_id}/install"),
            Some(json!({"targetId": tid})),
        )
        .await;
    assert_eq!(inst_base["status"], "installed");

    let inst_w1 = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/infra/crds/{widget_id}/install"),
            Some(json!({"targetId": tid})),
        )
        .await;
    assert_eq!(inst_w1["status"], "installed");

    // Add v2.0.0 and upgrade on cluster -> status = "upgraded".
    env.ok(
        &admin,
        "POST",
        "/api/v1/projects/infra/crds",
        Some(json!({
            "slug": "web-widget",
            "name": "WebWidget CRD",
            "version": "2.0.0",
            "crdYaml": widget_crd_yaml,
            "dependencies": [{"crdSlug": "base-policy", "minVersion": "1.0.0"}],
            "publish": true
        })),
    )
    .await;
    let upg_w2 = env
        .ok(
            &admin,
            "POST",
            &format!("/api/v1/projects/infra/crds/{widget_id}/install"),
            Some(json!({"targetId": tid, "version": "2.0.0"})),
        )
        .await;
    assert_eq!(upg_w2["status"], "upgraded");
    assert_eq!(upg_w2["version"], "2.0.0");

    // Custom Resource with wrong schema type or missing required field rejected with 400.
    let bad_cr = "apiVersion: apps.example.com/v1\nkind: WebWidget\nmetadata:\n  name: bad\nspec:\n  replicas: \"two\"\n";
    assert_eq!(
        env.status(
            &admin,
            "POST",
            "/api/v1/projects/infra/custom-resources",
            Some(json!({"crdId": widget_id, "targetId": tid, "namespace": "default", "crYaml": bad_cr})),
        )
        .await,
        StatusCode::BAD_REQUEST
    );

    // Valid Custom Resource passes OpenAPI v3 schema check and deploys to cluster!
    let good_cr = "apiVersion: apps.example.com/v1\nkind: WebWidget\nmetadata:\n  name: my-site\nspec:\n  replicas: 2\n  domain: app.example.com\n";
    let cr_res = env
        .ok(
            &admin,
            "POST",
            "/api/v1/projects/infra/custom-resources",
            Some(json!({"crdId": widget_id, "targetId": tid, "namespace": "default", "crYaml": good_cr})),
        )
        .await;
    assert_eq!(cr_res["status"], "applied");
    assert_eq!(
        k8s_state.lock().await["cr:webwidgets:default:my-site"]["spec"]["domain"],
        "app.example.com"
    );
}

//! End-to-end tests of Phase 20 Registry operations:
//! - upstream proxying: a missing generic or Maven file is fetched from a local upstream
//!   stand-in, cached, served from the cache afterwards, and purged on request
//! - retention policies: dry runs list candidates, real runs delete them, protected versions stay
//! - promotion between stages and into another project
//! - artifact labels and annotations
//! - replication of package files to a second server ("region")
//! - the artifact audit trail, permissions, and private-address refusal

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::routing::get;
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

/// A plain HTTP server standing in for a public artifact repository. Counts its downloads.
async fn upstream() -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let h1 = hits.clone();
    let h2 = hits.clone();
    let app = Router::new()
        .route(
            "/repo/tool/2.0.0/tool.bin",
            get(move || {
                h1.fetch_add(1, Ordering::SeqCst);
                async { "upstream tool bytes" }
            }),
        )
        .route(
            "/maven2/org/acme/lib/1.0/lib-1.0.jar",
            get(move || {
                h2.fetch_add(1, Ordering::SeqCst);
                async { "jar bytes" }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, hits)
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

    /// Signs up the first user (site admin), creates a token and a project.
    async fn bootstrap(&self, c: &Client, project: &str) -> String {
        self.ok(
            c,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({
                "username": "alice",
                "email": "alice@example.com",
                "password": "correct horse battery staple"
            })),
        )
        .await;
        let tok = self
            .ok(
                c,
                "POST",
                "/api/v1/user/tokens",
                Some(json!({ "name": "cli" })),
            )
            .await;
        self.ok(
            c,
            "POST",
            "/api/v1/projects",
            Some(json!({ "slug": project, "name": project, "isPublic": false })),
        )
        .await;
        tok["token"].as_str().unwrap().to_string()
    }

    async fn put_generic(&self, token: &str, project: &str, name: &str, version: &str, body: &str) {
        let res = Client::new()
            .put(format!(
                "{}/pkg/{project}/generic/{name}/{version}/{name}.bin",
                self.url
            ))
            .bearer_auth(token)
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
    }

    async fn get_pkg(&self, token: &str, path: &str) -> (StatusCode, String) {
        let res = Client::new()
            .get(format!("{}{path}", self.url))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        let st = res.status();
        (st, res.text().await.unwrap())
    }

    async fn versions(&self, c: &Client, project: &str, name: &str) -> Vec<String> {
        let pkgs = self
            .ok(
                c,
                "GET",
                &format!("/api/v1/projects/{project}/packages"),
                None,
            )
            .await;
        let Some(pkg) = pkgs.as_array().unwrap().iter().find(|p| p["name"] == name) else {
            return vec![];
        };
        let detail = self
            .ok(
                c,
                "GET",
                &format!("/api/v1/projects/{project}/packages/{}", pkg["id"]),
                None,
            )
            .await;
        detail["versions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["version"].as_str().unwrap().to_string())
            .collect()
    }
}

#[tokio::test]
async fn upstream_proxy_fetches_caches_and_purges() {
    let e = start(true).await;
    let (up, hits) = upstream().await;
    let c = browser();
    let token = e.bootstrap(&c, "platform").await;

    // Nothing local and no proxy yet.
    let (st, _) = e
        .get_pkg(&token, "/pkg/platform/generic/tool/2.0.0/tool.bin")
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let proxy = e
        .ok(
            &c,
            "POST",
            "/api/v1/projects/platform/registry/upstream-proxies",
            Some(json!({
                "name": "public-tools",
                "format": "generic",
                "upstreamUrl": format!("{up}/repo"),
                "username": "reader",
                "password": "s3cret"
            })),
        )
        .await;
    assert_eq!(proxy["hasCredentials"], true);
    assert!(proxy.get("password").is_none());
    let proxy_id = proxy["id"].as_i64().unwrap();

    // First read goes upstream, second is served from the cache.
    for _ in 0..2 {
        let (st, body) = e
            .get_pkg(&token, "/pkg/platform/generic/tool/2.0.0/tool.bin")
            .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, "upstream tool bytes");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let listed = e
        .ok(
            &c,
            "GET",
            "/api/v1/projects/platform/registry/upstream-proxies",
            None,
        )
        .await;
    assert_eq!(listed[0]["upstreamFetches"], 1);
    assert!(listed[0]["cacheHits"].as_i64().unwrap() >= 1);
    assert_eq!(e.versions(&c, "platform", "tool").await, vec!["2.0.0"]);

    // Maven proxy follows the standard repository layout.
    e.ok(
        &c,
        "POST",
        "/api/v1/projects/platform/registry/upstream-proxies",
        Some(
            json!({ "name": "central", "format": "maven", "upstreamUrl": format!("{up}/maven2") }),
        ),
    )
    .await;
    let (st, body) = e
        .get_pkg(&token, "/pkg/platform/maven/org/acme/lib/1.0/lib-1.0.jar")
        .await;
    assert_eq!((st, body.as_str()), (StatusCode::OK, "jar bytes"));

    // Purging drops the cached copies; the next read fetches again.
    let purged = e
        .ok(
            &c,
            "POST",
            &format!("/api/v1/projects/platform/registry/upstream-proxies/{proxy_id}/purge"),
            None,
        )
        .await;
    assert_eq!(purged["deletedVersions"], 1);
    assert!(e.versions(&c, "platform", "tool").await.is_empty());
    let (st, _) = e
        .get_pkg(&token, "/pkg/platform/generic/tool/2.0.0/tool.bin")
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    // Audit trail records the caching and the purge.
    let cached = e
        .ok(
            &c,
            "GET",
            "/api/v1/projects/platform/registry/audit?action=cached",
            None,
        )
        .await;
    assert!(cached.as_array().unwrap().len() >= 3);
    let purges = e
        .ok(
            &c,
            "GET",
            "/api/v1/projects/platform/registry/audit?action=purged",
            None,
        )
        .await;
    assert_eq!(purges.as_array().unwrap().len(), 1);

    // Bad input is refused.
    let (st, _) = e
        .call(
            &c,
            "POST",
            "/api/v1/projects/platform/registry/upstream-proxies",
            Some(json!({ "name": "x", "format": "generic", "upstreamUrl": "file:///etc/passwd" })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn upstream_proxy_refuses_private_addresses_by_default() {
    let e = start(false).await;
    let (up, hits) = upstream().await;
    let c = browser();
    let token = e.bootstrap(&c, "platform").await;
    e.ok(
        &c,
        "POST",
        "/api/v1/projects/platform/registry/upstream-proxies",
        Some(json!({ "name": "lan", "format": "generic", "upstreamUrl": format!("{up}/repo") })),
    )
    .await;
    let (st, _) = e
        .get_pkg(&token, "/pkg/platform/generic/tool/2.0.0/tool.bin")
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn retention_promotion_metadata_and_replication() {
    let e = start(true).await;
    let region = start(true).await;
    let c = browser();
    let rc = browser();
    let token = e.bootstrap(&c, "platform").await;
    let region_token = region.bootstrap(&rc, "mirror").await;
    e.ok(
        &c,
        "POST",
        "/api/v1/projects",
        Some(json!({ "slug": "prod", "name": "prod", "isPublic": false })),
    )
    .await;

    for v in ["1.0.0", "1.0.1", "release-1", "1.0.2", "1.0.3", "1.0.4"] {
        e.put_generic(&token, "platform", "nightly", v, &format!("build {v}"))
            .await;
    }

    // Retention: keep the newest 2 versions; anything matching ^release is protected.
    let (st, _) = e
        .call(
            &c,
            "POST",
            "/api/v1/projects/platform/registry/retention-policies",
            Some(json!({ "name": "bad", "protectRegex": "(" })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    e.ok(
        &c,
        "POST",
        "/api/v1/projects/platform/registry/retention-policies",
        Some(json!({
            "name": "keep-two",
            "format": "generic",
            "namePattern": "night*",
            "keepLast": 2,
            "protectRegex": "^release"
        })),
    )
    .await;
    let dry = e
        .ok(
            &c,
            "POST",
            "/api/v1/projects/platform/registry/retention-policies/run",
            Some(json!({ "dryRun": true })),
        )
        .await;
    assert_eq!(dry["deletedCount"], 3);
    assert_eq!(e.versions(&c, "platform", "nightly").await.len(), 6);
    let real = e
        .ok(
            &c,
            "POST",
            "/api/v1/projects/platform/registry/retention-policies/run",
            Some(json!({ "dryRun": false })),
        )
        .await;
    assert_eq!(real["deletedCount"], 3);
    let mut left = e.versions(&c, "platform", "nightly").await;
    left.sort();
    assert_eq!(left, vec!["1.0.3", "1.0.4", "release-1"]);
    let pols = e
        .ok(
            &c,
            "GET",
            "/api/v1/projects/platform/registry/retention-policies",
            None,
        )
        .await;
    assert_eq!(pols[0]["lastDeletedCount"], 3);
    let deleted = e
        .ok(
            &c,
            "GET",
            "/api/v1/projects/platform/registry/audit?action=deleted",
            None,
        )
        .await;
    assert_eq!(deleted.as_array().unwrap().len(), 3);

    // Promotion to staging, then into the prod project.
    let pkgs = e
        .ok(&c, "GET", "/api/v1/projects/platform/packages", None)
        .await;
    let pkg_id = pkgs[0]["id"].as_i64().unwrap();
    let promo = e
        .ok(
            &c,
            "POST",
            "/api/v1/projects/platform/registry/promotions",
            Some(json!({
                "artifactKind": "package",
                "packageId": pkg_id,
                "versionOrTag": "1.0.4",
                "toStage": "staging"
            })),
        )
        .await;
    assert_eq!(promo["fromStage"], "development");
    assert_eq!(promo["toStage"], "staging");
    let promo2 = e
        .ok(
            &c,
            "POST",
            "/api/v1/projects/platform/registry/promotions",
            Some(json!({
                "artifactKind": "package",
                "packageId": pkg_id,
                "versionOrTag": "1.0.4",
                "toStage": "production",
                "targetProjectSlug": "prod",
                "notes": "release train 42"
            })),
        )
        .await;
    assert_eq!(promo2["fromStage"], "staging");
    let (st, body) = e
        .get_pkg(&token, "/pkg/prod/generic/nightly/1.0.4/nightly.bin")
        .await;
    assert_eq!((st, body.as_str()), (StatusCode::OK, "build 1.0.4"));
    let promos = e
        .ok(
            &c,
            "GET",
            "/api/v1/projects/platform/registry/promotions",
            None,
        )
        .await;
    assert_eq!(promos.as_array().unwrap().len(), 2);

    // Labels and annotations.
    let meta = e
        .ok(
            &c,
            "PUT",
            "/api/v1/projects/platform/registry/metadata",
            Some(json!({
                "artifactKind": "package",
                "artifactName": "nightly",
                "versionOrTag": "1.0.4",
                "labels": { "team": "core", "qa": "passed" },
                "annotations": { "ticket": "REL-42" }
            })),
        )
        .await;
    assert_eq!(meta["labels"]["qa"], "passed");
    let listed = e
        .ok(
            &c,
            "GET",
            "/api/v1/projects/platform/registry/metadata?name=nightly",
            None,
        )
        .await;
    assert_eq!(listed.as_array().unwrap().len(), 1);
    e.ok(
        &c,
        "DELETE",
        &format!("/api/v1/projects/platform/registry/metadata/{}", meta["id"]),
        None,
    )
    .await;

    // Replication to a second region over its package endpoint.
    let rule = e
        .ok(
            &c,
            "POST",
            "/api/v1/projects/platform/registry/replication-rules",
            Some(json!({
                "name": "eu",
                "region": "eu-west-1",
                "formatFilter": "generic",
                "targetUrl": region.url,
                "targetProject": "mirror",
                "password": region_token
            })),
        )
        .await;
    assert_eq!(rule["hasCredentials"], true);
    let sync = e
        .ok(
            &c,
            "POST",
            &format!(
                "/api/v1/projects/platform/registry/replication-rules/{}/run",
                rule["id"]
            ),
            None,
        )
        .await;
    assert_eq!(sync["succeeded"], 3, "{sync}");
    assert_eq!(sync["failed"], 0);
    let (st, body) = region
        .get_pkg(
            &region_token,
            "/pkg/mirror/generic/nightly/1.0.3/nightly.bin",
        )
        .await;
    assert_eq!((st, body.as_str()), (StatusCode::OK, "build 1.0.3"));
    let rules = e
        .ok(
            &c,
            "GET",
            "/api/v1/projects/platform/registry/replication-rules",
            None,
        )
        .await;
    assert_eq!(rules[0]["lastStatus"], "succeeded");
    let runs = e
        .ok(
            &c,
            "GET",
            "/api/v1/projects/platform/registry/replication-runs",
            None,
        )
        .await;
    assert_eq!(runs.as_array().unwrap().len(), 3);
    let received = region
        .ok(
            &rc,
            "GET",
            "/api/v1/projects/mirror/registry/audit?action=replica_received",
            None,
        )
        .await;
    assert_eq!(received.as_array().unwrap().len(), 3);

    // A rule with a wrong token fails and says so.
    let bad = e
        .ok(
            &c,
            "POST",
            "/api/v1/projects/platform/registry/replication-rules",
            Some(json!({
                "name": "bad",
                "region": "ap-south-1",
                "targetUrl": region.url,
                "targetProject": "mirror",
                "password": "wrong"
            })),
        )
        .await;
    let sync = e
        .ok(
            &c,
            "POST",
            &format!(
                "/api/v1/projects/platform/registry/replication-rules/{}/run",
                bad["id"]
            ),
            None,
        )
        .await;
    assert_eq!(sync["succeeded"], 0);
    assert!(sync["failed"].as_i64().unwrap() > 0);

    // Anonymous callers cannot see or change registry operations of a private project.
    let anon = Client::new();
    let (st, _) = e
        .call(
            &anon,
            "GET",
            "/api/v1/projects/platform/registry/audit",
            None,
        )
        .await;
    assert!(
        st == StatusCode::NOT_FOUND || st == StatusCode::UNAUTHORIZED,
        "{st}"
    );
    let (st, _) = e
        .call(
            &anon,
            "POST",
            "/api/v1/projects/platform/registry/retention-policies/run",
            Some(json!({ "dryRun": false })),
        )
        .await;
    assert!(st.is_client_error());
    // The replica endpoint needs push access.
    let res = Client::new()
        .put(format!(
            "{}/pkg/mirror/replica?format=generic&name=x&normalized=x&version=1&filename=x.bin",
            region.url
        ))
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = Client::new()
        .put(format!(
            "{}/pkg/mirror/replica?format=generic&name=x&normalized=x&version=1&filename=../x",
            region.url
        ))
        .bearer_auth(&region_token)
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

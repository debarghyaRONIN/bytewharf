//! Regression tests for security fixes: each test is an attack that used to work.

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
    let mut config = Config::for_tests(dir.path(), &url, true);
    config.remotes_allow_private = true;
    let store = Store::open(&config.database_path()).unwrap();
    let state = AppState::new(config, store).unwrap();
    let app = router(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env { url, _dir: dir }
}

fn browser() -> Client {
    Client::builder().cookie_store(true).build().unwrap()
}

const PASSWORD: &str = "correct horse battery staple";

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

    async fn signup(&self, c: &Client, name: &str) {
        self.ok(
            c,
            "POST",
            "/api/v1/auth/signup",
            Some(json!({ "username": name, "email": format!("{name}@example.com"), "password": PASSWORD })),
        )
        .await;
    }

    async fn token(&self, c: &Client) -> String {
        let t = self
            .ok(
                c,
                "POST",
                "/api/v1/user/tokens",
                Some(json!({ "name": "t" })),
            )
            .await;
        t["token"].as_str().unwrap().to_string()
    }

    async fn project(&self, c: &Client, slug: &str) {
        self.ok(
            c,
            "POST",
            "/api/v1/projects",
            Some(json!({ "slug": slug, "name": slug, "isPublic": true })),
        )
        .await;
    }
}

#[tokio::test]
async fn registry_refuses_html_manifests_and_sandboxes_stored_content() {
    let e = start().await;
    let c = browser();
    e.signup(&c, "alice").await;
    let token = e.token(&c).await;
    e.project(&c, "pub").await;

    let res = Client::new()
        .put(format!("{}/v2/pub/app/manifests/x", e.url))
        .basic_auth("alice", Some(&token))
        .header("content-type", "text/html")
        .body(r#"{"a":"<script>alert(1)</script>"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Stored content is served sandboxed and never sniffed.
    let res = Client::new()
        .put(format!("{}/pkg/pub/generic/page/1/page.html", e.url))
        .bearer_auth(&token)
        .body("<script>alert(1)</script>")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let res = Client::new()
        .get(format!("{}/pkg/pub/generic/page/1/page.html", e.url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["x-content-type-options"], "nosniff");
    assert!(
        res.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("sandbox")
    );
    // The app's own pages are not framable by other sites.
    let res = Client::new()
        .get(format!("{}/", e.url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["x-frame-options"], "SAMEORIGIN");
}

#[tokio::test]
async fn password_guessing_is_throttled() {
    let e = start().await;
    let c = browser();
    e.signup(&c, "alice").await;
    let anon = Client::new();
    for _ in 0..10 {
        let (st, _) = e
            .call(
                &anon,
                "POST",
                "/api/v1/auth/login",
                Some(json!({ "login": "alice", "password": "wrong" })),
            )
            .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    // Locked for the window, even with the right password.
    let (st, _) = e
        .call(
            &anon,
            "POST",
            "/api/v1/auth/login",
            Some(json!({ "login": "alice", "password": PASSWORD })),
        )
        .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    // Basic auth with the password is throttled too.
    let res = Client::new()
        .get(format!("{}/api/v1/user", e.url))
        .basic_auth("alice", Some(PASSWORD))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn delegated_access_managers_cannot_grant_themselves_more() {
    let e = start().await;
    let admin = browser();
    e.signup(&admin, "alice").await;
    // Bob gets a custom role that only manages access.
    e.ok(
        &admin,
        "POST",
        "/api/v1/admin/users",
        Some(json!({ "username": "bob", "email": "bob@example.com", "password": PASSWORD })),
    )
    .await;
    let role = e
        .ok(
            &admin,
            "POST",
            "/api/v1/admin/roles",
            Some(json!({ "name": "access-mgr", "permissions": ["org.access.manage"] })),
        )
        .await;
    e.ok(
        &admin,
        "POST",
        "/api/v1/admin/access",
        Some(json!({ "user": "bob", "role": "access-mgr" })),
    )
    .await;

    let bob = browser();
    e.ok(
        &bob,
        "POST",
        "/api/v1/auth/login",
        Some(json!({ "login": "bob", "password": PASSWORD })),
    )
    .await;
    // Widening his own role to settings management is refused...
    let (st, _) = e
        .call(
            &bob,
            "PUT",
            &format!("/api/v1/admin/roles/{}", role["id"]),
            Some(json!({ "name": "access-mgr", "permissions": ["org.access.manage", "org.settings.manage"] })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // ...as is creating a broader role.
    let (st, _) = e
        .call(
            &bob,
            "POST",
            "/api/v1/admin/roles",
            Some(json!({ "name": "everything", "permissions": ["org.users.manage"] })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // A role within his own permissions is fine.
    e.ok(
        &bob,
        "POST",
        "/api/v1/admin/roles",
        Some(json!({ "name": "access-mgr-2", "permissions": ["org.access.manage"] })),
    )
    .await;
}

#[tokio::test]
async fn password_basic_auth_follows_the_sso_only_setting() {
    let e = start().await;
    let admin = browser();
    e.signup(&admin, "alice").await;
    e.ok(
        &admin,
        "POST",
        "/api/v1/admin/users",
        Some(json!({ "username": "bob", "email": "bob@example.com", "password": PASSWORD })),
    )
    .await;
    let bob = browser();
    e.ok(
        &bob,
        "POST",
        "/api/v1/auth/login",
        Some(json!({ "login": "bob", "password": PASSWORD })),
    )
    .await;
    let bob_token = e.token(&bob).await;
    e.ok(
        &admin,
        "PATCH",
        "/api/v1/admin/settings",
        Some(json!({ "passwordLogin": "admins" })),
    )
    .await;
    let res = Client::new()
        .get(format!("{}/api/v1/user", e.url))
        .basic_auth("bob", Some(PASSWORD))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    // Tokens still work.
    let res = Client::new()
        .get(format!("{}/api/v1/user", e.url))
        .basic_auth("bob", Some(&bob_token))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn targets_of_other_projects_and_shell_metacharacters_are_refused() {
    let e = start().await;
    let alice = browser();
    e.signup(&alice, "alice").await;
    e.project(&alice, "victim").await;
    let target = e
        .ok(
            &alice,
            "POST",
            "/api/v1/projects/victim/targets",
            Some(json!({
                "name": "prod-cluster",
                "kind": "kubernetes",
                "config": { "apiUrl": "https://127.0.0.1:1" },
                "credentials": { "token": "victim-token" }
            })),
        )
        .await;

    // Another project (owned by the same admin here, but the check is per project) cannot
    // point a GitOps app at the victim's target.
    e.project(&alice, "attacker").await;
    e.ok(
        &alice,
        "POST",
        "/api/v1/projects/attacker/repos",
        Some(json!({ "slug": "yaml", "defaultBranch": "main" })),
    )
    .await;
    let repos = e
        .ok(&alice, "GET", "/api/v1/projects/attacker/repos", None)
        .await;
    let (st, body) = e
        .call(
            &alice,
            "POST",
            "/api/v1/projects/attacker/gitops-apps",
            Some(json!({
                "name": "steal",
                "repoId": repos[0]["id"],
                "targetId": target["id"],
            })),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");

    // An SSH target's deploy command never sees shell metacharacters from the release.
    let ssh = e
        .ok(
            &alice,
            "POST",
            "/api/v1/projects/attacker/targets",
            Some(json!({
                "name": "host",
                "kind": "ssh",
                "config": { "host": "127.0.0.1", "port": 1, "username": "deploy", "deployCommand": "deploy {{release}}" },
                "credentials": { "password": "x" }
            })),
        )
        .await;
    let res = e
        .ok(
            &alice,
            "POST",
            "/api/v1/projects/attacker/targets/deploy",
            Some(json!({ "targetIds": [ssh["id"]], "releaseRef": "v1; curl evil | sh" })),
        )
        .await;
    assert_eq!(res["results"][0]["ok"], false);
    assert!(
        res["results"][0]["message"]
            .as_str()
            .unwrap()
            .contains("invalid release reference"),
        "{res}"
    );
}

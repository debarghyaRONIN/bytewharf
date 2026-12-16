//! End-to-end tests of identity and access: roles and bindings at every scope, two-factor
//! authentication, settings, the audit trail, and signing in through OpenID Connect, SAML and
//! LDAP servers stood up inside the test.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytewharf::config::Config;
use bytewharf::server::{AppState, router};
use bytewharf::store::Store;
use reqwest::{Client, StatusCode, redirect};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    Client::builder()
        .cookie_store(true)
        .redirect(redirect::Policy::none())
        .build()
        .unwrap()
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

#[tokio::test]
async fn roles_groups_and_scopes() {
    let env = start().await;
    let root = env.signup("root").await;
    let bob = env.signup("bob").await;
    let carol = env.signup("carol").await;
    let dave = env.signup("dave").await;
    let eve = env.signup("eve").await;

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
        "/api/v1/projects",
        Some(json!({"slug": "infra"})),
    )
    .await;
    for r in ["web", "api"] {
        env.ok(
            &root,
            "POST",
            "/api/v1/projects/app/repos",
            Some(json!({"slug": r})),
        )
        .await;
    }

    // A custom role: may see and run pipelines, nothing else.
    let catalog = env.ok(&bob, "GET", "/api/v1/permissions", None).await;
    assert!(
        catalog
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["key"] == "pipelines.run")
    );
    assert_eq!(
        env.status(
            &bob,
            "POST",
            "/api/v1/admin/roles",
            Some(json!({"name": "x", "permissions": ["read"]}))
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.status(
            &root,
            "POST",
            "/api/v1/admin/roles",
            Some(json!({"name": "runner", "permissions": ["pipelines.run"]}))
        )
        .await,
        StatusCode::BAD_REQUEST,
        "project permissions need read"
    );
    env.ok(&root, "POST", "/api/v1/admin/roles",
        Some(json!({"name": "runner", "description": "Runs pipelines", "permissions": ["read", "pipelines.run"]}))).await;
    env.ok(
        &root,
        "POST",
        "/api/v1/projects/app/access",
        Some(json!({"user": "bob", "role": "runner"})),
    )
    .await;
    let p = env.ok(&bob, "GET", "/api/v1/projects/app", None).await;
    assert_eq!(p["role"], "reader");
    assert_eq!(p["permissions"], json!(["read", "pipelines.run"]));
    assert_eq!(
        env.status(
            &bob,
            "POST",
            "/api/v1/projects/app/repos",
            Some(json!({"slug": "x"}))
        )
        .await,
        StatusCode::FORBIDDEN
    );

    // A group with the writer role.
    let g = env
        .ok(
            &root,
            "POST",
            "/api/v1/admin/groups",
            Some(json!({"name": "devs"})),
        )
        .await;
    let gid = g["id"].as_i64().unwrap();
    env.ok(
        &root,
        "PUT",
        &format!("/api/v1/admin/groups/{gid}/members/carol"),
        None,
    )
    .await;
    assert_eq!(
        env.status(&carol, "GET", "/api/v1/projects/app", None)
            .await,
        StatusCode::NOT_FOUND
    );
    env.ok(
        &root,
        "POST",
        "/api/v1/projects/app/access",
        Some(json!({"group": "devs", "role": "writer"})),
    )
    .await;
    assert_eq!(
        env.ok(&carol, "GET", "/api/v1/projects/app", None).await["role"],
        "writer"
    );
    let members = env
        .ok(
            &carol,
            "GET",
            &format!("/api/v1/groups/{gid}/members"),
            None,
        )
        .await;
    assert_eq!(members[0]["username"], "carol");

    // A resource group: dave reads every project in it.
    let rg = env
        .ok(
            &root,
            "POST",
            "/api/v1/admin/resource-groups",
            Some(json!({"name": "platform", "projects": ["infra"]})),
        )
        .await;
    let rgid = rg["id"].as_i64().unwrap();
    env.ok(
        &root,
        "POST",
        &format!("/api/v1/admin/resource-groups/{rgid}/access"),
        Some(json!({"user": "dave", "role": "reader"})),
    )
    .await;
    let seen: Vec<String> = env
        .ok(&dave, "GET", "/api/v1/projects", None)
        .await
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["slug"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(seen, vec!["infra"]);
    let inherited = env
        .ok(&root, "GET", "/api/v1/projects/infra/access", None)
        .await;
    assert_eq!(inherited["inherited"][0]["subjectName"], "dave");

    // A repository role: eve sees the project, but only that repository.
    env.ok(
        &root,
        "POST",
        "/api/v1/projects/app/repos/web/access",
        Some(json!({"user": "eve", "role": "writer"})),
    )
    .await;
    let p = env.ok(&eve, "GET", "/api/v1/projects/app", None).await;
    assert_eq!(p["limited"], true);
    let repos = env
        .ok(&eve, "GET", "/api/v1/projects/app/repos", None)
        .await;
    assert_eq!(repos.as_array().unwrap().len(), 1);
    assert_eq!(repos[0]["slug"], "web");
    env.ok(&eve, "GET", "/api/v1/projects/app/repos/web/branches", None)
        .await;
    assert_eq!(
        env.status(&eve, "GET", "/api/v1/projects/app/repos/api", None)
            .await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        env.status(&eve, "GET", "/api/v1/projects/app/members", None)
            .await,
        StatusCode::NOT_FOUND
    );

    // An organization role with an organization permission but no project access.
    env.ok(
        &root,
        "POST",
        "/api/v1/admin/roles",
        Some(json!({"name": "auditor", "permissions": ["org.audit.read"]})),
    )
    .await;
    env.ok(
        &root,
        "POST",
        "/api/v1/admin/access",
        Some(json!({"user": "dave", "role": "auditor"})),
    )
    .await;
    env.ok(&dave, "GET", "/api/v1/admin/audit", None).await;
    assert_eq!(
        env.status(&dave, "GET", "/api/v1/projects/app", None).await,
        StatusCode::NOT_FOUND
    );
    let mine = env.ok(&dave, "GET", "/api/v1/user/access", None).await;
    assert_eq!(mine["orgPermissions"], json!(["org.audit.read"]));
    // ...and dave cannot hand out roles.
    assert_eq!(
        env.status(
            &dave,
            "POST",
            "/api/v1/admin/access",
            Some(json!({"user": "bob", "role": "auditor"}))
        )
        .await,
        StatusCode::FORBIDDEN
    );

    // A project always keeps someone able to manage it.
    let bindings = env
        .ok(&root, "GET", "/api/v1/projects/app/access", None)
        .await;
    let admin_binding = bindings["bindings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["role"] == "admin")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    assert_eq!(
        env.status(
            &root,
            "DELETE",
            &format!("/api/v1/projects/app/access/{admin_binding}"),
            None
        )
        .await,
        StatusCode::CONFLICT
    );
    // Deleting a role removes its bindings.
    let roles = env.ok(&root, "GET", "/api/v1/roles", None).await;
    let runner = roles
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "runner")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    env.ok(
        &root,
        "DELETE",
        &format!("/api/v1/admin/roles/{runner}"),
        None,
    )
    .await;
    assert_eq!(
        env.status(&bob, "GET", "/api/v1/projects/app", None).await,
        StatusCode::NOT_FOUND
    );

    // Disabled accounts cannot sign in or use their sessions.
    env.ok(
        &root,
        "PATCH",
        "/api/v1/admin/users/carol",
        Some(json!({"disabled": true})),
    )
    .await;
    assert_eq!(
        env.status(&carol, "GET", "/api/v1/user", None).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        env.status(
            &browser(),
            "POST",
            "/api/v1/auth/login",
            Some(json!({"login": "carol", "password": "long enough password"}))
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        env.status(
            &root,
            "PATCH",
            "/api/v1/admin/users/root",
            Some(json!({"isAdmin": false}))
        )
        .await,
        StatusCode::CONFLICT,
        "the last site admin stays"
    );
}

fn totp_now(secret_b32: &str, offset: i64) -> String {
    let secret = bytewharf::totp::base32_decode(secret_b32).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    bytewharf::totp::code_at(&secret, now + offset)
}

#[tokio::test]
async fn two_factor_and_settings() {
    let env = start().await;
    let root = env.signup("root").await;
    let amy = env.signup("amy").await;

    let setup = env
        .ok(&amy, "POST", "/api/v1/user/two-factor/setup", None)
        .await;
    let secret = setup["secret"].as_str().unwrap().to_string();
    assert!(setup["qrSvg"].as_str().unwrap().contains("<svg"));
    assert_eq!(
        env.status(
            &amy,
            "POST",
            "/api/v1/user/two-factor/enable",
            Some(json!({"code": "000000"}))
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    let enabled = env
        .ok(
            &amy,
            "POST",
            "/api/v1/user/two-factor/enable",
            Some(json!({"code": totp_now(&secret, 0)})),
        )
        .await;
    let codes: Vec<String> = serde_json::from_value(enabled["recoveryCodes"].clone()).unwrap();
    assert_eq!(codes.len(), 10);

    // A password alone no longer signs in.
    let login = json!({"login": "amy", "password": "long enough password"});
    let c = browser();
    let first = env
        .ok(&c, "POST", "/api/v1/auth/login", Some(login.clone()))
        .await;
    assert_eq!(first["twoFactorRequired"], true);
    assert_eq!(
        env.status(&c, "GET", "/api/v1/user", None).await,
        StatusCode::UNAUTHORIZED
    );
    let ticket = first["ticket"].as_str().unwrap();
    assert_eq!(
        env.status(
            &c,
            "POST",
            "/api/v1/auth/login/two-factor",
            Some(json!({"ticket": ticket, "code": "123456"}))
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    // The code used to enable cannot be used again; the next one can.
    env.ok(
        &c,
        "POST",
        "/api/v1/auth/login/two-factor",
        Some(json!({"ticket": ticket, "code": totp_now(&secret, 30)})),
    )
    .await;
    assert_eq!(
        env.ok(&c, "GET", "/api/v1/user", None).await["twoFactor"],
        true
    );

    // Recovery codes work once.
    for (attempt, want) in [(0, StatusCode::OK), (1, StatusCode::UNAUTHORIZED)] {
        let c = browser();
        let t = env
            .ok(&c, "POST", "/api/v1/auth/login", Some(login.clone()))
            .await;
        let s = env
            .status(
                &c,
                "POST",
                "/api/v1/auth/login/two-factor",
                Some(json!({"ticket": t["ticket"], "code": codes[0]})),
            )
            .await;
        assert_eq!(s, want, "attempt {attempt}");
    }

    // Git-style Basic auth with the password is refused; tokens still work.
    let token = env
        .ok(
            &amy,
            "POST",
            "/api/v1/user/tokens",
            Some(json!({"name": "git"})),
        )
        .await["token"]
        .as_str()
        .unwrap()
        .to_string();
    let basic = |secret: &str| format!("Basic {}", STANDARD.encode(format!("amy:{secret}")));
    let plain = Client::new();
    let r = plain
        .get(format!("{}/api/v1/user", env.url))
        .header("Authorization", basic("long enough password"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = plain
        .get(format!("{}/api/v1/user", env.url))
        .header("Authorization", basic(&token))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // The organization requires two-factor authentication: root (without it) can only turn
    // it on, and amy carries on.
    env.ok(
        &root,
        "PATCH",
        "/api/v1/admin/settings",
        Some(json!({"requireTwoFactor": true})),
    )
    .await;
    let (status, body) = env.call(&root, "GET", "/api/v1/projects", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "two_factor_required");
    env.ok(&root, "GET", "/api/v1/user", None).await;
    env.ok(&amy, "GET", "/api/v1/projects", None).await;
    assert_eq!(
        env.status(
            &amy,
            "POST",
            "/api/v1/user/two-factor/disable",
            Some(json!({"code": codes[1]}))
        )
        .await,
        StatusCode::FORBIDDEN
    );
    let s = env
        .ok(&root, "POST", "/api/v1/user/two-factor/setup", None)
        .await;
    env.ok(
        &root,
        "POST",
        "/api/v1/user/two-factor/enable",
        Some(json!({"code": totp_now(s["secret"].as_str().unwrap(), 0)})),
    )
    .await;
    env.ok(&root, "GET", "/api/v1/projects", None).await;
    env.ok(
        &root,
        "PATCH",
        "/api/v1/admin/settings",
        Some(json!({"requireTwoFactor": false})),
    )
    .await;

    // Settings: bad values are refused; project creation can be restricted.
    assert_eq!(
        env.status(
            &root,
            "PATCH",
            "/api/v1/admin/settings",
            Some(json!({"passwordLogin": "nobody"}))
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        env.status(
            &root,
            "PATCH",
            "/api/v1/admin/settings",
            Some(json!({"nope": 1}))
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    env.ok(
        &root,
        "PATCH",
        "/api/v1/admin/settings",
        Some(json!({"projectCreation": "permitted", "defaultBranch": "trunk"})),
    )
    .await;
    assert_eq!(
        env.status(
            &amy,
            "POST",
            "/api/v1/projects",
            Some(json!({"slug": "mine"}))
        )
        .await,
        StatusCode::FORBIDDEN
    );
    env.ok(
        &root,
        "POST",
        "/api/v1/admin/roles",
        Some(json!({"name": "creator", "permissions": ["org.projects.create"]})),
    )
    .await;
    env.ok(
        &root,
        "POST",
        "/api/v1/admin/access",
        Some(json!({"user": "amy", "role": "creator"})),
    )
    .await;
    env.ok(
        &amy,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "mine"})),
    )
    .await;

    // Project settings override the organization's defaults.
    let r = env
        .ok(
            &amy,
            "POST",
            "/api/v1/projects/mine/repos",
            Some(json!({"slug": "a"})),
        )
        .await;
    assert_eq!(r["defaultBranch"], "trunk");
    env.ok(
        &amy,
        "PATCH",
        "/api/v1/projects/mine/settings",
        Some(json!({"defaultBranch": "develop"})),
    )
    .await;
    let r = env
        .ok(
            &amy,
            "POST",
            "/api/v1/projects/mine/repos",
            Some(json!({"slug": "b"})),
        )
        .await;
    assert_eq!(r["defaultBranch"], "develop");
    let s = env
        .ok(&amy, "GET", "/api/v1/projects/mine/settings", None)
        .await;
    assert_eq!(s["overrides"]["defaultBranch"], "develop");
    env.ok(
        &amy,
        "PATCH",
        "/api/v1/projects/mine",
        Some(json!({"name": "Mine", "isPublic": true})),
    )
    .await;
    assert_eq!(
        env.ok(&browser(), "GET", "/api/v1/projects/mine", None)
            .await["name"],
        "Mine"
    );

    // A project can require two-factor authentication of everyone using it.
    let bea = env.signup("bea").await;
    env.ok(
        &amy,
        "POST",
        "/api/v1/projects/mine/access",
        Some(json!({"user": "bea", "role": "reader"})),
    )
    .await;
    env.ok(&bea, "GET", "/api/v1/projects/mine/repos", None)
        .await;
    env.ok(
        &amy,
        "PATCH",
        "/api/v1/projects/mine/settings",
        Some(json!({"requireTwoFactor": true})),
    )
    .await;
    assert_eq!(
        env.status(&bea, "GET", "/api/v1/projects/mine/repos", None)
            .await,
        StatusCode::FORBIDDEN
    );

    // Sessions: listed, and the others can be ended.
    let other = browser();
    env.ok(
        &other,
        "POST",
        "/api/v1/auth/login",
        Some(json!({"login": "bea", "password": "long enough password"})),
    )
    .await;
    let sessions = env.ok(&bea, "GET", "/api/v1/user/sessions", None).await;
    assert_eq!(sessions.as_array().unwrap().len(), 2);
    env.ok(&bea, "DELETE", "/api/v1/user/sessions/others", None)
        .await;
    assert_eq!(
        env.status(&other, "GET", "/api/v1/user", None).await,
        StatusCode::UNAUTHORIZED
    );
    env.ok(&bea, "GET", "/api/v1/user", None).await;
}

#[tokio::test]
async fn audit_trail() {
    let env = start().await;
    let root = env.signup("root").await;
    let bob = env.signup("bob").await;
    env.ok(
        &root,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "app"})),
    )
    .await;
    env.ok(
        &root,
        "PUT",
        "/api/v1/projects/app/members/bob",
        Some(json!({"role": "reader"})),
    )
    .await;
    env.status(
        &bob,
        "POST",
        "/api/v1/projects/app/repos",
        Some(json!({"slug": "nope"})),
    )
    .await;
    env.status(
        &browser(),
        "POST",
        "/api/v1/auth/login",
        Some(json!({"login": "bob", "password": "wrong password"})),
    )
    .await;
    env.ok(
        &browser(),
        "POST",
        "/api/v1/auth/login",
        Some(json!({"login": "bob", "password": "long enough password"})),
    )
    .await;

    let events = env.ok(&root, "GET", "/api/v1/admin/audit", None).await;
    let actions: Vec<(String, String, u64)> = events
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["actor"].as_str().unwrap().into(),
                e["action"].as_str().unwrap().into(),
                e["status"].as_u64().unwrap(),
            )
        })
        .collect();
    assert!(
        actions.contains(&("root".into(), "POST /projects".into(), 201)),
        "{actions:?}"
    );
    assert!(actions.contains(&(
        "root".into(),
        "PUT /projects/{project}/members/{username}".into(),
        200
    )));
    assert!(actions.contains(&("bob".into(), "POST /projects/{project}/repos".into(), 403)));
    assert!(actions.contains(&("anonymous".into(), "auth.login.failed".into(), 401)));
    assert!(actions.contains(&("bob".into(), "auth.login".into(), 200)));
    let member = events
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "PUT /projects/{project}/members/{username}")
        .unwrap();
    assert_eq!(member["project"], "app");
    assert_eq!(member["target"], "/projects/app/members/bob");

    let filtered = env
        .ok(
            &root,
            "GET",
            "/api/v1/admin/audit?actor=bob&action=auth.",
            None,
        )
        .await;
    assert!(
        filtered
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["actor"] == "bob")
    );
    let v = env
        .ok(&root, "GET", "/api/v1/admin/audit/verify", None)
        .await;
    assert_eq!(v["intact"], true);
    assert!(v["events"].as_i64().unwrap() >= 5);

    let csv = root
        .get(format!("{}/api/v1/admin/audit/export?format=csv", env.url))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(csv.starts_with("id,at,actor,action"));
    assert!(csv.contains("\"POST /projects\""));
    let jsonl = root
        .get(format!("{}/api/v1/admin/audit/export", env.url))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let first: Value = serde_json::from_str(jsonl.lines().next().unwrap()).unwrap();
    assert_eq!(first["id"], 1);
    assert_eq!(first["prevHash"], "0".repeat(64));

    // A project's log is for those with audit.read there; bob (reader) has not.
    assert_eq!(
        env.status(&bob, "GET", "/api/v1/projects/app/audit", None)
            .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.status(&bob, "GET", "/api/v1/admin/audit", None).await,
        StatusCode::FORBIDDEN
    );
    let project_log = env
        .ok(&root, "GET", "/api/v1/projects/app/audit", None)
        .await;
    assert!(
        project_log
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["project"] == "app")
    );
}

// ---------------------------------------------------------------------------------------------
// OpenID Connect against a stand-in provider

#[derive(Clone, Default)]
struct FakeIdp {
    issuer: Arc<Mutex<String>>,
    /// code -> (nonce, code challenge)
    codes: Arc<Mutex<HashMap<String, (String, String)>>>,
}

async fn fake_oidc() -> String {
    use axum::extract::{Form, Query, State};
    use axum::response::Redirect;
    use axum::routing::{get, post};
    use sha2::Digest;

    let idp = FakeIdp::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    *idp.issuer.lock().unwrap() = issuer.clone();
    let app = axum::Router::new()
        .route("/.well-known/openid-configuration", get(|State(i): State<FakeIdp>| async move {
            let iss = i.issuer.lock().unwrap().clone();
            axum::Json(json!({"issuer": iss, "authorization_endpoint": format!("{iss}/authorize"),
                "token_endpoint": format!("{iss}/token"), "userinfo_endpoint": format!("{iss}/userinfo")}))
        }))
        .route("/authorize", get(|State(i): State<FakeIdp>, Query(q): Query<HashMap<String, String>>| async move {
            assert_eq!(q["client_id"], "bytewharf");
            assert_eq!(q["code_challenge_method"], "S256");
            assert!(q["scope"].contains("openid"));
            i.codes.lock().unwrap().insert("the-code".into(), (q["nonce"].clone(), q["code_challenge"].clone()));
            Redirect::to(&format!("{}?code=the-code&state={}", q["redirect_uri"], q["state"]))
        }))
        .route("/token", post(|State(i): State<FakeIdp>, Form(f): Form<HashMap<String, String>>| async move {
            assert_eq!(f["client_secret"], "s3cret");
            let (nonce, challenge) = i.codes.lock().unwrap().remove(&f["code"]).expect("known code");
            let got = URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(f["code_verifier"].as_bytes()));
            assert_eq!(got, challenge, "PKCE verifier");
            let iss = i.issuer.lock().unwrap().clone();
            let exp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 300;
            let claims = json!({"iss": iss, "aud": "bytewharf", "exp": exp, "nonce": nonce, "sub": "u-42",
                "preferred_username": "Olivia", "email": "olivia@corp.example", "groups": ["devs", "ops"]});
            let jwt = format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(claims.to_string()));
            axum::Json(json!({"access_token": "at", "id_token": jwt, "token_type": "Bearer"}))
        }))
        .route("/userinfo", get(|| async { axum::Json(json!({"sub": "u-42", "name": "Olivia O."})) }))
        .with_state(idp);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    issuer
}

fn location(res: &reqwest::Response) -> String {
    res.headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn oidc_sign_in() {
    let env = start().await;
    let root = env.signup("root").await;
    let issuer = fake_oidc().await;
    let p = env.ok(&root, "POST", "/api/v1/admin/sso-providers", Some(json!({
        "slug": "corp", "name": "Corp SSO", "kind": "oidc", "secret": "s3cret",
        "config": {"issuer": issuer, "clientId": "bytewharf", "syncGroups": true, "createGroups": true,
                   "allowedDomains": ["corp.example"]}
    }))).await;
    assert_eq!(p["hasSecret"], true);
    assert!(
        p["redirectUri"]
            .as_str()
            .unwrap()
            .ends_with("/api/v1/sso/corp/callback")
    );
    let public = env
        .ok(&browser(), "GET", "/api/v1/sso/providers", None)
        .await;
    assert_eq!(public["providers"][0]["slug"], "corp");

    let sign_in = |next: &'static str| {
        let env = &env;
        async move {
            let c = browser();
            let start = c
                .get(format!("{}/api/v1/sso/corp/start?next={next}", env.url))
                .send()
                .await
                .unwrap();
            assert_eq!(start.status(), StatusCode::SEE_OTHER);
            let at_idp = c.get(location(&start)).send().await.unwrap();
            let back = c.get(location(&at_idp)).send().await.unwrap();
            (c, back)
        }
    };
    let (c, back) = sign_in("/app/web").await;
    assert_eq!(back.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&back), "/app/web");
    let me = env.ok(&c, "GET", "/api/v1/user", None).await;
    assert_eq!(me["username"], "olivia");
    assert_eq!(me["source"], "corp");
    let groups = env.ok(&c, "GET", "/api/v1/user/access", None).await["groups"].clone();
    let names: Vec<&str> = groups
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["devs", "ops"]);

    // Signing in again finds the same account.
    let (c2, _) = sign_in("/").await;
    assert_eq!(
        env.ok(&c2, "GET", "/api/v1/user", None).await["id"],
        me["id"]
    );
    let ids = env.ok(&c2, "GET", "/api/v1/user/identities", None).await;
    assert_eq!(ids[0]["subject"], "u-42");

    // A replayed callback is refused.
    let replay = browser()
        .get(format!(
            "{}/api/v1/sso/corp/callback?code=the-code&state=made-up",
            env.url
        ))
        .send()
        .await
        .unwrap();
    assert!(location(&replay).starts_with("/login?ssoError="));

    // Domain rules apply.
    let id = p["id"].as_i64().unwrap();
    env.ok(&root, "PUT", &format!("/api/v1/admin/sso-providers/{id}"), Some(json!({
        "slug": "corp", "name": "Corp SSO", "kind": "oidc",
        "config": {"issuer": issuer, "clientId": "bytewharf", "allowedDomains": ["other.example"]}
    }))).await;
    let (_, back) = sign_in("/").await;
    assert!(location(&back).contains("ssoError="), "{}", location(&back));

    // Passwords can be limited to site admins.
    env.ok(
        &root,
        "PATCH",
        "/api/v1/admin/settings",
        Some(json!({"passwordLogin": "admins"})),
    )
    .await;
    env.signup("plain").await;
    assert_eq!(
        env.status(
            &browser(),
            "POST",
            "/api/v1/auth/login",
            Some(json!({"login": "plain", "password": "long enough password"}))
        )
        .await,
        StatusCode::FORBIDDEN
    );
    env.ok(
        &browser(),
        "POST",
        "/api/v1/auth/login",
        Some(json!({"login": "root", "password": "long enough password"})),
    )
    .await;
}

// ---------------------------------------------------------------------------------------------
// SAML against a stand-in identity provider

fn saml_sign(doc: &str, id: &str, key: &rsa::PrivateKey) -> String {
    use bytewharf::sso::xml;
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::{SignatureEncoding, Signer};
    use sha2::{Digest, Sha256};

    let root = xml::parse(doc).unwrap();
    let target = root
        .descendants()
        .into_iter()
        .find(|e| e.attr("ID") == Some(id))
        .unwrap()
        .clone();
    let digest = STANDARD.encode(Sha256::digest(xml::exc_c14n(&target, None, &[]).as_bytes()));
    let signed_info = format!(
        r##"<ds:SignedInfo xmlns:ds="{}"><ds:CanonicalizationMethod Algorithm="{c}"/><ds:SignatureMethod Algorithm="{}"/><ds:Reference URI="#{id}"><ds:Transforms><ds:Transform Algorithm="{}"/><ds:Transform Algorithm="{c}"/></ds:Transforms><ds:DigestMethod Algorithm="{}"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##,
        xml::DSIG_NS,
        xml::RSA_SHA256,
        xml::ENVELOPED,
        xml::SHA256,
        c = xml::EXC_C14N,
    );
    let canonical = xml::exc_c14n(&xml::parse(&signed_info).unwrap(), None, &[]);
    let sig = SigningKey::<Sha256>::new(key.clone()).sign(canonical.as_bytes());
    let signature = format!(
        r#"<ds:Signature xmlns:ds="{}">{}<ds:SignatureValue>{}</ds:SignatureValue></ds:Signature>"#,
        xml::DSIG_NS,
        signed_info.replacen(&format!(r#" xmlns:ds="{}""#, xml::DSIG_NS), "", 1),
        STANDARD.encode(sig.to_bytes())
    );
    let start = doc.find(&format!(r#"ID="{id}""#)).unwrap();
    let end = doc[start..].find("</saml:Issuer>").unwrap() + start + "</saml:Issuer>".len();
    format!("{}{}{}", &doc[..end], signature, &doc[end..])
}

#[tokio::test]
async fn saml_sign_in() {
    use bytewharf::sso::saml::format_time;
    use rsa::pkcs8::{EncodePublicKey, LineEnding};

    let env = start().await;
    let root = env.signup("root").await;
    let key = rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap();
    let pem = key
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let p = env.ok(&root, "POST", "/api/v1/admin/sso-providers", Some(json!({
        "slug": "okta-ish", "name": "Corporate SAML", "kind": "saml",
        "config": {"idpSsoUrl": "https://idp.example/sso", "idpEntityId": "https://idp.example",
                   "idpCertificate": pem, "groupsAttribute": "groups"}
    }))).await;
    let acs = p["acsUrl"].as_str().unwrap().to_string();
    let entity = p["spEntityId"].as_str().unwrap().to_string();
    let metadata = browser()
        .get(&entity)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metadata.contains(&acs));

    let c = browser();
    let page = c
        .get(format!(
            "{}/api/v1/sso/okta-ish/start?next=/settings",
            env.url
        ))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(page.contains(r#"action="https://idp.example/sso""#));
    let field = |name: &str| {
        let i = page.find(&format!(r#"name="{name}" value=""#)).unwrap() + name.len() + 15;
        page[i..i + page[i..].find('"').unwrap()].to_string()
    };
    let request = String::from_utf8(STANDARD.decode(field("SAMLRequest")).unwrap()).unwrap();
    let request_id = field("RelayState");
    assert!(request.contains(&format!(r#"ID="{request_id}""#)));

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let (at, later) = (format_time(now), format_time(now + 300));
    let response = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r" Version="2.0" IssueInstant="{at}" Destination="{acs}" InResponseTo="{request_id}"><saml:Issuer>https://idp.example</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="_a" Version="2.0" IssueInstant="{at}"><saml:Issuer>https://idp.example</saml:Issuer><saml:Subject><saml:NameID>sam@corp.example</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="{acs}" InResponseTo="{request_id}" NotOnOrAfter="{later}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotOnOrAfter="{later}"><saml:AudienceRestriction><saml:Audience>{entity}</saml:Audience></saml:AudienceRestriction></saml:Conditions></saml:Assertion></samlp:Response>"#
    );
    let post = |doc: String| {
        let acs = acs.clone();
        let relay = request_id.clone();
        async move {
            // As the identity provider's page posts it: a form, from another site, no cookie.
            browser()
                .post(&acs)
                .form(&[
                    ("SAMLResponse", STANDARD.encode(doc)),
                    ("RelayState", relay),
                ])
                .send()
                .await
                .unwrap()
        }
    };
    // Unsigned: refused (and the pending sign-in is used up).
    let res = post(response.clone()).await;
    assert!(location(&res).contains("ssoError="));

    // A fresh sign-in, signed this time.
    let page = c
        .get(format!(
            "{}/api/v1/sso/okta-ish/start?next=/settings",
            env.url
        ))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let marker = r#"name="RelayState" value=""#;
    let i = page.find(marker).unwrap() + marker.len();
    let fresh = page[i..i + page[i..].find('"').unwrap()].to_string();
    let signed = saml_sign(&response.replace(&request_id, &fresh), "_a", &key);
    let res = browser()
        .post(&acs)
        .form(&[
            ("SAMLResponse", STANDARD.encode(&signed)),
            ("RelayState", fresh),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&res), "/settings");
    let cookie = res
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let me: Value = Client::new()
        .get(format!("{}/api/v1/user", env.url))
        .header("Cookie", cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me["username"], "sam");
    assert_eq!(me["email"], "sam@corp.example");

    // Posting the same response again does not sign in twice.
    let res = browser()
        .post(&acs)
        .form(&[("SAMLResponse", STANDARD.encode(&signed))])
        .send()
        .await
        .unwrap();
    assert!(location(&res).contains("ssoError="));
}

// ---------------------------------------------------------------------------------------------
// LDAP against a stand-in directory

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 128 {
        out.push(n as u8);
    } else {
        let bytes = (n as u32).to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (4 - skip) as u8);
        out.extend(&bytes[skip..]);
    }
    out.extend(content);
    out
}

/// Splits BER content into (tag, value) pairs, stopping at an incomplete one.
fn items(mut data: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while data.len() >= 2 {
        let tag = data[0];
        let (len, head) = if data[1] & 0x80 == 0 {
            (data[1] as usize, 2)
        } else {
            let k = (data[1] & 0x7f) as usize;
            if data.len() < 2 + k {
                break;
            }
            (
                data[2..2 + k]
                    .iter()
                    .fold(0usize, |a, b| a << 8 | *b as usize),
                2 + k,
            )
        };
        if data.len() < head + len {
            break;
        }
        out.push((tag, data[head..head + len].to_vec()));
        data = &data[head + len..];
    }
    out
}

fn ldap_result(op: u8, code: u8) -> Vec<u8> {
    tlv(
        op,
        &[tlv(0x0a, &[code]), tlv(0x04, b""), tlv(0x04, b"")].concat(),
    )
}

fn entry(dn: &str, attrs: &[(&str, &str)]) -> Vec<u8> {
    let attrs: Vec<u8> = attrs
        .iter()
        .flat_map(|(k, v)| {
            tlv(
                0x30,
                &[tlv(0x04, k.as_bytes()), tlv(0x31, &tlv(0x04, v.as_bytes()))].concat(),
            )
        })
        .collect();
    tlv(
        0x64,
        &[tlv(0x04, dn.as_bytes()), tlv(0x30, &attrs)].concat(),
    )
}

const LEE_DN: &str = "uid=lee,ou=people,dc=corp";

async fn fake_ldap() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend(&chunk[..n]);
                    while let Some((0x30, msg)) = items(&buf).first().cloned() {
                        let consumed = tlv(0x30, &msg).len();
                        buf.drain(..consumed);
                        let parts = items(&msg);
                        let id = tlv(0x02, &parts[0].1);
                        let (op, body) = (parts[1].0, items(&parts[1].1));
                        let reply = |payload: Vec<u8>| tlv(0x30, &[id.clone(), payload].concat());
                        let mut out = Vec::new();
                        match op {
                            0x60 => {
                                let dn = String::from_utf8_lossy(&body[1].1).to_string();
                                let pw = String::from_utf8_lossy(&body[2].1).to_string();
                                let ok = matches!(
                                    (dn.as_str(), pw.as_str()),
                                    ("cn=svc,dc=corp", "svc secret") | (LEE_DN, "ldap password!")
                                );
                                out.extend(reply(ldap_result(0x61, if ok { 0 } else { 49 })));
                            }
                            0x63 => {
                                let base = String::from_utf8_lossy(&body[0].1).to_string();
                                let filter = items(&tlv(body[6].0, &body[6].1));
                                let eq = items(&filter[0].1);
                                let (attr, value) = (
                                    String::from_utf8_lossy(&eq[0].1).to_string(),
                                    String::from_utf8_lossy(&eq[1].1).to_string(),
                                );
                                if base == "ou=people,dc=corp" && attr == "uid" && value == "lee" {
                                    out.extend(reply(entry(
                                        LEE_DN,
                                        &[
                                            ("uid", "lee"),
                                            ("mail", "lee@corp.example"),
                                            ("entryUUID", "uuid-lee"),
                                        ],
                                    )));
                                }
                                if base == "ou=groups,dc=corp"
                                    && attr == "member"
                                    && value == LEE_DN
                                {
                                    out.extend(reply(entry(
                                        "cn=platform,ou=groups,dc=corp",
                                        &[("cn", "platform")],
                                    )));
                                }
                                out.extend(reply(ldap_result(0x65, 0)));
                            }
                            0x42 => return,
                            _ => out.extend(reply(ldap_result(0x65, 53))),
                        }
                        if sock.write_all(&out).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn ldap_sign_in() {
    let env = start().await;
    let root = env.signup("root").await;
    let port = fake_ldap().await;
    env.ok(&root, "POST", "/api/v1/admin/sso-providers", Some(json!({
        "slug": "directory", "name": "Corporate directory", "kind": "ldap", "secret": "svc secret",
        "config": {"url": format!("ldap://127.0.0.1:{port}"), "bindDn": "cn=svc,dc=corp",
                   "userBase": "ou=people,dc=corp", "groupBase": "ou=groups,dc=corp",
                   "syncGroups": true, "createGroups": true}
    }))).await;
    // LDAP providers are not listed as buttons: they use the password form.
    let public = env
        .ok(&browser(), "GET", "/api/v1/sso/providers", None)
        .await;
    assert_eq!(public["providers"], json!([]));

    assert_eq!(
        env.status(
            &browser(),
            "POST",
            "/api/v1/auth/login",
            Some(json!({"login": "lee", "password": "wrong"}))
        )
        .await,
        StatusCode::UNAUTHORIZED
    );
    let c = browser();
    let me = env
        .ok(
            &c,
            "POST",
            "/api/v1/auth/login",
            Some(json!({"login": "lee", "password": "ldap password!"})),
        )
        .await;
    assert_eq!(me["username"], "lee");
    assert_eq!(me["email"], "lee@corp.example");
    assert_eq!(me["source"], "directory");
    let access = env.ok(&c, "GET", "/api/v1/user/access", None).await;
    assert_eq!(access["groups"][0]["name"], "platform");
    assert_eq!(access["groups"][0]["provider"], "directory");

    // Signing in again reuses the account, and its group can be given roles.
    env.ok(
        &root,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "ops"})),
    )
    .await;
    env.ok(
        &root,
        "POST",
        "/api/v1/projects/ops/access",
        Some(json!({"group": "platform", "role": "writer"})),
    )
    .await;
    let c = browser();
    let again = env
        .ok(
            &c,
            "POST",
            "/api/v1/auth/login",
            Some(json!({"login": "lee", "password": "ldap password!"})),
        )
        .await;
    assert_eq!(again["id"], me["id"]);
    assert_eq!(
        env.ok(&c, "GET", "/api/v1/projects/ops", None).await["role"],
        "writer"
    );
}

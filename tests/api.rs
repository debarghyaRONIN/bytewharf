//! End-to-end tests: a real server on a random port, driven over HTTP and with the git CLI.

use std::path::Path;
use std::process::Command;

use bytewharf::config::Config;
use bytewharf::server::{AppState, router};
use bytewharf::store::Store;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

struct Env {
    url: String,
    _dir: tempfile::TempDir,
}

async fn start(open_signup: bool) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let config = Config::for_tests(dir.path(), &url, open_signup);
    let store = Store::open(&config.database_path()).unwrap();
    let app = router(AppState::new(config, store));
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
        let body = res.json().await.unwrap_or(Value::Null);
        (status, body)
    }

    async fn signup(&self, name: &str) -> Client {
        let c = browser();
        let (status, body) = self
            .call(
                &c,
                "POST",
                "/api/v1/auth/signup",
                Some(json!({"username": name, "email": format!("{name}@example.com"), "password": "long enough password"})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "signup {name}: {body}");
        c
    }
}

#[tokio::test]
async fn signup_closes_after_first_user() {
    let env = start(false).await;
    let admin = env.signup("root").await;
    let (status, me) = env.call(&admin, "GET", "/api/v1/user", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["isAdmin"], true);

    let (status, _) = env
        .call(
            &browser(),
            "POST",
            "/api/v1/auth/signup",
            Some(json!({"username": "eve", "email": "eve@example.com", "password": "long enough password"})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn auth_rules() {
    let env = start(true).await;
    env.signup("root").await;
    let anon = browser();
    let plain = Client::new();

    assert_eq!(
        env.call(&anon, "GET", "/api/v1/user", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let wrong = json!({"login": "root", "password": "wrong password!"});
    assert_eq!(
        env.call(&anon, "POST", "/api/v1/auth/login", Some(wrong))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    // A forged cookie is rejected on API routes, never downgraded to anonymous access...
    let res = plain
        .get(format!("{}/api/v1/projects", env.url))
        .header("Cookie", "bytewharf_session=forged")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // ...but still lets the browser reach the login endpoint and the UI.
    let res = plain
        .post(format!("{}/api/v1/auth/login", env.url))
        .header("Cookie", "bytewharf_session=forged")
        .json(&json!({"login": "root", "password": "long enough password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = plain
        .get(format!("{}/some/page", env.url))
        .header("Cookie", "bytewharf_session=forged")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // Form posts (cross-site request forgery) are refused.
    let res = plain
        .post(format!("{}/api/v1/auth/login", env.url))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body("login=root&password=x")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Unknown API routes are JSON 404s, not the web app.
    assert_eq!(
        env.call(&anon, "GET", "/api/v1/nope", None).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn project_permissions() {
    let env = start(true).await;
    env.signup("root").await;
    let alice = env.signup("alice").await;
    let bob = env.signup("bob").await;
    let anon = browser();

    let check =
        |what: &'static str, got: StatusCode, want: StatusCode| assert_eq!(got, want, "{what}");

    let (s, _) = env
        .call(
            &alice,
            "POST",
            "/api/v1/projects",
            Some(json!({"slug": "secret"})),
        )
        .await;
    check("alice creates project", s, StatusCode::CREATED);
    let (s, _) = env
        .call(
            &alice,
            "POST",
            "/api/v1/projects/secret/repos",
            Some(json!({"slug": "app"})),
        )
        .await;
    check("alice creates repo", s, StatusCode::CREATED);

    // Outsiders get 404, not 403, so private names do not leak.
    check(
        "bob reads private",
        env.call(&bob, "GET", "/api/v1/projects/secret", None)
            .await
            .0,
        StatusCode::NOT_FOUND,
    );
    check(
        "anon lists repos",
        env.call(&anon, "GET", "/api/v1/projects/secret/repos", None)
            .await
            .0,
        StatusCode::NOT_FOUND,
    );

    let (s, _) = env
        .call(
            &alice,
            "PUT",
            "/api/v1/projects/secret/members/bob",
            Some(json!({"role": "reader"})),
        )
        .await;
    check("add bob as reader", s, StatusCode::OK);
    check(
        "reader reads repo",
        env.call(&bob, "GET", "/api/v1/projects/secret/repos/app", None)
            .await
            .0,
        StatusCode::OK,
    );
    let (s, _) = env
        .call(
            &bob,
            "POST",
            "/api/v1/projects/secret/repos",
            Some(json!({"slug": "x"})),
        )
        .await;
    check("reader creates repo", s, StatusCode::FORBIDDEN);
    let (s, _) = env
        .call(
            &bob,
            "PUT",
            "/api/v1/projects/secret/members/bob",
            Some(json!({"role": "admin"})),
        )
        .await;
    check("reader promotes self", s, StatusCode::FORBIDDEN);
    let (s, _) = env
        .call(
            &alice,
            "PUT",
            "/api/v1/projects/secret/members/alice",
            Some(json!({"role": "reader"})),
        )
        .await;
    check("last admin demotes self", s, StatusCode::CONFLICT);
    check(
        "last admin leaves",
        env.call(
            &alice,
            "DELETE",
            "/api/v1/projects/secret/members/alice",
            None,
        )
        .await
        .0,
        StatusCode::CONFLICT,
    );

    let (s, _) = env
        .call(
            &alice,
            "POST",
            "/api/v1/projects",
            Some(json!({"slug": "Bad Slug!"})),
        )
        .await;
    check("invalid slug", s, StatusCode::BAD_REQUEST);
    let (s, _) = env
        .call(
            &alice,
            "POST",
            "/api/v1/projects",
            Some(json!({"slug": "secret"})),
        )
        .await;
    check("duplicate slug", s, StatusCode::CONFLICT);
    let (s, _) = env
        .call(
            &alice,
            "POST",
            "/api/v1/projects",
            Some(json!({"slug": "x", "sneaky": true})),
        )
        .await;
    check("unknown field", s, StatusCode::BAD_REQUEST);
}

fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    // Never consult the developer's real credential helper: it may open a login prompt and
    // would store test tokens.
    let out = Command::new("git")
        .args(["-c", "credential.helper=", "-c", "core.askPass="])
        .args(args)
        .stdin(std::process::Stdio::null())
        .env_remove("GIT_ASKPASS")
        .env_remove("SSH_ASKPASS")
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GCM_INTERACTIVE", "never")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(text)
    } else {
        Err(text)
    }
}

/// Runs a blocking git command off the async runtime, which is also serving the requests.
async fn git_async(dir: std::path::PathBuf, args: Vec<String>) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        git(&dir, &args.iter().map(String::as_str).collect::<Vec<_>>())
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn git_push_clone_and_browse() {
    let env = start(true).await;
    env.signup("root").await;
    let alice = env.signup("alice").await;
    let bob = env.signup("bob").await;

    env.call(
        &alice,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "proj"})),
    )
    .await;
    env.call(
        &alice,
        "POST",
        "/api/v1/projects/proj/repos",
        Some(json!({"slug": "app"})),
    )
    .await;
    env.call(
        &alice,
        "PUT",
        "/api/v1/projects/proj/members/bob",
        Some(json!({"role": "reader"})),
    )
    .await;
    let alice_token = env
        .call(
            &alice,
            "POST",
            "/api/v1/user/tokens",
            Some(json!({"name": "cli"})),
        )
        .await
        .1["token"]
        .as_str()
        .unwrap()
        .to_string();
    let bob_token = env
        .call(
            &bob,
            "POST",
            "/api/v1/user/tokens",
            Some(json!({"name": "cli"})),
        )
        .await
        .1["token"]
        .as_str()
        .unwrap()
        .to_string();

    let host = env.url.trim_start_matches("http://");
    let url = |cred: Option<(&str, &str)>| match cred {
        Some((u, p)) => format!("http://{u}:{p}@{host}/git/proj/app.git"),
        None => format!("http://{host}/git/proj/app.git"),
    };

    let work = tempfile::tempdir().unwrap();
    std::fs::create_dir(work.path().join("src")).unwrap();
    std::fs::write(work.path().join("README.md"), "# Hello\n").unwrap();
    std::fs::write(work.path().join("src/main.rs"), "fn main() {}\n").unwrap();
    git(work.path(), &["init", "-q", "-b", "main"]).unwrap();
    git(work.path(), &["add", "."]).unwrap();
    git(work.path(), &["commit", "-q", "-m", "first commit"]).unwrap();
    let wp = work.path().to_path_buf();
    let push = |remote: String| {
        git_async(
            wp.clone(),
            vec!["push".into(), "-q".into(), remote, "main".into()],
        )
    };

    assert!(push(url(None)).await.is_err(), "anonymous push must fail");
    assert!(
        push(url(Some(("bob", &bob_token)))).await.is_err(),
        "reader push must fail"
    );
    push(url(Some(("alice", &alice_token))))
        .await
        .expect("admin push");

    let clones = tempfile::tempdir().unwrap();
    let cp = clones.path().to_path_buf();
    git_async(
        cp.clone(),
        vec![
            "clone".into(),
            "-q".into(),
            url(Some(("bob", &bob_token))),
            "c1".into(),
        ],
    )
    .await
    .expect("reader clone");
    assert_eq!(
        std::fs::read_to_string(clones.path().join("c1/README.md")).unwrap(),
        "# Hello\n"
    );
    assert!(
        git_async(
            cp,
            vec!["clone".into(), "-q".into(), url(None), "c2".into()]
        )
        .await
        .is_err(),
        "anonymous clone of a private repo must fail"
    );

    let (s, repo) = env
        .call(&bob, "GET", "/api/v1/projects/proj/repos/app", None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(repo["empty"], false);

    let (_, tree) = env
        .call(&bob, "GET", "/api/v1/projects/proj/repos/app/tree", None)
        .await;
    let names: Vec<&str> = tree
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["src", "README.md"]);

    let (_, file) = env
        .call(
            &bob,
            "GET",
            "/api/v1/projects/proj/repos/app/file?path=src/main.rs",
            None,
        )
        .await;
    assert_eq!(file["content"], "fn main() {}\n");
    let (s, _) = env
        .call(
            &bob,
            "GET",
            "/api/v1/projects/proj/repos/app/file?path=missing.txt",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (_, commits) = env
        .call(&bob, "GET", "/api/v1/projects/proj/repos/app/commits", None)
        .await;
    assert_eq!(commits[0]["title"], "first commit");
    let (_, branches) = env
        .call(
            &bob,
            "GET",
            "/api/v1/projects/proj/repos/app/branches",
            None,
        )
        .await;
    assert_eq!(branches[0]["name"], "main");
}

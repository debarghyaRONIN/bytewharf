//! End-to-end tests: a real server on a random port, driven over HTTP and with the git CLI.

use std::path::Path;
use std::process::Command;

use bytewharf::config::Config;
use bytewharf::server::{
    AppState, merge_queue_maintenance, pipeline_maintenance, router, serve_ssh, webhook_maintenance,
};
use bytewharf::store::Store;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

struct Env {
    url: String,
    /// Port of the Git-over-SSH server.
    ssh_port: u16,
    _dir: tempfile::TempDir,
}

async fn start(open_signup: bool) -> Env {
    start_with(open_signup, |_| {}).await
}

async fn start_with(open_signup: bool, configure: impl FnOnce(&mut Config)) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let ssh = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_port = ssh.local_addr().unwrap().port();
    let mut config = Config::for_tests(dir.path(), &url, open_signup);
    config.ssh_public = Some(format!("127.0.0.1:{ssh_port}"));
    configure(&mut config);
    let store = Store::open(&config.database_path()).unwrap();
    let state = AppState::new(config, store).unwrap();
    let ssh_state = state.clone();
    tokio::spawn(async move { serve_ssh(ssh_state, ssh).await.unwrap() });
    tokio::spawn(webhook_maintenance(state.clone()));
    tokio::spawn(merge_queue_maintenance(state.clone()));
    tokio::spawn(pipeline_maintenance(state.clone()));
    let app = router(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env {
        url,
        ssh_port,
        _dir: dir,
    }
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
    // The new session survives: the stale cookie is not cleared after it is set.
    let cookies: Vec<&str> = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let session = cookies
        .last()
        .and_then(|c| c.split(';').next())
        .and_then(|c| c.strip_prefix("bytewharf_session="))
        .unwrap_or_default();
    assert!(
        !session.is_empty(),
        "session cookie was cleared: {cookies:?}"
    );
    let res = plain
        .get(format!("{}/api/v1/user", env.url))
        .header("Cookie", format!("bytewharf_session={session}"))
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
    // The web app runs only its own scripts.
    let csp = res
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(csp.contains("script-src 'self'"), "{csp:?}");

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
    git_env(dir, &[], args)
}

fn git_env(dir: &Path, env: &[(&str, &str)], args: &[&str]) -> Result<String, String> {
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
        .envs(env.iter().copied())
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

/// Commits `files` on a new or existing branch in `work` and pushes it.
async fn commit_and_push(
    work: &Path,
    remote: &str,
    branch: &str,
    files: &[(&str, &str)],
    message: &str,
) {
    let w = work.to_path_buf();
    let (remote, branch, message) = (remote.to_string(), branch.to_string(), message.to_string());
    let files: Vec<(String, String)> = files
        .iter()
        .map(|(p, c)| (p.to_string(), c.to_string()))
        .collect();
    tokio::task::spawn_blocking(move || {
        git(&w, &["checkout", "-q", "-B", &branch]).unwrap();
        for (path, content) in &files {
            std::fs::write(w.join(path), content).unwrap();
        }
        git(&w, &["add", "."]).unwrap();
        git(&w, &["commit", "-q", "-m", &message]).unwrap();
        git(&w, &["push", "-q", "-f", &remote, &branch]).unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn pull_request_flow() {
    let env = start(true).await;
    env.signup("root").await;
    let alice = env.signup("alice").await; // project admin, PR author
    let bob = env.signup("bob").await; // writer, reviewer
    let carol = env.signup("carol").await; // reader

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
        Some(json!({"role": "writer"})),
    )
    .await;
    env.call(
        &alice,
        "PUT",
        "/api/v1/projects/proj/members/carol",
        Some(json!({"role": "reader"})),
    )
    .await;
    let token = env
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
    let host = env.url.trim_start_matches("http://");
    let remote = format!("http://alice:{token}@{host}/git/proj/app.git");

    let work = tempfile::tempdir().unwrap();
    let w = work.path();
    git(w, &["init", "-q", "-b", "main"]).unwrap();
    commit_and_push(
        w,
        &remote,
        "main",
        &[("README.md", "hello\n"), ("conf.txt", "a=1\n")],
        "init",
    )
    .await;
    commit_and_push(
        w,
        &remote,
        "feature",
        &[("new.txt", "brand new\n"), ("README.md", "hello\nworld\n")],
        "add feature",
    )
    .await;

    let base = "/api/v1/projects/proj/repos/app";
    let (s, cmp) = env
        .call(
            &alice,
            "GET",
            &format!("{base}/compare?base=main&head=feature"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{cmp}");
    assert_eq!(cmp["commits"].as_array().unwrap().len(), 1);
    assert_eq!(cmp["mergeCheck"]["clean"], true);
    let files: Vec<(&str, &str)> = cmp["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["path"].as_str().unwrap(), f["status"].as_str().unwrap()))
        .collect();
    assert_eq!(files, [("README.md", "modified"), ("new.txt", "added")]);
    assert!(
        cmp["files"][0]["patch"]
            .as_str()
            .unwrap()
            .contains("+world")
    );

    // Readers cannot open pull requests; writers can.
    let open = json!({"title": "Add feature", "body": "Please review", "sourceBranch": "feature", "targetBranch": "main"});
    assert_eq!(
        env.call(&carol, "POST", &format!("{base}/pulls"), Some(open.clone()))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (s, pr) = env
        .call(&alice, "POST", &format!("{base}/pulls"), Some(open.clone()))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{pr}");
    assert_eq!(pr["number"], 1);
    assert_eq!(
        env.call(&alice, "POST", &format!("{base}/pulls"), Some(open))
            .await
            .0,
        StatusCode::CONFLICT
    );
    let same = json!({"title": "x", "sourceBranch": "main", "targetBranch": "main"});
    assert_eq!(
        env.call(&alice, "POST", &format!("{base}/pulls"), Some(same))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    let pr1 = format!("{base}/pulls/1");
    // Readers may comment but not review or merge; authors may not approve their own work.
    let (s, _) = env
        .call(
            &carol,
            "POST",
            &format!("{pr1}/comments"),
            Some(json!({"body": "Looks good"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let approve = json!({"verdict": "approve"});
    assert_eq!(
        env.call(
            &carol,
            "POST",
            &format!("{pr1}/reviews"),
            Some(approve.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.call(
            &alice,
            "POST",
            &format!("{pr1}/reviews"),
            Some(approve.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let merge = json!({"method": "merge"});
    assert_eq!(
        env.call(&carol, "POST", &format!("{pr1}/merge"), Some(merge.clone()))
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    let changes = json!({"verdict": "request_changes", "body": "one thing"});
    assert_eq!(
        env.call(&bob, "POST", &format!("{pr1}/reviews"), Some(changes))
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        env.call(&bob, "POST", &format!("{pr1}/reviews"), Some(approve))
            .await
            .0,
        StatusCode::CREATED
    );
    let (_, view) = env.call(&carol, "GET", &pr1, None).await;
    assert_eq!(view["approvedBy"], json!(["bob"]), "latest review wins");
    assert_eq!(view["changesRequestedBy"], json!([]));
    assert_eq!(view["permissions"]["canMerge"], false);
    assert_eq!(view["permissions"]["canComment"], true);

    let (s, merged) = env
        .call(&bob, "POST", &format!("{pr1}/merge"), Some(merge.clone()))
        .await;
    assert_eq!(s, StatusCode::OK, "{merged}");
    assert_eq!(merged["state"], "merged");
    assert_eq!(merged["mergedBy"], "bob");
    assert_eq!(
        env.call(&bob, "POST", &format!("{pr1}/merge"), Some(merge))
            .await
            .0,
        StatusCode::CONFLICT
    );

    // main now has a merge commit with the feature's changes.
    let (_, commits) = env
        .call(&carol, "GET", &format!("{base}/commits"), None)
        .await;
    assert_eq!(commits[0]["title"], "Merge pull request #1 from feature");
    assert_eq!(commits[0]["authorName"], "bob");
    let (_, file) = env
        .call(&carol, "GET", &format!("{base}/file?path=new.txt"), None)
        .await;
    assert_eq!(file["content"], "brand new\n");
    // The merged pull request still shows what it changed.
    let (_, diff) = env.call(&carol, "GET", &format!("{pr1}/diff"), None).await;
    assert_eq!(diff["files"].as_array().unwrap().len(), 2);
    let (_, events) = env
        .call(&carol, "GET", &format!("{pr1}/events"), None)
        .await;
    let kinds: Vec<&str> = events
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["comment", "request_changes", "approve", "merged"]);

    // Conflicting branches are detected and refuse to merge.
    git(w, &["checkout", "-q", "main"]).unwrap();
    git(w, &["pull", "-q", &remote, "main"]).unwrap();
    commit_and_push(w, &remote, "left", &[("conf.txt", "a=left\n")], "left").await;
    git(w, &["checkout", "-q", "main"]).unwrap();
    commit_and_push(w, &remote, "main", &[("conf.txt", "a=main\n")], "main edit").await;
    let (_, cmp) = env
        .call(
            &alice,
            "GET",
            &format!("{base}/compare?base=main&head=left"),
            None,
        )
        .await;
    assert_eq!(cmp["mergeCheck"]["clean"], false);
    assert_eq!(cmp["mergeCheck"]["conflicts"], json!(["conf.txt"]));
    let open = json!({"title": "Left", "sourceBranch": "left", "targetBranch": "main"});
    assert_eq!(
        env.call(&alice, "POST", &format!("{base}/pulls"), Some(open))
            .await
            .0,
        StatusCode::CREATED
    );
    let (s, body) = env
        .call(
            &alice,
            "POST",
            &format!("{base}/pulls/2/merge"),
            Some(json!({"method": "merge"})),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");

    // Closing and reopening, by the author.
    assert_eq!(
        env.call(&alice, "POST", &format!("{base}/pulls/2/close"), None)
            .await
            .1["state"],
        "closed"
    );
    assert_eq!(
        env.call(&alice, "POST", &format!("{base}/pulls/2/reopen"), None)
            .await
            .1["state"],
        "open"
    );
    let (_, list) = env
        .call(&carol, "GET", &format!("{base}/pulls?state=all"), None)
        .await;
    assert_eq!(list.as_array().unwrap().len(), 2);

    // Squash: one new commit on main, with only main as its parent.
    git(w, &["checkout", "-q", "main"]).unwrap();
    commit_and_push(w, &remote, "squashme", &[("s1.txt", "1\n")], "s1").await;
    commit_and_push(w, &remote, "squashme", &[("s2.txt", "2\n")], "s2").await;
    let open = json!({"title": "Squash me", "sourceBranch": "squashme", "targetBranch": "main"});
    env.call(&alice, "POST", &format!("{base}/pulls"), Some(open))
        .await;
    let (s, body) = env
        .call(
            &alice,
            "POST",
            &format!("{base}/pulls/3/merge"),
            Some(json!({"method": "squash"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (_, commits) = env
        .call(&carol, "GET", &format!("{base}/commits"), None)
        .await;
    assert_eq!(commits[0]["title"], "Squash me (#3)");
    assert_eq!(commits[1]["title"], "main edit");

    // Fast-forward: main simply moves to the branch head.
    git(w, &["checkout", "-q", "main"]).unwrap();
    git(w, &["pull", "-q", &remote, "main"]).unwrap();
    commit_and_push(w, &remote, "ff", &[("ff.txt", "ff\n")], "ff commit").await;
    let open = json!({"title": "FF", "sourceBranch": "ff", "targetBranch": "main"});
    env.call(&alice, "POST", &format!("{base}/pulls"), Some(open))
        .await;
    let (s, body) = env
        .call(
            &alice,
            "POST",
            &format!("{base}/pulls/4/merge"),
            Some(json!({"method": "fast-forward"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (_, commits) = env
        .call(&carol, "GET", &format!("{base}/commits"), None)
        .await;
    assert_eq!(commits[0]["title"], "ff commit");
}

/// Polls `path` until `done` accepts the body, for work the server finishes in the background.
async fn wait_for(env: &Env, c: &Client, path: &str, done: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..100 {
        let (_, body) = env.call(c, "GET", path, None).await;
        if done(&body) {
            return body;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("timed out waiting on {path}");
}

/// A request from a runner, authenticated with a runner or job token.
async fn runner_call(
    env: &Env,
    token: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Client::new()
        .post(format!("{}/api/v1/runner{path}", env.url))
        .bearer_auth(token)
        .header("X-Bytewharf-Request", "1");
    if let Some(b) = body {
        req = req.json(&b);
    }
    let res = req.send().await.unwrap();
    let status = res.status();
    (status, res.json().await.unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread")]
async fn pipeline_flow() {
    let env = start(true).await;
    let root = env.signup("root").await;
    let alice = env.signup("alice").await;
    let carol = env.signup("carol").await;

    // Only site admins manage runners; the token is shown once.
    assert_eq!(
        env.call(
            &alice,
            "POST",
            "/api/v1/admin/runners",
            Some(json!({"name": "r1"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (s, created) = env
        .call(
            &root,
            "POST",
            "/api/v1/admin/runners",
            Some(json!({"name": "r1"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{created}");
    let runner_token = created["token"].as_str().unwrap().to_string();
    assert!(runner_token.starts_with("bwr_"));
    assert_eq!(
        runner_call(&env, "bwr_forged", "/claim", None).await.0,
        StatusCode::UNAUTHORIZED
    );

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
        "/api/v1/projects/proj/members/carol",
        Some(json!({"role": "reader"})),
    )
    .await;

    // Secrets: admins set them; values are never returned; readers cannot see them.
    let (s, _) = env
        .call(
            &alice,
            "PUT",
            "/api/v1/projects/proj/secrets/DEPLOY_KEY",
            Some(json!({"value": "s3cr3t-value"})),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, list) = env
        .call(&alice, "GET", "/api/v1/projects/proj/secrets", None)
        .await;
    assert_eq!(list[0]["name"], "DEPLOY_KEY");
    assert!(!list.to_string().contains("s3cr3t"));
    assert_ne!(
        env.call(&carol, "GET", "/api/v1/projects/proj/secrets", None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        env.call(
            &alice,
            "PUT",
            "/api/v1/projects/proj/secrets/1BAD",
            Some(json!({"value": "x"}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    let token = env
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
    let host = env.url.trim_start_matches("http://");
    let remote = format!("http://alice:{token}@{host}/git/proj/app.git");
    let work = tempfile::tempdir().unwrap();
    let w = work.path();
    git(w, &["init", "-q", "-b", "main"]).unwrap();
    std::fs::create_dir(w.join(".bytewharf")).unwrap();
    let pipeline = "image: alpine:3\nbranches: [main]\nsteps:\n  - name: build\n    run: echo building\n  - name: deploy\n    run: echo $DEPLOY_KEY\n    secrets: [DEPLOY_KEY]\n";
    commit_and_push(
        w,
        &remote,
        "main",
        &[(".bytewharf/pipeline.yaml", pipeline)],
        "add pipeline",
    )
    .await;

    // A push to a covered branch queues a run.
    let base = "/api/v1/projects/proj/repos/app";
    let runs = wait_for(&env, &carol, &format!("{base}/runs"), |b| {
        b.as_array().is_some_and(|a| a.len() == 1)
    })
    .await;
    assert_eq!(
        (runs[0]["number"].as_i64(), runs[0]["event"].as_str()),
        (Some(1), Some("push"))
    );
    assert_eq!(runs[0]["status"], "queued");

    // The runner claims it and receives only the secrets the steps asked for.
    let (s, job) = runner_call(&env, &runner_token, "/claim", None).await;
    assert_eq!(s, StatusCode::OK, "{job}");
    let job_token = job["jobToken"].as_str().unwrap().to_string();
    // Besides the run's own registry password, step 0 gets no project secrets.
    let step0: Vec<&String> = job["steps"][0]["secrets"]
        .as_object()
        .unwrap()
        .keys()
        .collect();
    assert_eq!(step0, ["BYTEWHARF_REGISTRY_PASSWORD"]);
    assert_eq!(job["steps"][1]["secrets"]["DEPLOY_KEY"], "s3cr3t-value");
    assert_eq!(job["steps"][0]["env"]["BYTEWHARF_REPO"], "proj/app");

    let source = Client::new()
        .get(format!("{}/api/v1/runner/job/source", env.url))
        .bearer_auth(&job_token)
        .send()
        .await
        .unwrap();
    assert_eq!(source.status(), StatusCode::OK);
    let tar = source.bytes().await.unwrap();
    assert!(
        tar.windows(13).any(|w| w == b"pipeline.yaml"),
        "archive holds the files"
    );
    // A runner token is not a job token.
    assert_eq!(
        runner_call(&env, &runner_token, "/job/heartbeat", None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    assert_eq!(
        runner_call(&env, &job_token, "/job/steps/0/start", None)
            .await
            .0,
        StatusCode::OK
    );
    let res = Client::new()
        .post(format!("{}/api/v1/runner/job/steps/0/log", env.url))
        .bearer_auth(&job_token)
        .header("X-Bytewharf-Request", "1")
        .body("building\n")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let (s, _) = runner_call(
        &env,
        &job_token,
        "/job/steps/0/finish",
        Some(json!({"status": "success", "exitCode": 0})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    runner_call(&env, &job_token, "/job/steps/1/start", None).await;
    runner_call(
        &env,
        &job_token,
        "/job/steps/1/finish",
        Some(json!({"status": "failure", "exitCode": 3})),
    )
    .await;
    // The server trusts the step reports over a claimed overall success.
    let (s, _) = runner_call(
        &env,
        &job_token,
        "/job/finish",
        Some(json!({"status": "success"})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        runner_call(&env, &job_token, "/job/heartbeat", None)
            .await
            .0,
        StatusCode::UNAUTHORIZED,
        "job token retired"
    );

    let (_, run) = env
        .call(&carol, "GET", &format!("{base}/runs/1"), None)
        .await;
    assert_eq!(run["status"], "failure");
    assert_eq!(run["runner"], "r1");
    assert_eq!(
        (
            run["steps"][0]["status"].as_str(),
            run["steps"][1]["exitCode"].as_i64()
        ),
        (Some("success"), Some(3))
    );
    let (_, log) = env
        .call(
            &carol,
            "GET",
            &format!("{base}/runs/1/steps/0/log?offset=0"),
            None,
        )
        .await;
    assert_eq!(
        (log["content"].as_str(), log["complete"].as_bool()),
        (Some("building\n"), Some(true))
    );
    let (_, log) = env
        .call(
            &carol,
            "GET",
            &format!("{base}/runs/1/steps/0/log?offset=4"),
            None,
        )
        .await;
    assert_eq!(
        (log["content"].as_str(), log["nextOffset"].as_i64()),
        (Some("ding\n"), Some(9))
    );

    // A branch outside the filter does not run on push, but does once a pull request is open.
    commit_and_push(w, &remote, "feature", &[("a.txt", "a")], "feature work").await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(
        env.call(&carol, "GET", &format!("{base}/runs"), None)
            .await
            .1
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let (s, pr) = env
        .call(
            &alice,
            "POST",
            &format!("{base}/pulls"),
            Some(json!({"title": "Feature", "sourceBranch": "feature", "targetBranch": "main"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{pr}");
    let (_, run) = env
        .call(&carol, "GET", &format!("{base}/runs/2"), None)
        .await;
    assert_eq!(
        (run["event"].as_str(), run["prNumber"].as_i64()),
        (Some("pull_request"), Some(1))
    );
    let (_, view) = env
        .call(&carol, "GET", &format!("{base}/pulls/1"), None)
        .await;
    assert_eq!(view["check"]["number"], 2, "the PR shows its check");

    // Cancelling a running run tells the runner to stop.
    let (_, job) = runner_call(&env, &runner_token, "/claim", None).await;
    let job_token = job["jobToken"].as_str().unwrap().to_string();
    assert_eq!(
        env.call(&carol, "POST", &format!("{base}/runs/2/cancel"), None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.call(&alice, "POST", &format!("{base}/runs/2/cancel"), None)
            .await
            .0,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        runner_call(&env, &job_token, "/job/heartbeat", None)
            .await
            .1["cancel"],
        true
    );
    runner_call(
        &env,
        &job_token,
        "/job/finish",
        Some(json!({"status": "cancelled"})),
    )
    .await;
    let (_, run) = env
        .call(&carol, "GET", &format!("{base}/runs/2"), None)
        .await;
    assert_eq!(run["status"], "cancelled");
    assert_eq!(run["steps"][0]["status"], "cancelled");

    // A waiting runner is woken as soon as a run is queued.
    let waiting = {
        let (url, t) = (env.url.clone(), runner_token.clone());
        tokio::spawn(async move {
            let res = Client::new()
                .post(format!("{url}/api/v1/runner/claim"))
                .bearer_auth(t)
                .header("X-Bytewharf-Request", "1")
                .send()
                .await
                .unwrap();
            (
                res.status(),
                res.json::<Value>().await.unwrap_or(Value::Null),
            )
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let started = std::time::Instant::now();
    let (s, run) = env
        .call(
            &alice,
            "POST",
            &format!("{base}/runs"),
            Some(json!({"branch": "main"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{run}");
    assert_eq!(
        (run["number"].as_i64(), run["triggeredBy"].as_str()),
        (Some(3), Some("alice"))
    );
    let (s, job) = waiting.await.unwrap();
    assert_eq!((s, job["runNumber"].as_i64()), (StatusCode::OK, Some(3)));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));

    // A queued run is cancelled at once; a finished one cannot be cancelled again.
    env.call(
        &alice,
        "POST",
        &format!("{base}/runs"),
        Some(json!({"branch": "main"})),
    )
    .await;
    assert_eq!(
        env.call(&alice, "POST", &format!("{base}/runs/4/cancel"), None)
            .await
            .0,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        env.call(&carol, "GET", &format!("{base}/runs/4"), None)
            .await
            .1["status"],
        "cancelled"
    );
    assert_eq!(
        env.call(&alice, "POST", &format!("{base}/runs/4/cancel"), None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        env.call(
            &alice,
            "POST",
            &format!("{base}/runs"),
            Some(json!({"branch": "nope"}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // A broken pipeline file produces a visible failed run, not silence.
    commit_and_push(
        w,
        &remote,
        "main",
        &[(".bytewharf/pipeline.yaml", "steps: [oops")],
        "break it",
    )
    .await;
    let runs = wait_for(&env, &carol, &format!("{base}/runs"), |b| {
        b.as_array().is_some_and(|a| a.len() == 5)
    })
    .await;
    assert_eq!(runs[0]["status"], "error");
    assert!(
        runs[0]["error"]
            .as_str()
            .unwrap()
            .contains("invalid pipeline file")
    );
}

fn sha256(data: &[u8]) -> String {
    use sha2::Digest;
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(data)))
}

/// A registry client using HTTP Basic, as `docker` does.
struct Registry<'a> {
    env: &'a Env,
    auth: Option<(String, String)>,
}

impl Registry<'_> {
    fn req(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let url = if path.starts_with("http") {
            path.to_string()
        } else {
            format!("{}{path}", self.env.url)
        };
        let r = Client::new().request(method, url);
        match &self.auth {
            Some((u, p)) => r.basic_auth(u, Some(p)),
            None => r,
        }
    }

    /// Pushes a blob in two chunks; returns the status of the final PUT.
    async fn push_blob(&self, name: &str, data: &[u8]) -> StatusCode {
        let res = self
            .req(reqwest::Method::POST, &format!("/v2/{name}/blobs/uploads/"))
            .send()
            .await
            .unwrap();
        if res.status() != StatusCode::ACCEPTED {
            return res.status();
        }
        let loc = res.headers()["location"].to_str().unwrap().to_string();
        let (a, b) = data.split_at(data.len() / 2);
        let res = self
            .req(reqwest::Method::PATCH, &loc)
            .header("Content-Range", format!("0-{}", a.len().saturating_sub(1)))
            .body(a.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let loc = res.headers()["location"].to_str().unwrap().to_string();
        self.req(
            reqwest::Method::PUT,
            &format!("{loc}?digest={}", sha256(data)),
        )
        .body(b.to_vec())
        .send()
        .await
        .unwrap()
        .status()
    }

    async fn put_manifest(
        &self,
        name: &str,
        reference: &str,
        manifest: &[u8],
    ) -> (StatusCode, String) {
        let res = self
            .req(
                reqwest::Method::PUT,
                &format!("/v2/{name}/manifests/{reference}"),
            )
            .header("Content-Type", "application/vnd.oci.image.manifest.v1+json")
            .body(manifest.to_vec())
            .send()
            .await
            .unwrap();
        (res.status(), res.text().await.unwrap())
    }

    async fn get(&self, path: &str) -> (StatusCode, HeaderMapLite, Vec<u8>) {
        let res = self.req(reqwest::Method::GET, path).send().await.unwrap();
        let status = res.status();
        let headers = res
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or_default().to_string()))
            .collect();
        (status, headers, res.bytes().await.unwrap().to_vec())
    }
}

type HeaderMapLite = std::collections::HashMap<String, String>;

fn image_manifest(config: &[u8], layer: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": sha256(config), "size": config.len()},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": sha256(layer), "size": layer.len()}],
    }))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn registry_push_pull() {
    let env = start(true).await;
    env.signup("root").await;
    let alice = env.signup("alice").await;
    let carol = env.signup("carol").await;
    env.signup("mallory").await;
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
        "/api/v1/projects",
        Some(json!({"slug": "pub", "isPublic": true})),
    )
    .await;
    env.call(
        &alice,
        "PUT",
        "/api/v1/projects/proj/members/carol",
        Some(json!({"role": "reader"})),
    )
    .await;
    let token = |c: &Client| {
        let c = c.clone();
        let url = env.url.clone();
        async move {
            let res = c
                .post(format!("{url}/api/v1/user/tokens"))
                .json(&json!({"name": "docker"}))
                .send()
                .await
                .unwrap();
            res.json::<Value>().await.unwrap()["token"]
                .as_str()
                .unwrap()
                .to_string()
        }
    };
    let alice_reg = Registry {
        env: &env,
        auth: Some(("alice".into(), token(&alice).await)),
    };
    let carol_reg = Registry {
        env: &env,
        auth: Some(("carol".into(), token(&carol).await)),
    };
    let mallory = Registry {
        env: &env,
        auth: Some(("mallory".into(), "long enough password".into())),
    };
    let anon = Registry {
        env: &env,
        auth: None,
    };
    let forged = Registry {
        env: &env,
        auth: Some(("alice".into(), "wrong password".into())),
    };

    // The base endpoint challenges anonymous callers and rejects bad credentials.
    let (s, h, _) = anon.get("/v2/").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(h["www-authenticate"].starts_with("Basic"));
    assert_eq!(h["docker-distribution-api-version"], "registry/2.0");
    assert_eq!(forged.get("/v2/").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(alice_reg.get("/v2/").await.0, StatusCode::OK);
    // A browser session does not count as registry credentials.
    let res = alice.get(format!("{}/v2/", env.url)).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Push: blobs, then the manifest that names them.
    let (config, layer) = (
        br#"{"architecture":"amd64","os":"linux"}"#.to_vec(),
        b"layer bytes here".to_vec(),
    );
    let manifest = image_manifest(&config, &layer);
    assert_eq!(
        alice_reg.put_manifest("proj/app", "v1", &manifest).await.0,
        StatusCode::BAD_REQUEST,
        "blobs must be pushed first"
    );
    assert_eq!(
        carol_reg.push_blob("proj/app", &layer).await,
        StatusCode::FORBIDDEN,
        "readers cannot push"
    );
    assert_eq!(
        mallory.push_blob("proj/app", &layer).await,
        StatusCode::NOT_FOUND,
        "outsiders see nothing"
    );
    assert_eq!(
        anon.push_blob("proj/app", &layer).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        alice_reg.push_blob("proj/app", &layer).await,
        StatusCode::CREATED
    );
    // A blob whose content does not match its digest is refused.
    let res = alice_reg
        .req(
            reqwest::Method::POST,
            &format!("/v2/proj/app/blobs/uploads/?digest={}", sha256(b"other")),
        )
        .body(config.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    // Single-request upload.
    let res = alice_reg
        .req(
            reqwest::Method::POST,
            &format!("/v2/proj/app/blobs/uploads/?digest={}", sha256(&config)),
        )
        .body(config.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let (s, body) = alice_reg.put_manifest("proj/app", "v1", &manifest).await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    assert_eq!(
        alice_reg
            .put_manifest("proj/app", &sha256(b"not it"), &manifest)
            .await
            .0,
        StatusCode::BAD_REQUEST,
        "digest reference must match"
    );

    // Pull.
    let (s, h, body) = carol_reg.get("/v2/proj/app/manifests/v1").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body, manifest);
    assert_eq!(h["docker-content-digest"], sha256(&manifest));
    assert_eq!(
        h["content-type"],
        "application/vnd.oci.image.manifest.v1+json"
    );
    let (s, _, body) = carol_reg
        .get(&format!("/v2/proj/app/blobs/{}", sha256(&layer)))
        .await;
    assert_eq!((s, body), (StatusCode::OK, layer.clone()));
    let res = carol_reg
        .req(
            reqwest::Method::HEAD,
            &format!("/v2/proj/app/manifests/{}", sha256(&manifest)),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        mallory.get("/v2/proj/app/manifests/v1").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        anon.get("/v2/proj/app/manifests/v1").await.0,
        StatusCode::UNAUTHORIZED
    );
    let (_, _, tags) = carol_reg.get("/v2/proj/app/tags/list").await;
    assert_eq!(
        serde_json::from_slice::<Value>(&tags).unwrap(),
        json!({"name": "proj/app", "tags": ["v1"]})
    );

    // Knowing a digest does not open another image's blobs...
    assert_eq!(
        alice_reg
            .get(&format!("/v2/proj/other/blobs/{}", sha256(&layer)))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    // ...but a mount from a readable repository links it.
    let res = alice_reg
        .req(
            reqwest::Method::POST,
            &format!(
                "/v2/pub/copy/blobs/uploads/?mount={}&from=proj/app",
                sha256(&layer)
            ),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    // Mallory cannot read proj, so the mount quietly becomes an ordinary upload.
    let mallory_pub = env
        .call(
            &alice,
            "PUT",
            "/api/v1/projects/pub/members/mallory",
            Some(json!({"role": "writer"})),
        )
        .await;
    assert_eq!(mallory_pub.0, StatusCode::OK);
    let res = mallory
        .req(
            reqwest::Method::POST,
            &format!(
                "/v2/pub/stolen/blobs/uploads/?mount={}&from=proj/app",
                sha256(&layer)
            ),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::ACCEPTED);

    // Public projects can be pulled anonymously.
    alice_reg.push_blob("pub/copy", &config).await;
    alice_reg
        .put_manifest("pub/copy", "latest", &manifest)
        .await;
    assert_eq!(
        anon.get("/v2/pub/copy/manifests/latest").await.0,
        StatusCode::OK
    );

    // The Images page API.
    let (s, images) = env
        .call(&carol, "GET", "/api/v1/projects/proj/images", None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(images["images"][0]["name"], "app");
    assert_eq!(images["registry"], env.url.trim_start_matches("http://"));
    let (_, tags) = env
        .call(
            &carol,
            "GET",
            "/api/v1/projects/proj/images/tags?name=app",
            None,
        )
        .await;
    assert_eq!(tags[0]["digest"], sha256(&manifest));
    assert_eq!(tags[0]["totalSize"], (config.len() + layer.len()) as i64);
    assert_eq!(
        env.call(
            &carol,
            "DELETE",
            "/api/v1/projects/proj/images/tags/v1?name=app",
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.call(
            &alice,
            "DELETE",
            "/api/v1/projects/proj/images/tags/v1?name=app",
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        carol_reg.get("/v2/proj/app/manifests/v1").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        carol_reg
            .get(&format!("/v2/proj/app/manifests/{}", sha256(&manifest)))
            .await
            .0,
        StatusCode::OK,
        "untagged, still there"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn pipelines_get_a_scoped_registry_token() {
    let env = start(true).await;
    let root = env.signup("root").await;
    let alice = env.signup("alice").await;
    let runner_token = env
        .call(
            &root,
            "POST",
            "/api/v1/admin/runners",
            Some(json!({"name": "r"})),
        )
        .await
        .1["token"]
        .as_str()
        .unwrap()
        .to_string();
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
        "/api/v1/projects",
        Some(json!({"slug": "elsewhere"})),
    )
    .await;
    env.call(
        &alice,
        "POST",
        "/api/v1/projects/proj/repos",
        Some(json!({"slug": "app"})),
    )
    .await;
    let token = env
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
    let host = env.url.trim_start_matches("http://");
    let work = tempfile::tempdir().unwrap();
    git(work.path(), &["init", "-q", "-b", "main"]).unwrap();
    std::fs::create_dir(work.path().join(".bytewharf")).unwrap();
    commit_and_push(
        work.path(),
        &format!("http://alice:{token}@{host}/git/proj/app.git"),
        "main",
        &[(
            ".bytewharf/pipeline.yaml",
            "image: alpine\nsteps:\n  - name: push\n    run: echo push\n",
        )],
        "pipeline",
    )
    .await;
    wait_for(&env, &alice, "/api/v1/projects/proj/repos/app/runs", |b| {
        b.as_array().is_some_and(|a| !a.is_empty())
    })
    .await;

    let (s, job) = runner_call(&env, &runner_token, "/claim", None).await;
    assert_eq!(s, StatusCode::OK);
    let step = &job["steps"][0];
    assert_eq!(
        step["env"]["BYTEWHARF_IMAGE_PREFIX"],
        format!("{host}/proj")
    );
    let password = step["secrets"]["BYTEWHARF_REGISTRY_PASSWORD"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(password.starts_with("bwi_"));
    let reg = Registry {
        env: &env,
        auth: Some(("bytewharf-ci".into(), password)),
    };
    assert_eq!(
        reg.push_blob("proj/built", b"layer").await,
        StatusCode::CREATED
    );
    assert_eq!(
        reg.push_blob("elsewhere/built", b"layer").await,
        StatusCode::NOT_FOUND,
        "only its own project"
    );

    // The token dies with the run.
    let job_token = job["jobToken"].as_str().unwrap();
    runner_call(
        &env,
        job_token,
        "/job/finish",
        Some(json!({"status": "error", "error": "test"})),
    )
    .await;
    assert_eq!(reg.get("/v2/").await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn pipelines_sign_provenance_and_upload_sboms() {
    let env = start(true).await;
    let root = env.signup("root").await;
    let alice = env.signup("alice").await;
    let runner_token = env
        .call(
            &root,
            "POST",
            "/api/v1/admin/runners",
            Some(json!({"name": "r"})),
        )
        .await
        .1["token"]
        .as_str()
        .unwrap()
        .to_string();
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
    let token = env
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
    let host = env.url.trim_start_matches("http://");
    let work = tempfile::tempdir().unwrap();
    git(work.path(), &["init", "-q", "-b", "main"]).unwrap();
    std::fs::create_dir(work.path().join(".bytewharf")).unwrap();
    commit_and_push(
        work.path(),
        &format!("http://alice:{token}@{host}/git/proj/app.git"),
        "main",
        &[(
            ".bytewharf/pipeline.yaml",
            "image: alpine\njobs:\n  build:\n    steps: [{name: build, run: make}]\n    artifacts: {paths: [dist]}\n",
        )],
        "pipeline",
    )
    .await;
    wait_for(&env, &alice, "/api/v1/projects/proj/repos/app/runs", |b| {
        b.as_array().is_some_and(|a| !a.is_empty())
    })
    .await;
    let (s, job) = runner_call(&env, &runner_token, "/claim", None).await;
    assert_eq!(s, StatusCode::OK, "{job}");
    let password = job["steps"][0]["secrets"]["BYTEWHARF_REGISTRY_PASSWORD"]
        .as_str()
        .unwrap()
        .to_string();
    let job_token = job["jobToken"].as_str().unwrap().to_string();

    // The job pushes an image...
    let reg = Registry {
        env: &env,
        auth: Some(("bytewharf-ci".into(), password.clone())),
    };
    let (config, layer) = (b"{\"os\":\"linux\"}".as_slice(), b"layer bytes".as_slice());
    reg.push_blob("proj/built", config).await;
    reg.push_blob("proj/built", layer).await;
    let manifest = image_manifest(config, layer);
    let digest = sha256(&manifest);
    assert_eq!(
        reg.put_manifest("proj/built", "1.0", &manifest).await.0,
        StatusCode::CREATED
    );

    // ...uploads its bill of materials with its own registry password...
    let bom = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {"type": "library", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"},
            {"type": "library", "name": "express", "version": "4.19.2", "purl": "pkg:npm/express@4.19.2"}
        ]
    });
    let up = Client::new()
        .put(format!(
            "{}/pkg/proj/supply-chain/sbom?kind=image&name=proj/built&version=1.0&digest={digest}",
            env.url
        ))
        .basic_auth("bytewharf-ci", Some(&password))
        .body(bom.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(up.status(), StatusCode::CREATED);
    // ...which is no good for another project.
    let other = Client::new()
        .put(format!(
            "{}/pkg/elsewhere/supply-chain/sbom?name=x",
            env.url
        ))
        .bearer_auth(&password)
        .body(bom.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(other.status(), StatusCode::NOT_FOUND);

    // ...keeps an artifact and succeeds.
    let artifact = b"compiled program".to_vec();
    let res = Client::new()
        .put(format!("{}/api/v1/runner/job/artifacts/0", env.url))
        .bearer_auth(&job_token)
        .header("X-Bytewharf-Request", "1")
        .body(artifact.clone())
        .send()
        .await
        .unwrap();
    assert!(res.status().is_success(), "{}", res.text().await.unwrap());
    runner_call(&env, &job_token, "/job/steps/0/start", None).await;
    runner_call(
        &env,
        &job_token,
        "/job/steps/0/finish",
        Some(json!({"status": "success", "exitCode": 0})),
    )
    .await;
    runner_call(
        &env,
        &job_token,
        "/job/finish",
        Some(json!({"status": "success"})),
    )
    .await;

    // Both get signed SLSA provenance naming the run and its commit.
    let artifacts = wait_for(
        &env,
        &alice,
        "/api/v1/projects/proj/repos/app/runs/1/artifacts",
        |b| b.as_array().is_some_and(|a| !a.is_empty()),
    )
    .await;
    let artifact_digest = format!("sha256:{}", artifacts[0]["sha256"].as_str().unwrap());
    let path = format!("/api/v1/projects/proj/attestations?digest={artifact_digest}");
    let atts = wait_for(&env, &alice, &path, |b| {
        b.as_array().is_some_and(|a| !a.is_empty())
    })
    .await;
    let st = &atts[0]["statement"];
    assert_eq!(st["predicateType"], "https://slsa.dev/provenance/v1");
    assert_eq!(st["subject"][0]["name"], "dist");
    let commit =
        &st["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"];
    assert_eq!(commit.as_str().unwrap().len(), 40);
    assert!(
        st["predicate"]["runDetails"]["metadata"]["invocationId"]
            .as_str()
            .unwrap()
            .ends_with("/proj/app/pipelines/1")
    );
    let path = format!("/api/v1/projects/proj/attestations?digest={digest}");
    let atts = wait_for(&env, &alice, &path, |b| {
        b.as_array().is_some_and(|a| {
            a.iter()
                .any(|x| x["predicateType"] == "https://slsa.dev/provenance/v1")
                && a.iter()
                    .any(|x| x["predicateType"] == "https://cyclonedx.org/bom")
        })
    })
    .await;
    assert!(
        atts.as_array()
            .unwrap()
            .iter()
            .all(|a| a["runId"].is_number())
    );

    // The image verifies, until an advisory makes one of its dependencies vulnerable.
    let verify = |fail_on: &'static str| {
        let env = &env;
        let alice = &alice;
        let digest = digest.clone();
        async move {
            env.call(
                alice,
                "POST",
                "/api/v1/projects/proj/supply-chain/verify",
                Some(json!({"digest": digest, "policy": {"requireSbom": true, "failOn": fail_on}})),
            )
            .await
            .1
        }
    };
    let v = verify("high").await;
    assert_eq!(v["verified"], true, "{v}");
    assert_eq!(v["provenance"], true);
    assert!(
        v["attestations"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["signatureValid"] == true)
    );
    let advisory = json!({
        "id": "GHSA-35jh-r3h4-6jhm",
        "aliases": ["CVE-2021-23337"],
        "summary": "Command injection in lodash",
        "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]
    });
    let (s, _) = env
        .call(&alice, "POST", "/api/v1/advisories", Some(advisory.clone()))
        .await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "only administrators import advisories"
    );
    let (s, imported) = env
        .call(&root, "POST", "/api/v1/advisories", Some(advisory))
        .await;
    assert_eq!(s, StatusCode::OK, "{imported}");
    wait_for(&env, &alice, "/api/v1/projects/proj/vulnerabilities", |b| {
        b.as_array().is_some_and(|a| !a.is_empty())
    })
    .await;
    let v = verify("high").await;
    assert_eq!(v["verified"], false);
    assert_eq!(v["vulnerabilities"]["high"], 1);
    assert_eq!(verify("critical").await["verified"], true);
    // Pipelines can ask too: a failed check answers 409 so a step can fail on it.
    let res = Client::new()
        .post(format!("{}/pkg/proj/supply-chain/verify", env.url))
        .basic_auth("alice", Some(&token))
        .body(json!({"digest": digest, "policy": {"failOn": "high"}}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CONFLICT);
}

// ---------------------------------------------------------------------------------------------
// Workspaces

/// A stand-in for code-server: a static file server over the home directory, so a test can see
/// what the workspace's start-up put there. Built once per Docker host.
const TEST_WORKSPACE_IMAGE: &str = "bytewharf-test-workspace:1";
const TEST_WORKSPACE_DOCKERFILE: &str = r#"FROM alpine:3
RUN apk add --no-cache git busybox-extras && adduser -D -u 1000 coder \
 && printf '#!/bin/sh\nexec busybox-extras httpd -f -p 8080 -h "$HOME"\n' > /usr/local/bin/code-server \
 && chmod +x /usr/local/bin/code-server
USER coder
"#;

fn docker(args: &[&str]) -> Result<String, String> {
    let out = Command::new("docker")
        .args(args)
        .output()
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if out.status.success() {
        Ok(text)
    } else {
        Err(format!("{text}{}", String::from_utf8_lossy(&out.stderr)))
    }
}

/// Builds the test image, or returns false when Docker is not available.
fn test_workspace_image() -> bool {
    if docker(&["version", "--format", "{{.Server.Version}}"]).is_err() {
        eprintln!("skipping: Docker is not available");
        return false;
    }
    if docker(&["image", "inspect", TEST_WORKSPACE_IMAGE]).is_ok() {
        return true;
    }
    let mut child = Command::new("docker")
        .args(["build", "-q", "-t", TEST_WORKSPACE_IMAGE, "-"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(TEST_WORKSPACE_DOCKERFILE.as_bytes())
        .unwrap();
    assert!(
        child.wait().unwrap().success(),
        "build the test workspace image"
    );
    true
}

async fn wait_for_status(env: &Env, c: &Client, id: i64, want: &str) -> Value {
    for _ in 0..240 {
        let (_, ws) = env
            .call(c, "GET", &format!("/api/v1/workspaces/{id}"), None)
            .await;
        if ws["status"] == want {
            return ws;
        }
        assert_ne!(ws["status"], "failed", "workspace failed: {ws}");
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("workspace {id} never became {want}");
}

/// A browser that reaches `<label>.localhost` on the test server.
fn workspace_browser(env: &Env, label: &str) -> (Client, String) {
    let addr: std::net::SocketAddr = env.url.trim_start_matches("http://").parse().unwrap();
    let host = format!("{label}.localhost");
    let c = Client::builder()
        .cookie_store(true)
        .resolve(&host, addr)
        .build()
        .unwrap();
    (c, format!("http://{host}:{}", addr.port()))
}

#[tokio::test(flavor = "multi_thread")]
async fn workspace_lifecycle() {
    if !test_workspace_image() {
        return;
    }
    let env = start_with(true, |c| c.workspace_image = TEST_WORKSPACE_IMAGE.into()).await;
    env.signup("root").await;
    let alice = env.signup("alice").await;
    let bob = env.signup("bob").await;
    // The UI's own pages cannot be shadowed by a project.
    let (status, _) = env
        .call(
            &alice,
            "POST",
            "/api/v1/projects",
            Some(json!({"slug": "workspaces"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for (path, body) in [
        ("/api/v1/projects", json!({"slug": "proj"})),
        ("/api/v1/projects/proj/repos", json!({"slug": "app"})),
        ("/api/v1/projects/proj/repos", json!({"slug": "other"})),
    ] {
        let (status, b) = env.call(&alice, "POST", path, Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{b}");
    }
    let token = env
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
    let host = env.url.trim_start_matches("http://").to_string();
    let work = tempfile::tempdir().unwrap();
    git(work.path(), &["init", "-q", "-b", "main"]).unwrap();
    commit_and_push(
        work.path(),
        &format!("http://alice:{token}@{host}/git/proj/app.git"),
        "feature",
        &[("README.md", "hello from the repo\n")],
        "first",
    )
    .await;

    // Only people who can read the repository get a workspace for it.
    let new = json!({"project": "proj", "repo": "app", "branch": "feature"});
    let (status, _) = env
        .call(&bob, "POST", "/api/v1/workspaces", Some(new.clone()))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = env
        .call(
            &alice,
            "POST",
            "/api/v1/workspaces",
            Some(json!({"project": "proj", "repo": "app", "branch": "nope"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let (status, ws) = env
        .call(&alice, "POST", "/api/v1/workspaces", Some(new))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{ws}");
    let id = ws["id"].as_i64().unwrap();
    let label = ws["label"].as_str().unwrap().to_string();
    let path = format!("/api/v1/workspaces/{id}");
    wait_for_status(&env, &alice, id, "running").await;
    let instance = std::fs::read_to_string(env._dir.path().join("instance-id")).unwrap();
    let container = format!("bytewharf-ws-{}-{id}", instance.trim());

    // Other users cannot see, open or stop it.
    for (method, p) in [
        ("GET", path.clone()),
        ("POST", format!("{path}/open")),
        ("POST", format!("{path}/stop")),
    ] {
        assert_eq!(
            env.call(&bob, method, &p, None).await.0,
            StatusCode::NOT_FOUND,
            "{method} {p}"
        );
    }
    let (_, list) = env.call(&alice, "GET", "/api/v1/workspaces", None).await;
    assert_eq!(list["workspaces"].as_array().unwrap().len(), 1);
    assert_eq!(
        env.call(&alice, "GET", "/api/v1/workspaces?all=true", None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    // The workspace origin needs its own sign-in, which only a ticket from the main site gives.
    let (browser, origin) = workspace_browser(&env, &label);
    let res = browser
        .get(format!("{origin}/app/README.md"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = browser
        .get(format!("{origin}/app/README.md"))
        .header("Cookie", "bytewharf_ws=forged")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    // The main site's API is not reachable through a workspace host.
    let res = browser
        .get(format!("{origin}/api/v1/user"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let (status, open) = env
        .call(&alice, "POST", &format!("{path}/open"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{open}");
    let url = open["url"].as_str().unwrap().to_string();
    assert!(
        url.starts_with(&format!("{origin}/_bytewharf/auth?ticket=bwo_")),
        "{url}"
    );

    // A ticket only works at its own workspace's origin.
    let (elsewhere, other_origin) = workspace_browser(&env, "wdeadbeef");
    let stolen = url.replace(&origin, &other_origin);
    assert_eq!(
        elsewhere.get(&stolen).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    // ...and the attempt spent it.
    assert_eq!(
        browser.get(&url).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let (_, open) = env
        .call(&alice, "POST", &format!("{path}/open"), None)
        .await;
    let url = open["url"].as_str().unwrap().to_string();
    browser.get(&url).send().await.unwrap();
    let res = browser
        .get(format!("{origin}/app/README.md"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.text().await.unwrap(), "hello from the repo\n");
    // A ticket works once.
    let (fresh, _) = workspace_browser(&env, &label);
    assert_eq!(
        fresh.get(&url).send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // The repository was cloned on the requested branch, with the server as its remote.
    let origin_url = docker(&[
        "exec", &container, "git", "-C", "app", "remote", "get-url", "origin",
    ])
    .unwrap();
    assert!(origin_url.ends_with("/git/proj/app.git"), "{origin_url}");
    let branch = docker(&[
        "exec",
        &container,
        "git",
        "-C",
        "app",
        "branch",
        "--show-current",
    ])
    .unwrap();
    assert_eq!(branch, "feature");

    // The container's Git token reaches its own repository as alice, and nothing else.
    let ws_token = docker(&["exec", &container, "printenv", "BYTEWHARF_GIT_TOKEN"]).unwrap();
    assert!(ws_token.starts_with("bwk_"), "{ws_token}");
    let scratch = tempfile::tempdir().unwrap();
    let remote =
        |repo: &str, user: &str| format!("http://{user}:{ws_token}@{host}/git/proj/{repo}.git");
    git_async(
        scratch.path().into(),
        vec!["ls-remote".into(), remote("app", "alice")],
    )
    .await
    .unwrap();
    assert!(
        git_async(
            scratch.path().into(),
            vec!["ls-remote".into(), remote("other", "alice")]
        )
        .await
        .is_err()
    );
    assert!(
        git_async(
            scratch.path().into(),
            vec!["ls-remote".into(), remote("app", "bob")]
        )
        .await
        .is_err()
    );
    let res = Client::new()
        .get(format!("{}/api/v1/user", env.url))
        .basic_auth("alice", Some(&ws_token))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = Client::new()
        .get(format!("{}/api/v1/user", env.url))
        .bearer_auth(&ws_token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Git inside the workspace pushes with that token, through the credential helper. Docker
    // Desktop routes host.docker.internal to the host's loopback; plain Linux Docker does not,
    // since the test server listens on loopback only.
    docker(&[
        "exec",
        &container,
        "sh",
        "-c",
        "cd app && echo more >> README.md && git commit -qam edit",
    ])
    .unwrap();
    match docker(&[
        "exec", &container, "git", "-C", "app", "push", "-q", "origin", "feature",
    ]) {
        Ok(_) => {
            let (_, branches) = env
                .call(
                    &alice,
                    "GET",
                    "/api/v1/projects/proj/repos/app/branches",
                    None,
                )
                .await;
            let head =
                docker(&["exec", &container, "git", "-C", "app", "rev-parse", "HEAD"]).unwrap();
            assert_eq!(branches[0]["commit"], head.as_str());
        }
        Err(e)
            if e.contains("Could not resolve")
                || e.contains("Failed to connect")
                || e.contains("Connection refused") =>
        {
            eprintln!("skipping push from the container: the host is not reachable from it ({e})");
        }
        Err(e) => panic!("push from the workspace: {e}"),
    }

    // Stopping keeps the home volume; the workspace origin says it is stopped meanwhile.
    docker(&[
        "exec",
        &container,
        "sh",
        "-c",
        "echo kept > ~/app/notes.txt",
    ])
    .unwrap();
    let (status, _) = env
        .call(&alice, "POST", &format!("{path}/stop"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    wait_for_status(&env, &alice, id, "stopped").await;
    let res = browser
        .get(format!("{origin}/app/notes.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        env.call(&alice, "POST", &format!("{path}/open"), None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        env.call(&bob, "POST", &format!("{path}/start"), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    let (status, _) = env
        .call(&alice, "POST", &format!("{path}/start"), None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        env.call(&alice, "POST", &format!("{path}/start"), None)
            .await
            .0,
        StatusCode::CONFLICT
    );
    wait_for_status(&env, &alice, id, "running").await;
    let res = browser
        .get(format!("{origin}/app/notes.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.text().await.unwrap(), "kept\n");

    // Losing access to the project closes the workspace to its owner.
    let (status, _) = env
        .call(
            &alice,
            "PUT",
            "/api/v1/projects/proj/members/bob",
            Some(json!({"role": "admin"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = env
        .call(&bob, "DELETE", "/api/v1/projects/proj/members/alice", None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let res = browser
        .get(format!("{origin}/app/notes.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert!(
        git_async(
            scratch.path().into(),
            vec!["ls-remote".into(), remote("app", "alice")]
        )
        .await
        .is_err()
    );

    // Deleting revokes the token at once and removes the container and volume.
    let (status, _) = env.call(&alice, "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        env.call(&alice, "GET", &path, None).await.0,
        StatusCode::NOT_FOUND
    );
    for _ in 0..120 {
        if docker(&["inspect", &container]).is_err()
            && docker(&["volume", "inspect", &container]).is_err()
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("container {container} was not removed");
}

// ---------------------------------------------------------------------------------------------
// Branch protection

async fn user_token(env: &Env, c: &Client) -> String {
    env.call(
        c,
        "POST",
        "/api/v1/user/tokens",
        Some(json!({"name": "git"})),
    )
    .await
    .1["token"]
        .as_str()
        .unwrap()
        .to_string()
}

fn rule(pattern: &str, overrides: Value) -> Value {
    let mut r = json!({
        "pattern": pattern,
        "requirePullRequest": false,
        "requiredApprovals": 0,
        "dismissStaleApprovals": false,
        "requirePipeline": false,
        "blockForcePush": false,
        "blockDeletion": false,
        "adminsBypass": false,
    });
    for (k, v) in overrides.as_object().unwrap() {
        r[k] = v.clone();
    }
    r
}

async fn git_in(dir: &Path, args: &[&str]) -> Result<String, String> {
    git_async(
        dir.to_path_buf(),
        args.iter().map(|s| s.to_string()).collect(),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn branch_protection_and_rebase() {
    let env = start(true).await;
    env.signup("root").await;
    let alice = env.signup("alice").await; // project admin
    let bob = env.signup("bob").await; // writer, author
    let carol = env.signup("carol").await; // writer, reviewer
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
    for who in ["bob", "carol"] {
        env.call(
            &alice,
            "PUT",
            &format!("/api/v1/projects/proj/members/{who}"),
            Some(json!({"role": "writer"})),
        )
        .await;
    }
    let host = env.url.trim_start_matches("http://").to_string();
    let alice_remote = format!(
        "http://alice:{}@{host}/git/proj/app.git",
        user_token(&env, &alice).await
    );
    let bob_remote = format!(
        "http://bob:{}@{host}/git/proj/app.git",
        user_token(&env, &bob).await
    );

    let work = tempfile::tempdir().unwrap();
    let w = work.path();
    git(w, &["init", "-q", "-b", "main"]).unwrap();
    commit_and_push(w, &alice_remote, "main", &[("a.txt", "1\n")], "init").await;

    // Rules: only admins manage them, patterns are checked, readers can see them.
    let rules = "/api/v1/projects/proj/repos/app/branch-rules";
    let main_rule = rule(
        "main",
        json!({"requirePullRequest": true, "requiredApprovals": 1, "dismissStaleApprovals": true,
               "blockForcePush": true, "blockDeletion": true}),
    );
    assert_eq!(
        env.call(&bob, "POST", rules, Some(main_rule.clone()))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        env.call(&alice, "POST", rules, Some(rule("bad pattern", json!({}))))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let (status, main_rule) = env.call(&alice, "POST", rules, Some(main_rule)).await;
    assert_eq!(status, StatusCode::CREATED, "{main_rule}");
    assert_eq!(
        env.call(&alice, "POST", rules, Some(rule("main", json!({}))))
            .await
            .0,
        StatusCode::CONFLICT
    );
    env.call(
        &alice,
        "POST",
        rules,
        Some(rule("release/*", json!({"blockDeletion": true}))),
    )
    .await;
    env.call(
        &alice,
        "POST",
        rules,
        Some(rule("stable", json!({"blockForcePush": true}))),
    )
    .await;
    let (_, list) = env.call(&carol, "GET", rules, None).await;
    assert_eq!(list.as_array().unwrap().len(), 3);

    // Pushes: no direct changes to main, no deleting release branches, no force pushes to stable.
    std::fs::write(w.join("a.txt"), "direct\n").unwrap();
    git(w, &["commit", "-qam", "direct"]).unwrap();
    let err = git_in(w, &["push", "-q", &bob_remote, "main"])
        .await
        .unwrap_err();
    assert!(
        err.contains("changes must go through a pull request"),
        "{err}"
    );
    git(w, &["reset", "-q", "--hard", "HEAD~1"]).unwrap();

    git_in(w, &["push", "-q", &bob_remote, "main:release/1"])
        .await
        .unwrap();
    let err = git_in(w, &["push", "-q", &bob_remote, ":release/1"])
        .await
        .unwrap_err();
    assert!(err.contains("cannot be deleted"), "{err}");

    commit_and_push(w, &bob_remote, "stable", &[("s.txt", "1\n")], "s1").await;
    commit_and_push(w, &bob_remote, "stable", &[("s.txt", "2\n")], "s2").await;
    git(w, &["reset", "-q", "--hard", "HEAD~1"]).unwrap();
    std::fs::write(w.join("s.txt"), "rewritten\n").unwrap();
    git(w, &["commit", "-qam", "rewrite"]).unwrap();
    let err = git_in(w, &["push", "-q", "-f", &bob_remote, "stable"])
        .await
        .unwrap_err();
    assert!(err.contains("force pushes are not allowed"), "{err}");

    // A pull request needs an approval of its latest commit.
    git(w, &["checkout", "-q", "main"]).unwrap();
    commit_and_push(
        w,
        &bob_remote,
        "feature",
        &[("b.txt", "1\n")],
        "feature one",
    )
    .await;
    let (status, pr) = env
        .call(
            &bob,
            "POST",
            "/api/v1/projects/proj/repos/app/pulls",
            Some(json!({"title": "Feature", "sourceBranch": "feature", "targetBranch": "main"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{pr}");
    let pr_path = "/api/v1/projects/proj/repos/app/pulls/1";
    let (_, view) = env.call(&bob, "GET", pr_path, None).await;
    assert_eq!(view["protection"]["requiredApprovals"], 1);
    assert_eq!(
        view["protection"]["blockers"].as_array().unwrap().len(),
        1,
        "{view}"
    );
    let (status, body) = env
        .call(
            &bob,
            "POST",
            &format!("{pr_path}/merge"),
            Some(json!({"method": "rebase"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(
        body["error"].as_str().unwrap().contains("approving review"),
        "{body}"
    );

    env.call(
        &carol,
        "POST",
        &format!("{pr_path}/reviews"),
        Some(json!({"verdict": "approve"})),
    )
    .await;
    // A new commit makes that approval stale.
    commit_and_push(
        w,
        &bob_remote,
        "feature",
        &[("b.txt", "2\n")],
        "feature two",
    )
    .await;
    let (_, view) = env.call(&bob, "GET", pr_path, None).await;
    assert_eq!(view["protection"]["approvals"], 0, "{view}");
    // Bypassing needs an admin and a rule that allows it.
    let (status, _) = env
        .call(
            &alice,
            "POST",
            &format!("{pr_path}/merge"),
            Some(json!({"method": "rebase", "bypassRules": true})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    env.call(
        &carol,
        "POST",
        &format!("{pr_path}/reviews"),
        Some(json!({"verdict": "approve"})),
    )
    .await;
    let (_, view) = env.call(&bob, "GET", pr_path, None).await;
    assert!(
        view["protection"]["blockers"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{view}"
    );

    // Main moved since the branch was cut, so rebasing really replays the commits.
    env.call(
        &alice,
        "PUT",
        &format!("{rules}/{}", main_rule["id"]),
        Some(rule(
            "main",
            json!({"requirePullRequest": true, "requiredApprovals": 1,
            "dismissStaleApprovals": true, "adminsBypass": true}),
        )),
    )
    .await;
    git(w, &["checkout", "-q", "main"]).unwrap();
    commit_and_push(
        w,
        &alice_remote,
        "main",
        &[("c.txt", "1\n")],
        "admin direct push",
    )
    .await;

    let (status, merged) = env
        .call(
            &bob,
            "POST",
            &format!("{pr_path}/merge"),
            Some(json!({"method": "rebase"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{merged}");
    git_in(w, &["fetch", "-q", &alice_remote, "main"])
        .await
        .unwrap();
    let log = git(w, &["log", "--format=%s|%an|%cn", "FETCH_HEAD"]).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(
        lines,
        vec![
            "feature two|Test|bob",
            "feature one|Test|bob",
            "admin direct push|Test|Test",
            "init|Test|Test",
        ]
    );
    assert_eq!(
        git(w, &["rev-list", "--merges", "--count", "FETCH_HEAD"])
            .unwrap()
            .trim(),
        "0"
    );
    let files = git(w, &["ls-tree", "--name-only", "FETCH_HEAD"]).unwrap();
    assert_eq!(
        files.lines().collect::<Vec<_>>(),
        vec!["a.txt", "b.txt", "c.txt"]
    );

    // Admins may delete rules; a deleted rule no longer applies.
    let (status, _) = env
        .call(
            &alice,
            "DELETE",
            &format!("{rules}/{}", main_rule["id"]),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    git(w, &["checkout", "-q", "-B", "main", "FETCH_HEAD"]).unwrap();
    commit_and_push(w, &bob_remote, "main", &[("d.txt", "1\n")], "now allowed").await;
}

// ---------------------------------------------------------------------------------------------
// Git access and sources: SSH, LFS, imports and mirrors

/// Makes an SSH key pair in `dir`; returns the private key's path and the public key line.
fn ssh_key(dir: &Path, name: &str) -> (String, String) {
    let path = dir.join(name);
    let out = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let public = std::fs::read_to_string(path.with_extension("pub")).unwrap();
    (
        path.to_string_lossy().replace('\\', "/"),
        public.trim().to_string(),
    )
}

/// GIT_SSH_COMMAND for signing in with `key`, ignoring host keys and the user's SSH config.
fn ssh_command(env: &Env, key: &str) -> String {
    format!(
        "ssh -F /dev/null -i {key} -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \
         -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes -p {}",
        env.ssh_port
    )
}

async fn git_ssh(dir: &Path, ssh: &str, args: &[&str]) -> Result<String, String> {
    let (dir, ssh) = (dir.to_path_buf(), ssh.to_string());
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        git_env(
            &dir,
            &[("GIT_SSH_COMMAND", &ssh), ("GIT_SSH_VARIANT", "ssh")],
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
        )
    })
    .await
    .unwrap()
}

/// Runs a command over SSH directly; returns its exit code and output.
async fn ssh_exec(env: &Env, key: &str, command: &str) -> (i32, String) {
    let mut cmd = Command::new("ssh");
    for arg in ssh_command(env, key).split_whitespace().skip(1) {
        cmd.arg(arg);
    }
    cmd.arg("git@127.0.0.1").arg(command);
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn ssh_git_access() {
    let env = start(true).await;
    let alice = env.signup("alice").await;
    let bob = env.signup("bob").await;
    env.call(
        &alice,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "proj"})),
    )
    .await;
    let (_, repo) = env
        .call(
            &alice,
            "POST",
            "/api/v1/projects/proj/repos",
            Some(json!({"slug": "app"})),
        )
        .await;
    let url = format!("ssh://git@127.0.0.1:{}/proj/app.git", env.ssh_port);
    assert_eq!(repo["sshCloneUrl"], url.as_str());

    // Keys: checked, named after their comment, unique, and only the owner's.
    let keys = tempfile::tempdir().unwrap();
    let (alice_key, alice_pub) = ssh_key(keys.path(), "alice-laptop");
    let (bob_key, bob_pub) = ssh_key(keys.path(), "bob");
    let (status, body) = env
        .call(
            &alice,
            "POST",
            "/api/v1/user/keys",
            Some(json!({"publicKey": "ssh-ed25519 not-a-key"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, key) = env
        .call(
            &alice,
            "POST",
            "/api/v1/user/keys",
            Some(json!({"publicKey": alice_pub})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{key}");
    assert_eq!(key["name"], "alice-laptop");
    assert!(key["fingerprint"].as_str().unwrap().starts_with("SHA256:"));
    assert!(!key["publicKey"].as_str().unwrap().contains("alice-laptop"));
    let (status, _) = env
        .call(
            &bob,
            "POST",
            "/api/v1/user/keys",
            Some(json!({"publicKey": alice_pub})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    env.call(
        &bob,
        "POST",
        "/api/v1/user/keys",
        Some(json!({"name": "work", "publicKey": bob_pub})),
    )
    .await;
    let (_, bob_keys) = env.call(&bob, "GET", "/api/v1/user/keys", None).await;
    assert_eq!(bob_keys.as_array().unwrap().len(), 1);
    assert_eq!(bob_keys[0]["name"], "work");
    let key_id = key["id"].as_i64().unwrap();
    let (status, _) = env
        .call(&bob, "DELETE", &format!("/api/v1/user/keys/{key_id}"), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Push and clone over SSH.
    let alice_ssh = ssh_command(&env, &alice_key);
    let bob_ssh = ssh_command(&env, &bob_key);
    let work = tempfile::tempdir().unwrap();
    let w = work.path();
    git(w, &["init", "-q", "-b", "main"]).unwrap();
    std::fs::write(w.join("a.txt"), "1\n").unwrap();
    git(w, &["add", "."]).unwrap();
    git(w, &["commit", "-q", "-m", "init"]).unwrap();
    git_ssh(w, &alice_ssh, &["push", "-q", &url, "main"])
        .await
        .unwrap();
    let clones = tempfile::tempdir().unwrap();
    git_ssh(clones.path(), &alice_ssh, &["clone", "-q", &url, "a"])
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(clones.path().join("a/a.txt")).unwrap(),
        "1\n"
    );
    let (_, keys_after) = env.call(&alice, "GET", "/api/v1/user/keys", None).await;
    assert!(keys_after[0]["lastUsedAt"].is_i64());

    // Bob is not a member: the repository looks missing. As a reader he can clone, not push.
    let err = git_ssh(clones.path(), &bob_ssh, &["clone", "-q", &url, "b"])
        .await
        .unwrap_err();
    assert!(err.contains("repository not found"), "{err}");
    env.call(
        &alice,
        "PUT",
        "/api/v1/projects/proj/members/bob",
        Some(json!({"role": "reader"})),
    )
    .await;
    git_ssh(clones.path(), &bob_ssh, &["clone", "-q", &url, "b"])
        .await
        .unwrap();
    let b = clones.path().join("b");
    std::fs::write(b.join("b.txt"), "b\n").unwrap();
    git(&b, &["add", "."]).unwrap();
    git(&b, &["commit", "-q", "-m", "b"]).unwrap();
    let err = git_ssh(&b, &bob_ssh, &["push", "-q", "origin", "main"])
        .await
        .unwrap_err();
    assert!(err.contains("code.write"), "{err}");

    // Branch rules apply over SSH too.
    env.call(
        &alice,
        "PUT",
        "/api/v1/projects/proj/members/bob",
        Some(json!({"role": "writer"})),
    )
    .await;
    env.call(
        &alice,
        "POST",
        "/api/v1/projects/proj/repos/app/branch-rules",
        Some(rule("main", json!({"blockDeletion": true}))),
    )
    .await;
    git_ssh(&b, &bob_ssh, &["push", "-q", "origin", "main"])
        .await
        .unwrap();
    let err = git_ssh(&b, &bob_ssh, &["push", "-q", "origin", ":main"])
        .await
        .unwrap_err();
    assert!(err.contains("main"), "{err}");
    let (_, commits) = env
        .call(
            &alice,
            "GET",
            "/api/v1/projects/proj/repos/app/commits?ref=main",
            None,
        )
        .await;
    assert_eq!(commits.as_array().map(Vec::len), Some(2), "{commits}");

    // No shell, and no other commands.
    let (code, out) = ssh_exec(&env, &alice_key, "sh -c id").await;
    assert_ne!(code, 0);
    assert!(out.contains("not supported"), "{out}");
    let (code, _) = ssh_exec(&env, &alice_key, "git-upload-pack '/proj/../etc.git'").await;
    assert_ne!(code, 0);

    // A deleted key no longer signs in.
    let (status, _) = env
        .call(
            &alice,
            "DELETE",
            &format!("/api/v1/user/keys/{key_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let err = git_ssh(clones.path(), &alice_ssh, &["clone", "-q", &url, "c"])
        .await
        .unwrap_err();
    assert!(err.to_lowercase().contains("permission denied"), "{err}");
}

fn git_lfs_available() -> bool {
    Command::new("git")
        .args(["lfs", "version"])
        .output()
        .is_ok_and(|o| o.status.success())
}

#[tokio::test(flavor = "multi_thread")]
async fn git_lfs() {
    if !git_lfs_available() {
        eprintln!("git-lfs is not installed; skipping");
        return;
    }
    let env = start(true).await;
    let alice = env.signup("alice").await;
    let bob = env.signup("bob").await;
    env.call(
        &alice,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "proj"})),
    )
    .await;
    for slug in ["app", "other"] {
        env.call(
            &alice,
            "POST",
            "/api/v1/projects/proj/repos",
            Some(json!({"slug": slug})),
        )
        .await;
    }
    env.call(
        &alice,
        "PUT",
        "/api/v1/projects/proj/members/bob",
        Some(json!({"role": "reader"})),
    )
    .await;
    let host = env.url.trim_start_matches("http://").to_string();
    let token = user_token(&env, &alice).await;
    let remote = format!("http://alice:{token}@{host}/git/proj/app.git");

    // Push a tracked file over HTTP.
    let work = tempfile::tempdir().unwrap();
    let w = work.path();
    git(w, &["init", "-q", "-b", "main"]).unwrap();
    git(w, &["lfs", "install", "--local"]).unwrap();
    git(w, &["lfs", "track", "*.bin"]).unwrap();
    let big: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
    std::fs::write(w.join("big.bin"), &big).unwrap();
    git(w, &["add", "."]).unwrap();
    git(w, &["commit", "-q", "-m", "lfs"]).unwrap();
    git_in(w, &["push", "-q", &remote, "main"]).await.unwrap();

    // The repository holds a pointer; a fresh clone gets the content back.
    let (_, file) = env
        .call(
            &alice,
            "GET",
            "/api/v1/projects/proj/repos/app/file?ref=main&path=big.bin",
            None,
        )
        .await;
    assert!(file.to_string().contains("git-lfs"), "{file}");
    let clones = tempfile::tempdir().unwrap();
    let c = clones.path();
    git_in(c, &["clone", "-q", &remote, "http"]).await.unwrap();
    let h = c.join("http");
    git(&h, &["lfs", "install", "--local"]).unwrap();
    git_in(&h, &["lfs", "pull"]).await.unwrap();
    assert_eq!(std::fs::read(h.join("big.bin")).unwrap(), big);

    // Over SSH, git-lfs-authenticate hands out the HTTP endpoint and a token.
    let keys = tempfile::tempdir().unwrap();
    let (key, public) = ssh_key(keys.path(), "alice");
    env.call(
        &alice,
        "POST",
        "/api/v1/user/keys",
        Some(json!({"publicKey": public})),
    )
    .await;
    let (code, out) = ssh_exec(&env, &key, "git-lfs-authenticate proj/app.git download").await;
    assert_eq!(code, 0, "{out}");
    let auth: Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(
        auth["href"],
        format!("{}/git/proj/app.git/info/lfs", env.url).as_str()
    );
    let ssh = ssh_command(&env, &key);
    let url = format!("ssh://git@127.0.0.1:{}/proj/app.git", env.ssh_port);
    git_ssh(c, &ssh, &["clone", "-q", &url, "ssh"])
        .await
        .unwrap();
    let s = c.join("ssh");
    git(&s, &["lfs", "install", "--local"]).unwrap();
    git_ssh(&s, &ssh, &["lfs", "pull"]).await.unwrap();
    assert_eq!(std::fs::read(s.join("big.bin")).unwrap(), big);
    std::fs::write(s.join("second.bin"), b"second object").unwrap();
    git(&s, &["add", "."]).unwrap();
    git(&s, &["commit", "-q", "-m", "second"]).unwrap();
    git_ssh(&s, &ssh, &["push", "-q", "origin", "main"])
        .await
        .unwrap();
    git_in(&h, &["pull", "-q", "origin", "main"]).await.unwrap();
    assert_eq!(
        std::fs::read(h.join("second.bin")).unwrap(),
        b"second object"
    );

    // The batch API directly: uploads must match their ID, objects belong to one repository,
    // and readers cannot upload.
    let http = Client::new();
    let batch = |repo: &str, who: &str, secret: &str, op: &str, oid: &str, size: usize| {
        http.post(format!(
            "{}/git/proj/{repo}.git/info/lfs/objects/batch",
            env.url
        ))
        .basic_auth(who, Some(secret))
        .header("Accept", "application/vnd.git-lfs+json")
        .json(&json!({"operation": op, "objects": [{"oid": oid, "size": size}]}))
        .send()
    };
    let content = b"hello lfs";
    let oid = sha256(content).trim_start_matches("sha256:").to_string();
    let res = batch("app", "alice", &token, "upload", &oid, content.len())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.unwrap();
    let upload = &body["objects"][0]["actions"]["upload"];
    let href = upload["href"].as_str().unwrap().to_string();
    let auth = upload["header"]["Authorization"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(auth.starts_with("Bearer bwl_"));
    let put = |data: &'static [u8]| {
        http.put(&href)
            .header("Authorization", &auth)
            .body(data)
            .send()
    };
    assert_eq!(
        put(b"hello lfz").await.unwrap().status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(put(b"hello lfs").await.unwrap().status(), StatusCode::OK);
    let body: Value = batch("app", "alice", &token, "download", &oid, content.len())
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let download = &body["objects"][0]["actions"]["download"];
    let got = http
        .get(download["href"].as_str().unwrap())
        .header(
            "Authorization",
            download["header"]["Authorization"].as_str().unwrap(),
        )
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(&got[..], content);
    // The token is for this repository only.
    let res = http
        .get(format!(
            "{}/git/proj/other.git/info/lfs/objects/{oid}",
            env.url
        ))
        .header("Authorization", &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let body: Value = batch("other", "alice", &token, "download", &oid, content.len())
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["objects"][0]["error"]["code"], 404, "{body}");
    let bob_token = user_token(&env, &bob).await;
    let res = batch("app", "bob", &bob_token, "upload", &oid, content.len())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = batch("app", "bob", &bob_token, "download", &oid, content.len())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    // A download token cannot upload.
    let body: Value = res.json().await.unwrap();
    let read_auth = body["objects"][0]["actions"]["download"]["header"]["Authorization"]
        .as_str()
        .unwrap()
        .to_string();
    let other = sha256(b"x").trim_start_matches("sha256:").to_string();
    let res = http
        .put(format!(
            "{}/git/proj/app.git/info/lfs/objects/{other}",
            env.url
        ))
        .header("Authorization", &read_auth)
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

async fn branch_names(env: &Env, c: &Client, repo: &str) -> Vec<String> {
    let (_, branches) = env
        .call(
            c,
            "GET",
            &format!("/api/v1/projects/proj/repos/{repo}/branches"),
            None,
        )
        .await;
    let mut names: Vec<String> = branches
        .as_array()
        .unwrap_or(&vec![])
        .iter()
        .map(|b| b["name"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    names
}

#[tokio::test(flavor = "multi_thread")]
async fn import_and_mirrors() {
    let env = start(true).await;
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
        "PUT",
        "/api/v1/projects/proj/members/bob",
        Some(json!({"role": "writer"})),
    )
    .await;
    env.call(
        &alice,
        "POST",
        "/api/v1/projects/proj/repos",
        Some(json!({"slug": "src", "defaultBranch": "trunk"})),
    )
    .await;
    let host = env.url.trim_start_matches("http://").to_string();
    let token = user_token(&env, &alice).await;
    let bob_token = user_token(&env, &bob).await;
    let src_url = format!("{}/git/proj/src.git", env.url);
    let src = format!("http://alice:{token}@{host}/git/proj/src.git");
    let work = tempfile::tempdir().unwrap();
    let w = work.path();
    git(w, &["init", "-q", "-b", "trunk"]).unwrap();
    commit_and_push(w, &src, "trunk", &[("a.txt", "1\n")], "one").await;
    commit_and_push(w, &src, "dev", &[("b.txt", "2\n")], "two").await;
    git(w, &["tag", "v1"]).unwrap();
    git_in(w, &["push", "-q", &src, "v1"]).await.unwrap();

    // Bad sources are refused up front.
    for bad in ["file:///etc", "ssh://host/x.git", "http://u:p@host/x.git"] {
        let (status, body) = env
            .call(
                &alice,
                "POST",
                "/api/v1/projects/proj/repos",
                Some(json!({"slug": "bad", "import": {"url": bad}})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }

    // A one-off import copies branches and tags and follows the source's default branch.
    let (status, copy) = env
        .call(
            &alice,
            "POST",
            "/api/v1/projects/proj/repos",
            Some(json!({"slug": "copy", "import": {"url": src_url, "username": "alice", "password": token}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{copy}");
    assert_eq!(copy["importStatus"], "importing");
    let copy = wait_for(&env, &alice, "/api/v1/projects/proj/repos/copy", |r| {
        r["importStatus"].is_null()
    })
    .await;
    assert_eq!(copy["defaultBranch"], "trunk", "{copy}");
    assert!(copy["mirrorOf"].is_null());
    assert_eq!(branch_names(&env, &alice, "copy").await, ["dev", "trunk"]);
    let tags = git_in(
        w,
        &[
            "ls-remote",
            "--tags",
            &format!("http://alice:{token}@{host}/git/proj/copy.git"),
        ],
    )
    .await
    .unwrap();
    assert!(tags.contains("refs/tags/v1"), "{tags}");
    // An imported repository is an ordinary one: writers push to it.
    commit_and_push(
        w,
        &format!("http://bob:{bob_token}@{host}/git/proj/copy.git"),
        "trunk",
        &[("c.txt", "3\n")],
        "three",
    )
    .await;

    // Wrong credentials: the import fails and says why.
    env.call(
        &alice,
        "POST",
        "/api/v1/projects/proj/repos",
        Some(json!({"slug": "denied", "import": {"url": src_url, "username": "alice", "password": "wrong"}})),
    )
    .await;
    let denied = wait_for(&env, &alice, "/api/v1/projects/proj/repos/denied", |r| {
        r["importStatus"] == "failed"
    })
    .await;
    assert!(denied["importError"].is_string(), "{denied}");
    let err = git_in(
        w,
        &[
            "push",
            "-q",
            &format!("http://alice:{token}@{host}/git/proj/denied.git"),
            "trunk",
        ],
    )
    .await
    .unwrap_err();
    assert!(err.contains("import failed"), "{err}");

    // A pull mirror stays read-only and follows the source.
    let (status, mirror) = env
        .call(
            &alice,
            "POST",
            "/api/v1/projects/proj/repos",
            Some(
                json!({"slug": "mirror", "import": {"url": src_url, "username": "alice",
                "password": token, "mirror": true, "intervalMinutes": 5}}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{mirror}");
    let mirror = wait_for(&env, &alice, "/api/v1/projects/proj/repos/mirror", |r| {
        r["importStatus"].is_null()
    })
    .await;
    assert_eq!(mirror["mirrorOf"], src_url.as_str());
    let mirror_url = format!("http://bob:{bob_token}@{host}/git/proj/mirror.git");
    let err = git_in(w, &["push", "-q", &mirror_url, "trunk:other"])
        .await
        .unwrap_err();
    assert!(err.contains("mirror"), "{err}");
    let (status, remotes) = env
        .call(
            &alice,
            "GET",
            "/api/v1/projects/proj/repos/mirror/remotes",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(remotes[0]["direction"], "pull");
    assert_eq!(remotes[0]["hasCredentials"], true);
    assert!(!remotes.to_string().contains(&token), "{remotes}");
    let (status, _) = env
        .call(
            &bob,
            "GET",
            "/api/v1/projects/proj/repos/mirror/remotes",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Changes at the source arrive on the next sync, deletions included.
    commit_and_push(w, &src, "feature", &[("f.txt", "f\n")], "feature").await;
    git_in(w, &["push", "-q", &src, ":dev"]).await.unwrap();
    let remote_id = remotes[0]["id"].as_i64().unwrap();
    let (status, _) = env
        .call(
            &bob,
            "POST",
            &format!("/api/v1/projects/proj/repos/mirror/remotes/{remote_id}/sync"),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    for _ in 0..100 {
        if branch_names(&env, &alice, "mirror").await == ["feature", "trunk"] {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(
        branch_names(&env, &alice, "mirror").await,
        ["feature", "trunk"]
    );
    // Removing the remote makes it an ordinary repository.
    let (status, _) = env
        .call(
            &alice,
            "DELETE",
            &format!("/api/v1/projects/proj/repos/mirror/remotes/{remote_id}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    git_in(w, &["push", "-q", &mirror_url, "trunk:other"])
        .await
        .unwrap();

    // A push mirror receives the repository now and after every push.
    env.call(
        &alice,
        "POST",
        "/api/v1/projects/proj/repos",
        Some(json!({"slug": "target"})),
    )
    .await;
    let (status, push) = env
        .call(
            &bob,
            "POST",
            "/api/v1/projects/proj/repos/src/remotes",
            Some(json!({"url": format!("{}/git/proj/target.git", env.url)})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{push}");
    let (status, push) = env
        .call(
            &alice,
            "POST",
            "/api/v1/projects/proj/repos/src/remotes",
            Some(json!({"url": format!("{}/git/proj/target.git", env.url),
                "username": "alice", "password": token})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{push}");
    assert_eq!(push["direction"], "push");
    for _ in 0..100 {
        if branch_names(&env, &alice, "target").await == ["feature", "trunk"] {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(
        branch_names(&env, &alice, "target").await,
        ["feature", "trunk"]
    );
    commit_and_push(w, &src, "later", &[("l.txt", "l\n")], "later").await;
    for _ in 0..100 {
        if branch_names(&env, &alice, "target").await.len() == 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(
        branch_names(&env, &alice, "target").await,
        ["feature", "later", "trunk"]
    );
    let remotes = wait_for(
        &env,
        &alice,
        "/api/v1/projects/proj/repos/src/remotes",
        |r| r[0]["syncedAt"].is_i64(),
    )
    .await;
    assert!(remotes[0]["syncError"].is_null(), "{remotes}");
}

// ---------------------------------------------------------------------------------------------
// Code review and events: webhooks, triggers, code owners, signatures, merge queue

/// What a test webhook receiver got: (path, headers, body).
type Received = std::sync::Arc<std::sync::Mutex<Vec<(String, reqwest::header::HeaderMap, String)>>>;

/// A server that records every request; paths starting /fail answer 500.
async fn receiver() -> (String, Received) {
    use axum::extract::{Request, State};
    let got: Received = Default::default();
    async fn record(State(got): State<Received>, req: Request) -> axum::http::StatusCode {
        let path = req.uri().path().to_string();
        let mut headers = reqwest::header::HeaderMap::new();
        for (k, v) in req.headers() {
            headers.insert(
                reqwest::header::HeaderName::from_bytes(k.as_str().as_bytes()).unwrap(),
                reqwest::header::HeaderValue::from_bytes(v.as_bytes()).unwrap(),
            );
        }
        let body = axum::body::to_bytes(req.into_body(), 1 << 20)
            .await
            .unwrap();
        got.lock().unwrap().push((
            path.clone(),
            headers,
            String::from_utf8_lossy(&body).into_owned(),
        ));
        if path.starts_with("/fail") {
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        } else {
            axum::http::StatusCode::OK
        }
    }
    let app = axum::Router::new().fallback(record).with_state(got.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, got)
}

/// Waits for a request to the `/ok` receiver whose event header and body match.
async fn received(
    got: &Received,
    event: &str,
    matches: impl Fn(&Value) -> bool,
) -> (reqwest::header::HeaderMap, String) {
    for _ in 0..100 {
        let found = got
            .lock()
            .unwrap()
            .iter()
            .find(|(p, h, b)| {
                p == "/ok"
                    && h.get("x-bytewharf-event").and_then(|v| v.to_str().ok()) == Some(event)
                    && serde_json::from_str::<Value>(b).is_ok_and(|v| matches(&v))
            })
            .map(|(_, h, b)| (h.clone(), b.clone()));
        if let Some(f) = found {
            return f;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("no {event} delivery arrived");
}

fn hmac(key: &[u8], msg: &[u8]) -> String {
    use sha2::Digest;
    let mut k = [0u8; 64];
    k[..key.len()].copy_from_slice(key);
    let mut inner = sha2::Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(msg);
    let mut outer = sha2::Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    hex::encode(outer.finalize())
}

#[tokio::test(flavor = "multi_thread")]
async fn webhooks_and_triggers() {
    let env = start(true).await;
    let alice = env.signup("alice").await; // site admin, project admin
    let bob = env.signup("bob").await; // writer
    env.call(
        &alice,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "proj"})),
    )
    .await;
    for slug in ["app", "other"] {
        env.call(
            &alice,
            "POST",
            "/api/v1/projects/proj/repos",
            Some(json!({"slug": slug})),
        )
        .await;
    }
    env.call(
        &alice,
        "PUT",
        "/api/v1/projects/proj/members/bob",
        Some(json!({"role": "writer"})),
    )
    .await;
    let (hook_url, got) = receiver().await;
    let hooks = "/api/v1/projects/proj/webhooks";

    // Only admins manage webhooks; events and URLs are checked.
    let all = json!([
        "push",
        "pull_request",
        "pull_request_review",
        "pull_request_comment",
        "pipeline"
    ]);
    let ok_url = format!("{hook_url}/ok");
    let (status, _) = env
        .call(
            &bob,
            "POST",
            hooks,
            Some(json!({"url": ok_url, "events": all})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = env
        .call(
            &alice,
            "POST",
            hooks,
            Some(json!({"url": ok_url, "events": ["nope"]})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = env
        .call(
            &alice,
            "POST",
            hooks,
            Some(json!({"url": "file:///etc/passwd", "events": ["push"]})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, hook) = env
        .call(
            &alice,
            "POST",
            hooks,
            Some(json!({"url": ok_url, "events": all, "secret": "s3cret"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hook}");
    assert_eq!(hook["hasSecret"], true);
    assert!(!hook.to_string().contains("s3cret"));
    // A hook for another repository, and one whose receiver fails.
    env.call(
        &alice,
        "POST",
        hooks,
        Some(json!({"url": format!("{hook_url}/other"), "events": ["push"], "repo": "other"})),
    )
    .await;
    let (_, failing) = env
        .call(
            &alice,
            "POST",
            hooks,
            Some(json!({"url": format!("{hook_url}/fail"), "events": ["push"]})),
        )
        .await;

    // A push is delivered, signed.
    let host = env.url.trim_start_matches("http://").to_string();
    let token = user_token(&env, &alice).await;
    let remote = format!("http://alice:{token}@{host}/git/proj/app.git");
    let work = tempfile::tempdir().unwrap();
    let w = work.path();
    git(w, &["init", "-q", "-b", "main"]).unwrap();
    commit_and_push(w, &remote, "main", &[("a.txt", "1\n")], "one").await;
    let (headers, body) = received(&got, "push", |v| v["branch"] == "main").await;
    let payload: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(payload["action"], "created");
    assert_eq!(payload["repository"]["fullName"], "proj/app");
    assert_eq!(payload["sender"]["username"], "alice");
    assert_eq!(
        headers["x-bytewharf-signature-256"].to_str().unwrap(),
        format!("sha256={}", hmac(b"s3cret", body.as_bytes()))
    );
    assert!(headers.contains_key("x-bytewharf-delivery"));
    assert!(
        !got.lock().unwrap().iter().any(|(p, _, _)| p == "/other"),
        "a hook for another repository gets nothing"
    );

    // Pull request activity.
    commit_and_push(w, &remote, "feature", &[("b.txt", "2\n")], "two").await;
    let pulls = "/api/v1/projects/proj/repos/app/pulls";
    let (_, pr) = env
        .call(
            &alice,
            "POST",
            pulls,
            Some(json!({"title": "Feature", "sourceBranch": "feature", "targetBranch": "main"})),
        )
        .await;
    let number = pr["number"].as_i64().unwrap();
    received(&got, "pull_request", |v| {
        v["action"] == "opened" && v["pullRequest"]["number"] == number
    })
    .await;
    env.call(
        &bob,
        "POST",
        &format!("{pulls}/{number}/reviews"),
        Some(json!({"verdict": "approve", "body": "ok"})),
    )
    .await;
    received(&got, "pull_request_review", |v| {
        v["action"] == "approved" && v["sender"]["username"] == "bob"
    })
    .await;
    env.call(
        &bob,
        "POST",
        &format!("{pulls}/{number}/comments"),
        Some(json!({"body": "nice"})),
    )
    .await;
    received(&got, "pull_request_comment", |v| {
        v["comment"]["body"] == "nice"
    })
    .await;
    commit_and_push(w, &remote, "feature", &[("c.txt", "3\n")], "three").await;
    received(&got, "pull_request", |v| v["action"] == "synchronize").await;
    env.call(
        &alice,
        "POST",
        &format!("{pulls}/{number}/merge"),
        Some(json!({"method": "merge"})),
    )
    .await;
    received(&got, "pull_request", |v| {
        v["action"] == "merged" && v["pullRequest"]["state"] == "merged"
    })
    .await;
    received(&got, "push", |v| {
        v["branch"] == "main" && v["action"] == "updated"
    })
    .await;

    // Failed deliveries are kept, with the response, and can be sent again.
    let failing_id = failing["id"].as_i64().unwrap();
    let deliveries_path = format!("{hooks}/{failing_id}/deliveries");
    let deliveries = wait_for(&env, &alice, &deliveries_path, |d| {
        d.as_array()
            .is_some_and(|a| a.iter().any(|x| x["responseStatus"] == 500))
    })
    .await;
    let first = deliveries.as_array().unwrap().last().unwrap().clone();
    assert_eq!(first["status"], "pending", "retried later");
    assert_eq!(first["attempts"], 1);
    let before = deliveries.as_array().unwrap().len();
    let (status, _) = env
        .call(
            &alice,
            "POST",
            &format!("{deliveries_path}/{}/redeliver", first["id"]),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    wait_for(&env, &alice, &deliveries_path, |d| {
        d.as_array().is_some_and(|a| a.len() > before)
    })
    .await;
    // A ping goes to one hook whatever it subscribes to.
    let hook_id = hook["id"].as_i64().unwrap();
    let (status, _) = env
        .call(
            &alice,
            "POST",
            &format!("{hooks}/{hook_id}/ping"),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    received(&got, "ping", |v| v["hook"]["id"] == hook_id).await;
    // Hooks can be turned off and deleted.
    let (status, updated) = env
        .call(
            &alice,
            "PUT",
            &format!("{hooks}/{failing_id}"),
            Some(json!({"url": format!("{hook_url}/fail"), "events": ["push"], "active": false})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["active"], false);
    let (status, _) = env
        .call(&alice, "DELETE", &format!("{hooks}/{failing_id}"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Inbound triggers: admins create them; the URL is shown once.
    let triggers = "/api/v1/projects/proj/repos/app/triggers";
    let (status, _) = env
        .call(
            &bob,
            "POST",
            triggers,
            Some(json!({"name": "deploy", "branch": "main"})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, trigger) = env
        .call(
            &alice,
            "POST",
            triggers,
            Some(json!({"name": "deploy", "branch": "main"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{trigger}");
    let trigger_url = trigger["url"].as_str().unwrap().to_string();
    assert!(trigger_url.contains("/hooks/bwh_"));
    let http = Client::new();
    // No pipeline file yet: accepted, nothing runs.
    let res = http.post(&trigger_url).body("{}").send().await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.unwrap();
    assert!(body["run"].is_null());
    // A pipeline that runs only for triggers: pushes start nothing, a call starts a run whose
    // steps get the request body.
    git(w, &["checkout", "-q", "main"]).unwrap();
    git_in(w, &["pull", "-q", &remote, "main"]).await.unwrap();
    std::fs::create_dir_all(w.join(".bytewharf")).unwrap();
    commit_and_push(
        w,
        &remote,
        "main",
        &[(
            ".bytewharf/pipeline.yaml",
            "image: alpine:3\ntriggers: [webhook]\nsteps:\n  - name: deploy\n    run: echo $BYTEWHARF_TRIGGER_PAYLOAD\n",
        )],
        "pipeline",
    )
    .await;
    let (_, runs) = env
        .call(&alice, "GET", "/api/v1/projects/proj/repos/app/runs", None)
        .await;
    assert_eq!(runs.as_array().unwrap().len(), 0, "{runs}");
    let res = http
        .post(&trigger_url)
        .header("Content-Type", "application/json")
        .body(r#"{"version":"1.2.3"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let body: Value = res.json().await.unwrap();
    assert_eq!(body["run"]["event"], "webhook");
    received(&got, "pipeline", |v| {
        v["action"] == "queued" && v["run"]["event"] == "webhook"
    })
    .await;
    let (_, runner) = env
        .call(
            &alice,
            "POST",
            "/api/v1/admin/runners",
            Some(json!({"name": "r"})),
        )
        .await;
    let runner_token = runner["token"].as_str().unwrap().to_string();
    let (_, job) = runner_call(&env, &runner_token, "/claim", None).await;
    assert_eq!(
        job["steps"][0]["env"]["BYTEWHARF_TRIGGER_PAYLOAD"],
        r#"{"version":"1.2.3"}"#
    );
    assert_eq!(job["steps"][0]["env"]["BYTEWHARF_EVENT"], "webhook");
    let job_token = job["jobToken"].as_str().unwrap();
    runner_call(
        &env,
        job_token,
        "/job/finish",
        Some(json!({"status": "failure"})),
    )
    .await;
    received(&got, "pipeline", |v| {
        v["action"] == "completed" && v["run"]["status"] == "failure"
    })
    .await;
    // Unknown and deleted tokens are refused.
    let res = http
        .post(format!("{}/hooks/bwh_nope", env.url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let (_, list) = env.call(&alice, "GET", triggers, None).await;
    assert!(list[0]["lastUsedAt"].is_i64());
    env.call(
        &alice,
        "DELETE",
        &format!("{triggers}/{}", trigger["id"]),
        None,
    )
    .await;
    let res = http.post(&trigger_url).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn code_owners() {
    let env = start(true).await;
    let alice = env.signup("alice").await;
    let bob = env.signup("bob").await;
    let carol = env.signup("carol").await;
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
    for who in ["bob", "carol"] {
        env.call(
            &alice,
            "PUT",
            &format!("/api/v1/projects/proj/members/{who}"),
            Some(json!({"role": "writer"})),
        )
        .await;
    }
    let host = env.url.trim_start_matches("http://").to_string();
    let remote = format!(
        "http://alice:{}@{host}/git/proj/app.git",
        user_token(&env, &alice).await
    );
    let work = tempfile::tempdir().unwrap();
    let w = work.path();
    git(w, &["init", "-q", "-b", "main"]).unwrap();
    std::fs::create_dir_all(w.join(".bytewharf")).unwrap();
    std::fs::create_dir_all(w.join("src")).unwrap();
    commit_and_push(
        w,
        &remote,
        "main",
        &[
            (".bytewharf/CODEOWNERS", "* @alice\n/src/ @carol\n"),
            ("src/a.txt", "a\n"),
        ],
        "init",
    )
    .await;
    env.call(
        &alice,
        "POST",
        "/api/v1/projects/proj/repos/app/branch-rules",
        Some(rule("main", json!({"requireCodeOwnerReview": true}))),
    )
    .await;
    // The pull request also tries to make bob the owner; owners come from the target branch.
    commit_and_push(
        w,
        &remote,
        "change",
        &[
            ("src/a.txt", "b\n"),
            ("README", "r\n"),
            (".bytewharf/CODEOWNERS", "* @bob\n"),
        ],
        "change",
    )
    .await;
    let pulls = "/api/v1/projects/proj/repos/app/pulls";
    let (_, pr) = env
        .call(
            &bob,
            "POST",
            pulls,
            Some(json!({"title": "Change", "sourceBranch": "change", "targetBranch": "main"})),
        )
        .await;
    let n = pr["number"].as_i64().unwrap();
    let path = format!("{pulls}/{n}");
    let v = env.call(&bob, "GET", &path, None).await.1;
    assert_eq!(v["codeOwners"]["file"], ".bytewharf/CODEOWNERS");
    assert_eq!(
        v["codeOwners"]["groups"].as_array().unwrap().len(),
        2,
        "{v}"
    );
    let blocker = v["protection"]["blockers"][0].as_str().unwrap().to_string();
    assert!(
        blocker.contains("@carol") && blocker.contains("@alice"),
        "{v}"
    );
    let (status, _) = env
        .call(
            &alice,
            "POST",
            &format!("{path}/merge"),
            Some(json!({"method": "merge"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    env.call(
        &carol,
        "POST",
        &format!("{path}/reviews"),
        Some(json!({"verdict": "approve"})),
    )
    .await;
    let v = env.call(&bob, "GET", &path, None).await.1;
    let blockers = v["protection"]["blockers"].as_array().unwrap();
    assert_eq!(blockers.len(), 1, "{v}");
    assert!(blockers[0].as_str().unwrap().contains("@alice"));
    assert!(!blockers[0].as_str().unwrap().contains("@carol"));
    env.call(
        &alice,
        "POST",
        &format!("{path}/reviews"),
        Some(json!({"verdict": "approve"})),
    )
    .await;
    let v = env.call(&bob, "GET", &path, None).await.1;
    assert_eq!(v["protection"]["blockers"], json!([]), "{v}");
    let (status, body) = env
        .call(
            &bob,
            "POST",
            &format!("{path}/merge"),
            Some(json!({"method": "squash"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn commit_signatures() {
    let env = start(true).await;
    let alice = env.signup("alice").await;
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
    let keys = tempfile::tempdir().unwrap();
    let (key, public) = ssh_key(keys.path(), "alice");
    let (stranger, _) = ssh_key(keys.path(), "stranger");
    env.call(
        &alice,
        "POST",
        "/api/v1/user/keys",
        Some(json!({"publicKey": public})),
    )
    .await;
    let host = env.url.trim_start_matches("http://").to_string();
    let remote = format!(
        "http://alice:{}@{host}/git/proj/app.git",
        user_token(&env, &alice).await
    );
    let commits_path = "/api/v1/projects/proj/repos/app/commits?ref=main";
    let find = |commits: &Value, title: &str| -> Value {
        commits
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["title"] == title)
            .cloned()
            .unwrap_or_else(|| panic!("no commit {title}: {commits}"))
    };

    let work = tempfile::tempdir().unwrap();
    let w = work.path();
    git(w, &["init", "-q", "-b", "main"]).unwrap();
    // git() commits as test@example.com; these commits are alice's.
    let commit = |msg: &str| {
        std::fs::write(w.join(msg.replace(' ', "_")), msg).unwrap();
        git(w, &["add", "."]).unwrap();
        git_env(
            w,
            &[("GIT_COMMITTER_EMAIL", "alice@example.com")],
            &["commit", "-q", "-m", msg],
        )
        .unwrap();
    };
    commit("unsigned");
    git(w, &["config", "gpg.format", "ssh"]).unwrap();
    git(w, &["config", "user.signingkey", &key]).unwrap();
    git(w, &["config", "commit.gpgsign", "true"]).unwrap();
    commit("signed");
    git(w, &["config", "user.signingkey", &stranger]).unwrap();
    commit("stranger");
    git_in(w, &["push", "-q", &remote, "main"]).await.unwrap();

    let (_, commits) = env.call(&alice, "GET", commits_path, None).await;
    assert!(find(&commits, "unsigned").get("verification").is_none());
    let signed = find(&commits, "signed");
    assert_eq!(signed["verification"]["verified"], true, "{signed}");
    assert_eq!(signed["verification"]["signer"], "alice");
    let other = find(&commits, "stranger");
    assert_eq!(other["verification"]["verified"], false, "{other}");

    // Branches can require verified signatures on the commits a push adds.
    env.call(
        &alice,
        "POST",
        "/api/v1/projects/proj/repos/app/branch-rules",
        Some(rule("signed/*", json!({"requireSignedCommits": true}))),
    )
    .await;
    git(w, &["config", "user.signingkey", &key]).unwrap();
    git(w, &["checkout", "-q", "-b", "work", "main"]).unwrap();
    git(w, &["config", "commit.gpgsign", "false"]).unwrap();
    commit("new unsigned");
    let err = git_in(w, &["push", "-q", &remote, "work:signed/a"])
        .await
        .unwrap_err();
    assert!(err.contains("does not have a verified signature"), "{err}");
    git(w, &["reset", "-q", "--hard", "main"]).unwrap();
    git(w, &["config", "commit.gpgsign", "true"]).unwrap();
    commit("new signed");
    // Commits already on the server (here, unsigned ones on main) do not count.
    git_in(w, &["push", "-q", &remote, "work:signed/b"])
        .await
        .unwrap();

    // Deleting the key un-verifies its signatures.
    let (_, list) = env.call(&alice, "GET", "/api/v1/user/keys", None).await;
    env.call(
        &alice,
        "DELETE",
        &format!("/api/v1/user/keys/{}", list[0]["id"]),
        None,
    )
    .await;
    let (_, commits) = env.call(&alice, "GET", commits_path, None).await;
    assert_eq!(find(&commits, "signed")["verification"]["verified"], false);

    // OpenPGP keys, where gpg is installed.
    if Command::new("gpg").arg("--version").output().is_err() {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let home_path = bytewharf::gitrepo::signing::gpg_path(home.path());
    let gpg = |args: &[&str]| {
        let out = Command::new("gpg")
            .args(["--batch", "--homedir", &home_path])
            .args(["--pinentry-mode", "loopback", "--passphrase", ""])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    gpg(&[
        "--quick-gen-key",
        "Alice <alice@example.com>",
        "ed25519",
        "sign",
        "never",
    ]);
    gpg(&[
        "--quick-gen-key",
        "Mallory <mallory@example.com>",
        "ed25519",
        "sign",
        "never",
    ]);
    let armored = gpg(&["--armor", "--export", "alice@example.com"]);
    let other = gpg(&["--armor", "--export", "mallory@example.com"]);
    let (status, _) = env
        .call(
            &alice,
            "POST",
            "/api/v1/user/gpg-keys",
            Some(json!({"armoredKey": other})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the key must carry the account's address"
    );
    let (status, gk) = env
        .call(
            &alice,
            "POST",
            "/api/v1/user/gpg-keys",
            Some(json!({"armoredKey": armored})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{gk}");
    assert_eq!(gk["emails"], json!(["alice@example.com"]));
    let fpr = gk["fingerprint"].as_str().unwrap().to_string();

    git(w, &["checkout", "-q", "main"]).unwrap();
    git(w, &["config", "gpg.format", "openpgp"]).unwrap();
    git(w, &["config", "user.signingkey", &fpr]).unwrap();
    std::fs::write(w.join("g"), "g").unwrap();
    git(w, &["add", "."]).unwrap();
    git_env(
        w,
        &[
            ("GIT_COMMITTER_EMAIL", "alice@example.com"),
            ("GNUPGHOME", &home_path),
        ],
        &["commit", "-q", "-m", "gpg signed"],
    )
    .unwrap();
    git_in(w, &["push", "-q", &remote, "main"]).await.unwrap();
    let (_, commits) = env.call(&alice, "GET", commits_path, None).await;
    let g = find(&commits, "gpg signed");
    assert_eq!(g["verification"]["verified"], true, "{g}");
    assert_eq!(g["verification"]["signer"], "alice");
}

/// Claims the next run as a runner and finishes it with `status`; returns the job.
async fn finish_next_run(env: &Env, runner: &str, status: &str) -> Value {
    for _ in 0..50 {
        let (s, job) = runner_call(env, runner, "/claim", None).await;
        if s == StatusCode::OK {
            let token = job["jobToken"].as_str().unwrap();
            runner_call(env, token, "/job/steps/0/start", None).await;
            let code = if status == "success" { 0 } else { 1 };
            runner_call(
                env,
                token,
                "/job/steps/0/finish",
                Some(json!({"status": status, "exitCode": code})),
            )
            .await;
            runner_call(env, token, "/job/finish", Some(json!({"status": status}))).await;
            return job;
        }
    }
    panic!("no run to claim");
}

#[tokio::test(flavor = "multi_thread")]
async fn merge_queue() {
    let env = start(true).await;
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
        Some(json!({"role": "writer"})),
    )
    .await;
    let (_, runner) = env
        .call(
            &alice,
            "POST",
            "/api/v1/admin/runners",
            Some(json!({"name": "r"})),
        )
        .await;
    let runner = runner["token"].as_str().unwrap().to_string();
    let host = env.url.trim_start_matches("http://").to_string();
    let remote = format!(
        "http://bob:{}@{host}/git/proj/app.git",
        user_token(&env, &bob).await
    );
    let work = tempfile::tempdir().unwrap();
    let w = work.path();
    git(w, &["init", "-q", "-b", "main"]).unwrap();
    std::fs::create_dir_all(w.join(".bytewharf")).unwrap();
    commit_and_push(
        w,
        &remote,
        "main",
        &[(
            ".bytewharf/pipeline.yaml",
            "image: alpine:3\ntriggers: [merge_queue]\nsteps:\n  - name: test\n    run: \"true\"\n",
        )],
        "init",
    )
    .await;
    env.call(
        &alice,
        "POST",
        "/api/v1/projects/proj/repos/app/branch-rules",
        Some(rule("main", json!({"requireMergeQueue": true}))),
    )
    .await;
    let pulls = "/api/v1/projects/proj/repos/app/pulls";
    let mut numbers = Vec::new();
    for (branch, file) in [("one", "1.txt"), ("two", "2.txt")] {
        git(w, &["checkout", "-q", "main"]).unwrap();
        commit_and_push(w, &remote, branch, &[(file, branch)], branch).await;
        let (_, pr) = env
            .call(
                &bob,
                "POST",
                pulls,
                Some(json!({"title": branch, "sourceBranch": branch, "targetBranch": "main"})),
            )
            .await;
        numbers.push(pr["number"].as_i64().unwrap());
    }
    let (one, two) = (numbers[0], numbers[1]);

    // Direct merges are refused; the queue takes them, once each.
    let (status, body) = env
        .call(
            &bob,
            "POST",
            &format!("{pulls}/{one}/merge"),
            Some(json!({"method": "merge"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.to_string().contains("merge queue"), "{body}");
    let enqueue = |n: i64, method: &'static str| {
        let path = format!("{pulls}/{n}/queue");
        let env = &env;
        let bob = bob.clone();
        async move {
            env.call(&bob, "POST", &path, Some(json!({"method": method})))
                .await
        }
    };
    let (status, entry) = enqueue(one, "squash").await;
    assert_eq!(status, StatusCode::CREATED, "{entry}");
    assert_eq!(enqueue(one, "squash").await.0, StatusCode::CONFLICT);
    enqueue(two, "merge").await;
    let queue = "/api/v1/projects/proj/repos/app/queue";
    let q = wait_for(&env, &bob, queue, |q| q[0]["status"] == "testing").await;
    assert_eq!(q[0]["prNumber"], one);
    assert_eq!(q[1]["status"], "waiting", "one at a time per branch");

    // The run tests the merge result, on the target branch.
    let job = finish_next_run(&env, &runner, "success").await;
    assert_eq!(job["branch"], "main");
    assert_eq!(job["steps"][0]["env"]["BYTEWHARF_EVENT"], "merge_queue");
    assert_eq!(job["commitSha"], q[0]["mergeSha"]);
    wait_for(&env, &bob, &format!("{pulls}/{one}"), |p| {
        p["state"] == "merged"
    })
    .await;
    let branches = env
        .call(
            &bob,
            "GET",
            "/api/v1/projects/proj/repos/app/branches",
            None,
        )
        .await
        .1;
    let main_sha = branches
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["name"] == "main")
        .unwrap()["commit"]
        .clone();
    assert_eq!(main_sha, q[0]["mergeSha"]);

    // The next entry is rebuilt on the new tip; a failing run takes it out of line.
    let q = wait_for(&env, &bob, queue, |q| {
        q[0]["prNumber"] == two && q[0]["status"] == "testing"
    })
    .await;
    assert_eq!(q[0]["baseSha"], main_sha);
    finish_next_run(&env, &runner, "failure").await;
    let q = wait_for(&env, &bob, queue, |q| q[0]["status"] == "failed").await;
    assert!(q[0]["error"].as_str().unwrap().contains("failure"), "{q}");
    let v = env
        .call(&bob, "GET", &format!("{pulls}/{two}"), None)
        .await
        .1;
    assert_eq!(v["state"], "open");
    assert_eq!(v["queue"]["status"], "failed");

    // Queued again, it passes and lands with both changes.
    enqueue(two, "merge").await;
    wait_for(&env, &bob, queue, |q| q[0]["status"] == "testing").await;
    finish_next_run(&env, &runner, "success").await;
    wait_for(&env, &bob, &format!("{pulls}/{two}"), |p| {
        p["state"] == "merged"
    })
    .await;
    let (_, tree) = env
        .call(
            &bob,
            "GET",
            "/api/v1/projects/proj/repos/app/tree?ref=main",
            None,
        )
        .await;
    let names: Vec<&str> = tree
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"1.txt") && names.contains(&"2.txt"),
        "{names:?}"
    );
    let (_, q) = env.call(&bob, "GET", queue, None).await;
    assert_eq!(q, json!([]));
}

// ---------------------------------------------------------------------------------------------
// Pipeline model: jobs, needs, matrices, templates, conditions, retries, approvals, chaining,
// generated jobs and schedules

/// Claims the next job as a runner; panics if none is queued.
async fn claim_job(env: &Env, runner: &str) -> Value {
    let (s, job) = runner_call(env, runner, "/claim", None).await;
    assert_eq!(s, StatusCode::OK, "expected a job to claim: {job}");
    job
}

/// Runs every step of a claimed job with `status` and finishes it.
async fn complete(env: &Env, job: &Value, status: &str) {
    let token = job["jobToken"].as_str().unwrap();
    let steps = job["steps"].as_array().unwrap().len();
    for i in 0..steps {
        runner_call(env, token, &format!("/job/steps/{i}/start"), None).await;
        let code = if status == "success" { 0 } else { 1 };
        let (s, body) = runner_call(
            env,
            token,
            &format!("/job/steps/{i}/finish"),
            Some(json!({"status": status, "exitCode": code})),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{body}");
        if status != "success" {
            break;
        }
    }
    let (s, body) = runner_call(env, token, "/job/finish", Some(json!({"status": status}))).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{body}");
}

/// Claims `n` jobs and returns them by name.
async fn claim_n(env: &Env, runner: &str, n: usize) -> std::collections::BTreeMap<String, Value> {
    let mut out = std::collections::BTreeMap::new();
    for _ in 0..n {
        let job = claim_job(env, runner).await;
        out.insert(job["jobName"].as_str().unwrap().to_string(), job);
    }
    out
}

fn job_named<'a>(run: &'a Value, name: &str) -> &'a Value {
    run["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|j| j["name"] == name)
        .unwrap_or_else(|| panic!("no job {name}: {run}"))
}

const APP_PIPELINE: &str = r#"
image: alpine:3
include: ["shared:ci/common.yaml"]
jobs:
  build:
    steps: [{name: build, run: make}]
    generate: more.yaml
  test:
    needs: [build]
    matrix: {v: ["1", "2"]}
    retries: 1
    steps: [{name: test, run: "test ${{ matrix.v }}"}]
  lint:
    uses: "shared:ci/lint.yaml"
    with: {cmd: run-lint}
  only-dev:
    if: branch == 'dev'
    steps: [{name: x, run: x}]
  gate:
    needs: [test, lint]
    approval: {approvers: [bob], message: Ship it?}
  deploy:
    needs: [gate]
    trigger: {repo: infra}
  cleanup:
    needs: [deploy]
    if: failure()
    steps: [{name: clean, run: clean}]
"#;

#[tokio::test(flavor = "multi_thread")]
async fn pipeline_model() {
    let env = start(true).await;
    let alice = env.signup("alice").await;
    let bob = env.signup("bob").await;
    env.call(
        &alice,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "proj"})),
    )
    .await;
    for slug in ["app", "infra", "shared"] {
        env.call(
            &alice,
            "POST",
            "/api/v1/projects/proj/repos",
            Some(json!({"slug": slug})),
        )
        .await;
    }
    env.call(
        &alice,
        "PUT",
        "/api/v1/projects/proj/members/bob",
        Some(json!({"role": "writer"})),
    )
    .await;
    let (_, runner) = env
        .call(
            &alice,
            "POST",
            "/api/v1/admin/runners",
            Some(json!({"name": "r"})),
        )
        .await;
    let runner = runner["token"].as_str().unwrap().to_string();
    let host = env.url.trim_start_matches("http://").to_string();
    let token = user_token(&env, &alice).await;
    let remote = |repo: &str| format!("http://alice:{token}@{host}/git/proj/{repo}.git");

    // Templates in another repository, and a downstream pipeline that only runs when chained.
    for (repo, files) in [
        (
            "shared",
            vec![
                (
                    "ci/common.yaml",
                    "jobs:\n  audit:\n    image: busybox:1\n    steps: [{name: audit, run: audit}]\n",
                ),
                (
                    "ci/lint.yaml",
                    "inputs: {cmd: null}\nsteps: [{name: lint, run: \"${{ inputs.cmd }} src\"}]\n",
                ),
            ],
        ),
        (
            "infra",
            vec![(
                ".bytewharf/pipeline.yaml",
                "image: alpine:3\ntriggers: [pipeline]\nsteps: [{name: deploy, run: deploy}]\n",
            )],
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        git(dir.path(), &["init", "-q", "-b", "main"]).unwrap();
        for (path, _) in &files {
            if let Some(parent) = std::path::Path::new(path).parent() {
                std::fs::create_dir_all(dir.path().join(parent)).unwrap();
            }
        }
        commit_and_push(dir.path(), &remote(repo), "main", &files, "init").await;
    }
    let runs_path = "/api/v1/projects/proj/repos/infra/runs";
    let (_, infra_runs) = env.call(&alice, "GET", runs_path, None).await;
    assert_eq!(
        infra_runs,
        json!([]),
        "pushes do not run the infra pipeline"
    );

    let work = tempfile::tempdir().unwrap();
    let w = work.path();
    git(w, &["init", "-q", "-b", "main"]).unwrap();
    std::fs::create_dir_all(w.join(".bytewharf")).unwrap();
    commit_and_push(
        w,
        &remote("app"),
        "main",
        &[(".bytewharf/pipeline.yaml", APP_PIPELINE)],
        "pipeline",
    )
    .await;
    let run_path = "/api/v1/projects/proj/repos/app/runs/1";
    let run = wait_for(&env, &alice, run_path, |r| {
        r["jobs"].as_array().is_some_and(|jobs| {
            jobs.iter().any(|j| j["status"] == "queued")
                && jobs
                    .iter()
                    .any(|j| j["name"] == "only-dev" && j["status"] == "skipped")
        })
    })
    .await;
    let names: Vec<&str> = run["jobs"]
        .as_array()
        .unwrap_or_else(|| panic!("{run}"))
        .iter()
        .map(|j| j["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "audit", "build", "test (1)", "test (2)", "lint", "only-dev", "gate", "deploy",
            "cleanup"
        ],
        "{run}"
    );
    assert_eq!(job_named(&run, "only-dev")["status"], "skipped");
    assert_eq!(job_named(&run, "test (1)")["needs"], json!(["build"]));

    // Jobs without needs run in parallel: three are claimable at once.
    let jobs = claim_n(&env, &runner, 3).await;
    assert_eq!(
        jobs.keys().map(String::as_str).collect::<Vec<_>>(),
        ["audit", "build", "lint"]
    );
    assert_eq!(jobs["audit"]["steps"][0]["image"], "busybox:1");
    assert_eq!(jobs["lint"]["steps"][0]["run"], "run-lint src");
    assert_eq!(jobs["build"]["generate"], "more.yaml");
    complete(&env, &jobs["audit"], "success").await;
    complete(&env, &jobs["lint"], "success").await;
    // The build job generates one more job, then finishes; its dependents are queued.
    let build_token = jobs["build"]["jobToken"].as_str().unwrap();
    let res = Client::new()
        .post(format!("{}/api/v1/runner/job/generated", env.url))
        .bearer_auth(build_token)
        .header("X-Bytewharf-Request", "1")
        .body("jobs:\n  extra: {image: alpine:3, steps: [{name: e, run: echo extra}]}\n")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let res = Client::new()
        .post(format!("{}/api/v1/runner/job/generated", env.url))
        .bearer_auth(build_token)
        .header("X-Bytewharf-Request", "1")
        .body("jobs:\n  audit: {image: a, steps: [{name: e, run: e}]}\n")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST, "names must be new");
    complete(&env, &jobs["build"], "success").await;

    let jobs = claim_n(&env, &runner, 3).await;
    assert_eq!(
        jobs.keys().map(String::as_str).collect::<Vec<_>>(),
        ["extra", "test (1)", "test (2)"]
    );
    let t1 = &jobs["test (1)"];
    assert_eq!(t1["steps"][0]["run"], "test 1");
    assert_eq!(t1["steps"][0]["env"]["BYTEWHARF_MATRIX_V"], "1");
    assert_eq!(t1["steps"][0]["env"]["BYTEWHARF_JOB"], "test (1)");
    // A failed attempt is retried once.
    complete(&env, t1, "failure").await;
    let retry = claim_job(&env, &runner).await;
    assert_eq!(
        (retry["jobName"].as_str(), retry["attempt"].as_i64()),
        (Some("test (1)"), Some(2))
    );
    complete(&env, &retry, "success").await;
    complete(&env, &jobs["test (2)"], "success").await;
    complete(&env, &jobs["extra"], "success").await;

    // The gate waits for one of its approvers.
    let run = env.call(&alice, "GET", run_path, None).await.1;
    let gate = job_named(&run, "gate");
    assert_eq!(gate["status"], "waiting", "{run}");
    assert_eq!(gate["approval"]["message"], "Ship it?");
    assert_eq!(
        gate["approval"]["canApprove"], false,
        "alice is not an approver"
    );
    let approve = format!("{run_path}/jobs/{}/approve", gate["id"]);
    let (s, _) = env
        .call(&alice, "POST", &approve, Some(json!({"approve": true})))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let bob_view = env.call(&bob, "GET", run_path, None).await.1;
    assert_eq!(job_named(&bob_view, "gate")["approval"]["canApprove"], true);
    let (s, body) = env
        .call(
            &bob,
            "POST",
            &approve,
            Some(json!({"approve": true, "comment": "go"})),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{body}");

    // Approved, the deploy job starts the infra pipeline and waits for it.
    let run = env.call(&alice, "GET", run_path, None).await.1;
    let deploy = job_named(&run, "deploy");
    assert_eq!(deploy["status"], "waiting", "{run}");
    assert_eq!(deploy["downstream"]["repo"], "proj/infra");
    assert_eq!(deploy["downstream"]["number"], 1);
    let infra = env
        .call(&alice, "GET", &format!("{runs_path}/1"), None)
        .await
        .1;
    assert_eq!(infra["event"], "pipeline");
    assert_eq!(infra["upstream"]["repo"], "proj/app");
    let infra_job = claim_job(&env, &runner).await;
    assert_eq!(infra_job["repo"], "proj/infra");
    complete(&env, &infra_job, "failure").await;
    // The downstream failure fails the deploy job, so the failure() cleanup runs.
    let cleanup = claim_job(&env, &runner).await;
    assert_eq!(cleanup["jobName"], "cleanup");
    complete(&env, &cleanup, "success").await;
    let run = env.call(&alice, "GET", run_path, None).await.1;
    assert_eq!(run["status"], "failure", "{run}");
    assert!(run["error"].as_str().unwrap().contains("deploy"), "{run}");

    // Retrying the run starts again only what did not succeed.
    let (s, _) = env
        .call(&bob, "POST", &format!("{run_path}/retry"), Some(json!({})))
        .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let infra_job = claim_job(&env, &runner).await;
    assert_eq!(infra_job["runNumber"], 2, "a fresh downstream run");
    complete(&env, &infra_job, "success").await;
    let run = wait_for(&env, &alice, run_path, |r| r["status"] == "success").await;
    assert_eq!(job_named(&run, "deploy")["status"], "success");
    assert_eq!(job_named(&run, "deploy")["attempt"], 2);
    assert_eq!(
        job_named(&run, "audit")["attempt"],
        1,
        "successful jobs did not run again"
    );
    let (s, _) = env
        .call(&bob, "POST", &format!("{run_path}/retry"), Some(json!({})))
        .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Cancelling a run cancels its queued jobs; nothing is left to claim.
    let (s, manual) = env
        .call(
            &bob,
            "POST",
            "/api/v1/projects/proj/repos/app/runs",
            Some(json!({"branch": "main"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{manual}");
    let manual_path = format!("/api/v1/projects/proj/repos/app/runs/{}", manual["number"]);
    env.call(
        &bob,
        "POST",
        &format!("{manual_path}/cancel"),
        Some(json!({})),
    )
    .await;
    let cancelled = env.call(&bob, "GET", &manual_path, None).await.1;
    assert_eq!(cancelled["status"], "cancelled", "{cancelled}");

    // Schedules.
    let schedules = "/api/v1/projects/proj/repos/app/schedules";
    let (s, _) = env
        .call(
            &alice,
            "POST",
            schedules,
            Some(json!({"name": "nightly", "cron": "0 25 * * *", "branch": "main"})),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = env
        .call(
            &bob,
            "POST",
            schedules,
            Some(json!({"name": "nightly", "cron": "0 3 * * *", "branch": "main"})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "admins manage schedules");
    let (s, sched) = env
        .call(
            &alice,
            "POST",
            schedules,
            Some(json!({"name": "nightly", "cron": "0 3 * * *", "branch": "main"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{sched}");
    assert!(sched["nextRunAt"].is_i64());
    let (s, scheduled) = env
        .call(
            &bob,
            "POST",
            &format!("{schedules}/{}/run", sched["id"]),
            Some(json!({})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{scheduled}");
    assert_eq!(scheduled["event"], "schedule");
    let (_, list) = env.call(&bob, "GET", schedules, None).await;
    assert_eq!(list[0]["lastRun"], scheduled["number"]);
    let (s, paused) = env
        .call(
            &alice,
            "PUT",
            &format!("{schedules}/{}", sched["id"]),
            Some(json!({"name": "nightly", "cron": "@daily", "branch": "main", "active": false})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{paused}");
    assert!(paused["nextRunAt"].is_null());

    // A broken pipeline makes a failed run that says why.
    commit_and_push(
        w,
        &remote("app"),
        "broken",
        &[(
            ".bytewharf/pipeline.yaml",
            "image: alpine:3\njobs:\n  a: {needs: [b], steps: [{name: a, run: a}]}\n  b: {needs: [a], steps: [{name: b, run: b}]}\n",
        )],
        "cycle",
    )
    .await;
    let runs = wait_for(&env, &alice, "/api/v1/projects/proj/repos/app/runs", |r| {
        r.as_array()
            .is_some_and(|a| a.iter().any(|r| r["branch"] == "broken"))
    })
    .await;
    let broken = runs
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["branch"] == "broken")
        .unwrap();
    assert_eq!(broken["status"], "error");
    assert!(
        broken["error"].as_str().unwrap().contains("cycle"),
        "{broken}"
    );
}

// ---------------------------------------------------------------------------------------------
// Build execution: runner labels, artifacts, caches, test reports, parallel jobs, debug runs,
// notifications, the runner fleet and the pipeline editor

/// A tar archive of regular files, as `docker cp` would send.
fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, body) in files {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000644\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", body.len()).as_bytes());
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        out.extend_from_slice(&h);
        out.extend_from_slice(body);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.extend_from_slice(&[0u8; 1024]);
    out
}

async fn job_put(env: &Env, token: &str, path: &str, body: Vec<u8>) -> StatusCode {
    Client::new()
        .put(format!("{}/api/v1/runner/job{path}", env.url))
        .bearer_auth(token)
        .header("X-Bytewharf-Request", "1")
        .body(body)
        .send()
        .await
        .unwrap()
        .status()
}

async fn claim_with(env: &Env, runner: &str, labels: &[&str]) -> Value {
    let (s, job) = runner_call(env, runner, "/claim", Some(json!({"labels": labels}))).await;
    assert_eq!(s, StatusCode::OK, "expected a job: {job}");
    job
}

const BUILD_PIPELINE: &str = r#"
image: alpine:3
jobs:
  build:
    runs_on: [linux]
    resources: {cpus: "2", memory: 1g}
    steps: [{name: build, run: make}]
    artifacts: {paths: [out/dist], expire_in_days: 3}
    cache: {key: "deps-${{ hashFiles('deps.lock') }}", paths: [.deps], restore_keys: [deps-]}
    reports: {junit: [reports]}
  test:
    needs: [build]
    parallel: 2
    steps: [{name: test, run: "make test"}]
"#;

const JUNIT: &str = r#"<testsuite name="unit">
  <testcase classname="core" name="adds" time="0.5"/>
  <testcase classname="core" name="divides"><failure message="boom"/></testcase>
  <testcase classname="core" name="later"><skipped/></testcase>
</testsuite>"#;

#[tokio::test(flavor = "multi_thread")]
async fn build_execution() {
    let env = start(true).await;
    let alice = env.signup("alice").await;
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
    let (_, runner) = env
        .call(
            &alice,
            "POST",
            "/api/v1/admin/runners",
            Some(json!({"name": "r"})),
        )
        .await;
    let runner = runner["token"].as_str().unwrap().to_string();
    let host = env.url.trim_start_matches("http://").to_string();
    let token = user_token(&env, &alice).await;
    let remote = format!("http://alice:{token}@{host}/git/proj/app.git");
    let base = "/api/v1/projects/proj/repos/app";

    // The editor previews a pipeline before it is committed.
    let (s, preview) = env
        .call(
            &alice,
            "POST",
            &format!("{base}/pipeline/validate"),
            Some(json!({"source": BUILD_PIPELINE})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{preview}");
    assert_eq!(preview["error"], Value::Null, "{preview}");
    let names: Vec<&str> = preview["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|j| j["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["build", "test 1/2", "test 2/2"]);
    assert_eq!(preview["jobs"][0]["runsOn"], json!(["linux"]));
    let (_, bad) = env
        .call(
            &alice,
            "POST",
            &format!("{base}/pipeline/validate"),
            Some(json!({"source": "jobs:\n  a: {parallel: 99, steps: [{name: a, run: a, image: x}]}\n"})),
        )
        .await;
    assert!(bad["error"].as_str().unwrap().contains("parallel"), "{bad}");

    let work = tempfile::tempdir().unwrap();
    let w = work.path();
    git(w, &["init", "-q", "-b", "main"]).unwrap();
    commit_and_push(w, &remote, "main", &[("deps.lock", "v1\n")], "init").await;
    // The editor commits the pipeline, which starts run #1.
    let head = env
        .call(&alice, "GET", &format!("{base}/branches"), None)
        .await
        .1[0]["commit"]
        .as_str()
        .unwrap()
        .to_string();
    let edit = json!({
        "branch": "main", "path": ".bytewharf/pipeline.yaml", "content": BUILD_PIPELINE,
        "message": "Add a pipeline", "baseSha": head,
    });
    let (s, committed) = env
        .call(&alice, "PUT", &format!("{base}/files"), Some(edit.clone()))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{committed}");
    let (s, _) = env
        .call(&alice, "PUT", &format!("{base}/files"), Some(edit))
        .await;
    assert_eq!(s, StatusCode::CONFLICT, "the branch moved");
    let run1 = format!("{base}/runs/1");
    let run = wait_for(&env, &alice, &run1, |r| r["jobs"].is_array()).await;
    assert_eq!(run["commitSha"], committed["commit"]);

    // The build job needs a linux runner: the queue says no runner can take it yet.
    let (_, queue) = env
        .call(&alice, "GET", "/api/v1/admin/runners/queue", None)
        .await;
    assert_eq!(queue["queued"], 1, "{queue}");
    assert_eq!(queue["byLabels"][0]["labels"], json!(["linux"]));
    assert_eq!(queue["byLabels"][0]["runners"], 0);
    let res = Client::new()
        .get(format!("{}/api/v1/runner/queue", env.url))
        .bearer_auth(&runner)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "autoscalers read the queue");

    let build = claim_with(&env, &runner, &["linux", "x64"]).await;
    assert_eq!(build["jobName"], "build");
    assert_eq!(build["resources"], json!({"cpus": "2", "memory": "1g"}));
    assert_eq!(build["artifacts"]["paths"], json!(["out/dist"]));
    assert_eq!(build["reports"], json!(["reports"]));
    let key = build["cache"]["key"].as_str().unwrap().to_string();
    assert!(key.starts_with("deps-") && key.len() == 37, "{key}");
    assert_eq!(build["cache"]["restored"], Value::Null);
    assert_eq!(build["downloads"], json!([]));
    let (_, runners) = env.call(&alice, "GET", "/api/v1/admin/runners", None).await;
    assert_eq!(runners[0]["labels"], json!(["linux", "x64"]));
    assert_eq!(runners[0]["online"], true);
    assert_eq!(runners[0]["jobs"][0]["job"], "build");

    let bt = build["jobToken"].as_str().unwrap();
    let dist = tar_of(&[("dist/app.bin", b"binary!")]);
    assert_eq!(
        job_put(&env, bt, "/artifacts/0", dist.clone()).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        job_put(&env, bt, "/artifacts/5", dist.clone()).await,
        StatusCode::BAD_REQUEST
    );
    let report = tar_of(&[("reports/unit.xml", JUNIT.as_bytes())]);
    assert_eq!(
        job_put(&env, bt, "/reports/0", report).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        job_put(
            &env,
            bt,
            "/reports/0",
            tar_of(&[("r.xml", b"<testsuite><testcase")])
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    let (s, begin) = runner_call(&env, bt, "/job/cache", None).await;
    assert_eq!(
        (s, &begin["upload"]),
        (StatusCode::OK, &json!(true)),
        "{begin}"
    );
    let deps = tar_of(&[(".deps/lib.a", b"cached")]);
    assert_eq!(
        job_put(&env, bt, "/cache/0", deps.clone()).await,
        StatusCode::NO_CONTENT
    );
    let (s, _) = runner_call(&env, bt, "/job/cache/done", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    complete(&env, &build, "success").await;

    // The parallel test jobs get the build's artifact.
    let mut shards = Vec::new();
    for _ in 0..2 {
        shards.push(claim_with(&env, &runner, &["linux", "x64"]).await);
    }
    shards.sort_by_key(|j| j["jobName"].as_str().unwrap().to_string());
    assert_eq!(shards[0]["jobName"], "test 1/2");
    assert_eq!(shards[1]["steps"][0]["env"]["BYTEWHARF_NODE_INDEX"], "1");
    assert_eq!(shards[1]["steps"][0]["env"]["BYTEWHARF_NODE_TOTAL"], "2");
    let dl = &shards[0]["downloads"][0];
    assert_eq!(
        (dl["path"].as_str(), dl["kind"].as_str()),
        (Some("out/dist"), Some("artifact"))
    );
    let got = Client::new()
        .get(format!("{}/api/v1/runner/job/files/{}", env.url, dl["id"]))
        .bearer_auth(shards[0]["jobToken"].as_str().unwrap())
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    assert_eq!(got.as_ref(), dist.as_slice());
    complete(&env, &shards[0], "success").await;
    complete(&env, &shards[1], "failure").await;
    let run = wait_for(&env, &alice, &run1, |r| r["status"] == "failure").await;
    assert_eq!(job_named(&run, "build")["runsOn"], json!(["linux"]));

    // People see the artifacts and test results.
    let (_, arts) = env
        .call(&alice, "GET", &format!("{run1}/artifacts"), None)
        .await;
    assert_eq!(arts[0]["job"], "build");
    assert_eq!(arts[0]["available"], true);
    let res = alice
        .get(format!("{}{run1}/artifacts/{}", env.url, arts[0]["id"]))
        .send()
        .await
        .unwrap();
    assert!(
        res.headers()["content-disposition"]
            .to_str()
            .unwrap()
            .contains("1-build-dist.tar")
    );
    assert_eq!(res.bytes().await.unwrap().as_ref(), dist.as_slice());
    let (_, tests) = env
        .call(&alice, "GET", &format!("{run1}/tests"), None)
        .await;
    assert_eq!(
        tests["summary"],
        json!({"total": 3, "passed": 1, "failed": 1, "skipped": 1, "flaky": 0, "durationMs": 500})
    );
    assert_eq!(tests["tests"][0]["name"], "divides");
    assert_eq!(tests["tests"][0]["message"], "boom");

    // The pusher hears that the run failed.
    let (_, notes) = env
        .call(&alice, "GET", "/api/v1/user/notifications", None)
        .await;
    assert_eq!(notes["unread"], 1, "{notes}");
    assert_eq!(notes["items"][0]["kind"], "run_failed");
    assert_eq!(notes["items"][0]["link"], "/proj/app/pipelines/1");
    env.call(
        &alice,
        "POST",
        "/api/v1/user/notifications/read",
        Some(json!({})),
    )
    .await;
    let (_, notes) = env
        .call(&alice, "GET", "/api/v1/user/notifications", None)
        .await;
    assert_eq!(notes["unread"], 0);

    // Retrying in debug mode.
    let (s, _) = env
        .call(
            &alice,
            "POST",
            &format!("{run1}/retry"),
            Some(json!({"debug": true})),
        )
        .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let retried = claim_with(&env, &runner, &["linux"]).await;
    assert_eq!(retried["jobName"], "test 2/2");
    assert_eq!(retried["debug"], true);
    assert_eq!(retried["steps"][0]["env"]["BYTEWHARF_DEBUG"], "1");
    complete(&env, &retried, "success").await;
    wait_for(&env, &alice, &run1, |r| r["status"] == "success").await;
    let (_, notes) = env
        .call(&alice, "GET", "/api/v1/user/notifications", None)
        .await;
    assert_eq!(notes["items"][0]["kind"], "run_fixed", "{notes}");

    // A second run restores the cache by its exact key; a changed lock file falls back to the
    // restore key's prefix.
    let (s, run2) = env
        .call(
            &alice,
            "POST",
            &format!("{base}/runs"),
            Some(json!({"branch": "main"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{run2}");
    let build2 = claim_with(&env, &runner, &["linux"]).await;
    assert_eq!(build2["cache"]["exact"], true);
    assert_eq!(build2["cache"]["restored"], key.as_str());
    assert_eq!(build2["downloads"][0]["kind"], "cache");
    assert_eq!(build2["downloads"][0]["path"], ".deps");
    env.call(
        &alice,
        "POST",
        &format!("{base}/runs/2/cancel"),
        Some(json!({})),
    )
    .await;
    complete(&env, &build2, "cancelled").await;
    let (s, body) = env
        .call(
            &alice,
            "PUT",
            &format!("{base}/files"),
            Some(
                json!({"branch": "main", "newBranch": "dev", "path": "deps.lock",
                        "content": "v2
", "message": "bump"}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    let build3 = claim_with(&env, &runner, &["linux"]).await;
    assert_eq!(build3["cache"]["exact"], false);
    assert_eq!(build3["cache"]["restored"], key.as_str());
    assert_ne!(build3["cache"]["key"], key.as_str());
    let (_, caches) = env
        .call(&alice, "GET", &format!("{base}/caches"), None)
        .await;
    assert_eq!(caches[0]["key"], key.as_str());
    assert_eq!(caches[0]["complete"], true);
    let (s, _) = env
        .call(
            &alice,
            "DELETE",
            &format!("{base}/caches/{}", caches[0]["id"]),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // Test history across runs.
    let (_, summary) = env
        .call(&alice, "GET", &format!("{base}/tests"), None)
        .await;
    let divides = summary
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "divides")
        .unwrap();
    assert_eq!(divides["failures"], 1);
    let (_, history) = env
        .call(
            &alice,
            "GET",
            &format!("{base}/tests/history?classname=core&name=divides"),
            None,
        )
        .await;
    assert_eq!(history[0]["runNumber"], 1);
    assert_eq!(history[0]["status"], "failed");

    // A paused runner gets no work, and protected branches refuse edits from the browser.
    let id = runners[0]["id"].as_i64().unwrap();
    let (s, paused) = env
        .call(
            &alice,
            "PUT",
            &format!("/api/v1/admin/runners/{id}"),
            Some(json!({"paused": true})),
        )
        .await;
    assert_eq!((s, &paused["paused"]), (StatusCode::OK, &json!(true)));
    env.call(
        &alice,
        "POST",
        &format!("{base}/branch-rules"),
        Some(rule("main", json!({"requirePullRequest": true}))),
    )
    .await;
    let (s, body) = env
        .call(
            &alice,
            "PUT",
            &format!("{base}/files"),
            Some(json!({"branch": "main", "path": "README.md", "content": "hi", "message": "m"})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    let (s, body) = env
        .call(
            &alice,
            "PUT",
            &format!("{base}/files"),
            Some(
                json!({"branch": "main", "path": "README.md", "content": "hi", "message": "m",
                        "newBranch": "docs"}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    assert_eq!(body["branch"], "docs");
}

/// A client that gives up on "create repository" mid-request must not leave a repository
/// whose row exists without its git directory.
#[tokio::test]
async fn repository_creation_survives_abandoned_requests() {
    let env = start(true).await;
    let c = browser();
    env.call(
        &c,
        "POST",
        "/api/v1/auth/signup",
        Some(json!({ "username": "ann", "email": "ann@example.com", "password": "correct horse battery staple" })),
    )
    .await;
    env.call(&c, "POST", "/api/v1/projects", Some(json!({ "slug": "p" })))
        .await;
    let cookie = c.clone();
    for i in 0..80u64 {
        // Give up after a varying delay, often while the server is still creating it.
        let _ = cookie
            .post(format!("{}/api/v1/projects/p/repos", env.url))
            .json(&json!({ "slug": format!("r{i}") }))
            .timeout(std::time::Duration::from_micros(500 + i * 1000))
            .send()
            .await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let (st, repos) = env.call(&c, "GET", "/api/v1/projects/p/repos", None).await;
    assert_eq!(st, StatusCode::OK, "{repos}");
    for r in repos.as_array().unwrap() {
        let slug = r["slug"].as_str().unwrap();
        let (st, v) = env
            .call(&c, "GET", &format!("/api/v1/projects/p/repos/{slug}"), None)
            .await;
        assert_eq!(st, StatusCode::OK, "{slug}: {v}");
    }
}

//! End-to-end tests of the last four roadmap items, with real `bytewharf-runner` processes:
//! 1. Git LFS file locking (create, conflict, list, verify ours/theirs, unlock, force-unlock).
//! 2. Host (`shell`) runners: steps without containers, artifacts passed between jobs, a clean
//!    step environment, and claim filtering by executor.
//! 3. The built-in autoscaler: starts an ephemeral runner for queued work, retires it afterwards.
//! 4. The shared image cache: blobs verified by digest, served to other runners and, with
//!    Docker, an image one runner shared loaded by a runner that does not have it.

use std::time::Duration;

use bytewharf::config::Config;
use bytewharf::server::{AppState, pipeline_maintenance, router};
use bytewharf::store::Store;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const RUNNER: &str = env!("CARGO_BIN_EXE_bytewharf-runner");
const PASSWORD: &str = "StrongPass!123";

struct Env {
    url: String,
    dir: tempfile::TempDir,
}

async fn start() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let mut config = Config::for_tests(dir.path(), &url, true);
    config.runner_binary = Some(RUNNER.into());
    let store = Store::open(&config.database_path()).unwrap();
    let state = AppState::new(config, store).unwrap();
    // The background loop that runs the autoscaler, as `bytewharf` runs it.
    tokio::spawn(pipeline_maintenance(state.clone()));
    let app = router(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env { url, dir }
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
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let bytes = resp.bytes().await.unwrap();
        let val = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()))
        };
        (status, val)
    }

    async fn ok(&self, c: &Client, method: &str, path: &str, body: Option<Value>) -> Value {
        let (st, v) = self.call(c, method, path, body).await;
        assert!(st.is_success(), "{method} {path} -> {st}: {v}");
        v
    }

    /// Starts a runner process; it is killed when the guard drops.
    fn runner(&self, token: &str, executor: &str, labels: &str) -> RunnerProcess {
        let log = self
            .dir
            .path()
            .join(format!("runner-{executor}-{}.log", &token[4..12]));
        let child = std::process::Command::new(RUNNER)
            .env("BYTEWHARF_URL", &self.url)
            .env("BYTEWHARF_RUNNER_TOKEN", token)
            .env("BYTEWHARF_RUNNER_EXECUTOR", executor)
            .env("BYTEWHARF_RUNNER_LABELS", labels)
            .stdout(std::fs::File::create(&log).unwrap())
            .stderr(std::fs::File::create(log.with_extension("err")).unwrap())
            .spawn()
            .unwrap();
        RunnerProcess(child)
    }

    async fn wait_run(&self, c: &Client, base: &str, n: i64) -> Value {
        for _ in 0..600 {
            let run = self.ok(c, "GET", &format!("{base}/runs/{n}"), None).await;
            if !matches!(run["status"].as_str(), Some("queued" | "running")) {
                return run;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        panic!("run {n} did not finish");
    }

    async fn step_log(&self, c: &Client, base: &str, run: &Value, name: &str) -> String {
        let idx = run["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == name)
            .unwrap_or_else(|| panic!("no step {name}: {run}"))["idx"]
            .as_i64()
            .unwrap();
        let log = self
            .ok(
                c,
                "GET",
                &format!("{base}/runs/{}/steps/{idx}/log?offset=0", run["number"]),
                None,
            )
            .await;
        log["content"].as_str().unwrap_or_default().to_string()
    }
}

struct RunnerProcess(std::process::Child);
impl Drop for RunnerProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn register_user(env: &Env, username: &str) -> Client {
    let c = browser();
    env.ok(
        &c,
        "POST",
        "/api/v1/auth/signup",
        Some(json!({ "username": username, "email": format!("{username}@example.com"), "password": PASSWORD })),
    )
    .await;
    c
}

async fn commit(env: &Env, c: &Client, project: &str, repo: &str, path: &str, content: &str) {
    env.ok(
        c,
        "PUT",
        &format!("/api/v1/projects/{project}/repos/{repo}/files"),
        Some(json!({ "branch": "main", "path": path, "content": content, "message": format!("update {path}") })),
    )
    .await;
}

#[tokio::test]
async fn lfs_file_locking() {
    let env = start().await;
    let alice = register_user(&env, "alice").await;
    let bob = register_user(&env, "bob").await;
    env.ok(
        &alice,
        "POST",
        "/api/v1/projects",
        Some(json!({ "slug": "game-studio", "name": "Game Studio" })),
    )
    .await;
    env.ok(
        &alice,
        "PUT",
        "/api/v1/projects/game-studio/members/bob",
        Some(json!({ "role": "writer" })),
    )
    .await;
    env.ok(
        &alice,
        "POST",
        "/api/v1/projects/game-studio/repos",
        Some(json!({ "slug": "engine" })),
    )
    .await;

    let lock_url = format!("{}/git/game-studio/engine.git/info/lfs/locks", env.url);
    let plain = Client::new();
    let res = plain
        .post(&lock_url)
        .basic_auth("bob", Some(PASSWORD))
        .json(&json!({ "path": "assets/hero.blend", "ref": { "name": "refs/heads/main" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let created: Value = res.json().await.unwrap();
    let lock_id = created["lock"]["id"].as_str().unwrap().to_string();
    assert_eq!(created["lock"]["owner"]["name"], "bob");
    assert_eq!(created["lock"]["path"], "assets/hero.blend");

    // Someone else locking the same path gets 409 and the existing lock.
    let conflict = plain
        .post(&lock_url)
        .basic_auth("alice", Some(PASSWORD))
        .json(&json!({ "path": "assets/hero.blend" }))
        .send()
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    let conflict: Value = conflict.json().await.unwrap();
    assert_eq!(conflict["lock"]["id"], lock_id);

    // Verify splits locks into ours and theirs.
    for (user, ours, theirs) in [("alice", 0, 1), ("bob", 1, 0)] {
        let v: Value = plain
            .post(format!("{lock_url}/verify"))
            .basic_auth(user, Some(PASSWORD))
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(v["ours"].as_array().unwrap().len(), ours, "{user}: {v}");
        assert_eq!(v["theirs"].as_array().unwrap().len(), theirs, "{user}: {v}");
    }

    // Unlocking someone else's lock needs force, which a project admin has.
    let unlock_url = format!("{lock_url}/{lock_id}/unlock");
    let denied = plain
        .post(&unlock_url)
        .basic_auth("alice", Some(PASSWORD))
        .json(&json!({ "force": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let forced = plain
        .post(&unlock_url)
        .basic_auth("alice", Some(PASSWORD))
        .json(&json!({ "force": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(forced.status(), StatusCode::OK);

    // The same locks through the web API.
    let rest = env
        .ok(
            &alice,
            "POST",
            "/api/v1/projects/game-studio/repos/engine/lfs/locks",
            Some(json!({ "path": "assets/map.pak", "refName": "main" })),
        )
        .await;
    let rest_id = rest["lock"]["id"].as_str().unwrap().to_string();
    let listed = env
        .ok(
            &bob,
            "GET",
            "/api/v1/projects/game-studio/repos/engine/lfs/locks",
            None,
        )
        .await;
    assert_eq!(listed["locks"].as_array().unwrap().len(), 1);
    env.ok(
        &alice,
        "DELETE",
        &format!("/api/v1/projects/game-studio/repos/engine/lfs/locks/{rest_id}?force=false"),
        None,
    )
    .await;
}

#[tokio::test]
async fn host_runner_and_builtin_autoscaler() {
    let env = start().await;
    let alice = register_user(&env, "alice").await;
    env.ok(
        &alice,
        "POST",
        "/api/v1/projects",
        Some(json!({ "slug": "tools", "name": "Tools" })),
    )
    .await;
    env.ok(
        &alice,
        "POST",
        "/api/v1/projects/tools/repos",
        Some(json!({ "slug": "cli" })),
    )
    .await;
    let base = "/api/v1/projects/tools/repos/cli";

    // Host jobs: no image, an artifact handed from one job to the next, and a step
    // environment without the runner's own variables.
    commit(
        &env,
        &alice,
        "tools",
        "cli",
        ".bytewharf/pipeline.yaml",
        r#"jobs:
  build:
    executor: shell
    artifacts: {paths: [out]}
    steps:
      - name: build
        run: |
          mkdir -p out
          echo "built by $BYTEWHARF_EXECUTOR" > out/result.txt
          echo "runner token: ${BYTEWHARF_RUNNER_TOKEN:-hidden}"
  check:
    executor: shell
    needs: [build]
    steps:
      - name: check
        run: cat out/result.txt
"#,
    )
    .await;

    // A Docker runner never claims a host job.
    let docker_reg = env
        .ok(
            &alice,
            "POST",
            "/api/v1/admin/runners",
            Some(json!({ "name": "box", "executor": "docker" })),
        )
        .await;
    let claim = Client::new()
        .post(format!("{}/api/v1/runner/claim", env.url))
        .bearer_auth(docker_reg["token"].as_str().unwrap())
        .header("X-Bytewharf-Request", "1")
        .json(&json!({ "labels": [], "version": "test", "capacity": 1, "executor": "docker" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        claim.status(),
        StatusCode::NO_CONTENT,
        "{:?}",
        claim.text().await
    );

    let shell_reg = env
        .ok(
            &alice,
            "POST",
            "/api/v1/admin/runners",
            Some(json!({ "name": "host-1", "executor": "shell" })),
        )
        .await;
    assert_eq!(shell_reg["runner"]["executor"], "shell");
    let host = env.runner(shell_reg["token"].as_str().unwrap(), "shell", "");
    let run = env.wait_run(&alice, base, 1).await;
    assert_eq!(run["status"], "success", "{run}");
    let build_log = env.step_log(&alice, base, &run, "build").await;
    assert!(build_log.contains("runner token: hidden"), "{build_log}");
    let check_log = env.step_log(&alice, base, &run, "check").await;
    assert!(check_log.contains("built by shell"), "{check_log}");
    drop(host);

    // The built-in autoscaler: a policy without a provisioning webhook starts runners itself.
    commit(
        &env,
        &alice,
        "tools",
        "cli",
        ".bytewharf/pipeline.yaml",
        r#"jobs:
  nightly:
    executor: shell
    runs_on: [burst]
    steps:
      - name: nightly
        run: echo "ran on an autoscaled runner"
  report:
    executor: shell
    runs_on: [burst]
    needs: [nightly]
    steps:
      - name: report
        run: echo "second job, second runner"
"#,
    )
    .await;
    env.ok(
        &alice,
        "POST",
        "/api/v1/admin/runners/autoscaler/policies",
        Some(json!({
            "name": "burst",
            "labels": ["burst"],
            "executor": "shell",
            "minRunners": 0,
            "maxRunners": 2,
            "targetJobsPerRunner": 1,
            "cooldownSeconds": 0,
            "enabled": true
        })),
    )
    .await;
    // No manual tick: the server's background loop notices both queued jobs in turn, each
    // after the previous one-job runner has exited.
    let run = env.wait_run(&alice, base, 2).await;
    assert_eq!(run["status"], "success", "{run}");
    let log = env.step_log(&alice, base, &run, "nightly").await;
    assert!(log.contains("ran on an autoscaled runner"), "{log}");
    let log = env.step_log(&alice, base, &run, "report").await;
    assert!(log.contains("second job, second runner"), "{log}");
    let overview = env
        .ok(&alice, "GET", "/api/v1/admin/runners/autoscaler", None)
        .await;
    let ups = overview["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["action"] == "scale_up")
        .count();
    assert!(ups >= 2, "{overview}");

    // The ephemeral runner exits after its job; the next cycle retires it.
    let mut retired = false;
    for _ in 0..100 {
        env.ok(
            &alice,
            "POST",
            "/api/v1/admin/runners/autoscaler/tick",
            Some(json!({})),
        )
        .await;
        let overview = env
            .ok(&alice, "GET", "/api/v1/admin/runners/autoscaler", None)
            .await;
        if overview["managedRunners"]
            .as_array()
            .is_some_and(|m| m.is_empty())
        {
            retired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(retired, "the autoscaled runner was not retired");
}

fn docker_available() -> bool {
    std::process::Command::new("docker")
        .args(["version", "--format", "{{.Server.Version}}"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn docker(args: &[&str]) -> bool {
    std::process::Command::new("docker")
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

#[tokio::test]
async fn shared_image_cache() {
    let env = start().await;
    let alice = register_user(&env, "alice").await;
    env.ok(
        &alice,
        "POST",
        "/api/v1/projects",
        Some(json!({ "slug": "app", "name": "App" })),
    )
    .await;
    env.ok(
        &alice,
        "POST",
        "/api/v1/projects/app/repos",
        Some(json!({ "slug": "web" })),
    )
    .await;
    let base = "/api/v1/projects/app/repos/web";

    // Blobs are checked against their digest and served to jobs of the same project.
    commit(
        &env,
        &alice,
        "app",
        "web",
        ".bytewharf/pipeline.yaml",
        "jobs:\n  a:\n    executor: shell\n    steps: [{name: a, run: 'true'}]\n",
    )
    .await;
    let reg = env
        .ok(
            &alice,
            "POST",
            "/api/v1/admin/runners",
            Some(json!({ "name": "manual", "executor": "shell" })),
        )
        .await;
    let plain = Client::new();
    let job: Value = plain
        .post(format!("{}/api/v1/runner/claim", env.url))
        .bearer_auth(reg["token"].as_str().unwrap())
        .header("X-Bytewharf-Request", "1")
        .json(&json!({ "labels": [], "version": "test", "capacity": 1, "executor": "shell" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let job_token = job["jobToken"].as_str().unwrap().to_string();
    let blob = b"an image archive".to_vec();
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&blob)));
    let put = |d: String| {
        plain
            .put(format!(
                "{}/api/v1/runner/job/layer-cache/image%3Atest%2Fapp%3A1/{d}",
                env.url
            ))
            .bearer_auth(&job_token)
            .header("X-Bytewharf-Request", "1")
            .body(blob.clone())
            .send()
    };
    assert_eq!(
        put(format!("sha256:{}", "0".repeat(64)))
            .await
            .unwrap()
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        put(digest.clone()).await.unwrap().status(),
        StatusCode::CREATED
    );
    let listed: Value = plain
        .get(format!(
            "{}/api/v1/runner/job/layer-cache?scope=image%3Atest%2Fapp%3A1",
            env.url
        ))
        .bearer_auth(&job_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed["layers"][0]["layerDigest"], digest, "{listed}");
    let got = plain
        .get(format!(
            "{}/api/v1/runner/job/layer-cache/blobs/{digest}",
            env.url
        ))
        .bearer_auth(&job_token)
        .send()
        .await
        .unwrap();
    assert_eq!(got.status(), StatusCode::OK);
    assert_eq!(got.bytes().await.unwrap().as_ref(), blob.as_slice());
    let cache = env
        .ok(&alice, "GET", "/api/v1/projects/app/layer-cache", None)
        .await;
    assert_eq!(cache["totalHits"], 1);
    let finish = plain
        .post(format!("{}/api/v1/runner/job/finish", env.url))
        .bearer_auth(&job_token)
        .header("X-Bytewharf-Request", "1")
        .json(&json!({ "status": "success", "error": "" }))
        .send()
        .await
        .unwrap();
    assert!(finish.status().is_success());
    let entry = cache["entries"][0]["id"].as_i64().unwrap();
    env.ok(
        &alice,
        "DELETE",
        &format!("/api/v1/projects/app/layer-cache/{entry}"),
        None,
    )
    .await;

    if !docker_available() {
        eprintln!("skipping the Docker part: Docker is not available");
        return;
    }
    // An image that exists on no registry: the first job's runner has it locally and shares
    // it; after it is removed, the second job's runner can only get it from the cache.
    let image = format!("bytewharf-cache-test:{}", std::process::id());
    assert!(docker(&["pull", "-q", "alpine:3"]), "pull alpine:3");
    assert!(docker(&["tag", "alpine:3", &image]));
    let pipeline = format!(
        "jobs:\n  t:\n    image: {image}\n    steps: [{{name: t, run: 'echo from the cached image'}}]\n"
    );
    commit(
        &env,
        &alice,
        "app",
        "web",
        ".bytewharf/pipeline.yaml",
        &pipeline,
    )
    .await;
    let docker_reg = env
        .ok(
            &alice,
            "POST",
            "/api/v1/admin/runners",
            Some(json!({ "name": "d1", "executor": "docker" })),
        )
        .await;
    let runner = env.runner(docker_reg["token"].as_str().unwrap(), "docker", "");
    let first = env.wait_run(&alice, base, 2).await;
    assert_eq!(first["status"], "success", "{first}");
    let cache = env
        .ok(&alice, "GET", "/api/v1/projects/app/layer-cache", None)
        .await;
    assert_eq!(cache["entries"].as_array().unwrap().len(), 1, "{cache}");

    assert!(docker(&["rmi", &image]));
    commit(&env, &alice, "app", "web", "README.md", "again\n").await;
    let second = env.wait_run(&alice, base, 3).await;
    drop(runner);
    let _ = docker(&["rmi", &image]);
    assert_eq!(second["status"], "success", "{second}");
    let log = env.step_log(&alice, base, &second, "t").await;
    assert!(log.contains("from the cached image"), "{log}");
    let cache = env
        .ok(&alice, "GET", "/api/v1/projects/app/layer-cache", None)
        .await;
    assert_eq!(cache["totalHits"], 1, "{cache}");
}

/// Claims a job as a runner would; `sandbox` is what an isolated runner reports.
async fn claim_as(env: &Env, token: &str, sandbox: &str) -> (StatusCode, Value) {
    claim_with(env, token, "docker", sandbox).await
}

async fn claim_with(env: &Env, token: &str, executor: &str, sandbox: &str) -> (StatusCode, Value) {
    let res = Client::new()
        .post(format!("{}/api/v1/runner/claim", env.url))
        .bearer_auth(token)
        .header("X-Bytewharf-Request", "1")
        .json(&json!({ "labels": [], "version": "test", "capacity": 1, "executor": executor, "sandbox": sandbox }))
        .send()
        .await
        .unwrap();
    let status = res.status();
    let body = res.json().await.unwrap_or(Value::Null);
    (status, body)
}

#[tokio::test]
async fn isolated_runners_take_untrusted_projects_jobs() {
    let env = start().await;
    let admin = register_user(&env, "admin").await;
    let stranger = register_user(&env, "stranger").await;
    let pipeline = "image: alpine:3\nsteps:\n  - name: build\n    run: echo hi\n";
    for (who, project) in [(&admin, "inhouse"), (&stranger, "public")] {
        env.ok(
            who,
            "POST",
            "/api/v1/projects",
            Some(json!({ "slug": project })),
        )
        .await;
        env.ok(
            who,
            "POST",
            &format!("/api/v1/projects/{project}/repos"),
            Some(json!({ "slug": "app" })),
        )
        .await;
    }
    let inhouse = env
        .ok(&admin, "GET", "/api/v1/projects/inhouse", None)
        .await["id"]
        .clone();

    // Only site admins decide where pipelines run.
    let (st, _) = env
        .call(
            &stranger,
            "PATCH",
            "/api/v1/admin/settings",
            Some(json!({ "requireIsolatedRunners": false })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let settings = env
        .ok(
            &admin,
            "PATCH",
            "/api/v1/admin/settings",
            Some(json!({ "requireIsolatedRunners": true, "trustedRunnerProjects": [inhouse] })),
        )
        .await;
    assert_eq!(settings["requireIsolatedRunners"], true);

    commit(
        &env,
        &admin,
        "inhouse",
        "app",
        ".bytewharf/pipeline.yaml",
        pipeline,
    )
    .await;
    commit(
        &env,
        &stranger,
        "public",
        "app",
        ".bytewharf/pipeline.yaml",
        pipeline,
    )
    .await;

    let register = |name: &'static str, isolated: bool| {
        let env = &env;
        let admin = &admin;
        async move {
            let reg = env
                .ok(
                    admin,
                    "POST",
                    "/api/v1/admin/runners",
                    Some(json!({ "name": name, "isolated": isolated })),
                )
                .await;
            assert_eq!(reg["runner"]["isolated"], isolated);
            (
                reg["token"].as_str().unwrap().to_string(),
                reg["runner"]["id"].as_i64().unwrap(),
            )
        }
    };
    let (trusted_token, _) = register("in-house", false).await;
    let (sandbox_token, sandbox_id) = register("sandbox", false).await;
    // An admin marks a runner isolated after setting up its machine.
    let updated = env
        .ok(
            &admin,
            "PUT",
            &format!("/api/v1/admin/runners/{sandbox_id}"),
            Some(json!({ "isolated": true })),
        )
        .await;
    assert_eq!(updated["isolated"], true);
    assert_eq!(updated["paused"], false);

    // The in-house runner takes the trusted project's job...
    let (st, job) = claim_as(&env, &trusted_token, "").await;
    assert_eq!(st, StatusCode::OK, "{job}");
    assert_eq!(job["repo"], "inhouse/app", "{job}");
    // ...but never the stranger's. Nor does the isolated runner while it is not running in
    // isolated mode (a machine set up wrong).
    let (trusted_again, unsandboxed) = tokio::join!(
        claim_as(&env, &trusted_token, ""),
        claim_as(&env, &sandbox_token, ""),
    );
    assert_eq!(
        trusted_again.0,
        StatusCode::NO_CONTENT,
        "{}",
        trusted_again.1
    );
    assert_eq!(unsandboxed.0, StatusCode::NO_CONTENT, "{}", unsandboxed.1);
    // In isolated mode it does.
    let (st, job) = claim_as(&env, &sandbox_token, "runsc").await;
    assert_eq!(st, StatusCode::OK, "{job}");
    assert_eq!(job["repo"], "public/app", "{job}");

    // The built-in autoscaler starts runners on the server's machine: never isolated.
    let (st, body) = env
        .call(
            &admin,
            "POST",
            "/api/v1/admin/runners/autoscaler/policies",
            Some(json!({ "name": "burst", "isolated": true })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn disposable_machines_get_untrusted_jobs_only_through_single_use_runners() {
    let env = start().await;
    let admin = register_user(&env, "admin").await;
    let stranger = register_user(&env, "stranger").await;
    env.ok(
        &stranger,
        "POST",
        "/api/v1/projects",
        Some(json!({ "slug": "public" })),
    )
    .await;
    env.ok(
        &stranger,
        "POST",
        "/api/v1/projects/public/repos",
        Some(json!({ "slug": "app" })),
    )
    .await;
    env.ok(
        &admin,
        "PATCH",
        "/api/v1/admin/settings",
        Some(json!({ "requireIsolatedRunners": true })),
    )
    .await;
    // Two shell jobs from someone nobody vouched for.
    commit(
        &env,
        &stranger,
        "public",
        "app",
        ".bytewharf/pipeline.yaml",
        "jobs:\n  one:\n    executor: shell\n    steps: [{name: a, run: echo a}]\n  two:\n    executor: shell\n    steps: [{name: b, run: echo b}]\n",
    )
    .await;

    let register = |name: &'static str, single_use: bool| {
        let env = &env;
        let admin = &admin;
        async move {
            let reg = env
                .ok(
                    admin,
                    "POST",
                    "/api/v1/admin/runners",
                    Some(json!({ "name": name, "executor": "shell", "isolated": true, "singleUse": single_use })),
                )
                .await;
            assert_eq!(reg["runner"]["singleUse"], single_use);
            reg["token"].as_str().unwrap().to_string()
        }
    };
    // A long-lived runner claiming to be disposable is not believed: a job on it could take
    // its token and claim the next stranger's job.
    let reusable = register("reusable", false).await;
    let (st, body) = claim_with(&env, &reusable, "shell", "disposable").await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    // A single-use runner gets one job...
    let once = register("pod-1", true).await;
    let (st, job) = claim_with(&env, &once, "shell", "disposable").await;
    assert_eq!(st, StatusCode::OK, "{job}");
    assert_eq!(job["repo"], "public/app", "{job}");
    // ...and its token is spent: a job that read it cannot claim the other one.
    let (st, _) = claim_with(&env, &once, "shell", "disposable").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let runners = env.ok(&admin, "GET", "/api/v1/admin/runners", None).await;
    let pod = runners
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "pod-1")
        .unwrap();
    assert_eq!(pod["paused"], true, "{pod}");

    // The next disposable machine takes the next job.
    let next = register("pod-2", true).await;
    let (st, job) = claim_with(&env, &next, "shell", "disposable").await;
    assert_eq!(st, StatusCode::OK, "{job}");
}

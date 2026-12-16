//! End-to-end tests of Phase 13 (Workspaces II): templates, environment variables, workspace
//! secrets (and secret policy enforcement), HTTP port forwarding, SSH workspace access (exec +
//! direct-tcpip), snapshots, and container monitoring metrics.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytewharf::config::Config;
use bytewharf::server::{AppState, router, serve_ssh};
use bytewharf::store::Store;
use reqwest::{Client, redirect};
use russh::keys::ssh_key::{LineEnding, private::Ed25519Keypair};
use russh::keys::{PrivateKey, load_secret_key};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Env {
    url: String,
    ssh_port: u16,
    _dir: tempfile::TempDir,
}

async fn fake_backend(reply: &'static str) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = axum::Router::new()
        .route("/healthz", axum::routing::get(|| async { "ok" }))
        .fallback(move |req: axum::extract::Request| {
            let path = req.uri().path().to_string();
            async move { format!("{reply}:{path}") }
        });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    port
}

fn create_docker_shim(dir: &Path, ide_port: u16, app_port: u16, log_dir: &Path) -> String {
    let rs_path = dir.join("docker_shim.rs");
    let bin_path = dir.join(if cfg!(windows) {
        "docker.exe"
    } else {
        "docker"
    });
    let state_dir = log_dir.to_string_lossy().replace('\\', "/");
    let src = format!(
        r#"use std::fs;
use std::io::{{self, Read, Write}};
use std::path::Path;

fn main() {{
    let state_dir = "{state_dir}";
    fs::create_dir_all(state_dir).unwrap();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {{
        std::process::exit(1);
    }}
    let cmd = args[0].as_str();
    let flag = |name: &str| -> String {{
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
            .unwrap_or_default()
    }};
    match cmd {{
        "version" => println!("26.1.0"),
        "volume" | "start" | "stop" | "rm" | "rmi" | "commit" | "ps" => {{}}
        "create" => {{
            let name = flag("--name");
            let mut out = String::new();
            out.push_str(&format!("ARGS={{:?}}\n", args));
            for k in ["APP_MODE", "APP_SECRET", "BYTEWHARF_SETUP", "BYTEWHARF_GIT_TOKEN", "BYTEWHARF_USER", "HOME"] {{
                if let Ok(v) = std::env::var(k) {{
                    out.push_str(&format!("ENV:{{k}}={{v}}\n"));
                }}
            }}
            fs::write(Path::new(state_dir).join(format!("{{name}}.txt")), out).unwrap();
        }}
        "inspect" => {{
            let name = args.last().unwrap();
            if Path::new(state_dir).join(format!("{{name}}.txt")).exists() {{
                println!("true");
            }} else {{
                eprintln!("Error: No such container");
                std::process::exit(1);
            }}
        }}
        "port" => {{
            let target = &args[2];
            if target.starts_with("8080") {{
                println!("127.0.0.1:{ide_port}");
            }} else if target.starts_with("3000") {{
                println!("127.0.0.1:{app_port}");
            }} else {{
                std::process::exit(1);
            }}
        }}
        "stats" => println!("12.5%\t64MiB / 2GiB\t3.1%\t1.2kB / 500B\t0B / 0B\t7"),
        "cp" => {{
            if args[1] == "-" {{
                let mut buf = Vec::new();
                io::stdin().read_to_end(&mut buf).unwrap();
            }} else {{
                io::stdout().write_all(&[0u8; 1024]).unwrap();
            }}
        }}
        "exec" => {{
            if let Some(pos) = args.iter().position(|a| a == "-c") {{
                println!("exec-ok:{{}}", args[pos + 1]);
            }} else {{
                let mut s = String::new();
                io::stdin().read_to_string(&mut s).unwrap();
                println!("shell-ok:{{}}", s.trim());
            }}
        }}
        _ => std::process::exit(1),
    }}
}}
"#
    );
    std::fs::write(&rs_path, src).unwrap();
    let status = std::process::Command::new("rustc")
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .status()
        .unwrap();
    assert!(status.success(), "compile docker shim");
    bin_path.to_string_lossy().into_owned()
}

async fn start(docker_bin: String) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let ssh = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_port = ssh.local_addr().unwrap().port();
    let mut config = Config::for_tests(dir.path(), &url, true);
    config.docker = docker_bin;
    config.ssh_public = Some(format!("127.0.0.1:{ssh_port}"));
    let store = Store::open(&config.database_path()).unwrap();
    let state = AppState::new(config, store).unwrap();
    let ssh_state = state.clone();
    tokio::spawn(async move { serve_ssh(ssh_state, ssh).await.unwrap() });
    let app = router(state);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env {
        url,
        ssh_port,
        _dir: dir,
    }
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

struct ClientHandler;
impl russh::client::Handler for ClientHandler {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[tokio::test]
async fn workspace_templates_secrets_ports_ssh_snapshots_and_metrics() {
    let ide_port = fake_backend("ide").await;
    let app_port = fake_backend("app3000").await;
    let shim_dir = tempfile::tempdir().unwrap();
    let state_dir = shim_dir.path().join("state");
    let docker_bin = create_docker_shim(shim_dir.path(), ide_port, app_port, &state_dir);

    let env = start(docker_bin).await;
    let root = env.signup("root").await;
    env.ok(
        &root,
        "POST",
        "/api/v1/projects",
        Some(json!({"slug": "proj"})),
    )
    .await;
    env.ok(
        &root,
        "POST",
        "/api/v1/projects/proj/repos",
        Some(json!({"slug": "app"})),
    )
    .await;
    env.ok(
        &root,
        "PUT",
        "/api/v1/projects/proj/repos/app/files",
        Some(json!({"branch": "main", "path": "README.md", "content": "hi\n", "message": "init"})),
    )
    .await;

    // 1. Project secret & workspace template.
    env.ok(
        &root,
        "PUT",
        "/api/v1/projects/proj/secrets/APP_SECRET",
        Some(json!({"value": "ws-secret-value"})),
    )
    .await;
    env.ok(
        &root,
        "POST",
        "/api/v1/admin/workspace-templates",
        Some(json!({
            "slug": "rust-dev",
            "name": "Rust Dev",
            "image": "custom/dev:1",
            "cpus": "2",
            "memory": "4g",
            "env": {"APP_MODE": "dev"},
            "ports": [3000],
            "setupScript": "cargo --version"
        })),
    )
    .await;
    let proj_tpls = env
        .ok(
            &root,
            "GET",
            "/api/v1/projects/proj/workspace-templates",
            None,
        )
        .await;
    assert_eq!(proj_tpls.as_array().unwrap().len(), 1);

    // 2. Create workspace with template + bound project secret.
    let ws = env
        .ok(
            &root,
            "POST",
            "/api/v1/workspaces",
            Some(json!({
                "project": "proj",
                "repo": "app",
                "branch": "main",
                "template": "rust-dev",
                "secretNames": ["APP_SECRET"]
            })),
        )
        .await;
    let ws_id = ws["id"].as_i64().unwrap();
    let label = ws["label"].as_str().unwrap().to_string();
    assert!(
        ws["sshCommand"]
            .as_str()
            .unwrap()
            .contains(&format!("ws-{label}@"))
    );

    // Wait until running.
    let mut running_ws = Value::Null;
    for _ in 0..40 {
        let cur = env
            .ok(&root, "GET", &format!("/api/v1/workspaces/{ws_id}"), None)
            .await;
        if cur["status"] == "running" {
            running_ws = cur;
            break;
        }
        assert_ne!(cur["status"], "failed", "workspace failed: {cur}");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(running_ws["status"], "running");
    assert_eq!(running_ws["forwardedPorts"][0]["port"], 3000);
    assert!(
        running_ws["forwardedPorts"][0]["url"]
            .as_str()
            .unwrap()
            .contains("/_bytewharf/port/3000/")
    );

    // Verify docker create received env, secret, setup script, and image via env (not CLI values).
    let inspect_path = std::fs::read_dir(&state_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .find(|e| e.file_name().to_string_lossy().ends_with(".txt"))
        .unwrap()
        .path();
    let recorded = std::fs::read_to_string(inspect_path).unwrap();
    assert!(recorded.contains("ENV:APP_MODE=dev"), "{recorded}");
    assert!(
        recorded.contains("ENV:APP_SECRET=ws-secret-value"),
        "{recorded}"
    );
    assert!(
        recorded.contains("ENV:BYTEWHARF_SETUP=cargo --version"),
        "{recorded}"
    );
    let args_line = recorded.lines().next().unwrap();
    assert!(
        !args_line.contains("ws-secret-value"),
        "secret leaked on CLI args"
    );
    assert!(args_line.contains("custom/dev:1"));
    assert!(args_line.contains("127.0.0.1::3000"));

    // 3. Port forwarding HTTP proxy through workspace origin.
    let open = env
        .ok(
            &root,
            "POST",
            &format!("/api/v1/workspaces/{ws_id}/open"),
            None,
        )
        .await;
    let auth_url = open["url"].as_str().unwrap();
    let parsed = reqwest::Url::parse(auth_url).unwrap();
    let ws_host = parsed.host_str().unwrap().to_string();
    let ws_client = browser();
    let res = ws_client
        .get(format!(
            "{}{}?{}",
            env.url,
            parsed.path(),
            parsed.query().unwrap()
        ))
        .header("Host", format!("{ws_host}:{}", parsed.port().unwrap()))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let fwd = ws_client
        .get(format!("{}/_bytewharf/port/3000/hello", env.url))
        .header("Host", format!("{ws_host}:{}", parsed.port().unwrap()))
        .send()
        .await
        .unwrap();
    assert_eq!(fwd.status(), StatusCode::OK);
    assert_eq!(fwd.text().await.unwrap(), "app3000:/hello");

    // 4. Monitoring metrics.
    let metrics = env
        .ok(
            &root,
            "GET",
            &format!("/api/v1/workspaces/{ws_id}/metrics"),
            None,
        )
        .await;
    assert_eq!(metrics["running"], true);
    assert_eq!(metrics["stats"]["cpuPercent"], "12.5%");
    assert_eq!(metrics["stats"]["pids"], "7");

    // 5. Update workspace env & ports.
    let updated = env
        .ok(
            &root,
            "PATCH",
            &format!("/api/v1/workspaces/{ws_id}"),
            Some(json!({"env": {"APP_MODE": "staging"}, "ports": [3000, 5173]})),
        )
        .await;
    assert_eq!(updated["env"]["APP_MODE"], "staging");
    assert_eq!(updated["ports"], json!([3000, 5173]));

    // 6. SSH workspace access (exec + direct-tcpip port forward).
    let mut seed = [0u8; 32];
    rand::fill(&mut seed);
    let priv_key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let pub_line = priv_key.public_key().to_openssh().unwrap();
    env.ok(
        &root,
        "POST",
        "/api/v1/user/keys",
        Some(json!({"name": "laptop", "publicKey": pub_line})),
    )
    .await;
    let key_pem = priv_key.to_openssh(LineEnding::LF).unwrap();
    let loaded = load_secret_key(
        {
            let p = shim_dir.path().join("id_ed25519");
            std::fs::write(&p, key_pem).unwrap();
            p
        },
        None,
    )
    .unwrap();
    let cfg = Arc::new(russh::client::Config::default());
    let mut session = russh::client::connect(cfg, ("127.0.0.1", env.ssh_port), ClientHandler)
        .await
        .unwrap();
    let auth_ok = session
        .authenticate_publickey(
            format!("ws-{label}"),
            russh::keys::PrivateKeyWithHashAlg::new(Arc::new(loaded), None),
        )
        .await
        .unwrap();
    assert!(auth_ok.success());

    let mut ch = session.channel_open_session().await.unwrap();
    ch.exec(true, "uname -a").await.unwrap();
    let mut out = Vec::new();
    while let Some(msg) = ch.wait().await {
        if let russh::ChannelMsg::Data { data } = msg {
            out.extend_from_slice(&data);
        }
    }
    assert_eq!(String::from_utf8_lossy(&out).trim(), "exec-ok:uname -a");

    let tcp_ch = session
        .channel_open_direct_tcpip("127.0.0.1", 3000, "127.0.0.1", 50000)
        .await
        .unwrap();
    let mut stream = tcp_ch.into_stream();
    stream
        .write_all(b"GET /ssh-fwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    assert!(resp.contains("app3000:/ssh-fwd"), "{resp}");

    // 7. Workspace snapshots: save, list, launch from snapshot, delete.
    let snap = env
        .ok(
            &root,
            "POST",
            &format!("/api/v1/workspaces/{ws_id}/snapshots"),
            Some(json!({"name": "before-refactor", "description": "clean state"})),
        )
        .await;
    let snap_id = snap["id"].as_i64().unwrap();
    assert!(
        snap["imageTag"]
            .as_str()
            .unwrap()
            .contains("bytewharf-snap-")
    );
    let snaps = env
        .ok(&root, "GET", "/api/v1/workspaces/snapshots", None)
        .await;
    assert_eq!(snaps.as_array().unwrap().len(), 1);

    let ws2 = env
        .ok(
            &root,
            "POST",
            "/api/v1/workspaces",
            Some(json!({"project": "proj", "repo": "app", "snapshotId": snap_id})),
        )
        .await;
    assert_eq!(ws2["snapshotId"], snap_id);

    let del_status = env
        .call(
            &root,
            "DELETE",
            &format!("/api/v1/workspaces/snapshots/{snap_id}"),
            None,
        )
        .await
        .0;
    assert_eq!(del_status, StatusCode::NO_CONTENT);
    let _unused = (BTreeMap::<String, String>::new(), STANDARD.encode("ok"));
}

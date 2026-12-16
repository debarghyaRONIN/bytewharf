//! Command-line client (`bw`): interacts with Bytewharf's REST and GraphQL APIs using
//! `BYTEWHARF_URL` (default `http://127.0.0.1:8080`) and `BYTEWHARF_TOKEN`.

use std::env;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let base = env::var("BYTEWHARF_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8080".into())
        .trim_end_matches('/')
        .to_string();
    let token = env::var("BYTEWHARF_TOKEN").unwrap_or_default();

    let Some(cmd) = args.first().map(String::as_str) else {
        eprintln!("Usage: bw <health|projects|releases|api> [args...]");
        return Ok(());
    };

    let client = reqwest::Client::new();
    let (method, path, body): (&str, String, Option<String>) = match cmd {
        "health" => ("GET", "/healthz".into(), None),
        "projects" => ("GET", "/api/v1/projects".into(), None),
        "releases" => {
            let proj = args.get(1).map(String::as_str).unwrap_or("default");
            ("GET", format!("/api/v1/projects/{proj}/releases"), None)
        }
        "api" => {
            let m = args.get(1).map(String::as_str).unwrap_or("GET");
            let p = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("/api/v1/projects");
            let b = args.get(3).cloned();
            (m, p.to_string(), b)
        }
        _ => {
            eprintln!(
                "Unknown subcommand '{cmd}'. Try: bw health | bw projects | bw api GET /healthz"
            );
            std::process::exit(2);
        }
    };

    let mut req = client.request(method.parse()?, format!("{base}{path}"));
    req = req.header("X-Bytewharf-Request", "1");
    if !token.is_empty() {
        req = req.bearer_auth(token);
    }
    if let Some(b) = body {
        req = req.header("Content-Type", "application/json").body(b);
    }
    let resp = req.send().await?;
    let status = resp.status();
    let text = resp.text().await?;
    println!("{text}");
    if !status.is_success() {
        std::process::exit(1);
    }
    Ok(())
}

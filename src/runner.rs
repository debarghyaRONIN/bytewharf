//! `bytewharf-runner`: claims pipeline jobs from a Bytewharf server and executes their steps in
//! Docker containers, several at once when `BYTEWHARF_RUNNER_CONCURRENCY` allows.
//!
//! Each job gets a fresh Docker volume as its workspace, filled with the commit's files through
//! `docker cp`, so nothing on the host is shared with the build. Steps run unprivileged with
//! `no-new-privileges`, never with the Docker socket. Secret values reach the container through
//! the Docker CLI's environment (not its command line) and are masked in uploaded logs.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, bail};
use futures_util::StreamExt;
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub struct RunnerConfig {
    /// The Bytewharf server, e.g. http://127.0.0.1:3200.
    pub server: String,
    /// The runner's token (bwr_…).
    pub token: String,
    /// The docker executable.
    pub docker: String,
    /// Optional `--memory` limit for step containers, e.g. "2g".
    pub memory: Option<String>,
    /// Optional `--cpus` limit for step containers, e.g. "2".
    pub cpus: Option<String>,
    /// How many jobs to run at the same time.
    pub concurrency: usize,
}

impl RunnerConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let token = env("BYTEWHARF_RUNNER_TOKEN")
            .context("set BYTEWHARF_RUNNER_TOKEN to the runner's token")?;
        if !token.starts_with("bwr_") {
            bail!("BYTEWHARF_RUNNER_TOKEN does not look like a runner token (bwr_…)");
        }
        Ok(Self {
            server: env("BYTEWHARF_URL")
                .unwrap_or_else(|| "http://127.0.0.1:3200".into())
                .trim_end_matches('/')
                .into(),
            token,
            docker: env("BYTEWHARF_DOCKER").unwrap_or_else(|| "docker".into()),
            memory: env("BYTEWHARF_RUNNER_MEMORY"),
            cpus: env("BYTEWHARF_RUNNER_CPUS"),
            concurrency: match env("BYTEWHARF_RUNNER_CONCURRENCY") {
                None => 1,
                Some(v) => v
                    .parse()
                    .ok()
                    .filter(|n| (1..=32).contains(n))
                    .context("BYTEWHARF_RUNNER_CONCURRENCY must be a number from 1 to 32")?,
            },
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Job {
    pub job_token: String,
    pub run_number: i64,
    #[serde(default)]
    pub job_name: String,
    pub repo: String,
    pub commit_sha: String,
    pub timeout_minutes: u32,
    /// A file in the workspace to send back as more jobs for the run.
    #[serde(default)]
    pub generate: Option<String>,
    pub steps: Vec<JobStep>,
}

#[derive(Debug, Deserialize)]
pub struct JobStep {
    pub name: String,
    pub image: String,
    pub run: String,
    pub env: BTreeMap<String, String>,
    pub secrets: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct Control {
    cancel: bool,
}

/// Claims and runs jobs until the process is stopped.
pub async fn run_forever(cfg: RunnerConfig) -> anyhow::Result<()> {
    check_docker(&cfg).await?;
    let client = Client::builder().timeout(Duration::from_secs(60)).build()?;
    tracing::info!(server = %cfg.server, slots = cfg.concurrency, "runner started; waiting for work");
    let mut slots = Vec::new();
    for _ in 0..cfg.concurrency {
        slots.push(tokio::spawn(work(client.clone(), cfg.clone())));
    }
    for s in slots {
        s.await??;
    }
    Ok(())
}

/// One slot: claims and runs one job at a time.
async fn work(client: Client, cfg: RunnerConfig) -> anyhow::Result<()> {
    let mut backoff = Duration::from_secs(1);
    loop {
        match claim(&client, &cfg).await {
            Ok(Some(job)) => {
                backoff = Duration::from_secs(1);
                let label = format!("{} #{} {}", job.repo, job.run_number, job.job_name);
                tracing::info!(run = %label, commit = %job.commit_sha, "starting run");
                let outcome = execute(&client, &cfg, job).await;
                tracing::info!(run = %label, "run finished: {outcome}");
            }
            Ok(None) => backoff = Duration::from_secs(1),
            Err(e) => {
                tracing::warn!(
                    "could not reach the server: {e:#}; retrying in {}s",
                    backoff.as_secs()
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(60));
            }
        }
    }
}

async fn check_docker(cfg: &RunnerConfig) -> anyhow::Result<()> {
    let out = Command::new(&cfg.docker)
        .args(["version", "--format", "{{.Server.Version}}"])
        .output()
        .await;
    match out {
        Ok(o) if o.status.success() => {
            tracing::info!("docker {}", String::from_utf8_lossy(&o.stdout).trim());
            Ok(())
        }
        Ok(o) => bail!(
            "docker is not working: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => bail!("cannot run {:?}: {e}", cfg.docker),
    }
}

async fn claim(client: &Client, cfg: &RunnerConfig) -> anyhow::Result<Option<Job>> {
    let res = client
        .post(format!("{}/api/v1/runner/claim", cfg.server))
        .bearer_auth(&cfg.token)
        .header("X-Bytewharf-Request", "1")
        .send()
        .await?;
    match res.status() {
        StatusCode::OK => Ok(Some(res.json().await?)),
        StatusCode::NO_CONTENT => Ok(None),
        StatusCode::UNAUTHORIZED => bail!("the server rejected this runner's token"),
        s => bail!(
            "claim failed: {s}: {}",
            res.text().await.unwrap_or_default()
        ),
    }
}

/// Talks to the server about one job.
#[derive(Clone)]
struct JobApi {
    client: Client,
    base: String,
    token: String,
    cancelled: Arc<AtomicBool>,
}

impl JobApi {
    async fn post(&self, path: &str, body: Option<serde_json::Value>) -> anyhow::Result<()> {
        let mut req = self
            .client
            .post(format!("{}/api/v1/runner/job{path}", self.base))
            .bearer_auth(&self.token)
            .header("X-Bytewharf-Request", "1");
        if let Some(b) = body {
            req = req.json(&b);
        }
        self.read_control(req.send().await?).await
    }

    async fn log(&self, idx: usize, chunk: Vec<u8>) -> anyhow::Result<()> {
        let res = self
            .client
            .post(format!("{}/api/v1/runner/job/steps/{idx}/log", self.base))
            .bearer_auth(&self.token)
            .header("X-Bytewharf-Request", "1")
            .header("Content-Type", "text/plain; charset=utf-8")
            .body(chunk)
            .send()
            .await?;
        self.read_control(res).await
    }

    async fn read_control(&self, res: reqwest::Response) -> anyhow::Result<()> {
        let status = res.status();
        if status == StatusCode::NO_CONTENT {
            return Ok(());
        }
        if !status.is_success() {
            bail!(
                "server answered {status}: {}",
                res.text().await.unwrap_or_default()
            );
        }
        if let Ok(c) = res.json::<Control>().await
            && c.cancel
        {
            self.cancelled.store(true, Ordering::SeqCst);
        }
        Ok(())
    }
}

/// Runs a job and reports its result. Returns a one-word outcome for the runner's own log.
async fn execute(client: &Client, cfg: &RunnerConfig, job: Job) -> &'static str {
    let api = JobApi {
        client: client.clone(),
        base: cfg.server.clone(),
        token: job.job_token.clone(),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let tag = format!("bw-{}-{}", job.run_number, random_suffix());
    let volume = format!("{tag}-ws");

    // Keep the server informed while steps run, and learn about cancellation.
    let heartbeat = {
        let api = api.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                if let Err(e) = api.post("/heartbeat", None).await {
                    tracing::warn!("heartbeat failed: {e:#}");
                }
            }
        })
    };

    let result = run_steps(cfg, &api, &job, &tag, &volume).await;
    heartbeat.abort();

    let (status, error) = match result {
        Ok(status) => (status, String::new()),
        Err(e) => ("error", format!("{e:#}")),
    };
    let (status, error) = match (&job.generate, status) {
        (Some(path), "success") => match send_generated(cfg, &api, &job, &volume, path).await {
            Ok(()) => (status, error),
            Err(e) => ("failure", format!("generated pipeline: {e:#}")),
        },
        _ => (status, error),
    };
    let _ = Command::new(&cfg.docker)
        .args(["volume", "rm", "-f", &volume])
        .output()
        .await;
    if let Err(e) = api
        .post("/finish", Some(json!({ "status": status, "error": error })))
        .await
    {
        tracing::error!("could not report the result: {e:#}");
    }
    status
}

async fn run_steps(
    cfg: &RunnerConfig,
    api: &JobApi,
    job: &Job,
    tag: &str,
    volume: &str,
) -> anyhow::Result<&'static str> {
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(u64::from(job.timeout_minutes) * 60);
    prepare_workspace(cfg, api, job, tag, volume)
        .await
        .context("prepare the workspace")?;

    for (idx, step) in job.steps.iter().enumerate() {
        if api.cancelled.load(Ordering::SeqCst) {
            return Ok("cancelled");
        }
        api.post(&format!("/steps/{idx}/start"), None)
            .await
            .context("start step")?;
        let outcome = run_step(
            cfg,
            api,
            idx,
            step,
            &format!("{tag}-{idx}"),
            volume,
            deadline,
        )
        .await;
        let (status, exit_code) = match &outcome {
            Ok(StepOutcome::Exited(0)) => ("success", Some(0)),
            Ok(StepOutcome::Exited(code)) => ("failure", Some(*code)),
            Ok(StepOutcome::Cancelled) => ("cancelled", None),
            Ok(StepOutcome::TimedOut) => ("failure", None),
            Err(_) => ("failure", None),
        };
        if let Err(e) = &outcome {
            let _ = api
                .log(
                    idx,
                    format!("\n[bytewharf] the step could not run: {e:#}\n").into_bytes(),
                )
                .await;
        }
        api.post(
            &format!("/steps/{idx}/finish"),
            Some(json!({ "status": status, "exitCode": exit_code })),
        )
        .await
        .context("finish step")?;
        match outcome {
            Ok(StepOutcome::Exited(0)) => continue,
            Ok(StepOutcome::Cancelled) => return Ok("cancelled"),
            Ok(StepOutcome::TimedOut) => {
                bail!(
                    "the run exceeded its {} minute timeout",
                    job.timeout_minutes
                )
            }
            _ => return Ok("failure"),
        }
    }
    Ok("success")
}

/// Reads the file a job generated out of its workspace and sends it to the server.
async fn send_generated(
    cfg: &RunnerConfig,
    api: &JobApi,
    job: &Job,
    volume: &str,
    path: &str,
) -> anyhow::Result<()> {
    let image = &job.steps.last().context("the job has no steps")?.image;
    let out = Command::new(&cfg.docker)
        .args([
            "run",
            "--rm",
            "--label",
            "bytewharf=step",
            "--network",
            "none",
        ])
        .args(["--security-opt", "no-new-privileges"])
        .args(["-v", &format!("{volume}:/workspace:ro"), "-w", "/workspace"])
        .args(["--entrypoint", "cat", image, "--", path])
        .stdin(Stdio::null())
        .output()
        .await?;
    if !out.status.success() {
        bail!(
            "could not read {path}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    if out.stdout.len() > 64 * 1024 {
        bail!("{path} is larger than 64 KiB");
    }
    let res = api
        .client
        .post(format!("{}/api/v1/runner/job/generated", api.base))
        .bearer_auth(&api.token)
        .header("X-Bytewharf-Request", "1")
        .header("Content-Type", "text/yaml; charset=utf-8")
        .body(out.stdout)
        .send()
        .await?;
    if !res.status().is_success() {
        bail!("{}", res.text().await.unwrap_or_default());
    }
    Ok(())
}

/// Creates the workspace volume and copies the commit's files into it.
async fn prepare_workspace(
    cfg: &RunnerConfig,
    api: &JobApi,
    job: &Job,
    tag: &str,
    volume: &str,
) -> anyhow::Result<()> {
    docker(
        cfg,
        &["volume", "create", "--label", "bytewharf=workspace", volume],
    )
    .await?;
    let first_image = &job.steps.first().context("the job has no steps")?.image;
    let holder = format!("{tag}-init");
    // `docker create` pulls the image if needed; the container never starts, it only gives
    // `docker cp` somewhere to unpack the files into the volume.
    docker(
        cfg,
        &[
            "create",
            "--name",
            &holder,
            "-v",
            &format!("{volume}:/workspace"),
            first_image,
            "true",
        ],
    )
    .await?;
    let copied = copy_source(cfg, api, &holder).await;
    let _ = docker(cfg, &["rm", "-f", &holder]).await;
    copied
}

async fn copy_source(cfg: &RunnerConfig, api: &JobApi, holder: &str) -> anyhow::Result<()> {
    let res = api
        .client
        .get(format!("{}/api/v1/runner/job/source", api.base))
        .bearer_auth(&api.token)
        .timeout(Duration::from_secs(600))
        .send()
        .await?;
    if !res.status().is_success() {
        bail!("downloading the source failed: {}", res.status());
    }
    let mut child = Command::new(&cfg.docker)
        .args(["cp", "-", &format!("{holder}:/workspace")])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = child.stdin.take().expect("stdin is piped");
    let mut stream = res.bytes_stream();
    while let Some(chunk) = stream.next().await {
        stdin.write_all(&chunk?).await?;
    }
    drop(stdin);
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        bail!("docker cp: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

async fn docker(cfg: &RunnerConfig, args: &[&str]) -> anyhow::Result<()> {
    let out = Command::new(&cfg.docker)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await?;
    if !out.status.success() {
        bail!(
            "docker {}: {}",
            args[0],
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

enum StepOutcome {
    Exited(i64),
    Cancelled,
    TimedOut,
}

async fn run_step(
    cfg: &RunnerConfig,
    api: &JobApi,
    idx: usize,
    step: &JobStep,
    container: &str,
    volume: &str,
    deadline: tokio::time::Instant,
) -> anyhow::Result<StepOutcome> {
    let mut cmd = Command::new(&cfg.docker);
    cmd.args([
        "run",
        "--rm",
        "--name",
        container,
        "--label",
        "bytewharf=step",
    ])
    .args(["--security-opt", "no-new-privileges"])
    .args(["-v", &format!("{volume}:/workspace"), "-w", "/workspace"]);
    if let Some(m) = &cfg.memory {
        cmd.args(["--memory", m]);
    }
    if let Some(c) = &cfg.cpus {
        cmd.args(["--cpus", c]);
    }
    // `-e NAME` without a value makes docker copy it from its own environment, so values
    // (secrets especially) never appear in a command line.
    cmd.env_clear();
    for key in [
        "PATH",
        "HOME",
        "USERPROFILE",
        "SYSTEMROOT",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "TEMP",
        "TMP",
        "DOCKER_HOST",
        "DOCKER_CONFIG",
        "DOCKER_CONTEXT",
    ] {
        if let Ok(v) = std::env::var(key) {
            cmd.env(key, v);
        }
    }
    for (k, v) in step.env.iter().chain(step.secrets.iter()) {
        cmd.arg("-e").arg(k).env(k, v);
    }
    cmd.args(["--entrypoint", "sh", &step.image, "-c"])
        .arg(format!("set -e\n{}", step.run))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd.spawn().context("start docker")?;
    let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
    for mut pipe in [
        Box::new(child.stdout.take().expect("piped"))
            as Box<dyn tokio::io::AsyncRead + Unpin + Send>,
        Box::new(child.stderr.take().expect("piped")),
    ] {
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            while let Ok(n) = pipe.read(&mut buf).await {
                if n == 0 || tx.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);

    let masks: Vec<String> = step
        .secrets
        .values()
        .filter(|v| v.len() >= 3)
        .cloned()
        .collect();
    let uploader = tokio::spawn(upload_logs(api.clone(), idx, rx, masks));

    let outcome = tokio::select! {
        status = child.wait() => StepOutcome::Exited(status?.code().map(i64::from).unwrap_or(-1)),
        _ = tokio::time::sleep_until(deadline) => StepOutcome::TimedOut,
        _ = wait_for_cancel(&api.cancelled) => StepOutcome::Cancelled,
    };
    if !matches!(outcome, StepOutcome::Exited(_)) {
        let _ = Command::new(&cfg.docker)
            .args(["kill", container])
            .output()
            .await;
        let _ = child.wait().await;
    }
    let _ = uploader.await;
    if matches!(outcome, StepOutcome::TimedOut) {
        let _ = api
            .log(
                idx,
                b"\n[bytewharf] timed out; the step was stopped\n".to_vec(),
            )
            .await;
    }
    Ok(outcome)
}

async fn wait_for_cancel(flag: &AtomicBool) {
    while !flag.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Sends a step's output to the server about once a second, in whole lines where possible so a
/// secret is never split across two uploads before masking.
async fn upload_logs(api: JobApi, idx: usize, mut rx: mpsc::Receiver<Vec<u8>>, masks: Vec<String>) {
    let mut pending: Vec<u8> = Vec::new();
    let mut tick = tokio::time::interval(Duration::from_millis(800));
    let mut open = true;
    while open || !pending.is_empty() {
        tokio::select! {
            chunk = rx.recv(), if open => match chunk {
                Some(c) => {
                    pending.extend_from_slice(&c);
                    if pending.len() < 64 * 1024 {
                        continue;
                    }
                }
                None => open = false,
            },
            _ = tick.tick() => {}
        }
        let cut = if !open || pending.len() >= 64 * 1024 {
            pending.len()
        } else {
            match pending.iter().rposition(|&b| b == b'\n') {
                Some(i) => i + 1,
                None => continue,
            }
        };
        if cut == 0 {
            continue;
        }
        let chunk: Vec<u8> = pending.drain(..cut).collect();
        if let Err(e) = api.log(idx, mask(chunk, &masks)).await {
            tracing::warn!("log upload failed: {e:#}");
        }
    }
}

/// Replaces every occurrence of a secret value with ***.
pub fn mask(chunk: Vec<u8>, secrets: &[String]) -> Vec<u8> {
    if secrets.is_empty() {
        return chunk;
    }
    let mut text = String::from_utf8_lossy(&chunk).into_owned();
    for s in secrets {
        text = text.replace(s.as_str(), "***");
    }
    text.into_bytes()
}

fn random_suffix() -> String {
    let mut b = [0u8; 4];
    rand::fill(&mut b);
    hex::encode(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_secrets() {
        let out = mask(
            b"token=s3cr3t and again s3cr3t\n".to_vec(),
            &["s3cr3t".into()],
        );
        assert_eq!(out, b"token=*** and again ***\n");
        assert_eq!(mask(b"plain".to_vec(), &[]), b"plain");
    }
}

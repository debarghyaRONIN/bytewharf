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
    /// Optional `--memory` and `--cpus` limits for step containers, e.g. "2g".
    pub memory: Option<String>,
    /// Optional `--cpus` limit for step containers, e.g. "2".
    pub cpus: Option<String>,
    /// Optional `--pids-limit` for step containers to bound fork bombs.
    pub pids_limit: Option<String>,
    /// How many jobs to run at the same time.
    pub concurrency: usize,
    /// Labels jobs can ask for with `runs_on`.
    pub labels: Vec<String>,
    /// Execution engine: docker (default), podman, or shell/native (steps run on this host).
    pub executor: String,
    /// Run one job, then exit: for runners an autoscaler starts per job.
    pub ephemeral: bool,
    /// Container runtime for step containers (`--runtime`), e.g. `runsc` for gVisor.
    pub runtime: Option<String>,
    /// Docker network for step containers (`--network`), e.g. one whose traffic the host's
    /// firewall keeps away from private addresses.
    pub network: Option<String>,
    /// Isolated mode: steps run only in containers under `runtime`, never on this host. The
    /// runner reports its sandbox to the server, which gives untrusted projects' jobs only to
    /// runners that are both marked isolated by an admin and report one.
    pub isolated: bool,
    /// Disposable mode: this machine exists for one job and is thrown away after it (an
    /// autoscaler starts a fresh one per job). Steps run on the host as `step_user`, an
    /// unprivileged account, so they cannot read the runner's token or the machine's own
    /// secrets. Counts as isolated for runners an admin registered as single-use.
    pub disposable: bool,
    /// The unprivileged account host steps and workspace files run as (Unix, runner as root).
    pub step_user: Option<StepUser>,
}

/// An account steps run as, looked up in `/etc/passwd`.
#[derive(Clone, Debug, PartialEq)]
pub struct StepUser {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
}

impl StepUser {
    /// Finds `name` in passwd-format `text`.
    fn find(text: &str, name: &str) -> Option<Self> {
        text.lines().find_map(|line| {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() < 7 || f[0] != name {
                return None;
            }
            Some(Self {
                name: name.to_string(),
                uid: f[2].parse().ok()?,
                gid: f[3].parse().ok()?,
                home: f[5].to_string(),
            })
        })
    }

    fn lookup(name: &str) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string("/etc/passwd").context("read /etc/passwd")?;
        let user = Self::find(&text, name)
            .with_context(|| format!("BYTEWHARF_RUNNER_STEP_USER: no account {name:?}"))?;
        if user.uid == 0 {
            bail!("BYTEWHARF_RUNNER_STEP_USER must be an unprivileged account, not {name}");
        }
        Ok(user)
    }
}

impl RunnerConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        let token = env("BYTEWHARF_RUNNER_TOKEN")
            .context("set BYTEWHARF_RUNNER_TOKEN to the runner's token")?;
        if !token.starts_with("bwr_") {
            bail!("BYTEWHARF_RUNNER_TOKEN does not look like a runner token (bwr_…)");
        }
        let executor = match env("BYTEWHARF_RUNNER_EXECUTOR") {
            None => "docker".to_string(),
            Some(raw) => {
                crate::completions::normalize_executor(&raw).map_err(|e| anyhow::anyhow!("{e}"))?
            }
        };
        Self {
            server: env("BYTEWHARF_URL")
                .unwrap_or_else(|| "http://127.0.0.1:3200".into())
                .trim_end_matches('/')
                .into(),
            token,
            // Podman's command line is Docker-compatible: the podman executor only changes
            // which program runs the steps.
            docker: env("BYTEWHARF_DOCKER").unwrap_or_else(|| {
                if executor == "podman" {
                    "podman"
                } else {
                    "docker"
                }
                .into()
            }),
            memory: env("BYTEWHARF_RUNNER_MEMORY"),
            cpus: env("BYTEWHARF_RUNNER_CPUS"),
            pids_limit: env("BYTEWHARF_RUNNER_PIDS_LIMIT"),
            concurrency: match env("BYTEWHARF_RUNNER_CONCURRENCY") {
                None => 1,
                Some(v) => v
                    .parse()
                    .ok()
                    .filter(|n| (1..=32).contains(n))
                    .context("BYTEWHARF_RUNNER_CONCURRENCY must be a number from 1 to 32")?,
            },
            labels: {
                let mut labels: Vec<String> = env("BYTEWHARF_RUNNER_LABELS")
                    .unwrap_or_default()
                    .split([',', ' '])
                    .map(|l| l.trim().to_ascii_lowercase())
                    .filter(|l| !l.is_empty())
                    .collect();
                if let Some(bad) = labels.iter().find(|l| !crate::pipeline::valid_label(l)) {
                    bail!("BYTEWHARF_RUNNER_LABELS: {bad:?} is not a valid label");
                }
                labels.sort();
                labels.dedup();
                labels
            },
            ephemeral: env("BYTEWHARF_RUNNER_EPHEMERAL").is_some_and(|v| v == "1" || v == "true"),
            runtime: env("BYTEWHARF_RUNNER_RUNTIME"),
            network: env("BYTEWHARF_RUNNER_NETWORK"),
            isolated: env("BYTEWHARF_RUNNER_ISOLATED").is_some_and(|v| v == "1" || v == "true"),
            disposable: env("BYTEWHARF_RUNNER_DISPOSABLE").is_some_and(|v| v == "1" || v == "true"),
            step_user: env("BYTEWHARF_RUNNER_STEP_USER")
                .map(|n| StepUser::lookup(&n))
                .transpose()?,
            executor,
        }
        .checked()
    }

    fn checked(self) -> anyhow::Result<Self> {
        let flag_ok = |v: &str| {
            !v.is_empty()
                && !v.starts_with('-')
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        };
        for (name, v) in [
            ("BYTEWHARF_RUNNER_RUNTIME", &self.runtime),
            ("BYTEWHARF_RUNNER_NETWORK", &self.network),
        ] {
            if let Some(v) = v
                && !flag_ok(v)
            {
                bail!("{name}: {v:?} is not a valid name");
            }
        }
        if self.step_user.is_some() && !cfg!(unix) {
            bail!("BYTEWHARF_RUNNER_STEP_USER is supported on Unix only");
        }
        if self.disposable {
            if !self.ephemeral {
                bail!("a disposable runner runs one job: set BYTEWHARF_RUNNER_EPHEMERAL=1");
            }
            if !is_host_executor(&self.executor) {
                bail!("a disposable runner runs steps on its own machine: use the shell executor");
            }
            if self.step_user.is_none() {
                bail!(
                    "a disposable runner runs steps as an unprivileged account: set BYTEWHARF_RUNNER_STEP_USER"
                );
            }
        } else if self.isolated {
            if is_host_executor(&self.executor) {
                bail!(
                    "an isolated runner runs steps in containers: use the docker or podman executor, not {}",
                    self.executor
                );
            }
            if self.runtime.is_none() {
                bail!(
                    "an isolated runner needs a sandboxing container runtime: set BYTEWHARF_RUNNER_RUNTIME (e.g. runsc for gVisor)"
                );
            }
        }
        Ok(self)
    }

    /// What the runner tells the server about its sandbox: the runtime, in isolated mode, or
    /// `disposable` for a one-job machine.
    fn sandbox(&self) -> &str {
        if self.disposable {
            return DISPOSABLE_SANDBOX;
        }
        match (&self.runtime, self.isolated) {
            (Some(r), true) => r,
            _ => "",
        }
    }
}

/// The sandbox a disposable runner reports; the server accepts it only from single-use runners.
pub const DISPOSABLE_SANDBOX: &str = "disposable";

/// Makes `cmd` run as the step user, when there is one: for steps and for every program that
/// reads or writes the workspace, so a job's symlinks cannot make the runner touch files the
/// job itself may not.
fn as_step_user(cfg: &RunnerConfig, cmd: &mut Command) {
    #[cfg(unix)]
    if let Some(u) = &cfg.step_user {
        cmd.uid(u.uid).gid(u.gid);
    }
    #[cfg(not(unix))]
    let _ = (cfg, cmd);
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
    #[serde(default)]
    pub debug: bool,
    #[serde(default)]
    pub resources: crate::pipeline::Resources,
    #[serde(default)]
    pub artifacts: Option<crate::pipeline::Artifacts>,
    #[serde(default)]
    pub reports: Vec<String>,
    #[serde(default)]
    pub cache: Option<JobCache>,
    #[serde(default)]
    pub downloads: Vec<Download>,
    pub steps: Vec<JobStep>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobCache {
    pub key: String,
    pub paths: Vec<String>,
    pub restored: Option<String>,
    pub exact: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Download {
    pub id: i64,
    pub path: String,
    pub kind: String,
    pub from: Option<String>,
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
    if !matches!(cfg.executor.as_str(), "shell" | "native") {
        check_docker(&cfg).await?;
    } else {
        tracing::info!(executor = %cfg.executor, "starting host runner without Docker");
    }
    let client = Client::builder().timeout(Duration::from_secs(60)).build()?;
    tracing::info!(server = %cfg.server, executor = %cfg.executor, slots = cfg.concurrency, labels = ?cfg.labels, "runner started; waiting for work");
    if cfg.ephemeral {
        // One job, then exit.
        loop {
            if let Some(job) = claim(&client, &cfg).await? {
                let outcome = execute(&client, &cfg, job).await;
                tracing::info!("job finished: {outcome}; exiting (ephemeral runner)");
                return Ok(());
            }
        }
    }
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
        }
        Ok(o) => bail!(
            "docker is not working: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => bail!("cannot run {:?}: {e}", cfg.docker),
    }
    // A runtime or network that does not exist would fail every job: refuse to start instead.
    if let Some(runtime) = &cfg.runtime {
        let out = Command::new(&cfg.docker)
            .args(["info", "--format", "{{json .Runtimes}}"])
            .output()
            .await?;
        let runtimes: serde_json::Value =
            serde_json::from_slice(&out.stdout).unwrap_or(serde_json::Value::Null);
        if runtimes.get(runtime).is_none() {
            bail!(
                "container runtime {runtime:?} is not configured in {}; runtimes: {}",
                cfg.docker,
                String::from_utf8_lossy(&out.stdout).trim()
            );
        }
        tracing::info!(runtime = %runtime, isolated = cfg.isolated, "step containers use this runtime");
    }
    if let Some(network) = &cfg.network {
        let out = Command::new(&cfg.docker)
            .args(["network", "inspect", "--format", "{{.Name}}", network])
            .output()
            .await?;
        if !out.status.success() {
            bail!("docker network {network:?} does not exist");
        }
    }
    Ok(())
}

/// `--runtime` and `--network` for a container that runs a job's code.
fn sandbox_args(cfg: &RunnerConfig) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(r) = &cfg.runtime {
        args.extend(["--runtime".to_string(), r.clone()]);
    }
    if let Some(n) = &cfg.network {
        args.extend(["--network".to_string(), n.clone()]);
    }
    args
}

async fn claim(client: &Client, cfg: &RunnerConfig) -> anyhow::Result<Option<Job>> {
    let res = client
        .post(format!("{}/api/v1/runner/claim", cfg.server))
        .bearer_auth(&cfg.token)
        .header("X-Bytewharf-Request", "1")
        .json(&json!({
            "labels": cfg.labels,
            "version": env!("CARGO_PKG_VERSION"),
            "capacity": if cfg.ephemeral { 1 } else { cfg.concurrency },
            "executor": cfg.executor,
            "sandbox": cfg.sandbox(),
        }))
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
        (Some(path), "success") if !is_host_executor(&cfg.executor) => {
            match send_generated(cfg, &api, &job, &volume, path).await {
                Ok(()) => (status, error),
                Err(e) => ("failure", format!("generated pipeline: {e:#}")),
            }
        }
        (Some(path), "success") => match send_generated_host(&cfg, &api, &volume, path).await {
            Ok(()) => (status, error),
            Err(e) => ("failure", format!("generated pipeline: {e:#}")),
        },
        _ => (status, error),
    };
    let (status, error) = if is_host_executor(&cfg.executor) {
        let collected = collect_host_outputs(&cfg, &api, &job, &volume, status).await;
        let _ = tokio::fs::remove_dir_all(host_workspace_dir(&volume)).await;
        match collected {
            Ok(()) => (status, error),
            Err(e) if status == "success" => ("failure", format!("{e:#}")),
            Err(e) => {
                tracing::warn!("collecting outputs of a failed job: {e:#}");
                (status, error)
            }
        }
    } else {
        let mut collected = collect_outputs(cfg, &api, &job, &tag, &volume, status).await;
        for attempt in 1..DOCKER_ATTEMPTS {
            let Err(e) = &collected else { break };
            tracing::warn!("collecting outputs failed (attempt {attempt}), retrying: {e:#}");
            let _ = docker(cfg, &["rm", "-f", &format!("{tag}-out")]).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
            collected = collect_outputs(cfg, &api, &job, &tag, &volume, status).await;
        }
        match collected {
            Ok(()) => (status, error),
            Err(e) if status == "success" => ("failure", format!("{e:#}")),
            Err(e) => {
                tracing::warn!("collecting outputs of a failed job: {e:#}");
                (status, error)
            }
        }
    };
    if !is_host_executor(&cfg.executor) {
        let _ = Command::new(&cfg.docker)
            .args(["volume", "rm", "-f", &volume])
            .output()
            .await;
    }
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
    if is_host_executor(&cfg.executor) {
        prepare_host_workspace(cfg, api, job, volume)
            .await
            .context("prepare the workspace")?;
    } else {
        // The Docker CLI occasionally fails without a reason (seen with Docker Desktop under
        // load); start the workspace again from scratch before giving up.
        let mut attempt = 1;
        loop {
            match prepare_workspace(cfg, api, job, tag, volume).await {
                Ok(()) => break,
                Err(e) if attempt < DOCKER_ATTEMPTS => {
                    tracing::warn!(
                        "preparing the workspace failed (attempt {attempt}), retrying: {e:#}"
                    );
                    let _ = docker(cfg, &["rm", "-f", &format!("{tag}-init")]).await;
                    let _ = docker(cfg, &["volume", "rm", "-f", volume]).await;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    attempt += 1;
                }
                Err(e) => return Err(e.context("prepare the workspace")),
            }
        }
    }

    for (idx, step) in job.steps.iter().enumerate() {
        if api.cancelled.load(Ordering::SeqCst) {
            return Ok("cancelled");
        }
        api.post(&format!("/steps/{idx}/start"), None)
            .await
            .context("start step")?;
        let outcome = if is_host_executor(&cfg.executor) {
            run_host_step(cfg, api, job, idx, step, volume, deadline).await
        } else {
            run_step(
                cfg,
                api,
                job,
                idx,
                step,
                &format!("{tag}-{idx}"),
                volume,
                deadline,
            )
            .await
        };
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
        .args(
            cfg.runtime
                .iter()
                .flat_map(|r| ["--runtime".to_string(), r.clone()]),
        )
        .args(["--security-opt", "no-new-privileges"])
        .args(["-v", &format!("{volume}:/workspace:ro"), "-w", "/workspace"])
        .args(["--entrypoint", "cat", image, "--", path])
        .stdin(Stdio::null())
        .output()
        .await?;
    if !out.status.success() {
        bail!("could not read {path}: {}", failure(&out));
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
    let images: std::collections::BTreeSet<&str> =
        job.steps.iter().map(|s| s.image.as_str()).collect();
    let mut uncached = Vec::new();
    for image in &images {
        match load_shared_image(cfg, api, image).await {
            Ok(true) => {}
            Ok(false) => uncached.push(*image),
            Err(e) => tracing::warn!("shared image cache, {image}: {e:#}"),
        }
    }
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
    let copied = async {
        copy_source(cfg, api, &holder).await?;
        unpack_downloads(cfg, api, job, &holder).await
    }
    .await;
    let _ = docker(cfg, &["rm", "-f", &holder]).await;
    // `docker create` pulled the first image; images of later steps are shared once a job
    // that pulled them runs again on this runner.
    for image in uncached {
        if let Err(e) = publish_shared_image(cfg, api, image).await {
            tracing::warn!("shared image cache, {image}: {e:#}");
        }
    }
    copied
}

/// The shared image cache keeps `docker save` archives of step images on the server, so a
/// runner that does not have an image yet loads it from there instead of pulling it from
/// its registry. Returns whether the server already has the image.
async fn load_shared_image(cfg: &RunnerConfig, api: &JobApi, image: &str) -> anyhow::Result<bool> {
    let mut url = reqwest::Url::parse(&format!("{}/api/v1/runner/job/layer-cache", api.base))?;
    url.query_pairs_mut()
        .append_pair("scope", &format!("image:{image}"));
    let list: serde_json::Value = api
        .client
        .get(url)
        .bearer_auth(&api.token)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let Some(digest) = list["layers"][0]["layerDigest"]
        .as_str()
        .map(str::to_string)
    else {
        return Ok(false);
    };
    let present = Command::new(&cfg.docker)
        .args(["image", "inspect", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());
    if present {
        return Ok(true);
    }
    let res = api
        .client
        .get(format!(
            "{}/api/v1/runner/job/layer-cache/blobs/{digest}",
            api.base
        ))
        .bearer_auth(&api.token)
        .timeout(Duration::from_secs(3600))
        .send()
        .await?
        .error_for_status()?;
    let mut child = Command::new(&cfg.docker)
        .args(["load", "-q"])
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
        bail!("docker load: {}", failure(&out));
    }
    tracing::info!("loaded {image} from the shared image cache");
    Ok(true)
}

/// Saves a local image and uploads it to the shared image cache.
async fn publish_shared_image(cfg: &RunnerConfig, api: &JobApi, image: &str) -> anyhow::Result<()> {
    use sha2::{Digest, Sha256};
    let file = std::env::temp_dir().join(format!("bw-image-{}.tar", random_suffix()));
    let saved = Command::new(&cfg.docker)
        .arg("save")
        .arg("-o")
        .arg(&file)
        .arg(image)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .await?;
    let result = async {
        if !saved.status.success() {
            bail!("docker save: {}", failure(&saved));
        }
        let mut hasher = Sha256::new();
        let mut f = tokio::fs::File::open(&file).await?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = f.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let digest = format!("sha256:{}", hex::encode(hasher.finalize()));
        let mut url = reqwest::Url::parse(&format!("{}/api/v1/runner/job/layer-cache", api.base))?;
        url.path_segments_mut()
            .map_err(|()| anyhow::anyhow!("bad server URL"))?
            .push(&format!("image:{image}"))
            .push(&digest);
        let body = reqwest::Body::wrap_stream(tokio_util::io::ReaderStream::new(
            tokio::fs::File::open(&file).await?,
        ));
        let res = api
            .client
            .put(url)
            .bearer_auth(&api.token)
            .header("X-Bytewharf-Request", "1")
            .header("Content-Type", "application/x-tar")
            .timeout(Duration::from_secs(3600))
            .body(body)
            .send()
            .await?;
        if !res.status().is_success() {
            bail!(
                "the server answered {}: {}",
                res.status(),
                res.text().await.unwrap_or_default()
            );
        }
        tracing::info!("shared {image} through the image cache");
        Ok(())
    }
    .await;
    let _ = tokio::fs::remove_file(&file).await;
    result
}

/// Unpacks the artifacts and cache the job gets into the workspace.
async fn unpack_downloads(
    cfg: &RunnerConfig,
    api: &JobApi,
    job: &Job,
    holder: &str,
) -> anyhow::Result<()> {
    if job.downloads.is_empty() {
        return Ok(());
    }
    // `docker cp` needs the parent directories to exist: create them with a small archive of
    // directory entries.
    let parents: std::collections::BTreeSet<&str> = job
        .downloads
        .iter()
        .filter_map(|d| d.path.rsplit_once('/').map(|(p, _)| p))
        .collect();
    if !parents.is_empty() {
        let tar = directories_tar(parents.iter().copied())?;
        pipe_into(cfg, &format!("{holder}:/workspace"), tar).await?;
    }
    for d in &job.downloads {
        let res = api
            .client
            .get(format!("{}/api/v1/runner/job/files/{}", api.base, d.id))
            .bearer_auth(&api.token)
            .timeout(Duration::from_secs(3600))
            .send()
            .await?;
        if !res.status().is_success() {
            let what = match &d.from {
                Some(job) => format!("artifact {} from {job}", d.path),
                None => format!("{} {}", d.kind, d.path),
            };
            if d.kind == "cache" {
                // A cache is an optimisation; carry on without it.
                tracing::warn!("could not download {what}: {}", res.status());
                continue;
            }
            bail!("could not download {what}: {}", res.status());
        }
        let parent = match d.path.rsplit_once('/') {
            Some((p, _)) => format!("{holder}:/workspace/{p}"),
            None => format!("{holder}:/workspace"),
        };
        let mut child = Command::new(&cfg.docker)
            .args(["cp", "-", &parent])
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
            bail!("unpacking {}: {}", d.path, failure(&out));
        }
    }
    Ok(())
}

async fn pipe_into(cfg: &RunnerConfig, dest: &str, data: Vec<u8>) -> anyhow::Result<()> {
    let mut child = Command::new(&cfg.docker)
        .args(["cp", "-", dest])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdin = child.stdin.take().expect("stdin is piped");
    stdin.write_all(&data).await?;
    drop(stdin);
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        bail!("docker cp: {}", failure(&out));
    }
    Ok(())
}

/// A tar archive holding just directories (and their parents), mode 0755.
pub fn directories_tar<'a>(dirs: impl Iterator<Item = &'a str>) -> anyhow::Result<Vec<u8>> {
    let mut all = std::collections::BTreeSet::new();
    for d in dirs {
        let mut acc = String::new();
        for part in d.split('/') {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(part);
            all.insert(acc.clone());
        }
    }
    let mut out = Vec::new();
    for d in all {
        let name = format!("{d}/");
        if name.len() > 99 {
            bail!("the path {d:?} is too long to unpack into");
        }
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000755\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(b"00000000000\0");
        h[136..148].copy_from_slice(b"00000000000\0");
        h[156] = b'5';
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&h);
    }
    out.extend_from_slice(&[0u8; 1024]);
    Ok(out)
}

/// After the steps: sends test reports (always), artifacts (on success, or always if asked)
/// and the cache (on success, unless it was restored exactly).
async fn collect_outputs(
    cfg: &RunnerConfig,
    api: &JobApi,
    job: &Job,
    tag: &str,
    volume: &str,
    status: &str,
) -> anyhow::Result<()> {
    let artifacts = job
        .artifacts
        .as_ref()
        .filter(|a| status == "success" || a.always);
    let cache = job
        .cache
        .as_ref()
        .filter(|c| status == "success" && !c.exact);
    if job.reports.is_empty() && artifacts.is_none() && cache.is_none() {
        return Ok(());
    }
    let image = &job.steps.first().context("the job has no steps")?.image;
    let holder = format!("{tag}-out");
    docker(
        cfg,
        &[
            "create",
            "--name",
            &holder,
            "-v",
            &format!("{volume}:/workspace"),
            image,
            "true",
        ],
    )
    .await?;
    let result = async {
        for (i, path) in job.reports.iter().enumerate() {
            match upload_path(cfg, api, &holder, path, &format!("/reports/{i}")).await {
                Ok(true) => {}
                Ok(false) => tracing::info!("no test report at {path}"),
                Err(e) => tracing::warn!("test report {path}: {e:#}"),
            }
        }
        if let Some(a) = artifacts {
            for (i, path) in a.paths.iter().enumerate() {
                if !upload_path(cfg, api, &holder, path, &format!("/artifacts/{i}"))
                    .await
                    .with_context(|| format!("artifact {path}"))?
                {
                    bail!("artifact {path}: not found in the workspace");
                }
            }
        }
        if let Some(c) = cache {
            let begin: serde_json::Value = api
                .client
                .post(format!("{}/api/v1/runner/job/cache", api.base))
                .bearer_auth(&api.token)
                .header("X-Bytewharf-Request", "1")
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            if begin["upload"] == true {
                for (i, path) in c.paths.iter().enumerate() {
                    if let Err(e) =
                        upload_path(cfg, api, &holder, path, &format!("/cache/{i}")).await
                    {
                        tracing::warn!("cache path {path}: {e:#}");
                    }
                }
                api.post("/cache/done", None).await?;
            }
        }
        Ok(())
    }
    .await;
    let _ = docker(cfg, &["rm", "-f", &holder]).await;
    result
}

/// Streams a tar of one workspace path to the job API with PUT. Returns false when the path
/// does not exist.
async fn upload_path(
    cfg: &RunnerConfig,
    api: &JobApi,
    holder: &str,
    path: &str,
    endpoint: &str,
) -> anyhow::Result<bool> {
    let mut cmd = Command::new(&cfg.docker);
    cmd.args(["cp", &format!("{holder}:/workspace/{path}"), "-"]);
    match upload_tar(api, cmd, endpoint).await {
        Ok(()) => Ok(true),
        Err(e) if e.downcast_ref::<NoArchive>().is_some() => Ok(false),
        Err(e) => Err(e),
    }
}

/// The archive command wrote nothing and failed: the path does not exist.
#[derive(Debug)]
struct NoArchive;
impl std::fmt::Display for NoArchive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no such path")
    }
}
impl std::error::Error for NoArchive {}

/// Runs `cmd`, which writes a tar archive to stdout, and streams it to the job API with PUT.
async fn upload_tar(api: &JobApi, mut cmd: Command, endpoint: &str) -> anyhow::Result<()> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut first = vec![0u8; 64 * 1024];
    let n = stdout.read(&mut first).await?;
    if n == 0 {
        let out = child.wait_with_output().await?;
        if out.status.success() {
            bail!("the archive command produced no archive");
        }
        return Err(NoArchive.into());
    }
    first.truncate(n);
    let head =
        futures_util::stream::once(
            async move { Ok::<_, std::io::Error>(bytes::Bytes::from(first)) },
        );
    let rest = tokio_util::io::ReaderStream::new(stdout);
    let body = reqwest::Body::wrap_stream(head.chain(rest));
    let res = api
        .client
        .put(format!("{}/api/v1/runner/job{endpoint}", api.base))
        .bearer_auth(&api.token)
        .header("X-Bytewharf-Request", "1")
        .header("Content-Type", "application/x-tar")
        .timeout(Duration::from_secs(3600))
        .body(body)
        .send()
        .await?;
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        bail!("archive: {}", failure(&out));
    }
    if !res.status().is_success() {
        bail!(
            "the server answered {}: {}",
            res.status(),
            res.text().await.unwrap_or_default()
        );
    }
    Ok(())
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
        bail!("docker cp: {}", failure(&out));
    }
    Ok(())
}

/// How often workspace preparation and output collection are tried.
const DOCKER_ATTEMPTS: u32 = 3;

async fn docker(cfg: &RunnerConfig, args: &[&str]) -> anyhow::Result<()> {
    let out = Command::new(&cfg.docker)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await?;
    if !out.status.success() {
        bail!("docker {}: {}", args[0], failure(&out));
    }
    Ok(())
}

/// Why a command failed: its error output, else its normal output, else its exit status
/// (the Docker CLI sometimes fails without printing anything).
fn failure(out: &std::process::Output) -> String {
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !err.is_empty() {
        return err;
    }
    let std = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if !std.is_empty() {
        return std;
    }
    format!("failed without output ({})", out.status)
}

enum StepOutcome {
    Exited(i64),
    Cancelled,
    TimedOut,
}

#[allow(clippy::too_many_arguments)]
async fn run_step(
    cfg: &RunnerConfig,
    api: &JobApi,
    job: &Job,
    idx: usize,
    step: &JobStep,
    container: &str,
    volume: &str,
    deadline: tokio::time::Instant,
) -> anyhow::Result<StepOutcome> {
    let mut cmd = Command::new(&cfg.docker);
    let memory = job.resources.memory.as_ref().or(cfg.memory.as_ref());
    let cpus = job.resources.cpus.as_ref().or(cfg.cpus.as_ref());
    cmd.args([
        "run",
        "--rm",
        "--name",
        container,
        "--label",
        "bytewharf=step",
    ])
    .args(["--security-opt", "no-new-privileges"])
    .args(sandbox_args(cfg))
    .args(["-v", &format!("{volume}:/workspace"), "-w", "/workspace"]);
    if let Some(m) = memory {
        cmd.args(["--memory", m]);
    }
    if let Some(c) = cpus {
        cmd.args(["--cpus", c]);
    }
    if let Some(p) = cfg.pids_limit.as_ref() {
        cmd.args(["--pids-limit", p]);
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
    cmd.arg("-e")
        .arg("BYTEWHARF_EXECUTOR")
        .env("BYTEWHARF_EXECUTOR", &cfg.executor);
    for (k, v) in step.env.iter().chain(step.secrets.iter()) {
        cmd.arg("-e").arg(k).env(k, v);
    }
    let script = if job.debug {
        format!(
            "echo '[bytewharf] debug: environment'\nenv | sort\necho '[bytewharf] debug: workspace'\nls -la\nset -ex\n{}",
            step.run
        )
    } else {
        format!("set -e\n{}", step.run)
    };
    cmd.args(["--entrypoint", "sh", &step.image, "-c"])
        .arg(script)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let child = cmd.spawn().context("start docker")?;
    collect_child_logs(cfg, api, idx, step, Some(container), child, deadline).await
}

fn is_host_executor(executor: &str) -> bool {
    matches!(executor, "shell" | "native")
}

/// A host job's workspace: a fresh directory per job, removed when the job ends.
fn host_workspace_dir(volume: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("bw-ws-{volume}"))
}

/// Unpacks a tar stream from the job API into `dir` with the system `tar`.
async fn untar_into(
    cfg: &RunnerConfig,
    res: reqwest::Response,
    dir: &std::path::Path,
) -> anyhow::Result<()> {
    let mut tar = Command::new("tar");
    as_step_user(cfg, &mut tar);
    if cfg.step_user.is_some() {
        // As the step user: a directory the job made cannot lead it outside the workspace.
        tar.arg("--no-same-owner");
        let mut mkdir = Command::new("mkdir");
        as_step_user(cfg, &mut mkdir);
        let out = mkdir.arg("-p").arg(dir).output().await?;
        if !out.status.success() {
            bail!("mkdir: {}", failure(&out));
        }
    } else {
        tokio::fs::create_dir_all(dir).await?;
    }
    let mut child = tar
        .arg("-xf")
        .arg("-")
        .arg("-C")
        .arg(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("start tar")?;
    let mut stdin = child.stdin.take().expect("stdin is piped");
    let mut stream = res.bytes_stream();
    while let Some(chunk) = stream.next().await {
        stdin.write_all(&chunk?).await?;
    }
    drop(stdin);
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        bail!("tar: {}", failure(&out));
    }
    Ok(())
}

/// The host counterpart of `prepare_workspace`: the commit's files, then the artifacts and
/// cache the job gets.
async fn prepare_host_workspace(
    cfg: &RunnerConfig,
    api: &JobApi,
    job: &Job,
    volume: &str,
) -> anyhow::Result<()> {
    let dir = host_workspace_dir(volume);
    #[cfg(unix)]
    if let Some(u) = &cfg.step_user {
        // Fresh and owned by the step user; nothing else of the job's is created as root.
        use std::os::unix::fs::{PermissionsExt, chown};
        let _ = tokio::fs::remove_dir_all(&dir).await;
        tokio::fs::create_dir(&dir).await?;
        chown(&dir, Some(u.uid), Some(u.gid))?;
        tokio::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).await?;
    }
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
    untar_into(cfg, res, &dir)
        .await
        .context("unpacking the source")?;
    for d in &job.downloads {
        let res = api
            .client
            .get(format!("{}/api/v1/runner/job/files/{}", api.base, d.id))
            .bearer_auth(&api.token)
            .timeout(Duration::from_secs(3600))
            .send()
            .await?;
        if !res.status().is_success() {
            if d.kind == "cache" {
                tracing::warn!("could not download cache {}: {}", d.path, res.status());
                continue;
            }
            bail!("could not download {} {}: {}", d.kind, d.path, res.status());
        }
        let parent = match d.path.rsplit_once('/') {
            Some((p, _)) => dir.join(p),
            None => dir.clone(),
        };
        untar_into(cfg, res, &parent)
            .await
            .with_context(|| format!("unpacking {}", d.path))?;
    }
    Ok(())
}

/// Streams a tar of one host workspace path to the job API. Returns false when the path
/// does not exist.
async fn upload_host_path(
    cfg: &RunnerConfig,
    api: &JobApi,
    volume: &str,
    path: &str,
    endpoint: &str,
) -> anyhow::Result<bool> {
    let dir = host_workspace_dir(volume);
    let full = dir.join(path);
    if !full.starts_with(&dir) || path.split('/').any(|c| c == "..") {
        bail!("{path} is outside the workspace");
    }
    if tokio::fs::symlink_metadata(&full).await.is_err() {
        return Ok(false);
    }
    // Same layout as `docker cp`: the archive's root is the path's last component.
    let (parent, name) = match path.trim_end_matches('/').rsplit_once('/') {
        Some((p, n)) => (dir.join(p), n.to_string()),
        None => (dir.clone(), path.trim_end_matches('/').to_string()),
    };
    let mut cmd = Command::new("tar");
    as_step_user(cfg, &mut cmd);
    cmd.arg("-cf").arg("-").arg("-C").arg(&parent).arg(&name);
    upload_tar(api, cmd, endpoint).await.map(|()| true)
}

async fn collect_host_outputs(
    cfg: &RunnerConfig,
    api: &JobApi,
    job: &Job,
    volume: &str,
    status: &str,
) -> anyhow::Result<()> {
    for (i, path) in job.reports.iter().enumerate() {
        match upload_host_path(cfg, api, volume, path, &format!("/reports/{i}")).await {
            Ok(true) => {}
            Ok(false) => tracing::info!("no test report at {path}"),
            Err(e) => tracing::warn!("test report {path}: {e:#}"),
        }
    }
    if let Some(a) = job
        .artifacts
        .as_ref()
        .filter(|a| status == "success" || a.always)
    {
        for (i, path) in a.paths.iter().enumerate() {
            if !upload_host_path(cfg, api, volume, path, &format!("/artifacts/{i}"))
                .await
                .with_context(|| format!("artifact {path}"))?
            {
                bail!("artifact {path}: not found in the workspace");
            }
        }
    }
    if let Some(c) = job
        .cache
        .as_ref()
        .filter(|c| status == "success" && !c.exact)
    {
        let begin: serde_json::Value = api
            .client
            .post(format!("{}/api/v1/runner/job/cache", api.base))
            .bearer_auth(&api.token)
            .header("X-Bytewharf-Request", "1")
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if begin["upload"] == true {
            for (i, path) in c.paths.iter().enumerate() {
                if let Err(e) = upload_host_path(cfg, api, volume, path, &format!("/cache/{i}")).await {
                    tracing::warn!("cache path {path}: {e:#}");
                }
            }
            api.post("/cache/done", None).await?;
        }
    }
    Ok(())
}

async fn send_generated_host(
    cfg: &RunnerConfig,
    api: &JobApi,
    volume: &str,
    path: &str,
) -> anyhow::Result<()> {
    let dir = host_workspace_dir(volume);
    let full = dir.join(path);
    if !full.starts_with(&dir) || path.split('/').any(|c| c == "..") {
        bail!("{path} is outside the workspace");
    }
    let bytes = if cfg.step_user.is_some() {
        // Read as the step user, so a symlink cannot point the runner at its own files.
        let mut cat = Command::new("cat");
        as_step_user(cfg, &mut cat);
        let out = cat.arg("--").arg(&full).output().await?;
        if !out.status.success() {
            bail!("{path}: {}", failure(&out));
        }
        out.stdout
    } else {
        tokio::fs::read(full).await?
    };
    if bytes.len() > 64 * 1024 {
        bail!("{path} is larger than 64 KiB");
    }
    let res = api
        .client
        .post(format!("{}/api/v1/runner/job/generated", api.base))
        .bearer_auth(&api.token)
        .header("X-Bytewharf-Request", "1")
        .header("Content-Type", "text/yaml; charset=utf-8")
        .body(bytes)
        .send()
        .await?;
    if !res.status().is_success() {
        bail!("{}", res.text().await.unwrap_or_default());
    }
    Ok(())
}

async fn find_sh() -> Option<&'static std::path::Path> {
    static SH: tokio::sync::OnceCell<Option<std::path::PathBuf>> =
        tokio::sync::OnceCell::const_new();
    SH.get_or_init(|| async {
        let mut candidates: Vec<std::path::PathBuf> = vec![std::path::PathBuf::from("sh")];
        if cfg!(windows) {
            for var in ["ProgramFiles", "ProgramFiles(x86)", "LocalAppData"] {
                if let Ok(base) = std::env::var(var) {
                    let base = std::path::PathBuf::from(base);
                    candidates.push(base.join("Git\\bin\\sh.exe"));
                    candidates.push(base.join("Git\\usr\\bin\\sh.exe"));
                    candidates.push(base.join("Programs\\Git\\bin\\sh.exe"));
                }
            }
        }
        for path in candidates {
            let ok = Command::new(&path)
                .args(["-c", "exit 0"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .is_ok_and(|s| s.success());
            if ok {
                return Some(path);
            }
        }
        None
    })
    .await
    .as_deref()
}

/// Runs one step directly on the runner's host, in the job's workspace directory. The step
/// gets a clean environment: a few variables a shell needs, then the job's own variables
/// and secrets, never the runner's (its token in particular).
async fn run_host_step(
    cfg: &RunnerConfig,
    api: &JobApi,
    job: &Job,
    idx: usize,
    step: &JobStep,
    volume: &str,
    deadline: tokio::time::Instant,
) -> anyhow::Result<StepOutcome> {
    let dir = host_workspace_dir(volume);
    // `sh` where there is one (including Git for Windows); otherwise the step
    // becomes a batch file, so that every line of it runs.
    let mut cmd = if let Some(sh) = find_sh().await {
        let script = if job.debug {
            format!("set -ex\n{}", step.run)
        } else {
            format!("set -e\n{}", step.run)
        };
        let mut c = Command::new(sh);
        c.args(["-c", &script]);
        c
    } else {
        let file = dir.join(format!(".bytewharf-step-{idx}.cmd"));
        let body = format!(
            "@echo {}\r\n{}\r\n",
            if job.debug { "on" } else { "off" },
            step.run
                .lines()
                .collect::<Vec<_>>()
                .join("\r\nif errorlevel 1 exit /b %errorlevel%\r\n")
        );
        tokio::fs::write(&file, body).await?;
        let mut c = Command::new("cmd");
        c.arg("/C").arg(&file);
        c
    };
    cmd.env_clear();
    for key in [
        "PATH",
        "HOME",
        "USER",
        "LANG",
        "TMPDIR",
        "USERPROFILE",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "COMSPEC",
        "PATHEXT",
        "WINDIR",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "TEMP",
        "TMP",
    ] {
        if let Ok(v) = std::env::var(key) {
            cmd.env(key, v);
        }
    }
    if let Some(u) = &cfg.step_user {
        cmd.env("HOME", &u.home).env("USER", &u.name).env("LOGNAME", &u.name);
    }
    as_step_user(cfg, &mut cmd);
    cmd.current_dir(&dir)
        .env("BYTEWHARF_EXECUTOR", &cfg.executor)
        .env("BYTEWHARF_WORKSPACE", &dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (k, v) in step.env.iter().chain(step.secrets.iter()) {
        cmd.env(k, v);
    }
    let child = cmd.spawn().context("start host step")?;
    collect_child_logs(cfg, api, idx, step, None, child, deadline).await
}

async fn collect_child_logs(
    cfg: &RunnerConfig,
    api: &JobApi,
    idx: usize,
    step: &JobStep,
    container: Option<&str>,
    mut child: tokio::process::Child,
    deadline: tokio::time::Instant,
) -> anyhow::Result<StepOutcome> {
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

    let masks = secret_masks(step.secrets.values());
    let uploader = tokio::spawn(upload_logs(api.clone(), idx, rx, masks));

    let outcome = tokio::select! {
        status = child.wait() => StepOutcome::Exited(status?.code().map(i64::from).unwrap_or(-1)),
        _ = tokio::time::sleep_until(deadline) => StepOutcome::TimedOut,
        _ = wait_for_cancel(&api.cancelled) => StepOutcome::Cancelled,
    };
    if !matches!(outcome, StepOutcome::Exited(_)) {
        if let Some(c) = container {
            let _ = Command::new(&cfg.docker).args(["kill", c]).output().await;
        }
        let _ = child.kill().await;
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
        let cut = match pending.iter().rposition(|&b| b == b'\n') {
            _ if !open => pending.len(),
            Some(i) => i + 1,
            // A long line with no end yet: send it whole rather than hold it forever.
            None if pending.len() >= 64 * 1024 => pending.len(),
            None => continue,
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

/// The strings masked in a step's log: each secret value, and each line of a multi-line one
/// (a private key, say), since uploads are cut at line ends and may split the whole value.
pub fn secret_masks<'a>(values: impl Iterator<Item = &'a String>) -> Vec<String> {
    let mut masks: Vec<String> = Vec::new();
    for v in values {
        let lines = v.lines().map(|l| l.trim_end_matches('\r'));
        for m in std::iter::once(v.as_str()).chain(lines.filter(|_| v.contains('\n'))) {
            if m.trim().len() >= 3 && !masks.iter().any(|x| x == m) {
                masks.push(m.to_string());
            }
        }
    }
    // Longest first, so a whole value is masked before any of its lines.
    masks.sort_by_key(|m| std::cmp::Reverse(m.len()));
    masks
}

/// Replaces every occurrence of a secret value with ***. Works on bytes, so output that is not
/// UTF-8 (or a chunk cut inside a character) passes through unchanged.
pub fn mask(mut chunk: Vec<u8>, secrets: &[String]) -> Vec<u8> {
    for s in secrets
        .iter()
        .map(|s| s.as_bytes())
        .filter(|s| !s.is_empty())
    {
        if !chunk.windows(s.len()).any(|w| w == s) {
            continue;
        }
        let mut out = Vec::with_capacity(chunk.len());
        let mut i = 0;
        while i < chunk.len() {
            if chunk[i..].starts_with(s) {
                out.extend_from_slice(b"***");
                i += s.len();
            } else {
                out.push(chunk[i]);
                i += 1;
            }
        }
        chunk = out;
    }
    chunk
}

fn random_suffix() -> String {
    let mut b = [0u8; 4];
    rand::fill(&mut b);
    hex::encode(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(executor: &str, runtime: Option<&str>, isolated: bool) -> RunnerConfig {
        RunnerConfig {
            server: "http://server".into(),
            token: "bwr_x".into(),
            docker: "docker".into(),
            memory: None,
            cpus: None,
            pids_limit: None,
            concurrency: 1,
            labels: vec![],
            executor: executor.into(),
            ephemeral: false,
            runtime: runtime.map(Into::into),
            network: None,
            isolated,
            disposable: false,
            step_user: None,
        }
    }

    #[test]
    fn disposable_mode_runs_one_job_as_an_unprivileged_account() {
        let job_user = StepUser {
            name: "bwjob".into(),
            uid: 1001,
            gid: 1001,
            home: "/home/bwjob".into(),
        };
        let passwd = "root:x:0:0:root:/root:/bin/bash\nbwjob:x:1001:1001::/home/bwjob:/usr/sbin/nologin\n";
        assert_eq!(StepUser::find(passwd, "bwjob"), Some(job_user.clone()));
        assert_eq!(StepUser::find(passwd, "bw"), None);
        assert_eq!(StepUser::find("bwjob:x:oops:1::/:/bin/sh", "bwjob"), None);

        let disposable = |ephemeral: bool, executor: &str, user: Option<StepUser>| RunnerConfig {
            ephemeral,
            disposable: true,
            step_user: user,
            ..config(executor, None, false)
        };
        let ok = disposable(true, "shell", Some(job_user.clone())).checked();
        if cfg!(unix) {
            assert_eq!(ok.unwrap().sandbox(), DISPOSABLE_SANDBOX);
        } else {
            // Steps cannot be run as another account here.
            assert!(ok.is_err());
        }
        // One job only, on the machine itself, and never as the runner's own account.
        assert!(disposable(false, "shell", Some(job_user.clone())).checked().is_err());
        assert!(disposable(true, "docker", Some(job_user)).checked().is_err());
        assert!(disposable(true, "shell", None).checked().is_err());
    }

    #[test]
    fn isolated_mode_needs_a_sandboxed_container_runtime() {
        let ok = config("docker", Some("runsc"), true).checked().unwrap();
        assert_eq!(ok.sandbox(), "runsc");
        assert_eq!(
            sandbox_args(&ok),
            ["--runtime", "runsc"].map(String::from).to_vec()
        );
        // Never steps on the host, never without a sandboxing runtime.
        assert!(config("shell", Some("runsc"), true).checked().is_err());
        assert!(config("docker", None, true).checked().is_err());
        // Names are passed to docker as flag values, so they must be plain names.
        assert!(
            config("docker", Some("--privileged"), false)
                .checked()
                .is_err()
        );
        // A runtime alone does not make a runner report a sandbox.
        assert_eq!(config("docker", Some("runsc"), false).sandbox(), "");
        assert_eq!(
            config("docker", None, false).checked().unwrap().sandbox(),
            ""
        );
    }

    #[test]
    fn masks_secrets() {
        let out = mask(
            b"token=s3cr3t and again s3cr3t\n".to_vec(),
            &["s3cr3t".into()],
        );
        assert_eq!(out, b"token=*** and again ***\n");
        assert_eq!(mask(b"plain".to_vec(), &[]), b"plain");

        let key = "-----BEGIN KEY-----\nAAAAsecretline\n-----END KEY-----".to_string();
        let masks = secret_masks([&key].into_iter());
        assert_eq!(masks[0], key);
        // A chunk holding only part of the key still hides the key's lines.
        let out = mask(b"AAAAsecretline\n".to_vec(), &masks);
        assert_eq!(out, b"***\n");
        // Bytes that are not UTF-8 are kept as they are.
        assert_eq!(
            mask(vec![0xff, b'x', 0xfe], &["abc".into()]),
            vec![0xff, b'x', 0xfe]
        );
    }
}

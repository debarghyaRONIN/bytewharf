//! Runs workspace containers through the Docker CLI.
//!
//! Each workspace is one container, `bytewharf-ws-<instance>-<id>`, with its home directory on
//! a volume of the same name, so files, settings and extensions survive stops and restarts.
//! code-server listens on port 8080 inside the container, published on a random loopback port
//! that only this server connects to; browsers reach it through the server's proxy.
//!
//! Containers are labelled with this install's instance id, so several installs (or test
//! servers) can share one Docker host without touching each other's workspaces.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, bail};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

/// The port code-server listens on inside the container.
const CODE_SERVER_PORT: u16 = 8080;
/// How long a started container may take before code-server answers.
const READY_TIMEOUT: Duration = Duration::from_secs(120);

/// Prepares the repository on first start, sets up Git, runs any template setup script once,
/// then becomes code-server. Runs as the image's user. Values arrive as environment variables,
/// never spliced into the script.
const STARTUP_SCRIPT: &str = r#"set -e
dir="$HOME/$BYTEWHARF_REPO"
if [ ! -e "$dir/.git" ]; then
  if [ -s /tmp/repo.bundle ]; then
    git -c init.defaultBranch="$BYTEWHARF_BRANCH" clone --quiet --no-checkout /tmp/repo.bundle "$dir"
    cd "$dir"
    git checkout --quiet "$BYTEWHARF_BRANCH" 2>/dev/null || git checkout --quiet -b "$BYTEWHARF_BRANCH"
    git remote set-url origin "$BYTEWHARF_GIT_URL"
  else
    git init --quiet -b "$BYTEWHARF_BRANCH" "$dir"
    git -C "$dir" remote add origin "$BYTEWHARF_GIT_URL"
  fi
fi
rm -f /tmp/repo.bundle 2>/dev/null || true
git config --global user.name "$BYTEWHARF_USER"
git config --global user.email "$BYTEWHARF_EMAIL"
git config --global --replace-all "credential.$BYTEWHARF_GIT_ORIGIN.helper" \
  '!f() { test "$1" = get && echo "username=$BYTEWHARF_USER" && echo "password=$BYTEWHARF_GIT_TOKEN"; }; f'
if [ -n "${BYTEWHARF_SETUP:-}" ] && [ ! -e "$HOME/.bytewharf-setup-done" ]; then
  (cd "$dir" && sh -c "$BYTEWHARF_SETUP")
  touch "$HOME/.bytewharf-setup-done"
fi
exec code-server --bind-addr 0.0.0.0:8080 --auth none --disable-telemetry --disable-update-check "$dir"
"#;

#[derive(Debug, Clone)]
pub struct Docker {
    pub bin: String,
    /// Identifies this install's containers and volumes.
    pub instance: String,
}

/// Everything needed to create a workspace's container.
pub struct ContainerSpec<'a> {
    pub image: &'a str,
    pub home: &'a str,
    pub memory: Option<&'a str>,
    pub cpus: Option<&'a str>,
    pub username: &'a str,
    pub email: &'a str,
    pub repo: &'a str,
    pub branch: &'a str,
    /// `<base>/git/<project>/<repo>.git`, as reached from inside the container.
    pub git_url: &'a str,
    /// The scheme and authority of `git_url`, which the Git credential applies to.
    pub git_origin: &'a str,
    pub git_token: &'a str,
    /// A `git bundle` of the repository to clone from, or `None` for an empty repository.
    pub bundle: Option<&'a Path>,
    /// Extra environment variables (from template and user config).
    pub env: &'a BTreeMap<String, String>,
    /// Resolved project secrets injected through process env (never CLI args).
    pub secrets: &'a BTreeMap<String, String>,
    /// Container TCP ports to publish on loopback for port forwarding.
    pub ports: &'a [u16],
    /// Optional first-run setup command.
    pub setup_script: Option<&'a str>,
    /// Optional home-volume tar archive from a snapshot to extract into `home`.
    pub snapshot_archive: Option<&'a Path>,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ContainerStats {
    pub cpu_percent: String,
    pub mem_usage: String,
    pub mem_percent: String,
    pub net_io: String,
    pub block_io: String,
    pub pids: String,
}

/// What Docker reports about a workspace's container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerState {
    Missing,
    Stopped,
    Running,
}

impl Docker {
    pub fn name(&self, id: i64) -> String {
        format!("bytewharf-ws-{}-{id}", self.instance)
    }

    async fn run(&self, args: &[&str]) -> anyhow::Result<String> {
        let out = Command::new(&self.bin)
            .args(args)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output()
            .await
            .with_context(|| format!("run {}", self.bin))?;
        if !out.status.success() {
            bail!(
                "docker {}: {}",
                args[0],
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Whether the Docker daemon answers.
    pub async fn available(&self) -> bool {
        self.version().await.is_ok()
    }

    pub async fn version(&self) -> anyhow::Result<String> {
        let out = self
            .run(&["version", "--format", "{{.Server.Version}}"])
            .await?;
        Ok(out.trim().to_string())
    }

    pub async fn state(&self, id: i64) -> anyhow::Result<ContainerState> {
        let name = self.name(id);
        let out = Command::new(&self.bin)
            .args([
                "inspect",
                "--type",
                "container",
                "--format",
                "{{.State.Running}}",
                &name,
            ])
            .stdin(Stdio::null())
            .output()
            .await?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            if err.contains("No such") {
                return Ok(ContainerState::Missing);
            }
            bail!("docker inspect: {}", err.trim());
        }
        Ok(match String::from_utf8_lossy(&out.stdout).trim() {
            "true" => ContainerState::Running,
            _ => ContainerState::Stopped,
        })
    }

    /// Creates the volume and container, and copies the repository bundle in.
    pub async fn create(&self, id: i64, spec: &ContainerSpec<'_>) -> anyhow::Result<()> {
        let name = self.name(id);
        let instance_label = format!("bytewharf.instance={}", self.instance);
        let ws_label = format!("bytewharf.workspace={id}");
        self.run(&[
            "volume",
            "create",
            "--label",
            &instance_label,
            "--label",
            &ws_label,
            &name,
        ])
        .await?;

        let mut cmd = Command::new(&self.bin);
        cmd.args(["create", "--name", &name])
            .args(["--label", &instance_label, "--label", &ws_label])
            .args([
                "--init",
                "--security-opt",
                "no-new-privileges",
                "--cap-drop",
                "ALL",
            ])
            .args(["-p", &format!("127.0.0.1::{CODE_SERVER_PORT}")]);
        for &p in spec.ports {
            if p != CODE_SERVER_PORT {
                cmd.args(["-p", &format!("127.0.0.1::{p}")]);
            }
        }
        cmd.args(["-v", &format!("{name}:{}", spec.home)])
            .args(["-w", spec.home]);
        if spec.git_url.contains("://host.docker.internal") {
            cmd.args(["--add-host", "host.docker.internal:host-gateway"]);
        }
        if let Some(m) = spec.memory {
            cmd.args(["--memory", m]);
        }
        if let Some(c) = spec.cpus {
            cmd.args(["--cpus", c]);
        }
        for (k, v) in [
            ("HOME", spec.home),
            ("BYTEWHARF_USER", spec.username),
            ("BYTEWHARF_EMAIL", spec.email),
            ("BYTEWHARF_REPO", spec.repo),
            ("BYTEWHARF_BRANCH", spec.branch),
            ("BYTEWHARF_GIT_URL", spec.git_url),
            ("BYTEWHARF_GIT_ORIGIN", spec.git_origin),
        ] {
            cmd.args(["-e", k]).env(k, v);
        }
        for (k, v) in spec.env {
            cmd.args(["-e", k]).env(k, v);
        }
        for (k, v) in spec.secrets {
            cmd.args(["-e", k]).env(k, v);
        }
        if let Some(setup) = spec.setup_script.filter(|s| !s.trim().is_empty()) {
            cmd.args(["-e", "BYTEWHARF_SETUP"])
                .env("BYTEWHARF_SETUP", setup);
        }
        // The token goes through the Docker CLI's environment, not its command line, so other
        // users of the host cannot read it from the process list.
        cmd.args(["-e", "BYTEWHARF_GIT_TOKEN"])
            .env("BYTEWHARF_GIT_TOKEN", spec.git_token)
            .args(["--entrypoint", "sh", spec.image, "-c", STARTUP_SCRIPT])
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let out = cmd.output().await.context("run docker create")?;
        if !out.status.success() {
            bail!(
                "docker create: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }

        if let Some(archive) = spec.snapshot_archive {
            self.restore_archive(&name, spec.home, archive).await?;
        } else if let Some(bundle) = spec.bundle {
            self.copy_bundle(&name, bundle).await?;
        }
        Ok(())
    }

    async fn restore_archive(&self, name: &str, home: &str, archive: &Path) -> anyhow::Result<()> {
        let mut file = tokio::fs::File::open(archive).await?;
        let mut child = Command::new(&self.bin)
            .args(["cp", "-", &format!("{name}:{home}")])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let copied = tokio::io::copy(&mut file, &mut stdin).await;
        let _ = stdin.shutdown().await;
        drop(stdin);
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = e.read_to_string(&mut err).await;
        }
        let status = child.wait().await?;
        copied?;
        if !status.success() {
            bail!("docker cp restore: {}", err.trim());
        }
        Ok(())
    }

    /// Streams the bundle into the stopped container as `/tmp/repo.bundle`.
    async fn copy_bundle(&self, name: &str, bundle: &Path) -> anyhow::Result<()> {
        let mut file = tokio::fs::File::open(bundle).await?;
        let size = file.metadata().await?.len();
        let mut child = Command::new(&self.bin)
            .args(["cp", "-", &format!("{name}:/tmp")])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut stdin = child.stdin.take().expect("piped stdin");
        let write = async {
            stdin.write_all(&tar_header("repo.bundle", size)).await?;
            let copied = tokio::io::copy(&mut file, &mut stdin).await?;
            if copied != size {
                bail!("bundle changed size while being copied");
            }
            let pad = (512 - (size % 512) as usize) % 512;
            stdin.write_all(&vec![0u8; pad + 1024]).await?;
            stdin.shutdown().await?;
            drop(stdin);
            Ok(())
        };
        let written: anyhow::Result<()> = write.await;
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = e.read_to_string(&mut err).await;
        }
        let status = child.wait().await?;
        written?;
        if !status.success() {
            bail!("docker cp: {}", err.trim());
        }
        Ok(())
    }

    /// Starts the container and waits until code-server answers. Returns its loopback port
    /// and any forwarded container port bindings.
    pub async fn start_with_ports(
        &self,
        id: i64,
        ports: &[u16],
    ) -> anyhow::Result<(u16, BTreeMap<u16, u16>)> {
        let name = self.name(id);
        self.run(&["start", &name]).await?;
        let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
        let mut port = None;
        loop {
            if port.is_none() {
                port = self.published_port(&name, CODE_SERVER_PORT).await;
            }
            if let Some(p) = port
                && answers_http(p).await
            {
                let mut forwarded = BTreeMap::new();
                for &cp in ports {
                    if let Some(hp) = self.published_port(&name, cp).await {
                        forwarded.insert(cp, hp);
                    }
                }
                return Ok((p, forwarded));
            }
            if self.state(id).await? != ContainerState::Running {
                bail!(
                    "the workspace exited while starting: {}",
                    self.log_tail(id).await
                );
            }
            if tokio::time::Instant::now() > deadline {
                bail!(
                    "the workspace did not start within {}s",
                    READY_TIMEOUT.as_secs()
                );
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    async fn published_port(&self, name: &str, container_port: u16) -> Option<u16> {
        let out = self
            .run(&["port", name, &format!("{container_port}/tcp")])
            .await
            .ok()?;
        out.lines()
            .filter_map(|l| l.trim().rsplit_once(':'))
            .find_map(|(_, p)| p.parse::<u16>().ok())
    }

    pub fn snapshot_image(&self, snap_id: i64) -> String {
        format!("bytewharf-snap-{}-{snap_id}", self.instance)
    }

    /// Commits the container filesystem to a snapshot image and exports `home` to `archive`.
    pub async fn save_snapshot(
        &self,
        id: i64,
        snap_id: i64,
        home: &str,
        archive: &Path,
    ) -> anyhow::Result<(String, i64)> {
        let name = self.name(id);
        let tag = self.snapshot_image(snap_id);
        self.run(&["commit", &name, &tag]).await?;

        if let Some(parent) = archive.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let mut child = Command::new(&self.bin)
            .args(["cp", &format!("{name}:{home}/."), "-"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut stdout = child.stdout.take().expect("piped stdout");
        let mut out_file = tokio::fs::File::create(archive).await?;
        let copied = tokio::io::copy(&mut stdout, &mut out_file).await;
        let _ = out_file.flush().await;
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = e.read_to_string(&mut err).await;
        }
        let status = child.wait().await?;
        let size = copied? as i64;
        if !status.success() {
            let _ = tokio::fs::remove_file(archive).await;
            bail!("docker cp snapshot: {}", err.trim());
        }
        Ok((tag, size))
    }

    pub async fn remove_snapshot_image(&self, tag: &str) {
        if !tag.is_empty() {
            let _ = self.run(&["rmi", "--force", tag]).await;
        }
    }

    pub async fn stats(&self, id: i64) -> anyhow::Result<ContainerStats> {
        let out = self
            .run(&[
                "stats",
                "--no-stream",
                "--format",
                "{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.NetIO}}\t{{.BlockIO}}\t{{.PIDs}}",
                &self.name(id),
            ])
            .await?;
        let line = out.lines().next().unwrap_or("").trim();
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 6 {
            bail!("unexpected docker stats output");
        }
        Ok(ContainerStats {
            cpu_percent: parts[0].trim().to_string(),
            mem_usage: parts[1].trim().to_string(),
            mem_percent: parts[2].trim().to_string(),
            net_io: parts[3].trim().to_string(),
            block_io: parts[4].trim().to_string(),
            pids: parts[5].trim().to_string(),
        })
    }

    /// The last lines the container printed, for explaining a failure.
    pub async fn log_tail(&self, id: i64) -> String {
        let out = Command::new(&self.bin)
            .args(["logs", "--tail", "15", &self.name(id)])
            .stdin(Stdio::null())
            .output()
            .await;
        match out {
            Ok(o) => {
                let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
                text.push_str(&String::from_utf8_lossy(&o.stderr));
                let text = text.trim();
                if text.is_empty() {
                    "no output".into()
                } else {
                    text.chars()
                        .rev()
                        .take(2000)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect()
                }
            }
            Err(e) => format!("could not read its logs: {e}"),
        }
    }

    pub async fn stop(&self, id: i64) -> anyhow::Result<()> {
        match self.run(&["stop", "--time", "10", &self.name(id)]).await {
            Err(e) if e.to_string().contains("No such") => Ok(()),
            other => other.map(|_| ()),
        }
    }

    /// Removes the container and its volume, if they exist.
    pub async fn remove(&self, id: i64) -> anyhow::Result<()> {
        let name = self.name(id);
        if let Err(e) = self.run(&["rm", "--force", "--volumes", &name]).await
            && !e.to_string().contains("No such")
        {
            return Err(e);
        }
        if let Err(e) = self.run(&["volume", "rm", "--force", &name]).await
            && !e.to_string().contains("No such")
        {
            return Err(e);
        }
        Ok(())
    }

    /// Ids of the workspaces this install has containers or volumes for.
    pub async fn managed_ids(&self) -> anyhow::Result<BTreeSet<i64>> {
        let filter = format!("label=bytewharf.instance={}", self.instance);
        let format = r#"{{.Label "bytewharf.workspace"}}"#;
        let containers = self
            .run(&["ps", "--all", "--filter", &filter, "--format", format])
            .await?;
        let volumes = self
            .run(&["volume", "ls", "--filter", &filter, "--format", format])
            .await?;
        Ok(containers
            .lines()
            .chain(volumes.lines())
            .filter_map(|l| l.trim().parse().ok())
            .collect())
    }
}

/// Whether something on the loopback port answers an HTTP request.
async fn answers_http(port: u16) -> bool {
    let attempt = async {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
        s.write_all(b"GET /healthz HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .await?;
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await?;
        Ok::<_, std::io::Error>(&buf == b"HTTP/")
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(2), attempt).await,
        Ok(Ok(true))
    )
}

/// A POSIX tar header for one regular file.
fn tar_header(name: &str, size: u64) -> [u8; 512] {
    let mut h = [0u8; 512];
    let field = |h: &mut [u8; 512], at: usize, value: &[u8]| {
        h[at..at + value.len()].copy_from_slice(value);
    };
    field(&mut h, 0, name.as_bytes());
    field(&mut h, 100, b"0000644\0");
    field(&mut h, 108, b"0000000\0");
    field(&mut h, 116, b"0000000\0");
    field(&mut h, 124, format!("{size:011o}\0").as_bytes());
    field(&mut h, 136, b"00000000000\0");
    field(&mut h, 148, b"        ");
    h[156] = b'0';
    field(&mut h, 257, b"ustar\0");
    field(&mut h, 263, b"00");
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    field(&mut h, 148, format!("{sum:06o}\0 ").as_bytes());
    h
}

/// Reads this install's instance id from `<data>/instance-id`, creating it if needed.
pub fn instance_id(data_dir: &Path) -> anyhow::Result<String> {
    let path = data_dir.join("instance-id");
    match std::fs::read_to_string(&path) {
        Ok(s) if s.trim().len() == 8 && s.trim().chars().all(|c| c.is_ascii_hexdigit()) => {
            Ok(s.trim().to_string())
        }
        Ok(_) => bail!("{} is not a valid instance id", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut bytes = [0u8; 4];
            rand::fill(&mut bytes);
            let id = hex::encode(bytes);
            std::fs::create_dir_all(data_dir)?;
            std::fs::write(&path, &id)?;
            Ok(id)
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tar_header_checksum() {
        let h = tar_header("repo.bundle", 1234);
        let stored = std::str::from_utf8(&h[148..154]).unwrap();
        let mut copy = h;
        copy[148..156].copy_from_slice(b"        ");
        let sum: u32 = copy.iter().map(|&b| u32::from(b)).sum();
        assert_eq!(u32::from_str_radix(stored, 8).unwrap(), sum);
        assert_eq!(&h[124..136], b"00000002322\0");
    }
}

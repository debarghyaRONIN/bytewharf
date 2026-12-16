//! Loads Bytewharf's settings from environment variables.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};

pub const DEFAULT_WORKSPACE_IMAGE: &str = "codercom/code-server:latest";

#[derive(Debug, Clone)]
pub struct Config {
    /// Address the HTTP server listens on. Loopback by default, so a fresh install is never
    /// reachable from the network until the operator chooses to expose it.
    pub addr: String,
    /// Public URL users and Git clients reach the server at, used in clone URLs.
    pub base_url: String,
    /// Holds the database, repositories and other state.
    pub data_dir: PathBuf,
    /// Lets anyone create an account. The first account can always be created, and becomes the
    /// site admin.
    pub open_signup: bool,
    /// The git executable used for repository operations.
    pub git_binary: String,
    /// Base64 32-byte key for encrypting secrets; when unset, `<data>/secret.key` is used.
    pub secret_key: Option<String>,
    /// The docker executable, used to run workspaces.
    pub docker: String,
    /// Where workspaces are served: a URL whose host starts with `*.`, replaced by each
    /// workspace's own label, so every workspace is a separate browser origin. `None` turns
    /// workspaces off.
    pub workspace_url: Option<WorkspaceUrl>,
    /// The server's base URL as seen from inside a workspace container, for Git.
    pub workspace_git_url: String,
    /// Image workspaces run; it must provide `sh`, `git` and `code-server`.
    pub workspace_image: String,
    /// Home directory in the container, kept on the workspace's volume.
    pub workspace_home: String,
    /// Stop a workspace no browser has used for this many minutes.
    pub workspace_idle_minutes: u64,
    /// Optional `--memory` and `--cpus` limits for workspace containers.
    pub workspace_memory: Option<String>,
    pub workspace_cpus: Option<String>,
    /// Address the SSH server listens on for Git; `None` turns SSH off.
    pub ssh_addr: Option<String>,
    /// `host:port` people reach the SSH server at, used in SSH clone URLs.
    pub ssh_public: Option<String>,
    /// Lets imports and mirrors reach servers on loopback and private networks.
    pub remotes_allow_private: bool,
    /// The `bytewharf-runner` program the built-in autoscaler starts; by default the one
    /// next to this server's own program.
    pub runner_binary: Option<PathBuf>,
}

/// `scheme://*.domain[:port]`: where workspaces are served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceUrl {
    pub scheme: String,
    /// Lowercase, without the leading `*.`.
    pub domain: String,
    /// `:port`, or empty.
    pub port: String,
}

impl WorkspaceUrl {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let (scheme, rest) = s
            .split_once("://")
            .context("workspace URL must start with http:// or https://")?;
        if scheme != "http" && scheme != "https" {
            bail!("workspace URL must start with http:// or https://");
        }
        let rest = rest.trim_end_matches('/');
        let Some(host_port) = rest.strip_prefix("*.") else {
            bail!("workspace URL's host must start with \"*.\", e.g. https://*.ws.example.com");
        };
        if host_port.contains('/') {
            bail!("workspace URL cannot have a path");
        }
        let (domain, port) = match host_port.rsplit_once(':') {
            Some((d, p)) if p.parse::<u16>().is_ok() => (d, format!(":{p}")),
            Some(_) => bail!("workspace URL has an invalid port"),
            None => (host_port, String::new()),
        };
        let domain = domain.to_ascii_lowercase();
        if domain.is_empty()
            || !domain
                .split('.')
                .all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        {
            bail!("workspace URL has an invalid domain");
        }
        Ok(Self {
            scheme: scheme.into(),
            domain,
            port,
        })
    }

    /// The URL of the workspace with this label.
    pub fn for_label(&self, label: &str) -> String {
        format!("{}://{label}.{}{}", self.scheme, self.domain, self.port)
    }

    /// The workspace label a request's Host header names, if it names one.
    pub fn label_of(&self, host: &str) -> Option<String> {
        let host = host.to_ascii_lowercase();
        let host = match host.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
            _ => host,
        };
        let label = host.strip_suffix(&self.domain)?.strip_suffix('.')?;
        (!label.is_empty()
            && label.len() <= 40
            && label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()))
        .then(|| label.to_string())
    }
}

/// Splits `scheme://host[:port][/...]` into its scheme, host and the rest.
fn split_url(url: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..end];
    let host_end = if authority.starts_with('[') {
        authority.find(']').map(|i| i + 1)?
    } else {
        authority.rfind(':').unwrap_or(authority.len())
    };
    Some((scheme, &authority[..host_end], &rest[host_end..]))
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "[::1]") || host.starts_with("127.")
}

/// Workspaces on a loopback install are served at `*.localhost`, which browsers resolve to
/// the local machine without any DNS set-up.
fn default_workspace_url(base_url: &str) -> Option<WorkspaceUrl> {
    let (scheme, host, rest) = split_url(base_url)?;
    if !is_loopback(host) {
        return None;
    }
    let port = rest.split('/').next().unwrap_or("");
    WorkspaceUrl::parse(&format!("{scheme}://*.localhost{port}")).ok()
}

/// From inside a container the host's loopback is `host.docker.internal`.
fn default_workspace_git_url(base_url: &str) -> String {
    match split_url(base_url) {
        Some((scheme, host, rest)) if is_loopback(host) => {
            format!("{scheme}://host.docker.internal{rest}")
        }
        _ => base_url.to_string(),
    }
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let addr = env("BYTEWHARF_ADDR").unwrap_or_else(|| "127.0.0.1:3200".into());
        let base_url = env("BYTEWHARF_BASE_URL").unwrap_or_else(|| format!("http://{addr}"));
        let data_dir = PathBuf::from(env("BYTEWHARF_DATA_DIR").unwrap_or_else(|| "data".into()));
        let data_dir = std::path::absolute(&data_dir).context("resolve data dir")?;
        let open_signup = parse_bool("BYTEWHARF_OPEN_SIGNUP")?;
        let base_url = base_url.trim_end_matches('/').to_string();
        let workspace_url = match env("BYTEWHARF_WORKSPACE_URL").as_deref() {
            None => default_workspace_url(&base_url),
            Some("off") => None,
            Some(u) => Some(WorkspaceUrl::parse(u).context("BYTEWHARF_WORKSPACE_URL")?),
        };
        let ssh_addr = match env("BYTEWHARF_SSH_ADDR").as_deref() {
            None => Some("127.0.0.1:2222".to_string()),
            Some("off") => None,
            Some(a) => Some(a.to_string()),
        };
        let ssh_public = env("BYTEWHARF_SSH_PUBLIC").or_else(|| {
            let port = ssh_addr.as_ref()?.rsplit_once(':')?.1.to_string();
            let host = split_url(&base_url)?.1.to_string();
            Some(format!("{host}:{port}"))
        });
        let remotes_allow_private = parse_bool("BYTEWHARF_REMOTES_ALLOW_PRIVATE")?;
        let workspace_idle_minutes = match env("BYTEWHARF_WORKSPACE_IDLE_MINUTES") {
            None => 30,
            Some(v) => v
                .parse()
                .ok()
                .filter(|m| *m > 0)
                .context("BYTEWHARF_WORKSPACE_IDLE_MINUTES must be a positive number")?,
        };
        Ok(Self {
            addr,
            workspace_git_url: env("BYTEWHARF_WORKSPACE_GIT_URL")
                .map(|u| u.trim_end_matches('/').to_string())
                .unwrap_or_else(|| default_workspace_git_url(&base_url)),
            base_url,
            data_dir,
            open_signup,
            git_binary: env("BYTEWHARF_GIT_BINARY").unwrap_or_else(|| "git".into()),
            secret_key: env("BYTEWHARF_SECRET_KEY"),
            docker: env("BYTEWHARF_DOCKER").unwrap_or_else(|| "docker".into()),
            workspace_url,
            workspace_image: env("BYTEWHARF_WORKSPACE_IMAGE")
                .unwrap_or_else(|| DEFAULT_WORKSPACE_IMAGE.into()),
            workspace_home: env("BYTEWHARF_WORKSPACE_HOME").unwrap_or_else(|| "/home/coder".into()),
            workspace_idle_minutes,
            workspace_memory: env("BYTEWHARF_WORKSPACE_MEMORY"),
            workspace_cpus: env("BYTEWHARF_WORKSPACE_CPUS"),
            ssh_addr,
            ssh_public,
            remotes_allow_private,
            runner_binary: env("BYTEWHARF_RUNNER_BINARY").map(PathBuf::from),
        })
    }

    pub fn database_path(&self) -> PathBuf {
        self.data_dir.join("bytewharf.db")
    }

    /// Git LFS object contents.
    pub fn lfs_dir(&self) -> PathBuf {
        self.data_dir.join("lfs")
    }

    /// Shared cross-runner Docker/OCI layer cache blobs.
    pub fn layer_cache_dir(&self) -> PathBuf {
        self.data_dir.join("layer-cache")
    }

    pub fn ssh_host_key_file(&self) -> PathBuf {
        self.data_dir.join("ssh_host_ed25519_key")
    }

    /// The SSH clone URL of a repository, when SSH is on.
    pub fn ssh_clone_url(&self, project: &str, repo: &str) -> Option<String> {
        self.ssh_public
            .as_ref()
            .map(|hp| format!("ssh://git@{hp}/{project}/{repo}.git"))
    }

    /// Pipeline step logs, one file per step.
    pub fn logs_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }

    pub fn secret_key_file(&self) -> PathBuf {
        self.data_dir.join("secret.key")
    }

    pub fn repos_dir(&self) -> PathBuf {
        self.data_dir.join("repos")
    }

    pub fn registry_dir(&self) -> PathBuf {
        self.data_dir.join("registry")
    }

    pub fn build_files_dir(&self) -> PathBuf {
        self.data_dir.join("build-files")
    }

    pub fn snapshots_dir(&self) -> PathBuf {
        self.data_dir.join("workspace-snapshots")
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.data_dir.join("backups")
    }

    pub fn packages_dir(&self) -> PathBuf {
        self.data_dir.join("packages")
    }

    pub fn db_devops_dir(&self) -> PathBuf {
        self.data_dir.join("db-devops")
    }

    /// A configuration for tests, rooted in `dir`.
    pub fn for_tests(dir: &Path, base_url: &str, open_signup: bool) -> Self {
        Self {
            addr: "127.0.0.1:0".into(),
            base_url: base_url.into(),
            data_dir: dir.into(),
            open_signup,
            git_binary: "git".into(),
            secret_key: None,
            docker: "docker".into(),
            workspace_url: default_workspace_url(base_url),
            workspace_git_url: default_workspace_git_url(base_url),
            workspace_image: DEFAULT_WORKSPACE_IMAGE.into(),
            workspace_home: "/home/coder".into(),
            workspace_idle_minutes: 30,
            workspace_memory: None,
            workspace_cpus: None,
            ssh_addr: None,
            ssh_public: None,
            // Tests mirror between servers on loopback.
            remotes_allow_private: true,
            runner_binary: None,
        }
    }
}

/// A boolean variable, false when unset.
fn parse_bool(key: &str) -> anyhow::Result<bool> {
    Ok(match env(key).as_deref() {
        None => false,
        Some("1" | "true" | "TRUE" | "True") => true,
        Some("0" | "false" | "FALSE" | "False") => false,
        Some(other) => bail!("{key}: {other:?} is not a boolean"),
    })
}

fn env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_urls() {
        let w = default_workspace_url("http://127.0.0.1:3200").unwrap();
        assert_eq!(w.for_label("wabc"), "http://wabc.localhost:3200");
        assert_eq!(w.label_of("wabc.localhost:3200").as_deref(), Some("wabc"));
        assert_eq!(w.label_of("WABC.LOCALHOST").as_deref(), Some("wabc"));
        assert_eq!(w.label_of("localhost:3200"), None);
        assert_eq!(w.label_of("127.0.0.1:3200"), None);
        assert_eq!(w.label_of("a.b.localhost"), None);
        assert_eq!(w.label_of("evil-localhost"), None);
        assert!(default_workspace_url("https://dev.example.com").is_none());

        let w = WorkspaceUrl::parse("https://*.ws.example.com/").unwrap();
        assert_eq!(w.for_label("x1"), "https://x1.ws.example.com");
        assert_eq!(w.label_of("x1.ws.example.com").as_deref(), Some("x1"));
        assert_eq!(w.label_of("x1.example.com"), None);
        for bad in [
            "ftp://*.a.b",
            "https://a.b",
            "https://*.a.b/path",
            "https://*.a b",
        ] {
            assert!(WorkspaceUrl::parse(bad).is_err(), "{bad}");
        }

        assert_eq!(
            default_workspace_git_url("http://127.0.0.1:3200"),
            "http://host.docker.internal:3200"
        );
        assert_eq!(
            default_workspace_git_url("https://dev.example.com"),
            "https://dev.example.com"
        );
    }
}

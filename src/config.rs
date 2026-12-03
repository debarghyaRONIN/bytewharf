//! Loads Bytewharf's settings from environment variables.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};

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
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let addr = env("BYTEWHARF_ADDR").unwrap_or_else(|| "127.0.0.1:3200".into());
        let base_url = env("BYTEWHARF_BASE_URL").unwrap_or_else(|| format!("http://{addr}"));
        let data_dir = PathBuf::from(env("BYTEWHARF_DATA_DIR").unwrap_or_else(|| "data".into()));
        let data_dir = std::path::absolute(&data_dir).context("resolve data dir")?;
        let open_signup = match env("BYTEWHARF_OPEN_SIGNUP").as_deref() {
            None => false,
            Some("1" | "true" | "TRUE" | "True") => true,
            Some("0" | "false" | "FALSE" | "False") => false,
            Some(other) => bail!("BYTEWHARF_OPEN_SIGNUP: {other:?} is not a boolean"),
        };
        Ok(Self {
            addr,
            base_url: base_url.trim_end_matches('/').to_string(),
            data_dir,
            open_signup,
            git_binary: env("BYTEWHARF_GIT_BINARY").unwrap_or_else(|| "git".into()),
            secret_key: env("BYTEWHARF_SECRET_KEY"),
        })
    }

    pub fn database_path(&self) -> PathBuf {
        self.data_dir.join("bytewharf.db")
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

    /// A configuration for tests, rooted in `dir`.
    pub fn for_tests(dir: &Path, base_url: &str, open_signup: bool) -> Self {
        Self {
            addr: "127.0.0.1:0".into(),
            base_url: base_url.into(),
            data_dir: dir.into(),
            open_signup,
            git_binary: "git".into(),
            secret_key: None,
        }
    }
}

fn env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

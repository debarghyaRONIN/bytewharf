//! Bare Git repositories on disk, managed by running the git binary.

mod compare;
mod remote;
pub mod signing;
pub use compare::*;
pub use remote::{Credentials, check_url, is_public, resolve_url};

use std::path::PathBuf;
use std::process::Stdio;

use axum::body::Body;
use axum::http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use futures_util::TryStreamExt;
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio_util::io::{ReaderStream, StreamReader};

#[derive(Debug, thiserror::Error)]
pub enum GitError {
    #[error("not found")]
    NotFound,
    #[error("invalid ref or path: {0:?}")]
    Invalid(String),
    #[error("git {cmd}: {msg}")]
    Failed { cmd: String, msg: String },
    #[error("the branch moved while merging; try again")]
    Moved,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

type Result<T> = std::result::Result<T, GitError>;

struct CmdOutput {
    status: i32,
    stdout: String,
    stderr: String,
}

#[derive(Clone)]
pub struct GitManager {
    /// Directory holding `<id>.git` folders.
    pub root: PathBuf,
    /// The git executable.
    pub git: String,
    /// Whether imports and mirrors may reach loopback and private-network servers.
    pub allow_private_remotes: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Branch {
    pub name: String,
    pub commit: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TreeEntry {
    pub name: String,
    pub path: String,
    /// "dir", "file" or "submodule".
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub size: u64,
}

/// The largest file returned for display.
pub const MAX_BLOB_SIZE: usize = 1 << 20;

#[derive(Debug, Clone, Serialize)]
pub struct Blob {
    pub path: String,
    pub size: u64,
    pub binary: bool,
    pub truncated: bool,
    pub content: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Commit {
    pub sha: String,
    pub short_sha: String,
    pub title: String,
    pub author_name: String,
    pub author_email: String,
    /// Milliseconds since the Unix epoch.
    pub authored_at: i64,
    /// What git reports about the signature; the server works out `verification` from it.
    #[serde(skip)]
    pub raw_signature: signing::RawSignature,
    /// Set by the server for signed commits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<Verification>,
}

/// Whether a commit's signature checks out, as shown to people.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Verification {
    pub verified: bool,
    /// The account whose key made the signature, if it is registered.
    pub signer: Option<String>,
    /// Why the signature is not verified.
    pub reason: Option<String>,
}

/// Rejects refs that git could read as options or that are malformed.
fn valid_ref(r: &str) -> Result<()> {
    if r.is_empty() || r.starts_with('-') || r.contains(['\0', '\n']) {
        return Err(GitError::Invalid(r.to_string()));
    }
    Ok(())
}

fn clean_path(p: &str) -> Result<String> {
    let p = p.trim_matches('/');
    if p.contains('\0') || p.split('/').any(|seg| seg == "..") {
        return Err(GitError::Invalid(p.to_string()));
    }
    Ok(p.to_string())
}

fn is_missing(stderr: &str) -> bool {
    [
        "Not a valid object name",
        "unknown revision",
        "does not exist",
        "bad revision",
        "not a tree object",
        "Needed a single revision",
        "invalid object name",
    ]
    .iter()
    .any(|s| stderr.contains(s))
}

impl GitManager {
    pub fn path(&self, repo_id: i64) -> PathBuf {
        self.root.join(format!("{repo_id}.git"))
    }

    /// Hooks Git runs for pushes served by [`Self::serve_http`]; not part of any repository.
    pub fn hooks_dir(&self) -> PathBuf {
        self.root.join(".hooks")
    }

    /// Writes Bytewharf's hooks, replacing outdated copies.
    pub fn install_hooks(&self) -> std::io::Result<()> {
        let dir = self.hooks_dir();
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("pre-receive");
        if std::fs::read_to_string(&path).ok().as_deref()
            != Some(crate::protection::PRE_RECEIVE_HOOK)
        {
            std::fs::write(&path, crate::protection::PRE_RECEIVE_HOOK)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
        }
        Ok(())
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.git);
        // Signature checks use the registered keys (see signing.rs). `-c` reaches the git
        // processes this one starts, such as receive-pack's hooks.
        cmd.arg("-c")
            .arg(format!(
                "gpg.ssh.allowedSignersFile={}",
                self.allowed_signers_file().display()
            ))
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("LC_ALL", "C")
            .env("GNUPGHOME", self.gpg_home_arg())
            .kill_on_drop(true);
        cmd
    }

    /// Environment the pre-receive hook needs, set on processes whose environment is cleared.
    fn hook_env(&self, cmd: &mut Command, branch_rules: &str) {
        cmd.env("GIT_TERMINAL_PROMPT", "0")
            .env("LC_ALL", "C")
            .env("GNUPGHOME", self.gpg_home_arg())
            .env("BYTEWHARF_GPG_EMAILS", self.gpg_emails_file())
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "core.hooksPath")
            .env("GIT_CONFIG_VALUE_0", self.hooks_dir())
            .env("BYTEWHARF_BRANCH_RULES", branch_rules);
    }

    async fn run(&self, dir: Option<PathBuf>, args: &[&str]) -> Result<Vec<u8>> {
        let mut cmd = self.command();
        cmd.args(args).stdin(Stdio::null());
        if let Some(dir) = dir {
            cmd.current_dir(dir);
        }
        let out = cmd.output().await?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if is_missing(&msg) {
                return Err(GitError::NotFound);
            }
            return Err(GitError::Failed {
                cmd: args[0].to_string(),
                msg,
            });
        }
        Ok(out.stdout)
    }

    /// Runs git in a repository and returns its exit code and output, without treating a
    /// non-zero exit as an error. For commands that report answers through their exit code.
    async fn output(&self, repo_id: i64, args: &[&str]) -> Result<CmdOutput> {
        let out = self
            .command()
            .args(args)
            .current_dir(self.path(repo_id))
            .stdin(Stdio::null())
            .output()
            .await?;
        Ok(CmdOutput {
            status: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        })
    }

    async fn run_in(&self, repo_id: i64, args: &[&str]) -> Result<Vec<u8>> {
        self.run(Some(self.path(repo_id)), args).await
    }

    /// Initialises an empty bare repository whose HEAD points at `default_branch`.
    pub async fn create(&self, repo_id: i64, default_branch: &str) -> Result<()> {
        tokio::fs::create_dir_all(&self.root).await?;
        let path = self.path(repo_id);
        let path_str = path.to_string_lossy().to_string();
        self.run(
            None,
            &[
                "init",
                "--bare",
                &format!("--initial-branch={default_branch}"),
                &path_str,
            ],
        )
        .await?;
        self.run_in(repo_id, &["config", "http.receivepack", "true"])
            .await?;
        Ok(())
    }

    pub async fn delete(&self, repo_id: i64) -> Result<()> {
        match tokio::fs::remove_dir_all(self.path(repo_id)).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// Writes a bundle of the repository's branches and tags to `dest`. Returns false, writing
    /// nothing, when the repository has no commits.
    pub async fn bundle(&self, repo_id: i64, dest: &std::path::Path) -> Result<bool> {
        if self.is_empty(repo_id).await? {
            return Ok(false);
        }
        let dest = dest.to_string_lossy().to_string();
        self.run_in(
            repo_id,
            &["bundle", "create", "--quiet", &dest, "--branches", "--tags"],
        )
        .await?;
        Ok(true)
    }

    /// Streams the files of a commit as a tar archive.
    pub fn archive(&self, repo_id: i64, sha: &str) -> Result<Body> {
        valid_ref(sha)?;
        let mut child = self
            .command()
            .args(["archive", "--format=tar", sha])
            .current_dir(self.path(repo_id))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdout = child.stdout.take().expect("stdout is piped");
        tokio::spawn(async move {
            let _ = child.wait().await;
        });
        Ok(Body::from_stream(ReaderStream::new(stdout)))
    }

    /// Whether a repository has no commits yet.
    pub async fn is_empty(&self, repo_id: i64) -> Result<bool> {
        let out = self
            .run_in(
                repo_id,
                &[
                    "for-each-ref",
                    "--count=1",
                    "--format=%(refname)",
                    "refs/heads",
                ],
            )
            .await?;
        Ok(out.trim_ascii().is_empty())
    }

    pub async fn branches(&self, repo_id: i64) -> Result<Vec<Branch>> {
        let out = self
            .run_in(
                repo_id,
                &[
                    "for-each-ref",
                    "--sort=refname",
                    "--format=%(refname:short)%00%(objectname)",
                    "refs/heads",
                ],
            )
            .await?;
        Ok(String::from_utf8_lossy(&out)
            .lines()
            .filter_map(|l| l.split_once('\0'))
            .map(|(name, sha)| Branch {
                name: name.into(),
                commit: sha.into(),
            })
            .collect())
    }

    /// Lists a directory at a ref; an empty `dir` is the repository root. Directories come
    /// first, then files, each alphabetically.
    pub async fn tree(&self, repo_id: i64, git_ref: &str, dir: &str) -> Result<Vec<TreeEntry>> {
        valid_ref(git_ref)?;
        let dir = clean_path(dir)?;
        let spec = if dir.is_empty() {
            format!("{git_ref}^{{tree}}")
        } else {
            format!("{git_ref}:{dir}")
        };
        let out = self
            .run_in(repo_id, &["ls-tree", "-z", "--long", &spec])
            .await?;

        let mut entries: Vec<TreeEntry> = String::from_utf8_lossy(&out)
            .split('\0')
            .filter_map(|rec| {
                // "<mode> <type> <sha> <size>\t<name>"
                let (meta, name) = rec.split_once('\t')?;
                let fields: Vec<&str> = meta.split_whitespace().collect();
                if fields.len() < 4 {
                    return None;
                }
                let (kind, size) = match fields[1] {
                    "tree" => ("dir", 0),
                    "commit" => ("submodule", 0),
                    _ => ("file", fields[3].parse().unwrap_or(0)),
                };
                let path = if dir.is_empty() {
                    name.to_string()
                } else {
                    format!("{dir}/{name}")
                };
                Some(TreeEntry {
                    name: name.to_string(),
                    path,
                    kind,
                    size,
                })
            })
            .collect();
        entries.sort_by(|a, b| {
            (a.kind != "dir")
                .cmp(&(b.kind != "dir"))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(entries)
    }

    /// Reads a file at a ref.
    pub async fn file(&self, repo_id: i64, git_ref: &str, path: &str) -> Result<Blob> {
        valid_ref(git_ref)?;
        let path = clean_path(path)?;
        if path.is_empty() {
            return Err(GitError::NotFound);
        }
        let spec = format!("{git_ref}:{path}");
        let kind = self.run_in(repo_id, &["cat-file", "-t", &spec]).await?;
        if kind.trim_ascii() != b"blob" {
            return Err(GitError::NotFound);
        }
        let size = self.run_in(repo_id, &["cat-file", "-s", &spec]).await?;
        let size = String::from_utf8_lossy(&size).trim().parse().unwrap_or(0);
        let mut data = self.run_in(repo_id, &["cat-file", "blob", &spec]).await?;

        let truncated = data.len() > MAX_BLOB_SIZE;
        data.truncate(MAX_BLOB_SIZE);
        let binary = data[..data.len().min(8000)].contains(&0);
        let content = if binary {
            String::new()
        } else {
            String::from_utf8_lossy(&data).into_owned()
        };
        Ok(Blob {
            path,
            size,
            binary,
            truncated,
            content,
        })
    }

    /// The commit a ref points at.
    pub async fn resolve_commit(&self, repo_id: i64, git_ref: &str) -> Result<String> {
        valid_ref(git_ref)?;
        let spec = format!("{git_ref}^{{commit}}");
        let out = self
            .run_in(repo_id, &["rev-parse", "--verify", "--quiet", &spec])
            .await
            .map_err(|_| GitError::NotFound)?;
        let sha = String::from_utf8_lossy(&out).trim().to_string();
        if sha.is_empty() {
            return Err(GitError::NotFound);
        }
        Ok(sha)
    }

    /// Every file path in a commit's tree.
    pub async fn list_files(&self, repo_id: i64, git_ref: &str) -> Result<Vec<String>> {
        valid_ref(git_ref)?;
        let out = self
            .run_in(
                repo_id,
                &["ls-tree", "-r", "-z", "--name-only", "--full-tree", git_ref],
            )
            .await?;
        Ok(out
            .split(|b| *b == 0)
            .filter(|p| !p.is_empty())
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect())
    }

    /// Up to `limit` commits reachable from `git_ref`, newest first, optionally limited to a path.
    pub async fn commits(
        &self,
        repo_id: i64,
        git_ref: &str,
        path: &str,
        limit: u32,
    ) -> Result<Vec<Commit>> {
        valid_ref(git_ref)?;
        let path = clean_path(path)?;
        let max = format!("--max-count={limit}");
        let mut args = vec![
            "log",
            "--date-order",
            "-z",
            &max,
            "--format=%H%x1f%h%x1f%s%x1f%an%x1f%ae%x1f%at%x1f%G?%x1f%GF%x1f%GP%x1f%GS%x1f%ce",
            git_ref,
            "--",
        ];
        if !path.is_empty() {
            args.push(&path);
        }
        let out = self.run_in(repo_id, &args).await?;
        Ok(String::from_utf8_lossy(&out)
            .split('\0')
            .filter_map(|rec| {
                let f: Vec<&str> = rec.trim().split('\x1f').collect();
                (f.len() == 11).then(|| Commit {
                    sha: f[0].into(),
                    short_sha: f[1].into(),
                    title: f[2].into(),
                    author_name: f[3].into(),
                    author_email: f[4].into(),
                    authored_at: f[5].parse::<i64>().unwrap_or(0) * 1000,
                    raw_signature: signing::RawSignature {
                        status: f[6].into(),
                        key: f[7].into(),
                        primary_key: f[8].into(),
                        signer: f[9].into(),
                        committer_email: f[10].into(),
                    },
                    verification: None,
                })
            })
            .collect())
    }

    /// The git process serving an SSH request: `upload-pack` (fetch) or `receive-pack` (push),
    /// with Bytewharf's hooks and the branch rules for this user. `protocol` is the client's
    /// GIT_PROTOCOL, if it sent one.
    pub fn ssh_service(
        &self,
        repo_id: i64,
        push: bool,
        branch_rules: &str,
        protocol: Option<&str>,
    ) -> Command {
        let repo = self.path(repo_id);
        let mut cmd = self.command();
        cmd.env_clear();
        for key in ["PATH", "SYSTEMROOT", "HOME", "USERPROFILE", "TEMP", "TMP"] {
            if let Ok(v) = std::env::var(key) {
                cmd.env(key, v);
            }
        }
        self.hook_env(&mut cmd, branch_rules);
        if let Some(p) = protocol {
            cmd.env("GIT_PROTOCOL", p);
        }
        cmd.arg(if push { "receive-pack" } else { "upload-pack" })
            .arg(&repo)
            .current_dir(&repo)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    /// Serves Git's smart HTTP protocol for one repository by running `git http-backend` as a
    /// CGI program, streaming both bodies. Authentication and authorization must already have
    /// been checked by the caller.
    pub async fn serve_http(
        &self,
        repo_id: i64,
        path_info: &str,
        remote_user: &str,
        branch_rules: &str,
        req: Request<Body>,
    ) -> Result<(Response<Body>, tokio::task::JoinHandle<()>)> {
        let (parts, body) = req.into_parts();
        let (method, headers) = (&parts.method, &parts.headers);
        let query = parts.uri.query().unwrap_or("");
        let repo = self.path(repo_id);
        let mut cmd = self.command();
        cmd.arg("http-backend").current_dir(&repo).env_clear();
        for key in ["PATH", "SYSTEMROOT", "HOME", "USERPROFILE", "TEMP", "TMP"] {
            if let Ok(v) = std::env::var(key) {
                cmd.env(key, v);
            }
        }
        cmd.env("GATEWAY_INTERFACE", "CGI/1.1")
            .env("GIT_PROJECT_ROOT", &repo)
            .env("GIT_HTTP_EXPORT_ALL", "1")
            .env("PATH_INFO", path_info)
            .env("REQUEST_METHOD", method.as_str())
            .env("QUERY_STRING", query)
            .env("REMOTE_USER", remote_user)
            .env("REMOTE_ADDR", "127.0.0.1");
        // Pushes run Bytewharf's hooks, which enforce these branch rules.
        self.hook_env(&mut cmd, branch_rules);
        if let Some(ct) = headers.get("content-type").and_then(|v| v.to_str().ok()) {
            cmd.env("CONTENT_TYPE", ct);
        }
        if let Some(len) = headers.get("content-length").and_then(|v| v.to_str().ok()) {
            cmd.env("CONTENT_LENGTH", len);
        }
        // Pass headers git cares about, such as Content-Encoding (gzip) and Git-Protocol (v2).
        for (name, value) in headers {
            let name = name.as_str();
            if matches!(name, "content-encoding" | "git-protocol" | "accept")
                && let Ok(v) = value.to_str()
            {
                cmd.env(format!("HTTP_{}", name.to_uppercase().replace('-', "_")), v);
            }
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn()?;

        // Feed the request body to git while its response is read.
        let mut stdin = child.stdin.take().expect("stdin is piped");
        let mut reader = StreamReader::new(body.into_data_stream().map_err(std::io::Error::other));
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut reader, &mut stdin).await;
            let _ = stdin.shutdown().await;
        });

        let stderr = child.stderr.take().expect("stderr is piped");
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                tracing::warn!(target: "git_http_backend", "{line}");
            }
        });

        // CGI output: headers, a blank line, then the body.
        let mut stdout = BufReader::new(child.stdout.take().expect("stdout is piped"));
        let mut builder = Response::builder().status(StatusCode::OK);
        loop {
            let mut line = String::new();
            if stdout.read_line(&mut line).await? == 0 {
                return Err(GitError::Failed {
                    cmd: "http-backend".into(),
                    msg: "no response headers".into(),
                });
            }
            let line = line.trim_end_matches(['\r', '\n']);
            if line.is_empty() {
                break;
            }
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            if name.eq_ignore_ascii_case("status") {
                let code = value
                    .split_whitespace()
                    .next()
                    .and_then(|c| c.parse().ok())
                    .unwrap_or(500);
                builder = builder.status(
                    StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                );
            } else if let (Ok(n), Ok(v)) =
                (HeaderName::try_from(name), HeaderValue::try_from(value))
            {
                builder = builder.header(n, v);
            }
        }

        // Keep the child alive (and reaped) until its output has been streamed. The handle
        // resolves once git has exited, which for a push means its refs are updated.
        let done = tokio::spawn(async move {
            let _ = child.wait().await;
        });
        builder
            .body(Body::from_stream(ReaderStream::new(stdout)))
            .map(|res| (res, done))
            .map_err(|e| GitError::Failed {
                cmd: "http-backend".into(),
                msg: e.to_string(),
            })
    }

    pub async fn version(&self) -> Result<String> {
        let out = self.run(None, &["--version"]).await?;
        Ok(String::from_utf8_lossy(&out).trim().to_string())
    }

    /// Exports all refs into a `git bundle` file; returns `Ok(false)` when the repo has no refs.
    pub async fn create_bundle(&self, repo_id: i64, dest: &std::path::Path) -> Result<bool> {
        let dir = self.path(repo_id);
        let refs = self.run(Some(dir.clone()), &["show-ref"]).await;
        match refs {
            Ok(out) if !out.is_empty() => {}
            Ok(_) => return Ok(false),
            Err(GitError::Failed { .. }) => return Ok(false),
            Err(e) => return Err(e),
        }
        let dest_str = dest.to_string_lossy().into_owned();
        self.run(Some(dir), &["bundle", "create", &dest_str, "--all"])
            .await?;
        Ok(true)
    }

    /// Replaces all refs in `repo_id` from a `git bundle` (or resets to empty if `bundle` is `None`).
    pub async fn restore_bundle(
        &self,
        repo_id: i64,
        bundle: Option<&std::path::Path>,
        default_branch: &str,
    ) -> Result<()> {
        valid_ref(default_branch)?;
        let dir = self.path(repo_id);
        if dir.exists() {
            tokio::fs::remove_dir_all(&dir).await?;
        }
        tokio::fs::create_dir_all(&dir).await?;
        let dir_str = dir.to_string_lossy().into_owned();
        self.run(
            None,
            &[
                "init",
                "--bare",
                &format!("--initial-branch={default_branch}"),
                &dir_str,
            ],
        )
        .await?;
        if let Some(b) = bundle {
            let b_str = b.to_string_lossy().into_owned();
            self.run(
                Some(dir.clone()),
                &["fetch", "--force", &b_str, "+refs/*:refs/*"],
            )
            .await?;
        }
        let head_ref = format!("refs/heads/{default_branch}");
        self.run(Some(dir), &["symbolic-ref", "HEAD", &head_ref])
            .await?;
        Ok(())
    }
}

/// Whether a smart-HTTP request is part of a push (git-receive-pack) rather than a clone or fetch.
pub fn is_push(path_info: &str, query: &str) -> bool {
    path_info.ends_with("/git-receive-pack")
        || query.split('&').any(|kv| kv == "service=git-receive-pack")
}

/// Limits requests to the smart-HTTP protocol endpoints.
pub fn allowed_path(path_info: &str) -> bool {
    matches!(
        path_info,
        "/info/refs" | "/git-upload-pack" | "/git-receive-pack" | "/HEAD"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_detection() {
        assert!(is_push("/info/refs", "service=git-receive-pack"));
        assert!(is_push("/git-receive-pack", ""));
        assert!(!is_push("/info/refs", "service=git-upload-pack"));
        assert!(!is_push("/git-upload-pack", ""));
    }

    #[tokio::test]
    async fn rejects_option_like_refs_and_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let m = GitManager {
            root: dir.path().into(),
            git: "git".into(),
            allow_private_remotes: false,
        };
        assert!(matches!(
            m.tree(1, "--output=/tmp/x", "").await,
            Err(GitError::Invalid(_))
        ));
        assert!(matches!(
            m.file(1, "main", "../../etc/passwd").await,
            Err(GitError::Invalid(_))
        ));
    }
}

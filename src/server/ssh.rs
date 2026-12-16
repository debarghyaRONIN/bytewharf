//! Git over SSH. People sign in with a public key they added to their account; the SSH
//! username is ignored (use `git`). The only commands are git's fetch and push services and
//! `git-lfs-authenticate`; there is no shell.
//!
//! Requests go through the same checks as Git over HTTP: project roles, read-only mirrors and
//! imports, and branch rules enforced by the pre-receive hook.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::{HashAlg, LineEnding};
use russh::server::{Auth, Handler, Msg, Server, Session};
use russh::{Channel, ChannelId, ChannelMsg, ChannelWriteHalf};
use tokio::io::{AsyncWriteExt, copy};
use tokio::net::TcpListener;

use super::AppState;
use super::git::{after_push, authorize, prepare_push};
use crate::store::User;

/// Loads the server's host key, creating it on first start.
pub fn host_key(state: &AppState) -> anyhow::Result<PrivateKey> {
    let path = state.config.ssh_host_key_file();
    if let Ok(pem) = std::fs::read_to_string(&path) {
        return PrivateKey::from_openssh(pem).context("read the SSH host key");
    }
    let mut seed = [0u8; 32];
    rand::fill(&mut seed);
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let pem = key
        .to_openssh(LineEnding::LF)
        .context("encode the SSH host key")?;
    write_private(&path, pem.as_bytes()).context("save the SSH host key")?;
    tracing::info!(
        fingerprint = %key.public_key().fingerprint(HashAlg::Sha256),
        "created SSH host key"
    );
    Ok(key)
}

fn write_private(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    use std::io::Write;
    opts.open(path)?.write_all(contents)
}

/// Serves Git over SSH on `listener` until the process ends.
pub async fn serve_ssh(state: AppState, listener: TcpListener) -> anyhow::Result<()> {
    let config = russh::server::Config {
        inactivity_timeout: Some(Duration::from_secs(10 * 60)),
        auth_rejection_time: Duration::from_secs(1),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_key(&state)?],
        ..Default::default()
    };
    let mut server = SshServer { state };
    server.run_on_socket(Arc::new(config), &listener).await?;
    Ok(())
}

struct SshServer {
    state: AppState,
}

impl Server for SshServer {
    type Handler = Connection;

    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Connection {
        Connection {
            state: self.state.clone(),
            user: None,
            ssh_user: String::new(),
            channels: HashMap::new(),
            protocol: None,
        }
    }

    fn handle_session_error(&mut self, error: russh::Error) {
        tracing::debug!("ssh session ended: {error}");
    }
}

struct Connection {
    state: AppState,
    user: Option<User>,
    ssh_user: String,
    /// Channels opened but not yet given a command.
    channels: HashMap<ChannelId, Channel<Msg>>,
    /// The client's GIT_PROTOCOL (such as `version=2`).
    protocol: Option<String>,
}

/// The most session channels one connection may have waiting for a command.
const MAX_PENDING_CHANNELS: usize = 8;

impl Handler for Connection {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let fingerprint = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        match self.state.store.ssh_key_user(fingerprint).await {
            Ok(u) => {
                self.user = Some(u);
                self.ssh_user = user.to_string();
                Ok(Auth::Accept)
            }
            Err(_) => Ok(Auth::reject()),
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.channels.len() >= MAX_PENDING_CHANNELS {
            return Ok(()); // dropping the reply refuses the channel
        }
        reply.accept().await;
        self.channels.insert(channel.id(), channel);
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "GIT_PROTOCOL"
            && value.len() <= 100
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"=:._-".contains(&b))
        {
            self.protocol = Some(value.to_string());
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.ssh_user.starts_with("ws-") {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(label) = self.ssh_user.strip_prefix("ws-") else {
            return Ok(());
        };
        let Some(user) = self.user.as_ref() else {
            return Ok(());
        };
        if !matches!(host_to_connect, "127.0.0.1" | "localhost") {
            return Ok(());
        }
        let Ok(port) = u16::try_from(port_to_connect) else {
            return Ok(());
        };
        let Ok(ws) = self.state.store.workspace_by_label(label.to_string()).await else {
            return Ok(());
        };
        if ws.user_id != user.id || ws.status != crate::store::WorkspaceStatus::Running {
            return Ok(());
        }
        let target_port = if port == 8080 {
            ws.host_port.and_then(|p| u16::try_from(p).ok())
        } else {
            ws.port_bindings.get(&port).copied()
        };
        let Some(host_port) = target_port else {
            return Ok(());
        };
        let Ok(mut tcp) = tokio::net::TcpStream::connect(("127.0.0.1", host_port)).await else {
            return Ok(());
        };
        reply.accept().await;
        let state = self.state.clone();
        let ws_id = ws.id;
        tokio::spawn(async move {
            let _guard = state.activity.enter(ws_id);
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
        });
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(ch) = self.channels.remove(&channel) else {
            return session.channel_failure(channel);
        };
        if let Some(label) = self.ssh_user.strip_prefix("ws-")
            && let Some(user) = self.user.clone()
        {
            session.channel_success(channel)?;
            let state = self.state.clone();
            let label = label.to_string();
            tokio::spawn(async move {
                run_workspace(state, user, &label, ch, None).await;
            });
            return Ok(());
        }
        session.channel_success(channel)?;
        let name = self
            .user
            .as_ref()
            .map(|u| u.username.clone())
            .unwrap_or_default();
        tokio::spawn(async move {
            let (_, write) = ch.split();
            let msg = format!(
                "Hi {name}! You are signed in. For workspace shell access connect as ws-<label>.\r\n"
            );
            let _ = write.extended_data_bytes(1, msg.into_bytes()).await;
            finish(&write, 1).await;
        });
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let (Some(ch), Some(user)) = (self.channels.remove(&channel), self.user.clone()) else {
            return session.channel_failure(channel);
        };
        session.channel_success(channel)?;
        let command = String::from_utf8_lossy(data).into_owned();
        let state = self.state.clone();
        if let Some(label) = self.ssh_user.strip_prefix("ws-") {
            let label = label.to_string();
            tokio::spawn(async move {
                run_workspace(state, user, &label, ch, Some(&command)).await;
            });
            return Ok(());
        }
        let protocol = self.protocol.clone();
        tokio::spawn(async move {
            run(state, user, protocol, ch, &command).await;
        });
        Ok(())
    }
}

/// A command a client may run.
#[derive(Debug, PartialEq)]
enum Command {
    Git {
        push: bool,
        project: String,
        repo: String,
    },
    LfsAuthenticate {
        write: bool,
        project: String,
        repo: String,
    },
}

/// Parses `git-upload-pack '/project/repo.git'` and friends.
fn parse_command(line: &str) -> Result<Command, String> {
    let words = split_words(line.trim()).ok_or("could not parse the command")?;
    let mut words = words.iter().map(String::as_str);
    let (verb, path) = match (words.next(), words.next()) {
        (Some("git"), Some(sub)) => (format!("git-{sub}"), words.next()),
        (Some(v), p) => (v.to_string(), p),
        _ => return Err("no command given".into()),
    };
    if !matches!(
        verb.as_str(),
        "git-upload-pack" | "git-receive-pack" | "git-lfs-authenticate"
    ) {
        return Err(format!(
            "{verb} is not supported; only Git fetch and push are"
        ));
    }
    let path = path.ok_or("no repository given")?;
    let trimmed = path.trim_start_matches('/');
    let trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
    let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let (project, repo) = trimmed
        .split_once('/')
        .filter(|(p, r)| !p.is_empty() && !r.is_empty() && !r.contains('/'))
        .ok_or_else(|| format!("{path:?} is not a repository path (use /<project>/<repo>.git)"))?;
    let (project, repo) = (project.to_string(), repo.to_string());
    match verb.as_str() {
        "git-upload-pack" => Ok(Command::Git {
            push: false,
            project,
            repo,
        }),
        "git-receive-pack" => Ok(Command::Git {
            push: true,
            project,
            repo,
        }),
        "git-lfs-authenticate" => {
            let write = match words.next() {
                Some("upload") => true,
                Some("download") => false,
                _ => return Err("git-lfs-authenticate needs upload or download".into()),
            };
            Ok(Command::LfsAuthenticate {
                write,
                project,
                repo,
            })
        }
        other => Err(format!(
            "{other} is not supported; only Git fetch and push are"
        )),
    }
}

/// Splits a command line the way git quotes it: words separated by spaces, with single quotes
/// (and `'\''` for a quote inside them).
fn split_words(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                in_word = true;
                loop {
                    match chars.next()? {
                        '\'' => break,
                        c => cur.push(c),
                    }
                }
            }
            '\\' => {
                in_word = true;
                cur.push(chars.next()?);
            }
            ' ' | '\t' => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            c if c.is_control() || c == '"' => return None,
            c => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        words.push(cur);
    }
    Some(words)
}

async fn finish(write: &ChannelWriteHalf<Msg>, status: u32) {
    let _ = write.exit_status(status).await;
    let _ = write.eof().await;
    let _ = write.close().await;
}

async fn fail(write: &ChannelWriteHalf<Msg>, message: &str) {
    let _ = write
        .extended_data_bytes(1, format!("fatal: {message}\n").into_bytes())
        .await;
    finish(write, 128).await;
}

async fn run(
    state: AppState,
    user: User,
    protocol: Option<String>,
    channel: Channel<Msg>,
    line: &str,
) {
    let (read, write) = channel.split();
    let command = match parse_command(line) {
        Ok(c) => c,
        Err(e) => return fail(&write, &e).await,
    };
    match command {
        Command::LfsAuthenticate {
            write: upload,
            project,
            repo,
        } => {
            let (r, _) = match authorize(&state, Some(&user), None, &project, &repo, upload).await {
                Ok(x) => x,
                Err(d) => return fail(&write, &d.message()).await,
            };
            match super::lfs::ssh_authenticate(&state, &user, &r, &project, &repo, upload).await {
                Ok(json) => {
                    let _ = write.data_bytes(format!("{json}\n").into_bytes()).await;
                    finish(&write, 0).await;
                }
                Err(e) => {
                    tracing::error!("git-lfs-authenticate: {e}");
                    fail(&write, "internal server error").await;
                }
            }
        }
        Command::Git {
            push,
            project,
            repo,
        } => {
            let (repo, role) =
                match authorize(&state, Some(&user), None, &project, &repo, push).await {
                    Ok(x) => x,
                    Err(d) => return fail(&write, &d.message()).await,
                };
            let (before, rules) = if push {
                match prepare_push(&state, &repo, role).await {
                    Ok((b, r)) => (Some(b), r),
                    Err(d) => return fail(&write, &d.message()).await,
                }
            } else {
                (None, String::new())
            };
            let child = match state
                .git
                .ssh_service(repo.id, push, &rules, protocol.as_deref())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!("start git over ssh: {e}");
                    return fail(&write, "internal server error").await;
                }
            };
            let code = pump_child(child, read, &write).await;
            finish(&write, code).await;
            if let Some(before) = before {
                after_push(state, repo, before, Some(user)).await;
            }
        }
    }
}

async fn pump_child(
    mut child: tokio::process::Child,
    mut read: russh::ChannelReadHalf,
    write: &ChannelWriteHalf<Msg>,
) -> u32 {
    let mut stdin = child.stdin.take().expect("piped");
    let mut stdout = child.stdout.take().expect("piped");
    let mut stderr = child.stderr.take().expect("piped");
    let mut out = write.make_writer();
    let mut err = write.make_writer_ext(Some(1));
    let to_client = tokio::spawn(async move {
        let _ = copy(&mut stdout, &mut out).await;
        let _ = out.flush().await;
    });
    let err_to_client = tokio::spawn(async move {
        let _ = copy(&mut stderr, &mut err).await;
        let _ = err.flush().await;
    });
    let from_client = tokio::spawn(async move {
        while let Some(msg) = read.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    if stdin.write_all(&data).await.is_err() {
                        break;
                    }
                }
                ChannelMsg::Eof | ChannelMsg::Close => break,
                _ => {}
            }
        }
        drop(stdin);
    });
    let status = child.wait().await;
    let _ = to_client.await;
    let _ = err_to_client.await;
    from_client.abort();
    match status {
        Ok(s) => s.code().unwrap_or(128) as u32,
        Err(_) => 128,
    }
}

async fn run_workspace(
    state: AppState,
    user: User,
    label: &str,
    channel: Channel<Msg>,
    command: Option<&str>,
) {
    let (read, write) = channel.split();
    let ws = match state.store.workspace_by_label(label.to_string()).await {
        Ok(w) if w.user_id == user.id => w,
        _ => return fail(&write, "workspace not found").await,
    };
    if ws.status != crate::store::WorkspaceStatus::Running {
        return fail(
            &write,
            &format!("workspace is {}; start it first", ws.status.as_str()),
        )
        .await;
    }
    let _guard = state.activity.enter(ws.id);
    let container = state.docker.name(ws.id);
    let mut cmd = tokio::process::Command::new(&state.docker.bin);
    cmd.args(["exec", "-i", &container, "sh"]);
    if let Some(c) = command {
        cmd.args(["-c", c]);
    }
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(workspace = ws.id, "ssh docker exec failed: {e}");
            return fail(&write, "could not attach to workspace container").await;
        }
    };
    let code = pump_child(child, read, &write).await;
    finish(&write, code).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands() {
        assert_eq!(
            parse_command("git-upload-pack '/acme/web.git'"),
            Ok(Command::Git {
                push: false,
                project: "acme".into(),
                repo: "web".into()
            })
        );
        assert_eq!(
            parse_command("git receive-pack 'acme/web'"),
            Ok(Command::Git {
                push: true,
                project: "acme".into(),
                repo: "web".into()
            })
        );
        assert_eq!(
            parse_command("git-lfs-authenticate acme/web.git upload"),
            Ok(Command::LfsAuthenticate {
                write: true,
                project: "acme".into(),
                repo: "web".into()
            })
        );
        for bad in [
            "",
            "sh -c id",
            "git-upload-archive '/acme/web.git'",
            "git-upload-pack '/acme/web/x.git'",
            "git-upload-pack '/acme'",
            "git-upload-pack 'unterminated",
            "git-lfs-authenticate acme/web.git delete",
        ] {
            assert!(parse_command(bad).is_err(), "{bad}");
        }
        assert_eq!(
            split_words(r"a 'b c' 'd'\''e'"),
            Some(vec!["a".into(), "b c".into(), "d'e".into()])
        );
    }
}

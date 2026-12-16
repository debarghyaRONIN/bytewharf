//! Fetching from and pushing to other Git servers: imports, pull mirrors and push mirrors.
//!
//! The server fetches URLs people give it, so it guards against being pointed inward: only
//! http(s) is allowed (no file://, ssh, or git's `ext::` transport), redirects are not followed,
//! and addresses on loopback, private or link-local networks are refused unless the operator
//! allows them. Credentials go to git through environment variables, never its command line or
//! the repository's config.

use std::net::IpAddr;
use std::process::Stdio;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::{GitError, GitManager, Result};

/// The longest one fetch or push may take.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Username and password (or token) for a remote.
#[derive(Clone)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

/// Checks a remote URL before the server connects to it. With `allow_private`, addresses on
/// local networks are allowed (for installs that mirror internal servers).
pub async fn check_url(url: &str, allow_private: bool) -> std::result::Result<(), String> {
    resolve_url(url, allow_private).await.map(|_| ())
}

/// Like [`check_url`], also returning the host and the addresses it was checked against, so a
/// client can connect to exactly those (a second lookup could answer differently). `None` when
/// private addresses are allowed and nothing was looked up.
pub async fn resolve_url(
    url: &str,
    allow_private: bool,
) -> std::result::Result<Option<(String, Vec<std::net::SocketAddr>)>, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or("the URL must start with https:// or http://")?;
    let default_port = match scheme {
        "https" => 443,
        "http" => 80,
        _ => return Err("only https:// and http:// URLs are supported".into()),
    };
    if url.len() > 2000 || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("the URL is not valid".into());
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err("put the username and password in their own fields, not in the URL".into());
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or("the URL is not valid")?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| "the URL has an invalid port")?,
            None => default_port,
        };
        (h.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>()
                    .map_err(|_| "the URL has an invalid port")?,
            ),
            None => (authority.to_string(), default_port),
        }
    };
    // Hosts are case-insensitive; HTTP clients look pinned addresses up by the lowercase name.
    let host = host.to_ascii_lowercase();
    if host.is_empty() {
        return Err("the URL has no host".into());
    }
    if allow_private {
        return Ok(None);
    }
    let addrs: Vec<_> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|_| format!("could not resolve {host}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("could not resolve {host}"));
    }
    if addrs.iter().any(|a| !is_public(a.ip())) {
        return Err(format!(
            "{host} is on a private or local network, which this server does not connect to"
        ));
    }
    Ok(Some((host, addrs)))
}

/// Whether an address is on the public internet.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1])) // carrier-grade NAT
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = v6.segments();
            let embedded = |hi: u16, lo: u16| {
                IpAddr::V4(std::net::Ipv4Addr::new(
                    (hi >> 8) as u8,
                    hi as u8,
                    (lo >> 8) as u8,
                    lo as u8,
                ))
            };
            // Addresses that carry an IPv4 address and can reach it through a translator or
            // tunnel: judge them by that address.
            if s[..6] == [0, 0, 0, 0, 0, 0] && !v6.is_loopback() && !v6.is_unspecified() {
                return is_public(embedded(s[6], s[7])); // IPv4-compatible ::a.b.c.d
            }
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                return is_public(embedded(s[6], s[7])); // NAT64
            }
            if s[0] == 0x2002 {
                return is_public(embedded(s[1], s[2])); // 6to4
            }
            !(v6.is_loopback()
                || (s[0] == 0x64 && s[1] == 0xff9b) // local-use NAT64 64:ff9b:1::/48
                || (s[0] == 0x2001 && s[1] == 0) // Teredo
                || (s[0] & 0xffc0) == 0xfec0 // site local (deprecated)
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
                || (s[0] == 0x2001 && s[1] == 0x0db8)) // documentation
        }
    }
}

impl GitManager {
    /// A git command for talking to another server: no prompts, no credential helpers, no
    /// redirects, http(s) only.
    fn remote_command(&self, creds: Option<&Credentials>) -> tokio::process::Command {
        let mut cmd = self.command();
        cmd.env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_ASKPASS")
            .env_remove("SSH_ASKPASS")
            .args(["-c", "credential.helper="])
            .args(["-c", "core.askPass="])
            .args(["-c", "protocol.allow=never"])
            .args(["-c", "protocol.https.allow=always"])
            .args(["-c", "protocol.http.allow=always"])
            .args(["-c", "http.followRedirects=false"])
            .stdin(Stdio::null());
        if let Some(c) = creds {
            let basic = STANDARD.encode(format!("{}:{}", c.username, c.password));
            cmd.env("GIT_CONFIG_COUNT", "1")
                .env("GIT_CONFIG_KEY_0", "http.extraHeader")
                .env(
                    "GIT_CONFIG_VALUE_0",
                    format!("Authorization: Basic {basic}"),
                );
        }
        cmd
    }

    /// Runs git against the remote `url`. The host is resolved and checked here, and git is
    /// told to use exactly those addresses (`http.curloptResolve`), so a DNS answer that
    /// changes between the check and the connection cannot point it at a private network.
    async fn run_remote(
        &self,
        repo_id: Option<i64>,
        creds: Option<&Credentials>,
        url: &str,
        args: &[&str],
    ) -> Result<String> {
        let pinned = resolve_url(url, self.allow_private_remotes)
            .await
            .map_err(|msg| GitError::Failed {
                cmd: args[0].into(),
                msg,
            })?;
        let mut cmd = self.remote_command(creds);
        if let Some((host, addrs)) = &pinned
            && let Some(port) = addrs.first().map(|a| a.port())
        {
            let ips: Vec<String> = addrs
                .iter()
                .map(|a| match a.ip() {
                    IpAddr::V6(v6) => format!("[{v6}]"),
                    ip => ip.to_string(),
                })
                .collect();
            cmd.args([
                "-c",
                &format!("http.curloptResolve={host}:{port}:{}", ips.join(",")),
            ]);
        }
        cmd.args(args);
        if let Some(id) = repo_id {
            cmd.current_dir(self.path(id));
        }
        let out = tokio::time::timeout(TRANSFER_TIMEOUT, cmd.output())
            .await
            .map_err(|_| GitError::Failed {
                cmd: args[0].into(),
                msg: "timed out".into(),
            })??;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr)
                .lines()
                .rfind(|l| !l.trim().is_empty())
                .unwrap_or("failed")
                .trim()
                .to_string();
            return Err(GitError::Failed {
                cmd: args[0].into(),
                msg,
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// The branch the remote's HEAD points to, if it says.
    pub async fn remote_head(
        &self,
        url: &str,
        creds: Option<&Credentials>,
    ) -> Result<Option<String>> {
        let out = self
            .run_remote(None, creds, url, &["ls-remote", "--symref", url, "HEAD"])
            .await?;
        Ok(out.lines().find_map(|l| {
            l.strip_prefix("ref: refs/heads/")
                .and_then(|r| r.split('\t').next())
                .map(str::to_string)
        }))
    }

    /// Makes the repository's branches and tags match the remote's, deleting those the remote
    /// no longer has.
    pub async fn fetch_mirror(
        &self,
        repo_id: i64,
        url: &str,
        creds: Option<&Credentials>,
    ) -> Result<()> {
        self.run_remote(
            Some(repo_id),
            creds,
            url,
            &[
                "fetch",
                "--prune",
                "--prune-tags",
                "--no-write-fetch-head",
                url,
                "+refs/heads/*:refs/heads/*",
                "+refs/tags/*:refs/tags/*",
            ],
        )
        .await
        .map(|_| ())
    }

    /// Makes the remote's branches and tags match the repository's.
    pub async fn push_mirror(
        &self,
        repo_id: i64,
        url: &str,
        creds: Option<&Credentials>,
    ) -> Result<()> {
        self.run_remote(
            Some(repo_id),
            creds,
            url,
            &[
                "push",
                "--prune",
                "--porcelain",
                url,
                "+refs/heads/*:refs/heads/*",
                "+refs/tags/*:refs/tags/*",
            ],
        )
        .await
        .map(|_| ())
    }

    /// Points HEAD at `branch`.
    pub async fn set_head(&self, repo_id: i64, branch: &str) -> Result<()> {
        super::valid_ref(branch)?;
        self.run_in(
            repo_id,
            &["symbolic-ref", "HEAD", &format!("refs/heads/{branch}")],
        )
        .await
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn urls() {
        for bad in [
            "file:///etc/passwd",
            "ext::sh -c touch% /tmp/x",
            "ssh://host/repo",
            "git://host/repo",
            "https://user:pw@example.com/r.git",
            "https://",
            "https://exa mple.com/",
        ] {
            assert!(check_url(bad, true).await.is_err(), "{bad}");
        }
        for private in [
            "http://127.0.0.1:3000/x.git",
            "http://localhost/x.git",
            "http://10.1.2.3/x.git",
            "http://169.254.169.254/latest",
            "http://[::1]:8080/x",
            "http://[fd00::1]/x",
            "http://100.64.0.1/x",
        ] {
            assert!(check_url(private, false).await.is_err(), "{private}");
            assert!(check_url(private, true).await.is_ok(), "{private}");
        }
        assert!(is_public("93.184.216.34".parse().unwrap()));
        assert!(is_public("2606:4700::1111".parse().unwrap()));
        assert!(!is_public("::ffff:192.168.0.1".parse().unwrap()));
        assert!(!is_public("64:ff9b::7f00:1".parse().unwrap()));
        assert!(!is_public("2002:a9fe:a9fe::".parse().unwrap()));
        assert!(!is_public("::10.0.0.1".parse().unwrap()));
        assert!(!is_public("2001:0:4136:e378::1".parse().unwrap()));
        assert!(is_public("64:ff9b::5db8:d822".parse().unwrap()));
    }
}

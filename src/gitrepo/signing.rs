//! Commit signature verification.
//!
//! Git checks signatures itself; the server only tells it which keys exist:
//!
//! - SSH signatures are checked against `<repos>/.signing/allowed_signers`, which lists every
//!   registered SSH key with its owner's e-mail address as the principal. Git reports that
//!   address as the signer (`%GS`) when the key is listed.
//! - OpenPGP signatures are checked with a keyring at `<repos>/.signing/gnupg` holding every
//!   registered OpenPGP key, plus `<repos>/.signing/gpg_emails`, lines of
//!   `<primary fingerprint> <owner's e-mail>`.
//!
//! A signature is *verified* when it is good, made by a registered key, and that key's owner has
//! the commit's committer e-mail address. Every git command the server runs points at these
//! files, including the pre-receive hook that enforces signed-commit rules.

use std::path::PathBuf;
use std::process::Stdio;

use serde::Serialize;
use tokio::io::AsyncWriteExt;

use super::{GitError, GitManager, Result};

/// What git reports about a commit's signature.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct RawSignature {
    /// `%G?`: G good, U good but untrusted, B bad, X/Y expired, R revoked, E cannot check, N none.
    pub status: String,
    /// `%GF`: the signing key's fingerprint (`SHA256:…` for SSH keys).
    pub key: String,
    /// `%GP`: the primary key's fingerprint, for OpenPGP subkeys.
    pub primary_key: String,
    /// `%GS`: the signer: an e-mail principal for SSH, a user ID for OpenPGP.
    pub signer: String,
    pub committer_email: String,
}

impl RawSignature {
    pub fn is_signed(&self) -> bool {
        !self.status.is_empty() && self.status != "N"
    }

    pub fn is_ssh(&self) -> bool {
        self.key.starts_with("SHA256:")
    }

    /// The OpenPGP fingerprint to look the key up by.
    pub fn gpg_fingerprint(&self) -> &str {
        if self.primary_key.is_empty() {
            &self.key
        } else {
            &self.primary_key
        }
    }
}

/// An OpenPGP public key, as read from its armored form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpgKeyInfo {
    pub fingerprint: String,
    pub emails: Vec<String>,
}

impl GitManager {
    pub fn signing_dir(&self) -> PathBuf {
        self.root.join(".signing")
    }

    pub fn allowed_signers_file(&self) -> PathBuf {
        self.signing_dir().join("allowed_signers")
    }

    pub fn gpg_home(&self) -> PathBuf {
        self.signing_dir().join("gnupg")
    }

    /// The keyring directory as gpg wants it (see [`gpg_path`]).
    pub fn gpg_home_arg(&self) -> String {
        gpg_path(&self.gpg_home())
    }

    pub fn gpg_emails_file(&self) -> PathBuf {
        self.signing_dir().join("gpg_emails")
    }

    /// Creates the signing files if missing.
    pub fn install_signing(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(self.gpg_home())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(self.gpg_home(), std::fs::Permissions::from_mode(0o700))?;
        }
        for f in [self.allowed_signers_file(), self.gpg_emails_file()] {
            if !f.exists() {
                std::fs::write(f, "")?;
            }
        }
        Ok(())
    }

    /// Replaces the SSH allowed-signers list: `(email, "algorithm base64")` pairs.
    pub async fn write_allowed_signers(&self, keys: &[(String, String)]) -> Result<()> {
        let body: String = keys
            .iter()
            .filter(|(email, _)| valid_principal(email))
            .map(|(email, key)| format!("{email} namespaces=\"git\" {key}\n"))
            .collect();
        replace_file(self.allowed_signers_file(), body).await
    }

    /// Replaces the OpenPGP fingerprint-to-e-mail list.
    pub async fn write_gpg_emails(&self, keys: &[(String, String)]) -> Result<()> {
        let body: String = keys
            .iter()
            .filter(|(_, email)| valid_principal(email))
            .map(|(fpr, email)| format!("{fpr} {}\n", email.to_lowercase()))
            .collect();
        replace_file(self.gpg_emails_file(), body).await
    }

    fn gpg(&self) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new("gpg");
        cmd.arg("--batch")
            .arg("--no-tty")
            .arg("--homedir")
            .arg(self.gpg_home_arg())
            .kill_on_drop(true);
        cmd
    }

    async fn gpg_with_input(&self, args: &[&str], input: &[u8]) -> Result<String> {
        let mut child = self
            .gpg()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stdin = child.stdin.take().expect("piped");
        let input = input.to_vec();
        let writer = tokio::spawn(async move {
            let _ = stdin.write_all(&input).await;
        });
        let out = child.wait_with_output().await?;
        let _ = writer.await;
        if !out.status.success() {
            return Err(GitError::Failed {
                cmd: "gpg".into(),
                msg: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Reads an armored OpenPGP public key without importing it.
    pub async fn inspect_gpg_key(&self, armored: &str) -> Result<GpgKeyInfo> {
        let listing = self
            .gpg_with_input(
                &["--with-colons", "--import-options", "show-only", "--import"],
                armored.as_bytes(),
            )
            .await?;
        parse_key_listing(&listing)
            .ok_or_else(|| GitError::Invalid("not an OpenPGP public key".into()))
    }

    pub async fn import_gpg_key(&self, armored: &str) -> Result<()> {
        self.gpg_with_input(&["--import"], armored.as_bytes())
            .await
            .map(|_| ())
    }

    pub async fn delete_gpg_key(&self, fingerprint: &str) -> Result<()> {
        if !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(GitError::Invalid(fingerprint.into()));
        }
        self.gpg_with_input(&["--yes", "--delete-keys", fingerprint], b"")
            .await
            .map(|_| ())
    }
}

/// A path in the form gpg understands. The GnuPG that ships with Git for Windows reads
/// `C:\x` as a relative path, so on Windows drive paths become `/c/x`.
pub fn gpg_path(path: &std::path::Path) -> String {
    let s = path.to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        let b = s.as_bytes();
        if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
            return format!("/{}{}", (b[0] as char).to_ascii_lowercase(), &s[2..]);
        }
    }
    s
}

/// Signer principals end up in a file git parses, so they are kept to plain addresses.
fn valid_principal(email: &str) -> bool {
    !email.is_empty()
        && email.len() <= 254
        && email.contains('@')
        && !email.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '"' | ',' | '*' | '?' | '!')
        })
}

async fn replace_file(path: PathBuf, body: String) -> Result<()> {
    let tmp = path.with_extension("tmp");
    tokio::fs::write(&tmp, body).await?;
    tokio::fs::rename(&tmp, &path).await?;
    Ok(())
}

/// Reads `gpg --with-colons` output for one key: the primary fingerprint and the user IDs'
/// e-mail addresses.
fn parse_key_listing(listing: &str) -> Option<GpgKeyInfo> {
    let mut fingerprint = None;
    let mut emails = Vec::new();
    let mut keys = 0;
    let mut in_primary = false;
    for line in listing.lines() {
        let f: Vec<&str> = line.split(':').collect();
        match f.first().copied() {
            Some("pub") => {
                keys += 1;
                in_primary = true;
            }
            Some("sub") | Some("ssb") => in_primary = false,
            Some("fpr") if in_primary && fingerprint.is_none() => {
                fingerprint = f.get(9).map(|s| s.to_uppercase());
            }
            Some("uid") => {
                let uid = f.get(9).copied().unwrap_or("");
                if let (Some(a), Some(b)) = (uid.rfind('<'), uid.rfind('>'))
                    && a < b
                {
                    emails.push(uid[a + 1..b].to_lowercase());
                }
            }
            _ => {}
        }
    }
    if keys != 1 {
        return None;
    }
    Some(GpgKeyInfo {
        fingerprint: fingerprint.filter(|f| !f.is_empty())?,
        emails,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_listing() {
        let listing = "pub:-:255:22:AAAABBBBCCCCDDDD:1700000000:::-:::scESC::::::23::0:\n\
fpr:::::::::0123456789ABCDEF0123456789ABCDEF01234567:\n\
uid:-::::1700000000::HASH::Alice Example <Alice@Example.com>::::::::::0:\n\
uid:-::::1700000000::HASH::No Mail::::::::::0:\n\
sub:-:255:18:EEEEFFFF00001111:1700000000::::::e::::::23:\n\
fpr:::::::::FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:\n";
        assert_eq!(
            parse_key_listing(listing),
            Some(GpgKeyInfo {
                fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
                emails: vec!["alice@example.com".into()],
            })
        );
        assert_eq!(parse_key_listing(""), None);
        assert_eq!(
            parse_key_listing(&format!("{listing}{listing}")),
            None,
            "one key at a time"
        );
        assert!(valid_principal("a@b.c"));
        assert!(!valid_principal("a@b.c namespaces=\"x\""));
        assert!(!valid_principal("*@x"));
    }
}

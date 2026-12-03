//! Encrypts secrets at rest with XChaCha20-Poly1305.
//!
//! The 32-byte key comes from `BYTEWHARF_SECRET_KEY` (base64) or, failing that, from
//! `<data>/secret.key`, which is created with a random key on first start. Losing the key makes
//! stored secrets unreadable, so it belongs in backups (kept apart from the database).

use std::path::Path;

use anyhow::{Context, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};

const NONCE_LEN: usize = 24;

#[derive(Clone)]
pub struct SecretBox {
    cipher: XChaCha20Poly1305,
}

impl std::fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBox(..)")
    }
}

impl SecretBox {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new(&Key::from(key)),
        }
    }

    /// Loads the key from the environment or the key file, creating the file if needed.
    pub fn load(env_key: Option<&str>, key_file: &Path) -> anyhow::Result<Self> {
        let encoded = match env_key {
            Some(k) => k.trim().to_string(),
            None if key_file.exists() => std::fs::read_to_string(key_file)
                .context("read secret key file")?
                .trim()
                .to_string(),
            None => {
                let mut key = [0u8; 32];
                rand::fill(&mut key);
                let encoded = STANDARD.encode(key);
                write_private(key_file, &encoded).context("write secret key file")?;
                tracing::info!(path = %key_file.display(), "created a new secret encryption key; back it up");
                encoded
            }
        };
        let bytes = STANDARD
            .decode(&encoded)
            .context("secret key is not valid base64")?;
        let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice()) else {
            bail!("secret key must be 32 bytes, got {}", bytes.len());
        };
        Ok(Self::new(key))
    }

    /// Encrypts `plaintext`. `context` (such as "project 4 / API_TOKEN") is authenticated but not
    /// stored, so a ciphertext only decrypts in the place it was written for.
    pub fn seal(&self, plaintext: &[u8], context: &str) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::fill(&mut nonce);
        let sealed = self
            .cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: context.as_bytes(),
                },
            )
            .expect("encryption with a valid key cannot fail");
        [nonce.as_slice(), &sealed].concat()
    }

    pub fn open(&self, sealed: &[u8], context: &str) -> anyhow::Result<Vec<u8>> {
        if sealed.len() < NONCE_LEN {
            bail!("ciphertext too short");
        }
        let (nonce, body) = sealed.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at NONCE_LEN");
        self.cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: body,
                    aad: context.as_bytes(),
                },
            )
            .map_err(|_| {
                anyhow::anyhow!("secret could not be decrypted (wrong key or tampered data)")
            })
    }
}

fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(contents.as_bytes())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, contents)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_context_binding() {
        let b = SecretBox::new([7; 32]);
        let sealed = b.seal(b"hunter2", "project 1 / TOKEN");
        assert_eq!(b.open(&sealed, "project 1 / TOKEN").unwrap(), b"hunter2");
        assert!(
            b.open(&sealed, "project 2 / TOKEN").is_err(),
            "moved to another project"
        );
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(b.open(&tampered, "project 1 / TOKEN").is_err());
        assert!(
            SecretBox::new([8; 32])
                .open(&sealed, "project 1 / TOKEN")
                .is_err(),
            "wrong key"
        );
        assert_ne!(b.seal(b"x", "c"), b.seal(b"x", "c"), "nonces must differ");
    }

    #[test]
    fn key_file_is_created_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret.key");
        let a = SecretBox::load(None, &path).unwrap();
        let sealed = a.seal(b"v", "c");
        let b = SecretBox::load(None, &path).unwrap();
        assert_eq!(b.open(&sealed, "c").unwrap(), b"v");
        assert!(SecretBox::load(Some("bm90IDMyIGJ5dGVz"), &path).is_err());
    }
}

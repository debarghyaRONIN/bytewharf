//! Accounts as administered: listing, disabling, admin rights; two-factor authentication;
//! sign-in providers and the external identities linked to accounts.

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;

use super::{Result, Store, StoreError, USER_COLUMNS, User, conflict, now_millis, one_user};

impl Store {
    pub async fn list_users(&self) -> Result<Vec<User>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {USER_COLUMNS} FROM users u ORDER BY u.username"
            ))?;
            let rows = stmt.query_map([], super::user_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Creates an account that signs in through a provider: it has no usable password.
    pub async fn create_external_user(
        &self,
        username: String,
        email: String,
        source: String,
    ) -> Result<User> {
        let id = self
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO users (username, email, password_hash, is_admin, created_at, source)
                     VALUES (?1, ?2, '!', 0, ?3, ?4)",
                    params![username, email, now_millis(), source],
                )
                .map_err(conflict)?;
                Ok(conn.last_insert_rowid())
            })
            .await?;
        self.user_by_id(id).await
    }

    /// Changes an account's admin rights and whether it is disabled. Refuses to leave the site
    /// without an enabled admin. Disabling an account ends its sessions.
    pub async fn update_user(
        &self,
        id: i64,
        is_admin: Option<bool>,
        disabled: Option<bool>,
    ) -> Result<User> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let n = tx.execute(
                "UPDATE users SET is_admin = COALESCE(?1, is_admin), disabled = COALESCE(?2, disabled)
                  WHERE id = ?3",
                params![is_admin, disabled, id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            let admins: i64 = tx.query_row(
                "SELECT COUNT(*) FROM users WHERE is_admin = 1 AND disabled = 0",
                [],
                |r| r.get(0),
            )?;
            if admins == 0 {
                return Err(StoreError::LastAdmin);
            }
            if disabled == Some(true) {
                tx.execute("DELETE FROM sessions WHERE user_id = ?1", [id])?;
                tx.execute("DELETE FROM workspace_sessions WHERE workspace_id IN (SELECT id FROM workspaces WHERE user_id = ?1)", [id])?;
            }
            tx.commit()?;
            Ok(())
        })
        .await?;
        self.user_by_id(id).await
    }

    pub async fn set_password_hash(&self, user_id: i64, hash: String) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE users SET password_hash = ?1 WHERE id = ?2",
                params![hash, user_id],
            )?;
            Ok(())
        })
        .await
    }

    /// Removes every way to use an account without its identity provider: its password,
    /// sessions, API tokens and SSH keys. Used when an existing local account is linked to a
    /// provider by email, since nothing proved who chose that account's password.
    pub async fn reset_local_credentials(&self, user_id: i64) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE users SET password_hash = '' WHERE id = ?1",
                [user_id],
            )?;
            tx.execute("DELETE FROM sessions WHERE user_id = ?1", [user_id])?;
            tx.execute("DELETE FROM api_tokens WHERE user_id = ?1", [user_id])?;
            tx.execute("DELETE FROM ssh_keys WHERE user_id = ?1", [user_id])?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// Ends every session of a user except `keep` (a session token hash).
    pub async fn end_other_sessions(&self, user_id: i64, keep: Option<String>) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "DELETE FROM sessions WHERE user_id = ?1 AND token_hash IS NOT ?2",
                params![user_id, keep],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn list_sessions(&self, user_id: i64) -> Result<Vec<SessionInfo>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT token_hash, expires_at FROM sessions WHERE user_id = ?1 AND expires_at > ?2
                  ORDER BY expires_at DESC",
            )?;
            let rows = stmt.query_map(params![user_id, now_millis()], |r| {
                let hash: String = r.get(0)?;
                Ok(SessionInfo {
                    id: hash[..16.min(hash.len())].to_string(),
                    expires_at: r.get(1)?,
                    current: false,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Ends one of a user's sessions, named by the start of its hash as listed.
    pub async fn end_session(&self, user_id: i64, id: String) -> Result<()> {
        if id.len() < 16 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(StoreError::NotFound);
        }
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM sessions WHERE user_id = ?1 AND substr(token_hash, 1, 16) = ?2",
                params![user_id, id],
            )?;
            if n == 0 {
                Err(StoreError::NotFound)
            } else {
                Ok(())
            }
        })
        .await
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    /// The start of the session's hash: enough to name it, useless to sign in with.
    pub id: String,
    pub expires_at: i64,
    pub current: bool,
}

// ---------------------------------------------------------------------------------------------
// Two-factor authentication

impl Store {
    /// The encrypted TOTP secret, whether it is in force, and the last time step used.
    pub async fn totp(&self, user_id: i64) -> Result<(Option<Vec<u8>>, bool, i64)> {
        self.call(move |conn| {
            Ok(conn.query_row(
                "SELECT totp_secret, totp_enabled_at IS NOT NULL, totp_last_step FROM users WHERE id = ?1",
                [user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?)
        })
        .await
    }

    /// Stores a new secret while enrolling; it is not in force until confirmed.
    pub async fn begin_totp(&self, user_id: i64, secret: Vec<u8>) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE users SET totp_secret = ?1 WHERE id = ?2 AND totp_enabled_at IS NULL",
                params![secret, user_id],
            )?;
            Ok(())
        })
        .await
    }

    /// Records that time step `step` was used, unless it (or a later one) already was.
    /// Returns false for a replay.
    pub async fn use_totp_step(&self, user_id: i64, step: i64) -> Result<bool> {
        self.call(move |conn| {
            Ok(conn.execute(
                "UPDATE users SET totp_last_step = ?1 WHERE id = ?2 AND totp_last_step < ?1",
                params![step, user_id],
            )? == 1)
        })
        .await
    }

    /// Puts two-factor authentication in force, with these recovery code hashes.
    pub async fn enable_totp(&self, user_id: i64, code_hashes: Vec<String>) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE users SET totp_enabled_at = ?1 WHERE id = ?2",
                params![now_millis(), user_id],
            )?;
            tx.execute("DELETE FROM recovery_codes WHERE user_id = ?1", [user_id])?;
            for h in code_hashes {
                tx.execute(
                    "INSERT INTO recovery_codes (user_id, code_hash) VALUES (?1, ?2)",
                    params![user_id, h],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn disable_totp(&self, user_id: i64) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE users SET totp_secret = NULL, totp_enabled_at = NULL, totp_last_step = 0 WHERE id = ?1",
                [user_id],
            )?;
            tx.execute("DELETE FROM recovery_codes WHERE user_id = ?1", [user_id])?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// Uses up a recovery code. Returns false if it is not one of the user's unused codes.
    pub async fn use_recovery_code(&self, user_id: i64, code_hash: String) -> Result<bool> {
        self.call(move |conn| {
            Ok(conn.execute(
                "UPDATE recovery_codes SET used_at = ?1 WHERE user_id = ?2 AND code_hash = ?3 AND used_at IS NULL",
                params![now_millis(), user_id, code_hash],
            )? == 1)
        })
        .await
    }

    pub async fn recovery_codes_left(&self, user_id: i64) -> Result<i64> {
        self.call(move |conn| {
            Ok(conn.query_row(
                "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?1 AND used_at IS NULL",
                [user_id],
                |r| r.get(0),
            )?)
        })
        .await
    }

    pub async fn create_login_challenge(
        &self,
        token_hash: String,
        user_id: i64,
        expires_at: i64,
    ) -> Result<()> {
        self.call(move |conn| {
            conn.execute("DELETE FROM login_challenges WHERE expires_at <= ?1", [now_millis()])?;
            conn.execute(
                "INSERT INTO login_challenges (token_hash, user_id, expires_at) VALUES (?1, ?2, ?3)",
                params![token_hash, user_id, expires_at],
            )?;
            Ok(())
        })
        .await
    }

    /// The user a live challenge is for, counting an attempt; a challenge allows five.
    pub async fn challenge_attempt(&self, token_hash: String) -> Result<i64> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let found: Option<(i64, i64)> = tx
                .query_row(
                    "SELECT user_id, attempts FROM login_challenges WHERE token_hash = ?1 AND expires_at > ?2",
                    params![token_hash, now_millis()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((user, attempts)) = found else {
                return Err(StoreError::NotFound);
            };
            if attempts >= 5 {
                tx.execute("DELETE FROM login_challenges WHERE token_hash = ?1", [&token_hash])?;
                tx.commit()?;
                return Err(StoreError::NotFound);
            }
            tx.execute(
                "UPDATE login_challenges SET attempts = attempts + 1 WHERE token_hash = ?1",
                [&token_hash],
            )?;
            tx.commit()?;
            Ok(user)
        })
        .await
    }

    pub async fn delete_login_challenge(&self, token_hash: String) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "DELETE FROM login_challenges WHERE token_hash = ?1",
                [token_hash],
            )?;
            Ok(())
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// Sign-in providers

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Provider {
    pub id: i64,
    pub slug: String,
    pub name: String,
    /// `oidc`, `oauth2`, `saml` or `ldap`.
    pub kind: String,
    pub config: serde_json::Value,
    #[serde(skip)]
    pub secret: Option<Vec<u8>>,
    pub has_secret: bool,
    pub enabled: bool,
    pub created_at: i64,
}

const PROVIDER_COLUMNS: &str = "id, slug, name, kind, config, secret, enabled, created_at";

fn provider_row(r: &Row) -> rusqlite::Result<Provider> {
    let secret: Option<Vec<u8>> = r.get(5)?;
    Ok(Provider {
        id: r.get(0)?,
        slug: r.get(1)?,
        name: r.get(2)?,
        kind: r.get(3)?,
        config: serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or_default(),
        has_secret: secret.as_ref().is_some_and(|s| !s.is_empty()),
        secret,
        enabled: r.get(6)?,
        created_at: r.get(7)?,
    })
}

pub struct ProviderInput {
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub config: serde_json::Value,
    /// `None` keeps the stored secret.
    pub secret: Option<Vec<u8>>,
    pub enabled: bool,
}

/// An account linked to a provider identity.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkedIdentity {
    pub provider: String,
    pub provider_name: String,
    pub subject: String,
    pub created_at: i64,
    pub last_login: Option<i64>,
}

impl Store {
    pub async fn list_providers(&self) -> Result<Vec<Provider>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {PROVIDER_COLUMNS} FROM sso_providers ORDER BY name"
            ))?;
            let rows = stmt.query_map([], provider_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn provider_by_slug(&self, slug: String) -> Result<Provider> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {PROVIDER_COLUMNS} FROM sso_providers WHERE slug = ?1"),
                [slug],
                provider_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn provider(&self, id: i64) -> Result<Provider> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {PROVIDER_COLUMNS} FROM sso_providers WHERE id = ?1"),
                [id],
                provider_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Creates a provider, or updates one when `id` is given.
    pub async fn save_provider(&self, id: Option<i64>, p: ProviderInput) -> Result<Provider> {
        let id = self
            .call(move |conn| {
                let config = p.config.to_string();
                match id {
                    Some(id) => {
                        let n = conn
                            .execute(
                                "UPDATE sso_providers SET slug = ?1, name = ?2, config = ?3, enabled = ?4,
                                        secret = COALESCE(?5, secret)
                                  WHERE id = ?6",
                                params![p.slug, p.name, config, p.enabled, p.secret, id],
                            )
                            .map_err(conflict)?;
                        if n == 0 {
                            return Err(StoreError::NotFound);
                        }
                        Ok(id)
                    }
                    None => {
                        conn.execute(
                            "INSERT INTO sso_providers (slug, name, kind, config, secret, enabled, created_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                            params![p.slug, p.name, p.kind, config, p.secret, p.enabled, now_millis()],
                        )
                        .map_err(conflict)?;
                        Ok(conn.last_insert_rowid())
                    }
                }
            })
            .await?;
        self.provider(id).await
    }

    pub async fn delete_provider(&self, id: i64) -> Result<()> {
        self.call(move |conn| {
            if conn.execute("DELETE FROM sso_providers WHERE id = ?1", [id])? == 0 {
                Err(StoreError::NotFound)
            } else {
                Ok(())
            }
        })
        .await
    }

    /// The account linked to a provider's subject, recording the sign-in.
    pub async fn identity_user(&self, provider_id: i64, subject: String) -> Result<User> {
        self.call(move |conn| {
            let u = one_user(
                conn,
                &format!(
                    "SELECT {USER_COLUMNS} FROM external_identities e JOIN users u ON u.id = e.user_id
                      WHERE e.provider_id = ?1 AND e.subject = ?2"
                ),
                params![provider_id, subject],
            )?;
            conn.execute(
                "UPDATE external_identities SET last_login = ?1 WHERE provider_id = ?2 AND subject = ?3",
                params![now_millis(), provider_id, subject],
            )?;
            Ok(u)
        })
        .await
    }

    pub async fn link_identity(
        &self,
        provider_id: i64,
        subject: String,
        user_id: i64,
    ) -> Result<()> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO external_identities (provider_id, subject, user_id, created_at, last_login)
                 VALUES (?1, ?2, ?3, ?4, ?4)",
                params![provider_id, subject, user_id, now],
            )
            .map_err(conflict)?;
            Ok(())
        })
        .await
    }

    pub async fn user_identities(&self, user_id: i64) -> Result<Vec<LinkedIdentity>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT p.slug, p.name, e.subject, e.created_at, e.last_login
                   FROM external_identities e JOIN sso_providers p ON p.id = e.provider_id
                  WHERE e.user_id = ?1 ORDER BY p.name",
            )?;
            let rows = stmt.query_map([user_id], |r| {
                Ok(LinkedIdentity {
                    provider: r.get(0)?,
                    provider_name: r.get(1)?,
                    subject: r.get(2)?,
                    created_at: r.get(3)?,
                    last_login: r.get(4)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn unlink_identity(&self, user_id: i64, provider_slug: String) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM external_identities WHERE user_id = ?1
                   AND provider_id = (SELECT id FROM sso_providers WHERE slug = ?2)",
                params![user_id, provider_slug],
            )?;
            if n == 0 {
                Err(StoreError::NotFound)
            } else {
                Ok(())
            }
        })
        .await
    }

    pub async fn create_sso_state(&self, s: SsoState) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "DELETE FROM sso_states WHERE expires_at <= ?1",
                [now_millis()],
            )?;
            conn.execute(
                "INSERT INTO sso_states (state, provider_id, nonce, verifier, next, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    s.state,
                    s.provider_id,
                    s.nonce,
                    s.verifier,
                    s.next,
                    s.expires_at
                ],
            )?;
            Ok(())
        })
        .await
    }

    /// Takes a pending sign-in: it can be used once.
    pub async fn take_sso_state(&self, state: String) -> Result<SsoState> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let s = tx
                .query_row(
                    "SELECT state, provider_id, nonce, verifier, next, expires_at FROM sso_states
                      WHERE state = ?1 AND expires_at > ?2",
                    params![state, now_millis()],
                    |r| {
                        Ok(SsoState {
                            state: r.get(0)?,
                            provider_id: r.get(1)?,
                            nonce: r.get(2)?,
                            verifier: r.get(3)?,
                            next: r.get(4)?,
                            expires_at: r.get(5)?,
                        })
                    },
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            tx.execute("DELETE FROM sso_states WHERE state = ?1", [&state])?;
            tx.commit()?;
            Ok(s)
        })
        .await
    }
}

pub struct SsoState {
    pub state: String,
    pub provider_id: i64,
    pub nonce: String,
    pub verifier: String,
    pub next: String,
    pub expires_at: i64,
}

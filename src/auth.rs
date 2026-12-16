//! Passwords, sessions, API tokens, and working out who a request comes from.

use std::sync::LazyLock;

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use axum::http::HeaderMap;
use axum::http::header::{AUTHORIZATION, COOKIE};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

use crate::access::{Access, Perm, Perms, builtin};
use crate::store::{Project, Role, Store, StoreError, User, now_millis};

pub const SESSION_COOKIE: &str = "bytewharf_session";
/// How long a browser session lasts.
pub const SESSION_TTL_MS: i64 = 14 * 24 * 60 * 60 * 1000;
/// Starts every API token, so leaked tokens are easy to recognise and scan for.
pub const TOKEN_PREFIX: &str = "bwt_";
pub const MIN_PASSWORD_LEN: usize = 10;
pub const MAX_PASSWORD_LEN: usize = 256;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// A login, session or token did not check out. Callers must reject the request: an
    /// invalid credential never falls back to anonymous access.
    #[error("invalid credentials")]
    Invalid,
    #[error(transparent)]
    Store(StoreError),
    #[error("password hashing failed: {0}")]
    Hash(String),
}

impl From<StoreError> for AuthError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => AuthError::Invalid,
            other => AuthError::Store(other),
        }
    }
}

/// Hashes a password with Argon2id. Slow on purpose, so it runs off the async threads.
pub async fn hash_password(password: String) -> Result<String, AuthError> {
    tokio::task::spawn_blocking(move || {
        Argon2::default()
            .hash_password(password.as_bytes())
            .map(|h| h.to_string())
            .map_err(|e| AuthError::Hash(e.to_string()))
    })
    .await
    .map_err(|e| AuthError::Hash(e.to_string()))?
}

/// Checks a password against a stored hash.
pub async fn check_password(hash: String, password: String) -> bool {
    tokio::task::spawn_blocking(move || {
        PasswordHash::new(&hash)
            .map(|parsed| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &parsed)
                    .is_ok()
            })
            .unwrap_or(false)
    })
    .await
    .unwrap_or(false)
}

/// Checked against when a login names an unknown user, so a failed login takes the same time
/// whether or not the account exists.
static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| {
    Argon2::default()
        .hash_password(b"bytewharf-timing-equaliser")
        .map(|h| h.to_string())
        .unwrap_or_default()
});

/// A random token and the hash to store for it.
pub fn new_token(prefix: &str) -> (String, String) {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes);
    let token = format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes));
    let hash = hash_token(&token);
    (token, hash)
}

/// The stored form of a token. Tokens are long random values, so a fast hash is enough; a slow
/// hash is only needed for low-entropy passwords.
pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

#[derive(Clone)]
pub struct Auth {
    pub store: Store,
}

impl Auth {
    /// Checks a username-or-email and password, and starts a session for the user.
    pub async fn login(&self, login: &str, password: &str) -> Result<(User, String), AuthError> {
        let user = match self.store.user_by_login(login.to_string()).await {
            Ok(u) => u,
            Err(StoreError::NotFound) => {
                check_password(DUMMY_HASH.clone(), password.to_string()).await;
                return Err(AuthError::Invalid);
            }
            Err(e) => return Err(e.into()),
        };
        if !check_password(user.password_hash.clone(), password.to_string()).await || user.disabled
        {
            return Err(AuthError::Invalid);
        }
        let token = self.start_session(user.id).await?;
        Ok((user, token))
    }

    /// Checks a username-or-email and password without starting a session.
    pub async fn check_login(&self, login: &str, password: &str) -> Result<User, AuthError> {
        let user = match self.store.user_by_login(login.to_string()).await {
            Ok(u) => u,
            Err(StoreError::NotFound) => {
                check_password(DUMMY_HASH.clone(), password.to_string()).await;
                return Err(AuthError::Invalid);
            }
            Err(e) => return Err(e.into()),
        };
        if !check_password(user.password_hash.clone(), password.to_string()).await || user.disabled
        {
            return Err(AuthError::Invalid);
        }
        Ok(user)
    }

    /// Creates a session for a user and returns its token.
    pub async fn start_session(&self, user_id: i64) -> Result<String, AuthError> {
        let (token, hash) = new_token("");
        self.store
            .create_session(hash, user_id, now_millis() + SESSION_TTL_MS)
            .await?;
        Ok(token)
    }

    /// Works out who a request comes from: `Ok(None)` when it carries no credentials at all,
    /// `Err(Invalid)` when it carries credentials that do not check out.
    ///
    /// Accepted, in order: the session cookie; `Authorization: Bearer <api token>`; HTTP Basic
    /// auth with a username and either an API token or the account password (what Git sends).
    pub async fn authenticate(&self, headers: &HeaderMap) -> Result<Option<User>, AuthError> {
        match self.authenticate_any(headers).await? {
            Some(u) if u.disabled => Err(AuthError::Invalid),
            other => Ok(other),
        }
    }

    async fn authenticate_any(&self, headers: &HeaderMap) -> Result<Option<User>, AuthError> {
        let now = now_millis();

        if let Some(session) = session_cookie(headers) {
            return Ok(Some(
                self.store.session_user(hash_token(&session), now).await?,
            ));
        }

        let Some(header) = headers.get(AUTHORIZATION) else {
            return Ok(None);
        };
        let header = header.to_str().map_err(|_| AuthError::Invalid)?;

        if let Some(bearer) = header.strip_prefix("Bearer ") {
            return Ok(Some(
                self.store
                    .token_user(hash_token(bearer.trim()), now)
                    .await?,
            ));
        }

        if let Some(encoded) = header.strip_prefix("Basic ") {
            let decoded = STANDARD
                .decode(encoded.trim())
                .map_err(|_| AuthError::Invalid)?;
            let decoded = String::from_utf8(decoded).map_err(|_| AuthError::Invalid)?;
            let (username, secret) = decoded.split_once(':').ok_or(AuthError::Invalid)?;

            if secret.starts_with(TOKEN_PREFIX) {
                let user = self.store.token_user(hash_token(secret), now).await?;
                if !user.username.eq_ignore_ascii_case(username) {
                    return Err(AuthError::Invalid);
                }
                return Ok(Some(user));
            }
            let user = match self.store.user_by_login(username.to_string()).await {
                Ok(u) => u,
                Err(StoreError::NotFound) => {
                    check_password(DUMMY_HASH.clone(), secret.to_string()).await;
                    return Err(AuthError::Invalid);
                }
                Err(e) => return Err(e.into()),
            };
            // With two-factor authentication on, a password alone is not enough: Git and
            // other HTTP clients must use a token.
            if user.two_factor
                || !check_password(user.password_hash.clone(), secret.to_string()).await
            {
                return Err(AuthError::Invalid);
            }
            return Ok(Some(user));
        }

        Err(AuthError::Invalid)
    }

    /// What a user may do in a project, and in one of its repositories when `repo_id` is
    /// given. Site admins may do everything; anyone, including anonymous visitors, may read a
    /// public project.
    pub async fn access(
        &self,
        user: Option<&User>,
        project: &Project,
        repo_id: Option<i64>,
    ) -> Result<Access, StoreError> {
        let mut access = Access::default();
        if let Some(u) = user.filter(|u| !u.disabled) {
            if u.is_admin {
                access.perms = builtin(Role::Admin);
                return Ok(access);
            }
            access = self.store.project_access(u.id, project.id, repo_id).await?;
        }
        if project.is_public {
            access.perms.insert(Perm::Read);
        }
        Ok(access)
    }

    /// The built-in role a user's access in a project amounts to.
    pub async fn project_role(
        &self,
        user: Option<&User>,
        project: &Project,
    ) -> Result<Role, StoreError> {
        Ok(self.access(user, project, None).await?.role())
    }

    /// The organization permissions a user holds: all of them for a site admin.
    pub async fn org_perms(&self, user: &User) -> Result<Perms, StoreError> {
        if user.disabled {
            return Ok(Perms::NONE);
        }
        if user.is_admin {
            return Ok(Perms::all());
        }
        self.store.org_perms(user.id).await
    }
}

/// The username and secret of an HTTP Basic `Authorization` header.
pub fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let header = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let decoded = STANDARD
        .decode(header.strip_prefix("Basic ")?.trim())
        .ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (user, secret) = decoded.split_once(':')?;
    Some((user.to_string(), secret.to_string()))
}

/// The session cookie's value, if the request has a non-empty one.
pub fn session_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, value)| *name == SESSION_COOKIE && !value.is_empty())
        .map(|(_, value)| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    async fn setup() -> (tempfile::TempDir, Auth, User) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("t.db")).unwrap();
        let hash = hash_password("correct horse battery".into()).await.unwrap();
        let user = store
            .create_user("alice".into(), "alice@example.com".into(), hash)
            .await
            .unwrap();
        (dir, Auth { store }, user)
    }

    fn headers(pairs: &[(&str, String)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    fn basic(user: &str, secret: &str) -> String {
        format!("Basic {}", STANDARD.encode(format!("{user}:{secret}")))
    }

    #[tokio::test]
    async fn login() {
        let (_d, auth, user) = setup().await;
        let (got, token) = auth
            .login("alice@example.com", "correct horse battery")
            .await
            .unwrap();
        assert_eq!(got.id, user.id);
        assert!(!token.is_empty());
        assert!(matches!(
            auth.login("alice", "wrong").await,
            Err(AuthError::Invalid)
        ));
        assert!(matches!(
            auth.login("nobody", "whatever").await,
            Err(AuthError::Invalid)
        ));
    }

    #[tokio::test]
    async fn authenticate() {
        let (_d, auth, user) = setup().await;
        let session = auth.start_session(user.id).await.unwrap();
        let (api_token, hash) = new_token(TOKEN_PREFIX);
        auth.store
            .create_api_token(user.id, "ci".into(), hash)
            .await
            .unwrap();

        let cases: Vec<(&str, HeaderMap, Option<bool>)> = vec![
            ("no credentials is anonymous", headers(&[]), Some(false)),
            (
                "session cookie",
                headers(&[("cookie", format!("a=b; {SESSION_COOKIE}={session}"))]),
                Some(true),
            ),
            (
                "forged cookie",
                headers(&[("cookie", format!("{SESSION_COOKIE}=forged"))]),
                None,
            ),
            (
                "bearer token",
                headers(&[("authorization", format!("Bearer {api_token}"))]),
                Some(true),
            ),
            (
                "forged bearer",
                headers(&[("authorization", "Bearer bwt_forged".into())]),
                None,
            ),
            (
                "basic with token",
                headers(&[("authorization", basic("alice", &api_token))]),
                Some(true),
            ),
            (
                "token for another username",
                headers(&[("authorization", basic("mallory", &api_token))]),
                None,
            ),
            (
                "basic with password",
                headers(&[("authorization", basic("alice", "correct horse battery"))]),
                Some(true),
            ),
            (
                "basic wrong password",
                headers(&[("authorization", basic("alice", "nope"))]),
                None,
            ),
            (
                "unknown scheme",
                headers(&[("authorization", "Weird x".into())]),
                None,
            ),
        ];
        for (name, h, want) in cases {
            let got = auth.authenticate(&h).await;
            match want {
                None => assert!(matches!(got, Err(AuthError::Invalid)), "{name}: {got:?}"),
                Some(signed_in) => {
                    let u = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                    assert_eq!(u.is_some(), signed_in, "{name}");
                    if let Some(u) = u {
                        assert_eq!(u.id, user.id, "{name}");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn project_role() {
        let (_d, auth, owner) = setup().await; // first user: site admin
        let other = auth
            .store
            .create_user("bob".into(), "bob@example.com".into(), "x".into())
            .await
            .unwrap();
        let s = &auth.store;
        let private = s
            .create_project("priv".into(), "P".into(), "".into(), false, owner.id)
            .await
            .unwrap();
        let public = s
            .create_project("pub".into(), "P".into(), "".into(), true, owner.id)
            .await
            .unwrap();

        assert_eq!(
            auth.project_role(Some(&owner), &private).await.unwrap(),
            Role::Admin
        );
        assert_eq!(
            auth.project_role(Some(&other), &private).await.unwrap(),
            Role::None
        );
        assert_eq!(
            auth.project_role(Some(&other), &public).await.unwrap(),
            Role::Reader
        );
        assert_eq!(
            auth.project_role(None, &public).await.unwrap(),
            Role::Reader
        );
        assert_eq!(auth.project_role(None, &private).await.unwrap(), Role::None);
    }
}

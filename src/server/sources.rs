//! SSH keys, importing repositories, pull mirrors and push mirrors.
//!
//! A pull mirror is a read-only copy of a repository elsewhere, refreshed on an interval and on
//! demand. Push mirrors receive every change to a repository: after pushes and merges, and on
//! their interval. Each remote syncs one run at a time; a change during a run queues one more.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use serde::Deserialize;

use super::api::{ApiResult, char_len, load_repo, require_user};
use super::{ApiError, AppState, CurrentUser, JsonBody};
use crate::access::Perm;
use crate::gitrepo::{Credentials, check_url};
use crate::store::{Direction, Remote, Repo, SshKey, StoreError, now_millis};

// ---------------------------------------------------------------------------------------------
// SSH keys

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct KeyInput {
    #[serde(default)]
    name: String,
    public_key: String,
}

/// Parses an OpenSSH public key line, returning the stored form ("alg base64") and its
/// fingerprint. Weak keys are refused.
pub fn parse_public_key(line: &str) -> Result<(String, String, String), String> {
    use russh::keys::ssh_key::{Algorithm, HashAlg, PublicKey};
    let key = PublicKey::from_openssh(line.trim()).map_err(|_| {
        "that is not an OpenSSH public key (it starts with ssh-ed25519, ecdsa-… or ssh-rsa)"
            .to_string()
    })?;
    match key.algorithm() {
        Algorithm::Ed25519
        | Algorithm::Ecdsa { .. }
        | Algorithm::SkEd25519
        | Algorithm::SkEcdsaSha2NistP256 => {}
        Algorithm::Rsa { .. } => {
            let bits = key
                .key_data()
                .rsa()
                .map(|k| k.n().as_positive_bytes().map_or(0, |b| b.len() * 8))
                .unwrap_or(0);
            if bits < 2048 {
                return Err("RSA keys must have at least 2048 bits".into());
            }
        }
        other => return Err(format!("{} keys are not supported", other.as_str())),
    }
    let comment = key.comment().to_string();
    let mut bare = key.clone();
    bare.set_comment("");
    let stored = bare
        .to_openssh()
        .map_err(|e| e.to_string())?
        .trim()
        .to_string();
    Ok((
        stored,
        key.fingerprint(HashAlg::Sha256).to_string(),
        comment,
    ))
}

pub async fn list_keys(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<SshKey>>> {
    let user = require_user(&user)?;
    Ok(Json(state.store.ssh_keys(user.id).await?))
}

pub async fn add_key(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<KeyInput>,
) -> ApiResult<(StatusCode, Json<SshKey>)> {
    let user = require_user(&user)?;
    let (stored, fingerprint, comment) =
        parse_public_key(&input.public_key).map_err(ApiError::bad_request)?;
    let mut name = input.name.trim().to_string();
    if name.is_empty() {
        name = if comment.is_empty() {
            "key".into()
        } else {
            comment
        };
    }
    if char_len(&name) > 100 {
        return Err(ApiError::bad_request("name is too long"));
    }
    let key = state
        .store
        .add_ssh_key(user.id, name, stored, fingerprint)
        .await
        .map_err(|e| match e {
            StoreError::Conflict => {
                ApiError::new(StatusCode::CONFLICT, "that key is already in use")
            }
            other => other.into(),
        })?;
    super::review::sync_signing(&state).await;
    Ok((StatusCode::CREATED, Json(key)))
}

pub async fn delete_key(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let user = require_user(&user)?;
    state.store.delete_ssh_key(user.id, id).await?;
    super::review::sync_signing(&state).await;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Remotes

/// Where a repository comes from or goes to, as people submit it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RemoteInput {
    pub url: String,
    #[serde(default)]
    pub username: String,
    /// A password or access token.
    #[serde(default)]
    pub password: String,
    /// Keep syncing (pull mirror for an import; always true for push mirrors).
    #[serde(default)]
    pub mirror: bool,
    #[serde(default)]
    pub interval_minutes: Option<i64>,
}

impl RemoteInput {
    pub fn credentials(&self) -> Option<Credentials> {
        (!self.username.is_empty() || !self.password.is_empty()).then(|| Credentials {
            username: if self.username.is_empty() {
                "git".into()
            } else {
                self.username.clone()
            },
            password: self.password.clone(),
        })
    }

    /// Checks the URL and settings; returns the sync interval.
    pub async fn validate(&self, state: &AppState) -> ApiResult<i64> {
        check_url(self.url.trim(), state.config.remotes_allow_private)
            .await
            .map_err(ApiError::bad_request)?;
        if self.username.len() > 200 || self.password.len() > 4000 || self.username.contains(':') {
            return Err(ApiError::bad_request("invalid username or password"));
        }
        let interval = self.interval_minutes.unwrap_or(60);
        if !(5..=7 * 24 * 60).contains(&interval) {
            return Err(ApiError::bad_request(
                "the sync interval must be between 5 minutes and a week",
            ));
        }
        Ok(interval)
    }
}

fn context(remote_id: i64) -> String {
    format!("repo remote {remote_id}")
}

fn seal_credentials(
    state: &AppState,
    creds: Option<Credentials>,
) -> impl FnOnce(i64) -> Option<Vec<u8>> + Send + 'static {
    let secrets = state.secrets.clone();
    move |id| {
        creds.map(|c| {
            secrets.seal(
                format!("{}:{}", c.username, c.password).as_bytes(),
                &context(id),
            )
        })
    }
}

fn open_credentials(state: &AppState, remote: &Remote) -> anyhow::Result<Option<Credentials>> {
    let Some(sealed) = &remote.credentials else {
        return Ok(None);
    };
    let plain = String::from_utf8(state.secrets.open(sealed, &context(remote.id))?)?;
    let (username, password) = plain.split_once(':').unwrap_or((&plain, ""));
    Ok(Some(Credentials {
        username: username.into(),
        password: password.into(),
    }))
}

/// Fills a just-created repository from another server, in the background. With `mirror`, the
/// repository stays a read-only pull mirror of it.
pub async fn start_import(state: &AppState, repo: Repo, input: RemoteInput) -> ApiResult<()> {
    let interval = input.validate(state).await?;
    let creds = input.credentials();
    let url = input.url.trim().to_string();
    let remote = if input.mirror {
        Some(
            state
                .store
                .add_remote(
                    repo.id,
                    Direction::Pull,
                    url.clone(),
                    interval,
                    seal_credentials(state, creds.clone()),
                )
                .await?,
        )
    } else {
        None
    };
    let state = state.clone();
    tokio::spawn(async move {
        let result = async {
            check_url(&url, state.config.remotes_allow_private)
                .await
                .map_err(|e| anyhow::anyhow!(e))?;
            let head = state.git.remote_head(&url, creds.as_ref()).await?;
            state
                .git
                .fetch_mirror(repo.id, &url, creds.as_ref())
                .await?;
            if let Some(h) = &head {
                state.git.set_head(repo.id, h).await?;
            }
            anyhow::Ok(head)
        }
        .await;
        let (error, head) = match result {
            Ok(head) => (None, head),
            Err(e) => (Some(format!("{e:#}")), None),
        };
        if let Some(r) = &remote {
            let _ = state.store.record_sync(r.id, error.clone()).await;
        }
        if let Err(e) = state.store.finish_import(repo.id, error, head).await {
            tracing::error!(repo_id = repo.id, "record import result: {e}");
        }
        repo_changed(&state, repo.id);
    });
    Ok(())
}

/// Shared by every remote sync: which remotes are running, and whether one has a run queued.
#[derive(Clone, Default)]
pub struct Syncs(Arc<Mutex<HashMap<i64, bool>>>);

/// Starts syncing a remote, or queues another run if one is in progress.
pub fn sync_soon(state: &AppState, remote: Remote) {
    {
        let mut running = state.syncs.0.lock().unwrap();
        if let Some(again) = running.get_mut(&remote.id) {
            *again = true;
            return;
        }
        running.insert(remote.id, false);
    }
    let state = state.clone();
    tokio::spawn(async move {
        let id = remote.id;
        let mut remote = remote;
        loop {
            sync(&state, &remote).await;
            {
                let mut running = state.syncs.0.lock().unwrap();
                if running.get(&id) != Some(&true) {
                    running.remove(&id);
                    return;
                }
                running.insert(id, false);
            }
            // Read the remote again: it may have been deleted or changed meanwhile.
            match state.store.remote(remote.repo_id, id).await {
                Ok(r) => remote = r,
                Err(_) => {
                    state.syncs.0.lock().unwrap().remove(&id);
                    return;
                }
            }
        }
    });
}

async fn sync(state: &AppState, remote: &Remote) {
    let result = async {
        check_url(&remote.url, state.config.remotes_allow_private)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        let creds = open_credentials(state, remote)?;
        match remote.direction {
            Direction::Pull => {
                state
                    .git
                    .fetch_mirror(remote.repo_id, &remote.url, creds.as_ref())
                    .await?;
                // Follow the source's default branch if ours went away.
                let repo = state.store.repo(remote.repo_id).await?;
                let branches = state.git.branches(remote.repo_id).await?;
                if !branches.iter().any(|b| b.name == repo.default_branch)
                    && let Some(head) = state.git.remote_head(&remote.url, creds.as_ref()).await?
                {
                    state.git.set_head(remote.repo_id, &head).await?;
                    state.store.set_default_branch(remote.repo_id, head).await?;
                }
                repo_changed(state, remote.repo_id);
            }
            Direction::Push => {
                state
                    .git
                    .push_mirror(remote.repo_id, &remote.url, creds.as_ref())
                    .await?;
            }
        }
        anyhow::Ok(())
    }
    .await;
    let error = result.err().map(|e| format!("{e:#}"));
    if let Some(e) = &error {
        tracing::warn!(remote = remote.id, url = %remote.url, "sync failed: {e}");
    }
    if let Err(e) = state.store.record_sync(remote.id, error).await {
        tracing::error!(remote = remote.id, "record sync: {e}");
    }
}

/// Called after a repository's branches or tags change: updates its push mirrors.
pub fn repo_changed(state: &AppState, repo_id: i64) {
    let state = state.clone();
    tokio::spawn(async move {
        match state.store.remotes(repo_id).await {
            Ok(remotes) => {
                for r in remotes
                    .into_iter()
                    .filter(|r| r.direction == Direction::Push)
                {
                    sync_soon(&state, r);
                }
            }
            Err(e) => tracing::error!(repo_id, "list remotes: {e}"),
        }
    });
}

/// Every minute, syncs remotes whose interval has passed.
pub async fn maintenance(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        match state.store.remotes_due(now_millis()).await {
            Ok(due) => {
                for r in due {
                    sync_soon(&state, r);
                }
            }
            Err(e) => tracing::warn!("list remotes to sync: {e}"),
        }
    }
}

type RepoPath = Path<(String, String)>;

pub async fn list_remotes(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): RepoPath,
) -> ApiResult<Json<Vec<Remote>>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::ReposManage).await?;
    Ok(Json(state.store.remotes(repo.id).await?))
}

/// Adds a push mirror.
pub async fn add_remote(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): RepoPath,
    JsonBody(input): JsonBody<RemoteInput>,
) -> ApiResult<(StatusCode, Json<Remote>)> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::ReposManage).await?;
    let interval = input.validate(&state).await?;
    let remote = state
        .store
        .add_remote(
            repo.id,
            Direction::Push,
            input.url.trim().to_string(),
            interval,
            seal_credentials(&state, input.credentials()),
        )
        .await?;
    sync_soon(&state, remote.clone());
    Ok((StatusCode::CREATED, Json(remote)))
}

/// Deletes a remote. Deleting a pull mirror's remote makes the repository an ordinary one.
pub async fn delete_remote(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, id)): Path<(String, String, i64)>,
) -> ApiResult<StatusCode> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::ReposManage).await?;
    state.store.delete_remote(repo.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Syncs a remote now. Writers may refresh a mirror; push mirrors need an admin.
pub async fn sync_remote(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, id)): Path<(String, String, i64)>,
) -> ApiResult<StatusCode> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::CodeWrite).await?;
    let remote = state.store.remote(repo.id, id).await?;
    if remote.direction == Direction::Push {
        load_repo(&state, &user, &project, &repo.slug, Perm::ReposManage).await?;
    }
    sync_soon(&state, remote);
    Ok(StatusCode::ACCEPTED)
}

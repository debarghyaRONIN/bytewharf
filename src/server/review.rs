//! Code review helpers: OpenPGP keys and commit signature verification, code owners, and the
//! merge queue.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use regex::Regex;
use serde::{Deserialize, Serialize};

use super::api::{ApiResult, load_repo, require_user};
use super::{ApiError, AppState, CurrentUser, JsonBody};
use crate::access::{Access, Perm};
use crate::gitrepo::{Commit, GitError, MergeMethod, MergeRequest, Signature, Verification};
use crate::store::{
    GpgKey, MergeRecord, PrState, PullRequest, QueueEntry, QueueStatus, QueueTest, Repo, RunStatus,
    StoreError,
};

// ---------------------------------------------------------------------------------------------
// Signing keys

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GpgKeyInput {
    armored_key: String,
}

pub async fn list_gpg_keys(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<GpgKey>>> {
    let user = require_user(&user)?;
    Ok(Json(state.store.gpg_keys(user.id).await?))
}

pub async fn add_gpg_key(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<GpgKeyInput>,
) -> ApiResult<(StatusCode, Json<GpgKey>)> {
    let user = require_user(&user)?.clone();
    let armored = input.armored_key.trim().to_string();
    if !armored.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----") || armored.len() > 100_000 {
        return Err(ApiError::bad_request(
            "paste an armored OpenPGP public key (gpg --armor --export <key id>)",
        ));
    }
    let info = state
        .git
        .inspect_gpg_key(&armored)
        .await
        .map_err(|_| ApiError::bad_request("that is not a readable OpenPGP public key"))?;
    if !info
        .emails
        .iter()
        .any(|e| e.eq_ignore_ascii_case(&user.email))
    {
        return Err(ApiError::bad_request(format!(
            "the key has no user ID with your e-mail address ({})",
            user.email
        )));
    }
    let key = state
        .store
        .add_gpg_key(user.id, info.fingerprint, info.emails, armored.clone())
        .await
        .map_err(|e| match e {
            StoreError::Conflict => {
                ApiError::new(StatusCode::CONFLICT, "that key is already in use")
            }
            other => other.into(),
        })?;
    state.git.import_gpg_key(&armored).await?;
    sync_signing(&state).await;
    Ok((StatusCode::CREATED, Json(key)))
}

pub async fn delete_gpg_key(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let user = require_user(&user)?;
    let fingerprint = state.store.delete_gpg_key(user.id, id).await?;
    sync_signing(&state).await;
    if let Err(e) = state.git.delete_gpg_key(&fingerprint).await {
        tracing::warn!("remove key {fingerprint} from the keyring: {e}");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Rewrites the key lists git checks signatures against (see `gitrepo::signing`). Called after
/// any signing key changes.
pub async fn sync_signing(state: &AppState) {
    let result = async {
        let keys = state.store.signing_keys().await?;
        state.git.write_allowed_signers(&keys.ssh).await?;
        state.git.write_gpg_emails(&keys.gpg).await?;
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = result {
        tracing::error!("update the signing key lists: {e:#}");
    }
}

/// At start-up: creates the signing files and makes sure the keyring has every stored key.
pub async fn init_signing(state: &AppState) {
    if let Err(e) = state.git.install_signing() {
        tracing::error!("create the signing key files: {e}");
        return;
    }
    match state.store.all_gpg_armored().await {
        Ok(keys) => {
            for k in keys {
                if let Err(e) = state.git.import_gpg_key(&k).await {
                    tracing::warn!("import a stored OpenPGP key: {e}");
                }
            }
        }
        Err(e) => tracing::error!("list OpenPGP keys: {e}"),
    }
    sync_signing(state).await;
}

/// Works out `verification` for each signed commit.
pub async fn verify_commits(state: &AppState, commits: &mut [Commit]) {
    let mut owners: HashMap<String, Option<(String, String)>> = HashMap::new();
    for c in commits.iter_mut() {
        let sig = &c.raw_signature;
        if !sig.is_signed() {
            continue;
        }
        let committer = sig.committer_email.to_lowercase();
        // The registered owner of the signing key: (username, e-mail).
        let lookup_key = if sig.is_ssh() {
            format!("ssh:{}", sig.signer.to_lowercase())
        } else {
            format!("gpg:{}", sig.gpg_fingerprint().to_uppercase())
        };
        if !owners.contains_key(&lookup_key) {
            let found = if sig.is_ssh() {
                if sig.status == "G" && !sig.signer.is_empty() {
                    state.store.user_by_email(sig.signer.clone()).await.ok()
                } else {
                    None
                }
            } else {
                state
                    .store
                    .gpg_key_owner(sig.gpg_fingerprint().to_string())
                    .await
                    .ok()
            };
            owners.insert(
                lookup_key.clone(),
                found.map(|u| (u.username, u.email.to_lowercase())),
            );
        }
        let owner = owners[&lookup_key].clone();
        let good = match sig.status.as_str() {
            "G" => true,
            "U" => !sig.is_ssh(),
            _ => false,
        };
        let reason = if !good {
            Some(match sig.status.as_str() {
                "B" => "the signature is bad",
                "X" | "Y" => "the signature or key has expired",
                "R" => "the key has been revoked",
                _ => "the signing key is not registered with any account",
            })
        } else {
            match &owner {
                None => Some("the signing key is not registered with any account"),
                Some((_, email)) if *email != committer => {
                    Some("the committer e-mail address is not the key owner's")
                }
                Some(_) => None,
            }
        };
        c.verification = Some(Verification {
            verified: reason.is_none(),
            signer: owner.map(|(name, _)| name),
            reason: reason.map(str::to_string),
        });
    }
}

// ---------------------------------------------------------------------------------------------
// Code owners

/// Where a CODEOWNERS file may be, in order.
pub const CODEOWNERS_PATHS: [&str; 3] = [".bytewharf/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"];

/// One line of a CODEOWNERS file.
#[derive(Debug)]
pub struct OwnerRule {
    regex: Regex,
    /// Usernames, without '@'.
    pub owners: Vec<String>,
}

/// Parses a CODEOWNERS file: `<pattern> @user ...` per line, `#` comments. Returns the rules and
/// problems found.
pub fn parse_codeowners(text: &str) -> (Vec<OwnerRule>, Vec<String>) {
    let mut rules = Vec::new();
    let mut errors = Vec::new();
    for (n, line) in text.lines().enumerate().take(5000) {
        let line = line.split(" #").next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut words = line.split_whitespace();
        let pattern = words.next().unwrap_or_default();
        let mut owners = Vec::new();
        for w in words {
            match w.strip_prefix('@') {
                Some(name) if !name.is_empty() && !name.contains('/') => {
                    owners.push(name.to_lowercase())
                }
                _ => errors.push(format!(
                    "line {}: {w:?} is not an owner (use @username)",
                    n + 1
                )),
            }
        }
        match pattern_regex(pattern) {
            Some(regex) => rules.push(OwnerRule { regex, owners }),
            None => errors.push(format!("line {}: invalid pattern {pattern:?}", n + 1)),
        }
    }
    (rules, errors)
}

/// gitignore-style patterns: `*` within a path segment, `**` across segments, a leading `/`
/// anchors to the root (as does a `/` inside the pattern), a trailing `/` matches a directory's
/// contents, and a pattern naming a directory also covers everything in it.
fn pattern_regex(pattern: &str) -> Option<Regex> {
    if pattern.is_empty() || pattern.contains(['\\', '[', ']', '!']) {
        return None;
    }
    let dir_only = pattern.ends_with('/');
    let trimmed = pattern.trim_end_matches('/');
    let anchored = trimmed.starts_with('/') || trimmed.trim_start_matches('/').contains('/');
    let body = trimmed.trim_start_matches('/');
    if body.is_empty() {
        return Regex::new("^.*$").ok();
    }
    let mut re = String::from("^");
    if !anchored {
        re.push_str("(?:.*/)?");
    }
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' if chars.get(i + 1) == Some(&'*') => {
                if chars.get(i + 2) == Some(&'/') {
                    re.push_str("(?:.*/)?");
                    i += 3;
                } else {
                    re.push_str(".*");
                    i += 2;
                }
                continue;
            }
            '*' => re.push_str("[^/]*"),
            '?' => re.push_str("[^/]"),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    re.push_str(if dir_only { "/.*$" } else { "(?:/.*)?$" });
    Regex::new(&re).ok()
}

/// The owners of a path: those of the last rule that matches it.
pub fn owners_of<'a>(rules: &'a [OwnerRule], path: &str) -> Option<&'a OwnerRule> {
    rules.iter().rev().find(|r| r.regex.is_match(path))
}

/// Who must review a pull request's changes, and whether they have.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeOwnership {
    /// The CODEOWNERS file used, from the target branch.
    pub file: Option<String>,
    pub groups: Vec<OwnerGroup>,
    pub errors: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnerGroup {
    pub owners: Vec<String>,
    pub paths: Vec<String>,
    /// The owner whose approval covers this group, if any.
    pub approved_by: Option<String>,
}

/// Groups a pull request's changed paths by owners, using the CODEOWNERS file on `base`.
/// `approvers` are the reviewers whose approval counts.
pub async fn code_ownership(
    state: &AppState,
    repo: &Repo,
    pr: &PullRequest,
    base: &str,
    head: &str,
    approvers: &[String],
) -> ApiResult<CodeOwnership> {
    let mut file = None;
    let mut text = String::new();
    for path in CODEOWNERS_PATHS {
        match state.git.file(repo.id, base, path).await {
            Ok(blob) if !blob.binary => {
                file = Some(path.to_string());
                text = blob.content;
                break;
            }
            Ok(_) | Err(GitError::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let (rules, mut errors) = parse_codeowners(&text);
    let paths = state.git.changed_paths(repo.id, base, head).await?;
    let mut by_rule: Vec<(usize, Vec<String>)> = Vec::new();
    for p in paths {
        let Some(rule) = owners_of(&rules, &p) else {
            continue;
        };
        if rule.owners.is_empty() {
            continue;
        }
        let idx = rules
            .iter()
            .position(|r| std::ptr::eq(r, rule))
            .expect("rule is in the list");
        match by_rule
            .iter_mut()
            .find(|(i, _)| rules[*i].owners == rules[idx].owners)
        {
            Some((_, ps)) => ps.push(p),
            None => by_rule.push((idx, vec![p])),
        }
    }
    let mut unknown: Vec<String> = Vec::new();
    let mut groups = Vec::new();
    for (idx, paths) in by_rule {
        let owners = rules[idx].owners.clone();
        for o in &owners {
            if !unknown.contains(o) && state.store.user_by_username(o.clone()).await.is_err() {
                unknown.push(o.clone());
            }
        }
        let approved_by = owners
            .iter()
            .find(|o| {
                **o != pr.author.to_lowercase()
                    && approvers.iter().any(|a| a.eq_ignore_ascii_case(o))
            })
            .cloned();
        groups.push(OwnerGroup {
            owners,
            paths,
            approved_by,
        });
    }
    for u in unknown {
        errors.push(format!("@{u} is not a user"));
    }
    Ok(CodeOwnership {
        file,
        groups,
        errors,
    })
}

/// The blocker a code-owner rule adds, if any group lacks an approval.
pub fn code_owner_blocker(ownership: &CodeOwnership) -> Option<String> {
    let missing: Vec<String> = ownership
        .groups
        .iter()
        .filter(|g| g.approved_by.is_none())
        .map(|g| {
            let owners: Vec<String> = g.owners.iter().map(|o| format!("@{o}")).collect();
            format!("{} ({})", owners.join(" or "), g.paths.join(", "))
        })
        .collect();
    (!missing.is_empty())
        .then(|| format!("needs approval from code owners: {}", missing.join("; ")))
}

// ---------------------------------------------------------------------------------------------
// Merge queue

/// Serialises merge queue processing.
#[derive(Clone, Default)]
pub struct QueueLock(Arc<tokio::sync::Mutex<()>>);

type PrPath = Path<(String, String, i64)>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnqueueInput {
    method: MergeMethod,
}

fn method_name(m: MergeMethod) -> &'static str {
    match m {
        MergeMethod::Merge => "merge",
        MergeMethod::Squash => "squash",
        MergeMethod::Rebase => "rebase",
        MergeMethod::FastForward => "fast-forward",
    }
}

fn parse_method(s: &str) -> MergeMethod {
    match s {
        "squash" => MergeMethod::Squash,
        "rebase" => MergeMethod::Rebase,
        "fast-forward" => MergeMethod::FastForward,
        _ => MergeMethod::Merge,
    }
}

pub async fn list_queue(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
) -> ApiResult<Json<Vec<QueueEntry>>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    Ok(Json(state.store.queue(repo.id).await?))
}

pub async fn enqueue(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, repo, number)): PrPath,
    JsonBody(input): JsonBody<EnqueueInput>,
) -> ApiResult<(StatusCode, Json<QueueEntry>)> {
    let who = require_user(&user)?.clone();
    let (project, repo) = load_repo(&state, &user, &project_slug, &repo, Perm::PullsMerge).await?;
    let pr = super::pulls::load_pr(&state, &repo, number).await?;
    if pr.state != PrState::Open {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "this pull request is not open",
        ));
    }
    if let Some(reason) = repo.read_only_reason() {
        return Err(ApiError::new(StatusCode::CONFLICT, reason));
    }
    let access = state
        .auth
        .access(Some(&who), &project, Some(repo.id))
        .await?;
    let blockers = super::pulls::blockers(&state, &repo, &pr, access).await?;
    if !blockers.is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("branch protection: {}", blockers.join("; ")),
        ));
    }
    state
        .store
        .enqueue(
            repo.id,
            pr.id,
            pr.target_branch.clone(),
            method_name(input.method).into(),
            who.id,
        )
        .await
        .map_err(|e| match e {
            StoreError::Conflict => {
                ApiError::new(StatusCode::CONFLICT, "this pull request is already queued")
            }
            other => other.into(),
        })?;
    super::events::emit_pr(&state, &repo, &pr, "enqueued", Some(&who)).await;
    nudge(&state, repo.id);
    let entry = state
        .store
        .queue_entry_for(pr.id)
        .await?
        .ok_or_else(|| ApiError::internal("queue entry vanished"))?;
    Ok((StatusCode::CREATED, Json(entry)))
}

pub async fn dequeue(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number)): PrPath,
) -> ApiResult<StatusCode> {
    let who = require_user(&user)?.clone();
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    let pr = super::pulls::load_pr(&state, &repo, number).await?;
    let Some(entry) = state.store.queue_entry_for(pr.id).await? else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "this pull request is not queued",
        ));
    };
    // Writers, and whoever queued it or wrote the pull request.
    if entry.enqueued_by_id != who.id && pr.author_id != who.id {
        load_repo(&state, &user, &project, &repo.slug, Perm::PullsMerge).await?;
    }
    let _guard = state.queue_lock.0.lock().await;
    state.store.remove_queue_entry(entry.id).await?;
    let _ = state
        .git
        .delete_internal_ref(repo.id, &format!("queue/{}", entry.id))
        .await;
    drop(_guard);
    if entry.status != QueueStatus::Failed {
        super::events::emit_pr(&state, &repo, &pr, "dequeued", Some(&who)).await;
    }
    nudge(&state, repo.id);
    Ok(StatusCode::NO_CONTENT)
}

/// Moves a repository's queues along, in the background.
pub fn nudge(state: &AppState, repo_id: i64) {
    let state = state.clone();
    tokio::spawn(async move { advance(&state, repo_id).await });
}

/// Every 10 seconds, moves every queue along: catches branches moved by pushes, pull requests
/// that changed, and runs that ended without telling the queue.
pub async fn maintenance(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(10));
    loop {
        tick.tick().await;
        match state.store.queued_repos().await {
            Ok(repos) => {
                for id in repos {
                    advance(&state, id).await;
                }
            }
            Err(e) => tracing::warn!("list merge queues: {e}"),
        }
    }
}

async fn advance(state: &AppState, repo_id: i64) {
    let _guard = state.queue_lock.0.lock().await;
    let Ok(repo) = state.store.repo(repo_id).await else {
        return;
    };
    // At most a few steps per call, so a misbehaving queue cannot spin.
    for _ in 0..20 {
        let entries = match state.store.queue(repo_id).await {
            Ok(e) => e,
            Err(e) => return tracing::error!(repo_id, "read merge queue: {e}"),
        };
        let mut heads: Vec<QueueEntry> = Vec::new();
        for e in entries
            .into_iter()
            .filter(|e| e.status != QueueStatus::Failed)
        {
            if !heads.iter().any(|h| h.target_branch == e.target_branch) {
                heads.push(e);
            }
        }
        let mut progressed = false;
        for entry in heads {
            match step(state, &repo, &entry).await {
                Ok(p) => progressed |= p,
                Err(e) => {
                    tracing::error!(repo_id, entry = entry.id, "merge queue: {e:?}");
                }
            }
        }
        if !progressed {
            return;
        }
    }
}

/// Moves one queue's first entry along. Returns whether something changed that may let the
/// queue move further now.
async fn step(state: &AppState, repo: &Repo, entry: &QueueEntry) -> ApiResult<bool> {
    let pr = match state.store.pull_request_by_id(entry.pr_id).await {
        Ok(pr) => pr,
        Err(StoreError::NotFound) => return remove(state, repo, entry).await.map(|_| true),
        Err(e) => return Err(e.into()),
    };
    if pr.state != PrState::Open {
        remove(state, repo, entry).await?;
        return Ok(true);
    }
    let head = state.git.branch_sha(repo.id, &pr.source_branch).await.ok();
    let base = state.git.branch_sha(repo.id, &pr.target_branch).await.ok();
    let (Some(head), Some(base)) = (head, base) else {
        fail(
            state,
            repo,
            &pr,
            entry,
            "a branch of this pull request no longer exists",
        )
        .await?;
        return Ok(true);
    };

    if entry.status == QueueStatus::Testing {
        if entry.base_sha.as_deref() != Some(&base) || entry.head_sha.as_deref() != Some(&head) {
            // The branch or the pull request moved: test again on the new tips.
            state.store.requeue(entry.id).await?;
            return Ok(true);
        }
        if let Some(run_id) = entry.run_id {
            let run = state.store.run_by_id(run_id).await?;
            match run.status {
                RunStatus::Success => {}
                RunStatus::Queued | RunStatus::Running => return Ok(false),
                other => {
                    let msg = format!("pipeline run #{} ended with {}", run.number, other.as_str());
                    fail(state, repo, &pr, entry, &msg).await?;
                    return Ok(true);
                }
            }
        }
        let merge_sha = entry.merge_sha.clone().unwrap_or_default();
        return land(state, repo, &pr, entry, &base, &head, &merge_sha).await;
    }

    // Waiting: check the pull request may still merge, then build and test its merge result.
    let blockers = super::pulls::blockers(state, repo, &pr, Access::default()).await?;
    if !blockers.is_empty() {
        let msg = format!("branch protection: {}", blockers.join("; "));
        fail(state, repo, &pr, entry, &msg).await?;
        return Ok(true);
    }
    let who = state.store.user_by_id(entry.enqueued_by_id).await?;
    let method = parse_method(&entry.method);
    let message = super::pulls::merge_message(&pr, method);
    let merge_sha = match state
        .git
        .merge_commit(
            repo.id,
            MergeRequest {
                branch: &pr.target_branch,
                base_sha: &base,
                head_sha: &head,
                method,
                message: &message,
                who: Signature {
                    name: &who.username,
                    email: &who.email,
                },
            },
        )
        .await
    {
        Ok(sha) => sha,
        Err(GitError::Failed { msg, .. }) => {
            fail(state, repo, &pr, entry, &msg).await?;
            return Ok(true);
        }
        Err(e) => return Err(e.into()),
    };
    state
        .git
        .set_internal_ref(repo.id, &format!("queue/{}", entry.id), &merge_sha)
        .await?;
    let run = super::ci::trigger(
        state,
        repo,
        &merge_sha,
        &pr.target_branch,
        super::ci::Trigger::MergeQueue(pr.number),
        Some(who.id),
    )
    .await?;
    match state
        .store
        .start_queue_test(
            entry.id,
            QueueTest {
                base_sha: base,
                head_sha: head,
                merge_sha,
                run_id: run.map(|r| r.id),
            },
        )
        .await
    {
        Ok(()) => Ok(true),
        Err(StoreError::Conflict) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Moves the target branch to the tested commit and marks the pull request merged.
async fn land(
    state: &AppState,
    repo: &Repo,
    pr: &PullRequest,
    entry: &QueueEntry,
    base: &str,
    head: &str,
    merge_sha: &str,
) -> ApiResult<bool> {
    match state
        .git
        .move_branch(repo.id, &pr.target_branch, base, merge_sha)
        .await
    {
        Ok(()) => {}
        Err(GitError::Moved) => {
            state.store.requeue(entry.id).await?;
            return Ok(true);
        }
        Err(e) => return Err(e.into()),
    }
    state
        .store
        .set_pull_request_state(
            pr.id,
            PrState::Open,
            PrState::Merged,
            entry.enqueued_by_id,
            Some(MergeRecord {
                merge_sha: merge_sha.to_string(),
                base_sha: base.to_string(),
                head_sha: head.to_string(),
            }),
        )
        .await?;
    remove(state, repo, entry).await?;
    let who = state.store.user_by_id(entry.enqueued_by_id).await.ok();
    let merged = state.store.pull_request_by_id(pr.id).await?;
    super::events::emit_pr(state, repo, &merged, "merged", who.as_ref()).await;
    super::git::branches_moved(
        state,
        repo,
        vec![(
            pr.target_branch.clone(),
            Some(base.to_string()),
            Some(merge_sha.to_string()),
        )],
        who.as_ref(),
    )
    .await;
    Ok(true)
}

async fn remove(state: &AppState, repo: &Repo, entry: &QueueEntry) -> ApiResult<()> {
    state.store.remove_queue_entry(entry.id).await?;
    let _ = state
        .git
        .delete_internal_ref(repo.id, &format!("queue/{}", entry.id))
        .await;
    Ok(())
}

/// Takes an entry out of line, keeping it (as failed) with the reason.
async fn fail(
    state: &AppState,
    repo: &Repo,
    pr: &PullRequest,
    entry: &QueueEntry,
    reason: &str,
) -> ApiResult<()> {
    state
        .store
        .fail_queue_entry(entry.id, reason.to_string())
        .await?;
    let _ = state
        .git
        .delete_internal_ref(repo.id, &format!("queue/{}", entry.id))
        .await;
    super::events::emit_pr(state, repo, pr, "dequeued", None).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owners(file: &str, path: &str) -> Option<Vec<String>> {
        let (rules, errors) = parse_codeowners(file);
        assert!(errors.is_empty(), "{errors:?}");
        owners_of(&rules, path).map(|r| r.owners.clone())
    }

    #[test]
    fn codeowners_patterns() {
        let file = "# comment\n\
* @lead\n\
*.rs @rust\n\
/docs/ @writer\n\
src/server/ @backend @ops\n\
**/migrations/*.sql @dba # inline comment\n\
build @builder\n\
/top.txt\n";
        let o = |p| owners(file, p);
        assert_eq!(o("README.md"), Some(vec!["lead".into()]));
        assert_eq!(o("src/main.rs"), Some(vec!["rust".into()]));
        assert_eq!(o("docs/a/b.md"), Some(vec!["writer".into()]));
        assert_eq!(o("x/docs/a.md"), Some(vec!["lead".into()]), "anchored");
        assert_eq!(
            o("src/server/api.rs"),
            Some(vec!["backend".into(), "ops".into()])
        );
        assert_eq!(o("migrations/0001.sql"), Some(vec!["dba".into()]));
        assert_eq!(o("a/b/migrations/0001.sql"), Some(vec!["dba".into()]));
        assert_eq!(
            o("a/build/out.txt"),
            Some(vec!["builder".into()]),
            "directory name"
        );
        assert_eq!(o("top.txt"), Some(vec![]), "no owners");
        let (_, errors) = parse_codeowners("*.rs alice\n[a] @x\n");
        assert_eq!(errors.len(), 2, "{errors:?}");
    }
}

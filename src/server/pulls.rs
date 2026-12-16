//! Pull request API: open, discuss, review, merge, close.

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};

use super::api::{ApiResult, char_len, load_repo, require_user};
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_branch};
use crate::access::{Access, Perm};
use crate::gitrepo::{Comparison, GitError, MergeCheck, MergeMethod, MergeRequest, Signature};
use crate::protection::{self, Verdict};
use crate::store::{
    EventKind, MergeRecord, NewPullRequest, PrEvent, PrState, Project, PullRequest, Repo, Run,
    RunStatus, StoreError, User,
};

type RepoPath = Path<(String, String)>;
type PrPath = Path<(String, String, i64)>;

const MAX_TITLE: usize = 200;
const MAX_BODY: usize = 65_536;

/// The default commit message for merging a pull request.
pub(crate) fn merge_message(pr: &PullRequest, method: MergeMethod) -> String {
    match method {
        MergeMethod::Squash => format!("{} (#{})\n\n{}", pr.title, pr.number, pr.body)
            .trim_end()
            .to_string(),
        _ => format!(
            "Merge pull request #{} from {}\n\n{}",
            pr.number, pr.source_branch, pr.title
        ),
    }
}

/// What still stops a pull request merging under its target branch's rules, for someone with
/// `role` (without bypassing). Empty when nothing does, or when no rules apply.
pub(crate) async fn blockers(
    state: &AppState,
    repo: &Repo,
    pr: &PullRequest,
    role: Access,
) -> ApiResult<Vec<String>> {
    let (Some(base), Some(head)) = (
        branch_sha(state, repo, &pr.target_branch).await?,
        branch_sha(state, repo, &pr.source_branch).await?,
    ) else {
        return Ok(vec![
            "a branch of this pull request no longer exists".into(),
        ]);
    };
    let events = state.store.pr_events(pr.id).await?;
    Ok(protection_for(state, repo, pr, &events, &base, &head, role)
        .await?
        .map(|p| p.blockers)
        .unwrap_or_default())
}

pub(crate) async fn load_pr(state: &AppState, repo: &Repo, number: i64) -> ApiResult<PullRequest> {
    state
        .store
        .pull_request(repo.id, number)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "pull request not found"),
            other => other.into(),
        })
}

/// What the caller may do in the repository, for decisions finer than one permission.
async fn role_of(
    state: &AppState,
    user: &CurrentUser,
    project: &Project,
    repo: &Repo,
) -> ApiResult<Access> {
    Ok(state
        .auth
        .access(user.0.as_ref(), project, Some(repo.id))
        .await?)
}

/// The commit a branch points at, or None if the branch no longer exists.
async fn branch_sha(state: &AppState, repo: &Repo, branch: &str) -> ApiResult<Option<String>> {
    match state.git.branch_sha(repo.id, branch).await {
        Ok(sha) => Ok(Some(sha)),
        Err(GitError::NotFound) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[derive(Deserialize)]
pub struct ListQuery {
    state: Option<String>,
}

pub async fn list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): RepoPath,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Vec<PullRequest>>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    let filter = match q.state.as_deref().unwrap_or("open") {
        "open" => Some(PrState::Open),
        "closed" => Some(PrState::Closed),
        "merged" => Some(PrState::Merged),
        "all" => None,
        other => return Err(ApiError::bad_request(format!("unknown state {other:?}"))),
    };
    Ok(Json(state.store.list_pull_requests(repo.id, filter).await?))
}

#[derive(Deserialize)]
pub struct CompareQuery {
    base: String,
    head: String,
}

/// Previews what a pull request from `head` into `base` would contain.
pub async fn compare(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): RepoPath,
    Query(q): Query<CompareQuery>,
) -> ApiResult<Json<CompareView>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    let missing = |b: &str| ApiError::new(StatusCode::NOT_FOUND, format!("branch {b:?} not found"));
    let base = branch_sha(&state, &repo, &q.base)
        .await?
        .ok_or_else(|| missing(&q.base))?;
    let head = branch_sha(&state, &repo, &q.head)
        .await?
        .ok_or_else(|| missing(&q.head))?;
    let mut comparison = state.git.compare(repo.id, &base, &head).await?;
    super::review::verify_commits(&state, &mut comparison.commits).await;
    let merge_check = state.git.merge_check(repo.id, &base, &head).await?;
    Ok(Json(CompareView {
        comparison,
        merge_check,
    }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompareView {
    #[serde(flatten)]
    comparison: Comparison,
    merge_check: MergeCheck,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CreateInput {
    title: String,
    #[serde(default)]
    body: String,
    source_branch: String,
    target_branch: String,
}

fn check_text(title: &str, body: &str) -> ApiResult<()> {
    if title.trim().is_empty() || char_len(title) > MAX_TITLE {
        return Err(ApiError::bad_request(format!(
            "title must be 1-{MAX_TITLE} characters"
        )));
    }
    if char_len(body) > MAX_BODY {
        return Err(ApiError::bad_request("description is too long"));
    }
    Ok(())
}

pub async fn create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): RepoPath,
    JsonBody(input): JsonBody<CreateInput>,
) -> ApiResult<(StatusCode, Json<PullRequest>)> {
    let author = require_user(&user)?.clone();
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::PullsWrite).await?;
    check_text(&input.title, &input.body)?;
    if !valid_branch(&input.source_branch) || !valid_branch(&input.target_branch) {
        return Err(ApiError::bad_request("invalid branch name"));
    }
    if input.source_branch == input.target_branch {
        return Err(ApiError::bad_request("choose two different branches"));
    }
    let missing = |b: &str| ApiError::bad_request(format!("branch {b:?} does not exist"));
    let base = branch_sha(&state, &repo, &input.target_branch)
        .await?
        .ok_or_else(|| missing(&input.target_branch))?;
    let head = branch_sha(&state, &repo, &input.source_branch)
        .await?
        .ok_or_else(|| missing(&input.source_branch))?;
    if state.git.is_ancestor(repo.id, &head, &base).await? {
        return Err(ApiError::bad_request(format!(
            "{} has no changes that are not already in {}",
            input.source_branch, input.target_branch
        )));
    }

    let pr = state
        .store
        .create_pull_request(NewPullRequest {
            repo_id: repo.id,
            title: input.title.trim().to_string(),
            body: input.body,
            source_branch: input.source_branch,
            target_branch: input.target_branch,
            author_id: author.id,
        })
        .await
        .map_err(|e| match e {
            StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "an open pull request already exists for these branches",
            ),
            other => other.into(),
        })?;
    // Run the pipeline for the pull request's head, unless a push already started one for it.
    if let Err(e) = super::ci::trigger(
        &state,
        &repo,
        &head,
        &pr.source_branch,
        super::ci::Trigger::PullRequest(pr.number),
        Some(author.id),
    )
    .await
    {
        tracing::error!(
            repo_id = repo.id,
            pr = pr.number,
            "could not start pipeline: {e:?}"
        );
    }
    super::events::emit_pr(&state, &repo, &pr, "opened", Some(&author)).await;
    Ok((StatusCode::CREATED, Json(pr)))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Permissions {
    can_comment: bool,
    can_review: bool,
    can_merge: bool,
    can_close: bool,
    can_edit: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrView {
    #[serde(flatten)]
    pr: PullRequest,
    /// Where the branches point now; None once a branch is deleted.
    source_sha: Option<String>,
    target_sha: Option<String>,
    /// Only for open pull requests whose branches both exist.
    merge_check: Option<MergeCheck>,
    /// Reviewers whose latest review approves / requests changes.
    approved_by: Vec<String>,
    changes_requested_by: Vec<String>,
    /// The latest pipeline run for the source branch's current commit.
    check: Option<Run>,
    /// Branch protection on the target branch, for open pull requests.
    protection: Option<Protection>,
    /// Who owns the changed files (from the target branch's CODEOWNERS), for open ones.
    code_owners: Option<super::review::CodeOwnership>,
    /// Its place in the merge queue, or why it left it.
    queue: Option<crate::store::QueueEntry>,
    permissions: Permissions,
}

/// What the target branch's protection asks of a pull request, and what is still missing.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Protection {
    /// Patterns of the rules that apply.
    rules: Vec<String>,
    required_approvals: u32,
    /// Approvals that count towards the requirement.
    approvals: u32,
    require_pipeline: bool,
    require_code_owner_review: bool,
    require_signed_commits: bool,
    /// Merges go through the merge queue.
    require_merge_queue: bool,
    /// Why the pull request cannot merge yet; empty when it can.
    blockers: Vec<String>,
    /// The caller may merge despite the blockers.
    can_bypass: bool,
}

/// Each reviewer's latest verdict, with the commit it was made on.
fn latest_verdicts(events: &[PrEvent]) -> Vec<(String, bool, Option<String>)> {
    let mut latest: HashMap<&str, (bool, Option<String>)> = HashMap::new();
    for e in events {
        if e.kind == "approve" || e.kind == "request_changes" {
            latest.insert(&e.author, (e.kind == "approve", e.commit_sha.clone()));
        }
    }
    let mut out: Vec<_> = latest
        .into_iter()
        .map(|(a, (ok, sha))| (a.to_string(), ok, sha))
        .collect();
    out.sort();
    out
}

/// Reviewers whose approval counts: their latest verdict approves (of `head`, if stale
/// approvals are dismissed).
fn approvers(events: &[PrEvent], head: &str, dismiss_stale: bool) -> Vec<String> {
    latest_verdicts(events)
        .into_iter()
        .filter(|(_, ok, sha)| *ok && (!dismiss_stale || sha.as_deref() == Some(head)))
        .map(|(a, _, _)| a)
        .collect()
}

async fn protection_for(
    state: &AppState,
    repo: &Repo,
    pr: &PullRequest,
    events: &[PrEvent],
    base: &str,
    head: &str,
    role: Access,
) -> ApiResult<Option<Protection>> {
    let rules = state.store.branch_rules(repo.id).await?;
    let Some(rules) = protection::effective(&rules, &pr.target_branch) else {
        return Ok(None);
    };
    let latest = latest_verdicts(events);
    let verdicts: Vec<Verdict> = latest
        .iter()
        .map(|(reviewer, approved, sha)| Verdict {
            reviewer,
            approved: *approved,
            commit: sha.as_deref(),
        })
        .collect();
    let pipeline_passed = if rules.require_pipeline {
        state
            .store
            .runs_for_commit(repo.id, head.to_string())
            .await?
            .first()
            .map(|r| r.status == RunStatus::Success)
    } else {
        None
    };
    let (approvals, mut blockers) =
        protection::merge_blockers(&rules, &verdicts, head, pipeline_passed);
    if rules.require_code_owner_review {
        let ok = approvers(events, head, rules.dismiss_stale_approvals);
        let ownership = super::review::code_ownership(state, repo, pr, base, head, &ok).await?;
        blockers.extend(super::review::code_owner_blocker(&ownership));
    }
    Ok(Some(Protection {
        can_bypass: role.has(Perm::ReposManage) && rules.admins_bypass,
        rules: rules.patterns,
        required_approvals: rules.required_approvals,
        approvals,
        require_pipeline: rules.require_pipeline,
        require_code_owner_review: rules.require_code_owner_review,
        require_signed_commits: rules.require_signed_commits,
        require_merge_queue: rules.require_merge_queue,
        blockers,
    }))
}

fn permissions(user: Option<&User>, access: Access, pr: &PullRequest) -> Permissions {
    let signed_in = user.is_some();
    let is_author = user.is_some_and(|u| u.id == pr.author_id);
    let writer = access.has(Perm::PullsWrite);
    let open = pr.state == PrState::Open;
    Permissions {
        can_comment: signed_in,
        can_review: writer && open && !is_author,
        can_merge: access.has(Perm::PullsMerge) && open,
        can_close: (writer || is_author) && pr.state != PrState::Merged,
        can_edit: writer || is_author,
    }
}

/// Each reviewer's latest verdict.
fn verdicts(events: &[PrEvent]) -> (Vec<String>, Vec<String>) {
    let mut latest: HashMap<&str, &str> = HashMap::new();
    for e in events {
        if e.kind == "approve" || e.kind == "request_changes" {
            latest.insert(&e.author, &e.kind);
        }
    }
    let mut approved: Vec<String> = latest
        .iter()
        .filter(|(_, k)| **k == "approve")
        .map(|(a, _)| a.to_string())
        .collect();
    let mut changes: Vec<String> = latest
        .iter()
        .filter(|(_, k)| **k == "request_changes")
        .map(|(a, _)| a.to_string())
        .collect();
    approved.sort();
    changes.sort();
    (approved, changes)
}

pub async fn get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number)): PrPath,
) -> ApiResult<Json<PrView>> {
    let (project, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    let pr = load_pr(&state, &repo, number).await?;
    let role = role_of(&state, &user, &project, &repo).await?;
    let source_sha = branch_sha(&state, &repo, &pr.source_branch).await?;
    let target_sha = branch_sha(&state, &repo, &pr.target_branch).await?;
    let merge_check = match (&pr.state, &source_sha, &target_sha) {
        (PrState::Open, Some(head), Some(base)) => {
            Some(state.git.merge_check(repo.id, base, head).await?)
        }
        _ => None,
    };
    let events = state.store.pr_events(pr.id).await?;
    let (approved_by, changes_requested_by) = verdicts(&events);
    let protection = match (&pr.state, &target_sha, &source_sha) {
        (PrState::Open, Some(base), Some(head)) => {
            protection_for(&state, &repo, &pr, &events, base, head, role).await?
        }
        _ => None,
    };
    let code_owners = match (&pr.state, &target_sha, &source_sha) {
        (PrState::Open, Some(base), Some(head)) => {
            let rules = state.store.branch_rules(repo.id).await?;
            let dismiss = protection::effective(&rules, &pr.target_branch)
                .is_some_and(|e| e.dismiss_stale_approvals);
            let ok = approvers(&events, head, dismiss);
            Some(super::review::code_ownership(&state, &repo, &pr, base, head, &ok).await?)
        }
        _ => None,
    };
    let queue = state.store.queue_entry_for(pr.id).await?;
    let permissions = permissions(user.0.as_ref(), role, &pr);
    let check_sha = pr.merged_head.clone().or_else(|| source_sha.clone());
    let check = match check_sha {
        Some(sha) => state
            .store
            .runs_for_commit(repo.id, sha)
            .await?
            .into_iter()
            .next(),
        None => None,
    };
    Ok(Json(PrView {
        pr,
        source_sha,
        target_sha,
        merge_check,
        approved_by,
        changes_requested_by,
        check,
        protection,
        code_owners,
        queue,
        permissions,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditInput {
    title: String,
    #[serde(default)]
    body: String,
}

pub async fn edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number)): PrPath,
    JsonBody(input): JsonBody<EditInput>,
) -> ApiResult<StatusCode> {
    require_user(&user)?;
    let (project, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    let pr = load_pr(&state, &repo, number).await?;
    let role = role_of(&state, &user, &project, &repo).await?;
    if !permissions(user.0.as_ref(), role, &pr).can_edit {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only the author or a writer can edit this",
        ));
    }
    check_text(&input.title, &input.body)?;
    state
        .store
        .update_pull_request_text(pr.id, input.title.trim().to_string(), input.body)
        .await?;
    let edited = load_pr(&state, &repo, number).await?;
    super::events::emit_pr(&state, &repo, &edited, "edited", user.0.as_ref()).await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn events(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number)): PrPath,
) -> ApiResult<Json<Vec<PrEvent>>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    let pr = load_pr(&state, &repo, number).await?;
    Ok(Json(state.store.pr_events(pr.id).await?))
}

/// The pull request's commits and changes: live for open ones, as merged for merged ones.
pub async fn diff(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number)): PrPath,
) -> ApiResult<Json<Comparison>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    let pr = load_pr(&state, &repo, number).await?;
    let (base, head) = match (&pr.merged_base, &pr.merged_head) {
        (Some(base), Some(head)) => (base.clone(), head.clone()),
        _ => {
            let gone = || {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "a branch of this pull request no longer exists",
                )
            };
            let base = branch_sha(&state, &repo, &pr.target_branch)
                .await?
                .ok_or_else(gone)?;
            let head = branch_sha(&state, &repo, &pr.source_branch)
                .await?
                .ok_or_else(gone)?;
            (base, head)
        }
    };
    let mut comparison = state.git.compare(repo.id, &base, &head).await?;
    super::review::verify_commits(&state, &mut comparison.commits).await;
    Ok(Json(comparison))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommentInput {
    body: String,
}

pub async fn comment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number)): PrPath,
    JsonBody(input): JsonBody<CommentInput>,
) -> ApiResult<(StatusCode, Json<PrEvent>)> {
    let author = require_user(&user)?.clone();
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    let pr = load_pr(&state, &repo, number).await?;
    let body = input.body.trim().to_string();
    if body.is_empty() || char_len(&body) > MAX_BODY {
        return Err(ApiError::bad_request(
            "comment must not be empty or too long",
        ));
    }
    let event = state
        .store
        .add_pr_event(pr.id, author.id, EventKind::Comment, body, None)
        .await?;
    emit_pr_activity(
        &state,
        &repo,
        &pr,
        "pull_request_comment",
        "created",
        &author,
        &event,
    )
    .await;
    Ok((StatusCode::CREATED, Json(event)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewInput {
    /// "approve" or "request_changes".
    verdict: String,
    #[serde(default)]
    body: String,
}

pub async fn review(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number)): PrPath,
    JsonBody(input): JsonBody<ReviewInput>,
) -> ApiResult<(StatusCode, Json<PrEvent>)> {
    let reviewer = require_user(&user)?.clone();
    let (project, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    let pr = load_pr(&state, &repo, number).await?;
    let role = role_of(&state, &user, &project, &repo).await?;
    if !permissions(user.0.as_ref(), role, &pr).can_review {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only writers other than the author can review an open pull request",
        ));
    }
    let kind = match input.verdict.as_str() {
        "approve" => EventKind::Approve,
        "request_changes" => EventKind::RequestChanges,
        _ => {
            return Err(ApiError::bad_request(
                "verdict must be approve or request_changes",
            ));
        }
    };
    if char_len(&input.body) > MAX_BODY {
        return Err(ApiError::bad_request("review is too long"));
    }
    // A review applies to the commit it was made on.
    let head = branch_sha(&state, &repo, &pr.source_branch).await?;
    let event = state
        .store
        .add_pr_event(
            pr.id,
            reviewer.id,
            kind,
            input.body.trim().to_string(),
            head,
        )
        .await?;
    let action = if kind == EventKind::Approve {
        "approved"
    } else {
        "changes_requested"
    };
    emit_pr_activity(
        &state,
        &repo,
        &pr,
        "pull_request_review",
        action,
        &reviewer,
        &event,
    )
    .await;
    Ok((StatusCode::CREATED, Json(event)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MergeInput {
    method: MergeMethod,
    #[serde(default)]
    message: String,
    /// A project admin merging past unmet branch protection, where the rules allow it.
    #[serde(default)]
    bypass_rules: bool,
}

pub async fn merge(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, number)): PrPath,
    JsonBody(input): JsonBody<MergeInput>,
) -> ApiResult<Json<PullRequest>> {
    let merger = require_user(&user)?.clone();
    let (project, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    let pr = load_pr(&state, &repo, number).await?;
    let role = role_of(&state, &user, &project, &repo).await?;
    if pr.state != PrState::Open {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "this pull request is not open",
        ));
    }
    if !permissions(user.0.as_ref(), role, &pr).can_merge {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "you need the pulls.merge permission to merge",
        ));
    }
    if let Some(reason) = repo.read_only_reason() {
        return Err(ApiError::new(StatusCode::CONFLICT, reason));
    }
    let gone = || {
        ApiError::new(
            StatusCode::CONFLICT,
            "a branch of this pull request no longer exists",
        )
    };
    let base = branch_sha(&state, &repo, &pr.target_branch)
        .await?
        .ok_or_else(gone)?;
    let head = branch_sha(&state, &repo, &pr.source_branch)
        .await?
        .ok_or_else(gone)?;

    let events = state.store.pr_events(pr.id).await?;
    if let Some(p) = protection_for(&state, &repo, &pr, &events, &base, &head, role).await? {
        let bypass = input.bypass_rules && p.can_bypass;
        if !p.blockers.is_empty() && !bypass {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!("branch protection: {}", p.blockers.join("; ")),
            ));
        }
        if p.require_merge_queue && !bypass {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!("{} merges through the merge queue", pr.target_branch),
            ));
        }
    }

    let message = if input.message.trim().is_empty() {
        merge_message(&pr, input.method)
    } else {
        input.message.trim().to_string()
    };

    let merge_sha = state
        .git
        .merge(
            repo.id,
            MergeRequest {
                branch: &pr.target_branch,
                base_sha: &base,
                head_sha: &head,
                method: input.method,
                message: &message,
                who: Signature {
                    name: &merger.username,
                    email: &merger.email,
                },
            },
        )
        .await
        .map_err(|e| match e {
            GitError::Moved => ApiError::new(StatusCode::CONFLICT, e.to_string()),
            GitError::Failed { cmd, msg } if cmd == "merge" => {
                ApiError::new(StatusCode::CONFLICT, msg)
            }
            other => other.into(),
        })?;

    let (record_base, record_merge) = (base.clone(), merge_sha.clone());
    let record = MergeRecord {
        merge_sha,
        base_sha: base,
        head_sha: head,
    };
    state
        .store
        .set_pull_request_state(
            pr.id,
            PrState::Open,
            PrState::Merged,
            merger.id,
            Some(record),
        )
        .await
        .map_err(|e| match e {
            StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "this pull request changed state while merging",
            ),
            other => other.into(),
        })?;
    let merged = load_pr(&state, &repo, number).await?;
    super::events::emit_pr(&state, &repo, &merged, "merged", Some(&merger)).await;
    super::git::branches_moved(
        &state,
        &repo,
        vec![(
            merged.target_branch.clone(),
            Some(record_base),
            Some(record_merge),
        )],
        Some(&merger),
    )
    .await;
    Ok(Json(merged))
}

async fn change_state(
    state: AppState,
    user: CurrentUser,
    (project, repo, number): (String, String, i64),
    from: PrState,
    to: PrState,
) -> ApiResult<Json<PullRequest>> {
    let actor = require_user(&user)?.clone();
    let (project, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    let pr = load_pr(&state, &repo, number).await?;
    let role = role_of(&state, &user, &project, &repo).await?;
    if !permissions(user.0.as_ref(), role, &pr).can_close {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only the author or a writer can do that",
        ));
    }
    if to == PrState::Open {
        // Reopening must not create a second open pull request for the same branches.
        let open = state
            .store
            .list_pull_requests(repo.id, Some(PrState::Open))
            .await?;
        if open
            .iter()
            .any(|o| o.source_branch == pr.source_branch && o.target_branch == pr.target_branch)
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "another open pull request exists for these branches",
            ));
        }
    }
    state
        .store
        .set_pull_request_state(pr.id, from, to, actor.id, None)
        .await
        .map_err(|e| match e {
            StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                format!("this pull request is not {}", from.as_str()),
            ),
            other => other.into(),
        })?;
    let changed = load_pr(&state, &repo, number).await?;
    let action = if to == PrState::Open {
        "reopened"
    } else {
        "closed"
    };
    super::events::emit_pr(&state, &repo, &changed, action, Some(&actor)).await;
    Ok(Json(changed))
}

/// Emits a review or comment event, with the pull request and the review or comment.
async fn emit_pr_activity(
    state: &AppState,
    repo: &Repo,
    pr: &PullRequest,
    event: &'static str,
    action: &str,
    by: &User,
    activity: &PrEvent,
) {
    let label = state.store.repo_label(repo.id).await.unwrap_or_default();
    let key = if event == "pull_request_review" {
        "review"
    } else {
        "comment"
    };
    super::events::emit(
        state,
        repo,
        event,
        action,
        Some(by),
        serde_json::json!({
            "pullRequest": super::events::pull_request_json(state, &label, pr),
            key: {
                "id": activity.id,
                "body": activity.body,
                "commitSha": activity.commit_sha,
                "createdAt": activity.created_at,
            },
        }),
    );
}

pub async fn close(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(path): PrPath,
) -> ApiResult<Json<PullRequest>> {
    change_state(state, user, path, PrState::Open, PrState::Closed).await
}

pub async fn reopen(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(path): PrPath,
) -> ApiResult<Json<PullRequest>> {
    change_state(state, user, path, PrState::Closed, PrState::Open).await
}

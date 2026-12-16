//! Clone, fetch and push at /git/<project>/<repo>.git/..., and the checks HTTP and SSH share.

use axum::extract::{Extension, Path, Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

use std::collections::HashMap;

use super::{AppState, CurrentUser};
use crate::access::{Access, Perm};
use crate::gitrepo::Branch;
use crate::gitrepo::{allowed_path, is_push};
use crate::store::{Repo, StoreError, User};

/// Why a Git request was refused.
#[derive(Debug)]
pub(crate) enum Denied {
    /// Anonymous, and the repository needs a signed-in user (or may not exist).
    SignIn,
    NotFound,
    Forbidden(String),
    Internal(String),
}

impl Denied {
    pub(crate) fn message(&self) -> String {
        match self {
            Denied::SignIn => "authentication required".into(),
            Denied::NotFound => "repository not found".into(),
            Denied::Forbidden(m) => m.clone(),
            Denied::Internal(_) => "internal server error".into(),
        }
    }

    fn into_response(self) -> Response {
        match self {
            Denied::SignIn => (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, r#"Basic realm="Bytewharf""#)],
                "authentication required",
            )
                .into_response(),
            Denied::NotFound => (StatusCode::NOT_FOUND, "not found").into_response(),
            Denied::Forbidden(m) => (StatusCode::FORBIDDEN, m).into_response(),
            Denied::Internal(e) => internal(e),
        }
    }
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!("git request failed: {e}");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
}

/// Finds the repository and checks the caller may read it, or push to it if `push`. `scope` is
/// the only repository a scoped token may reach.
pub(crate) async fn authorize(
    state: &AppState,
    user: Option<&User>,
    scope: Option<i64>,
    project_slug: &str,
    repo_slug: &str,
    push: bool,
) -> Result<(Repo, Access), Denied> {
    let project = match state.store.project_by_slug(project_slug.to_string()).await {
        Ok(p) => p,
        // Anonymous callers are asked to sign in rather than told the project is missing, so
        // private project names cannot be probed.
        Err(StoreError::NotFound) if user.is_none() => return Err(Denied::SignIn),
        Err(StoreError::NotFound) => return Err(Denied::NotFound),
        Err(e) => return Err(Denied::Internal(e.to_string())),
    };
    let repo = match state
        .store
        .repo_by_slug(project.id, repo_slug.to_string())
        .await
    {
        Ok(r) => Some(r),
        Err(StoreError::NotFound) => None,
        Err(e) => return Err(Denied::Internal(e.to_string())),
    };
    let access = state
        .auth
        .access(user, &project, repo.as_ref().map(|r| r.id))
        .await
        .map_err(|e| Denied::Internal(e.to_string()))?;
    let needed = if push { Perm::CodeWrite } else { Perm::Read };
    if !access.has(needed) {
        return Err(match (user, access.has(Perm::Read)) {
            (None, _) => Denied::SignIn,
            (Some(_), false) => Denied::NotFound,
            _ => Denied::Forbidden(format!(
                "you need the {} permission to do that",
                needed.key()
            )),
        });
    }
    if let Some(u) = user
        && super::settings::project_two_factor_missing(state, u, &project)
            .await
            .map_err(|e| Denied::Internal(e.message().to_string()))?
    {
        return Err(Denied::Forbidden(
            "this project requires two-factor authentication; turn it on in your settings".into(),
        ));
    }
    let Some(repo) = repo else {
        return Err(Denied::NotFound);
    };
    if scope.is_some_and(|s| s != repo.id) {
        return Err(Denied::NotFound);
    }
    if push && let Some(reason) = repo.read_only_reason() {
        return Err(Denied::Forbidden(reason));
    }
    Ok((repo, access))
}

/// What a push needs before git runs: where branches point now, and the branch rules the
/// pre-receive hook enforces for this user.
pub(crate) async fn prepare_push(
    state: &AppState,
    repo: &Repo,
    access: Access,
) -> Result<(Vec<Branch>, String), Denied> {
    let before = state
        .git
        .branches(repo.id)
        .await
        .map_err(|e| Denied::Internal(e.to_string()))?;
    let rules = state
        .store
        .branch_rules(repo.id)
        .await
        .map_err(|e| Denied::Internal(e.to_string()))?;
    Ok((
        before,
        crate::protection::push_rules(&rules, access.has(Perm::ReposManage)),
    ))
}

/// Reading needs the reader role (or a public project); pushing needs writer.
pub async fn handle(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, repo_param, rest)): Path<(String, String, String)>,
    req: Request,
) -> Response {
    let Some(repo_slug) = repo_param.strip_suffix(".git") else {
        return Denied::NotFound.into_response();
    };
    if let Some(lfs_path) = rest.strip_prefix("info/lfs/") {
        return super::lfs::handle(state, user, &project_slug, repo_slug, lfs_path, req).await;
    }
    let path_info = format!("/{rest}");
    if !allowed_path(&path_info) {
        return Denied::NotFound.into_response();
    }
    let query = req.uri().query().unwrap_or("").to_string();
    let scope = req
        .extensions()
        .get::<super::workspaces::RepoScope>()
        .map(|s| s.0);
    let user = user.0;
    let push = is_push(&path_info, &query);

    let (repo, role) =
        match authorize(&state, user.as_ref(), scope, &project_slug, repo_slug, push).await {
            Ok(x) => x,
            Err(d) => return d.into_response(),
        };

    let remote_user = user
        .as_ref()
        .map(|u| u.username.clone())
        .unwrap_or_default();
    // For a push, note where branches pointed so the ones it moved can start pipelines.
    let pushing = push && path_info == "/git-receive-pack";
    let (before, branch_rules) = if pushing {
        match prepare_push(&state, &repo, role).await {
            Ok((b, r)) => (Some(b), r),
            Err(d) => return d.into_response(),
        }
    } else {
        (None, String::new())
    };

    match state
        .git
        .serve_http(repo.id, &path_info, &remote_user, &branch_rules, req)
        .await
    {
        Ok((res, done)) => {
            if let Some(before) = before {
                let pusher = user.clone();
                tokio::spawn(async move {
                    let _ = done.await;
                    after_push(state, repo, before, pusher).await;
                });
            }
            res
        }
        Err(e) => internal(e),
    }
}

/// After a push: works out which branches it created, moved or deleted.
pub(crate) async fn after_push(
    state: AppState,
    repo: Repo,
    before: Vec<Branch>,
    pusher: Option<User>,
) {
    let after = match state.git.branches(repo.id).await {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(repo_id = repo.id, "list branches after push: {e}");
            return;
        }
    };
    let old: HashMap<&str, &str> = before
        .iter()
        .map(|b| (b.name.as_str(), b.commit.as_str()))
        .collect();
    let mut changes: Vec<(String, Option<String>, Option<String>)> = after
        .iter()
        .filter(|b| old.get(b.name.as_str()) != Some(&b.commit.as_str()))
        .map(|b| {
            (
                b.name.clone(),
                old.get(b.name.as_str()).map(|s| s.to_string()),
                Some(b.commit.clone()),
            )
        })
        .collect();
    for b in &before {
        if !after.iter().any(|a| a.name == b.name) {
            changes.push((b.name.clone(), Some(b.commit.clone()), None));
        }
    }
    branches_moved(&state, &repo, changes, pusher.as_ref()).await;
}

/// Everything that follows branches changing, by push or merge: `push` events, push mirrors,
/// pipelines, and the merge queue. Each change is (branch, old commit, new commit), `None` for a
/// branch that did not exist before or no longer does.
pub(crate) async fn branches_moved(
    state: &AppState,
    repo: &Repo,
    changes: Vec<(String, Option<String>, Option<String>)>,
    by: Option<&User>,
) {
    if changes.is_empty() {
        return;
    }
    super::sources::repo_changed(state, repo.id);
    const ZERO: &str = "0000000000000000000000000000000000000000";
    for (branch, old, new) in &changes {
        let action = match (old, new) {
            (None, _) => "created",
            (_, None) => "deleted",
            _ => "updated",
        };
        super::events::emit(
            state,
            repo,
            "push",
            action,
            by,
            serde_json::json!({
                "ref": format!("refs/heads/{branch}"),
                "branch": branch,
                "before": old.as_deref().unwrap_or(ZERO),
                "after": new.as_deref().unwrap_or(ZERO),
            }),
        );
    }
    let moved: Vec<(String, String)> = changes
        .into_iter()
        .filter_map(|(b, _, new)| new.map(|n| (b, n)))
        .collect();
    if !moved.is_empty() {
        if let Ok(open) = state
            .store
            .list_pull_requests(repo.id, Some(crate::store::PrState::Open))
            .await
        {
            for pr in open
                .iter()
                .filter(|pr| moved.iter().any(|(b, _)| *b == pr.source_branch))
            {
                super::events::emit_pr(state, repo, pr, "synchronize", by).await;
            }
        }
        super::ci::on_push(state, repo, moved, by.map(|u| u.id)).await;
    }
    super::review::nudge(state, repo.id);
}

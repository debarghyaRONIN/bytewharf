//! Clone, fetch and push at /git/<project>/<repo>.git/..., and the checks HTTP and SSH share.

use axum::extract::{Extension, Path, Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

use std::collections::HashMap;

use super::{AppState, CurrentUser};
use crate::gitrepo::Branch;
use crate::gitrepo::{allowed_path, is_push};
use crate::store::{Repo, Role, StoreError, User};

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
) -> Result<(Repo, Role), Denied> {
    let project = match state.store.project_by_slug(project_slug.to_string()).await {
        Ok(p) => p,
        // Anonymous callers are asked to sign in rather than told the project is missing, so
        // private project names cannot be probed.
        Err(StoreError::NotFound) if user.is_none() => return Err(Denied::SignIn),
        Err(StoreError::NotFound) => return Err(Denied::NotFound),
        Err(e) => return Err(Denied::Internal(e.to_string())),
    };
    let role = state
        .auth
        .project_role(user, &project)
        .await
        .map_err(|e| Denied::Internal(e.to_string()))?;
    let needed = if push { Role::Writer } else { Role::Reader };
    if role < needed {
        return Err(match (user, role) {
            (None, _) => Denied::SignIn,
            (Some(_), Role::None) => Denied::NotFound,
            _ => Denied::Forbidden(format!("you need the {} role to do that", needed.as_str())),
        });
    }
    let repo = match state
        .store
        .repo_by_slug(project.id, repo_slug.to_string())
        .await
    {
        Ok(r) => r,
        Err(StoreError::NotFound) => return Err(Denied::NotFound),
        Err(e) => return Err(Denied::Internal(e.to_string())),
    };
    if scope.is_some_and(|s| s != repo.id) {
        return Err(Denied::NotFound);
    }
    if push && let Some(reason) = repo.read_only_reason() {
        return Err(Denied::Forbidden(reason));
    }
    Ok((repo, role))
}

/// What a push needs before git runs: where branches point now, and the branch rules the
/// pre-receive hook enforces for this user.
pub(crate) async fn prepare_push(
    state: &AppState,
    repo: &Repo,
    role: Role,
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
    Ok((before, crate::protection::push_rules(&rules, role)))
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
                let pusher = user.as_ref().map(|u| u.id);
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

/// Starts pipelines for the branches a push created or moved, and updates push mirrors.
pub(crate) async fn after_push(
    state: AppState,
    repo: Repo,
    before: Vec<Branch>,
    pusher: Option<i64>,
) {
    let after = match state.git.branches(repo.id).await {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(repo_id = repo.id, "list branches after push: {e}");
            return;
        }
    };
    let old: HashMap<String, String> = before
        .iter()
        .map(|b| (b.name.clone(), b.commit.clone()))
        .collect();
    let changed: Vec<(String, String)> = after
        .iter()
        .filter(|b| old.get(&b.name) != Some(&b.commit))
        .map(|b| (b.name.clone(), b.commit.clone()))
        .collect();
    let deleted = before
        .iter()
        .any(|b| !after.iter().any(|a| a.name == b.name));
    if !changed.is_empty() || deleted {
        super::sources::repo_changed(&state, repo.id);
    }
    if !changed.is_empty() {
        super::ci::on_push(&state, &repo, changed, pusher).await;
    }
}

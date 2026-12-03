//! Clone, fetch and push at /git/<project>/<repo>.git/...

use axum::extract::{Extension, Path, Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

use super::{AppState, CurrentUser};
use crate::gitrepo::{allowed_path, is_push};
use crate::store::{Role, StoreError};

fn challenge() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, r#"Basic realm="Bytewharf""#)],
        "authentication required",
    )
        .into_response()
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "not found").into_response()
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!("git request failed: {e}");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
}

/// Reading needs the reader role (or a public project); pushing needs writer.
pub async fn handle(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, repo_param, rest)): Path<(String, String, String)>,
    req: Request,
) -> Response {
    let Some(repo_slug) = repo_param.strip_suffix(".git") else {
        return not_found();
    };
    let path_info = format!("/{rest}");
    if !allowed_path(&path_info) {
        return not_found();
    }
    let query = req.uri().query().unwrap_or("").to_string();
    let user = user.0;

    let project = match state.store.project_by_slug(project_slug).await {
        Ok(p) => p,
        // Anonymous callers are asked to sign in rather than told the project is missing, so
        // private project names cannot be probed.
        Err(StoreError::NotFound) if user.is_none() => return challenge(),
        Err(StoreError::NotFound) => return not_found(),
        Err(e) => return internal(e),
    };
    let role = match state.auth.project_role(user.as_ref(), &project).await {
        Ok(r) => r,
        Err(e) => return internal(e),
    };
    let needed = if is_push(&path_info, &query) {
        Role::Writer
    } else {
        Role::Reader
    };
    if role < needed {
        return match (&user, role) {
            (None, _) => challenge(),
            (Some(_), Role::None) => not_found(),
            _ => (
                StatusCode::FORBIDDEN,
                format!("you need the {} role to do that", needed.as_str()),
            )
                .into_response(),
        };
    }

    let repo = match state
        .store
        .repo_by_slug(project.id, repo_slug.to_string())
        .await
    {
        Ok(r) => r,
        Err(StoreError::NotFound) => return not_found(),
        Err(e) => return internal(e),
    };

    let remote_user = user
        .as_ref()
        .map(|u| u.username.clone())
        .unwrap_or_default();
    match state
        .git
        .serve_http(repo.id, &path_info, &remote_user, req)
        .await
    {
        Ok(res) => res,
        Err(e) => internal(e),
    }
}

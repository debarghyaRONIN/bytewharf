//! Branch protection rules API. Anyone who can read a repository can see its rules; project
//! admins manage them.

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;

use super::api::{ApiResult, load_repo};
use super::{ApiError, AppState, CurrentUser, JsonBody};
use crate::access::Perm;
use crate::protection;
use crate::store::{BranchRule, BranchRuleSettings, StoreError};

fn checked(s: BranchRuleSettings) -> ApiResult<BranchRuleSettings> {
    protection::validate(&s).map_err(ApiError::bad_request)?;
    Ok(s)
}

fn store_error(e: StoreError) -> ApiError {
    match e {
        StoreError::Conflict => ApiError::new(
            StatusCode::CONFLICT,
            "a rule with that pattern already exists",
        ),
        StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "rule not found"),
        other => other.into(),
    }
}

pub async fn list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
) -> ApiResult<Json<Vec<BranchRule>>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    Ok(Json(state.store.branch_rules(repo.id).await?))
}

pub async fn create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
    JsonBody(input): JsonBody<BranchRuleSettings>,
) -> ApiResult<(StatusCode, Json<BranchRule>)> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::ReposManage).await?;
    let rule = state
        .store
        .create_branch_rule(repo.id, checked(input)?)
        .await
        .map_err(store_error)?;
    Ok((StatusCode::CREATED, Json(rule)))
}

pub async fn update(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, id)): Path<(String, String, i64)>,
    JsonBody(input): JsonBody<BranchRuleSettings>,
) -> ApiResult<Json<BranchRule>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::ReposManage).await?;
    let rule = state
        .store
        .update_branch_rule(repo.id, id, checked(input)?)
        .await
        .map_err(store_error)?;
    Ok(Json(rule))
}

pub async fn delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, id)): Path<(String, String, i64)>,
) -> ApiResult<StatusCode> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::ReposManage).await?;
    state
        .store
        .delete_branch_rule(repo.id, id)
        .await
        .map_err(store_error)?;
    Ok(StatusCode::NO_CONTENT)
}

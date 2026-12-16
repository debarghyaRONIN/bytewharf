//! HTTP handlers for Phase 32: release management.

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::{ApiResult, load_project};
use super::{ApiError, AppState, CurrentUser, JsonBody};
use crate::access::Perm;
use crate::releases::{generate_release_notes, validate_semver};
use crate::store::{NewReleaseRecord, NewReleaseWindow, ReleaseCalendarWindow, ReleaseRecord};

fn default_branch() -> String {
    "main".into()
}
fn default_arr() -> Value {
    json!([])
}
fn default_envs() -> Value {
    json!(["staging", "production"])
}
fn default_true() -> bool {
    true
}
fn default_one() -> i64 {
    1
}
fn default_files() -> i64 {
    5
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateReleaseInput {
    pub version: String,
    pub title: String,
    #[serde(default)]
    pub repo_id: Option<i64>,
    #[serde(default = "default_branch")]
    pub target_branch: String,
    #[serde(default)]
    pub commit_sha: String,
    #[serde(default)]
    pub previous_version: String,
    #[serde(default)]
    pub release_notes: String,
    #[serde(default)]
    pub commit_messages: Vec<String>,
    #[serde(default = "default_arr")]
    pub artifacts: Value,
    #[serde(default = "default_envs")]
    pub environments: Value,
    #[serde(default = "default_true")]
    pub requires_approval: bool,
    #[serde(default = "default_one")]
    pub required_approvals: i64,
    #[serde(default)]
    pub change_ticket_provider: String,
    #[serde(default)]
    pub change_ticket_ref: String,
    #[serde(default)]
    pub scheduled_at: Option<i64>,
    #[serde(default = "default_files")]
    pub changed_files_count: i64,
}

pub async fn list_releases(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ReleaseRecord>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_releases(project.id).await?))
}

pub async fn create_release(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateReleaseInput>,
) -> ApiResult<(StatusCode, Json<ReleaseRecord>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    let ver =
        validate_semver(&input.version).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    if let Some(rid) = input.repo_id {
        let r = state.store.repo(rid).await?;
        if r.project_id != project.id {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "repository does not belong to this project",
            ));
        }
    }
    let notes = if input.release_notes.trim().is_empty() {
        let arts = input.artifacts.as_array().cloned().unwrap_or_default();
        generate_release_notes(&ver, &input.previous_version, &input.commit_messages, &arts)
    } else {
        input.release_notes
    };
    let rel = state
        .store
        .create_release_record(
            NewReleaseRecord {
                project_id: project.id,
                repo_id: input.repo_id,
                version: ver,
                title: input.title.trim().to_string(),
                target_branch: input.target_branch,
                commit_sha: input.commit_sha,
                previous_version: input.previous_version,
                release_notes: notes,
                artifacts: input.artifacts,
                environments: input.environments,
                requires_approval: input.requires_approval,
                required_approvals: input.required_approvals,
                change_ticket_provider: input.change_ticket_provider,
                change_ticket_ref: input.change_ticket_ref,
                scheduled_at: input.scheduled_at,
                created_by: user.0.as_ref().map(|u| u.id),
            },
            input.changed_files_count,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(rel)))
}

pub async fn get_release(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let rel = state.store.get_release(project.id, id).await?;
    let events = state.store.list_release_events(project.id, id).await?;
    Ok(Json(json!({ "release": rel, "events": events })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApproveReleaseInput {
    #[serde(default = "default_approved")]
    pub decision: String,
    #[serde(default)]
    pub comment: String,
}
fn default_approved() -> String {
    "approved".into()
}

pub async fn approve_release(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<ApproveReleaseInput>,
) -> ApiResult<Json<ReleaseRecord>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesApprove).await?;
    let dec = input.decision.trim().to_ascii_lowercase();
    if !matches!(dec.as_str(), "approved" | "rejected") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "decision must be approved or rejected",
        ));
    }
    Ok(Json(
        state
            .store
            .approve_release(
                project.id,
                id,
                user.0.as_ref().map(|u| u.id),
                dec,
                input.comment,
            )
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PromoteReleaseInput {
    pub environment: String,
    #[serde(default)]
    pub bypass_freeze: bool,
}

pub async fn promote_release(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<PromoteReleaseInput>,
) -> ApiResult<Json<ReleaseRecord>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    Ok(Json(
        state
            .store
            .promote_release_stage(
                project.id,
                id,
                input.environment.trim().to_ascii_lowercase(),
                user.0.as_ref().map(|u| u.id),
                input.bypass_freeze,
            )
            .await?,
    ))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RollbackReleaseInput {
    #[serde(default)]
    pub target_release_id: Option<i64>,
    #[serde(default)]
    pub reason: String,
}

pub async fn rollback_release(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<RollbackReleaseInput>,
) -> ApiResult<Json<ReleaseRecord>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesRun).await?;
    Ok(Json(
        state
            .store
            .rollback_release(
                project.id,
                id,
                input.target_release_id,
                user.0.as_ref().map(|u| u.id),
                input.reason,
            )
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateCalendarWindowInput {
    pub name: String,
    #[serde(default = "default_freeze")]
    pub kind: String,
    #[serde(default = "default_prod")]
    pub environment: String,
    pub starts_at: i64,
    pub ends_at: i64,
    #[serde(default)]
    pub reason: String,
}
fn default_freeze() -> String {
    "freeze".into()
}
fn default_prod() -> String {
    "production".into()
}

pub async fn list_calendar(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ReleaseCalendarWindow>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .list_release_calendar_windows(project.id)
            .await?,
    ))
}

pub async fn create_calendar_window(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateCalendarWindowInput>,
) -> ApiResult<(StatusCode, Json<ReleaseCalendarWindow>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::ProjectManage).await?;
    if input.ends_at <= input.starts_at {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "endsAt must be after startsAt",
        ));
    }
    let win = state
        .store
        .create_release_calendar_window(NewReleaseWindow {
            project_id: project.id,
            name: input.name.trim().to_string(),
            kind: input.kind,
            environment: input.environment.trim().to_ascii_lowercase(),
            starts_at: input.starts_at,
            ends_at: input.ends_at,
            reason: input.reason,
            created_by: user.0.as_ref().map(|u| u.id),
        })
        .await?;
    Ok((StatusCode::CREATED, Json(win)))
}

//! JSON API handlers.

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    ApiError, AppState, CurrentUser, JsonBody, clear_session_cookie, session_cookie_header,
    valid_branch, valid_slug,
};
use crate::auth::{
    self, MAX_PASSWORD_LEN, MIN_PASSWORD_LEN, TOKEN_PREFIX, hash_password, hash_token, new_token,
};
use crate::store::{ApiToken, Member, Project, Repo, Role, StoreError, User};

pub(super) type ApiResult<T> = Result<T, ApiError>;

pub(super) fn require_user(user: &CurrentUser) -> ApiResult<&User> {
    user.0
        .as_ref()
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "sign in required"))
}

fn with_session(state: &AppState, status: StatusCode, token: &str, user: User) -> Response {
    let cookie = session_cookie_header(token, state.config.base_url.starts_with("https://"));
    (status, [(header::SET_COOKIE, cookie)], Json(user)).into_response()
}

pub(super) fn char_len(s: &str) -> usize {
    s.chars().count()
}

// ---------------------------------------------------------------------------------------------
// Accounts and sessions

pub async fn setup_status(State(state): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let n = state.store.count_users().await?;
    Ok(Json(
        json!({ "needsFirstUser": n == 0, "signupOpen": n == 0 || state.config.open_signup }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignupInput {
    username: String,
    email: String,
    password: String,
}

pub async fn signup(
    State(state): State<AppState>,
    JsonBody(input): JsonBody<SignupInput>,
) -> ApiResult<Response> {
    if state.store.count_users().await? > 0 && !state.config.open_signup {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "sign-up is closed; ask an admin for an account",
        ));
    }
    let username = input.username.trim().to_lowercase();
    let email = input.email.trim().to_string();
    if !valid_slug(&username) {
        return Err(ApiError::bad_request(
            "username must be 1-63 lowercase letters, digits, '.', '-' or '_'",
        ));
    }
    if !valid_email(&email) {
        return Err(ApiError::bad_request("enter a valid email address"));
    }
    if char_len(&input.password) < MIN_PASSWORD_LEN {
        return Err(ApiError::bad_request(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    if input.password.len() > MAX_PASSWORD_LEN {
        return Err(ApiError::bad_request(format!(
            "password must be at most {MAX_PASSWORD_LEN} bytes"
        )));
    }

    let hash = hash_password(input.password).await?;
    let user = state
        .store
        .create_user(username, email, hash)
        .await
        .map_err(|e| match e {
            StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "that username or email is already taken",
            ),
            other => other.into(),
        })?;
    let token = state.auth.start_session(user.id).await?;
    Ok(with_session(&state, StatusCode::CREATED, &token, user))
}

fn valid_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && s.len() <= 254
        && !s.contains(|c: char| c.is_whitespace() || c == '<' || c == '>' || c == ',')
        && !domain.contains('@')
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginInput {
    login: String,
    password: String,
}

pub async fn login(
    State(state): State<AppState>,
    JsonBody(input): JsonBody<LoginInput>,
) -> ApiResult<Response> {
    match state.auth.login(input.login.trim(), &input.password).await {
        Ok((user, token)) => Ok(with_session(&state, StatusCode::OK, &token, user)),
        Err(auth::AuthError::Invalid) => Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "wrong username or password",
        )),
        Err(e) => Err(e.into()),
    }
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    if let Some(token) = auth::session_cookie(&headers) {
        state.store.delete_session(hash_token(&token)).await?;
    }
    Ok((
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, clear_session_cookie())],
    )
        .into_response())
}

pub async fn current_user(Extension(user): Extension<CurrentUser>) -> ApiResult<Json<User>> {
    Ok(Json(require_user(&user)?.clone()))
}

pub async fn list_tokens(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<ApiToken>>> {
    let user = require_user(&user)?;
    Ok(Json(state.store.list_api_tokens(user.id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenInput {
    name: String,
}

#[derive(Serialize)]
pub struct CreatedToken {
    #[serde(flatten)]
    meta: ApiToken,
    /// Shown once, here, and never stored.
    token: String,
}

pub async fn create_token(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<TokenInput>,
) -> ApiResult<(StatusCode, Json<CreatedToken>)> {
    let user = require_user(&user)?;
    let name = input.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request("token name must be 1-100 characters"));
    }
    let (token, hash) = new_token(TOKEN_PREFIX);
    let meta = state.store.create_api_token(user.id, name, hash).await?;
    Ok((StatusCode::CREATED, Json(CreatedToken { meta, token })))
}

pub async fn delete_token(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let user = require_user(&user)?;
    state
        .store
        .delete_api_token(user.id, id)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "token not found"),
            other => other.into(),
        })?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Projects

/// Loads a project and checks the caller holds at least `min` in it. A project the caller cannot
/// read is reported as not found, so private project names do not leak.
pub(super) async fn load_project(
    state: &AppState,
    user: &CurrentUser,
    slug: &str,
    min: Role,
) -> ApiResult<(Project, Role)> {
    let not_found = || ApiError::new(StatusCode::NOT_FOUND, "project not found");
    let project = state
        .store
        .project_by_slug(slug.to_string())
        .await
        .map_err(|e| match e {
            StoreError::NotFound => not_found(),
            other => other.into(),
        })?;
    let role = state.auth.project_role(user.0.as_ref(), &project).await?;
    if role == Role::None {
        return Err(not_found());
    }
    if role < min {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            format!("you need the {} role in this project", min.as_str()),
        ));
    }
    Ok((project, role))
}

pub(super) async fn load_repo(
    state: &AppState,
    user: &CurrentUser,
    project: &str,
    repo: &str,
    min: Role,
) -> ApiResult<(Project, Repo)> {
    let (project, _) = load_project(state, user, project, min).await?;
    let repo = state
        .store
        .repo_by_slug(project.id, repo.to_string())
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "repository not found"),
            other => other.into(),
        })?;
    Ok((project, repo))
}

pub async fn list_projects(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<Project>>> {
    let (id, admin) = user.0.as_ref().map_or((0, false), |u| (u.id, u.is_admin));
    Ok(Json(state.store.list_visible_projects(id, admin).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProjectInput {
    slug: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    is_public: bool,
}

pub async fn create_project(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<ProjectInput>,
) -> ApiResult<(StatusCode, Json<Project>)> {
    let user = require_user(&user)?;
    let slug = input.slug.trim().to_lowercase();
    let mut name = input.name.trim().to_string();
    if name.is_empty() {
        name = slug.clone();
    }
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request(
            "project id must be 1-63 lowercase letters, digits, '.', '-' or '_'",
        ));
    }
    // Pages of the web UI live at these paths, where a project's page would be.
    if matches!(
        slug.as_str(),
        "settings" | "workspaces" | "login" | "api" | "git" | "v2" | "assets"
    ) {
        return Err(ApiError::bad_request(format!(
            "{slug:?} is reserved; choose another project id"
        )));
    }
    if char_len(&name) > 100 || char_len(&input.description) > 1000 {
        return Err(ApiError::bad_request("name or description is too long"));
    }
    let project = state
        .store
        .create_project(slug, name, input.description, input.is_public, user.id)
        .await
        .map_err(|e| match e {
            StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "a project with that id already exists",
            ),
            other => other.into(),
        })?;
    Ok((StatusCode::CREATED, Json(project)))
}

#[derive(Serialize)]
pub struct ProjectWithRole {
    #[serde(flatten)]
    project: Project,
    role: Role,
}

pub async fn get_project(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(slug): Path<String>,
) -> ApiResult<Json<ProjectWithRole>> {
    let (project, role) = load_project(&state, &user, &slug, Role::Reader).await?;
    Ok(Json(ProjectWithRole { project, role }))
}

pub async fn list_members(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(slug): Path<String>,
) -> ApiResult<Json<Vec<Member>>> {
    let (project, _) = load_project(&state, &user, &slug, Role::Reader).await?;
    Ok(Json(state.store.list_members(project.id).await?))
}

async fn member_target(state: &AppState, username: &str) -> ApiResult<User> {
    state
        .store
        .user_by_username(username.to_string())
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "user not found"),
            other => other.into(),
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberInput {
    role: Role,
}

pub async fn set_member(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((slug, username)): Path<(String, String)>,
    JsonBody(input): JsonBody<MemberInput>,
) -> ApiResult<Json<Member>> {
    let (project, _) = load_project(&state, &user, &slug, Role::Admin).await?;
    if input.role == Role::None {
        return Err(ApiError::bad_request(
            "role must be reader, writer or admin",
        ));
    }
    let target = member_target(&state, &username).await?;
    state
        .store
        .set_member(project.id, target.id, input.role)
        .await?;
    Ok(Json(Member {
        user_id: target.id,
        username: target.username,
        role: input.role,
    }))
}

pub async fn remove_member(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((slug, username)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &slug, Role::Admin).await?;
    let target = member_target(&state, &username).await?;
    state
        .store
        .remove_member(project.id, target.id)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => {
                ApiError::new(StatusCode::NOT_FOUND, "that user is not a member")
            }
            other => other.into(),
        })?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Repositories

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoView {
    #[serde(flatten)]
    repo: Repo,
    project: String,
    clone_url: String,
    ssh_clone_url: Option<String>,
    empty: bool,
}

async fn view_repo(state: &AppState, project: &Project, repo: Repo) -> ApiResult<RepoView> {
    let empty = state.git.is_empty(repo.id).await?;
    let clone_url = format!(
        "{}/git/{}/{}.git",
        state.config.base_url, project.slug, repo.slug
    );
    Ok(RepoView {
        ssh_clone_url: state.config.ssh_clone_url(&project.slug, &repo.slug),
        repo,
        project: project.slug.clone(),
        clone_url,
        empty,
    })
}

pub async fn list_repos(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(slug): Path<String>,
) -> ApiResult<Json<Vec<RepoView>>> {
    let (project, _) = load_project(&state, &user, &slug, Role::Reader).await?;
    let mut views = Vec::new();
    for repo in state.store.list_repos(project.id).await? {
        views.push(view_repo(&state, &project, repo).await?);
    }
    Ok(Json(views))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RepoInput {
    slug: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    default_branch: String,
    /// Fill the repository from another server instead of starting empty.
    #[serde(default)]
    import: Option<super::sources::RemoteInput>,
}

pub async fn create_repo(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(slug): Path<String>,
    JsonBody(input): JsonBody<RepoInput>,
) -> ApiResult<(StatusCode, Json<RepoView>)> {
    let (project, _) = load_project(&state, &user, &slug, Role::Admin).await?;
    let repo_slug = input.slug.trim().to_lowercase();
    let branch = if input.default_branch.is_empty() {
        "main".to_string()
    } else {
        input.default_branch
    };
    if !valid_slug(&repo_slug) {
        return Err(ApiError::bad_request(
            "repository name must be 1-63 lowercase letters, digits, '.', '-' or '_'",
        ));
    }
    if !valid_branch(&branch) {
        return Err(ApiError::bad_request("invalid default branch name"));
    }
    if char_len(&input.description) > 1000 {
        return Err(ApiError::bad_request("description is too long"));
    }
    if let Some(import) = &input.import {
        import.validate(&state).await?;
    }

    let repo = state
        .store
        .create_repo_with(
            project.id,
            repo_slug,
            input.description,
            branch,
            input.import.is_some(),
        )
        .await
        .map_err(|e| match e {
            StoreError::Conflict => ApiError::new(
                StatusCode::CONFLICT,
                "a repository with that name already exists in this project",
            ),
            other => other.into(),
        })?;
    if let Err(e) = state.git.create(repo.id, &repo.default_branch).await {
        let _ = state.store.delete_repo(repo.id).await;
        let _ = state.git.delete(repo.id).await;
        return Err(e.into());
    }
    if let Some(import) = input.import
        && let Err(e) = super::sources::start_import(&state, repo.clone(), import).await
    {
        let _ = state.store.delete_repo(repo.id).await;
        let _ = state.git.delete(repo.id).await;
        return Err(e);
    }
    Ok((
        StatusCode::CREATED,
        Json(view_repo(&state, &project, repo).await?),
    ))
}

pub async fn get_repo(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
) -> ApiResult<Json<RepoView>> {
    let (project, repo) = load_repo(&state, &user, &project, &repo, Role::Reader).await?;
    Ok(Json(view_repo(&state, &project, repo).await?))
}

pub async fn delete_repo(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Role::Admin).await?;
    state.store.delete_repo(repo.id).await?;
    if let Err(e) = state.git.delete(repo.id).await {
        tracing::warn!(
            repo_id = repo.id,
            "repository record deleted but files remain: {e}"
        );
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct BrowseQuery {
    #[serde(rename = "ref")]
    git_ref: Option<String>,
    path: Option<String>,
    limit: Option<u32>,
}

impl BrowseQuery {
    fn git_ref(&self, repo: &Repo) -> String {
        self.git_ref
            .clone()
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| repo.default_branch.clone())
    }

    fn path(&self) -> &str {
        self.path.as_deref().unwrap_or("")
    }
}

pub async fn branches(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
) -> ApiResult<Response> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Role::Reader).await?;
    Ok(Json(state.git.branches(repo.id).await?).into_response())
}

pub async fn tree(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
    Query(q): Query<BrowseQuery>,
) -> ApiResult<Response> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Role::Reader).await?;
    Ok(Json(state.git.tree(repo.id, &q.git_ref(&repo), q.path()).await?).into_response())
}

pub async fn file(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
    Query(q): Query<BrowseQuery>,
) -> ApiResult<Response> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Role::Reader).await?;
    Ok(Json(state.git.file(repo.id, &q.git_ref(&repo), q.path()).await?).into_response())
}

pub async fn commits(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
    Query(q): Query<BrowseQuery>,
) -> ApiResult<Response> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Role::Reader).await?;
    let limit = q.limit.filter(|l| (1..=500).contains(l)).unwrap_or(50);
    let mut commits = state
        .git
        .commits(repo.id, &q.git_ref(&repo), q.path(), limit)
        .await?;
    super::review::verify_commits(&state, &mut commits).await;
    Ok(Json(commits).into_response())
}

//! JSON API handlers.

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    ApiError, AppState, CurrentUser, JsonBody, clear_session_cookie, valid_branch, valid_slug,
};
use crate::access::{Access, Perm, Perms};
use crate::auth::{self, TOKEN_PREFIX, hash_password, hash_token, new_token};
use crate::store::{ApiToken, Member, Project, Repo, Role, StoreError, User};

pub(super) type ApiResult<T> = Result<T, ApiError>;

pub(super) fn require_user(user: &CurrentUser) -> ApiResult<&User> {
    user.0
        .as_ref()
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, "sign in required"))
}

pub(super) fn char_len(s: &str) -> usize {
    s.chars().count()
}

// ---------------------------------------------------------------------------------------------
// Accounts and sessions

pub async fn setup_status(State(state): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let n = state.store.count_users().await?;
    let open = state.settings.get().await.open_signup;
    Ok(Json(
        json!({ "needsFirstUser": n == 0, "signupOpen": n == 0 || open }),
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
    if state.store.count_users().await? > 0 && !state.settings.get().await.open_signup {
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
    super::identity::check_new_password(&input.password)?;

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
    super::identity::begin_session(&state, &user, StatusCode::CREATED).await
}

pub(super) fn valid_email(s: &str) -> bool {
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

/// Loads a project and checks the caller holds `need` in it. A project the caller cannot see
/// is reported as not found, so private project names do not leak.
pub(super) async fn load_project(
    state: &AppState,
    user: &CurrentUser,
    slug: &str,
    need: Perm,
) -> ApiResult<(Project, Access)> {
    let (project, access) = find_project(state, user, slug, None).await?;
    require(&access, need)?;
    Ok((project, access))
}

/// A project and the caller's access to it (in one repository when `repo_id` is given),
/// checking only that they may see it at all.
pub(super) async fn find_project(
    state: &AppState,
    user: &CurrentUser,
    slug: &str,
    repo_id: Option<i64>,
) -> ApiResult<(Project, Access)> {
    let not_found = || ApiError::new(StatusCode::NOT_FOUND, "project not found");
    let project = state
        .store
        .project_by_slug(slug.to_string())
        .await
        .map_err(|e| match e {
            StoreError::NotFound => not_found(),
            other => other.into(),
        })?;
    let access = state
        .auth
        .access(user.0.as_ref(), &project, repo_id)
        .await?;
    if !access.visible() {
        return Err(not_found());
    }
    super::settings::check_project_two_factor(state, user, &project).await?;
    Ok((project, access))
}

/// Refuses a request whose caller lacks `need`. Without even read access the answer is "not
/// found", as for something that does not exist.
pub(super) fn require(access: &Access, need: Perm) -> ApiResult<()> {
    if access.has(need) {
        return Ok(());
    }
    if !access.has(Perm::Read) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not found"));
    }
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        format!("you need the {} permission here", need.key()),
    ))
}

pub(super) async fn load_repo(
    state: &AppState,
    user: &CurrentUser,
    project: &str,
    repo: &str,
    need: Perm,
) -> ApiResult<(Project, Repo)> {
    let (project, repo, _) = load_repo_access(state, user, project, repo, need).await?;
    Ok((project, repo))
}

/// A repository and what the caller may do in it, checking they hold `need` there.
pub(super) async fn load_repo_access(
    state: &AppState,
    user: &CurrentUser,
    project: &str,
    repo: &str,
    need: Perm,
) -> ApiResult<(Project, Repo, Access)> {
    let (project, _) = find_project(state, user, project, None).await?;
    let repo = state
        .store
        .repo_by_slug(project.id, repo.to_string())
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "repository not found"),
            other => other.into(),
        })?;
    let access = state
        .auth
        .access(user.0.as_ref(), &project, Some(repo.id))
        .await?;
    if !access.has(Perm::Read) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "repository not found"));
    }
    require(&access, need)?;
    Ok((project, repo, access))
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
    let org = super::settings::effective(&state, None).await?;
    if org.project_creation == "permitted"
        && !state
            .auth
            .org_perms(user)
            .await?
            .has(Perm::OrgProjectsCreate)
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "creating projects is limited to people with the org.projects.create permission",
        ));
    }
    if input.is_public && !org.allow_public_projects {
        return Err(ApiError::bad_request(
            "public projects are turned off for this organization",
        ));
    }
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
        "admin" | "settings" | "workspaces" | "login" | "api" | "git" | "v2" | "assets"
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
    /// The built-in role the caller's permissions amount to.
    role: Role,
    permissions: Perms,
    /// Sees the project only through roles on some of its repositories.
    limited: bool,
}

pub async fn get_project(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(slug): Path<String>,
) -> ApiResult<Json<ProjectWithRole>> {
    let (project, access) = find_project(&state, &user, &slug, None).await?;
    Ok(Json(ProjectWithRole {
        project,
        role: access.role(),
        permissions: access.perms,
        limited: access.limited && !access.has(Perm::Read),
    }))
}

pub async fn list_members(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(slug): Path<String>,
) -> ApiResult<Json<Vec<Member>>> {
    let (project, _) = load_project(&state, &user, &slug, Perm::Read).await?;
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
    let (project, _) = load_project(&state, &user, &slug, Perm::ProjectManage).await?;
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
        role: input.role.as_str().to_string(),
    }))
}

pub async fn remove_member(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((slug, username)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &slug, Perm::ProjectManage).await?;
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
    let (project, access) = find_project(&state, &user, &slug, None).await?;
    let mut views = Vec::new();
    for repo in state.store.list_repos(project.id).await? {
        // Someone who sees the project through repository roles sees only those repositories.
        if !access.has(Perm::Read)
            && !state
                .auth
                .access(user.0.as_ref(), &project, Some(repo.id))
                .await?
                .has(Perm::Read)
        {
            continue;
        }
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
    let (project, _) = load_project(&state, &user, &slug, Perm::ReposManage).await?;
    super::operations::check_not_maintenance(&state).await?;
    super::operations::check_repo_quota(&state, project.id).await?;
    let repo_slug = input.slug.trim().to_lowercase();
    let branch = if input.default_branch.is_empty() {
        super::settings::effective(&state, Some(&project))
            .await?
            .default_branch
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

    // The row, the bare repository and the import start together in a task of their own: if
    // the client goes away mid-request, dropping this handler must not leave a repository row
    // without its git directory.
    let work = {
        let state = state.clone();
        let project_id = project.id;
        let description = input.description;
        let import = input.import;
        tokio::spawn(async move {
            let repo = state
                .store
                .create_repo_with(project_id, repo_slug, description, branch, import.is_some())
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
                return Err(ApiError::from(e));
            }
            if let Some(import) = import
                && let Err(e) = super::sources::start_import(&state, repo.clone(), import).await
            {
                let _ = state.store.delete_repo(repo.id).await;
                let _ = state.git.delete(repo.id).await;
                return Err(e);
            }
            Ok(repo)
        })
    };
    let repo = work
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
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
    let (project, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    Ok(Json(view_repo(&state, &project, repo).await?))
}

pub async fn delete_repo(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::ReposManage).await?;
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
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    Ok(Json(state.git.branches(repo.id).await?).into_response())
}

pub async fn tree(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
    Query(q): Query<BrowseQuery>,
) -> ApiResult<Response> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    Ok(Json(state.git.tree(repo.id, &q.git_ref(&repo), q.path()).await?).into_response())
}

pub async fn file(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
    Query(q): Query<BrowseQuery>,
) -> ApiResult<Response> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    Ok(Json(state.git.file(repo.id, &q.git_ref(&repo), q.path()).await?).into_response())
}

pub async fn commits(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): Path<(String, String)>,
    Query(q): Query<BrowseQuery>,
) -> ApiResult<Response> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::Read).await?;
    let limit = q.limit.filter(|l| (1..=500).contains(l)).unwrap_or(50);
    let mut commits = state
        .git
        .commits(repo.id, &q.git_ref(&repo), q.path(), limit)
        .await?;
    super::review::verify_commits(&state, &mut commits).await;
    Ok(Json(commits).into_response())
}

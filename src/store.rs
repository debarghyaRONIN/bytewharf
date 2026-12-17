//! Persists Bytewharf's data in SQLite.
//!
//! SQLite allows one writer at a time, so the store holds a single connection behind a mutex and
//! runs every query on Tokio's blocking thread pool.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

mod access;
mod ai;
mod appsec;
mod audit;
mod branch_rules;
mod builds;
mod cd;
mod chaos;
mod ci;
mod completions;
mod connectors;
mod cost;
mod db_devops;
mod events;
mod feature_flags;
mod gitops;
mod iac;
mod identity;
mod insights;
mod integrations;
mod observability;
mod operations;
mod packages;
mod portal;
mod progressive;
mod pulls;
mod registry;
mod registry_ops;
mod releases;
mod review;
mod scale;
mod scanners;
mod sources;
mod supply_chain;
mod targets;
mod testing;
mod workspaces;
pub use access::*;
pub use ai::*;
pub use appsec::*;
pub use audit::*;
pub use branch_rules::*;
pub use builds::*;
pub use cd::*;
pub use chaos::*;
pub use ci::*;
pub use completions::*;
pub use connectors::*;
pub use cost::*;
pub use db_devops::*;
pub use events::*;
pub use feature_flags::*;
pub use gitops::*;
pub use iac::*;
pub use identity::*;
pub use insights::*;
pub use integrations::*;
pub use observability::*;
pub use operations::*;
pub use packages::*;
pub use portal::*;
pub use progressive::*;
pub use pulls::*;
pub use registry::*;
pub use registry_ops::*;
pub use releases::*;
pub use review::*;
pub use scale::*;
pub use scanners::*;
pub use sources::*;
pub use supply_chain::*;
pub use targets::*;
pub use testing::*;
pub use workspaces::*;

use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, params};

use crate::access::Scope;
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("not found")]
    NotFound,
    #[error("already exists")]
    Conflict,
    #[error("cannot remove the last admin")]
    LastAdmin,
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("database task failed: {0}")]
    Task(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Milliseconds since the Unix epoch, the form every timestamp is stored and served in.
pub fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn unique_violation(err: &rusqlite::Error) -> bool {
    matches!(err, rusqlite::Error::SqliteFailure(e, _)
        if e.code == ErrorCode::ConstraintViolation
            && (e.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
                || e.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY))
}

/// Maps a uniqueness failure to `Conflict`, and anything else to a database error.
pub(crate) fn conflict(err: rusqlite::Error) -> StoreError {
    if unique_violation(&err) {
        StoreError::Conflict
    } else {
        StoreError::Db(err)
    }
}

const MIGRATIONS: &[(&str, &str)] = &[
    (
        "0001_initial",
        include_str!("../migrations/0001_initial.sql"),
    ),
    (
        "0002_pull_requests",
        include_str!("../migrations/0002_pull_requests.sql"),
    ),
    (
        "0003_pipelines",
        include_str!("../migrations/0003_pipelines.sql"),
    ),
    (
        "0004_registry",
        include_str!("../migrations/0004_registry.sql"),
    ),
    (
        "0005_workspaces",
        include_str!("../migrations/0005_workspaces.sql"),
    ),
    (
        "0006_branch_rules",
        include_str!("../migrations/0006_branch_rules.sql"),
    ),
    (
        "0007_git_sources",
        include_str!("../migrations/0007_git_sources.sql"),
    ),
    (
        "0008_review_and_events",
        include_str!("../migrations/0008_review_and_events.sql"),
    ),
    (
        "0009_pipeline_model",
        include_str!("../migrations/0009_pipeline_model.sql"),
    ),
    (
        "0010_build_execution",
        include_str!("../migrations/0010_build_execution.sql"),
    ),
    (
        "0011_identity",
        include_str!("../migrations/0011_identity.sql"),
    ),
    (
        "0012_secrets_and_connectors",
        include_str!("../migrations/0012_secrets_and_connectors.sql"),
    ),
    (
        "0013_workspaces_ii",
        include_str!("../migrations/0013_workspaces_ii.sql"),
    ),
    (
        "0014_platform_operations",
        include_str!("../migrations/0014_platform_operations.sql"),
    ),
    (
        "0015_continuous_delivery",
        include_str!("../migrations/0015_continuous_delivery.sql"),
    ),
    (
        "0016_deployment_targets",
        include_str!("../migrations/0016_deployment_targets.sql"),
    ),
    (
        "0017_progressive_delivery",
        include_str!("../migrations/0017_progressive_delivery.sql"),
    ),
    (
        "0018_gitops_and_crds",
        include_str!("../migrations/0018_gitops_and_crds.sql"),
    ),
    (
        "0019_registry_formats",
        include_str!("../migrations/0019_registry_formats.sql"),
    ),
    (
        "0020_registry_operations",
        include_str!("../migrations/0020_registry_operations.sql"),
    ),
    (
        "0021_supply_chain",
        include_str!("../migrations/0021_supply_chain.sql"),
    ),
    (
        "0022_security_scanning",
        include_str!("../migrations/0022_security_scanning.sql"),
    ),
    ("0023_iac", include_str!("../migrations/0023_iac.sql")),
    (
        "0024_db_devops",
        include_str!("../migrations/0024_db_devops.sql"),
    ),
    (
        "0025_feature_flags",
        include_str!("../migrations/0025_feature_flags.sql"),
    ),
    (
        "0026_testing_quality",
        include_str!("../migrations/0026_testing_quality.sql"),
    ),
    ("0027_chaos", include_str!("../migrations/0027_chaos.sql")),
    (
        "0028_observability",
        include_str!("../migrations/0028_observability.sql"),
    ),
    (
        "0029_developer_portal",
        include_str!("../migrations/0029_developer_portal.sql"),
    ),
    (
        "0030_cost_management",
        include_str!("../migrations/0030_cost_management.sql"),
    ),
    (
        "0031_insights",
        include_str!("../migrations/0031_insights.sql"),
    ),
    (
        "0032_release_management",
        include_str!("../migrations/0032_release_management.sql"),
    ),
    (
        "0033_integrations",
        include_str!("../migrations/0033_integrations.sql"),
    ),
    (
        "0034_app_ai_security",
        include_str!("../migrations/0034_app_ai_security.sql"),
    ),
    (
        "0035_ai_delivery",
        include_str!("../migrations/0035_ai_delivery.sql"),
    ),
    (
        "0036_scale_resilience",
        include_str!("../migrations/0036_scale_resilience.sql"),
    ),
    (
        "0037_platform_completions",
        include_str!("../migrations/0037_platform_completions.sql"),
    ),
    (
        "0038_isolated_runners",
        include_str!("../migrations/0038_isolated_runners.sql"),
    ),
    (
        "0039_single_use_runners",
        include_str!("../migrations/0039_single_use_runners.sql"),
    ),
];

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl Store {
    /// Opens (creating if needed) the database at `path` and applies pending migrations.
    pub fn open(path: &Path) -> Result<Self> {
        let mut conn = Connection::open(path)?;
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        migrate(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Runs `f` with the connection on the blocking thread pool.
    async fn call<T, F>(&self, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().map_err(|e| StoreError::Task(e.to_string()))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| StoreError::Task(e.to_string()))?
    }
}

fn migrate(conn: &mut Connection) -> Result<()> {
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY)",
        [],
    )?;
    for (name, sql) in MIGRATIONS {
        let applied: bool = conn.query_row(
            "SELECT COUNT(*) > 0 FROM schema_migrations WHERE name = ?1",
            [name],
            |r| r.get(0),
        )?;
        if applied {
            continue;
        }
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.execute("INSERT INTO schema_migrations (name) VALUES (?1)", [name])?;
        tx.commit()?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Users

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    pub id: i64,
    pub username: String,
    pub email: String,
    #[serde(skip)]
    pub password_hash: String,
    pub is_admin: bool,
    pub created_at: i64,
    /// A disabled account cannot sign in or use its tokens and keys.
    pub disabled: bool,
    /// `local`, or the slug of the sign-in provider that created the account.
    pub source: String,
    /// Two-factor authentication is on.
    pub two_factor: bool,
}

pub(crate) const USER_COLUMNS: &str = "u.id, u.username, u.email, u.password_hash, u.is_admin, u.created_at, u.disabled, u.source, u.totp_enabled_at IS NOT NULL";
/// How many columns [`USER_COLUMNS`] has, for queries that select more after them.
pub(crate) const USER_COLUMN_COUNT: usize = 9;

fn user_row(r: &Row) -> rusqlite::Result<User> {
    Ok(User {
        id: r.get(0)?,
        username: r.get(1)?,
        email: r.get(2)?,
        password_hash: r.get(3)?,
        is_admin: r.get(4)?,
        created_at: r.get(5)?,
        disabled: r.get(6)?,
        source: r.get(7)?,
        two_factor: r.get(8)?,
    })
}

fn one_user(conn: &Connection, sql: &str, args: impl rusqlite::Params) -> Result<User> {
    conn.query_row(sql, args, user_row)
        .optional()?
        .ok_or(StoreError::NotFound)
}

impl Store {
    /// Inserts a user. The very first user becomes the site admin, decided in the same
    /// transaction so two simultaneous sign-ups cannot both become admin.
    pub async fn create_user(
        &self,
        username: String,
        email: String,
        password_hash: String,
    ) -> Result<User> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let existing: i64 = tx.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
            let now = now_millis();
            let is_admin = existing == 0;
            tx.execute(
                "INSERT INTO users (username, email, password_hash, is_admin, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![username, email, password_hash, is_admin, now],
            )
            .map_err(conflict)?;
            let id = tx.last_insert_rowid();
            tx.commit()?;
            Ok(User {
                id,
                username,
                email,
                password_hash,
                is_admin,
                created_at: now,
                disabled: false,
                source: "local".into(),
                two_factor: false,
            })
        })
        .await
    }

    pub async fn count_users(&self) -> Result<i64> {
        self.call(|conn| Ok(conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?))
            .await
    }

    /// Looks a user up by username or email, case-insensitively.
    pub async fn user_by_login(&self, login: String) -> Result<User> {
        self.call(move |conn| {
            one_user(
                conn,
                &format!(
                    "SELECT {USER_COLUMNS} FROM users u WHERE u.username = ?1 OR u.email = ?1"
                ),
                [login],
            )
        })
        .await
    }

    pub async fn user_by_username(&self, username: String) -> Result<User> {
        self.call(move |conn| {
            one_user(
                conn,
                &format!("SELECT {USER_COLUMNS} FROM users u WHERE u.username = ?1"),
                [username],
            )
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// Sessions and API tokens. Only hashes of their secrets are stored.

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiToken {
    pub id: i64,
    pub name: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

impl Store {
    pub async fn create_session(
        &self,
        token_hash: String,
        user_id: i64,
        expires_at: i64,
    ) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?1, ?2, ?3)",
                params![token_hash, user_id, expires_at],
            )?;
            Ok(())
        })
        .await
    }

    /// The user a live session belongs to. Expired sessions count as not found.
    pub async fn session_user(&self, token_hash: String, now: i64) -> Result<User> {
        self.call(move |conn| {
            one_user(
                conn,
                &format!(
                    "SELECT {USER_COLUMNS} FROM sessions s JOIN users u ON u.id = s.user_id
                      WHERE s.token_hash = ?1 AND s.expires_at > ?2"
                ),
                params![token_hash, now],
            )
        })
        .await
    }

    pub async fn delete_session(&self, token_hash: String) -> Result<()> {
        self.call(move |conn| {
            conn.execute("DELETE FROM sessions WHERE token_hash = ?1", [token_hash])?;
            Ok(())
        })
        .await
    }

    pub async fn delete_expired_sessions(&self, now: i64) -> Result<()> {
        self.call(move |conn| {
            conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", [now])?;
            Ok(())
        })
        .await
    }

    pub async fn create_api_token(
        &self,
        user_id: i64,
        name: String,
        token_hash: String,
    ) -> Result<ApiToken> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO api_tokens (user_id, name, token_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![user_id, name, token_hash, now],
            )?;
            Ok(ApiToken { id: conn.last_insert_rowid(), name, created_at: now, last_used_at: None })
        })
        .await
    }

    /// The user a token belongs to; also records that the token was used.
    pub async fn token_user(&self, token_hash: String, now: i64) -> Result<User> {
        self.call(move |conn| {
            let u = one_user(
                conn,
                &format!("SELECT {USER_COLUMNS} FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ?1"),
                [&token_hash],
            )?;
            conn.execute("UPDATE api_tokens SET last_used_at = ?1 WHERE token_hash = ?2", params![now, token_hash])?;
            Ok(u)
        })
        .await
    }

    pub async fn list_api_tokens(&self, user_id: i64) -> Result<Vec<ApiToken>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, created_at, last_used_at FROM api_tokens WHERE user_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([user_id], |r| {
                Ok(ApiToken { id: r.get(0)?, name: r.get(1)?, created_at: r.get(2)?, last_used_at: r.get(3)? })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn delete_api_token(&self, user_id: i64, token_id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM api_tokens WHERE id = ?1 AND user_id = ?2",
                params![token_id, user_id],
            )?;
            if n == 0 {
                Err(StoreError::NotFound)
            } else {
                Ok(())
            }
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// Projects and memberships

/// A user's level of access within a project, from least to most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    None,
    Reader,
    Writer,
    Admin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::None => "",
            Role::Reader => "reader",
            Role::Writer => "writer",
            Role::Admin => "admin",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Project {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub is_public: bool,
    pub created_by: i64,
    pub created_at: i64,
}

const PROJECT_COLUMNS: &str =
    "p.id, p.slug, p.name, p.description, p.is_public, p.created_by, p.created_at";

fn project_row(r: &Row) -> rusqlite::Result<Project> {
    Ok(Project {
        id: r.get(0)?,
        slug: r.get(1)?,
        name: r.get(2)?,
        description: r.get(3)?,
        is_public: r.get(4)?,
        created_by: r.get(5)?,
        created_at: r.get(6)?,
    })
}

/// A user's role directly on a project.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Member {
    pub user_id: i64,
    pub username: String,
    pub role: String,
}

impl Store {
    /// Creates a project and makes its creator a project admin.
    pub async fn create_project(
        &self,
        slug: String,
        name: String,
        description: String,
        is_public: bool,
        creator: i64,
    ) -> Result<Project> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            tx.execute(
                "INSERT INTO projects (slug, name, description, is_public, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![slug, name, description, is_public, creator, now],
            )
            .map_err(conflict)?;
            let id = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO role_bindings (scope, scope_id, user_id, role_id, created_at)
                 VALUES ('project', ?1, ?2, ?3, ?4)",
                params![id, creator, ADMIN_ROLE, now],
            )?;
            tx.commit()?;
            Ok(Project {
                id,
                slug,
                name,
                description,
                is_public,
                created_by: creator,
                created_at: now,
            })
        })
        .await
    }

    pub async fn project_by_slug(&self, slug: String) -> Result<Project> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {PROJECT_COLUMNS} FROM projects p WHERE p.slug = ?1"),
                [slug],
                project_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn project_by_id(&self, id: i64) -> Result<Project> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {PROJECT_COLUMNS} FROM projects p WHERE p.id = ?1"),
                [id],
                project_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Changes a project's name, description or visibility; `None` keeps a value.
    pub async fn update_project(
        &self,
        id: i64,
        name: Option<String>,
        description: Option<String>,
        is_public: Option<bool>,
    ) -> Result<Project> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE projects SET name = COALESCE(?1, name), description = COALESCE(?2, description),
                        is_public = COALESCE(?3, is_public) WHERE id = ?4",
                params![name, description, is_public, id],
            )?;
            conn.query_row(
                &format!("SELECT {PROJECT_COLUMNS} FROM projects p WHERE p.id = ?1"),
                [id],
                project_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Projects a user can see: public ones, ones a role binding gives them, and all of them for
    /// a site admin. A `user_id` of 0 means an anonymous visitor.
    pub async fn list_visible_projects(
        &self,
        user_id: i64,
        is_admin: bool,
    ) -> Result<Vec<Project>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {PROJECT_COLUMNS} FROM projects p
                  WHERE ?1 OR p.is_public OR {}
                  ORDER BY p.slug",
                can_see_project("?2", "p.id")
            ))?;
            let rows = stmt.query_map(params![is_admin, user_id], project_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// The users bound directly to a project, and their roles there.
    pub async fn list_members(&self, project_id: i64) -> Result<Vec<Member>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT u.id, u.username, r.name FROM role_bindings b
                   JOIN users u ON u.id = b.user_id JOIN roles r ON r.id = b.role_id
                  WHERE b.scope = 'project' AND b.scope_id = ?1 ORDER BY u.username",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                Ok(Member {
                    user_id: r.get(0)?,
                    username: r.get(1)?,
                    role: r.get(2)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Gives a user a built-in role on a project. Refuses to leave the project without anyone
    /// able to manage it.
    pub async fn set_member(&self, project_id: i64, user_id: i64, role: Role) -> Result<()> {
        let role_id = builtin_role_id(role).ok_or(StoreError::NotFound)?;
        self.set_binding(Scope::Project, project_id, Subject::User(user_id), role_id)
            .await
            .map(|_| ())
    }

    /// Removes a user's direct role on a project.
    pub async fn remove_member(&self, project_id: i64, user_id: i64) -> Result<()> {
        let id = self
            .call(move |conn| {
                conn.query_row(
                    "SELECT id FROM role_bindings WHERE scope = 'project' AND scope_id = ?1 AND user_id = ?2",
                    params![project_id, user_id],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?
                .ok_or(StoreError::NotFound)
            })
            .await?;
        self.remove_binding(Scope::Project, Some(project_id), id)
            .await
    }
}

// ---------------------------------------------------------------------------------------------
// Repositories

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Repo {
    pub id: i64,
    pub project_id: i64,
    pub slug: String,
    pub description: String,
    pub default_branch: String,
    pub created_at: i64,
    /// `importing` or `failed` while a repository is being imported; `None` once ready.
    pub import_status: Option<String>,
    pub import_error: Option<String>,
    /// The URL this repository mirrors, if it is a read-only pull mirror.
    pub mirror_of: Option<String>,
}

impl Repo {
    /// Pushes and merges are refused while importing, and always for a pull mirror.
    pub fn read_only_reason(&self) -> Option<String> {
        if let Some(url) = &self.mirror_of {
            return Some(format!(
                "this repository is a mirror of {url}; change it there instead"
            ));
        }
        match self.import_status.as_deref() {
            Some("importing") => Some("this repository is still being imported".into()),
            Some(_) => Some("this repository's import failed; delete it and import again".into()),
            None => None,
        }
    }
}

const REPO_COLUMNS: &str = "id, project_id, slug, description, default_branch, created_at,
    import_status, import_error,
    (SELECT url FROM repo_remotes rr WHERE rr.repo_id = repos.id AND rr.direction = 'pull')";

fn repo_row(r: &Row) -> rusqlite::Result<Repo> {
    Ok(Repo {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        description: r.get(3)?,
        default_branch: r.get(4)?,
        created_at: r.get(5)?,
        import_status: r.get(6)?,
        import_error: r.get(7)?,
        mirror_of: r.get(8)?,
    })
}

impl Store {
    /// Records a new repository. The caller creates it on disk.
    pub async fn create_repo(
        &self,
        project_id: i64,
        slug: String,
        description: String,
        default_branch: String,
    ) -> Result<Repo> {
        self.create_repo_with(project_id, slug, description, default_branch, false)
            .await
    }

    /// Records a new repository, marked as importing if `importing`.
    pub async fn create_repo_with(
        &self,
        project_id: i64,
        slug: String,
        description: String,
        default_branch: String,
        importing: bool,
    ) -> Result<Repo> {
        self.call(move |conn| {
            let now = now_millis();
            let import_status = importing.then(|| "importing".to_string());
            conn.execute(
                "INSERT INTO repos (project_id, slug, description, default_branch, created_at, import_status)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![project_id, slug, description, default_branch, now, import_status],
            )
            .map_err(conflict)?;
            Ok(Repo {
                id: conn.last_insert_rowid(),
                project_id,
                slug,
                description,
                default_branch,
                created_at: now,
                import_status,
                import_error: None,
                mirror_of: None,
            })
        })
        .await
    }

    pub async fn repo(&self, id: i64) -> Result<Repo> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {REPO_COLUMNS} FROM repos WHERE id = ?1"),
                [id],
                repo_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Records how an import ended, and the branch the source's HEAD named.
    pub async fn finish_import(
        &self,
        id: i64,
        error: Option<String>,
        default_branch: Option<String>,
    ) -> Result<()> {
        self.call(move |conn| {
            match error {
                Some(e) => conn.execute(
                    "UPDATE repos SET import_status = 'failed', import_error = ?2 WHERE id = ?1",
                    params![id, e],
                )?,
                None => conn.execute(
                    "UPDATE repos SET import_status = NULL, import_error = NULL,
                        default_branch = COALESCE(?2, default_branch) WHERE id = ?1",
                    params![id, default_branch],
                )?,
            };
            Ok(())
        })
        .await
    }

    pub async fn set_default_branch(&self, id: i64, branch: String) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE repos SET default_branch = ?2 WHERE id = ?1",
                params![id, branch],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn delete_repo(&self, id: i64) -> Result<()> {
        self.call(move |conn| {
            conn.execute("DELETE FROM repos WHERE id = ?1", [id])?;
            Ok(())
        })
        .await
    }

    pub async fn repo_by_slug(&self, project_id: i64, slug: String) -> Result<Repo> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {REPO_COLUMNS} FROM repos WHERE project_id = ?1 AND slug = ?2"),
                params![project_id, slug],
                repo_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn list_repos(&self, project_id: i64) -> Result<Vec<Repo>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {REPO_COLUMNS} FROM repos WHERE project_id = ?1 ORDER BY slug"
            ))?;
            let rows = stmt.query_map([project_id], repo_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db")).unwrap();
        (dir, store)
    }

    async fn user(s: &Store, name: &str) -> User {
        s.create_user(name.into(), format!("{name}@example.com"), "hash".into())
            .await
            .unwrap()
    }

    #[test]
    fn migrations_are_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.db");
        Store::open(&path).unwrap();
        Store::open(&path).unwrap();
    }

    #[tokio::test]
    async fn first_user_is_admin_only() {
        let (_d, s) = open();
        assert!(user(&s, "alice").await.is_admin);
        assert!(!user(&s, "bob").await.is_admin);
    }

    #[tokio::test]
    async fn duplicate_username_is_conflict_case_insensitive() {
        let (_d, s) = open();
        user(&s, "alice").await;
        let err = s
            .create_user("ALICE".into(), "other@example.com".into(), "h".into())
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::Conflict), "{err}");
    }

    #[tokio::test]
    async fn login_matches_username_or_email() {
        let (_d, s) = open();
        let u = user(&s, "alice").await;
        for login in ["alice", "Alice", "alice@example.com"] {
            assert_eq!(
                s.user_by_login(login.into()).await.unwrap().id,
                u.id,
                "{login}"
            );
        }
        assert!(matches!(
            s.user_by_login("nobody".into()).await,
            Err(StoreError::NotFound)
        ));
    }

    #[tokio::test]
    async fn expired_session_is_not_found() {
        let (_d, s) = open();
        let u = user(&s, "alice").await;
        let now = now_millis();
        s.create_session("h1".into(), u.id, now + 3_600_000)
            .await
            .unwrap();
        s.session_user("h1".into(), now).await.unwrap();
        assert!(matches!(
            s.session_user("h1".into(), now + 7_200_000).await,
            Err(StoreError::NotFound)
        ));
    }

    #[tokio::test]
    async fn project_visibility() {
        let (_d, s) = open();
        let admin = user(&s, "root").await;
        let alice = user(&s, "alice").await;
        let bob = user(&s, "bob").await;
        let private = s
            .create_project("secret".into(), "S".into(), "".into(), false, alice.id)
            .await
            .unwrap();
        s.create_project("open".into(), "O".into(), "".into(), true, alice.id)
            .await
            .unwrap();

        assert_eq!(
            s.project_access(alice.id, private.id, None)
                .await
                .unwrap()
                .role(),
            Role::Admin
        );
        let count = |id, admin| {
            let s = s.clone();
            async move { s.list_visible_projects(id, admin).await.unwrap().len() }
        };
        assert_eq!(count(bob.id, false).await, 1);
        assert_eq!(count(alice.id, false).await, 2);
        assert_eq!(count(admin.id, true).await, 2);
        assert_eq!(count(0, false).await, 1);
    }

    #[tokio::test]
    async fn last_admin_is_protected() {
        let (_d, s) = open();
        let alice = user(&s, "alice").await;
        let bob = user(&s, "bob").await;
        let p = s
            .create_project("p".into(), "P".into(), "".into(), false, alice.id)
            .await
            .unwrap();

        assert!(matches!(
            s.remove_member(p.id, alice.id).await,
            Err(StoreError::LastAdmin)
        ));
        assert!(matches!(
            s.set_member(p.id, alice.id, Role::Reader).await,
            Err(StoreError::LastAdmin)
        ));
        s.set_member(p.id, bob.id, Role::Admin).await.unwrap();
        s.remove_member(p.id, alice.id).await.unwrap();
    }

    #[test]
    fn role_ordering() {
        assert!(
            Role::Admin >= Role::Writer
                && Role::Writer >= Role::Reader
                && Role::Reader > Role::None
        );
    }
}

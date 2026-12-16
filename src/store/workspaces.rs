//! Browser workspaces, and the tickets and sessions that let their owners reach them.

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use super::{
    Result, Store, StoreError, USER_COLUMN_COUNT, USER_COLUMNS, User, now_millis, user_row,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkspaceStatus {
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
}

impl WorkspaceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "starting" => Self::Starting,
            "running" => Self::Running,
            "stopping" => Self::Stopping,
            "stopped" => Self::Stopped,
            _ => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Workspace {
    pub id: i64,
    pub user_id: i64,
    pub username: String,
    pub repo_id: i64,
    pub project: String,
    pub repo: String,
    pub label: String,
    pub branch: String,
    pub status: WorkspaceStatus,
    pub error: Option<String>,
    #[serde(skip)]
    pub host_port: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

const WS_SELECT: &str =
    "SELECT w.id, w.user_id, u.username, w.repo_id, p.slug, r.slug, w.label, w.branch,
        w.status, w.error, w.host_port, w.created_at, w.updated_at
    FROM workspaces w
    JOIN users u ON u.id = w.user_id
    JOIN repos r ON r.id = w.repo_id
    JOIN projects p ON p.id = r.project_id";

fn ws_row(r: &Row) -> rusqlite::Result<Workspace> {
    Ok(Workspace {
        id: r.get(0)?,
        user_id: r.get(1)?,
        username: r.get(2)?,
        repo_id: r.get(3)?,
        project: r.get(4)?,
        repo: r.get(5)?,
        label: r.get(6)?,
        branch: r.get(7)?,
        status: WorkspaceStatus::parse(&r.get::<_, String>(8)?),
        error: r.get(9)?,
        host_port: r.get(10)?,
        created_at: r.get(11)?,
        updated_at: r.get(12)?,
    })
}

/// The owner may still read the workspace's project: a site admin, a member, or a public project.
fn owner_has_access() -> String {
    format!(
        "(u.is_admin OR p.is_public OR {})",
        super::can_see_project("w.user_id", "p.id")
    )
}

pub struct NewWorkspace {
    pub user_id: i64,
    pub repo_id: i64,
    pub label: String,
    pub branch: String,
    pub git_token_hash: String,
}

impl Store {
    /// Records a workspace in `starting`, unless its owner already has `limit` of them.
    /// Returns `Ok(None)` at the limit.
    pub async fn create_workspace(&self, w: NewWorkspace, limit: i64) -> Result<Option<Workspace>> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let have: i64 = tx.query_row(
                "SELECT COUNT(*) FROM workspaces WHERE user_id = ?1",
                [w.user_id],
                |r| r.get(0),
            )?;
            if have >= limit {
                return Ok(None);
            }
            let now = now_millis();
            tx.execute(
                "INSERT INTO workspaces (user_id, repo_id, label, branch, status, git_token_hash, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 'starting', ?5, ?6, ?6)",
                params![w.user_id, w.repo_id, w.label, w.branch, w.git_token_hash, now],
            )
            .map_err(super::conflict)?;
            let id = tx.last_insert_rowid();
            let ws = tx.query_row(&format!("{WS_SELECT} WHERE w.id = ?1"), [id], ws_row)?;
            tx.commit()?;
            Ok(Some(ws))
        })
        .await
    }

    pub async fn workspace(&self, id: i64) -> Result<Workspace> {
        self.call(move |conn| {
            conn.query_row(&format!("{WS_SELECT} WHERE w.id = ?1"), [id], ws_row)
                .optional()?
                .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// A user's workspaces, or everyone's when `user_id` is `None`; newest first.
    pub async fn list_workspaces(&self, user_id: Option<i64>) -> Result<Vec<Workspace>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{WS_SELECT} WHERE ?1 IS NULL OR w.user_id = ?1 ORDER BY w.id DESC"
            ))?;
            let rows = stmt.query_map([user_id], ws_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn workspaces_with_status(
        &self,
        statuses: &[WorkspaceStatus],
    ) -> Result<Vec<Workspace>> {
        let list: Vec<&'static str> = statuses.iter().map(|s| s.as_str()).collect();
        self.call(move |conn| {
            let marks = vec!["?"; list.len()].join(",");
            let mut stmt = conn.prepare(&format!(
                "{WS_SELECT} WHERE w.status IN ({marks}) ORDER BY w.id"
            ))?;
            let rows = stmt.query_map(rusqlite::params_from_iter(list), ws_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Ids of every workspace, for finding containers that no longer belong to one.
    pub async fn workspace_ids(&self) -> Result<Vec<i64>> {
        self.call(|conn| {
            let mut stmt = conn.prepare("SELECT id FROM workspaces")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Moves a workspace to `to` if it is in one of `from`, recording the error and port.
    /// Returns whether it moved, so concurrent requests cannot both start or stop it.
    pub async fn transition_workspace(
        &self,
        id: i64,
        from: &[WorkspaceStatus],
        to: WorkspaceStatus,
        error: Option<String>,
        host_port: Option<u16>,
    ) -> Result<bool> {
        let from: Vec<&'static str> = from.iter().map(|s| s.as_str()).collect();
        self.call(move |conn| {
            let marks = (0..from.len())
                .map(|i| format!("?{}", i + 6))
                .collect::<Vec<_>>()
                .join(",");
            let mut args: Vec<rusqlite::types::Value> = vec![
                to.as_str().to_string().into(),
                error.into(),
                host_port.map(i64::from).into(),
                now_millis().into(),
                id.into(),
            ];
            args.extend(from.into_iter().map(|s| s.to_string().into()));
            let n = conn.execute(
                &format!(
                    "UPDATE workspaces SET status = ?1, error = ?2, host_port = ?3, updated_at = ?4
                     WHERE id = ?5 AND status IN ({marks})"
                ),
                rusqlite::params_from_iter(args),
            )?;
            Ok(n == 1)
        })
        .await
    }

    pub async fn set_workspace_git_token(&self, id: i64, token_hash: String) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE workspaces SET git_token_hash = ?1 WHERE id = ?2",
                params![token_hash, id],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn delete_workspace(&self, id: i64) -> Result<()> {
        self.call(
            move |conn| match conn.execute("DELETE FROM workspaces WHERE id = ?1", [id])? {
                0 => Err(StoreError::NotFound),
                _ => Ok(()),
            },
        )
        .await
    }

    /// The owner and repository a workspace's Git token stands for. The token only works while
    /// the workspace exists.
    pub async fn workspace_git_token(&self, token_hash: String) -> Result<(User, i64)> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {USER_COLUMNS}, w.repo_id FROM workspaces w JOIN users u ON u.id = w.user_id
                     WHERE w.git_token_hash = ?1"
                ),
                [token_hash],
                |r| Ok((user_row(r)?, r.get(USER_COLUMN_COUNT)?)),
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn create_workspace_ticket(
        &self,
        workspace_id: i64,
        token_hash: String,
        expires_at: i64,
    ) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO workspace_tickets (token_hash, workspace_id, expires_at) VALUES (?1, ?2, ?3)",
                params![token_hash, workspace_id, expires_at],
            )?;
            Ok(())
        })
        .await
    }

    /// Uses up a ticket for the workspace at `label` and starts a session there in its place.
    /// Fails if the ticket is unknown, used, expired or meant for another workspace.
    pub async fn exchange_workspace_ticket(
        &self,
        ticket_hash: String,
        label: String,
        session_hash: String,
        session_expires_at: i64,
    ) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let found: Option<(i64, i64)> = tx
                .query_row(
                    "DELETE FROM workspace_tickets WHERE token_hash = ?1
                     RETURNING workspace_id, expires_at",
                    [&ticket_hash],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((ws_id, expires)) = found else {
                return Err(StoreError::NotFound);
            };
            let matches: bool = tx.query_row(
                "SELECT COUNT(*) > 0 FROM workspaces WHERE id = ?1 AND label = ?2",
                params![ws_id, label],
                |r| r.get(0),
            )?;
            if !matches || expires < now_millis() {
                // Still commit, so a ticket presented at the wrong place is spent.
                tx.commit()?;
                return Err(StoreError::NotFound);
            }
            tx.execute(
                "INSERT INTO workspace_sessions (token_hash, workspace_id, expires_at) VALUES (?1, ?2, ?3)",
                params![session_hash, ws_id, session_expires_at],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// The workspace at `label`, if `session_hash` is a live session for it and its owner can
    /// still read the project.
    pub async fn workspace_session(
        &self,
        session_hash: String,
        label: String,
    ) -> Result<Workspace> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "{WS_SELECT} JOIN workspace_sessions s ON s.workspace_id = w.id
                     WHERE s.token_hash = ?1 AND w.label = ?2 AND s.expires_at > ?3 AND u.disabled = 0 AND {}",
                    owner_has_access()
                ),
                params![session_hash, label, now_millis()],
                ws_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn delete_expired_workspace_auth(&self, now: i64) -> Result<()> {
        self.call(move |conn| {
            conn.execute("DELETE FROM workspace_tickets WHERE expires_at < ?1", [now])?;
            conn.execute(
                "DELETE FROM workspace_sessions WHERE expires_at < ?1",
                [now],
            )?;
            Ok(())
        })
        .await
    }
}

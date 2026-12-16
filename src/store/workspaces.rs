//! Browser workspaces, templates, snapshots, environment/secret bindings, port forwarding, and
//! workspace sessions.

use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use super::{
    Result, Store, StoreError, USER_COLUMN_COUNT, USER_COLUMNS, User, conflict, now_millis,
    user_row,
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
pub struct WorkspaceTemplate {
    pub id: i64,
    pub project_id: Option<i64>,
    pub scope: &'static str,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub image: String,
    pub home_dir: String,
    pub cpus: String,
    pub memory: String,
    pub env: BTreeMap<String, String>,
    pub ports: Vec<u16>,
    pub setup_script: String,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct WorkspaceTemplateInput {
    pub project_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub description: String,
    pub image: String,
    pub home_dir: String,
    pub cpus: String,
    pub memory: String,
    pub env: BTreeMap<String, String>,
    pub ports: Vec<u16>,
    pub setup_script: String,
}

const TEMPLATE_SELECT: &str = "SELECT id, project_id, slug, name, description, image, home_dir,
        cpus, memory, env, ports, setup_script, created_at, updated_at
    FROM workspace_templates";

fn template_row(r: &Row) -> rusqlite::Result<WorkspaceTemplate> {
    let project_id: Option<i64> = r.get(1)?;
    let env_json: String = r.get(9)?;
    let ports_json: String = r.get(10)?;
    Ok(WorkspaceTemplate {
        id: r.get(0)?,
        project_id,
        scope: if project_id.is_some() {
            "project"
        } else {
            "org"
        },
        slug: r.get(2)?,
        name: r.get(3)?,
        description: r.get(4)?,
        image: r.get(5)?,
        home_dir: r.get(6)?,
        cpus: r.get(7)?,
        memory: r.get(8)?,
        env: serde_json::from_str(&env_json).unwrap_or_default(),
        ports: serde_json::from_str(&ports_json).unwrap_or_default(),
        setup_script: r.get(11)?,
        created_at: r.get(12)?,
        updated_at: r.get(13)?,
    })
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
    pub template_id: Option<i64>,
    pub template_name: String,
    pub image: String,
    pub home_dir: String,
    pub cpus: String,
    pub memory: String,
    pub env: BTreeMap<String, String>,
    pub secret_names: Vec<String>,
    pub ports: Vec<u16>,
    pub port_bindings: BTreeMap<u16, u16>,
    pub setup_script: String,
    pub snapshot_id: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

const WS_SELECT: &str =
    "SELECT w.id, w.user_id, u.username, w.repo_id, p.slug, r.slug, w.label, w.branch,
        w.status, w.error, w.host_port, w.template_id, w.template_name, w.image, w.home_dir,
        w.cpus, w.memory, w.env, w.secret_names, w.ports, w.port_bindings, w.setup_script,
        w.snapshot_id, w.created_at, w.updated_at
    FROM workspaces w
    JOIN users u ON u.id = w.user_id
    JOIN repos r ON r.id = w.repo_id
    JOIN projects p ON p.id = r.project_id";

fn ws_row(r: &Row) -> rusqlite::Result<Workspace> {
    let env_json: String = r.get(17)?;
    let secrets_json: String = r.get(18)?;
    let ports_json: String = r.get(19)?;
    let bindings_json: String = r.get(20)?;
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
        template_id: r.get(11)?,
        template_name: r.get(12)?,
        image: r.get(13)?,
        home_dir: r.get(14)?,
        cpus: r.get(15)?,
        memory: r.get(16)?,
        env: serde_json::from_str(&env_json).unwrap_or_default(),
        secret_names: serde_json::from_str(&secrets_json).unwrap_or_default(),
        ports: serde_json::from_str(&ports_json).unwrap_or_default(),
        port_bindings: serde_json::from_str(&bindings_json).unwrap_or_default(),
        setup_script: r.get(21)?,
        snapshot_id: r.get(22)?,
        created_at: r.get(23)?,
        updated_at: r.get(24)?,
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
    pub template_id: Option<i64>,
    pub template_name: String,
    pub image: String,
    pub home_dir: String,
    pub cpus: String,
    pub memory: String,
    pub env: BTreeMap<String, String>,
    pub secret_names: Vec<String>,
    pub ports: Vec<u16>,
    pub setup_script: String,
    pub snapshot_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceSnapshot {
    pub id: i64,
    pub workspace_id: Option<i64>,
    pub user_id: i64,
    pub username: String,
    pub repo_id: i64,
    pub project: String,
    pub repo: String,
    pub name: String,
    pub description: String,
    pub image_tag: String,
    pub size_bytes: i64,
    pub created_at: i64,
}

const SNAPSHOT_SELECT: &str = "SELECT s.id, s.workspace_id, s.user_id, u.username, s.repo_id,
        p.slug, r.slug, s.name, s.description, s.image_tag, s.size_bytes, s.created_at
    FROM workspace_snapshots s
    JOIN users u ON u.id = s.user_id
    JOIN repos r ON r.id = s.repo_id
    JOIN projects p ON p.id = r.project_id";

fn snapshot_row(r: &Row) -> rusqlite::Result<WorkspaceSnapshot> {
    Ok(WorkspaceSnapshot {
        id: r.get(0)?,
        workspace_id: r.get(1)?,
        user_id: r.get(2)?,
        username: r.get(3)?,
        repo_id: r.get(4)?,
        project: r.get(5)?,
        repo: r.get(6)?,
        name: r.get(7)?,
        description: r.get(8)?,
        image_tag: r.get(9)?,
        size_bytes: r.get(10)?,
        created_at: r.get(11)?,
    })
}

impl Store {
    // -----------------------------------------------------------------------------------------
    // Templates

    pub async fn list_workspace_templates(
        &self,
        project_id: Option<i64>,
    ) -> Result<Vec<WorkspaceTemplate>> {
        self.call(move |conn| {
            let mut stmt = match project_id {
                Some(_) => conn.prepare(&format!(
                    "{TEMPLATE_SELECT} WHERE project_id = ?1 OR project_id IS NULL
                     ORDER BY project_id IS NULL, name"
                ))?,
                None => conn.prepare(&format!(
                    "{TEMPLATE_SELECT} WHERE project_id IS NULL ORDER BY name"
                ))?,
            };
            let rows = match project_id {
                Some(pid) => stmt.query_map([pid], template_row)?,
                None => stmt.query_map([], template_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn workspace_template(&self, id: i64) -> Result<WorkspaceTemplate> {
        self.call(move |conn| {
            conn.query_row(
                &format!("{TEMPLATE_SELECT} WHERE id = ?1"),
                [id],
                template_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn workspace_template_for_project(
        &self,
        project_id: i64,
        slug: String,
    ) -> Result<WorkspaceTemplate> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "{TEMPLATE_SELECT} WHERE slug = ?1 AND (project_id = ?2 OR project_id IS NULL)
                     ORDER BY project_id IS NULL ASC LIMIT 1"
                ),
                params![slug, project_id],
                template_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn save_workspace_template(
        &self,
        id: Option<i64>,
        scope_project: Option<i64>,
        t: WorkspaceTemplateInput,
    ) -> Result<WorkspaceTemplate> {
        let id = self
            .call(move |conn| {
                let now = now_millis();
                let env_json = serde_json::to_string(&t.env).unwrap_or_else(|_| "{}".into());
                let ports_json = serde_json::to_string(&t.ports).unwrap_or_else(|_| "[]".into());
                match id {
                    Some(id) => {
                        let n = conn
                            .execute(
                                "UPDATE workspace_templates
                                    SET slug = ?1, name = ?2, description = ?3, image = ?4,
                                        home_dir = ?5, cpus = ?6, memory = ?7, env = ?8, ports = ?9,
                                        setup_script = ?10, updated_at = ?11
                                  WHERE id = ?12 AND project_id IS ?13",
                                params![
                                    t.slug,
                                    t.name,
                                    t.description,
                                    t.image,
                                    t.home_dir,
                                    t.cpus,
                                    t.memory,
                                    env_json,
                                    ports_json,
                                    t.setup_script,
                                    now,
                                    id,
                                    scope_project
                                ],
                            )
                            .map_err(conflict)?;
                        if n == 0 {
                            return Err(StoreError::NotFound);
                        }
                        Ok(id)
                    }
                    None => {
                        conn.execute(
                            "INSERT INTO workspace_templates
                                (project_id, slug, name, description, image, home_dir, cpus, memory,
                                 env, ports, setup_script, created_at, updated_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
                            params![
                                t.project_id,
                                t.slug,
                                t.name,
                                t.description,
                                t.image,
                                t.home_dir,
                                t.cpus,
                                t.memory,
                                env_json,
                                ports_json,
                                t.setup_script,
                                now
                            ],
                        )
                        .map_err(conflict)?;
                        Ok(conn.last_insert_rowid())
                    }
                }
            })
            .await?;
        self.workspace_template(id).await
    }

    pub async fn delete_workspace_template(
        &self,
        id: i64,
        scope_project: Option<i64>,
    ) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM workspace_templates WHERE id = ?1 AND project_id IS ?2",
                params![id, scope_project],
            )?;
            if n == 0 {
                Err(StoreError::NotFound)
            } else {
                Ok(())
            }
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Workspaces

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
            let env_json = serde_json::to_string(&w.env).unwrap_or_else(|_| "{}".into());
            let secrets_json =
                serde_json::to_string(&w.secret_names).unwrap_or_else(|_| "[]".into());
            let ports_json = serde_json::to_string(&w.ports).unwrap_or_else(|_| "[]".into());
            tx.execute(
                "INSERT INTO workspaces
                    (user_id, repo_id, label, branch, status, git_token_hash, template_id,
                     template_name, image, home_dir, cpus, memory, env, secret_names, ports,
                     setup_script, snapshot_id, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 'starting', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?17)",
                params![
                    w.user_id,
                    w.repo_id,
                    w.label,
                    w.branch,
                    w.git_token_hash,
                    w.template_id,
                    w.template_name,
                    w.image,
                    w.home_dir,
                    w.cpus,
                    w.memory,
                    env_json,
                    secrets_json,
                    ports_json,
                    w.setup_script,
                    w.snapshot_id,
                    now
                ],
            )
            .map_err(conflict)?;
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

    pub async fn workspace_by_label(&self, label: String) -> Result<Workspace> {
        self.call(move |conn| {
            conn.query_row(&format!("{WS_SELECT} WHERE w.label = ?1"), [label], ws_row)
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

    pub async fn update_workspace_config(
        &self,
        id: i64,
        env: Option<BTreeMap<String, String>>,
        secret_names: Option<Vec<String>>,
        ports: Option<Vec<u16>>,
    ) -> Result<Workspace> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let current = tx
                .query_row(&format!("{WS_SELECT} WHERE w.id = ?1"), [id], ws_row)
                .optional()?
                .ok_or(StoreError::NotFound)?;
            let env_json =
                serde_json::to_string(&env.unwrap_or(current.env)).unwrap_or_else(|_| "{}".into());
            let secrets_json = serde_json::to_string(&secret_names.unwrap_or(current.secret_names))
                .unwrap_or_else(|_| "[]".into());
            let ports_json = serde_json::to_string(&ports.unwrap_or(current.ports))
                .unwrap_or_else(|_| "[]".into());
            tx.execute(
                "UPDATE workspaces SET env = ?1, secret_names = ?2, ports = ?3, updated_at = ?4 WHERE id = ?5",
                params![env_json, secrets_json, ports_json, now_millis(), id],
            )?;
            let updated = tx.query_row(&format!("{WS_SELECT} WHERE w.id = ?1"), [id], ws_row)?;
            tx.commit()?;
            Ok(updated)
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

    /// Moves a workspace to `to` if it is in one of `from`, recording the error, code-server port,
    /// and forwarded port bindings. Returns whether it moved, so concurrent requests cannot both
    /// start or stop it.
    pub async fn transition_workspace_ports(
        &self,
        id: i64,
        from: &[WorkspaceStatus],
        to: WorkspaceStatus,
        error: Option<String>,
        host_port: Option<u16>,
        port_bindings: BTreeMap<u16, u16>,
    ) -> Result<bool> {
        let from: Vec<&'static str> = from.iter().map(|s| s.as_str()).collect();
        let bindings_json = serde_json::to_string(&port_bindings).unwrap_or_else(|_| "{}".into());
        self.call(move |conn| {
            let marks = (0..from.len())
                .map(|i| format!("?{}", i + 7))
                .collect::<Vec<_>>()
                .join(",");
            let mut args: Vec<rusqlite::types::Value> = vec![
                to.as_str().to_string().into(),
                error.into(),
                host_port.map(i64::from).into(),
                bindings_json.into(),
                now_millis().into(),
                id.into(),
            ];
            args.extend(from.into_iter().map(|s| s.to_string().into()));
            let n = conn.execute(
                &format!(
                    "UPDATE workspaces
                        SET status = ?1, error = ?2, host_port = ?3, port_bindings = ?4, updated_at = ?5
                      WHERE id = ?6 AND status IN ({marks})"
                ),
                rusqlite::params_from_iter(args),
            )?;
            Ok(n == 1)
        })
        .await
    }

    pub async fn transition_workspace(
        &self,
        id: i64,
        from: &[WorkspaceStatus],
        to: WorkspaceStatus,
        error: Option<String>,
        host_port: Option<u16>,
    ) -> Result<bool> {
        self.transition_workspace_ports(id, from, to, error, host_port, BTreeMap::new())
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

    // -----------------------------------------------------------------------------------------
    // Snapshots

    pub async fn create_snapshot_record(
        &self,
        workspace_id: Option<i64>,
        user_id: i64,
        repo_id: i64,
        name: String,
        description: String,
    ) -> Result<WorkspaceSnapshot> {
        let id = self
            .call(move |conn| {
                conn.execute(
                    "INSERT INTO workspace_snapshots
                        (workspace_id, user_id, repo_id, name, description, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        workspace_id,
                        user_id,
                        repo_id,
                        name,
                        description,
                        now_millis()
                    ],
                )?;
                Ok(conn.last_insert_rowid())
            })
            .await?;
        self.workspace_snapshot(id).await
    }

    pub async fn finish_snapshot_record(
        &self,
        id: i64,
        image_tag: String,
        size_bytes: i64,
    ) -> Result<WorkspaceSnapshot> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE workspace_snapshots SET image_tag = ?1, size_bytes = ?2 WHERE id = ?3",
                params![image_tag, size_bytes, id],
            )?;
            Ok(())
        })
        .await?;
        self.workspace_snapshot(id).await
    }

    pub async fn workspace_snapshot(&self, id: i64) -> Result<WorkspaceSnapshot> {
        self.call(move |conn| {
            conn.query_row(
                &format!("{SNAPSHOT_SELECT} WHERE s.id = ?1"),
                [id],
                snapshot_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn list_workspace_snapshots(
        &self,
        user_id: Option<i64>,
    ) -> Result<Vec<WorkspaceSnapshot>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{SNAPSHOT_SELECT} WHERE ?1 IS NULL OR s.user_id = ?1 ORDER BY s.id DESC"
            ))?;
            let rows = stmt.query_map([user_id], snapshot_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn delete_workspace_snapshot(&self, id: i64) -> Result<()> {
        self.call(move |conn| {
            match conn.execute("DELETE FROM workspace_snapshots WHERE id = ?1", [id])? {
                0 => Err(StoreError::NotFound),
                _ => Ok(()),
            }
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Tickets, sessions, Git token

    /// The owner and repository a workspace's Git token stands for. The token only works while
    /// the workspace exists.
    pub async fn workspace_git_token(&self, token_hash: String) -> Result<(User, i64)> {
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {USER_COLUMNS}, w.repo_id FROM workspaces w JOIN users u ON u.id = w.user_id
                     WHERE w.git_token_hash = ?1 AND u.disabled = 0"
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

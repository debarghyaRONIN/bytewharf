//! Roles, user groups, resource groups, role bindings, and settings.

use std::collections::{BTreeMap, HashMap};

use rusqlite::{Connection, OptionalExtension, Row, Transaction, params};
use serde::Serialize;

use super::{Result, Role, Store, StoreError, conflict, now_millis};
use crate::access::{Access, Perm, Perms, Scope, builtin};

/// The ids of the built-in roles, fixed by the migration that made them.
pub const READER_ROLE: i64 = 1;
pub const WRITER_ROLE: i64 = 2;
pub const ADMIN_ROLE: i64 = 3;

pub fn builtin_role_id(role: Role) -> Option<i64> {
    match role {
        Role::Reader => Some(READER_ROLE),
        Role::Writer => Some(WRITER_ROLE),
        Role::Admin => Some(ADMIN_ROLE),
        Role::None => None,
    }
}

/// SQL: binding `b` reaches user `u`, directly or through a group.
fn reaches(u: &str) -> String {
    format!(
        "(b.user_id = {u} OR b.group_id IN (SELECT gm.group_id FROM group_members gm WHERE gm.user_id = {u}))"
    )
}

/// SQL: binding `b` covers the whole of project `p`.
fn covers_project(p: &str) -> String {
    format!(
        "(b.scope = 'org'
          OR (b.scope = 'project' AND b.scope_id = {p})
          OR (b.scope = 'resource_group' AND b.scope_id IN
                (SELECT rgp.resource_group_id FROM resource_group_projects rgp WHERE rgp.project_id = {p})))"
    )
}

/// SQL: binding `b` is on one of project `p`'s repositories.
fn on_repo_of(p: &str) -> String {
    format!(
        "(b.scope = 'repo' AND b.scope_id IN (SELECT rr.id FROM repos rr WHERE rr.project_id = {p}))"
    )
}

/// SQL: role `r` lets its holders read.
const ROLE_READS: &str = "(r.builtin = 1 OR r.permissions LIKE '%\"read\"%')";
/// SQL: role `r` lets its holders manage a project's access.
const ROLE_MANAGES: &str = "(r.id = 3 OR r.permissions LIKE '%\"project.manage\"%')";

/// SQL: user `u` may see project `p`, through any binding (public projects and site admins are
/// handled by callers).
pub(crate) fn can_see_project(u: &str, p: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM role_bindings b JOIN roles r ON r.id = b.role_id
                  WHERE {} AND {ROLE_READS} AND ({} OR {}))",
        reaches(u),
        covers_project(p),
        on_repo_of(p)
    )
}

fn role_perms(builtin_role: bool, name: &str, permissions: &str) -> Perms {
    if builtin_role {
        return builtin(match name {
            "reader" => Role::Reader,
            "writer" => Role::Writer,
            "admin" => Role::Admin,
            _ => Role::None,
        });
    }
    let keys: Vec<String> = serde_json::from_str(permissions).unwrap_or_default();
    let mut p = Perms::NONE;
    for k in keys {
        if let Some(x) = Perm::parse(&k) {
            p.insert(x);
        }
    }
    p
}

// ---------------------------------------------------------------------------------------------
// Roles

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleDef {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub permissions: Perms,
    pub builtin: bool,
    /// How many bindings use it.
    pub bindings: i64,
}

fn role_def(r: &Row) -> rusqlite::Result<RoleDef> {
    let builtin: bool = r.get(4)?;
    let name: String = r.get(1)?;
    let perms: String = r.get(3)?;
    Ok(RoleDef {
        id: r.get(0)?,
        permissions: role_perms(builtin, &name, &perms),
        name,
        description: r.get(2)?,
        builtin,
        bindings: r.get(5)?,
    })
}

const ROLE_SELECT: &str = "SELECT r.id, r.name, r.description, r.permissions, r.builtin,
        (SELECT COUNT(*) FROM role_bindings b WHERE b.role_id = r.id) FROM roles r";

impl Store {
    pub async fn list_roles(&self) -> Result<Vec<RoleDef>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(&format!("{ROLE_SELECT} ORDER BY r.builtin DESC, r.id"))?;
            let rows = stmt.query_map([], role_def)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn role(&self, id: i64) -> Result<RoleDef> {
        self.call(move |conn| {
            conn.query_row(&format!("{ROLE_SELECT} WHERE r.id = ?1"), [id], role_def)
                .optional()?
                .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn role_by_name(&self, name: String) -> Result<RoleDef> {
        self.call(move |conn| {
            conn.query_row(
                &format!("{ROLE_SELECT} WHERE r.name = ?1"),
                [name],
                role_def,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Creates a custom role, or updates one when `id` is given. Built-in roles cannot change.
    pub async fn save_role(
        &self,
        id: Option<i64>,
        name: String,
        description: String,
        permissions: Perms,
    ) -> Result<RoleDef> {
        let json = serde_json::to_string(&permissions.keys()).unwrap_or_else(|_| "[]".into());
        let id = self
            .call(move |conn| match id {
                Some(id) => {
                    let n = conn
                        .execute(
                            "UPDATE roles SET name = ?1, description = ?2, permissions = ?3
                                  WHERE id = ?4 AND builtin = 0",
                            params![name, description, json, id],
                        )
                        .map_err(conflict)?;
                    if n == 0 {
                        return Err(StoreError::NotFound);
                    }
                    Ok(id)
                }
                None => {
                    conn.execute(
                        "INSERT INTO roles (name, description, permissions, created_at)
                             VALUES (?1, ?2, ?3, ?4)",
                        params![name, description, json, now_millis()],
                    )
                    .map_err(conflict)?;
                    Ok(conn.last_insert_rowid())
                }
            })
            .await?;
        self.role(id).await
    }

    /// Deletes a custom role and every binding that uses it, unless that would leave a
    /// project without anyone able to manage it.
    pub async fn delete_role(&self, id: i64) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let builtin: Option<bool> = tx
                .query_row("SELECT builtin FROM roles WHERE id = ?1", [id], |r| r.get(0))
                .optional()?;
            match builtin {
                None | Some(true) => return Err(StoreError::NotFound),
                Some(false) => {}
            }
            let projects: Vec<i64> = {
                let mut stmt = tx.prepare(
                    "SELECT DISTINCT scope_id FROM role_bindings WHERE scope = 'project' AND role_id = ?1",
                )?;
                stmt.query_map([id], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?
            };
            let before = manager_counts(&tx, &projects)?;
            tx.execute("DELETE FROM roles WHERE id = ?1", [id])?;
            check_managers(&tx, &before)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// User groups

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub id: i64,
    pub name: String,
    pub description: String,
    /// Membership follows this sign-in provider's group claims.
    pub provider: Option<String>,
    pub members: i64,
    pub created_at: i64,
}

const GROUP_SELECT: &str = "SELECT g.id, g.name, g.description, sp.slug,
        (SELECT COUNT(*) FROM group_members gm WHERE gm.group_id = g.id), g.created_at
    FROM groups g LEFT JOIN sso_providers sp ON sp.id = g.provider_id";

fn group_row(r: &Row) -> rusqlite::Result<Group> {
    Ok(Group {
        id: r.get(0)?,
        name: r.get(1)?,
        description: r.get(2)?,
        provider: r.get(3)?,
        members: r.get(4)?,
        created_at: r.get(5)?,
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupMember {
    pub user_id: i64,
    pub username: String,
    pub email: String,
}

impl Store {
    pub async fn list_groups(&self) -> Result<Vec<Group>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(&format!("{GROUP_SELECT} ORDER BY g.name"))?;
            let rows = stmt.query_map([], group_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn group_by_name(&self, name: String) -> Result<Group> {
        self.call(move |conn| {
            conn.query_row(
                &format!("{GROUP_SELECT} WHERE g.name = ?1"),
                [name],
                group_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn group(&self, id: i64) -> Result<Group> {
        self.call(move |conn| {
            conn.query_row(&format!("{GROUP_SELECT} WHERE g.id = ?1"), [id], group_row)
                .optional()?
                .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Creates a group, or updates one when `id` is given.
    pub async fn save_group(
        &self,
        id: Option<i64>,
        name: String,
        description: String,
        provider_id: Option<i64>,
    ) -> Result<Group> {
        let id = self
            .call(move |conn| match id {
                Some(id) => {
                    let n = conn
                        .execute(
                            "UPDATE groups SET name = ?1, description = ?2, provider_id = ?3 WHERE id = ?4",
                            params![name, description, provider_id, id],
                        )
                        .map_err(conflict)?;
                    if n == 0 {
                        Err(StoreError::NotFound)
                    } else {
                        Ok(id)
                    }
                }
                None => {
                    conn.execute(
                        "INSERT INTO groups (name, description, provider_id, created_at) VALUES (?1, ?2, ?3, ?4)",
                        params![name, description, provider_id, now_millis()],
                    )
                    .map_err(conflict)?;
                    Ok(conn.last_insert_rowid())
                }
            })
            .await?;
        self.group(id).await
    }

    pub async fn delete_group(&self, id: i64) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let before = manager_counts(&tx, &projects_bound(&tx, "group_id", id)?)?;
            if tx.execute("DELETE FROM groups WHERE id = ?1", [id])? == 0 {
                return Err(StoreError::NotFound);
            }
            check_managers(&tx, &before)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn group_members(&self, group_id: i64) -> Result<Vec<GroupMember>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT u.id, u.username, u.email FROM group_members gm JOIN users u ON u.id = gm.user_id
                  WHERE gm.group_id = ?1 ORDER BY u.username",
            )?;
            let rows = stmt.query_map([group_id], |r| {
                Ok(GroupMember { user_id: r.get(0)?, username: r.get(1)?, email: r.get(2)? })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn add_group_member(&self, group_id: i64, user_id: i64) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "INSERT OR IGNORE INTO group_members (group_id, user_id) VALUES (?1, ?2)",
                params![group_id, user_id],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn remove_group_member(&self, group_id: i64, user_id: i64) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let before = manager_counts(&tx, &projects_bound(&tx, "group_id", group_id)?)?;
            if tx.execute(
                "DELETE FROM group_members WHERE group_id = ?1 AND user_id = ?2",
                params![group_id, user_id],
            )? == 0
            {
                return Err(StoreError::NotFound);
            }
            check_managers(&tx, &before)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// The groups a user is in.
    pub async fn user_groups(&self, user_id: i64) -> Result<Vec<Group>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{GROUP_SELECT} WHERE g.id IN (SELECT group_id FROM group_members WHERE user_id = ?1) ORDER BY g.name"
            ))?;
            let rows = stmt.query_map([user_id], group_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Makes a user's membership of the groups that follow `provider_id` match the group names
    /// the provider sent. With `create`, groups it names that do not exist yet are made.
    /// Groups that do not follow the provider are left alone.
    pub async fn sync_provider_groups(
        &self,
        user_id: i64,
        provider_id: i64,
        names: Vec<String>,
        create: bool,
    ) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let wanted: Vec<String> = names.iter().map(|n| n.to_lowercase()).collect();
            if create {
                for name in &names {
                    tx.execute(
                        "INSERT INTO groups (name, description, provider_id, created_at)
                         VALUES (?1, 'Synced from sign-in', ?2, ?3) ON CONFLICT (name) DO NOTHING",
                        params![name, provider_id, now_millis()],
                    )?;
                }
            }
            let linked: Vec<(i64, String)> = {
                let mut stmt = tx.prepare("SELECT id, name FROM groups WHERE provider_id = ?1")?;
                stmt.query_map([provider_id], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?
            };
            for (id, name) in linked {
                if wanted.contains(&name.to_lowercase()) {
                    tx.execute(
                        "INSERT OR IGNORE INTO group_members (group_id, user_id) VALUES (?1, ?2)",
                        params![id, user_id],
                    )?;
                } else {
                    tx.execute(
                        "DELETE FROM group_members WHERE group_id = ?1 AND user_id = ?2",
                        params![id, user_id],
                    )?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// Resource groups

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceGroup {
    pub id: i64,
    pub name: String,
    pub description: String,
    /// Slugs of the projects in it.
    pub projects: Vec<String>,
    pub created_at: i64,
}

fn load_resource_groups(conn: &Connection, id: Option<i64>) -> Result<Vec<ResourceGroup>> {
    let mut stmt = conn.prepare(
        "SELECT id, name, description, created_at FROM resource_groups
          WHERE ?1 IS NULL OR id = ?1 ORDER BY name",
    )?;
    let mut groups: Vec<ResourceGroup> = stmt
        .query_map([id], |r| {
            Ok(ResourceGroup {
                id: r.get(0)?,
                name: r.get(1)?,
                description: r.get(2)?,
                projects: Vec::new(),
                created_at: r.get(3)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut stmt = conn.prepare(
        "SELECT p.slug FROM resource_group_projects rgp JOIN projects p ON p.id = rgp.project_id
          WHERE rgp.resource_group_id = ?1 ORDER BY p.slug",
    )?;
    for g in &mut groups {
        g.projects = stmt
            .query_map([g.id], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
    }
    Ok(groups)
}

impl Store {
    pub async fn list_resource_groups(&self) -> Result<Vec<ResourceGroup>> {
        self.call(|conn| load_resource_groups(conn, None)).await
    }

    pub async fn resource_group(&self, id: i64) -> Result<ResourceGroup> {
        self.call(move |conn| {
            load_resource_groups(conn, Some(id))?
                .pop()
                .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Creates a resource group, or updates one when `id` is given, with these projects in it.
    pub async fn save_resource_group(
        &self,
        id: Option<i64>,
        name: String,
        description: String,
        project_ids: Vec<i64>,
    ) -> Result<ResourceGroup> {
        let id = self
            .call(move |conn| {
                let tx = conn.transaction()?;
                let id = match id {
                    Some(id) => {
                        let n = tx
                            .execute(
                                "UPDATE resource_groups SET name = ?1, description = ?2 WHERE id = ?3",
                                params![name, description, id],
                            )
                            .map_err(conflict)?;
                        if n == 0 {
                            return Err(StoreError::NotFound);
                        }
                        id
                    }
                    None => {
                        tx.execute(
                            "INSERT INTO resource_groups (name, description, created_at) VALUES (?1, ?2, ?3)",
                            params![name, description, now_millis()],
                        )
                        .map_err(conflict)?;
                        tx.last_insert_rowid()
                    }
                };
                tx.execute(
                    "DELETE FROM resource_group_projects WHERE resource_group_id = ?1",
                    [id],
                )?;
                for p in &project_ids {
                    tx.execute(
                        "INSERT OR IGNORE INTO resource_group_projects (resource_group_id, project_id) VALUES (?1, ?2)",
                        params![id, p],
                    )?;
                }
                tx.commit()?;
                Ok(id)
            })
            .await?;
        self.resource_group(id).await
    }

    pub async fn delete_resource_group(&self, id: i64) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            if tx.execute("DELETE FROM resource_groups WHERE id = ?1", [id])? == 0 {
                return Err(StoreError::NotFound);
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// Role bindings

/// Who a binding is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subject {
    User(i64),
    Group(i64),
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Binding {
    pub id: i64,
    pub scope: Scope,
    pub scope_id: i64,
    /// The organization, resource group, `project` or `project/repo` it applies to.
    pub scope_name: String,
    /// `user` or `group`.
    pub subject_kind: &'static str,
    pub subject_id: i64,
    pub subject_name: String,
    pub role_id: i64,
    pub role: String,
    pub created_at: i64,
}

const BINDING_SELECT: &str = "SELECT b.id, b.scope, b.scope_id,
        CASE b.scope
            WHEN 'org' THEN 'organization'
            WHEN 'resource_group' THEN (SELECT name FROM resource_groups WHERE id = b.scope_id)
            WHEN 'project' THEN (SELECT slug FROM projects WHERE id = b.scope_id)
            ELSE (SELECT p.slug || '/' || rr.slug FROM repos rr JOIN projects p ON p.id = rr.project_id WHERE rr.id = b.scope_id)
        END,
        b.user_id, b.group_id, COALESCE(u.username, g.name), b.role_id, r.name, b.created_at
    FROM role_bindings b
    JOIN roles r ON r.id = b.role_id
    LEFT JOIN users u ON u.id = b.user_id
    LEFT JOIN groups g ON g.id = b.group_id";

fn binding_row(r: &Row) -> rusqlite::Result<Binding> {
    let user: Option<i64> = r.get(4)?;
    let group: Option<i64> = r.get(5)?;
    Ok(Binding {
        id: r.get(0)?,
        scope: Scope::parse(&r.get::<_, String>(1)?).unwrap_or(Scope::Org),
        scope_id: r.get(2)?,
        scope_name: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        subject_kind: if user.is_some() { "user" } else { "group" },
        subject_id: user.or(group).unwrap_or(0),
        subject_name: r.get(6)?,
        role_id: r.get(7)?,
        role: r.get(8)?,
        created_at: r.get(9)?,
    })
}

/// How many bindings on project `p` itself let someone manage it.
fn managers(tx: &Transaction, project_id: i64) -> Result<i64> {
    Ok(tx.query_row(
        &format!(
            "SELECT COUNT(*) FROM role_bindings b JOIN roles r ON r.id = b.role_id
              WHERE b.scope = 'project' AND b.scope_id = ?1 AND {ROLE_MANAGES}
                AND (b.user_id IS NOT NULL
                     OR EXISTS (SELECT 1 FROM group_members gm WHERE gm.group_id = b.group_id))"
        ),
        [project_id],
        |r| r.get(0),
    )?)
}

/// The projects that have a project-scope binding for a user or group (`column` is `user_id`
/// or `group_id`), whose managers a change could remove.
fn projects_bound(tx: &Transaction, column: &str, id: i64) -> Result<Vec<i64>> {
    let mut stmt = tx.prepare(&format!(
        "SELECT DISTINCT scope_id FROM role_bindings WHERE scope = 'project' AND {column} = ?1"
    ))?;
    Ok(stmt
        .query_map([id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

/// How many managers each project has now, to compare with after a change.
fn manager_counts(tx: &Transaction, projects: &[i64]) -> Result<Vec<(i64, i64)>> {
    projects
        .iter()
        .map(|&p| Ok((p, managers(tx, p)?)))
        .collect()
}

/// Refuses a change that left a project that had someone able to manage it with nobody.
/// (Projects managed only through the organization or a resource group have no project
/// managers to lose, and never block anything.)
fn check_managers(tx: &Transaction, before: &[(i64, i64)]) -> Result<()> {
    for &(p, had) in before {
        if had > 0 && managers(tx, p)? == 0 {
            return Err(StoreError::LastAdmin);
        }
    }
    Ok(())
}

impl Store {
    /// The bindings at one scope, or every binding of one kind of scope when `scope_id` is None.
    pub async fn list_bindings(&self, scope: Scope, scope_id: Option<i64>) -> Result<Vec<Binding>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{BINDING_SELECT} WHERE b.scope = ?1 AND (?2 IS NULL OR b.scope_id = ?2)
                  ORDER BY b.user_id IS NULL, COALESCE(u.username, g.name)"
            ))?;
            let rows = stmt.query_map(params![scope.as_str(), scope_id], binding_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Every binding that reaches a user, directly or through their groups.
    pub async fn user_bindings(&self, user_id: i64) -> Result<Vec<Binding>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{BINDING_SELECT} WHERE {} ORDER BY b.scope, b.scope_id",
                reaches("?1")
            ))?;
            let rows = stmt.query_map([user_id], binding_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Gives a user or group a role at a scope, replacing the role they had there.
    pub async fn set_binding(
        &self,
        scope: Scope,
        scope_id: i64,
        subject: Subject,
        role_id: i64,
    ) -> Result<Binding> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let (user_id, group_id) = match subject {
                Subject::User(u) => (Some(u), None),
                Subject::Group(g) => (None, Some(g)),
            };
            let before = if scope == Scope::Project {
                manager_counts(&tx, &[scope_id])?
            } else {
                Vec::new()
            };
            tx.execute(
                "DELETE FROM role_bindings WHERE scope = ?1 AND scope_id = ?2
                   AND COALESCE(user_id, 0) = COALESCE(?3, 0) AND COALESCE(group_id, 0) = COALESCE(?4, 0)",
                params![scope.as_str(), scope_id, user_id, group_id],
            )?;
            tx.execute(
                "INSERT INTO role_bindings (scope, scope_id, user_id, group_id, role_id, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![scope.as_str(), scope_id, user_id, group_id, role_id, now_millis()],
            )?;
            let id = tx.last_insert_rowid();
            check_managers(&tx, &before)?;
            let b = tx.query_row(&format!("{BINDING_SELECT} WHERE b.id = ?1"), [id], binding_row)?;
            tx.commit()?;
            Ok(b)
        })
        .await
    }

    /// Removes a binding, which must be at the given scope.
    pub async fn remove_binding(&self, scope: Scope, scope_id: Option<i64>, id: i64) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let at: Option<i64> = tx
                .query_row(
                    "SELECT scope_id FROM role_bindings WHERE id = ?1 AND scope = ?2",
                    params![id, scope.as_str()],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(at) = at.filter(|at| scope_id.is_none_or(|s| s == *at)) else {
                return Err(StoreError::NotFound);
            };
            let before = manager_counts(&tx, &[at])?;
            tx.execute("DELETE FROM role_bindings WHERE id = ?1", [id])?;
            check_managers(&tx, &before)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    /// What a user may do in a project, from every binding that reaches them, and in one of
    /// its repositories when `repo_id` is given.
    pub async fn project_access(
        &self,
        user_id: i64,
        project_id: i64,
        repo_id: Option<i64>,
    ) -> Result<Access> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT b.scope, b.scope_id, r.builtin, r.name, r.permissions
                   FROM role_bindings b JOIN roles r ON r.id = b.role_id
                  WHERE {} AND ({} OR {})",
                reaches("?1"),
                covers_project("?2"),
                on_repo_of("?2")
            ))?;
            let mut access = Access::default();
            let mut rows = stmt.query(params![user_id, project_id])?;
            while let Some(r) = rows.next()? {
                let scope: String = r.get(0)?;
                let scope_id: i64 = r.get(1)?;
                let perms = role_perms(r.get(2)?, &r.get::<_, String>(3)?, &r.get::<_, String>(4)?)
                    .project_only();
                if scope == "repo" {
                    if perms.has(Perm::Read) {
                        access.limited = true;
                    }
                    if repo_id != Some(scope_id) {
                        continue;
                    }
                }
                access.perms = access.perms.union(perms);
            }
            Ok(access)
        })
        .await
    }

    /// The organization permissions a user holds through organization-scope bindings.
    /// Every permission a group's members receive through its role bindings, at any scope.
    pub async fn group_binding_perms(&self, group_id: i64) -> Result<Perms> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT r.builtin, r.name, r.permissions FROM role_bindings b
                 JOIN roles r ON r.id = b.role_id WHERE b.group_id = ?1",
            )?;
            let mut perms = Perms::NONE;
            let mut rows = stmt.query([group_id])?;
            while let Some(r) = rows.next()? {
                perms = perms.union(role_perms(
                    r.get(0)?,
                    &r.get::<_, String>(1)?,
                    &r.get::<_, String>(2)?,
                ));
            }
            Ok(perms)
        })
        .await
    }

    pub async fn org_perms(&self, user_id: i64) -> Result<Perms> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT r.builtin, r.name, r.permissions FROM role_bindings b JOIN roles r ON r.id = b.role_id
                  WHERE b.scope = 'org' AND {}",
                reaches("?1")
            ))?;
            let mut perms = Perms::NONE;
            let mut rows = stmt.query([user_id])?;
            while let Some(r) = rows.next()? {
                perms = perms.union(role_perms(r.get(0)?, &r.get::<_, String>(1)?, &r.get::<_, String>(2)?));
            }
            Ok(perms)
        })
        .await
    }

    /// Everyone holding `perm` in a project (or one of its repositories), with their username,
    /// through bindings that reach them directly or through groups.
    pub async fn users_with(
        &self,
        project_id: i64,
        repo_id: Option<i64>,
        perm: Perm,
    ) -> Result<Vec<(i64, String)>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT u.id, u.username, r.builtin, r.name, r.permissions
                   FROM role_bindings b JOIN roles r ON r.id = b.role_id
                   JOIN users u ON u.id = b.user_id
                       OR u.id IN (SELECT gm.user_id FROM group_members gm WHERE gm.group_id = b.group_id)
                  WHERE u.disabled = 0 AND ({} OR (b.scope = 'repo' AND b.scope_id = ?2))",
                covers_project("?1")
            ))?;
            let mut by_user: BTreeMap<String, (i64, Perms)> = BTreeMap::new();
            let mut rows = stmt.query(params![project_id, repo_id])?;
            while let Some(r) = rows.next()? {
                let perms = role_perms(r.get(2)?, &r.get::<_, String>(3)?, &r.get::<_, String>(4)?);
                let e = by_user.entry(r.get(1)?).or_insert((r.get(0)?, Perms::NONE));
                e.1 = e.1.union(perms);
            }
            Ok(by_user
                .into_iter()
                .filter(|(_, (_, p))| p.has(perm))
                .map(|(name, (id, _))| (id, name))
                .collect())
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// Settings

impl Store {
    pub async fn settings(&self) -> Result<HashMap<String, serde_json::Value>> {
        self.call(|conn| {
            let mut stmt = conn.prepare("SELECT key, value FROM settings")?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            let mut out = HashMap::new();
            for row in rows {
                let (k, v) = row?;
                if let Ok(v) = serde_json::from_str(&v) {
                    out.insert(k, v);
                }
            }
            Ok(out)
        })
        .await
    }

    /// Sets organization settings; a null value removes the setting.
    pub async fn set_settings(&self, values: Vec<(String, serde_json::Value)>) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            for (k, v) in values {
                if v.is_null() {
                    tx.execute("DELETE FROM settings WHERE key = ?1", [k])?;
                } else {
                    tx.execute(
                        "INSERT INTO settings (key, value) VALUES (?1, ?2)
                         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                        params![k, v.to_string()],
                    )?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn project_settings(
        &self,
        project_id: i64,
    ) -> Result<HashMap<String, serde_json::Value>> {
        self.call(move |conn| {
            let mut stmt =
                conn.prepare("SELECT key, value FROM project_settings WHERE project_id = ?1")?;
            let rows = stmt.query_map([project_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            let mut out = HashMap::new();
            for row in rows {
                let (k, v) = row?;
                if let Ok(v) = serde_json::from_str(&v) {
                    out.insert(k, v);
                }
            }
            Ok(out)
        })
        .await
    }

    /// Sets a project's overrides; a null value goes back to the organization's setting.
    pub async fn set_project_settings(
        &self,
        project_id: i64,
        values: Vec<(String, serde_json::Value)>,
    ) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            for (k, v) in values {
                if v.is_null() {
                    tx.execute(
                        "DELETE FROM project_settings WHERE project_id = ?1 AND key = ?2",
                        params![project_id, k],
                    )?;
                } else {
                    tx.execute(
                        "INSERT INTO project_settings (project_id, key, value) VALUES (?1, ?2, ?3)
                         ON CONFLICT (project_id, key) DO UPDATE SET value = excluded.value",
                        params![project_id, k, v.to_string()],
                    )?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }
}

//! Store operations for Phase 32: release management, calendars/freezes, approvals, impact
//! analysis, orchestration, and rollback.

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Result, Store, StoreError, now_millis};
use crate::releases::analyze_change_impact;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseRecord {
    pub id: i64,
    pub project_id: i64,
    pub repo_id: Option<i64>,
    pub version: String,
    pub title: String,
    pub target_branch: String,
    pub commit_sha: String,
    pub previous_version: String,
    pub release_notes: String,
    pub artifacts: Value,
    pub environments: Value,
    pub current_stage: String,
    pub status: String,
    pub requires_approval: bool,
    pub required_approvals: i64,
    pub change_ticket_provider: String,
    pub change_ticket_ref: String,
    pub impact_score: f64,
    pub impact_report: Value,
    pub scheduled_at: Option<i64>,
    pub created_by: Option<i64>,
    pub created_at: i64,
    pub released_at: Option<i64>,
    pub rolled_back_to_id: Option<i64>,
}

pub struct NewReleaseRecord {
    pub project_id: i64,
    pub repo_id: Option<i64>,
    pub version: String,
    pub title: String,
    pub target_branch: String,
    pub commit_sha: String,
    pub previous_version: String,
    pub release_notes: String,
    pub artifacts: Value,
    pub environments: Value,
    pub requires_approval: bool,
    pub required_approvals: i64,
    pub change_ticket_provider: String,
    pub change_ticket_ref: String,
    pub scheduled_at: Option<i64>,
    pub created_by: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseApproval {
    pub id: i64,
    pub project_id: i64,
    pub release_id: i64,
    pub approver_id: Option<i64>,
    pub decision: String,
    pub comment: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseCalendarWindow {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub kind: String,
    pub environment: String,
    pub starts_at: i64,
    pub ends_at: i64,
    pub reason: String,
    pub created_by: Option<i64>,
    pub created_at: i64,
}

pub struct NewReleaseWindow {
    pub project_id: i64,
    pub name: String,
    pub kind: String,
    pub environment: String,
    pub starts_at: i64,
    pub ends_at: i64,
    pub reason: String,
    pub created_by: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseEvent {
    pub id: i64,
    pub project_id: i64,
    pub release_id: i64,
    pub actor_id: Option<i64>,
    pub action: String,
    pub detail: String,
    pub created_at: i64,
}

fn rel_row(r: &Row) -> rusqlite::Result<ReleaseRecord> {
    let art_s: String = r.get(9)?;
    let env_s: String = r.get(10)?;
    let imp_s: String = r.get(18)?;
    Ok(ReleaseRecord {
        id: r.get(0)?,
        project_id: r.get(1)?,
        repo_id: r.get(2)?,
        version: r.get(3)?,
        title: r.get(4)?,
        target_branch: r.get(5)?,
        commit_sha: r.get(6)?,
        previous_version: r.get(7)?,
        release_notes: r.get(8)?,
        artifacts: serde_json::from_str(&art_s).unwrap_or_else(|_| json!([])),
        environments: serde_json::from_str(&env_s).unwrap_or_else(|_| json!([])),
        current_stage: r.get(11)?,
        status: r.get(12)?,
        requires_approval: r.get::<_, i64>(13)? != 0,
        required_approvals: r.get(14)?,
        change_ticket_provider: r.get(15)?,
        change_ticket_ref: r.get(16)?,
        impact_score: r.get(17)?,
        impact_report: serde_json::from_str(&imp_s).unwrap_or_else(|_| json!({})),
        scheduled_at: r.get(19)?,
        created_by: r.get(20)?,
        created_at: r.get(21)?,
        released_at: r.get(22)?,
        rolled_back_to_id: r.get(23)?,
    })
}

const REL_COLS: &str = "id, project_id, repo_id, version, title, target_branch, commit_sha, previous_version, release_notes, artifacts_json, environments_json, current_stage, status, requires_approval, required_approvals, change_ticket_provider, change_ticket_ref, impact_score, impact_report_json, scheduled_at, created_by, created_at, released_at, rolled_back_to_id";

impl Store {
    pub async fn create_release_record(
        &self,
        input: NewReleaseRecord,
        changed_files_hint: i64,
    ) -> Result<ReleaseRecord> {
        self.call(move |conn| {
            let now = now_millis();
            let tier1: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM catalog_entities WHERE project_id = ?1 AND tier = 'tier-1'",
                    [input.project_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let deps: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM catalog_dependencies WHERE project_id = ?1",
                    [input.project_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let open_inc: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM obs_incidents WHERE project_id = ?1 AND status != 'resolved'",
                    [input.project_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let crit_vulns: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM security_findings WHERE project_id = ?1 AND status = 'open' AND severity = 'critical'",
                    [input.project_id],
                    |r| r.get(0),
                )
                .unwrap_or(0);

            let (impact_score, impact_report) = analyze_change_impact(
                tier1,
                deps,
                open_inc,
                crit_vulns,
                changed_files_hint,
            );

            let art_s = serde_json::to_string(&input.artifacts).unwrap_or_else(|_| "[]".into());
            let env_s =
                serde_json::to_string(&input.environments).unwrap_or_else(|_| "[]".into());
            let imp_s = serde_json::to_string(&impact_report).unwrap_or_else(|_| "{}".into());
            let init_status = if input.requires_approval {
                "pending_approval"
            } else {
                "draft"
            };
            conn.execute(
                "INSERT INTO releases (project_id, repo_id, version, title, target_branch, commit_sha, previous_version, release_notes, artifacts_json, environments_json, current_stage, status, requires_approval, required_approvals, change_ticket_provider, change_ticket_ref, impact_score, impact_report_json, scheduled_at, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, '', ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
                params![
                    input.project_id,
                    input.repo_id,
                    input.version,
                    input.title,
                    input.target_branch,
                    input.commit_sha,
                    input.previous_version,
                    input.release_notes,
                    art_s,
                    env_s,
                    init_status,
                    i64::from(input.requires_approval),
                    input.required_approvals.max(1),
                    input.change_ticket_provider,
                    input.change_ticket_ref,
                    impact_score,
                    imp_s,
                    input.scheduled_at,
                    input.created_by,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            let _ = conn.execute(
                "INSERT INTO release_events (project_id, release_id, actor_id, action, detail, created_at)
                 VALUES (?1, ?2, ?3, 'created', ?4, ?5)",
                params![
                    input.project_id,
                    id,
                    input.created_by,
                    format!("Created release {} (impact {impact_score})", input.version),
                    now
                ],
            );
            conn.query_row(
                &format!("SELECT {REL_COLS} FROM releases WHERE id = ?1"),
                [id],
                rel_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_releases(&self, project_id: i64) -> Result<Vec<ReleaseRecord>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {REL_COLS} FROM releases WHERE project_id = ?1 ORDER BY id DESC"
            ))?;
            let rows = stmt.query_map([project_id], rel_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_release(&self, project_id: i64, id: i64) -> Result<ReleaseRecord> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {REL_COLS} FROM releases WHERE project_id = ?1 AND id = ?2"),
                params![project_id, id],
                rel_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn approve_release(
        &self,
        project_id: i64,
        release_id: i64,
        approver_id: Option<i64>,
        decision: String,
        comment: String,
    ) -> Result<ReleaseRecord> {
        self.call(move |conn| {
            let now = now_millis();
            let rel = conn
                .query_row(
                    &format!("SELECT {REL_COLS} FROM releases WHERE project_id = ?1 AND id = ?2"),
                    params![project_id, release_id],
                    rel_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;

            conn.execute(
                "INSERT INTO release_approvals (project_id, release_id, approver_id, decision, comment, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![project_id, release_id, approver_id, decision, comment, now],
            )?;
            if decision == "rejected" {
                conn.execute(
                    "UPDATE releases SET status = 'cancelled' WHERE id = ?1",
                    [release_id],
                )?;
            } else {
                let approved_count: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM release_approvals WHERE release_id = ?1 AND decision = 'approved'",
                    [release_id],
                    |r| r.get(0),
                )?;
                if approved_count >= rel.required_approvals {
                    conn.execute(
                        "UPDATE releases SET status = 'approved' WHERE id = ?1",
                        [release_id],
                    )?;
                }
            }
            let _ = conn.execute(
                "INSERT INTO release_events (project_id, release_id, actor_id, action, detail, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![project_id, release_id, approver_id, decision, comment, now],
            );
            conn.query_row(
                &format!("SELECT {REL_COLS} FROM releases WHERE id = ?1"),
                [release_id],
                rel_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn create_release_calendar_window(
        &self,
        input: NewReleaseWindow,
    ) -> Result<ReleaseCalendarWindow> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO release_calendar_windows (project_id, name, kind, environment, starts_at, ends_at, reason, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    input.project_id,
                    input.name,
                    input.kind,
                    input.environment,
                    input.starts_at,
                    input.ends_at,
                    input.reason,
                    input.created_by,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, name, kind, environment, starts_at, ends_at, reason, created_by, created_at
                 FROM release_calendar_windows WHERE id = ?1",
                [id],
                |r| {
                    Ok(ReleaseCalendarWindow {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        name: r.get(2)?,
                        kind: r.get(3)?,
                        environment: r.get(4)?,
                        starts_at: r.get(5)?,
                        ends_at: r.get(6)?,
                        reason: r.get(7)?,
                        created_by: r.get(8)?,
                        created_at: r.get(9)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_release_calendar_windows(
        &self,
        project_id: i64,
    ) -> Result<Vec<ReleaseCalendarWindow>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, name, kind, environment, starts_at, ends_at, reason, created_by, created_at
                 FROM release_calendar_windows WHERE project_id = ?1 ORDER BY starts_at ASC",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                Ok(ReleaseCalendarWindow {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    name: r.get(2)?,
                    kind: r.get(3)?,
                    environment: r.get(4)?,
                    starts_at: r.get(5)?,
                    ends_at: r.get(6)?,
                    reason: r.get(7)?,
                    created_by: r.get(8)?,
                    created_at: r.get(9)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn promote_release_stage(
        &self,
        project_id: i64,
        release_id: i64,
        target_env: String,
        actor_id: Option<i64>,
        bypass_freeze: bool,
    ) -> Result<ReleaseRecord> {
        self.call(move |conn| {
            let now = now_millis();
            let rel = conn
                .query_row(
                    &format!("SELECT {REL_COLS} FROM releases WHERE project_id = ?1 AND id = ?2"),
                    params![project_id, release_id],
                    rel_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            if rel.requires_approval && rel.status == "pending_approval" {
                return Err(StoreError::Conflict);
            }
            if !bypass_freeze {
                let freeze_name: Option<String> = conn
                    .query_row(
                        "SELECT name FROM release_calendar_windows
                         WHERE project_id = ?1 AND kind = 'freeze'
                           AND (environment = ?2 OR environment = 'all')
                           AND starts_at <= ?3 AND ends_at >= ?3 LIMIT 1",
                        params![project_id, target_env, now],
                        |r| r.get(0),
                    )
                    .optional()?;
                if freeze_name.is_some() {
                    conn.execute(
                        "UPDATE releases SET status = 'frozen' WHERE id = ?1",
                        [release_id],
                    )?;
                    return Err(StoreError::Conflict);
                }
            }
            let envs: Vec<String> =
                serde_json::from_value(rel.environments.clone()).unwrap_or_default();
            let is_last = envs
                .last()
                .map(|last| last.eq_ignore_ascii_case(&target_env))
                .unwrap_or(true);
            let new_status = if is_last { "released" } else { "releasing" };
            let released_at = if is_last { Some(now) } else { rel.released_at };
            conn.execute(
                "UPDATE releases SET current_stage = ?1, status = ?2, released_at = ?3 WHERE id = ?4",
                params![target_env, new_status, released_at, release_id],
            )?;
            let _ = conn.execute(
                "INSERT INTO release_events (project_id, release_id, actor_id, action, detail, created_at)
                 VALUES (?1, ?2, ?3, 'promoted', ?4, ?5)",
                params![
                    project_id,
                    release_id,
                    actor_id,
                    format!("Promoted {} to {target_env} ({new_status})", rel.version),
                    now
                ],
            );
            conn.query_row(
                &format!("SELECT {REL_COLS} FROM releases WHERE id = ?1"),
                [release_id],
                rel_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn rollback_release(
        &self,
        project_id: i64,
        release_id: i64,
        target_release_id: Option<i64>,
        actor_id: Option<i64>,
        reason: String,
    ) -> Result<ReleaseRecord> {
        self.call(move |conn| {
            let now = now_millis();
            let _rel = conn
                .query_row(
                    &format!("SELECT {REL_COLS} FROM releases WHERE project_id = ?1 AND id = ?2"),
                    params![project_id, release_id],
                    rel_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            let fallback_id: Option<i64> = match target_release_id {
                Some(tid) => Some(tid),
                None => conn
                    .query_row(
                        "SELECT id FROM releases WHERE project_id = ?1 AND id < ?2 AND status = 'released' ORDER BY id DESC LIMIT 1",
                        params![project_id, release_id],
                        |r| r.get(0),
                    )
                    .optional()?,
            };
            conn.execute(
                "UPDATE releases SET status = 'rolled_back', rolled_back_to_id = ?1 WHERE id = ?2",
                params![fallback_id, release_id],
            )?;
            let _ = conn.execute(
                "INSERT INTO release_events (project_id, release_id, actor_id, action, detail, created_at)
                 VALUES (?1, ?2, ?3, 'rolled_back', ?4, ?5)",
                params![project_id, release_id, actor_id, reason, now],
            );
            conn.query_row(
                &format!("SELECT {REL_COLS} FROM releases WHERE id = ?1"),
                [release_id],
                rel_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_release_events(
        &self,
        project_id: i64,
        release_id: i64,
    ) -> Result<Vec<ReleaseEvent>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, release_id, actor_id, action, detail, created_at
                 FROM release_events WHERE project_id = ?1 AND release_id = ?2 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map(params![project_id, release_id], |r| {
                Ok(ReleaseEvent {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    release_id: r.get(2)?,
                    actor_id: r.get(3)?,
                    action: r.get(4)?,
                    detail: r.get(5)?,
                    created_at: r.get(6)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }
}

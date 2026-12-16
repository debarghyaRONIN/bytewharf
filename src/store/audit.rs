//! The audit trail: an append-only, hash-chained log of who did what.
//!
//! Each event's hash is SHA-256 over the previous event's hash and the event's own fields, so
//! changing, removing or reordering any stored event breaks every hash after it. The database
//! also refuses updates and deletes of audit rows (see the migration's triggers).

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::{Result, Store, now_millis};

/// The hash before the first event.
pub const AUDIT_GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct AuditInput {
    pub actor_id: Option<i64>,
    /// Username, or a description such as `anonymous` or `runner`.
    pub actor: String,
    pub action: String,
    pub target: String,
    pub project_id: Option<i64>,
    pub ip: String,
    pub status: u16,
    pub details: serde_json::Value,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub id: i64,
    pub at: i64,
    pub actor_id: Option<i64>,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub project_id: Option<i64>,
    pub project: Option<String>,
    pub ip: String,
    pub status: u16,
    pub details: serde_json::Value,
    pub prev_hash: String,
    pub hash: String,
}

/// What an audit check found.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditVerification {
    pub events: i64,
    pub intact: bool,
    /// The first event whose hash or link does not check out.
    pub first_broken: Option<i64>,
    pub last_hash: String,
}

#[allow(clippy::too_many_arguments)]
pub fn audit_hash(
    prev: &str,
    id: i64,
    at: i64,
    actor_id: Option<i64>,
    actor: &str,
    action: &str,
    target: &str,
    project_id: Option<i64>,
    ip: &str,
    status: u16,
    details: &str,
) -> String {
    // A JSON array gives every field an unambiguous boundary.
    let fields = serde_json::json!([
        prev, id, at, actor_id, actor, action, target, project_id, ip, status, details
    ]);
    hex::encode(Sha256::digest(fields.to_string().as_bytes()))
}

const EVENT_SELECT: &str =
    "SELECT e.id, e.at, e.actor_id, e.actor, e.action, e.target, e.project_id,
        p.slug, e.ip, e.status, e.details, e.prev_hash, e.hash
    FROM audit_events e LEFT JOIN projects p ON p.id = e.project_id";

fn event_row(r: &Row) -> rusqlite::Result<AuditEvent> {
    Ok(AuditEvent {
        id: r.get(0)?,
        at: r.get(1)?,
        actor_id: r.get(2)?,
        actor: r.get(3)?,
        action: r.get(4)?,
        target: r.get(5)?,
        project_id: r.get(6)?,
        project: r.get(7)?,
        ip: r.get(8)?,
        status: r.get(9)?,
        details: serde_json::from_str(&r.get::<_, String>(10)?).unwrap_or_default(),
        prev_hash: r.get(11)?,
        hash: r.get(12)?,
    })
}

#[derive(Default)]
pub struct AuditFilter {
    pub project_id: Option<i64>,
    pub actor: Option<String>,
    /// Actions starting with this.
    pub action: Option<String>,
    /// Events before this id, for paging back.
    pub before: Option<i64>,
    pub since: Option<i64>,
    pub limit: i64,
}

impl Store {
    pub async fn append_audit(&self, e: AuditInput) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let last: Option<(i64, String)> = tx
                .query_row(
                    "SELECT id, hash FROM audit_events ORDER BY id DESC LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let (id, prev) = match last {
                Some((id, hash)) => (id + 1, hash),
                None => (1, AUDIT_GENESIS.to_string()),
            };
            let at = now_millis();
            let details = e.details.to_string();
            let hash = audit_hash(
                &prev, id, at, e.actor_id, &e.actor, &e.action, &e.target, e.project_id, &e.ip,
                e.status, &details,
            );
            tx.execute(
                "INSERT INTO audit_events (id, at, actor_id, actor, action, target, project_id, ip, status,
                        details, prev_hash, hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    id, at, e.actor_id, e.actor, e.action, e.target, e.project_id, e.ip, e.status,
                    details, prev, hash
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn list_audit(&self, f: AuditFilter) -> Result<Vec<AuditEvent>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{EVENT_SELECT}
                  WHERE (?1 IS NULL OR e.project_id = ?1)
                    AND (?2 IS NULL OR e.actor = ?2)
                    AND (?3 IS NULL OR substr(e.action, 1, length(?3)) = ?3)
                    AND (?4 IS NULL OR e.id < ?4)
                    AND (?5 IS NULL OR e.at >= ?5)
                  ORDER BY e.id DESC LIMIT ?6"
            ))?;
            let rows = stmt.query_map(
                params![f.project_id, f.actor, f.action, f.before, f.since, f.limit],
                event_row,
            )?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Walks the whole chain, recomputing every hash.
    pub async fn verify_audit(&self) -> Result<AuditVerification> {
        self.call(|conn| {
            let mut stmt = conn.prepare(&format!("{EVENT_SELECT} ORDER BY e.id"))?;
            let mut rows = stmt.query([])?;
            let mut prev = AUDIT_GENESIS.to_string();
            let mut expected_id = 1;
            let mut events = 0;
            let mut first_broken = None;
            while let Some(r) = rows.next()? {
                let e = event_row(r)?;
                let details: String = r.get(10)?;
                events += 1;
                if first_broken.is_some() {
                    continue;
                }
                let hash = audit_hash(
                    &prev,
                    e.id,
                    e.at,
                    e.actor_id,
                    &e.actor,
                    &e.action,
                    &e.target,
                    e.project_id,
                    &e.ip,
                    e.status,
                    &details,
                );
                if e.id != expected_id || e.prev_hash != prev || e.hash != hash {
                    first_broken = Some(e.id);
                }
                prev = e.hash;
                expected_id = e.id + 1;
            }
            Ok(AuditVerification {
                events,
                intact: first_broken.is_none(),
                first_broken,
                last_hash: prev,
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(action: &str) -> AuditInput {
        AuditInput {
            actor_id: Some(1),
            actor: "alice".into(),
            action: action.into(),
            target: "t".into(),
            project_id: None,
            ip: "127.0.0.1".into(),
            status: 200,
            details: serde_json::json!({"k": "v"}),
        }
    }

    #[tokio::test]
    async fn chain_verifies_and_rows_cannot_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        let s = Store::open(&path).unwrap();
        for a in ["one", "two", "three"] {
            s.append_audit(input(a)).await.unwrap();
        }
        let v = s.verify_audit().await.unwrap();
        assert!(v.intact);
        assert_eq!(v.events, 3);
        let list = s
            .list_audit(AuditFilter {
                limit: 10,
                action: Some("tw".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].action, "two");

        let conn = rusqlite::Connection::open(&path).unwrap();
        assert!(
            conn.execute("UPDATE audit_events SET actor = 'mallory' WHERE id = 2", [])
                .is_err()
        );
        assert!(
            conn.execute("DELETE FROM audit_events WHERE id = 3", [])
                .is_err()
        );

        // Someone with the file can drop the triggers; the chain still shows the change.
        conn.execute_batch(
            "DROP TRIGGER audit_events_no_update;
             UPDATE audit_events SET actor = 'mallory' WHERE id = 2;",
        )
        .unwrap();
        let v = s.verify_audit().await.unwrap();
        assert!(!v.intact);
        assert_eq!(v.first_broken, Some(2));
    }
}

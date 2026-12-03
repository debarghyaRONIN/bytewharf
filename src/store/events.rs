//! Outgoing webhooks and their deliveries, and inbound pipeline triggers.

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;

use super::ci::{RUN_SELECT, run_row};
use super::{Result, Run, Store, StoreError, conflict, now_millis};

// ---------------------------------------------------------------------------------------------
// Webhooks

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Webhook {
    pub id: i64,
    #[serde(skip)]
    pub project_id: i64,
    /// The repository it covers, or none for every repository in the project.
    pub repo: Option<String>,
    #[serde(skip)]
    pub repo_id: Option<i64>,
    pub url: String,
    #[serde(skip)]
    pub secret: Option<Vec<u8>>,
    pub has_secret: bool,
    pub events: Vec<String>,
    pub active: bool,
    pub created_at: i64,
    pub updated_at: i64,
    /// The status of the latest delivery: delivered, failed or pending.
    pub last_status: Option<String>,
}

const HOOK_SELECT: &str = "SELECT w.id, w.project_id, r.slug, w.repo_id, w.url, w.secret, w.events,
        w.active, w.created_at, w.updated_at,
        (SELECT status FROM webhook_deliveries d WHERE d.webhook_id = w.id ORDER BY d.id DESC LIMIT 1)
   FROM webhooks w LEFT JOIN repos r ON r.id = w.repo_id";

fn hook_row(r: &Row) -> rusqlite::Result<Webhook> {
    let secret: Option<Vec<u8>> = r.get(5)?;
    let events: String = r.get(6)?;
    Ok(Webhook {
        id: r.get(0)?,
        project_id: r.get(1)?,
        repo: r.get(2)?,
        repo_id: r.get(3)?,
        url: r.get(4)?,
        has_secret: secret.is_some(),
        secret,
        events: events
            .split(',')
            .filter(|e| !e.is_empty())
            .map(str::to_string)
            .collect(),
        active: r.get(7)?,
        created_at: r.get(8)?,
        updated_at: r.get(9)?,
        last_status: r.get(10)?,
    })
}

/// A webhook's settings as stored. `secret` is `Some(None)` to remove it, `None` to keep it.
pub struct WebhookFields {
    pub repo_id: Option<i64>,
    pub url: String,
    pub events: Vec<String>,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Delivery {
    pub id: i64,
    #[serde(skip)]
    pub webhook_id: i64,
    pub guid: String,
    pub event: String,
    pub payload: String,
    pub status: String,
    pub attempts: i64,
    pub next_attempt_at: Option<i64>,
    pub response_status: Option<i64>,
    pub response_body: Option<String>,
    pub error: Option<String>,
    pub duration_ms: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

const DELIVERY_COLUMNS: &str =
    "id, webhook_id, guid, event, payload, status, attempts, next_attempt_at,
    response_status, response_body, error, duration_ms, created_at, updated_at";

fn delivery_row(r: &Row) -> rusqlite::Result<Delivery> {
    Ok(Delivery {
        id: r.get(0)?,
        webhook_id: r.get(1)?,
        guid: r.get(2)?,
        event: r.get(3)?,
        payload: r.get(4)?,
        status: r.get(5)?,
        attempts: r.get(6)?,
        next_attempt_at: r.get(7)?,
        response_status: r.get(8)?,
        response_body: r.get(9)?,
        error: r.get(10)?,
        duration_ms: r.get(11)?,
        created_at: r.get(12)?,
        updated_at: r.get(13)?,
    })
}

/// How a delivery attempt went.
pub struct AttemptResult {
    pub status: Option<i64>,
    pub body: Option<String>,
    pub error: Option<String>,
    pub duration_ms: i64,
    /// When to try again, or `None` if the delivery is done (delivered or given up).
    pub retry_at: Option<i64>,
    pub delivered: bool,
}

/// Deliveries older than this are deleted.
const DELIVERY_RETENTION_MS: i64 = 14 * 24 * 60 * 60 * 1000;

impl Store {
    pub async fn create_webhook(
        &self,
        project_id: i64,
        fields: WebhookFields,
        seal: impl FnOnce(i64) -> Option<Vec<u8>> + Send + 'static,
    ) -> Result<Webhook> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            tx.execute(
                "INSERT INTO webhooks (project_id, repo_id, url, events, active, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                params![
                    project_id,
                    fields.repo_id,
                    fields.url,
                    fields.events.join(","),
                    fields.active,
                    now
                ],
            )
            .map_err(conflict)?;
            let id = tx.last_insert_rowid();
            tx.execute(
                "UPDATE webhooks SET secret = ?2 WHERE id = ?1",
                params![id, seal(id)],
            )?;
            let hook = tx.query_row(&format!("{HOOK_SELECT} WHERE w.id = ?1"), [id], hook_row)?;
            tx.commit()?;
            Ok(hook)
        })
        .await
    }

    /// Updates a webhook; `seal` gives the new sealed secret, or `None` to keep the old one.
    pub async fn update_webhook(
        &self,
        project_id: i64,
        id: i64,
        fields: WebhookFields,
        seal: impl FnOnce(i64) -> Option<Option<Vec<u8>>> + Send + 'static,
    ) -> Result<Webhook> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let n = tx.execute(
                "UPDATE webhooks SET repo_id = ?3, url = ?4, events = ?5, active = ?6, updated_at = ?7
                 WHERE project_id = ?1 AND id = ?2",
                params![
                    project_id,
                    id,
                    fields.repo_id,
                    fields.url,
                    fields.events.join(","),
                    fields.active,
                    now_millis()
                ],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            if let Some(secret) = seal(id) {
                tx.execute(
                    "UPDATE webhooks SET secret = ?2 WHERE id = ?1",
                    params![id, secret],
                )?;
            }
            let hook = tx.query_row(&format!("{HOOK_SELECT} WHERE w.id = ?1"), [id], hook_row)?;
            tx.commit()?;
            Ok(hook)
        })
        .await
    }

    pub async fn webhooks(&self, project_id: i64) -> Result<Vec<Webhook>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{HOOK_SELECT} WHERE w.project_id = ?1 ORDER BY w.id"
            ))?;
            let rows = stmt.query_map([project_id], hook_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn webhook(&self, project_id: i64, id: i64) -> Result<Webhook> {
        self.call(move |conn| {
            conn.query_row(
                &format!("{HOOK_SELECT} WHERE w.project_id = ?1 AND w.id = ?2"),
                params![project_id, id],
                hook_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn webhook_by_id(&self, id: i64) -> Result<Webhook> {
        self.call(move |conn| {
            conn.query_row(&format!("{HOOK_SELECT} WHERE w.id = ?1"), [id], hook_row)
                .optional()?
                .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn delete_webhook(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            match conn.execute(
                "DELETE FROM webhooks WHERE project_id = ?1 AND id = ?2",
                params![project_id, id],
            )? {
                0 => Err(StoreError::NotFound),
                _ => Ok(()),
            }
        })
        .await
    }

    /// Records a delivery of `payload` to each active webhook of the project (or repository)
    /// subscribed to `event`. Returns the new deliveries' ids.
    pub async fn queue_deliveries(
        &self,
        project_id: i64,
        repo_id: Option<i64>,
        event: String,
        payload: String,
    ) -> Result<Vec<i64>> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let hooks: Vec<(i64, String)> = {
                let mut stmt = tx.prepare(
                    "SELECT id, events FROM webhooks
                     WHERE project_id = ?1 AND active = 1 AND (repo_id IS NULL OR repo_id IS ?2)",
                )?;
                stmt.query_map(params![project_id, repo_id], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?
            };
            let now = now_millis();
            let mut ids = Vec::new();
            for (hook, events) in hooks {
                if !events.split(',').any(|e| e == event) {
                    continue;
                }
                tx.execute(
                    "INSERT INTO webhook_deliveries (webhook_id, guid, event, payload, status,
                        next_attempt_at, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?5, ?5)",
                    params![hook, uuid(), event, payload, now],
                )?;
                ids.push(tx.last_insert_rowid());
            }
            tx.commit()?;
            Ok(ids)
        })
        .await
    }

    /// A `ping` delivery to one webhook, whatever it subscribes to.
    pub async fn queue_ping(&self, webhook_id: i64, payload: String) -> Result<i64> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO webhook_deliveries (webhook_id, guid, event, payload, status,
                    next_attempt_at, created_at, updated_at)
                 VALUES (?1, ?2, 'ping', ?3, 'pending', ?4, ?4, ?4)",
                params![webhook_id, uuid(), payload, now],
            )?;
            Ok(conn.last_insert_rowid())
        })
        .await
    }

    /// A fresh delivery of the same payload, for "redeliver".
    pub async fn redeliver(&self, webhook_id: i64, delivery_id: i64) -> Result<i64> {
        self.call(move |conn| {
            let now = now_millis();
            let n = conn.execute(
                "INSERT INTO webhook_deliveries (webhook_id, guid, event, payload, status,
                    next_attempt_at, created_at, updated_at)
                 SELECT webhook_id, ?3, event, payload, 'pending', ?4, ?4, ?4
                   FROM webhook_deliveries WHERE id = ?2 AND webhook_id = ?1",
                params![webhook_id, delivery_id, uuid(), now],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(conn.last_insert_rowid())
        })
        .await
    }

    pub async fn delivery(&self, id: i64) -> Result<Delivery> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {DELIVERY_COLUMNS} FROM webhook_deliveries WHERE id = ?1"),
                [id],
                delivery_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn deliveries(&self, webhook_id: i64, limit: i64) -> Result<Vec<Delivery>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {DELIVERY_COLUMNS} FROM webhook_deliveries WHERE webhook_id = ?1
                 ORDER BY id DESC LIMIT ?2"
            ))?;
            let rows = stmt.query_map(params![webhook_id, limit], delivery_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Pending deliveries whose next attempt is due.
    pub async fn due_deliveries(&self, now: i64) -> Result<Vec<i64>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id FROM webhook_deliveries
                 WHERE status = 'pending' AND next_attempt_at <= ?1 ORDER BY id LIMIT 100",
            )?;
            let rows = stmt.query_map([now], |r| r.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Claims a pending delivery for an attempt, so two workers never send it at once: pushes
    /// its next attempt out by `lease_ms`. Returns false if it is not due.
    pub async fn claim_delivery(&self, id: i64, lease_ms: i64) -> Result<bool> {
        self.call(move |conn| {
            let now = now_millis();
            Ok(conn.execute(
                "UPDATE webhook_deliveries SET next_attempt_at = ?2
                 WHERE id = ?1 AND status = 'pending' AND next_attempt_at <= ?3",
                params![id, now + lease_ms, now],
            )? == 1)
        })
        .await
    }

    pub async fn record_attempt(&self, id: i64, a: AttemptResult) -> Result<()> {
        self.call(move |conn| {
            let status = if a.delivered {
                "delivered"
            } else if a.retry_at.is_some() {
                "pending"
            } else {
                "failed"
            };
            conn.execute(
                "UPDATE webhook_deliveries SET status = ?2, attempts = attempts + 1,
                    next_attempt_at = ?3, response_status = ?4, response_body = ?5, error = ?6,
                    duration_ms = ?7, updated_at = ?8
                 WHERE id = ?1",
                params![
                    id,
                    status,
                    a.retry_at,
                    a.status,
                    a.body,
                    a.error,
                    a.duration_ms,
                    now_millis()
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn delete_old_deliveries(&self) -> Result<usize> {
        self.call(|conn| {
            Ok(conn.execute(
                "DELETE FROM webhook_deliveries WHERE created_at < ?1 AND status != 'pending'",
                [now_millis() - DELIVERY_RETENTION_MS],
            )?)
        })
        .await
    }
}

fn uuid() -> String {
    let mut b = [0u8; 16];
    rand::fill(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

// ---------------------------------------------------------------------------------------------
// Inbound triggers

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PipelineTrigger {
    pub id: i64,
    #[serde(skip)]
    pub repo_id: i64,
    pub name: String,
    pub branch: String,
    pub created_by: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

const TRIGGER_SELECT: &str = "SELECT t.id, t.repo_id, t.name, t.branch, u.username, t.created_at,
        t.last_used_at
   FROM pipeline_triggers t JOIN users u ON u.id = t.created_by";

fn trigger_row(r: &Row) -> rusqlite::Result<PipelineTrigger> {
    Ok(PipelineTrigger {
        id: r.get(0)?,
        repo_id: r.get(1)?,
        name: r.get(2)?,
        branch: r.get(3)?,
        created_by: r.get(4)?,
        created_at: r.get(5)?,
        last_used_at: r.get(6)?,
    })
}

impl Store {
    pub async fn create_trigger(
        &self,
        repo_id: i64,
        name: String,
        branch: String,
        token_hash: String,
        user_id: i64,
    ) -> Result<PipelineTrigger> {
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO pipeline_triggers (repo_id, name, branch, token_hash, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![repo_id, name, branch, token_hash, user_id, now_millis()],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            Ok(conn.query_row(&format!("{TRIGGER_SELECT} WHERE t.id = ?1"), [id], trigger_row)?)
        })
        .await
    }

    pub async fn triggers(&self, repo_id: i64) -> Result<Vec<PipelineTrigger>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "{TRIGGER_SELECT} WHERE t.repo_id = ?1 ORDER BY t.id"
            ))?;
            let rows = stmt.query_map([repo_id], trigger_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn delete_trigger(&self, repo_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            match conn.execute(
                "DELETE FROM pipeline_triggers WHERE repo_id = ?1 AND id = ?2",
                params![repo_id, id],
            )? {
                0 => Err(StoreError::NotFound),
                _ => Ok(()),
            }
        })
        .await
    }

    /// The trigger a token belongs to; notes that it was used.
    pub async fn trigger_by_token(&self, token_hash: String) -> Result<PipelineTrigger> {
        self.call(move |conn| {
            let t = conn
                .query_row(
                    &format!("{TRIGGER_SELECT} WHERE t.token_hash = ?1"),
                    [&token_hash],
                    trigger_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            conn.execute(
                "UPDATE pipeline_triggers SET last_used_at = ?2 WHERE id = ?1",
                params![t.id, now_millis()],
            )?;
            Ok(t)
        })
        .await
    }

    pub async fn run_by_id(&self, id: i64) -> Result<Run> {
        self.call(move |conn| {
            conn.query_row(&format!("{RUN_SELECT} WHERE r.id = ?1"), [id], run_row)
                .optional()?
                .ok_or(StoreError::NotFound)
        })
        .await
    }
}

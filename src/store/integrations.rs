//! Store operations for Phase 33: platform integrations, orchestrations & delivery logs.

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Result, Store, StoreError, now_millis};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformIntegration {
    pub id: i64,
    pub project_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub provider: String,
    pub category: String,
    pub base_url: String,
    pub auth_kind: String,
    pub has_secret: bool,
    pub config: Value,
    pub health_status: String,
    pub health_message: String,
    pub last_checked_at: Option<i64>,
    pub enabled: bool,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct NewPlatformIntegration {
    pub project_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub provider: String,
    pub category: String,
    pub base_url: String,
    pub auth_kind: String,
    pub secret_ciphertext: Vec<u8>,
    pub config: Value,
    pub created_by: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrationOrchestration {
    pub id: i64,
    pub project_id: i64,
    pub integration_id: i64,
    pub name: String,
    pub event_trigger: String,
    pub action_kind: String,
    pub payload_template: Value,
    pub enabled: bool,
    pub last_run_at: Option<i64>,
    pub last_status: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrationDelivery {
    pub id: i64,
    pub project_id: Option<i64>,
    pub integration_id: i64,
    pub orchestration_id: Option<i64>,
    pub action_kind: String,
    pub target_url: String,
    pub status_code: i64,
    pub success: bool,
    pub response_excerpt: String,
    pub duration_ms: i64,
    pub created_at: i64,
}

pub struct NewIntegrationDelivery {
    pub project_id: Option<i64>,
    pub integration_id: i64,
    pub orchestration_id: Option<i64>,
    pub action_kind: String,
    pub target_url: String,
    pub status_code: i64,
    pub success: bool,
    pub response_excerpt: String,
    pub duration_ms: i64,
}

fn integ_row(r: &Row) -> rusqlite::Result<PlatformIntegration> {
    let cfg_s: String = r.get(9)?;
    let has_sec: i64 = r.get(8)?;
    Ok(PlatformIntegration {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        provider: r.get(4)?,
        category: r.get(5)?,
        base_url: r.get(6)?,
        auth_kind: r.get(7)?,
        has_secret: has_sec != 0,
        config: serde_json::from_str(&cfg_s).unwrap_or_else(|_| json!({})),
        health_status: r.get(10)?,
        health_message: r.get(11)?,
        last_checked_at: r.get(12)?,
        enabled: r.get::<_, i64>(13)? != 0,
        created_at: r.get(14)?,
        updated_at: r.get(15)?,
    })
}

const INT_SELECT: &str = "id, project_id, slug, name, provider, category, base_url, auth_kind, length(secret_ciphertext) > 0, config_json, health_status, health_message, last_checked_at, enabled, created_at, updated_at";

impl Store {
    pub async fn create_platform_integration(
        &self,
        input: NewPlatformIntegration,
    ) -> Result<PlatformIntegration> {
        self.call(move |conn| {
            let now = now_millis();
            let cs = serde_json::to_string(&input.config).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO platform_integrations (project_id, slug, name, provider, category, base_url, auth_kind, secret_ciphertext, config_json, health_status, health_message, enabled, created_by, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'configured', '', 1, ?10, ?11, ?11)",
                params![
                    input.project_id,
                    input.slug,
                    input.name,
                    input.provider,
                    input.category,
                    input.base_url,
                    input.auth_kind,
                    input.secret_ciphertext,
                    cs,
                    input.created_by,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {INT_SELECT} FROM platform_integrations WHERE id = ?1"),
                [id],
                integ_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_platform_integrations(
        &self,
        project_id: i64,
    ) -> Result<Vec<PlatformIntegration>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {INT_SELECT} FROM platform_integrations WHERE project_id = ?1 ORDER BY id DESC"
            ))?;
            let rows = stmt.query_map([project_id], integ_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_platform_integration_with_secret(
        &self,
        project_id: i64,
        id: i64,
    ) -> Result<(PlatformIntegration, Vec<u8>)> {
        self.call(move |conn| {
            let integ = conn
                .query_row(
                    &format!(
                        "SELECT {INT_SELECT} FROM platform_integrations WHERE project_id = ?1 AND id = ?2"
                    ),
                    params![project_id, id],
                    integ_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            let cipher: Vec<u8> = conn.query_row(
                "SELECT secret_ciphertext FROM platform_integrations WHERE id = ?1",
                [id],
                |r| r.get(0),
            )?;
            Ok((integ, cipher))
        })
        .await
    }

    pub async fn update_platform_integration_health(
        &self,
        project_id: i64,
        id: i64,
        status: String,
        message: String,
    ) -> Result<PlatformIntegration> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "UPDATE platform_integrations SET health_status = ?1, health_message = ?2, last_checked_at = ?3, updated_at = ?3
                 WHERE project_id = ?4 AND id = ?5",
                params![status, message, now, project_id, id],
            )?;
            conn.query_row(
                &format!("SELECT {INT_SELECT} FROM platform_integrations WHERE id = ?1"),
                [id],
                integ_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn create_integration_orchestration(
        &self,
        project_id: i64,
        integration_id: i64,
        name: String,
        event_trigger: String,
        action_kind: String,
        payload_template: Value,
    ) -> Result<IntegrationOrchestration> {
        self.call(move |conn| {
            let now = now_millis();
            let ps = serde_json::to_string(&payload_template).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO integration_orchestrations (project_id, integration_id, name, event_trigger, action_kind, payload_template_json, enabled, last_status, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, '', ?7)",
                params![
                    project_id,
                    integration_id,
                    name,
                    event_trigger,
                    action_kind,
                    ps,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, integration_id, name, event_trigger, action_kind, payload_template_json, enabled, last_run_at, last_status, created_at
                 FROM integration_orchestrations WHERE id = ?1",
                [id],
                |r| {
                    let pt: String = r.get(6)?;
                    Ok(IntegrationOrchestration {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        integration_id: r.get(2)?,
                        name: r.get(3)?,
                        event_trigger: r.get(4)?,
                        action_kind: r.get(5)?,
                        payload_template: serde_json::from_str(&pt).unwrap_or_else(|_| json!({})),
                        enabled: r.get::<_, i64>(7)? != 0,
                        last_run_at: r.get(8)?,
                        last_status: r.get(9)?,
                        created_at: r.get(10)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_integration_orchestrations(
        &self,
        project_id: i64,
    ) -> Result<Vec<IntegrationOrchestration>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, integration_id, name, event_trigger, action_kind, payload_template_json, enabled, last_run_at, last_status, created_at
                 FROM integration_orchestrations WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                let pt: String = r.get(6)?;
                Ok(IntegrationOrchestration {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    integration_id: r.get(2)?,
                    name: r.get(3)?,
                    event_trigger: r.get(4)?,
                    action_kind: r.get(5)?,
                    payload_template: serde_json::from_str(&pt).unwrap_or_else(|_| json!({})),
                    enabled: r.get::<_, i64>(7)? != 0,
                    last_run_at: r.get(8)?,
                    last_status: r.get(9)?,
                    created_at: r.get(10)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn record_integration_delivery(
        &self,
        d: NewIntegrationDelivery,
    ) -> Result<IntegrationDelivery> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO integration_deliveries (project_id, integration_id, orchestration_id, action_kind, target_url, status_code, success, response_excerpt, duration_ms, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    d.project_id,
                    d.integration_id,
                    d.orchestration_id,
                    d.action_kind,
                    d.target_url,
                    d.status_code,
                    i64::from(d.success),
                    d.response_excerpt,
                    d.duration_ms,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            if let Some(oid) = d.orchestration_id {
                let st = if d.success { "succeeded" } else { "failed" };
                let _ = conn.execute(
                    "UPDATE integration_orchestrations SET last_run_at = ?1, last_status = ?2 WHERE id = ?3",
                    params![now, st, oid],
                );
            }
            conn.query_row(
                "SELECT id, project_id, integration_id, orchestration_id, action_kind, target_url, status_code, success, response_excerpt, duration_ms, created_at
                 FROM integration_deliveries WHERE id = ?1",
                [id],
                |r| {
                    Ok(IntegrationDelivery {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        integration_id: r.get(2)?,
                        orchestration_id: r.get(3)?,
                        action_kind: r.get(4)?,
                        target_url: r.get(5)?,
                        status_code: r.get(6)?,
                        success: r.get::<_, i64>(7)? != 0,
                        response_excerpt: r.get(8)?,
                        duration_ms: r.get(9)?,
                        created_at: r.get(10)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_integration_deliveries(
        &self,
        project_id: i64,
    ) -> Result<Vec<IntegrationDelivery>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, integration_id, orchestration_id, action_kind, target_url, status_code, success, response_excerpt, duration_ms, created_at
                 FROM integration_deliveries WHERE project_id = ?1 ORDER BY id DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                Ok(IntegrationDelivery {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    integration_id: r.get(2)?,
                    orchestration_id: r.get(3)?,
                    action_kind: r.get(4)?,
                    target_url: r.get(5)?,
                    status_code: r.get(6)?,
                    success: r.get::<_, i64>(7)? != 0,
                    response_excerpt: r.get(8)?,
                    duration_ms: r.get(9)?,
                    created_at: r.get(10)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }
}

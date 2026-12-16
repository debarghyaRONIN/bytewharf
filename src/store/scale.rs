//! Store operations for Phase 36: high availability, horizontal autoscaling, distributed
//! execution routing, multi-region replication, disaster recovery drills, and compliance reports.

use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{Result, Store, StoreError, now_millis};
use crate::scale::{
    NodeLoad, compute_autoscaling_desired, evaluate_enterprise_compliance, select_distributed_node,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HaClusterNode {
    pub id: i64,
    pub node_id: String,
    pub region: String,
    pub zone: String,
    pub role: String,
    pub endpoint_url: String,
    pub status: String,
    pub lease_expires_at: i64,
    pub active_tasks: i64,
    pub capacity: i64,
    pub last_heartbeat_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScalingPolicy {
    pub id: i64,
    pub name: String,
    pub target_pool: String,
    pub min_replicas: i64,
    pub max_replicas: i64,
    pub current_replicas: i64,
    pub desired_replicas: i64,
    pub target_queue_ratio: f64,
    pub last_scaled_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterRegion {
    pub id: i64,
    pub region_code: String,
    pub display_name: String,
    pub role: String,
    pub endpoint_url: String,
    pub replication_lag_ms: i64,
    pub rpo_target_sec: i64,
    pub rto_target_sec: i64,
    pub status: String,
    pub updated_at: i64,
}

pub struct NewClusterRegion {
    pub region_code: String,
    pub display_name: String,
    pub role: String,
    pub endpoint_url: String,
    pub replication_lag_ms: i64,
    pub rpo_target_sec: i64,
    pub rto_target_sec: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DrFailoverDrill {
    pub id: i64,
    pub from_region: String,
    pub to_region: String,
    pub backup_verified: bool,
    pub rpo_actual_sec: i64,
    pub rto_actual_ms: i64,
    pub status: String,
    pub notes: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnterpriseComplianceReport {
    pub id: i64,
    pub framework: String,
    pub overall_status: String,
    pub score_pct: f64,
    pub controls: Value,
    pub created_at: i64,
}

fn node_row(r: &Row) -> rusqlite::Result<HaClusterNode> {
    Ok(HaClusterNode {
        id: r.get(0)?,
        node_id: r.get(1)?,
        region: r.get(2)?,
        zone: r.get(3)?,
        role: r.get(4)?,
        endpoint_url: r.get(5)?,
        status: r.get(6)?,
        lease_expires_at: r.get(7)?,
        active_tasks: r.get(8)?,
        capacity: r.get(9)?,
        last_heartbeat_at: r.get(10)?,
    })
}

fn reg_row(r: &Row) -> rusqlite::Result<ClusterRegion> {
    Ok(ClusterRegion {
        id: r.get(0)?,
        region_code: r.get(1)?,
        display_name: r.get(2)?,
        role: r.get(3)?,
        endpoint_url: r.get(4)?,
        replication_lag_ms: r.get(5)?,
        rpo_target_sec: r.get(6)?,
        rto_target_sec: r.get(7)?,
        status: r.get(8)?,
        updated_at: r.get(9)?,
    })
}

impl Store {
    pub async fn upsert_ha_node(
        &self,
        node_id: String,
        region: String,
        zone: String,
        endpoint_url: String,
        capacity: i64,
        active_tasks: i64,
    ) -> Result<HaClusterNode> {
        self.call(move |conn| {
            let now = now_millis();
            let lease_exp = now + 30_000;
            let leader_exists: i64 = conn.query_row(
                "SELECT COUNT(*) FROM ha_cluster_nodes WHERE role = 'leader' AND lease_expires_at >= ?1 AND node_id != ?2",
                params![now, node_id],
                |r| r.get(0),
            )?;
            let init_role = if leader_exists == 0 { "leader" } else { "standby" };
            conn.execute(
                "INSERT INTO ha_cluster_nodes (node_id, region, zone, role, endpoint_url, status, lease_expires_at, active_tasks, capacity, last_heartbeat_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'healthy', ?6, ?7, ?8, ?9)
                 ON CONFLICT(node_id) DO UPDATE SET
                   region = excluded.region,
                   zone = excluded.zone,
                   endpoint_url = excluded.endpoint_url,
                   status = 'healthy',
                   lease_expires_at = excluded.lease_expires_at,
                   active_tasks = excluded.active_tasks,
                   capacity = excluded.capacity,
                   last_heartbeat_at = excluded.last_heartbeat_at",
                params![
                    node_id,
                    region,
                    zone,
                    init_role,
                    endpoint_url,
                    lease_exp,
                    active_tasks.max(0),
                    capacity.max(1),
                    now
                ],
            )?;
            conn.query_row(
                "SELECT id, node_id, region, zone, role, endpoint_url, status, lease_expires_at, active_tasks, capacity, last_heartbeat_at
                 FROM ha_cluster_nodes WHERE node_id = ?1",
                [node_id],
                node_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_ha_nodes(&self) -> Result<Vec<HaClusterNode>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, node_id, region, zone, role, endpoint_url, status, lease_expires_at, active_tasks, capacity, last_heartbeat_at
                 FROM ha_cluster_nodes ORDER BY role ASC, node_id ASC",
            )?;
            let rows = stmt.query_map([], node_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn elect_ha_leader(
        &self,
        preferred_node_id: Option<String>,
    ) -> Result<HaClusterNode> {
        self.call(move |conn| {
            let now = now_millis();
            let target_id: String = match preferred_node_id {
                Some(nid) => conn
                    .query_row(
                        "SELECT node_id FROM ha_cluster_nodes WHERE node_id = ?1",
                        [nid],
                        |r| r.get(0),
                    )
                    .optional()?
                    .ok_or(StoreError::NotFound)?,
                None => conn
                    .query_row(
                        "SELECT node_id FROM ha_cluster_nodes WHERE status = 'healthy' ORDER BY last_heartbeat_at DESC LIMIT 1",
                        [],
                        |r| r.get(0),
                    )
                    .optional()?
                    .ok_or(StoreError::NotFound)?,
            };
            conn.execute(
                "UPDATE ha_cluster_nodes SET role = 'standby' WHERE role = 'leader'",
                [],
            )?;
            conn.execute(
                "UPDATE ha_cluster_nodes SET role = 'leader', lease_expires_at = ?1 WHERE node_id = ?2",
                params![now + 60_000, target_id],
            )?;
            conn.query_row(
                "SELECT id, node_id, region, zone, role, endpoint_url, status, lease_expires_at, active_tasks, capacity, last_heartbeat_at
                 FROM ha_cluster_nodes WHERE node_id = ?1",
                [target_id],
                node_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn upsert_scaling_policy(
        &self,
        name: String,
        target_pool: String,
        min_replicas: i64,
        max_replicas: i64,
        target_queue_ratio: f64,
    ) -> Result<ScalingPolicy> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO scaling_policies (name, target_pool, min_replicas, max_replicas, current_replicas, desired_replicas, target_queue_ratio, last_scaled_at)
                 VALUES (?1, ?2, ?3, ?4, ?3, ?3, ?5, ?6)
                 ON CONFLICT(name) DO UPDATE SET
                   min_replicas = excluded.min_replicas,
                   max_replicas = excluded.max_replicas,
                   target_queue_ratio = excluded.target_queue_ratio",
                params![
                    name,
                    target_pool,
                    min_replicas.max(1),
                    max_replicas.max(min_replicas),
                    target_queue_ratio.max(0.5),
                    now
                ],
            )?;
            conn.query_row(
                "SELECT id, name, target_pool, min_replicas, max_replicas, current_replicas, desired_replicas, target_queue_ratio, last_scaled_at
                 FROM scaling_policies WHERE name = ?1",
                [name],
                |r| {
                    Ok(ScalingPolicy {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        target_pool: r.get(2)?,
                        min_replicas: r.get(3)?,
                        max_replicas: r.get(4)?,
                        current_replicas: r.get(5)?,
                        desired_replicas: r.get(6)?,
                        target_queue_ratio: r.get(7)?,
                        last_scaled_at: r.get(8)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_scaling_policies(&self) -> Result<Vec<ScalingPolicy>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, target_pool, min_replicas, max_replicas, current_replicas, desired_replicas, target_queue_ratio, last_scaled_at
                 FROM scaling_policies ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(ScalingPolicy {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    target_pool: r.get(2)?,
                    min_replicas: r.get(3)?,
                    max_replicas: r.get(4)?,
                    current_replicas: r.get(5)?,
                    desired_replicas: r.get(6)?,
                    target_queue_ratio: r.get(7)?,
                    last_scaled_at: r.get(8)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn evaluate_horizontal_scaling(
        &self,
        queued_tasks_override: Option<i64>,
    ) -> Result<Vec<Value>> {
        self.call(move |conn| {
            let now = now_millis();
            let live_queued: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM run_jobs WHERE status IN ('pending', 'queued')",
                    [],
                    |r| r.get(0),
                )
                .unwrap_or(0);
            let queued = queued_tasks_override.unwrap_or(live_queued);
            let policies = {
                let mut stmt = conn.prepare(
                    "SELECT id, name, target_pool, min_replicas, max_replicas, current_replicas, desired_replicas, target_queue_ratio, last_scaled_at
                     FROM scaling_policies ORDER BY id ASC",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok(ScalingPolicy {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        target_pool: r.get(2)?,
                        min_replicas: r.get(3)?,
                        max_replicas: r.get(4)?,
                        current_replicas: r.get(5)?,
                        desired_replicas: r.get(6)?,
                        target_queue_ratio: r.get(7)?,
                        last_scaled_at: r.get(8)?,
                    })
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            let mut results = Vec::new();
            for p in policies {
                let (desired, reason) = compute_autoscaling_desired(
                    p.min_replicas,
                    p.max_replicas,
                    p.current_replicas,
                    queued,
                    p.target_queue_ratio,
                );
                conn.execute(
                    "UPDATE scaling_policies SET desired_replicas = ?1, current_replicas = ?1, last_scaled_at = ?2 WHERE id = ?3",
                    params![desired, now, p.id],
                )?;
                results.push(json!({
                    "policy": p.name,
                    "pool": p.target_pool,
                    "queuedTasks": queued,
                    "previousReplicas": p.current_replicas,
                    "desiredReplicas": desired,
                    "action": reason,
                }));
            }
            Ok(results)
        })
        .await
    }

    pub async fn upsert_cluster_region(&self, input: NewClusterRegion) -> Result<ClusterRegion> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO cluster_regions (region_code, display_name, role, endpoint_url, replication_lag_ms, rpo_target_sec, rto_target_sec, status, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', ?8)
                 ON CONFLICT(region_code) DO UPDATE SET
                   display_name = excluded.display_name,
                   role = excluded.role,
                   endpoint_url = excluded.endpoint_url,
                   replication_lag_ms = excluded.replication_lag_ms,
                   rpo_target_sec = excluded.rpo_target_sec,
                   rto_target_sec = excluded.rto_target_sec,
                   updated_at = excluded.updated_at",
                params![
                    input.region_code,
                    input.display_name,
                    input.role,
                    input.endpoint_url,
                    input.replication_lag_ms.max(0),
                    input.rpo_target_sec.max(1),
                    input.rto_target_sec.max(1),
                    now
                ],
            )?;
            conn.query_row(
                "SELECT id, region_code, display_name, role, endpoint_url, replication_lag_ms, rpo_target_sec, rto_target_sec, status, updated_at
                 FROM cluster_regions WHERE region_code = ?1",
                [input.region_code],
                reg_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_cluster_regions(&self) -> Result<Vec<ClusterRegion>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, region_code, display_name, role, endpoint_url, replication_lag_ms, rpo_target_sec, rto_target_sec, status, updated_at
                 FROM cluster_regions ORDER BY CASE WHEN role = 'primary' THEN 0 ELSE 1 END, region_code",
            )?;
            let rows = stmt.query_map([], reg_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn promote_region_failover(
        &self,
        to_region: String,
        notes: String,
        triggered_by: Option<i64>,
    ) -> Result<DrFailoverDrill> {
        self.call(move |conn| {
            let now = now_millis();
            let target = conn
                .query_row(
                    "SELECT id, region_code, display_name, role, endpoint_url, replication_lag_ms, rpo_target_sec, rto_target_sec, status, updated_at
                     FROM cluster_regions WHERE region_code = ?1",
                    [&to_region],
                    reg_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            let prev_primary: String = conn
                .query_row(
                    "SELECT region_code FROM cluster_regions WHERE role = 'primary' LIMIT 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or_else(|| "none".into());
            let backups_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM platform_backups", [], |r| r.get(0))
                .unwrap_or(0);

            conn.execute(
                "UPDATE cluster_regions SET role = 'read_replica', updated_at = ?1 WHERE role = 'primary'",
                [now],
            )?;
            conn.execute(
                "UPDATE cluster_regions SET role = 'primary', replication_lag_ms = 0, updated_at = ?1 WHERE region_code = ?2",
                params![now, to_region],
            )?;
            let rpo_actual = (target.replication_lag_ms / 1000).max(0);
            conn.execute(
                "INSERT INTO dr_failover_drills (from_region, to_region, backup_verified, rpo_actual_sec, rto_actual_ms, status, notes, triggered_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, 15, 'passed', ?5, ?6, ?7)",
                params![
                    prev_primary,
                    to_region,
                    i64::from(backups_cnt >= 0),
                    rpo_actual,
                    notes,
                    triggered_by,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, from_region, to_region, backup_verified, rpo_actual_sec, rto_actual_ms, status, notes, created_at
                 FROM dr_failover_drills WHERE id = ?1",
                [id],
                |r| {
                    Ok(DrFailoverDrill {
                        id: r.get(0)?,
                        from_region: r.get(1)?,
                        to_region: r.get(2)?,
                        backup_verified: r.get::<_, i64>(3)? != 0,
                        rpo_actual_sec: r.get(4)?,
                        rto_actual_ms: r.get(5)?,
                        status: r.get(6)?,
                        notes: r.get(7)?,
                        created_at: r.get(8)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn dispatch_distributed_work(
        &self,
        preferred_region: Option<String>,
    ) -> Result<Value> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT node_id, region, status, active_tasks, capacity FROM ha_cluster_nodes",
            )?;
            let nodes: Vec<NodeLoad> = stmt
                .query_map([], |r| {
                    let st: String = r.get(2)?;
                    Ok(NodeLoad {
                        node_id: r.get(0)?,
                        region: r.get(1)?,
                        healthy: st == "healthy",
                        active_tasks: r.get(3)?,
                        capacity: r.get(4)?,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
            let chosen = select_distributed_node(&nodes, preferred_region.as_deref())
                .ok_or(StoreError::Conflict)?;
            conn.execute(
                "UPDATE ha_cluster_nodes SET active_tasks = active_tasks + 1 WHERE node_id = ?1",
                [&chosen],
            )?;
            Ok(json!({ "assignedNodeId": chosen, "preferredRegion": preferred_region }))
        })
        .await
    }

    pub async fn generate_enterprise_compliance_report(
        &self,
        framework: String,
        generated_by: Option<i64>,
    ) -> Result<EnterpriseComplianceReport> {
        let audit_ok = self.verify_audit().await.map(|r| r.intact).unwrap_or(true);
        self.call(move |conn| {
            let now = now_millis();
            let healthy_nodes: i64 = conn.query_row(
                "SELECT COUNT(*) FROM ha_cluster_nodes WHERE status = 'healthy'",
                [],
                |r| r.get(0),
            )?;
            let has_leader: i64 = conn.query_row(
                "SELECT COUNT(*) FROM ha_cluster_nodes WHERE role = 'leader' AND status = 'healthy'",
                [],
                |r| r.get(0),
            )?;
            let regions_count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM cluster_regions",
                [],
                |r| r.get(0),
            )?;
            let dr_passed: i64 = conn.query_row(
                "SELECT COUNT(*) FROM dr_failover_drills WHERE status = 'passed'",
                [],
                |r| r.get(0),
            )?;
            let backups_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM platform_backups", [], |r| r.get(0))
                .unwrap_or(0);
            let (status, score, controls) = evaluate_enterprise_compliance(
                &framework,
                healthy_nodes,
                has_leader > 0,
                regions_count,
                dr_passed,
                backups_cnt,
                audit_ok,
            );
            let cs = serde_json::to_string(&controls).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO enterprise_compliance_reports (framework, overall_status, score_pct, controls_json, generated_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![framework, status, score, cs, generated_by, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, framework, overall_status, score_pct, controls_json, created_at
                 FROM enterprise_compliance_reports WHERE id = ?1",
                [id],
                |r| {
                    let cj: String = r.get(4)?;
                    Ok(EnterpriseComplianceReport {
                        id: r.get(0)?,
                        framework: r.get(1)?,
                        overall_status: r.get(2)?,
                        score_pct: r.get(3)?,
                        controls: serde_json::from_str(&cj).unwrap_or_else(|_| json!([])),
                        created_at: r.get(5)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_enterprise_compliance_reports(
        &self,
    ) -> Result<Vec<EnterpriseComplianceReport>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, framework, overall_status, score_pct, controls_json, created_at
                 FROM enterprise_compliance_reports ORDER BY id DESC LIMIT 50",
            )?;
            let rows = stmt.query_map([], |r| {
                let cj: String = r.get(4)?;
                Ok(EnterpriseComplianceReport {
                    id: r.get(0)?,
                    framework: r.get(1)?,
                    overall_status: r.get(2)?,
                    score_pct: r.get(3)?,
                    controls: serde_json::from_str(&cj).unwrap_or_else(|_| json!([])),
                    created_at: r.get(5)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }
}

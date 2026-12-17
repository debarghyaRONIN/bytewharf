//! Store persistence for platform completions:
//! - Git LFS file locking (`lfs_locks`)
//! - Built-in runner autoscaling (`runner_autoscale_policies`, `managed_runners`, `runner_autoscale_events`)
//! - Shared cross-runner Docker/OCI layer cache (`docker_layer_caches`)

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;

use super::{Result, Store, StoreError, conflict, now_millis};
use crate::auth::new_token;
use crate::completions::format_rfc3339;

// ---------------------------------------------------------------------------------------------
// 1. Git LFS File Locking

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LfsLockOwner {
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LfsLock {
    pub id: String,
    pub path: String,
    #[serde(rename = "locked_at")]
    pub locked_at: String,
    pub owner: LfsLockOwner,
    #[serde(skip)]
    pub owner_id: i64,
}

fn lock_row(r: &Row) -> rusqlite::Result<LfsLock> {
    let id_num: i64 = r.get(0)?;
    let path: String = r.get(1)?;
    let owner_id: i64 = r.get(2)?;
    let owner_username: String = r.get(3)?;
    let locked_at_ms: i64 = r.get(4)?;
    Ok(LfsLock {
        id: id_num.to_string(),
        path,
        locked_at: format_rfc3339(locked_at_ms),
        owner: LfsLockOwner {
            name: owner_username,
        },
        owner_id,
    })
}

pub enum CreateLfsLockResult {
    Created(LfsLock),
    AlreadyLocked(LfsLock),
}

impl Store {
    pub async fn create_lfs_lock(
        &self,
        repo_id: i64,
        path: String,
        owner_id: i64,
        owner_username: String,
        ref_name: String,
    ) -> Result<CreateLfsLockResult> {
        self.call(move |conn| {
            if let Some(existing) = conn
                .query_row(
                    "SELECT id, path, owner_id, owner_username, locked_at
                       FROM lfs_locks
                      WHERE repo_id = ?1 AND path = ?2",
                    params![repo_id, &path],
                    lock_row,
                )
                .optional()?
            {
                return Ok(CreateLfsLockResult::AlreadyLocked(existing));
            }
            let now = now_millis();
            conn.execute(
                "INSERT INTO lfs_locks (repo_id, path, owner_id, owner_username, ref_name, locked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![repo_id, &path, owner_id, &owner_username, ref_name, now],
            )?;
            Ok(CreateLfsLockResult::Created(LfsLock {
                id: conn.last_insert_rowid().to_string(),
                path,
                locked_at: format_rfc3339(now),
                owner: LfsLockOwner {
                    name: owner_username,
                },
                owner_id,
            }))
        })
        .await
    }

    pub async fn list_lfs_locks(
        &self,
        repo_id: i64,
        path: Option<String>,
        id: Option<i64>,
        cursor: Option<i64>,
        limit: usize,
    ) -> Result<(Vec<LfsLock>, Option<String>)> {
        self.call(move |conn| {
            let cap = (limit.clamp(1, 200)) + 1;
            let cursor_id = cursor.unwrap_or(0);
            let mut sql = String::from(
                "SELECT id, path, owner_id, owner_username, locked_at
                   FROM lfs_locks
                  WHERE repo_id = ?1 AND id > ?2",
            );
            let mut bind: Vec<rusqlite::types::Value> = vec![repo_id.into(), cursor_id.into()];
            if let Some(p) = path {
                sql.push_str(&format!(" AND path = ?{}", bind.len() + 1));
                bind.push(p.into());
            }
            if let Some(lid) = id {
                sql.push_str(&format!(" AND id = ?{}", bind.len() + 1));
                bind.push(lid.into());
            }
            sql.push_str(&format!(" ORDER BY id LIMIT ?{}", bind.len() + 1));
            bind.push((cap as i64).into());

            let mut stmt = conn.prepare(&sql)?;
            let mut rows = stmt.query(rusqlite::params_from_iter(bind))?;
            let mut items = Vec::new();
            while let Some(r) = rows.next()? {
                items.push(lock_row(r)?);
            }
            let next_cursor = if items.len() == cap {
                items.pop();
                items.last().map(|l| l.id.clone())
            } else {
                None
            };
            Ok((items, next_cursor))
        })
        .await
    }

    pub async fn delete_lfs_lock(
        &self,
        repo_id: i64,
        lock_id: i64,
        requester_id: i64,
        can_force: bool,
        force: bool,
    ) -> Result<std::result::Result<LfsLock, String>> {
        self.call(move |conn| {
            let existing = conn
                .query_row(
                    "SELECT id, path, owner_id, owner_username, locked_at
                       FROM lfs_locks
                      WHERE repo_id = ?1 AND id = ?2",
                    params![repo_id, lock_id],
                    lock_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;

            if existing.owner_id != requester_id {
                if !force {
                    return Ok(Err(format!(
                        "lock is owned by {}; pass force=true to unlock",
                        existing.owner.name
                    )));
                }
                if !can_force {
                    return Ok(Err(
                        "insufficient permission to force-unlock another user's lock".into(),
                    ));
                }
            }
            conn.execute(
                "DELETE FROM lfs_locks WHERE repo_id = ?1 AND id = ?2",
                params![repo_id, lock_id],
            )?;
            Ok(Ok(existing))
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// 2. Built-in Runner Autoscaler

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerAutoscalePolicy {
    pub id: i64,
    pub name: String,
    pub labels: Vec<String>,
    pub executor: String,
    pub min_runners: i64,
    pub max_runners: i64,
    pub target_jobs_per_runner: i64,
    pub cooldown_seconds: i64,
    pub scale_down_idle_seconds: i64,
    pub image_or_template: String,
    pub webhook_url: String,
    pub enabled: bool,
    pub desired_runners: i64,
    pub last_scaled_at: Option<i64>,
    pub created_at: i64,
    /// Runners it provisions are isolated (only for policies with a provisioning webhook).
    pub isolated: bool,
}

#[derive(Debug, Clone)]
pub struct NewRunnerAutoscalePolicy {
    pub name: String,
    pub labels: Vec<String>,
    pub executor: String,
    pub min_runners: i64,
    pub max_runners: i64,
    pub target_jobs_per_runner: i64,
    pub cooldown_seconds: i64,
    pub scale_down_idle_seconds: i64,
    pub image_or_template: String,
    pub webhook_url: String,
    pub enabled: bool,
    pub isolated: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedRunnerRecord {
    pub id: i64,
    pub policy_id: i64,
    pub runner_id: i64,
    pub name: String,
    pub executor: String,
    pub labels: Vec<String>,
    pub status: String,
    pub launched_at: i64,
    pub last_job_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunnerAutoscaleEvent {
    pub id: i64,
    pub policy_id: i64,
    pub action: String,
    pub reason: String,
    pub queue_depth: i64,
    pub previous_desired: i64,
    pub new_desired: i64,
    pub runner_name: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvisionedRunner {
    pub managed: ManagedRunnerRecord,
    pub token: String,
}

fn autoscale_policy_row(r: &Row) -> rusqlite::Result<RunnerAutoscalePolicy> {
    let labels_raw: String = r.get(2)?;
    Ok(RunnerAutoscalePolicy {
        id: r.get(0)?,
        name: r.get(1)?,
        labels: labels_raw.split_whitespace().map(str::to_string).collect(),
        executor: r.get(3)?,
        min_runners: r.get(4)?,
        max_runners: r.get(5)?,
        target_jobs_per_runner: r.get(6)?,
        cooldown_seconds: r.get(7)?,
        scale_down_idle_seconds: r.get(8)?,
        image_or_template: r.get(9)?,
        webhook_url: r.get(10)?,
        enabled: r.get(11)?,
        desired_runners: r.get(12)?,
        last_scaled_at: r.get(13)?,
        created_at: r.get(14)?,
        isolated: r.get(15)?,
    })
}

fn managed_runner_row(r: &Row) -> rusqlite::Result<ManagedRunnerRecord> {
    let labels_raw: String = r.get(5)?;
    Ok(ManagedRunnerRecord {
        id: r.get(0)?,
        policy_id: r.get(1)?,
        runner_id: r.get(2)?,
        name: r.get(3)?,
        executor: r.get(4)?,
        labels: labels_raw.split_whitespace().map(str::to_string).collect(),
        status: r.get(6)?,
        launched_at: r.get(7)?,
        last_job_at: r.get(8)?,
    })
}

fn autoscale_event_row(r: &Row) -> rusqlite::Result<RunnerAutoscaleEvent> {
    Ok(RunnerAutoscaleEvent {
        id: r.get(0)?,
        policy_id: r.get(1)?,
        action: r.get(2)?,
        reason: r.get(3)?,
        queue_depth: r.get(4)?,
        previous_desired: r.get(5)?,
        new_desired: r.get(6)?,
        runner_name: r.get(7)?,
        created_at: r.get(8)?,
    })
}

impl Store {
    pub async fn upsert_runner_autoscale_policy(
        &self,
        input: NewRunnerAutoscalePolicy,
    ) -> Result<RunnerAutoscalePolicy> {
        self.call(move |conn| {
            let now = now_millis();
            let labels_str = input.labels.join(" ");
            conn.execute(
                "INSERT INTO runner_autoscale_policies
                    (name, labels, executor, min_runners, max_runners, target_jobs_per_runner,
                     cooldown_seconds, scale_down_idle_seconds, image_or_template, webhook_url,
                     enabled, desired_runners, created_at, isolated)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?4, ?12, ?13)
                 ON CONFLICT(name) DO UPDATE SET
                    labels = excluded.labels,
                    executor = excluded.executor,
                    min_runners = excluded.min_runners,
                    max_runners = excluded.max_runners,
                    target_jobs_per_runner = excluded.target_jobs_per_runner,
                    cooldown_seconds = excluded.cooldown_seconds,
                    scale_down_idle_seconds = excluded.scale_down_idle_seconds,
                    image_or_template = excluded.image_or_template,
                    webhook_url = excluded.webhook_url,
                    enabled = excluded.enabled,
                    isolated = excluded.isolated",
                params![
                    input.name,
                    labels_str,
                    input.executor,
                    input.min_runners,
                    input.max_runners,
                    input.target_jobs_per_runner,
                    input.cooldown_seconds,
                    input.scale_down_idle_seconds,
                    input.image_or_template,
                    input.webhook_url,
                    input.enabled,
                    now,
                    input.isolated,
                ],
            )
            .map_err(conflict)?;
            Ok(conn.query_row(
                "SELECT id, name, labels, executor, min_runners, max_runners,
                        target_jobs_per_runner, cooldown_seconds, scale_down_idle_seconds,
                        image_or_template, webhook_url, enabled, desired_runners,
                        last_scaled_at, created_at, isolated
                   FROM runner_autoscale_policies WHERE name = ?1",
                [&input.name],
                autoscale_policy_row,
            )?)
        })
        .await
    }

    pub async fn list_runner_autoscale_policies(&self) -> Result<Vec<RunnerAutoscalePolicy>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, labels, executor, min_runners, max_runners,
                        target_jobs_per_runner, cooldown_seconds, scale_down_idle_seconds,
                        image_or_template, webhook_url, enabled, desired_runners,
                        last_scaled_at, created_at, isolated
                   FROM runner_autoscale_policies ORDER BY name",
            )?;
            let rows = stmt.query_map([], autoscale_policy_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn delete_runner_autoscale_policy(&self, id: i64) -> Result<()> {
        self.call(move |conn| {
            if conn.execute("DELETE FROM runner_autoscale_policies WHERE id = ?1", [id])? == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn list_managed_runners(&self) -> Result<Vec<ManagedRunnerRecord>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, policy_id, runner_id, name, executor, labels, status, launched_at, last_job_at
                   FROM managed_runners ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([], managed_runner_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn list_runner_autoscale_events(&self) -> Result<Vec<RunnerAutoscaleEvent>> {
        self.call(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, policy_id, action, reason, queue_depth, previous_desired, new_desired,
                        runner_name, created_at
                   FROM runner_autoscale_events ORDER BY id DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([], autoscale_event_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn provision_managed_runner(
        &self,
        policy: &RunnerAutoscalePolicy,
        created_by: i64,
        queue_depth: i64,
        previous_desired: i64,
        new_desired: i64,
        reason: String,
    ) -> Result<ProvisionedRunner> {
        let policy = policy.clone();
        self.call(move |conn| {
            let now = now_millis();
            let seq: i64 = conn.query_row(
                "SELECT COALESCE(MAX(id), 0) + 1 FROM managed_runners",
                [],
                |r| r.get(0),
            )?;
            let name = format!("auto-{}-{seq}-{}", policy.name, now % 100_000);
            let (token, hash) = new_token("bwr_");
            let hash_hex = crate::auth::hash_token(&token);
            let _ = hash;
            let tx = conn.transaction()?;
            tx.execute(
                "INSERT INTO runners (name, token_hash, created_by, created_at, labels, version, capacity, executor, isolated)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'autoscaled', 1, ?6, ?7)",
                params![
                    &name,
                    hash_hex,
                    created_by,
                    now,
                    policy.labels.join(" "),
                    policy.executor,
                    policy.isolated && !policy.webhook_url.is_empty(),
                ],
            )?;
            let runner_id = tx.last_insert_rowid();
            tx.execute(
                "INSERT INTO managed_runners (policy_id, runner_id, name, executor, labels, status, launched_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'ready', ?6)",
                params![
                    policy.id,
                    runner_id,
                    &name,
                    &policy.executor,
                    policy.labels.join(" "),
                    now,
                ],
            )?;
            let managed_id = tx.last_insert_rowid();
            tx.execute(
                "UPDATE runner_autoscale_policies SET desired_runners = ?1, last_scaled_at = ?2 WHERE id = ?3",
                params![new_desired, now, policy.id],
            )?;
            tx.execute(
                "INSERT INTO runner_autoscale_events
                    (policy_id, action, reason, queue_depth, previous_desired, new_desired, runner_name, created_at)
                 VALUES (?1, 'scale_up', ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    policy.id,
                    reason,
                    queue_depth,
                    previous_desired,
                    new_desired,
                    &name,
                    now,
                ],
            )?;
            tx.commit()?;
            Ok(ProvisionedRunner {
                managed: ManagedRunnerRecord {
                    id: managed_id,
                    policy_id: policy.id,
                    runner_id,
                    name,
                    executor: policy.executor,
                    labels: policy.labels,
                    status: "ready".into(),
                    launched_at: now,
                    last_job_at: None,
                },
                token,
            })
        })
        .await
    }

    /// Removes a managed runner whose process has ended (an ephemeral runner that ran its
    /// job, or one that crashed), with its registration.
    pub async fn retire_managed_runner(&self, runner_id: i64, reason: String) -> Result<()> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let row: Option<(i64, i64, String)> = tx
                .query_row(
                    "SELECT id, policy_id, name FROM managed_runners WHERE runner_id = ?1",
                    [runner_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((managed_id, policy_id, name)) = row else {
                return Ok(());
            };
            tx.execute("DELETE FROM managed_runners WHERE id = ?1", [managed_id])?;
            tx.execute("DELETE FROM runners WHERE id = ?1", [runner_id])?;
            tx.execute(
                "INSERT INTO runner_autoscale_events
                    (policy_id, action, reason, queue_depth, previous_desired, new_desired, runner_name, created_at)
                 SELECT ?1, 'retired', ?2, 0, desired_runners, desired_runners, ?3, ?4
                   FROM runner_autoscale_policies WHERE id = ?1",
                params![policy_id, reason, &name, now_millis()],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    pub async fn terminate_idle_managed_runners(
        &self,
        policy_id: i64,
        count: usize,
        queue_depth: i64,
        previous_desired: i64,
        new_desired: i64,
        reason: String,
    ) -> Result<Vec<String>> {
        self.call(move |conn| {
            let now = now_millis();
            let tx = conn.transaction()?;
            let mut stmt = tx.prepare(
                "SELECT m.id, m.runner_id, m.name
                   FROM managed_runners m
                   WHERE m.policy_id = ?1
                     AND NOT EXISTS (
                        SELECT 1 FROM run_jobs j WHERE j.runner_id = m.runner_id AND j.status = 'running'
                     )
                   ORDER BY m.id ASC LIMIT ?2",
            )?;
            let victims: Vec<(i64, i64, String)> = stmt
                .query_map(params![policy_id, count as i64], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            drop(stmt);

            let mut names = Vec::with_capacity(victims.len());
            for (managed_id, runner_id, name) in victims {
                tx.execute("DELETE FROM managed_runners WHERE id = ?1", [managed_id])?;
                tx.execute("DELETE FROM runners WHERE id = ?1", [runner_id])?;
                tx.execute(
                    "INSERT INTO runner_autoscale_events
                        (policy_id, action, reason, queue_depth, previous_desired, new_desired, runner_name, created_at)
                     VALUES (?1, 'scale_down', ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        policy_id,
                        &reason,
                        queue_depth,
                        previous_desired,
                        new_desired,
                        &name,
                        now,
                    ],
                )?;
                names.push(name);
            }
            tx.execute(
                "UPDATE runner_autoscale_policies SET desired_runners = ?1, last_scaled_at = ?2 WHERE id = ?3",
                params![new_desired, now, policy_id],
            )?;
            tx.commit()?;
            Ok(names)
        })
        .await
    }
}

// ---------------------------------------------------------------------------------------------
// 3. Shared Cross-Runner Docker/OCI Layer Cache

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DockerLayerCacheEntry {
    pub id: i64,
    pub project_id: i64,
    pub scope_key: String,
    pub layer_digest: String,
    pub media_type: String,
    pub size_bytes: i64,
    pub hit_count: i64,
    pub source_runner_id: Option<i64>,
    pub created_at: i64,
    pub last_hit_at: i64,
    pub expires_at: i64,
}

fn layer_row(r: &Row) -> rusqlite::Result<DockerLayerCacheEntry> {
    Ok(DockerLayerCacheEntry {
        id: r.get(0)?,
        project_id: r.get(1)?,
        scope_key: r.get(2)?,
        layer_digest: r.get(3)?,
        media_type: r.get(4)?,
        size_bytes: r.get(5)?,
        hit_count: r.get(6)?,
        source_runner_id: r.get(7)?,
        created_at: r.get(8)?,
        last_hit_at: r.get(9)?,
        expires_at: r.get(10)?,
    })
}

pub struct NewLayerCacheEntry {
    pub project_id: i64,
    pub scope_key: String,
    pub layer_digest: String,
    pub media_type: String,
    pub size_bytes: i64,
    pub source_runner_id: Option<i64>,
    pub ttl_ms: i64,
}

impl Store {
    pub async fn put_docker_layer_cache(
        &self,
        input: NewLayerCacheEntry,
    ) -> Result<DockerLayerCacheEntry> {
        self.call(move |conn| {
            let now = now_millis();
            let expires_at = now + input.ttl_ms.max(60_000);
            conn.execute(
                "INSERT INTO docker_layer_caches
                    (project_id, scope_key, layer_digest, media_type, size_bytes, hit_count,
                     source_runner_id, created_at, last_hit_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, ?7, ?8)
                 ON CONFLICT(project_id, scope_key, layer_digest) DO UPDATE SET
                    media_type = excluded.media_type,
                    size_bytes = excluded.size_bytes,
                    source_runner_id = COALESCE(excluded.source_runner_id, docker_layer_caches.source_runner_id),
                    last_hit_at = excluded.last_hit_at,
                    expires_at = excluded.expires_at",
                params![
                    input.project_id,
                    &input.scope_key,
                    &input.layer_digest,
                    input.media_type,
                    input.size_bytes,
                    input.source_runner_id,
                    now,
                    expires_at,
                ],
            )?;
            Ok(conn.query_row(
                "SELECT id, project_id, scope_key, layer_digest, media_type, size_bytes, hit_count,
                        source_runner_id, created_at, last_hit_at, expires_at
                   FROM docker_layer_caches
                  WHERE project_id = ?1 AND scope_key = ?2 AND layer_digest = ?3",
                params![input.project_id, &input.scope_key, &input.layer_digest],
                layer_row,
            )?)
        })
        .await
    }

    pub async fn list_docker_layer_caches(
        &self,
        project_id: i64,
        scope_key: Option<String>,
    ) -> Result<Vec<DockerLayerCacheEntry>> {
        self.call(move |conn| {
            let now = now_millis();
            let mut sql = String::from(
                "SELECT id, project_id, scope_key, layer_digest, media_type, size_bytes, hit_count,
                        source_runner_id, created_at, last_hit_at, expires_at
                   FROM docker_layer_caches
                  WHERE project_id = ?1 AND expires_at > ?2",
            );
            let mut bind: Vec<rusqlite::types::Value> = vec![project_id.into(), now.into()];
            if let Some(s) = scope_key {
                sql.push_str(" AND scope_key = ?3");
                bind.push(s.into());
            }
            sql.push_str(" ORDER BY last_hit_at DESC LIMIT 500");
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(rusqlite::params_from_iter(bind), layer_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn hit_docker_layer_cache(
        &self,
        project_id: i64,
        layer_digest: String,
    ) -> Result<Option<DockerLayerCacheEntry>> {
        self.call(move |conn| {
            let now = now_millis();
            let entry = conn
                .query_row(
                    "SELECT id, project_id, scope_key, layer_digest, media_type, size_bytes, hit_count,
                            source_runner_id, created_at, last_hit_at, expires_at
                       FROM docker_layer_caches
                      WHERE project_id = ?1 AND layer_digest = ?2 AND expires_at > ?3
                      ORDER BY last_hit_at DESC LIMIT 1",
                    params![project_id, &layer_digest, now],
                    layer_row,
                )
                .optional()?;
            let Some(mut e) = entry else {
                return Ok(None);
            };
            conn.execute(
                "UPDATE docker_layer_caches SET hit_count = hit_count + 1, last_hit_at = ?1 WHERE id = ?2",
                params![now, e.id],
            )?;
            e.hit_count += 1;
            e.last_hit_at = now;
            Ok(Some(e))
        })
        .await
    }

    /// Deletes one project's entry. Returns the digest when no project refers to the blob
    /// any more, so the caller can remove the file.
    pub async fn delete_docker_layer_cache(
        &self,
        project_id: i64,
        id: i64,
    ) -> Result<Option<String>> {
        self.call(move |conn| {
            let digest: String = conn
                .query_row(
                    "SELECT layer_digest FROM docker_layer_caches WHERE project_id = ?1 AND id = ?2",
                    params![project_id, id],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;
            conn.execute("DELETE FROM docker_layer_caches WHERE id = ?1", [id])?;
            let refs: i64 = conn.query_row(
                "SELECT COUNT(*) FROM docker_layer_caches WHERE layer_digest = ?1",
                [&digest],
                |r| r.get(0),
            )?;
            Ok((refs == 0).then_some(digest))
        })
        .await
    }

    pub async fn prune_docker_layer_caches(&self, project_id: i64) -> Result<(usize, Vec<String>)> {
        self.call(move |conn| {
            let now = now_millis();
            let mut stmt = conn.prepare(
                "SELECT layer_digest FROM docker_layer_caches WHERE project_id = ?1 AND expires_at <= ?2",
            )?;
            let expired: Vec<String> = stmt
                .query_map(params![project_id, now], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            drop(stmt);
            let n = conn.execute(
                "DELETE FROM docker_layer_caches WHERE project_id = ?1 AND expires_at <= ?2",
                params![project_id, now],
            )?;
            // Return digests not referenced elsewhere so caller can remove orphan files
            let mut orphan_digests = Vec::new();
            for d in expired {
                let refs: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM docker_layer_caches WHERE layer_digest = ?1",
                    [&d],
                    |r| r.get(0),
                )?;
                if refs == 0 {
                    orphan_digests.push(d);
                }
            }
            Ok((n, orphan_digests))
        })
        .await
    }
}

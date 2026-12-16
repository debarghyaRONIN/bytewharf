//! Persistence for Phase 25 Feature Flags & Experiments.

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::{Value, json};

use super::{Result, Store, StoreError, conflict, now_millis};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlagSegment {
    pub id: i64,
    pub project_id: i64,
    pub key: String,
    pub name: String,
    pub description: String,
    pub rules: Value,
    pub included: Vec<String>,
    pub excluded: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FeatureFlag {
    pub id: i64,
    pub project_id: i64,
    pub key: String,
    pub name: String,
    pub description: String,
    pub kind: String,
    pub variations: Value,
    pub default_variation: String,
    pub lifecycle_status: String,
    pub is_permanent: bool,
    pub tags: Vec<String>,
    pub last_evaluated_at: Option<i64>,
    pub evaluations_count: i64,
    pub owner_id: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlagEnvConfig {
    pub id: i64,
    pub flag_id: i64,
    pub environment: String,
    pub enabled: bool,
    pub off_variation: String,
    pub fallthrough: Value,
    pub targets: Value,
    pub rules: Value,
    pub progressive: Value,
    pub version: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlagSnapshot {
    pub id: i64,
    pub flag_id: i64,
    pub environment: String,
    pub version: i64,
    pub config: Value,
    pub note: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlagChangeRequest {
    pub id: i64,
    pub project_id: i64,
    pub flag_id: i64,
    pub environment: String,
    pub title: String,
    pub scheduled_at: Option<i64>,
    pub patch: Value,
    pub status: String,
    pub requested_by: Option<i64>,
    pub reviewed_by: Option<i64>,
    pub created_at: i64,
    pub applied_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlagSdkKey {
    pub id: i64,
    pub project_id: i64,
    pub environment: String,
    pub name: String,
    pub key_prefix: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Experiment {
    pub id: i64,
    pub project_id: i64,
    pub flag_id: i64,
    pub environment: String,
    pub key: String,
    pub name: String,
    pub hypothesis: String,
    pub primary_metric: String,
    pub control_variation: String,
    pub treatment_variation: String,
    pub traffic_percent: i64,
    pub status: String,
    pub winner_variation: String,
    pub started_at: Option<i64>,
    pub ended_at: Option<i64>,
    pub created_at: i64,
}

fn seg_row(r: &Row) -> rusqlite::Result<FlagSegment> {
    let rs: String = r.get(5)?;
    let inc: String = r.get(6)?;
    let exc: String = r.get(7)?;
    Ok(FlagSegment {
        id: r.get(0)?,
        project_id: r.get(1)?,
        key: r.get(2)?,
        name: r.get(3)?,
        description: r.get(4)?,
        rules: serde_json::from_str(&rs).unwrap_or(Value::Array(vec![])),
        included: serde_json::from_str(&inc).unwrap_or_default(),
        excluded: serde_json::from_str(&exc).unwrap_or_default(),
        created_at: r.get(8)?,
        updated_at: r.get(9)?,
    })
}

fn flag_row(r: &Row) -> rusqlite::Result<FeatureFlag> {
    let vs: String = r.get(6)?;
    let ts: String = r.get(10)?;
    Ok(FeatureFlag {
        id: r.get(0)?,
        project_id: r.get(1)?,
        key: r.get(2)?,
        name: r.get(3)?,
        description: r.get(4)?,
        kind: r.get(5)?,
        variations: serde_json::from_str(&vs).unwrap_or(Value::Array(vec![])),
        default_variation: r.get(7)?,
        lifecycle_status: r.get(8)?,
        is_permanent: r.get::<_, i64>(9)? != 0,
        tags: serde_json::from_str(&ts).unwrap_or_default(),
        last_evaluated_at: r.get(11)?,
        evaluations_count: r.get(12)?,
        owner_id: r.get(13)?,
        created_at: r.get(14)?,
        updated_at: r.get(15)?,
    })
}

fn env_cfg_row(r: &Row) -> rusqlite::Result<FlagEnvConfig> {
    let ft: String = r.get(5)?;
    let tg: String = r.get(6)?;
    let rl: String = r.get(7)?;
    let pr: String = r.get(8)?;
    Ok(FlagEnvConfig {
        id: r.get(0)?,
        flag_id: r.get(1)?,
        environment: r.get(2)?,
        enabled: r.get::<_, i64>(3)? != 0,
        off_variation: r.get(4)?,
        fallthrough: serde_json::from_str(&ft).unwrap_or_else(|_| json!({})),
        targets: serde_json::from_str(&tg).unwrap_or(Value::Array(vec![])),
        rules: serde_json::from_str(&rl).unwrap_or(Value::Array(vec![])),
        progressive: serde_json::from_str(&pr).unwrap_or_else(|_| json!({})),
        version: r.get(9)?,
        updated_at: r.get(10)?,
    })
}

fn cr_row(r: &Row) -> rusqlite::Result<FlagChangeRequest> {
    let ps: String = r.get(6)?;
    Ok(FlagChangeRequest {
        id: r.get(0)?,
        project_id: r.get(1)?,
        flag_id: r.get(2)?,
        environment: r.get(3)?,
        title: r.get(4)?,
        scheduled_at: r.get(5)?,
        patch: serde_json::from_str(&ps).unwrap_or_else(|_| json!({})),
        status: r.get(7)?,
        requested_by: r.get(8)?,
        reviewed_by: r.get(9)?,
        created_at: r.get(10)?,
        applied_at: r.get(11)?,
    })
}

fn exp_row(r: &Row) -> rusqlite::Result<Experiment> {
    Ok(Experiment {
        id: r.get(0)?,
        project_id: r.get(1)?,
        flag_id: r.get(2)?,
        environment: r.get(3)?,
        key: r.get(4)?,
        name: r.get(5)?,
        hypothesis: r.get(6)?,
        primary_metric: r.get(7)?,
        control_variation: r.get(8)?,
        treatment_variation: r.get(9)?,
        traffic_percent: r.get(10)?,
        status: r.get(11)?,
        winner_variation: r.get(12)?,
        started_at: r.get(13)?,
        ended_at: r.get(14)?,
        created_at: r.get(15)?,
    })
}

const FLAG_COLS: &str = "id, project_id, key, name, description, kind, variations_json, default_variation, lifecycle_status, is_permanent, tags_json, last_evaluated_at, evaluations_count, owner_id, created_at, updated_at";
const ENV_COLS: &str = "id, flag_id, environment, enabled, off_variation, fallthrough_json, targets_json, rules_json, progressive_json, version, updated_at";

pub struct NewFlagChangeRequest {
    pub project_id: i64,
    pub flag_id: i64,
    pub environment: String,
    pub title: String,
    pub scheduled_at: Option<i64>,
    pub patch: Value,
    pub status: String,
    pub requested_by: Option<i64>,
}

impl Store {
    #[allow(clippy::too_many_arguments)]
    pub async fn create_flag_segment(
        &self,
        project_id: i64,
        key: String,
        name: String,
        description: String,
        rules: Value,
        included: Vec<String>,
        excluded: Vec<String>,
    ) -> Result<FlagSegment> {
        self.call(move |conn| {
            let now = now_millis();
            let rs = serde_json::to_string(&rules).unwrap_or_else(|_| "[]".into());
            let inc = serde_json::to_string(&included).unwrap_or_else(|_| "[]".into());
            let exc = serde_json::to_string(&excluded).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO flag_segments (project_id, key, name, description, rules_json, included_json, excluded_json, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
                params![project_id, key, name, description, rs, inc, exc, now],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, key, name, description, rules_json, included_json, excluded_json, created_at, updated_at
                 FROM flag_segments WHERE id = ?1",
                [id],
                seg_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_flag_segments(&self, project_id: i64) -> Result<Vec<FlagSegment>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, key, name, description, rules_json, included_json, excluded_json, created_at, updated_at
                 FROM flag_segments WHERE project_id = ?1 ORDER BY key",
            )?;
            let rows = stmt.query_map([project_id], seg_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn delete_flag_segment(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM flag_segments WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_feature_flag(
        &self,
        project_id: i64,
        key: String,
        name: String,
        description: String,
        kind: String,
        variations: Value,
        default_variation: String,
        is_permanent: bool,
        tags: Vec<String>,
        owner_id: Option<i64>,
    ) -> Result<FeatureFlag> {
        self.call(move |conn| {
            let now = now_millis();
            let vs = serde_json::to_string(&variations).unwrap_or_else(|_| "[]".into());
            let ts = serde_json::to_string(&tags).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT INTO feature_flags (
                    project_id, key, name, description, kind, variations_json, default_variation,
                    is_permanent, tags_json, owner_id, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
                params![
                    project_id,
                    key,
                    name,
                    description,
                    kind,
                    vs,
                    default_variation,
                    i64::from(is_permanent),
                    ts,
                    owner_id,
                    now
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                &format!("SELECT {FLAG_COLS} FROM feature_flags WHERE id = ?1"),
                [id],
                flag_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_feature_flags(&self, project_id: i64) -> Result<Vec<FeatureFlag>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {FLAG_COLS} FROM feature_flags WHERE project_id = ?1 ORDER BY id DESC"
            ))?;
            let rows = stmt.query_map([project_id], flag_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_feature_flag(&self, project_id: i64, id: i64) -> Result<FeatureFlag> {
        self.call(move |conn| {
            conn.query_row(
                &format!("SELECT {FLAG_COLS} FROM feature_flags WHERE id = ?1 AND project_id = ?2"),
                params![id, project_id],
                flag_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn find_feature_flag_by_key(
        &self,
        project_id: i64,
        key: &str,
    ) -> Result<FeatureFlag> {
        let key = key.to_string();
        self.call(move |conn| {
            conn.query_row(
                &format!(
                    "SELECT {FLAG_COLS} FROM feature_flags WHERE project_id = ?1 AND key = ?2"
                ),
                params![project_id, key],
                flag_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn set_flag_lifecycle(
        &self,
        project_id: i64,
        id: i64,
        status: &str,
    ) -> Result<FeatureFlag> {
        let status = status.to_string();
        self.call(move |conn| {
            let now = now_millis();
            let n = conn.execute(
                "UPDATE feature_flags SET lifecycle_status = ?3, updated_at = ?4 WHERE id = ?1 AND project_id = ?2",
                params![id, project_id, status, now],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                &format!("SELECT {FLAG_COLS} FROM feature_flags WHERE id = ?1"),
                [id],
                flag_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn cleanup_stale_flags(&self, project_id: i64, archive: bool) -> Result<i64> {
        self.call(move |conn| {
            let now = now_millis();
            let n = if archive {
                conn.execute(
                    "UPDATE feature_flags SET lifecycle_status = 'archived', updated_at = ?2
                     WHERE project_id = ?1 AND is_permanent = 0 AND lifecycle_status IN ('stale', 'paused')",
                    params![project_id, now],
                )?
            } else {
                conn.execute(
                    "DELETE FROM feature_flags WHERE project_id = ?1 AND is_permanent = 0 AND lifecycle_status IN ('stale', 'archived')",
                    [project_id],
                )?
            };
            Ok(n as i64)
        })
        .await
    }

    pub async fn delete_feature_flag(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM feature_flags WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_flag_env_config(
        &self,
        flag_id: i64,
        environment: String,
        enabled: bool,
        off_variation: String,
        fallthrough: Value,
        targets: Value,
        rules: Value,
        progressive: Value,
        note: String,
        actor_id: Option<i64>,
    ) -> Result<FlagEnvConfig> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let ft_s = serde_json::to_string(&fallthrough).unwrap_or_else(|_| "{}".into());
            let tg_s = serde_json::to_string(&targets).unwrap_or_else(|_| "[]".into());
            let rl_s = serde_json::to_string(&rules).unwrap_or_else(|_| "[]".into());
            let pr_s = serde_json::to_string(&progressive).unwrap_or_else(|_| "{}".into());
            tx.execute(
                "INSERT INTO flag_environment_configs (
                    flag_id, environment, enabled, off_variation, fallthrough_json, targets_json, rules_json, progressive_json, version, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9)
                 ON CONFLICT (flag_id, environment) DO UPDATE SET
                    enabled = excluded.enabled,
                    off_variation = excluded.off_variation,
                    fallthrough_json = excluded.fallthrough_json,
                    targets_json = excluded.targets_json,
                    rules_json = excluded.rules_json,
                    progressive_json = excluded.progressive_json,
                    version = flag_environment_configs.version + 1,
                    updated_at = excluded.updated_at",
                params![flag_id, environment, i64::from(enabled), off_variation, ft_s, tg_s, rl_s, pr_s, now],
            )?;
            let cfg = tx.query_row(
                &format!("SELECT {ENV_COLS} FROM flag_environment_configs WHERE flag_id = ?1 AND environment = ?2"),
                params![flag_id, environment],
                env_cfg_row,
            )?;
            let snap = serde_json::to_string(&cfg).unwrap_or_else(|_| "{}".into());
            tx.execute(
                "INSERT INTO flag_config_snapshots (flag_id, environment, version, config_json, created_by, note, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![flag_id, environment, cfg.version, snap, actor_id, note, now],
            )?;
            tx.commit()?;
            Ok(cfg)
        })
        .await
    }

    pub async fn list_flag_env_configs(&self, flag_id: i64) -> Result<Vec<FlagEnvConfig>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT {ENV_COLS} FROM flag_environment_configs WHERE flag_id = ?1 ORDER BY environment"
            ))?;
            let rows = stmt.query_map([flag_id], env_cfg_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_flag_env_config(
        &self,
        flag_id: i64,
        environment: &str,
    ) -> Result<Option<FlagEnvConfig>> {
        let environment = environment.to_string();
        self.call(move |conn| {
            Ok(conn
                .query_row(
                    &format!("SELECT {ENV_COLS} FROM flag_environment_configs WHERE flag_id = ?1 AND environment = ?2"),
                    params![flag_id, environment],
                    env_cfg_row,
                )
                .optional()?)
        })
        .await
    }

    pub async fn list_flag_snapshots(
        &self,
        flag_id: i64,
        environment: &str,
    ) -> Result<Vec<FlagSnapshot>> {
        let environment = environment.to_string();
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, flag_id, environment, version, config_json, note, created_at
                 FROM flag_config_snapshots WHERE flag_id = ?1 AND environment = ?2 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map(params![flag_id, environment], |r| {
                let c: String = r.get(4)?;
                Ok(FlagSnapshot {
                    id: r.get(0)?,
                    flag_id: r.get(1)?,
                    environment: r.get(2)?,
                    version: r.get(3)?,
                    config: serde_json::from_str(&c).unwrap_or_else(|_| json!({})),
                    note: r.get(5)?,
                    created_at: r.get(6)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn create_flag_change_request(
        &self,
        input: NewFlagChangeRequest,
    ) -> Result<FlagChangeRequest> {
        self.call(move |conn| {
            let now = now_millis();
            let ps = serde_json::to_string(&input.patch).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO flag_change_requests (project_id, flag_id, environment, title, scheduled_at, patch_json, status, requested_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    input.project_id,
                    input.flag_id,
                    input.environment,
                    input.title,
                    input.scheduled_at,
                    ps,
                    input.status,
                    input.requested_by,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, flag_id, environment, title, scheduled_at, patch_json, status, requested_by, reviewed_by, created_at, applied_at
                 FROM flag_change_requests WHERE id = ?1",
                [id],
                cr_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_flag_change_requests(
        &self,
        project_id: i64,
    ) -> Result<Vec<FlagChangeRequest>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, flag_id, environment, title, scheduled_at, patch_json, status, requested_by, reviewed_by, created_at, applied_at
                 FROM flag_change_requests WHERE project_id = ?1 ORDER BY id DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([project_id], cr_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_flag_change_request(
        &self,
        project_id: i64,
        id: i64,
    ) -> Result<FlagChangeRequest> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, flag_id, environment, title, scheduled_at, patch_json, status, requested_by, reviewed_by, created_at, applied_at
                 FROM flag_change_requests WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
                cr_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn update_flag_change_request_status(
        &self,
        id: i64,
        status: &str,
        reviewed_by: Option<i64>,
        applied_at: Option<i64>,
    ) -> Result<FlagChangeRequest> {
        let status = status.to_string();
        self.call(move |conn| {
            conn.execute(
                "UPDATE flag_change_requests SET status = ?2, reviewed_by = COALESCE(?3, reviewed_by), applied_at = COALESCE(?4, applied_at) WHERE id = ?1",
                params![id, status, reviewed_by, applied_at],
            )?;
            conn.query_row(
                "SELECT id, project_id, flag_id, environment, title, scheduled_at, patch_json, status, requested_by, reviewed_by, created_at, applied_at
                 FROM flag_change_requests WHERE id = ?1",
                [id],
                cr_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn create_flag_sdk_key(
        &self,
        project_id: i64,
        environment: String,
        name: String,
        key_prefix: String,
        key_hash: String,
    ) -> Result<FlagSdkKey> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO flag_sdk_keys (project_id, environment, name, key_prefix, key_hash, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![project_id, environment, name, key_prefix, key_hash, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, environment, name, key_prefix, created_at FROM flag_sdk_keys WHERE id = ?1",
                [id],
                |r| {
                    Ok(FlagSdkKey {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        environment: r.get(2)?,
                        name: r.get(3)?,
                        key_prefix: r.get(4)?,
                        created_at: r.get(5)?,
                    })
                },
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn find_sdk_key_by_hash(&self, key_hash: &str) -> Result<FlagSdkKey> {
        let key_hash = key_hash.to_string();
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, environment, name, key_prefix, created_at FROM flag_sdk_keys WHERE key_hash = ?1",
                [key_hash],
                |r| {
                    Ok(FlagSdkKey {
                        id: r.get(0)?,
                        project_id: r.get(1)?,
                        environment: r.get(2)?,
                        name: r.get(3)?,
                        key_prefix: r.get(4)?,
                        created_at: r.get(5)?,
                    })
                },
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn list_flag_sdk_keys(&self, project_id: i64) -> Result<Vec<FlagSdkKey>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, environment, name, key_prefix, created_at FROM flag_sdk_keys WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                Ok(FlagSdkKey {
                    id: r.get(0)?,
                    project_id: r.get(1)?,
                    environment: r.get(2)?,
                    name: r.get(3)?,
                    key_prefix: r.get(4)?,
                    created_at: r.get(5)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record_flag_event(
        &self,
        project_id: i64,
        flag_id: i64,
        environment: &str,
        user_key: &str,
        variation: &str,
        event_kind: &str,
        metric_name: &str,
        metric_value: f64,
    ) -> Result<()> {
        let environment = environment.to_string();
        let user_key = user_key.to_string();
        let variation = variation.to_string();
        let event_kind = event_kind.to_string();
        let metric_name = metric_name.to_string();
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO flag_events (project_id, flag_id, environment, user_key, variation, event_kind, metric_name, metric_value, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![project_id, flag_id, environment, user_key, variation, event_kind, metric_name, metric_value, now],
            )?;
            if event_kind == "exposure" {
                conn.execute(
                    "UPDATE feature_flags SET evaluations_count = evaluations_count + 1, last_evaluated_at = ?2 WHERE id = ?1",
                    params![flag_id, now],
                )?;
            }
            Ok(())
        })
        .await
    }

    pub async fn flag_variation_counts(
        &self,
        flag_id: i64,
        environment: Option<String>,
    ) -> Result<Vec<(String, String, i64)>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT variation, event_kind, COUNT(*) FROM flag_events
                 WHERE flag_id = ?1 AND (?2 IS NULL OR environment = ?2)
                 GROUP BY variation, event_kind",
            )?;
            let rows = stmt.query_map(params![flag_id, environment], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_experiment(
        &self,
        project_id: i64,
        flag_id: i64,
        environment: String,
        key: String,
        name: String,
        hypothesis: String,
        primary_metric: String,
        control_variation: String,
        treatment_variation: String,
        traffic_percent: i64,
    ) -> Result<Experiment> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO experiments (
                    project_id, flag_id, environment, key, name, hypothesis, primary_metric,
                    control_variation, treatment_variation, traffic_percent, status, started_at, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'running', ?11, ?11)",
                params![
                    project_id, flag_id, environment, key, name, hypothesis, primary_metric,
                    control_variation, treatment_variation, traffic_percent, now
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, flag_id, environment, key, name, hypothesis, primary_metric, control_variation, treatment_variation, traffic_percent, status, winner_variation, started_at, ended_at, created_at
                 FROM experiments WHERE id = ?1",
                [id],
                exp_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_experiments(&self, project_id: i64) -> Result<Vec<Experiment>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, flag_id, environment, key, name, hypothesis, primary_metric, control_variation, treatment_variation, traffic_percent, status, winner_variation, started_at, ended_at, created_at
                 FROM experiments WHERE project_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([project_id], exp_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_experiment(&self, project_id: i64, id: i64) -> Result<Experiment> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, flag_id, environment, key, name, hypothesis, primary_metric, control_variation, treatment_variation, traffic_percent, status, winner_variation, started_at, ended_at, created_at
                 FROM experiments WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
                exp_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn complete_experiment(
        &self,
        project_id: i64,
        id: i64,
        winner: String,
    ) -> Result<Experiment> {
        self.call(move |conn| {
            let now = now_millis();
            let n = conn.execute(
                "UPDATE experiments SET status = 'completed', winner_variation = ?3, ended_at = ?4 WHERE id = ?1 AND project_id = ?2",
                params![id, project_id, winner, now],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            conn.query_row(
                "SELECT id, project_id, flag_id, environment, key, name, hypothesis, primary_metric, control_variation, treatment_variation, traffic_percent, status, winner_variation, started_at, ended_at, created_at
                 FROM experiments WHERE id = ?1",
                [id],
                exp_row,
            )
            .map_err(Into::into)
        })
        .await
    }
}

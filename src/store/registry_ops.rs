//! Persistence for Phase 20 Registry Operations: retention & cleanup policies, upstream proxies &
//! caching, multi-region replication rules & runs, artifact promotion stages, custom metadata, and
//! artifact audit trails.

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::Value;

use super::{Result, Store, StoreError, conflict, now_millis};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactRetentionPolicy {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub format: String,
    pub name_pattern: String,
    pub keep_last: i64,
    pub max_age_days: i64,
    pub protect_regex: String,
    pub enabled: bool,
    pub last_run_at: Option<i64>,
    pub last_deleted_count: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewRetentionPolicy {
    pub project_id: i64,
    pub name: String,
    pub format: String,
    pub name_pattern: String,
    pub keep_last: i64,
    pub max_age_days: i64,
    pub protect_regex: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamProxy {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub format: String,
    pub upstream_url: String,
    pub priority: i64,
    pub cache_ttl_seconds: i64,
    pub username: String,
    pub has_credentials: bool,
    pub enabled: bool,
    pub cache_hits: i64,
    pub upstream_fetches: i64,
    pub last_fetch_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewUpstreamProxy {
    pub project_id: i64,
    pub name: String,
    pub format: String,
    pub upstream_url: String,
    pub priority: i64,
    pub cache_ttl_seconds: i64,
    pub username: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactReplicationRule {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub region: String,
    pub format_filter: String,
    pub name_pattern: String,
    pub target_url: String,
    pub target_project: String,
    pub container_registry_id: Option<i64>,
    pub username: String,
    pub has_credentials: bool,
    pub enabled: bool,
    pub last_synced_at: Option<i64>,
    pub last_status: String,
    pub last_message: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewReplicationRule {
    pub project_id: i64,
    pub name: String,
    pub region: String,
    pub format_filter: String,
    pub name_pattern: String,
    pub target_url: String,
    pub target_project: String,
    pub container_registry_id: Option<i64>,
    pub username: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactReplicationRun {
    pub id: i64,
    pub rule_id: i64,
    pub project_id: i64,
    pub region: String,
    pub format: String,
    pub artifact_name: String,
    pub version_or_tag: String,
    pub status: String,
    pub detail: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactPromotion {
    pub id: i64,
    pub project_id: i64,
    pub artifact_kind: String,
    pub package_id: Option<i64>,
    pub artifact_name: String,
    pub version_or_tag: String,
    pub from_stage: String,
    pub to_stage: String,
    pub retagged_to: String,
    pub target_project_id: Option<i64>,
    pub promoted_by: Option<i64>,
    pub notes: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewArtifactPromotion {
    pub project_id: i64,
    pub artifact_kind: String,
    pub package_id: Option<i64>,
    pub artifact_name: String,
    pub version_or_tag: String,
    pub from_stage: String,
    pub to_stage: String,
    pub retagged_to: String,
    pub target_project_id: Option<i64>,
    pub promoted_by: Option<i64>,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactMetadataEntry {
    pub id: i64,
    pub project_id: i64,
    pub artifact_kind: String,
    pub artifact_name: String,
    pub version_or_tag: String,
    pub labels: Value,
    pub annotations: Value,
    pub updated_by: Option<i64>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactAuditEvent {
    pub id: i64,
    pub project_id: i64,
    pub actor_id: Option<i64>,
    pub actor_username: String,
    pub action: String,
    pub format: String,
    pub artifact_name: String,
    pub version_or_tag: String,
    pub digest: String,
    pub region: String,
    pub details: Value,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewArtifactAuditEvent {
    pub project_id: i64,
    pub actor_id: Option<i64>,
    pub actor_username: String,
    pub action: String,
    pub format: String,
    pub artifact_name: String,
    pub version_or_tag: String,
    pub digest: String,
    pub region: String,
    pub details: Value,
}

#[derive(Debug, Clone)]
pub struct PackageVersionCacheInfo {
    pub version_id: i64,
    pub stage: String,
    pub cached_from_proxy_id: Option<i64>,
}

fn policy_from_row(r: &Row) -> rusqlite::Result<ArtifactRetentionPolicy> {
    Ok(ArtifactRetentionPolicy {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        format: r.get(3)?,
        name_pattern: r.get(4)?,
        keep_last: r.get(5)?,
        max_age_days: r.get(6)?,
        protect_regex: r.get(7)?,
        enabled: r.get::<_, i64>(8)? != 0,
        last_run_at: r.get(9)?,
        last_deleted_count: r.get(10)?,
        created_at: r.get(11)?,
        updated_at: r.get(12)?,
    })
}

fn proxy_from_row(r: &Row) -> rusqlite::Result<UpstreamProxy> {
    Ok(UpstreamProxy {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        format: r.get(3)?,
        upstream_url: r.get(4)?,
        priority: r.get(5)?,
        cache_ttl_seconds: r.get(6)?,
        username: r.get(7)?,
        has_credentials: r.get::<_, i64>(8)? != 0,
        enabled: r.get::<_, i64>(9)? != 0,
        cache_hits: r.get(10)?,
        upstream_fetches: r.get(11)?,
        last_fetch_at: r.get(12)?,
        created_at: r.get(13)?,
        updated_at: r.get(14)?,
    })
}

fn repl_from_row(r: &Row) -> rusqlite::Result<ArtifactReplicationRule> {
    Ok(ArtifactReplicationRule {
        id: r.get(0)?,
        project_id: r.get(1)?,
        name: r.get(2)?,
        region: r.get(3)?,
        format_filter: r.get(4)?,
        name_pattern: r.get(5)?,
        target_url: r.get(6)?,
        target_project: r.get(7)?,
        container_registry_id: r.get(8)?,
        username: r.get(9)?,
        has_credentials: r.get::<_, i64>(10)? != 0,
        enabled: r.get::<_, i64>(11)? != 0,
        last_synced_at: r.get(12)?,
        last_status: r.get(13)?,
        last_message: r.get(14)?,
        created_at: r.get(15)?,
        updated_at: r.get(16)?,
    })
}

fn repl_run_from_row(r: &Row) -> rusqlite::Result<ArtifactReplicationRun> {
    Ok(ArtifactReplicationRun {
        id: r.get(0)?,
        rule_id: r.get(1)?,
        project_id: r.get(2)?,
        region: r.get(3)?,
        format: r.get(4)?,
        artifact_name: r.get(5)?,
        version_or_tag: r.get(6)?,
        status: r.get(7)?,
        detail: r.get(8)?,
        created_at: r.get(9)?,
    })
}

fn promo_from_row(r: &Row) -> rusqlite::Result<ArtifactPromotion> {
    Ok(ArtifactPromotion {
        id: r.get(0)?,
        project_id: r.get(1)?,
        artifact_kind: r.get(2)?,
        package_id: r.get(3)?,
        artifact_name: r.get(4)?,
        version_or_tag: r.get(5)?,
        from_stage: r.get(6)?,
        to_stage: r.get(7)?,
        retagged_to: r.get(8)?,
        target_project_id: r.get(9)?,
        promoted_by: r.get(10)?,
        notes: r.get(11)?,
        created_at: r.get(12)?,
    })
}

fn meta_from_row(r: &Row) -> rusqlite::Result<ArtifactMetadataEntry> {
    let ls: String = r.get(5)?;
    let ans: String = r.get(6)?;
    Ok(ArtifactMetadataEntry {
        id: r.get(0)?,
        project_id: r.get(1)?,
        artifact_kind: r.get(2)?,
        artifact_name: r.get(3)?,
        version_or_tag: r.get(4)?,
        labels: serde_json::from_str(&ls).unwrap_or(Value::Object(Default::default())),
        annotations: serde_json::from_str(&ans).unwrap_or(Value::Object(Default::default())),
        updated_by: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

fn audit_from_row(r: &Row) -> rusqlite::Result<ArtifactAuditEvent> {
    let ds: String = r.get(10)?;
    Ok(ArtifactAuditEvent {
        id: r.get(0)?,
        project_id: r.get(1)?,
        actor_id: r.get(2)?,
        actor_username: r.get(3)?,
        action: r.get(4)?,
        format: r.get(5)?,
        artifact_name: r.get(6)?,
        version_or_tag: r.get(7)?,
        digest: r.get(8)?,
        region: r.get(9)?,
        details: serde_json::from_str(&ds).unwrap_or(Value::Object(Default::default())),
        created_at: r.get(11)?,
    })
}

impl Store {
    // -----------------------------------------------------------------------------------------
    // Retention & cleanup policies

    pub async fn list_artifact_retention_policies(
        &self,
        project_id: Option<i64>,
    ) -> Result<Vec<ArtifactRetentionPolicy>> {
        self.call(move |conn| {
            let cols = "id, project_id, name, format, name_pattern, keep_last, max_age_days, protect_regex, enabled, last_run_at, last_deleted_count, created_at, updated_at FROM artifact_retention_policies";
            let mut stmt = match project_id {
                Some(_) => conn.prepare(&format!("SELECT {cols} WHERE project_id = ?1 ORDER BY id DESC"))?,
                None => conn.prepare(&format!("SELECT {cols} WHERE enabled = 1 ORDER BY id"))?,
            };
            let rows = match project_id {
                Some(pid) => stmt.query_map([pid], policy_from_row)?,
                None => stmt.query_map([], policy_from_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn create_artifact_retention_policy(
        &self,
        p: NewRetentionPolicy,
    ) -> Result<ArtifactRetentionPolicy> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO artifact_retention_policies (
                    project_id, name, format, name_pattern, keep_last, max_age_days, protect_regex, enabled, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                params![
                    p.project_id,
                    p.name,
                    p.format,
                    p.name_pattern,
                    p.keep_last,
                    p.max_age_days,
                    p.protect_regex,
                    i64::from(p.enabled),
                    now
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, name, format, name_pattern, keep_last, max_age_days, protect_regex, enabled, last_run_at, last_deleted_count, created_at, updated_at
                 FROM artifact_retention_policies WHERE id = ?1",
                [id],
                policy_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn record_retention_policy_run(&self, id: i64, deleted_count: i64) -> Result<()> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "UPDATE artifact_retention_policies SET last_run_at = ?2, last_deleted_count = ?3, updated_at = ?2 WHERE id = ?1",
                params![id, now, deleted_count],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn delete_artifact_retention_policy(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM artifact_retention_policies WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn backdate_package_version_for_test(
        &self,
        version_id: i64,
        created_at: i64,
    ) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE package_versions SET created_at = ?2 WHERE id = ?1",
                params![version_id, created_at],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn purge_orphaned_packages(&self, project_id: i64) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "DELETE FROM packages WHERE project_id = ?1 AND id NOT IN (SELECT DISTINCT package_id FROM package_versions)",
                [project_id],
            )?;
            Ok(())
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Upstream Proxies & Caching

    pub async fn list_upstream_proxies(
        &self,
        project_id: i64,
        format: Option<String>,
    ) -> Result<Vec<UpstreamProxy>> {
        self.call(move |conn| {
            let cols = "id, project_id, name, format, upstream_url, priority, cache_ttl_seconds, username, has_credentials, enabled, cache_hits, upstream_fetches, last_fetch_at, created_at, updated_at FROM upstream_proxies";
            let mut stmt = match format {
                Some(_) => conn.prepare(&format!(
                    "SELECT {cols} WHERE project_id = ?1 AND format = ?2 AND enabled = 1 ORDER BY priority ASC, id ASC"
                ))?,
                None => conn.prepare(&format!(
                    "SELECT {cols} WHERE project_id = ?1 ORDER BY priority ASC, id ASC"
                ))?,
            };
            let rows = match format {
                Some(f) => stmt.query_map(params![project_id, f], proxy_from_row)?,
                None => stmt.query_map([project_id], proxy_from_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_upstream_proxy(&self, project_id: i64, id: i64) -> Result<UpstreamProxy> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, name, format, upstream_url, priority, cache_ttl_seconds, username, has_credentials, enabled, cache_hits, upstream_fetches, last_fetch_at, created_at, updated_at
                 FROM upstream_proxies WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
                proxy_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn upstream_proxy_credentials(&self, id: i64) -> Result<Vec<u8>> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT credentials_ciphertext FROM upstream_proxies WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn create_upstream_proxy(&self, p: NewUpstreamProxy) -> Result<UpstreamProxy> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO upstream_proxies (
                    project_id, name, format, upstream_url, priority, cache_ttl_seconds, username, enabled, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
                params![
                    p.project_id,
                    p.name,
                    p.format,
                    p.upstream_url,
                    p.priority,
                    p.cache_ttl_seconds,
                    p.username,
                    i64::from(p.enabled),
                    now
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, name, format, upstream_url, priority, cache_ttl_seconds, username, has_credentials, enabled, cache_hits, upstream_fetches, last_fetch_at, created_at, updated_at
                 FROM upstream_proxies WHERE id = ?1",
                [id],
                proxy_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn set_upstream_proxy_credentials(&self, id: i64, cipher: Vec<u8>) -> Result<()> {
        let has = !cipher.is_empty();
        self.call(move |conn| {
            conn.execute(
                "UPDATE upstream_proxies SET credentials_ciphertext = ?2, has_credentials = ?3 WHERE id = ?1",
                params![id, cipher, i64::from(has)],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn delete_upstream_proxy(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM upstream_proxies WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn mark_version_cached(&self, version_id: i64, proxy_id: i64) -> Result<()> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "UPDATE package_versions SET cached_from_proxy_id = ?2, created_at = ?3 WHERE id = ?1",
                params![version_id, proxy_id, now],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn package_version_cache_info(
        &self,
        version_id: i64,
    ) -> Result<PackageVersionCacheInfo> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, stage, cached_from_proxy_id FROM package_versions WHERE id = ?1",
                [version_id],
                |r| {
                    Ok(PackageVersionCacheInfo {
                        version_id: r.get(0)?,
                        stage: r.get(1)?,
                        cached_from_proxy_id: r.get(2)?,
                    })
                },
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    /// Whether a package has any version published here rather than cached from an upstream
    /// proxy. Such names are never filled from upstreams, so a public package with the same
    /// name cannot slip in beside a private one.
    pub async fn package_has_local_versions(
        &self,
        project_id: i64,
        format: &str,
        normalized_name: &str,
    ) -> Result<bool> {
        let format = format.to_string();
        let normalized_name = normalized_name.to_string();
        self.call(move |conn| {
            Ok(conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM package_versions pv JOIN packages p ON p.id = pv.package_id
                  WHERE p.project_id = ?1 AND p.format = ?2 AND p.normalized_name = ?3
                    AND pv.cached_from_proxy_id IS NULL)",
                params![project_id, format, normalized_name],
                |r| r.get(0),
            )?)
        })
        .await
    }

    pub async fn bump_proxy_hit(&self, proxy_id: i64) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE upstream_proxies SET cache_hits = cache_hits + 1 WHERE id = ?1",
                [proxy_id],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn bump_proxy_fetch(&self, proxy_id: i64) -> Result<()> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "UPDATE upstream_proxies SET upstream_fetches = upstream_fetches + 1, last_fetch_at = ?2 WHERE id = ?1",
                params![proxy_id, now],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn cached_version_ids_for_proxy(
        &self,
        project_id: i64,
        proxy_id: i64,
    ) -> Result<Vec<i64>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT pv.id FROM package_versions pv
                 JOIN packages p ON p.id = pv.package_id
                 WHERE p.project_id = ?1 AND pv.cached_from_proxy_id = ?2",
            )?;
            let rows = stmt.query_map(params![project_id, proxy_id], |r| r.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn delete_cached_versions_for_proxy(
        &self,
        project_id: i64,
        proxy_id: i64,
    ) -> Result<i64> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM package_versions
                 WHERE cached_from_proxy_id = ?2
                   AND package_id IN (SELECT id FROM packages WHERE project_id = ?1)",
                params![project_id, proxy_id],
            )?;
            conn.execute(
                "DELETE FROM packages WHERE project_id = ?1 AND id NOT IN (SELECT DISTINCT package_id FROM package_versions)",
                [project_id],
            )?;
            Ok(n as i64)
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Multi-Region Artifact Replication

    pub async fn list_replication_rules(
        &self,
        project_id: i64,
    ) -> Result<Vec<ArtifactReplicationRule>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, name, region, format_filter, name_pattern, target_url, target_project, container_registry_id, username, has_credentials, enabled, last_synced_at, last_status, last_message, created_at, updated_at
                 FROM artifact_replication_rules WHERE project_id = ?1 ORDER BY region, name, id",
            )?;
            let rows = stmt.query_map([project_id], repl_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_replication_rule(
        &self,
        project_id: i64,
        id: i64,
    ) -> Result<ArtifactReplicationRule> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, name, region, format_filter, name_pattern, target_url, target_project, container_registry_id, username, has_credentials, enabled, last_synced_at, last_status, last_message, created_at, updated_at
                 FROM artifact_replication_rules WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
                repl_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn replication_rule_credentials(&self, id: i64) -> Result<Vec<u8>> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT credentials_ciphertext FROM artifact_replication_rules WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn create_replication_rule(
        &self,
        r: NewReplicationRule,
    ) -> Result<ArtifactReplicationRule> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO artifact_replication_rules (
                    project_id, name, region, format_filter, name_pattern, target_url, target_project, container_registry_id, username, enabled, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
                params![
                    r.project_id,
                    r.name,
                    r.region,
                    r.format_filter,
                    r.name_pattern,
                    r.target_url,
                    r.target_project,
                    r.container_registry_id,
                    r.username,
                    i64::from(r.enabled),
                    now
                ],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, name, region, format_filter, name_pattern, target_url, target_project, container_registry_id, username, has_credentials, enabled, last_synced_at, last_status, last_message, created_at, updated_at
                 FROM artifact_replication_rules WHERE id = ?1",
                [id],
                repl_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn set_replication_rule_credentials(&self, id: i64, cipher: Vec<u8>) -> Result<()> {
        let has = !cipher.is_empty();
        self.call(move |conn| {
            conn.execute(
                "UPDATE artifact_replication_rules SET credentials_ciphertext = ?2, has_credentials = ?3 WHERE id = ?1",
                params![id, cipher, i64::from(has)],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn record_replication_status(
        &self,
        id: i64,
        status: &str,
        message: String,
    ) -> Result<()> {
        let status = status.to_string();
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "UPDATE artifact_replication_rules SET last_synced_at = ?2, last_status = ?3, last_message = ?4, updated_at = ?2 WHERE id = ?1",
                params![id, now, status, message],
            )?;
            Ok(())
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn insert_replication_run(
        &self,
        rule_id: i64,
        project_id: i64,
        region: &str,
        format: &str,
        artifact_name: &str,
        version_or_tag: &str,
        status: &str,
        detail: &str,
    ) -> Result<ArtifactReplicationRun> {
        let region = region.to_string();
        let format = format.to_string();
        let artifact_name = artifact_name.to_string();
        let version_or_tag = version_or_tag.to_string();
        let status = status.to_string();
        let detail = detail.to_string();
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO artifact_replication_runs (rule_id, project_id, region, format, artifact_name, version_or_tag, status, detail, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![rule_id, project_id, region, format, artifact_name, version_or_tag, status, detail, now],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, rule_id, project_id, region, format, artifact_name, version_or_tag, status, detail, created_at
                 FROM artifact_replication_runs WHERE id = ?1",
                [id],
                repl_run_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_replication_runs(
        &self,
        project_id: i64,
    ) -> Result<Vec<ArtifactReplicationRun>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, rule_id, project_id, region, format, artifact_name, version_or_tag, status, detail, created_at
                 FROM artifact_replication_runs WHERE project_id = ?1 ORDER BY id DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([project_id], repl_run_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn delete_replication_rule(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM artifact_replication_rules WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Artifact Promotion

    pub async fn set_package_version_stage(&self, version_id: i64, stage: &str) -> Result<()> {
        let stage = stage.to_string();
        self.call(move |conn| {
            let n = conn.execute(
                "UPDATE package_versions SET stage = ?2 WHERE id = ?1",
                params![version_id, stage],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn promote_oci_tag(
        &self,
        src_project_id: i64,
        image_name: &str,
        from_tag: &str,
        dst_project_id: i64,
        to_tag: &str,
    ) -> Result<String> {
        let image_name = image_name.to_string();
        let from_tag = from_tag.to_string();
        let to_tag = to_tag.to_string();
        self.call(move |conn| {
            let tx = conn.transaction()?;
            let (src_image_id, digest, media_type, size, total_size): (i64, String, String, i64, i64) = tx
                .query_row(
                    "SELECT t.image_id, t.digest, m.media_type, m.size, m.total_size
                     FROM tags t
                     JOIN images i ON i.id = t.image_id
                     JOIN manifests m ON m.image_id = t.image_id AND m.digest = t.digest
                     WHERE i.project_id = ?1 AND i.name = ?2 AND t.name = ?3",
                    params![src_project_id, image_name, from_tag],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?
                .ok_or(StoreError::NotFound)?;

            let now = now_millis();
            tx.execute(
                "INSERT INTO images (project_id, name, created_at, updated_at) VALUES (?1, ?2, ?3, ?3)
                 ON CONFLICT (project_id, name) DO UPDATE SET updated_at = excluded.updated_at",
                params![dst_project_id, image_name, now],
            )?;
            let dst_image_id: i64 = tx.query_row(
                "SELECT id FROM images WHERE project_id = ?1 AND name = ?2",
                params![dst_project_id, image_name],
                |r| r.get(0),
            )?;

            if dst_image_id != src_image_id {
                tx.execute(
                    "INSERT INTO image_blobs (image_id, digest, size)
                     SELECT ?2, digest, size FROM image_blobs WHERE image_id = ?1
                     ON CONFLICT DO NOTHING",
                    params![src_image_id, dst_image_id],
                )?;
                tx.execute(
                    "INSERT INTO manifests (image_id, digest, media_type, size, total_size, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT (image_id, digest) DO NOTHING",
                    params![dst_image_id, digest, media_type, size, total_size, now],
                )?;
            }

            tx.execute(
                "INSERT INTO tags (image_id, name, digest, updated_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (image_id, name) DO UPDATE SET digest = excluded.digest, updated_at = excluded.updated_at",
                params![dst_image_id, to_tag, digest, now],
            )?;
            tx.commit()?;
            Ok(digest)
        })
        .await
    }

    pub async fn insert_artifact_promotion(
        &self,
        p: NewArtifactPromotion,
    ) -> Result<ArtifactPromotion> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO artifact_promotions (
                    project_id, artifact_kind, package_id, artifact_name, version_or_tag,
                    from_stage, to_stage, retagged_to, target_project_id, promoted_by, notes, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    p.project_id,
                    p.artifact_kind,
                    p.package_id,
                    p.artifact_name,
                    p.version_or_tag,
                    p.from_stage,
                    p.to_stage,
                    p.retagged_to,
                    p.target_project_id,
                    p.promoted_by,
                    p.notes,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, artifact_kind, package_id, artifact_name, version_or_tag, from_stage, to_stage, retagged_to, target_project_id, promoted_by, notes, created_at
                 FROM artifact_promotions WHERE id = ?1",
                [id],
                promo_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_artifact_promotions(
        &self,
        project_id: i64,
    ) -> Result<Vec<ArtifactPromotion>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, artifact_kind, package_id, artifact_name, version_or_tag, from_stage, to_stage, retagged_to, target_project_id, promoted_by, notes, created_at
                 FROM artifact_promotions WHERE project_id = ?1 ORDER BY id DESC LIMIT 100",
            )?;
            let rows = stmt.query_map([project_id], promo_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Artifact Metadata

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_artifact_metadata(
        &self,
        project_id: i64,
        artifact_kind: &str,
        artifact_name: &str,
        version_or_tag: &str,
        labels: Value,
        annotations: Value,
        updated_by: Option<i64>,
    ) -> Result<ArtifactMetadataEntry> {
        let artifact_kind = artifact_kind.to_string();
        let artifact_name = artifact_name.to_string();
        let version_or_tag = version_or_tag.to_string();
        self.call(move |conn| {
            let now = now_millis();
            let ls = serde_json::to_string(&labels).unwrap_or_else(|_| "{}".into());
            let ans = serde_json::to_string(&annotations).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO artifact_metadata (project_id, artifact_kind, artifact_name, version_or_tag, labels_json, annotations_json, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT (project_id, artifact_kind, artifact_name, version_or_tag) DO UPDATE SET
                    labels_json = excluded.labels_json,
                    annotations_json = excluded.annotations_json,
                    updated_by = excluded.updated_by,
                    updated_at = excluded.updated_at",
                params![project_id, artifact_kind, artifact_name, version_or_tag, ls, ans, updated_by, now],
            )?;
            conn.query_row(
                "SELECT id, project_id, artifact_kind, artifact_name, version_or_tag, labels_json, annotations_json, updated_by, updated_at
                 FROM artifact_metadata WHERE project_id = ?1 AND artifact_kind = ?2 AND artifact_name = ?3 AND version_or_tag = ?4",
                params![project_id, artifact_kind, artifact_name, version_or_tag],
                meta_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_artifact_metadata(
        &self,
        project_id: i64,
        artifact_name: Option<String>,
    ) -> Result<Vec<ArtifactMetadataEntry>> {
        self.call(move |conn| {
            let cols = "id, project_id, artifact_kind, artifact_name, version_or_tag, labels_json, annotations_json, updated_by, updated_at FROM artifact_metadata";
            let mut stmt = match artifact_name {
                Some(_) => conn.prepare(&format!(
                    "SELECT {cols} WHERE project_id = ?1 AND artifact_name = ?2 ORDER BY updated_at DESC, id DESC"
                ))?,
                None => conn.prepare(&format!(
                    "SELECT {cols} WHERE project_id = ?1 ORDER BY updated_at DESC, id DESC"
                ))?,
            };
            let rows = match artifact_name {
                Some(n) => stmt.query_map(params![project_id, n], meta_from_row)?,
                None => stmt.query_map([project_id], meta_from_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn delete_artifact_metadata(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM artifact_metadata WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Artifact Audit Trails

    pub async fn record_artifact_audit(
        &self,
        ev: NewArtifactAuditEvent,
    ) -> Result<ArtifactAuditEvent> {
        self.call(move |conn| {
            let now = now_millis();
            let details_s = serde_json::to_string(&ev.details).unwrap_or_else(|_| "{}".into());
            conn.execute(
                "INSERT INTO artifact_audit_events (
                    project_id, actor_id, actor_username, action, format, artifact_name, version_or_tag, digest, region, details_json, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    ev.project_id,
                    ev.actor_id,
                    ev.actor_username,
                    ev.action,
                    ev.format,
                    ev.artifact_name,
                    ev.version_or_tag,
                    ev.digest,
                    ev.region,
                    details_s,
                    now
                ],
            )?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, actor_id, actor_username, action, format, artifact_name, version_or_tag, digest, region, details_json, created_at
                 FROM artifact_audit_events WHERE id = ?1",
                [id],
                audit_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn list_artifact_audit(
        &self,
        project_id: i64,
        format: Option<String>,
        action: Option<String>,
    ) -> Result<Vec<ArtifactAuditEvent>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, project_id, actor_id, actor_username, action, format, artifact_name, version_or_tag, digest, region, details_json, created_at
                 FROM artifact_audit_events
                 WHERE project_id = ?1
                   AND (?2 IS NULL OR format = ?2)
                   AND (?3 IS NULL OR action = ?3)
                 ORDER BY id DESC LIMIT 200",
            )?;
            let rows = stmt.query_map(params![project_id, format, action], audit_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }
}

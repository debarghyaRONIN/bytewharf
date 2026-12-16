//! Persistence for Phase 19 Registry Formats: multi-format packages (npm, PyPI, Maven, NuGet,
//! Go modules, Generic artifacts, Helm charts), files, and external container registries.

use rusqlite::{OptionalExtension, Row, params};
use serde::Serialize;
use serde_json::Value;

use super::{Result, Store, StoreError, conflict, now_millis};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Package {
    pub id: i64,
    pub project_id: i64,
    pub format: String,
    pub name: String,
    pub normalized_name: String,
    pub description: String,
    pub metadata: Value,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageVersion {
    pub id: i64,
    pub package_id: i64,
    pub version: String,
    pub metadata: Value,
    pub readme: String,
    pub published_by: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageFile {
    pub id: i64,
    pub version_id: i64,
    pub filename: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub sha1: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerRegistryIntegration {
    pub id: i64,
    pub project_id: Option<i64>,
    pub slug: String,
    pub name: String,
    pub provider: String,
    pub url: String,
    pub username: String,
    pub has_credentials: bool,
    pub status: String,
    pub status_message: String,
    pub last_checked_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

fn pkg_from_row(r: &Row) -> rusqlite::Result<Package> {
    let m: String = r.get(6)?;
    Ok(Package {
        id: r.get(0)?,
        project_id: r.get(1)?,
        format: r.get(2)?,
        name: r.get(3)?,
        normalized_name: r.get(4)?,
        description: r.get(5)?,
        metadata: serde_json::from_str(&m).unwrap_or(Value::Object(Default::default())),
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

fn ver_from_row(r: &Row) -> rusqlite::Result<PackageVersion> {
    let m: String = r.get(3)?;
    Ok(PackageVersion {
        id: r.get(0)?,
        package_id: r.get(1)?,
        version: r.get(2)?,
        metadata: serde_json::from_str(&m).unwrap_or(Value::Object(Default::default())),
        readme: r.get(4)?,
        published_by: r.get(5)?,
        created_at: r.get(6)?,
    })
}

fn file_from_row(r: &Row) -> rusqlite::Result<PackageFile> {
    Ok(PackageFile {
        id: r.get(0)?,
        version_id: r.get(1)?,
        filename: r.get(2)?,
        size_bytes: r.get(3)?,
        sha256: r.get(4)?,
        sha1: r.get(5)?,
        created_at: r.get(6)?,
    })
}

fn reg_from_row(r: &Row) -> rusqlite::Result<ContainerRegistryIntegration> {
    Ok(ContainerRegistryIntegration {
        id: r.get(0)?,
        project_id: r.get(1)?,
        slug: r.get(2)?,
        name: r.get(3)?,
        provider: r.get(4)?,
        url: r.get(5)?,
        username: r.get(6)?,
        has_credentials: r.get::<_, i64>(7)? != 0,
        status: r.get(8)?,
        status_message: r.get(9)?,
        last_checked_at: r.get(10)?,
        created_at: r.get(11)?,
        updated_at: r.get(12)?,
    })
}

impl Store {
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_package_version_file(
        &self,
        project_id: i64,
        format: &str,
        name: &str,
        normalized_name: &str,
        description: &str,
        pkg_meta: Value,
        version: &str,
        ver_meta: Value,
        readme: &str,
        published_by: Option<i64>,
        filename: &str,
        size_bytes: i64,
        sha256: String,
        sha1: String,
    ) -> Result<(Package, PackageVersion, PackageFile)> {
        let format = format.to_string();
        let name = name.to_string();
        let normalized_name = normalized_name.to_string();
        let description = description.to_string();
        let version = version.to_string();
        let readme = readme.to_string();
        let filename = filename.to_string();

        self.call(move |conn| {
            let tx = conn.transaction()?;
            let now = now_millis();
            let pmeta_s = serde_json::to_string(&pkg_meta).unwrap_or_else(|_| "{}".into());
            let vmeta_s = serde_json::to_string(&ver_meta).unwrap_or_else(|_| "{}".into());

            let pkg_id: i64 = match tx
                .query_row(
                    "SELECT id FROM packages WHERE project_id = ?1 AND format = ?2 AND normalized_name = ?3",
                    params![project_id, format, normalized_name],
                    |r| r.get(0),
                )
                .optional()?
            {
                Some(id) => {
                    tx.execute(
                        "UPDATE packages SET
                            description = CASE WHEN ?2 = '' THEN description ELSE ?2 END,
                            metadata_json = CASE WHEN ?3 = '{}' THEN metadata_json ELSE ?3 END,
                            updated_at = ?4
                         WHERE id = ?1",
                        params![id, description, pmeta_s, now],
                    )?;
                    id
                }
                None => {
                    tx.execute(
                        "INSERT INTO packages (project_id, format, name, normalized_name, description, metadata_json, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                        params![project_id, format, name, normalized_name, description, pmeta_s, now],
                    )?;
                    tx.last_insert_rowid()
                }
            };

            let ver_id: i64 = match tx
                .query_row(
                    "SELECT id FROM package_versions WHERE package_id = ?1 AND version = ?2",
                    params![pkg_id, version],
                    |r| r.get(0),
                )
                .optional()?
            {
                Some(id) => {
                    tx.execute(
                        "UPDATE package_versions SET
                            metadata_json = CASE WHEN ?2 = '{}' THEN metadata_json ELSE ?2 END,
                            readme = CASE WHEN ?3 = '' THEN readme ELSE ?3 END
                         WHERE id = ?1",
                        params![id, vmeta_s, readme],
                    )?;
                    id
                }
                None => {
                    tx.execute(
                        "INSERT INTO package_versions (package_id, version, metadata_json, readme, published_by, created_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![pkg_id, version, vmeta_s, readme, published_by, now],
                    )?;
                    tx.last_insert_rowid()
                }
            };

            tx.execute(
                "INSERT INTO package_files (version_id, filename, size_bytes, sha256, sha1, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (version_id, filename) DO UPDATE SET
                    size_bytes = excluded.size_bytes,
                    sha256 = excluded.sha256,
                    sha1 = excluded.sha1,
                    created_at = excluded.created_at",
                params![ver_id, filename, size_bytes, sha256, sha1, now],
            )?;
            let fid: i64 = tx.query_row(
                "SELECT id FROM package_files WHERE version_id = ?1 AND filename = ?2",
                params![ver_id, filename],
                |r| r.get(0),
            )?;
            tx.commit()?;

            let pkg = conn.query_row(
                "SELECT id, project_id, format, name, normalized_name, description, metadata_json, created_at, updated_at
                 FROM packages WHERE id = ?1",
                [pkg_id],
                pkg_from_row,
            )?;
            let ver = conn.query_row(
                "SELECT id, package_id, version, metadata_json, readme, published_by, created_at
                 FROM package_versions WHERE id = ?1",
                [ver_id],
                ver_from_row,
            )?;
            let file = conn.query_row(
                "SELECT id, version_id, filename, size_bytes, sha256, sha1, created_at
                 FROM package_files WHERE id = ?1",
                [fid],
                file_from_row,
            )?;
            Ok((pkg, ver, file))
        })
        .await
    }

    pub async fn list_packages(
        &self,
        project_id: i64,
        format: Option<String>,
    ) -> Result<Vec<Package>> {
        self.call(move |conn| {
            let mut stmt = match format {
                Some(_) => conn.prepare(
                    "SELECT id, project_id, format, name, normalized_name, description, metadata_json, created_at, updated_at
                     FROM packages WHERE project_id = ?1 AND format = ?2 ORDER BY name, id",
                )?,
                None => conn.prepare(
                    "SELECT id, project_id, format, name, normalized_name, description, metadata_json, created_at, updated_at
                     FROM packages WHERE project_id = ?1 ORDER BY updated_at DESC, id DESC",
                )?,
            };
            let rows = match format {
                Some(f) => stmt.query_map(params![project_id, f], pkg_from_row)?,
                None => stmt.query_map([project_id], pkg_from_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_package(&self, project_id: i64, id: i64) -> Result<Package> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, format, name, normalized_name, description, metadata_json, created_at, updated_at
                 FROM packages WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
                pkg_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn find_package_by_name(
        &self,
        project_id: i64,
        format: &str,
        normalized_name: &str,
    ) -> Result<Package> {
        let format = format.to_string();
        let normalized_name = normalized_name.to_string();
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, format, name, normalized_name, description, metadata_json, created_at, updated_at
                 FROM packages WHERE project_id = ?1 AND format = ?2 AND normalized_name = ?3",
                params![project_id, format, normalized_name],
                pkg_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn list_package_versions(&self, package_id: i64) -> Result<Vec<PackageVersion>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, package_id, version, metadata_json, readme, published_by, created_at
                 FROM package_versions WHERE package_id = ?1 ORDER BY id DESC",
            )?;
            let rows = stmt.query_map([package_id], ver_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn list_package_files(&self, version_id: i64) -> Result<Vec<PackageFile>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT id, version_id, filename, size_bytes, sha256, sha1, created_at
                 FROM package_files WHERE version_id = ?1 ORDER BY id",
            )?;
            let rows = stmt.query_map([version_id], file_from_row)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_package_file_by_name(
        &self,
        project_id: i64,
        format: &str,
        normalized_name: &str,
        version: Option<&str>,
        filename: &str,
    ) -> Result<PackageFile> {
        let format = format.to_string();
        let normalized_name = normalized_name.to_string();
        let version = version.map(str::to_string);
        let filename = filename.to_string();
        self.call(move |conn| {
            match version {
                Some(v) => conn.query_row(
                    "SELECT f.id, f.version_id, f.filename, f.size_bytes, f.sha256, f.sha1, f.created_at
                     FROM package_files f
                     JOIN package_versions pv ON pv.id = f.version_id
                     JOIN packages p ON p.id = pv.package_id
                     WHERE p.project_id = ?1 AND p.format = ?2 AND p.normalized_name = ?3
                       AND pv.version = ?4 AND f.filename = ?5",
                    params![project_id, format, normalized_name, v, filename],
                    file_from_row,
                ),
                None => conn.query_row(
                    "SELECT f.id, f.version_id, f.filename, f.size_bytes, f.sha256, f.sha1, f.created_at
                     FROM package_files f
                     JOIN package_versions pv ON pv.id = f.version_id
                     JOIN packages p ON p.id = pv.package_id
                     WHERE p.project_id = ?1 AND p.format = ?2 AND p.normalized_name = ?3
                       AND f.filename = ?4
                     ORDER BY f.id DESC LIMIT 1",
                    params![project_id, format, normalized_name, filename],
                    file_from_row,
                ),
            }
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn get_package_file_in_project(
        &self,
        project_id: i64,
        version_id: i64,
        filename: &str,
    ) -> Result<PackageFile> {
        let filename = filename.to_string();
        self.call(move |conn| {
            conn.query_row(
                "SELECT f.id, f.version_id, f.filename, f.size_bytes, f.sha256, f.sha1, f.created_at
                 FROM package_files f
                 JOIN package_versions pv ON pv.id = f.version_id
                 JOIN packages p ON p.id = pv.package_id
                 WHERE p.project_id = ?1 AND f.version_id = ?2 AND f.filename = ?3",
                params![project_id, version_id, filename],
                file_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn delete_package(&self, project_id: i64, id: i64) -> Result<()> {
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM packages WHERE id = ?1 AND project_id = ?2",
                params![id, project_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    pub async fn delete_package_version(
        &self,
        project_id: i64,
        pkg_id: i64,
        version: &str,
    ) -> Result<()> {
        let version = version.to_string();
        self.call(move |conn| {
            let n = conn.execute(
                "DELETE FROM package_versions
                 WHERE package_id = ?1 AND version = ?2
                   AND package_id IN (SELECT id FROM packages WHERE project_id = ?3)",
                params![pkg_id, version, project_id],
            )?;
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // External Container Registry Integrations

    pub async fn list_container_registries(
        &self,
        project_id: Option<i64>,
        include_org: bool,
    ) -> Result<Vec<ContainerRegistryIntegration>> {
        self.call(move |conn| {
            let cols = "id, project_id, slug, name, provider, url, username, has_credentials, status, status_message, last_checked_at, created_at, updated_at FROM container_registries";
            let mut stmt = match (project_id, include_org) {
                (Some(_), true) => conn.prepare(&format!(
                    "SELECT {cols} WHERE project_id IS NULL OR project_id = ?1 ORDER BY name, id"
                ))?,
                (Some(_), false) => conn.prepare(&format!(
                    "SELECT {cols} WHERE project_id = ?1 ORDER BY name, id"
                ))?,
                (None, _) => conn.prepare(&format!(
                    "SELECT {cols} WHERE project_id IS NULL ORDER BY name, id"
                ))?,
            };
            let rows = match project_id {
                Some(pid) => stmt.query_map([pid], reg_from_row)?,
                None => stmt.query_map([], reg_from_row)?,
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn get_container_registry(&self, id: i64) -> Result<ContainerRegistryIntegration> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT id, project_id, slug, name, provider, url, username, has_credentials, status, status_message, last_checked_at, created_at, updated_at
                 FROM container_registries WHERE id = ?1",
                [id],
                reg_from_row,
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    pub async fn container_registry_credentials(&self, id: i64) -> Result<Vec<u8>> {
        self.call(move |conn| {
            conn.query_row(
                "SELECT credentials_ciphertext FROM container_registries WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(StoreError::NotFound)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_container_registry(
        &self,
        project_id: Option<i64>,
        slug: String,
        name: String,
        provider: String,
        url: String,
        username: String,
    ) -> Result<ContainerRegistryIntegration> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO container_registries (
                    project_id, slug, name, provider, url, username, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                params![project_id, slug, name, provider, url, username, now],
            )
            .map_err(conflict)?;
            let id = conn.last_insert_rowid();
            conn.query_row(
                "SELECT id, project_id, slug, name, provider, url, username, has_credentials, status, status_message, last_checked_at, created_at, updated_at
                 FROM container_registries WHERE id = ?1",
                [id],
                reg_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn set_container_registry_credentials(&self, id: i64, cipher: Vec<u8>) -> Result<()> {
        let has = !cipher.is_empty();
        self.call(move |conn| {
            conn.execute(
                "UPDATE container_registries SET credentials_ciphertext = ?2, has_credentials = ?3 WHERE id = ?1",
                params![id, cipher, i64::from(has)],
            )?;
            Ok(())
        })
        .await
    }

    pub async fn record_container_registry_health(
        &self,
        id: i64,
        status: &str,
        msg: String,
    ) -> Result<ContainerRegistryIntegration> {
        let status = status.to_string();
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "UPDATE container_registries SET status = ?2, status_message = ?3, last_checked_at = ?4 WHERE id = ?1",
                params![id, status, msg, now],
            )?;
            conn.query_row(
                "SELECT id, project_id, slug, name, provider, url, username, has_credentials, status, status_message, last_checked_at, created_at, updated_at
                 FROM container_registries WHERE id = ?1",
                [id],
                reg_from_row,
            )
            .map_err(Into::into)
        })
        .await
    }

    pub async fn delete_container_registry(&self, id: i64, project_id: Option<i64>) -> Result<()> {
        self.call(move |conn| {
            let n = match project_id {
                Some(pid) => conn.execute(
                    "DELETE FROM container_registries WHERE id = ?1 AND project_id = ?2",
                    params![id, pid],
                )?,
                None => conn.execute(
                    "DELETE FROM container_registries WHERE id = ?1 AND project_id IS NULL",
                    [id],
                )?,
            };
            if n == 0 {
                return Err(StoreError::NotFound);
            }
            Ok(())
        })
        .await
    }
}

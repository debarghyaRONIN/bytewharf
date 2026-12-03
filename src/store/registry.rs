//! Container image metadata: images, the blobs and manifests they may use, tags, and uploads.

use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use super::{Result, Run, Store, StoreError, now_millis};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageSummary {
    pub name: String,
    pub tag_count: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TagInfo {
    pub name: String,
    pub digest: String,
    pub media_type: String,
    pub total_size: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct ManifestRow {
    pub digest: String,
    pub media_type: String,
    pub size: i64,
}

pub struct NewManifest {
    pub image_id: i64,
    pub digest: String,
    pub media_type: String,
    pub size: i64,
    pub total_size: i64,
    /// Blobs the manifest references, which must already belong to the image.
    pub blobs: Vec<String>,
    /// Manifests an index references, which must already belong to the image.
    pub manifests: Vec<String>,
    pub tag: Option<String>,
}

/// Why a manifest was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum ManifestRefused {
    UnknownBlob(String),
    UnknownManifest(String),
}

impl Store {
    /// The image's id, creating the image if it does not exist.
    pub async fn ensure_image(&self, project_id: i64, name: String) -> Result<i64> {
        self.call(move |conn| {
            let now = now_millis();
            conn.execute(
                "INSERT INTO images (project_id, name, created_at, updated_at) VALUES (?1, ?2, ?3, ?3)
                 ON CONFLICT (project_id, name) DO NOTHING",
                params![project_id, name, now],
            )?;
            Ok(conn.query_row(
                "SELECT id FROM images WHERE project_id = ?1 AND name = ?2",
                params![project_id, name],
                |r| r.get(0),
            )?)
        })
        .await
    }

    pub async fn image_id(&self, project_id: i64, name: String) -> Result<Option<i64>> {
        self.call(move |conn| {
            Ok(conn
                .query_row(
                    "SELECT id FROM images WHERE project_id = ?1 AND name = ?2",
                    params![project_id, name],
                    |r| r.get(0),
                )
                .optional()?)
        })
        .await
    }

    pub async fn link_blob(&self, image_id: i64, digest: String, size: i64) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO image_blobs (image_id, digest, size) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
                params![image_id, digest, size],
            )?;
            Ok(())
        })
        .await
    }

    /// The size of a blob, if the image may use it.
    pub async fn linked_blob(&self, image_id: i64, digest: String) -> Result<Option<i64>> {
        self.call(move |conn| {
            Ok(conn
                .query_row(
                    "SELECT size FROM image_blobs WHERE image_id = ?1 AND digest = ?2",
                    params![image_id, digest],
                    |r| r.get(0),
                )
                .optional()?)
        })
        .await
    }

    /// Records a manifest (and its tag), after checking that everything it references belongs to
    /// the image. Pushing the same manifest again is fine.
    pub async fn put_manifest(
        &self,
        m: NewManifest,
    ) -> Result<std::result::Result<(), ManifestRefused>> {
        self.call(move |conn| {
            let tx = conn.transaction()?;
            for d in &m.blobs {
                let ok: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM image_blobs WHERE image_id = ?1 AND digest = ?2)",
                    params![m.image_id, d],
                    |r| r.get(0),
                )?;
                if !ok {
                    return Ok(Err(ManifestRefused::UnknownBlob(d.clone())));
                }
            }
            for d in &m.manifests {
                let ok: bool = tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM manifests WHERE image_id = ?1 AND digest = ?2)",
                    params![m.image_id, d],
                    |r| r.get(0),
                )?;
                if !ok {
                    return Ok(Err(ManifestRefused::UnknownManifest(d.clone())));
                }
            }
            let now = now_millis();
            tx.execute(
                "INSERT INTO manifests (image_id, digest, media_type, size, total_size, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT DO NOTHING",
                params![m.image_id, m.digest, m.media_type, m.size, m.total_size, now],
            )?;
            if let Some(tag) = &m.tag {
                tx.execute(
                    "INSERT INTO tags (image_id, name, digest, updated_at) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT (image_id, name) DO UPDATE SET digest = excluded.digest, updated_at = excluded.updated_at",
                    params![m.image_id, tag, m.digest, now],
                )?;
            }
            tx.execute("UPDATE images SET updated_at = ?1 WHERE id = ?2", params![now, m.image_id])?;
            tx.commit()?;
            Ok(Ok(()))
        })
        .await
    }

    /// A manifest by tag or digest.
    pub async fn manifest(&self, image_id: i64, reference: String) -> Result<Option<ManifestRow>> {
        self.call(move |conn| {
            let row = |r: &rusqlite::Row| {
                Ok(ManifestRow {
                    digest: r.get(0)?,
                    media_type: r.get(1)?,
                    size: r.get(2)?,
                })
            };
            let sql = if reference.contains(':') {
                "SELECT digest, media_type, size FROM manifests WHERE image_id = ?1 AND digest = ?2"
            } else {
                "SELECT m.digest, m.media_type, m.size FROM tags t
                   JOIN manifests m ON m.image_id = t.image_id AND m.digest = t.digest
                  WHERE t.image_id = ?1 AND t.name = ?2"
            };
            Ok(conn
                .query_row(sql, params![image_id, reference], row)
                .optional()?)
        })
        .await
    }

    /// Deletes a manifest and the tags pointing at it.
    pub async fn delete_manifest(&self, image_id: i64, digest: String) -> Result<()> {
        self.call(move |conn| {
            match conn.execute(
                "DELETE FROM manifests WHERE image_id = ?1 AND digest = ?2",
                params![image_id, digest],
            )? {
                0 => Err(StoreError::NotFound),
                _ => Ok(()),
            }
        })
        .await
    }

    pub async fn delete_tag(&self, image_id: i64, tag: String) -> Result<()> {
        self.call(move |conn| {
            match conn.execute(
                "DELETE FROM tags WHERE image_id = ?1 AND name = ?2",
                params![image_id, tag],
            )? {
                0 => Err(StoreError::NotFound),
                _ => Ok(()),
            }
        })
        .await
    }

    pub async fn delete_image(&self, image_id: i64) -> Result<()> {
        self.call(move |conn| {
            conn.execute("DELETE FROM images WHERE id = ?1", [image_id])?;
            Ok(())
        })
        .await
    }

    /// Tag names in order, at most `limit`, after `last` (the registry API's pagination).
    pub async fn tag_names(
        &self,
        image_id: i64,
        last: Option<String>,
        limit: i64,
    ) -> Result<Vec<String>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT name FROM tags WHERE image_id = ?1 AND (?2 IS NULL OR name > ?2) ORDER BY name LIMIT ?3",
            )?;
            let rows = stmt.query_map(params![image_id, last, limit], |r| r.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn list_images(&self, project_id: i64) -> Result<Vec<ImageSummary>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT i.name, (SELECT COUNT(*) FROM tags t WHERE t.image_id = i.id), i.created_at, i.updated_at
                   FROM images i WHERE i.project_id = ?1 ORDER BY i.name",
            )?;
            let rows = stmt.query_map([project_id], |r| {
                Ok(ImageSummary { name: r.get(0)?, tag_count: r.get(1)?, created_at: r.get(2)?, updated_at: r.get(3)? })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    pub async fn image_tags(&self, image_id: i64) -> Result<Vec<TagInfo>> {
        self.call(move |conn| {
            let mut stmt = conn.prepare(
                "SELECT t.name, t.digest, m.media_type, m.total_size, t.updated_at FROM tags t
                   JOIN manifests m ON m.image_id = t.image_id AND m.digest = t.digest
                  WHERE t.image_id = ?1 ORDER BY t.updated_at DESC, t.name",
            )?;
            let rows = stmt.query_map([image_id], |r| {
                Ok(TagInfo {
                    name: r.get(0)?,
                    digest: r.get(1)?,
                    media_type: r.get(2)?,
                    total_size: r.get(3)?,
                    updated_at: r.get(4)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Sizes of the given blobs within an image, for computing a manifest's total size.
    pub async fn blob_sizes(&self, image_id: i64, digests: Vec<String>) -> Result<i64> {
        self.call(move |conn| {
            let mut total = 0;
            let mut stmt = conn.prepare(
                "SELECT size FROM image_blobs WHERE image_id = ?1 AND digest = ?2
                 UNION ALL SELECT total_size FROM manifests WHERE image_id = ?1 AND digest = ?2 LIMIT 1",
            )?;
            for d in digests {
                total += stmt.query_row(params![image_id, d], |r| r.get::<_, i64>(0)).optional()?.unwrap_or(0);
            }
            Ok(total)
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Uploads

    pub async fn create_upload(&self, id: String, project_id: i64, name: String) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "INSERT INTO blob_uploads (id, project_id, name, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![id, project_id, name, now_millis()],
            )?;
            Ok(())
        })
        .await
    }

    /// Whether upload `id` belongs to the given image name.
    pub async fn upload_exists(&self, id: String, project_id: i64, name: String) -> Result<bool> {
        self.call(move |conn| {
            Ok(conn.query_row(
                "SELECT EXISTS (SELECT 1 FROM blob_uploads WHERE id = ?1 AND project_id = ?2 AND name = ?3)",
                params![id, project_id, name],
                |r| r.get(0),
            )?)
        })
        .await
    }

    pub async fn delete_upload(&self, id: String) -> Result<()> {
        self.call(move |conn| {
            conn.execute("DELETE FROM blob_uploads WHERE id = ?1", [id])?;
            Ok(())
        })
        .await
    }

    /// Forgets uploads started before `cutoff`, returning their ids so their files can go.
    pub async fn expire_uploads(&self, cutoff: i64) -> Result<Vec<String>> {
        self.call(move |conn| {
            let mut stmt =
                conn.prepare("DELETE FROM blob_uploads WHERE created_at < ?1 RETURNING id")?;
            let rows = stmt.query_map([cutoff], |r| r.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    /// Every digest some image still uses, for deleting unused blob files.
    pub async fn referenced_digests(&self) -> Result<std::collections::HashSet<String>> {
        self.call(|conn| {
            let mut stmt =
                conn.prepare("SELECT digest FROM image_blobs UNION SELECT digest FROM manifests")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .await
    }

    // -----------------------------------------------------------------------------------------
    // Pipeline credentials

    /// Gives a running job a registry password of its own.
    pub async fn set_registry_token(&self, job_id: i64, token_hash: String) -> Result<()> {
        self.call(move |conn| {
            conn.execute(
                "UPDATE run_jobs SET registry_token_hash = ?1 WHERE id = ?2 AND status = 'running'",
                params![token_hash, job_id],
            )?;
            Ok(())
        })
        .await
    }

    /// The run whose running job a registry token was issued to, and that run's project.
    pub async fn run_by_registry_token(&self, token_hash: String) -> Result<(Run, i64)> {
        let run = self
            .call(move |conn| {
                conn.query_row(
                    &format!(
                        "{} WHERE r.id = (SELECT run_id FROM run_jobs WHERE registry_token_hash = ?1 AND status = 'running')",
                        super::ci::RUN_SELECT
                    ),
                    [token_hash],
                    super::ci::run_row,
                )
                .optional()?
                .ok_or(StoreError::NotFound)
            })
            .await?;
        let project = self.repo_project_id(run.repo_id).await?;
        Ok((run, project))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn setup() -> (tempfile::TempDir, Store, i64) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("t.db")).unwrap();
        let u = s
            .create_user("alice".into(), "a@example.com".into(), "h".into())
            .await
            .unwrap();
        let p = s
            .create_project("p".into(), "P".into(), "".into(), false, u.id)
            .await
            .unwrap();
        (dir, s, p.id)
    }

    fn manifest(image_id: i64, digest: &str, blobs: &[&str], tag: Option<&str>) -> NewManifest {
        NewManifest {
            image_id,
            digest: digest.into(),
            media_type: "application/vnd.oci.image.manifest.v1+json".into(),
            size: 100,
            total_size: 10,
            blobs: blobs.iter().map(|b| b.to_string()).collect(),
            manifests: vec![],
            tag: tag.map(Into::into),
        }
    }

    #[tokio::test]
    async fn manifests_need_their_blobs_and_tags_move() {
        let (_d, s, project) = setup().await;
        let img = s.ensure_image(project, "app".into()).await.unwrap();
        assert_eq!(s.ensure_image(project, "app".into()).await.unwrap(), img);
        let other = s.ensure_image(project, "other".into()).await.unwrap();
        s.link_blob(other, "sha256:layer".into(), 10).await.unwrap();

        let refused = s
            .put_manifest(manifest(img, "sha256:m1", &["sha256:layer"], Some("v1")))
            .await
            .unwrap();
        assert_eq!(
            refused,
            Err(ManifestRefused::UnknownBlob("sha256:layer".into())),
            "linked to another image only"
        );

        s.link_blob(img, "sha256:layer".into(), 10).await.unwrap();
        s.put_manifest(manifest(img, "sha256:m1", &["sha256:layer"], Some("v1")))
            .await
            .unwrap()
            .unwrap();
        s.put_manifest(manifest(
            img,
            "sha256:m2",
            &["sha256:layer"],
            Some("latest"),
        ))
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            s.manifest(img, "v1".into()).await.unwrap().unwrap().digest,
            "sha256:m1"
        );
        assert_eq!(
            s.manifest(img, "sha256:m2".into())
                .await
                .unwrap()
                .unwrap()
                .digest,
            "sha256:m2"
        );

        // Re-tagging moves the tag.
        s.put_manifest(manifest(img, "sha256:m2", &[], Some("v1")))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            s.manifest(img, "v1".into()).await.unwrap().unwrap().digest,
            "sha256:m2"
        );
        assert_eq!(s.tag_names(img, None, 10).await.unwrap(), ["latest", "v1"]);
        assert_eq!(
            s.tag_names(img, Some("latest".into()), 10).await.unwrap(),
            ["v1"]
        );

        // Deleting a manifest removes its tags.
        s.delete_manifest(img, "sha256:m2".into()).await.unwrap();
        assert!(s.tag_names(img, None, 10).await.unwrap().is_empty());
        assert!(s.manifest(img, "sha256:m1".into()).await.unwrap().is_some());
        assert_eq!(s.list_images(project).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn uploads_expire() {
        let (_d, s, project) = setup().await;
        s.create_upload("u1".into(), project, "app".into())
            .await
            .unwrap();
        assert!(
            s.upload_exists("u1".into(), project, "app".into())
                .await
                .unwrap()
        );
        assert!(
            !s.upload_exists("u1".into(), project, "other".into())
                .await
                .unwrap()
        );
        assert_eq!(s.expire_uploads(now_millis() + 1).await.unwrap(), ["u1"]);
        assert!(
            !s.upload_exists("u1".into(), project, "app".into())
                .await
                .unwrap()
        );
    }
}

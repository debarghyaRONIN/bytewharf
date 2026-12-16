//! Content storage for the container registry, and the OCI naming rules.
//!
//! Blobs and manifests are files named by their SHA-256 digest under `<data>/registry/blobs`,
//! written once and shared by every image that links to them. Uploads are assembled in
//! `<data>/registry/uploads` and only become blobs after their digest is verified.

use std::path::PathBuf;
use std::sync::LazyLock;

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use regex::Regex;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

static NAME_COMPONENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*$").unwrap());
static TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$").unwrap());
static DIGEST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^sha256:[a-f0-9]{64}$").unwrap());
static UPLOAD_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-f0-9]{32}$").unwrap());

/// An image name below its project: one or more `/`-separated OCI path components.
pub fn valid_image_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 200 && name.split('/').all(|c| NAME_COMPONENT.is_match(c))
}

pub fn valid_tag(tag: &str) -> bool {
    TAG.is_match(tag)
}

/// Only SHA-256 digests are accepted.
pub fn valid_digest(d: &str) -> bool {
    DIGEST.is_match(d)
}

pub fn digest_of(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    #[error("the content does not match digest {0}")]
    DigestMismatch(String),
    #[error("upload not found")]
    NoUpload,
    #[error("upload offset {got} does not match the {have} bytes received")]
    BadOffset { got: u64, have: u64 },
    #[error("upload body: {0}")]
    Body(String),
    #[error("the upload is larger than the {0} bytes allowed")]
    TooLarge(u64),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct BlobStore {
    pub root: PathBuf,
}

impl BlobStore {
    pub fn blob_path(&self, digest: &str) -> PathBuf {
        let hex = digest.trim_start_matches("sha256:");
        self.root
            .join("blobs")
            .join("sha256")
            .join(&hex[..2])
            .join(hex)
    }

    fn upload_path(&self, id: &str) -> PathBuf {
        self.root.join("uploads").join(id)
    }

    /// Starts an upload and returns its id.
    pub async fn start_upload(&self) -> Result<String, BlobError> {
        let mut b = [0u8; 16];
        rand::fill(&mut b);
        let id = hex::encode(b);
        tokio::fs::create_dir_all(self.root.join("uploads")).await?;
        tokio::fs::File::create(self.upload_path(&id)).await?;
        Ok(id)
    }

    pub async fn upload_size(&self, id: &str) -> Result<u64, BlobError> {
        if !UPLOAD_ID.is_match(id) {
            return Err(BlobError::NoUpload);
        }
        match tokio::fs::metadata(self.upload_path(id)).await {
            Ok(m) => Ok(m.len()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(BlobError::NoUpload),
            Err(e) => Err(e.into()),
        }
    }

    /// Appends a body to an upload. If `offset` is given it must equal the bytes received so far.
    pub async fn append<S, E>(
        &self,
        id: &str,
        offset: Option<u64>,
        limit: u64,
        mut body: S,
    ) -> Result<u64, BlobError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        let have = self.upload_size(id).await?;
        if let Some(got) = offset
            && got != have
        {
            return Err(BlobError::BadOffset { got, have });
        }
        let mut f = tokio::fs::OpenOptions::new()
            .append(true)
            .open(self.upload_path(id))
            .await?;
        let mut size = have;
        while let Some(chunk) = body.next().await {
            let chunk = chunk.map_err(|e| BlobError::Body(e.to_string()))?;
            if size + chunk.len() as u64 > limit {
                drop(f);
                self.cancel_upload(id).await;
                return Err(BlobError::TooLarge(limit));
            }
            f.write_all(&chunk).await?;
            size += chunk.len() as u64;
        }
        f.flush().await?;
        Ok(size)
    }

    /// Verifies an upload against `digest` and moves it into place. Returns the blob's size.
    pub async fn finish_upload(&self, id: &str, digest: &str) -> Result<u64, BlobError> {
        let path = self.upload_path(id);
        let size = self.upload_size(id).await?;
        let actual = {
            let path = path.clone();
            tokio::task::spawn_blocking(move || -> std::io::Result<String> {
                let mut f = std::fs::File::open(path)?;
                let mut h = Sha256::new();
                let mut buf = vec![0u8; 256 * 1024];
                loop {
                    let n = std::io::Read::read(&mut f, &mut buf)?;
                    if n == 0 {
                        break;
                    }
                    h.update(&buf[..n]);
                }
                Ok(format!("sha256:{}", hex::encode(h.finalize())))
            })
            .await
            .map_err(std::io::Error::other)??
        };
        if actual != digest {
            let _ = tokio::fs::remove_file(&path).await;
            return Err(BlobError::DigestMismatch(digest.to_string()));
        }
        let dest = self.blob_path(digest);
        if tokio::fs::metadata(&dest).await.is_ok() {
            tokio::fs::remove_file(&path).await?;
        } else {
            tokio::fs::create_dir_all(dest.parent().expect("blob path has a parent")).await?;
            tokio::fs::rename(&path, &dest).await?;
        }
        Ok(size)
    }

    pub async fn cancel_upload(&self, id: &str) {
        if UPLOAD_ID.is_match(id) {
            let _ = tokio::fs::remove_file(self.upload_path(id)).await;
        }
    }

    /// Stores small content (a manifest) and returns its digest.
    pub async fn put(&self, data: &[u8]) -> Result<String, BlobError> {
        let digest = digest_of(data);
        let dest = self.blob_path(&digest);
        if tokio::fs::metadata(&dest).await.is_err() {
            let dir = dest.parent().expect("blob path has a parent");
            tokio::fs::create_dir_all(dir).await?;
            // Write to a temporary name first so a reader never sees a partial file.
            let tmp = dir.join(format!(".{}.tmp", rand::random::<u64>()));
            tokio::fs::write(&tmp, data).await?;
            tokio::fs::rename(&tmp, &dest).await?;
        }
        Ok(digest)
    }

    pub async fn open(&self, digest: &str) -> std::io::Result<tokio::fs::File> {
        tokio::fs::File::open(self.blob_path(digest)).await
    }

    pub async fn read(&self, digest: &str) -> std::io::Result<Vec<u8>> {
        tokio::fs::read(self.blob_path(digest)).await
    }

    /// Deletes blob files no image uses any more. Returns how many bytes were freed.
    pub async fn collect_garbage(
        &self,
        keep: std::collections::HashSet<String>,
        older_than: std::time::SystemTime,
    ) -> u64 {
        let root = self.root.join("blobs").join("sha256");
        tokio::task::spawn_blocking(move || {
            let mut freed = 0;
            let Ok(prefixes) = std::fs::read_dir(&root) else {
                return 0;
            };
            for prefix in prefixes.flatten() {
                let Ok(files) = std::fs::read_dir(prefix.path()) else {
                    continue;
                };
                for f in files.flatten() {
                    let name = f.file_name().to_string_lossy().into_owned();
                    if name.starts_with('.') || keep.contains(&format!("sha256:{name}")) {
                        continue;
                    }
                    // Skip recent files: an upload may have just finished and not yet be linked.
                    let Ok(meta) = f.metadata() else { continue };
                    if meta.modified().is_ok_and(|m| m > older_than) {
                        continue;
                    }
                    if std::fs::remove_file(f.path()).is_ok() {
                        freed += meta.len();
                    }
                }
            }
            freed
        })
        .await
        .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_tags_digests() {
        assert!(
            valid_image_name("app")
                && valid_image_name("team/app-server")
                && valid_image_name("a.b__c")
        );
        assert!(
            !valid_image_name("")
                && !valid_image_name("App")
                && !valid_image_name("a//b")
                && !valid_image_name("../x")
        );
        assert!(
            valid_tag("v1.2.3")
                && valid_tag("latest")
                && !valid_tag(".hidden")
                && !valid_tag("a/b")
        );
        assert!(valid_digest(&digest_of(b"x")));
        assert!(!valid_digest("sha512:abc") && !valid_digest("sha256:../../etc"));
    }

    #[tokio::test]
    async fn chunked_upload_is_verified() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore {
            root: dir.path().into(),
        };
        let id = store.start_upload().await.unwrap();
        let chunk = |b: &'static [u8]| {
            futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(b))])
        };
        assert_eq!(
            store
                .append(&id, Some(0), u64::MAX, chunk(b"hello "))
                .await
                .unwrap(),
            6
        );
        assert!(matches!(
            store.append(&id, Some(0), u64::MAX, chunk(b"x")).await,
            Err(BlobError::BadOffset { .. })
        ));
        assert_eq!(
            store
                .append(&id, Some(6), u64::MAX, chunk(b"world"))
                .await
                .unwrap(),
            11
        );
        let digest = digest_of(b"hello world");
        assert!(matches!(
            store.finish_upload(&id, &digest_of(b"nope")).await,
            Err(BlobError::DigestMismatch(_))
        ));

        let id = store.start_upload().await.unwrap();
        store
            .append(&id, None, u64::MAX, chunk(b"hello world"))
            .await
            .unwrap();
        assert_eq!(store.finish_upload(&id, &digest).await.unwrap(), 11);
        assert_eq!(store.read(&digest).await.unwrap(), b"hello world");
        assert!(matches!(
            store.upload_size(&id).await,
            Err(BlobError::NoUpload)
        ));
        assert!(matches!(
            store.upload_size("../../x").await,
            Err(BlobError::NoUpload)
        ));

        let m = store.put(b"{}").await.unwrap();
        let far_future = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        let freed = store.collect_garbage([m.clone()].into(), far_future).await;
        assert_eq!(freed, 11, "the unreferenced blob is removed");
        assert!(store.read(&m).await.is_ok());
    }

    #[tokio::test]
    async fn uploads_stop_at_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let store = BlobStore {
            root: dir.path().into(),
        };
        let id = store.start_upload().await.unwrap();
        let chunk = |b: &'static [u8]| {
            futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(b))])
        };
        assert!(matches!(
            store.append(&id, None, 4, chunk(b"too long")).await,
            Err(BlobError::TooLarge(4))
        ));
        assert!(matches!(
            store.upload_size(&id).await,
            Err(BlobError::NoUpload)
        ));
    }
}

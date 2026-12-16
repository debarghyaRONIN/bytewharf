//! Git LFS over HTTP, at /git/<project>/<repo>.git/info/lfs/...
//!
//! Objects are stored once under `<data>/lfs/objects` by their SHA-256, but a repository only
//! serves objects linked to it, so knowing another repository's object ID does not reveal its
//! content. Uploads are hashed as they arrive and kept only if they match their ID.
//!
//! The batch response carries a short-lived token (`bwl_`) for the transfers, so clients that
//! signed in over SSH (with `git-lfs-authenticate`) or with a password need nothing more.

use axum::Json;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use super::git::{Denied, authorize};
use super::workspaces::RepoScope;
use super::{AppState, CurrentUser};
use crate::auth::{hash_token, new_token};
use crate::store::{Repo, User, now_millis};

pub const LFS_TOKEN_PREFIX: &str = "bwl_";
const LFS_TOKEN_TTL_MS: i64 = 60 * 60 * 1000;
/// The largest object accepted.
const MAX_OBJECT_BYTES: i64 = 10 * 1024 * 1024 * 1024;
const LFS_JSON: &str = "application/vnd.git-lfs+json";

/// Set on requests authenticated with an LFS token: whether it allows uploads.
#[derive(Clone, Copy)]
pub struct LfsWrite(pub bool);

fn lfs_error(status: StatusCode, message: &str) -> Response {
    let mut res = (
        status,
        [(header::CONTENT_TYPE, LFS_JSON)],
        Json(json!({ "message": message }))
            .into_response()
            .into_body(),
    )
        .into_response();
    if status == StatusCode::UNAUTHORIZED {
        res.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            r#"Basic realm="Bytewharf""#.parse().unwrap(),
        );
    }
    res
}

fn denied(d: Denied) -> Response {
    match d {
        Denied::SignIn => lfs_error(StatusCode::UNAUTHORIZED, "authentication required"),
        Denied::NotFound => lfs_error(StatusCode::NOT_FOUND, "repository not found"),
        Denied::Forbidden(m) => lfs_error(StatusCode::FORBIDDEN, &m),
        Denied::Internal(e) => {
            tracing::error!("lfs: {e}");
            lfs_error(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
        }
    }
}

fn valid_oid(oid: &str) -> bool {
    oid.len() == 64
        && oid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn object_path(state: &AppState, oid: &str) -> std::path::PathBuf {
    state
        .config
        .lfs_dir()
        .join("objects")
        .join(&oid[0..2])
        .join(&oid[2..4])
        .join(oid)
}

pub async fn handle(
    state: AppState,
    user: CurrentUser,
    project: &str,
    repo_slug: &str,
    path: &str,
    req: Request,
) -> Response {
    let scope = req.extensions().get::<RepoScope>().map(|s| s.0);
    let token_write = req.extensions().get::<LfsWrite>().map(|w| w.0);
    let user = user.0;
    let method = req.method().clone();
    let write = match (method.as_str(), path) {
        ("POST", "objects/batch") => None, // decided by the operation
        ("GET", p) if p.starts_with("objects/") => Some(false),
        ("PUT", p) if p.starts_with("objects/") => Some(true),
        ("POST", "locks/verify") => Some(true),
        _ => return lfs_error(StatusCode::NOT_FOUND, "not supported"),
    };

    if path == "objects/batch" {
        let body = match axum::body::to_bytes(req.into_body(), 1 << 20).await {
            Ok(b) => b,
            Err(_) => return lfs_error(StatusCode::BAD_REQUEST, "could not read the request"),
        };
        let batch: Batch = match serde_json::from_slice(&body) {
            Ok(b) => b,
            Err(e) => {
                return lfs_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &format!("invalid batch: {e}"),
                );
            }
        };
        let upload = match batch.operation.as_str() {
            "upload" => true,
            "download" => false,
            _ => return lfs_error(StatusCode::UNPROCESSABLE_ENTITY, "unknown operation"),
        };
        if upload && token_write == Some(false) {
            return lfs_error(StatusCode::FORBIDDEN, "this token only allows downloads");
        }
        let (repo, _) =
            match authorize(&state, user.as_ref(), scope, project, repo_slug, upload).await {
                Ok(x) => x,
                Err(d) => return denied(d),
            };
        return batch_response(
            &state,
            user.as_ref(),
            &repo,
            project,
            repo_slug,
            upload,
            batch,
        )
        .await;
    }

    let write = write.unwrap_or(false);
    if write && token_write == Some(false) {
        return lfs_error(StatusCode::FORBIDDEN, "this token only allows downloads");
    }
    let (repo, _) = match authorize(&state, user.as_ref(), scope, project, repo_slug, write).await {
        Ok(x) => x,
        Err(d) => return denied(d),
    };
    if path == "locks/verify" {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, LFS_JSON)],
            Json(json!({ "ours": [], "theirs": [] }))
                .into_response()
                .into_body(),
        )
            .into_response();
    }
    let oid = path.trim_start_matches("objects/");
    if !valid_oid(oid) {
        return lfs_error(StatusCode::NOT_FOUND, "object not found");
    }
    if write {
        upload(&state, &repo, oid, req).await
    } else {
        download(&state, &repo, oid).await
    }
}

#[derive(Deserialize)]
struct Batch {
    operation: String,
    objects: Vec<ObjectRef>,
}

#[derive(Deserialize)]
struct ObjectRef {
    oid: String,
    size: i64,
}

async fn batch_response(
    state: &AppState,
    user: Option<&User>,
    repo: &Repo,
    project: &str,
    repo_slug: &str,
    upload: bool,
    batch: Batch,
) -> Response {
    if batch.objects.len() > 10_000 {
        return lfs_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "too many objects in one batch",
        );
    }
    let oids: Vec<String> = batch
        .objects
        .iter()
        .filter(|o| valid_oid(&o.oid))
        .map(|o| o.oid.clone())
        .collect();
    let have: std::collections::HashMap<String, i64> =
        match state.store.lfs_objects(repo.id, oids).await {
            Ok(v) => v.into_iter().collect(),
            Err(e) => return denied(Denied::Internal(e.to_string())),
        };
    // A token for the transfers, so they work however the client signed in.
    let header = match user {
        Some(u) => {
            let (token, hash) = new_token(LFS_TOKEN_PREFIX);
            if let Err(e) = state
                .store
                .create_lfs_token(hash, u.id, repo.id, upload, now_millis() + LFS_TOKEN_TTL_MS)
                .await
            {
                return denied(Denied::Internal(e.to_string()));
            }
            Some(json!({ "Authorization": format!("Bearer {token}") }))
        }
        None => None,
    };
    let base = format!(
        "{}/git/{project}/{repo_slug}.git/info/lfs/objects",
        state.config.base_url
    );
    let objects: Vec<Value> = batch
        .objects
        .iter()
        .map(|o| {
            if !valid_oid(&o.oid) || o.size < 0 || o.size > MAX_OBJECT_BYTES {
                return json!({ "oid": o.oid, "size": o.size,
                    "error": { "code": 422, "message": "invalid object ID or size" } });
            }
            let action = |verb: &str| {
                let mut a = json!({ "href": format!("{base}/{}", o.oid), "expires_in": LFS_TOKEN_TTL_MS / 1000 });
                if let Some(h) = &header {
                    a["header"] = h.clone();
                }
                json!({ verb: a })
            };
            match (upload, have.get(&o.oid)) {
                (true, Some(_)) => json!({ "oid": o.oid, "size": o.size }),
                (true, None) => json!({ "oid": o.oid, "size": o.size, "authenticated": true, "actions": action("upload") }),
                (false, Some(size)) => json!({ "oid": o.oid, "size": size, "authenticated": true, "actions": action("download") }),
                (false, None) => json!({ "oid": o.oid, "size": o.size,
                    "error": { "code": 404, "message": "object not found" } }),
            }
        })
        .collect();
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, LFS_JSON)],
        Json(json!({ "transfer": "basic", "objects": objects }))
            .into_response()
            .into_body(),
    )
        .into_response()
}

async fn download(state: &AppState, repo: &Repo, oid: &str) -> Response {
    match state
        .store
        .lfs_objects(repo.id, vec![oid.to_string()])
        .await
    {
        Ok(v) if !v.is_empty() => {}
        Ok(_) => return lfs_error(StatusCode::NOT_FOUND, "object not found"),
        Err(e) => return denied(Denied::Internal(e.to_string())),
    }
    let file = match tokio::fs::File::open(object_path(state, oid)).await {
        Ok(f) => f,
        Err(_) => return lfs_error(StatusCode::NOT_FOUND, "object not found"),
    };
    let len = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
        ],
        Body::from_stream(tokio_util::io::ReaderStream::new(file)),
    )
        .into_response()
}

async fn upload(state: &AppState, repo: &Repo, oid: &str, req: Request) -> Response {
    let tmp_dir = state.config.lfs_dir().join("tmp");
    if let Err(e) = tokio::fs::create_dir_all(&tmp_dir).await {
        return denied(Denied::Internal(e.to_string()));
    }
    let mut name = [0u8; 12];
    rand::fill(&mut name);
    let tmp = tmp_dir.join(hex::encode(name));
    let result = async {
        let mut file = tokio::fs::File::create(&tmp).await?;
        let mut hasher = Sha256::new();
        let mut size: i64 = 0;
        let mut stream = req.into_body().into_data_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(std::io::Error::other)?;
            size += chunk.len() as i64;
            if size > MAX_OBJECT_BYTES {
                return Ok(Err("the object is too large"));
            }
            hasher.update(&chunk);
            file.write_all(&chunk).await?;
        }
        file.flush().await?;
        file.sync_all().await?;
        if hex::encode(hasher.finalize()) != oid {
            return Ok(Err("the content does not match the object ID"));
        }
        Ok::<_, std::io::Error>(Ok(size))
    }
    .await;
    let size = match result {
        Ok(Ok(size)) => size,
        Ok(Err(msg)) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return lfs_error(StatusCode::UNPROCESSABLE_ENTITY, msg);
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return denied(Denied::Internal(e.to_string()));
        }
    };
    if super::operations::check_storage_quota(state, repo.project_id, size)
        .await
        .is_err()
    {
        let _ = tokio::fs::remove_file(&tmp).await;
        return lfs_error(
            StatusCode::INSUFFICIENT_STORAGE,
            "project storage quota exceeded",
        );
    }
    let dest = object_path(state, oid);
    let stored = async {
        tokio::fs::create_dir_all(dest.parent().expect("object path has a parent")).await?;
        tokio::fs::rename(&tmp, &dest).await
    }
    .await;
    if let Err(e) = stored {
        let _ = tokio::fs::remove_file(&tmp).await;
        // Another upload of the same content may have won the race; that is fine.
        if !dest.exists() {
            return denied(Denied::Internal(e.to_string()));
        }
    }
    if let Err(e) = state
        .store
        .link_lfs_object(repo.id, oid.to_string(), size)
        .await
    {
        return denied(Denied::Internal(e.to_string()));
    }
    StatusCode::OK.into_response()
}

/// What `git-lfs-authenticate` prints over SSH: where the LFS API is and a token for it.
pub async fn ssh_authenticate(
    state: &AppState,
    user: &User,
    repo: &Repo,
    project: &str,
    repo_slug: &str,
    write: bool,
) -> anyhow::Result<String> {
    let (token, hash) = new_token(LFS_TOKEN_PREFIX);
    state
        .store
        .create_lfs_token(
            hash,
            user.id,
            repo.id,
            write,
            now_millis() + LFS_TOKEN_TTL_MS,
        )
        .await?;
    Ok(json!({
        "href": format!("{}/git/{project}/{repo_slug}.git/info/lfs", state.config.base_url),
        "header": { "Authorization": format!("Bearer {token}") },
        "expires_in": LFS_TOKEN_TTL_MS / 1000,
    })
    .to_string())
}

/// Resolves an LFS token for the authentication middleware.
pub async fn token_grant(state: &AppState, token: &str) -> Option<(User, i64, bool)> {
    state.store.lfs_token(hash_token(token)).await.ok()
}

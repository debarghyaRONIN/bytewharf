//! The container registry: the OCI Distribution API under `/v2/`, which `docker push` and
//! `docker pull` speak, plus the JSON API behind the Images page.
//!
//! Images are named `<host>/<project>/<name>`; project roles decide access (readers pull,
//! writers push). Clients authenticate with HTTP Basic: a username with a password or access
//! token, or, inside a pipeline, the run's registry token. Session cookies are ignored here, so
//! a web page cannot make a signed-in browser push.

use std::collections::HashMap;

use axum::Json;
use axum::body::Body;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_util::io::ReaderStream;

use super::api::{ApiResult, load_project};
use super::{ApiError, AppState, CurrentUser, valid_slug};
use crate::access::{Perm, Perms};
use crate::auth::{AuthError, hash_token};
use crate::registry::{BlobError, digest_of, valid_digest, valid_image_name, valid_tag};
use crate::store::{ManifestRefused, NewManifest, Project, StoreError, TagInfo, User};

/// Prefix of the short-lived registry password a pipeline run receives.
pub const REGISTRY_TOKEN_PREFIX: &str = "bwi_";
/// The username that goes with a pipeline's registry token (any username is accepted).
pub const PIPELINE_REGISTRY_USER: &str = "bytewharf-ci";
const MAX_MANIFEST: usize = 4 * 1024 * 1024;
/// Largest single blob (image layer) accepted.
const MAX_BLOB: u64 = 16 * 1024 * 1024 * 1024;

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";

/// The registry's host as clients address it, e.g. `127.0.0.1:3200`.
pub fn registry_host(base_url: &str) -> String {
    let rest = base_url.split_once("://").map_or(base_url, |(_, r)| r);
    rest.split('/').next().unwrap_or(rest).to_string()
}

// ---------------------------------------------------------------------------------------------
// Errors and authentication

fn oci_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    let body = json!({ "errors": [{ "code": code, "message": message.into() }] });
    let mut res = (status, Json(body)).into_response();
    if status == StatusCode::UNAUTHORIZED {
        res.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Basic realm="Bytewharf registry""#),
        );
    }
    res
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!("registry: {e}");
    oci_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "UNKNOWN",
        "internal error",
    )
}

fn unauthorized() -> Response {
    oci_error(
        StatusCode::UNAUTHORIZED,
        "UNAUTHORIZED",
        "authentication required",
    )
}

/// Who is calling the registry.
enum Principal {
    Anonymous,
    User(User),
    /// A pipeline run, which may push to and pull from its own project only.
    Pipeline {
        project_id: i64,
        run_id: i64,
    },
}

async fn principal(state: &AppState, headers: &HeaderMap) -> Result<Principal, Response> {
    let Some(auth) = headers.get(header::AUTHORIZATION) else {
        return Ok(Principal::Anonymous);
    };
    // A pipeline's registry token arrives as a Basic password.
    if let Some(password) = auth
        .to_str()
        .ok()
        .and_then(|v| v.strip_prefix("Basic "))
        .and_then(|b| STANDARD.decode(b.trim()).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| s.split_once(':').map(|(_, p)| p.to_string()))
        .filter(|p| p.starts_with(REGISTRY_TOKEN_PREFIX))
    {
        return match state
            .store
            .run_by_registry_token(hash_token(&password))
            .await
        {
            Ok((run, project_id)) => Ok(Principal::Pipeline {
                project_id,
                run_id: run.id,
            }),
            Err(StoreError::NotFound) => Err(unauthorized()),
            Err(e) => Err(internal(e)),
        };
    }
    // Everything else goes through the normal check, with cookies left out.
    let mut only_auth = HeaderMap::new();
    only_auth.insert(header::AUTHORIZATION, auth.clone());
    match state.auth.authenticate(&only_auth).await {
        Ok(Some(u)) if super::password_basic_refused(state, &only_auth, &u).await => {
            Err(unauthorized())
        }
        Ok(Some(u)) => Ok(Principal::User(u)),
        Ok(None) => Ok(Principal::Anonymous),
        Err(AuthError::Invalid) => Err(unauthorized()),
        Err(e) => Err(internal(e)),
    }
}

/// Loads a project the caller may use with at least `need`. Callers without access get the
/// same answer as for a project that does not exist.
async fn access(
    state: &AppState,
    who: &Principal,
    slug: &str,
    need: Perm,
) -> Result<Project, Response> {
    let project = match state.store.project_by_slug(slug.to_string()).await {
        Ok(p) => Some(p),
        Err(StoreError::NotFound) => None,
        Err(e) => return Err(internal(e)),
    };
    let perms = match (&project, who) {
        (None, _) => Perms::NONE,
        (Some(p), Principal::Pipeline { project_id, .. }) if p.id == *project_id => {
            Perms::of(&[Perm::Read, Perm::RegistryPush])
        }
        (Some(p), Principal::Pipeline { .. }) => {
            if p.is_public {
                Perms::of(&[Perm::Read])
            } else {
                Perms::NONE
            }
        }
        (Some(p), Principal::User(u)) => {
            state
                .auth
                .access(Some(u), p, None)
                .await
                .map_err(internal)?
                .perms
        }
        (Some(p), Principal::Anonymous) => {
            state
                .auth
                .access(None, p, None)
                .await
                .map_err(internal)?
                .perms
        }
    };
    let anonymous = matches!(who, Principal::Anonymous);
    if !perms.has(Perm::Read) {
        return Err(if anonymous {
            unauthorized()
        } else {
            oci_error(
                StatusCode::NOT_FOUND,
                "NAME_UNKNOWN",
                "repository not found",
            )
        });
    }
    if !perms.has(need) {
        return Err(if anonymous {
            unauthorized()
        } else {
            oci_error(
                StatusCode::FORBIDDEN,
                "DENIED",
                "you do not have write access to this repository",
            )
        });
    }
    Ok(project.expect("role above None implies a project"))
}

// ---------------------------------------------------------------------------------------------
// Routing

/// `GET /v2/`: tells clients this is a registry and whether their credentials work.
pub async fn root(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let res = match principal(&state, &headers).await {
        Ok(Principal::Anonymous) => unauthorized(),
        Ok(_) => Json(json!({})).into_response(),
        Err(r) => r,
    };
    with_api_version(res)
}

fn with_api_version(mut res: Response) -> Response {
    res.headers_mut().insert(
        "Docker-Distribution-API-Version",
        HeaderValue::from_static("registry/2.0"),
    );
    res
}

enum Target<'a> {
    Manifest(&'a str),
    Blob(&'a str),
    Upload(Option<&'a str>),
    Tags,
}

/// Splits `<project>/<image...>/<operation>` into its parts.
fn parse(rest: &str) -> Option<(&str, &str, Target<'_>)> {
    let (name, target) = if let Some(name) = rest.strip_suffix("/tags/list") {
        (name, Target::Tags)
    } else if let Some((name, r)) = rest.rsplit_once("/manifests/") {
        (name, Target::Manifest(r))
    } else if let Some(name) = rest
        .strip_suffix("/blobs/uploads/")
        .or_else(|| rest.strip_suffix("/blobs/uploads"))
    {
        (name, Target::Upload(None))
    } else if let Some((name, id)) = rest.rsplit_once("/blobs/uploads/") {
        (name, Target::Upload(Some(id)))
    } else if let Some((name, d)) = rest.rsplit_once("/blobs/") {
        (name, Target::Blob(d))
    } else {
        return None;
    };
    let (project, image) = name.split_once('/')?;
    (valid_slug(project) && valid_image_name(image)).then_some((project, image, target))
}

pub async fn handle(
    State(state): State<AppState>,
    Path(rest): Path<String>,
    req: Request,
) -> Response {
    with_api_version(dispatch(&state, &rest, req).await)
}

async fn dispatch(state: &AppState, rest: &str, req: Request) -> Response {
    let Some((project, image, target)) = parse(rest) else {
        return oci_error(
            StatusCode::NOT_FOUND,
            "NAME_INVALID",
            "invalid repository name or path",
        );
    };
    let who = match principal(state, req.headers()).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let method = req.method().clone();
    let need = if matches!(method, Method::GET | Method::HEAD) {
        Perm::Read
    } else {
        Perm::RegistryPush
    };
    let project = match access(state, &who, project, need).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let query: HashMap<String, String> = Query::<HashMap<String, String>>::try_from_uri(req.uri())
        .map(|q| q.0)
        .unwrap_or_default();
    let ctx = Ctx {
        state,
        who: &who,
        project: &project,
        image,
    };

    let result = match (target, &method) {
        (Target::Manifest(r), &Method::GET | &Method::HEAD) => {
            ctx.get_manifest(r, method == Method::HEAD).await
        }
        (Target::Manifest(r), &Method::PUT) => ctx.put_manifest(r, req).await,
        (Target::Manifest(r), &Method::DELETE) => ctx.delete_manifest(r).await,
        (Target::Blob(d), &Method::GET | &Method::HEAD) => {
            ctx.get_blob(d, method == Method::HEAD).await
        }
        (Target::Upload(None), &Method::POST) => ctx.start_upload(&query, req).await,
        (Target::Upload(Some(id)), &Method::PATCH) => ctx.patch_upload(id, req).await,
        (Target::Upload(Some(id)), &Method::PUT) => ctx.finish_upload(id, &query, req).await,
        (Target::Upload(Some(id)), &Method::GET) => ctx.upload_status(id).await,
        (Target::Upload(Some(id)), &Method::DELETE) => ctx.cancel_upload(id).await,
        (Target::Tags, &Method::GET) => ctx.tags(&query).await,
        _ => Err(oci_error(
            StatusCode::METHOD_NOT_ALLOWED,
            "UNSUPPORTED",
            "unsupported operation",
        )),
    };
    result.unwrap_or_else(|r| r)
}

type RegResult = Result<Response, Response>;

struct Ctx<'a> {
    state: &'a AppState,
    who: &'a Principal,
    project: &'a Project,
    image: &'a str,
}

impl Ctx<'_> {
    fn full_name(&self) -> String {
        format!("{}/{}", self.project.slug, self.image)
    }

    async fn image_id(&self) -> Result<Option<i64>, Response> {
        self.state
            .store
            .image_id(self.project.id, self.image.to_string())
            .await
            .map_err(internal)
    }

    async fn existing_image(&self, missing_code: &str) -> Result<i64, Response> {
        self.image_id().await?.ok_or_else(|| {
            oci_error(
                StatusCode::NOT_FOUND,
                missing_code,
                "not found in this repository",
            )
        })
    }

    // -- Manifests ------------------------------------------------------------------------------

    async fn get_manifest(&self, reference: &str, head: bool) -> RegResult {
        if !valid_digest(reference) && !valid_tag(reference) {
            return Err(oci_error(
                StatusCode::BAD_REQUEST,
                "MANIFEST_INVALID",
                "invalid tag or digest",
            ));
        }
        let image = self.existing_image("MANIFEST_UNKNOWN").await?;
        let m = self
            .state
            .store
            .manifest(image, reference.to_string())
            .await
            .map_err(internal)?
            .ok_or_else(|| {
                oci_error(
                    StatusCode::NOT_FOUND,
                    "MANIFEST_UNKNOWN",
                    "manifest not found",
                )
            })?;
        let body = if head {
            Body::empty()
        } else {
            Body::from(self.state.blobs.read(&m.digest).await.map_err(internal)?)
        };
        Ok((
            [
                (header::CONTENT_TYPE, m.media_type),
                (header::CONTENT_LENGTH, m.size.to_string()),
                (
                    header::HeaderName::from_static("docker-content-digest"),
                    m.digest,
                ),
            ],
            body,
        )
            .into_response())
    }

    async fn put_manifest(&self, reference: &str, req: Request) -> RegResult {
        let is_digest = valid_digest(reference);
        if !is_digest && !valid_tag(reference) {
            return Err(oci_error(
                StatusCode::BAD_REQUEST,
                "TAG_INVALID",
                "invalid tag",
            ));
        }
        let content_type = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.split(';').next().unwrap_or(v).trim().to_string());
        let body = axum::body::to_bytes(req.into_body(), MAX_MANIFEST)
            .await
            .map_err(|_| {
                oci_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "SIZE_INVALID",
                    "manifest larger than 4 MiB",
                )
            })?;
        let digest = digest_of(&body);
        if is_digest && reference != digest {
            return Err(oci_error(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "the manifest does not match its digest",
            ));
        }
        let doc: Value = serde_json::from_slice(&body).map_err(|e| {
            oci_error(
                StatusCode::BAD_REQUEST,
                "MANIFEST_INVALID",
                format!("not JSON: {e}"),
            )
        })?;
        let media_type = content_type
            .filter(|c| !c.is_empty() && c != "application/octet-stream")
            .or_else(|| {
                doc.get("mediaType")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| OCI_MANIFEST.to_string());
        // The stored type is sent back as the Content-Type of every pull, so only manifest
        // types are accepted: anything else (text/html, image/svg+xml, ...) would be rendered
        // by a browser on this site's origin.
        if !matches!(
            media_type.as_str(),
            OCI_MANIFEST | OCI_INDEX | DOCKER_MANIFEST | DOCKER_LIST
        ) {
            return Err(oci_error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "MANIFEST_INVALID",
                format!("unsupported manifest media type {media_type}"),
            ));
        }

        let digests_in = |field: &str| -> Vec<String> {
            doc.get(field)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|d| d.get("digest").and_then(Value::as_str))
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut blobs = digests_in("layers");
        blobs.extend(digests_in("blobs"));
        if let Some(cfg) = doc
            .get("config")
            .and_then(|c| c.get("digest"))
            .and_then(Value::as_str)
        {
            blobs.push(cfg.to_string());
        }
        let manifests = digests_in("manifests");
        let is_index = matches!(media_type.as_str(), OCI_INDEX | DOCKER_LIST);
        let is_image = matches!(media_type.as_str(), OCI_MANIFEST | DOCKER_MANIFEST);
        if (is_index && manifests.is_empty() && doc.get("manifests").is_none())
            || (is_image && doc.get("config").is_none())
        {
            return Err(oci_error(
                StatusCode::BAD_REQUEST,
                "MANIFEST_INVALID",
                "the manifest is missing required fields",
            ));
        }
        if let Some(bad) = blobs.iter().chain(&manifests).find(|d| !valid_digest(d)) {
            return Err(oci_error(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                format!("unsupported digest {bad}"),
            ));
        }

        let store = &self.state.store;
        let image = store
            .ensure_image(self.project.id, self.image.to_string())
            .await
            .map_err(internal)?;
        let total_size = store
            .blob_sizes(image, blobs.iter().chain(&manifests).cloned().collect())
            .await
            .map_err(internal)?;
        self.state.blobs.put(&body).await.map_err(internal)?;
        let outcome = store
            .put_manifest(NewManifest {
                image_id: image,
                digest: digest.clone(),
                media_type,
                size: body.len() as i64,
                total_size,
                blobs,
                manifests,
                tag: (!is_digest).then(|| reference.to_string()),
            })
            .await
            .map_err(internal)?;
        // An image a pipeline job pushed gets signed provenance for its run.
        if outcome.is_ok()
            && let Principal::Pipeline { run_id, .. } = self.who
        {
            super::supply_chain::record_image_provenance(
                self.state,
                *run_id,
                format!(
                    "{}/{}",
                    registry_host(&self.state.config.base_url),
                    self.full_name()
                ),
                digest.clone(),
            );
        }
        match outcome {
            Ok(()) => Ok((
                StatusCode::CREATED,
                [
                    (
                        header::LOCATION,
                        format!("/v2/{}/manifests/{digest}", self.full_name()),
                    ),
                    (
                        header::HeaderName::from_static("docker-content-digest"),
                        digest,
                    ),
                ],
            )
                .into_response()),
            Err(ManifestRefused::UnknownBlob(d)) => Err(oci_error(
                StatusCode::BAD_REQUEST,
                "MANIFEST_BLOB_UNKNOWN",
                format!("blob {d} has not been pushed to this repository"),
            )),
            Err(ManifestRefused::UnknownManifest(d)) => Err(oci_error(
                StatusCode::BAD_REQUEST,
                "MANIFEST_BLOB_UNKNOWN",
                format!("manifest {d} has not been pushed to this repository"),
            )),
        }
    }

    async fn delete_manifest(&self, reference: &str) -> RegResult {
        let image = self.existing_image("MANIFEST_UNKNOWN").await?;
        let result = if valid_digest(reference) {
            self.state
                .store
                .delete_manifest(image, reference.to_string())
                .await
        } else if valid_tag(reference) {
            self.state
                .store
                .delete_tag(image, reference.to_string())
                .await
        } else {
            return Err(oci_error(
                StatusCode::BAD_REQUEST,
                "MANIFEST_INVALID",
                "invalid tag or digest",
            ));
        };
        match result {
            Ok(()) => Ok(StatusCode::ACCEPTED.into_response()),
            Err(StoreError::NotFound) => Err(oci_error(
                StatusCode::NOT_FOUND,
                "MANIFEST_UNKNOWN",
                "manifest not found",
            )),
            Err(e) => Err(internal(e)),
        }
    }

    // -- Blobs ----------------------------------------------------------------------------------

    async fn get_blob(&self, digest: &str, head: bool) -> RegResult {
        if !valid_digest(digest) {
            return Err(oci_error(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "invalid digest",
            ));
        }
        let image = self.existing_image("BLOB_UNKNOWN").await?;
        let size = self
            .state
            .store
            .linked_blob(image, digest.to_string())
            .await
            .map_err(internal)?
            .ok_or_else(|| oci_error(StatusCode::NOT_FOUND, "BLOB_UNKNOWN", "blob not found"))?;
        let body = if head {
            Body::empty()
        } else {
            let f = self.state.blobs.open(digest).await.map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    oci_error(
                        StatusCode::NOT_FOUND,
                        "BLOB_UNKNOWN",
                        "blob data is missing",
                    )
                } else {
                    internal(e)
                }
            })?;
            Body::from_stream(ReaderStream::with_capacity(f, 256 * 1024))
        };
        Ok((
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                (header::CONTENT_LENGTH, size.to_string()),
                (
                    header::HeaderName::from_static("docker-content-digest"),
                    digest.to_string(),
                ),
            ],
            body,
        )
            .into_response())
    }

    fn blob_created(&self, digest: &str) -> Response {
        (
            StatusCode::CREATED,
            [
                (
                    header::LOCATION,
                    format!("/v2/{}/blobs/{digest}", self.full_name()),
                ),
                (
                    header::HeaderName::from_static("docker-content-digest"),
                    digest.to_string(),
                ),
            ],
        )
            .into_response()
    }

    fn upload_accepted(&self, status: StatusCode, id: &str, size: u64) -> Response {
        let range = if size == 0 {
            "0-0".to_string()
        } else {
            format!("0-{}", size - 1)
        };
        (
            status,
            [
                (
                    header::LOCATION,
                    format!("/v2/{}/blobs/uploads/{id}", self.full_name()),
                ),
                (header::RANGE, range),
                (
                    header::HeaderName::from_static("docker-upload-uuid"),
                    id.to_string(),
                ),
                (header::CONTENT_LENGTH, "0".to_string()),
            ],
        )
            .into_response()
    }

    async fn link(&self, digest: &str, size: u64) -> Result<(), Response> {
        let extra = i64::try_from(size).unwrap_or(i64::MAX);
        if super::operations::check_storage_quota(self.state, self.project.id, extra)
            .await
            .is_err()
        {
            return Err(oci_error(
                StatusCode::INSUFFICIENT_STORAGE,
                "DENIED",
                "project storage quota exceeded",
            ));
        }
        let store = &self.state.store;
        let image = store
            .ensure_image(self.project.id, self.image.to_string())
            .await
            .map_err(internal)?;
        store
            .link_blob(image, digest.to_string(), size as i64)
            .await
            .map_err(internal)
    }

    /// Tries to reuse a blob from another repository the caller can read.
    async fn mount(&self, digest: &str, from: &str) -> Result<bool, Response> {
        let Some((project, image)) = from.split_once('/') else {
            return Ok(false);
        };
        if !valid_slug(project) || !valid_image_name(image) || !valid_digest(digest) {
            return Ok(false);
        }
        let Ok(source) = access(self.state, self.who, project, Perm::Read).await else {
            return Ok(false);
        };
        let store = &self.state.store;
        let Some(src_image) = store
            .image_id(source.id, image.to_string())
            .await
            .map_err(internal)?
        else {
            return Ok(false);
        };
        let Some(size) = store
            .linked_blob(src_image, digest.to_string())
            .await
            .map_err(internal)?
        else {
            return Ok(false);
        };
        self.link(digest, size as u64).await?;
        Ok(true)
    }

    async fn start_upload(&self, query: &HashMap<String, String>, req: Request) -> RegResult {
        if let (Some(digest), Some(from)) = (query.get("mount"), query.get("from"))
            && self.mount(digest, from).await?
        {
            return Ok(self.blob_created(digest));
        }
        let blobs = &self.state.blobs;
        let id = blobs.start_upload().await.map_err(internal)?;
        // A digest on the POST means the whole blob is in this request.
        if let Some(digest) = query.get("digest") {
            return self.complete(&id, digest, Some(req)).await;
        }
        self.state
            .store
            .create_upload(id.clone(), self.project.id, self.image.to_string())
            .await
            .map_err(internal)?;
        Ok(self.upload_accepted(StatusCode::ACCEPTED, &id, 0))
    }

    async fn known_upload(&self, id: &str) -> Result<(), Response> {
        let known = self
            .state
            .store
            .upload_exists(id.to_string(), self.project.id, self.image.to_string())
            .await
            .map_err(internal)?;
        if known {
            Ok(())
        } else {
            Err(oci_error(
                StatusCode::NOT_FOUND,
                "BLOB_UPLOAD_UNKNOWN",
                "upload not found",
            ))
        }
    }

    async fn patch_upload(&self, id: &str, req: Request) -> RegResult {
        self.known_upload(id).await?;
        let offset = req
            .headers()
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                v.trim_start_matches("bytes ")
                    .split('-')
                    .next()?
                    .trim()
                    .parse::<u64>()
                    .ok()
            });
        let limit = self.upload_limit().await?;
        let size = self
            .state
            .blobs
            .append(id, offset, limit, req.into_body().into_data_stream())
            .await
            .map_err(upload_error)?;
        Ok(self.upload_accepted(StatusCode::ACCEPTED, id, size))
    }

    async fn finish_upload(
        &self,
        id: &str,
        query: &HashMap<String, String>,
        req: Request,
    ) -> RegResult {
        self.known_upload(id).await?;
        let digest = query.get("digest").ok_or_else(|| {
            oci_error(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "the digest parameter is required",
            )
        })?;
        let result = self.complete(id, digest, Some(req)).await;
        let _ = self.state.store.delete_upload(id.to_string()).await;
        result
    }

    /// Appends any final data, verifies the digest and links the blob to the image.
    async fn complete(&self, id: &str, digest: &str, req: Option<Request>) -> RegResult {
        let blobs = &self.state.blobs;
        if !valid_digest(digest) {
            blobs.cancel_upload(id).await;
            return Err(oci_error(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "only sha256 digests are supported",
            ));
        }
        if let Some(req) = req {
            let limit = self.upload_limit().await?;
            blobs
                .append(id, None, limit, req.into_body().into_data_stream())
                .await
                .map_err(upload_error)?;
        }
        let size = blobs
            .finish_upload(id, digest)
            .await
            .map_err(upload_error)?;
        self.link(digest, size).await?;
        Ok(self.blob_created(digest))
    }

    /// The most an upload may grow to: the blob size cap, or less when the project's storage
    /// quota has less room left.
    async fn upload_limit(&self) -> Result<u64, Response> {
        let left = super::operations::remaining_storage(self.state, self.project.id)
            .await
            .map_err(IntoResponse::into_response)?;
        Ok(left.map_or(MAX_BLOB, |l| l.min(MAX_BLOB)))
    }

    async fn upload_status(&self, id: &str) -> RegResult {
        self.known_upload(id).await?;
        let size = self
            .state
            .blobs
            .upload_size(id)
            .await
            .map_err(upload_error)?;
        Ok(self.upload_accepted(StatusCode::NO_CONTENT, id, size))
    }

    async fn cancel_upload(&self, id: &str) -> RegResult {
        self.known_upload(id).await?;
        self.state.blobs.cancel_upload(id).await;
        self.state
            .store
            .delete_upload(id.to_string())
            .await
            .map_err(internal)?;
        Ok(StatusCode::NO_CONTENT.into_response())
    }

    // -- Tags -----------------------------------------------------------------------------------

    async fn tags(&self, query: &HashMap<String, String>) -> RegResult {
        let image = self.existing_image("NAME_UNKNOWN").await?;
        let limit = query
            .get("n")
            .and_then(|n| n.parse::<i64>().ok())
            .map(|n| n.clamp(1, 10_000));
        let tags = self
            .state
            .store
            .tag_names(image, query.get("last").cloned(), limit.unwrap_or(10_000))
            .await
            .map_err(internal)?;
        let mut res = Json(json!({ "name": self.full_name(), "tags": tags })).into_response();
        if let (Some(n), Some(last)) = (limit, tags.last())
            && tags.len() as i64 == n
        {
            let link = format!(
                "</v2/{}/tags/list?n={n}&last={last}>; rel=\"next\"",
                self.full_name()
            );
            if let Ok(v) = HeaderValue::from_str(&link) {
                res.headers_mut().insert(header::LINK, v);
            }
        }
        Ok(res)
    }
}

fn upload_error(e: BlobError) -> Response {
    match e {
        BlobError::DigestMismatch(_) => {
            oci_error(StatusCode::BAD_REQUEST, "DIGEST_INVALID", e.to_string())
        }
        BlobError::NoUpload => oci_error(
            StatusCode::NOT_FOUND,
            "BLOB_UPLOAD_UNKNOWN",
            "upload not found",
        ),
        BlobError::BadOffset { .. } => oci_error(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "BLOB_UPLOAD_INVALID",
            e.to_string(),
        ),
        BlobError::Body(_) => oci_error(
            StatusCode::BAD_REQUEST,
            "BLOB_UPLOAD_INVALID",
            e.to_string(),
        ),
        BlobError::TooLarge(_) => {
            oci_error(StatusCode::PAYLOAD_TOO_LARGE, "SIZE_INVALID", e.to_string())
        }
        BlobError::Io(e) => internal(e),
    }
}

// ---------------------------------------------------------------------------------------------
// The Images page

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImagesView {
    registry: String,
    images: Vec<crate::store::ImageSummary>,
}

pub async fn list_images(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<ImagesView>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(ImagesView {
        registry: registry_host(&state.config.base_url),
        images: state.store.list_images(project.id).await?,
    }))
}

#[derive(Deserialize)]
pub struct ImageQuery {
    name: String,
}

async fn load_image(state: &AppState, project: &Project, name: &str) -> ApiResult<i64> {
    if !valid_image_name(name) {
        return Err(ApiError::bad_request("invalid image name"));
    }
    state
        .store
        .image_id(project.id, name.to_string())
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "image not found"))
}

pub async fn image_tags(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    Query(q): Query<ImageQuery>,
) -> ApiResult<Json<Vec<TagInfo>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let image = load_image(&state, &project, &q.name).await?;
    Ok(Json(state.store.image_tags(image).await?))
}

pub async fn delete_tag(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, tag)): Path<(String, String)>,
    Query(q): Query<ImageQuery>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::RegistryPush).await?;
    let image = load_image(&state, &project, &q.name).await?;
    state
        .store
        .delete_tag(image, tag)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "tag not found"),
            other => other.into(),
        })?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_image(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    Query(q): Query<ImageQuery>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::RegistryDelete).await?;
    let image = load_image(&state, &project, &q.name).await?;
    state.store.delete_image(image).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Housekeeping

/// Hourly: drops uploads abandoned for a day and deletes blob files no image uses.
pub async fn maintenance(state: AppState) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
    loop {
        tick.tick().await;
        let day_ago = crate::store::now_millis() - 24 * 3600 * 1000;
        match state.store.expire_uploads(day_ago).await {
            Ok(ids) => {
                for id in ids {
                    state.blobs.cancel_upload(&id).await;
                }
            }
            Err(e) => tracing::warn!("expire uploads: {e}"),
        }
        match state.store.referenced_digests().await {
            Ok(keep) => {
                let hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
                let freed = state.blobs.collect_garbage(keep, hour_ago).await;
                if freed > 0 {
                    tracing::info!("registry: freed {freed} bytes of unused blobs");
                }
            }
            Err(e) => tracing::warn!("registry garbage collection: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_paths() {
        assert!(matches!(
            parse("proj/app/manifests/latest"),
            Some(("proj", "app", Target::Manifest("latest")))
        ));
        assert!(matches!(
            parse("proj/team/app/blobs/uploads/"),
            Some(("proj", "team/app", Target::Upload(None)))
        ));
        assert!(matches!(
            parse("proj/app/blobs/uploads/abc"),
            Some(("proj", "app", Target::Upload(Some("abc"))))
        ));
        assert!(matches!(
            parse("proj/app/blobs/sha256:00"),
            Some(("proj", "app", Target::Blob("sha256:00")))
        ));
        assert!(matches!(
            parse("proj/app/tags/list"),
            Some(("proj", "app", Target::Tags))
        ));
        assert!(
            parse("proj/manifests/latest").is_none(),
            "an image name is required"
        );
        assert!(parse("proj/../x/manifests/latest").is_none());
        assert!(parse("proj/app/other").is_none());
        assert_eq!(
            registry_host("https://git.example.com/sub"),
            "git.example.com"
        );
        assert_eq!(registry_host("http://127.0.0.1:3200"), "127.0.0.1:3200");
    }
}

//! Supply chain: project signing keys, bills of materials (generated from lockfiles or
//! uploaded), vulnerability scanning against imported advisories, signed attestations
//! (including SLSA provenance for pipeline artifacts and images) and their verification.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer, Verifier};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::api::{ApiResult, char_len, load_project};
use super::{ApiError, AppState, CurrentUser, JsonBody};
use crate::access::Perm;
use crate::store::{
    Attestation, FindingCounts, NewAttestation, NewFinding, NewSbom, Sbom, SigningKey, StoreError,
    User, now_millis,
};
use crate::supply_chain::{self as sc, Component};

/// The largest bill of materials or advisory batch accepted.
pub const MAX_DOCUMENT_BYTES: usize = 32 * 1024 * 1024;
/// Lockfiles read from one commit.
const MAX_LOCKFILES: usize = 200;

/// A pipeline job authenticated with its registry token, on `/pkg/{project}/supply-chain/...`.
#[derive(Clone, Copy, Debug)]
pub struct PipelineRun {
    pub run_id: i64,
    pub project_id: i64,
}

// -------------------------------------------------------------------------------------------------
// Keys and signing

fn key_context(key_id: &str) -> String {
    format!("signing-key:{key_id}")
}

async fn create_key(state: &AppState, project_id: i64) -> ApiResult<SigningKey> {
    let mut seed = [0u8; 32];
    rand::fill(&mut seed);
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public = sk.verifying_key().to_bytes();
    let key_id = sc::key_id(&public);
    let sealed = state.secrets.seal(&seed, &key_context(&key_id));
    Ok(state
        .store
        .add_signing_key(project_id, key_id, STANDARD.encode(public), sealed)
        .await?)
}

/// The project's active key, created on first use.
async fn signer(
    state: &AppState,
    project_id: i64,
) -> ApiResult<(String, ed25519_dalek::SigningKey)> {
    let key = match state.store.active_signing_key(project_id).await? {
        Some(k) => k,
        None => create_key(state, project_id).await?,
    };
    let seed = state
        .secrets
        .open(&key.private_sealed, &key_context(&key.key_id))
        .map_err(ApiError::internal)?;
    let seed: [u8; 32] = seed
        .try_into()
        .map_err(|_| ApiError::internal(anyhow::anyhow!("signing key has the wrong length")))?;
    Ok((key.key_id, ed25519_dalek::SigningKey::from_bytes(&seed)))
}

/// Signs an in-toto statement about `digest` with the project's key and stores it.
#[allow(clippy::too_many_arguments)]
pub(super) async fn attest(
    state: &AppState,
    project_id: i64,
    subject_name: &str,
    digest: &str,
    predicate_type: &str,
    predicate: Value,
    run_id: Option<i64>,
    sbom_id: Option<i64>,
    user: Option<&User>,
) -> ApiResult<Attestation> {
    let (key_id, sk) = signer(state, project_id).await?;
    let statement = sc::statement(subject_name, digest, predicate_type, predicate);
    let payload = serde_json::to_vec(&statement).map_err(ApiError::internal)?;
    let signature = sk.sign(&sc::pae(sc::IN_TOTO_PAYLOAD, &payload));
    let envelope = sc::envelope(&payload, &key_id, &signature.to_bytes());
    Ok(state
        .store
        .add_attestation(NewAttestation {
            project_id,
            subject_name: subject_name.to_string(),
            subject_digest: digest.to_string(),
            predicate_type: predicate_type.to_string(),
            statement,
            envelope,
            key_id,
            run_id,
            sbom_id,
            created_by: user.map(|u| u.id),
        })
        .await?)
}

/// Checks a DSSE envelope against a project's keys. Returns the id of the key that signed it
/// and the statement, when a signature is valid.
fn verify_envelope(envelope: &Value, keys: &[SigningKey]) -> Option<(String, Value)> {
    if envelope.get("payloadType").and_then(Value::as_str) != Some(sc::IN_TOTO_PAYLOAD) {
        return None;
    }
    let payload = STANDARD
        .decode(envelope.get("payload").and_then(Value::as_str)?)
        .ok()?;
    let message = sc::pae(sc::IN_TOTO_PAYLOAD, &payload);
    for sig in envelope.get("signatures").and_then(Value::as_array)? {
        let Some(key) = keys
            .iter()
            .find(|k| Some(k.key_id.as_str()) == sig.get("keyid").and_then(Value::as_str))
        else {
            continue;
        };
        let Some(public) = STANDARD
            .decode(&key.public_key)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .and_then(|b| ed25519_dalek::VerifyingKey::from_bytes(&b).ok())
        else {
            continue;
        };
        let Some(signature) = sig
            .get("sig")
            .and_then(Value::as_str)
            .and_then(|s| STANDARD.decode(s).ok())
            .and_then(|b| ed25519_dalek::Signature::from_slice(&b).ok())
        else {
            continue;
        };
        if public.verify(&message, &signature).is_ok() {
            let statement = serde_json::from_slice(&payload).ok()?;
            return Some((key.key_id.clone(), statement));
        }
    }
    None
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyView {
    #[serde(flatten)]
    key: SigningKey,
    active: bool,
    pem: String,
}

fn key_view(k: SigningKey) -> KeyView {
    let raw = STANDARD
        .decode(&k.public_key)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .unwrap_or([0; 32]);
    KeyView {
        active: k.retired_at.is_none(),
        pem: sc::ed25519_pem(&raw),
        key: k,
    }
}

pub async fn list_keys(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<KeyView>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let keys = state.store.project_signing_keys(project.id).await?;
    Ok(Json(keys.into_iter().map(key_view).collect()))
}

/// Creates a new signing key; the previous one is kept, retired, so its attestations verify.
pub async fn rotate_key(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<(StatusCode, Json<KeyView>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::ProjectManage).await?;
    let key = create_key(&state, project.id).await?;
    Ok((StatusCode::CREATED, Json(key_view(key))))
}

// -------------------------------------------------------------------------------------------------
// Bills of materials

fn uuid4() -> String {
    let mut b = [0u8; 16];
    rand::fill(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

const SUBJECT_KINDS: &[&str] = &["repo", "package", "image", "artifact"];

fn check_subject(kind: &str, name: &str, version: &str, digest: &str) -> ApiResult<String> {
    if !SUBJECT_KINDS.contains(&kind) {
        return Err(ApiError::bad_request(
            "subjectKind must be repo, package, image or artifact",
        ));
    }
    let n = char_len(name.trim());
    if n == 0 || n > 300 || char_len(version) > 200 {
        return Err(ApiError::bad_request(
            "subjectName needs 1-300 characters and subjectVersion at most 200",
        ));
    }
    if digest.trim().is_empty() {
        return Ok(String::new());
    }
    sc::normalize_digest(digest)
        .ok_or_else(|| ApiError::bad_request("subjectDigest must be sha256:<64 hex characters>"))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SbomCreated {
    sbom: Sbom,
    /// Lockfiles read, for generated SBOMs.
    files: Vec<String>,
    warnings: Vec<String>,
    findings: usize,
}

/// Stores an SBOM, scans it, and signs it when it names a digest.
#[allow(clippy::too_many_arguments)]
async fn save_sbom(
    state: &AppState,
    new: NewSbom,
    user: Option<&User>,
    run_id: Option<i64>,
) -> ApiResult<(Sbom, usize)> {
    let project_id = new.project_id;
    let digest = new.subject_digest.clone();
    let name = new.subject_name.clone();
    let document = new.document.clone();
    let format = new.format.clone();
    let sbom = state.store.add_sbom(new).await?;
    let findings = scan(state, project_id, sbom.id).await?;
    if !digest.is_empty() {
        let predicate_type = if format == "cyclonedx" {
            sc::CYCLONEDX_PREDICATE
        } else {
            "https://spdx.dev/Document"
        };
        attest(
            state,
            project_id,
            &name,
            &digest,
            predicate_type,
            document,
            run_id,
            Some(sbom.id),
            user,
        )
        .await?;
    }
    let (sbom, _) = state.store.sbom(project_id, sbom.id).await?;
    Ok((sbom, findings))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateInput {
    repo: String,
    #[serde(default, rename = "ref")]
    git_ref: Option<String>,
    #[serde(default)]
    subject_digest: String,
}

/// Builds a CycloneDX SBOM from the lockfiles in a repository commit.
pub async fn generate_sbom(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<GenerateInput>,
) -> ApiResult<(StatusCode, Json<SbomCreated>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::RegistryPush).await?;
    let repo = match state
        .store
        .repo_by_slug(project.id, input.repo.clone())
        .await
    {
        Ok(r) => r,
        Err(StoreError::NotFound) => return Err(ApiError::new(StatusCode::NOT_FOUND, "not found")),
        Err(e) => return Err(e.into()),
    };
    let digest = check_subject("repo", &repo.slug, "", &input.subject_digest)?;
    let git_ref = input
        .git_ref
        .filter(|r| !r.trim().is_empty())
        .unwrap_or_else(|| repo.default_branch.clone());
    let sha = state
        .git
        .resolve_commit(repo.id, &git_ref)
        .await
        .map_err(|_| {
            ApiError::bad_request(format!("{git_ref} is not a branch, tag or commit here"))
        })?;
    let paths: Vec<String> = state
        .git
        .list_files(repo.id, &sha)
        .await
        .map_err(ApiError::internal)?
        .into_iter()
        .filter(|p| {
            sc::is_lockfile(p)
                && !p
                    .split('/')
                    .any(|seg| seg == "node_modules" || seg == "vendor")
        })
        .collect();
    let mut warnings = Vec::new();
    if paths.len() > MAX_LOCKFILES {
        warnings.push(format!(
            "only the first {MAX_LOCKFILES} of {} lockfiles were read",
            paths.len()
        ));
    }
    let mut files = Vec::new();
    let mut components: Vec<Component> = Vec::new();
    for path in paths.iter().take(MAX_LOCKFILES) {
        let blob = match state.git.file(repo.id, &sha, path).await {
            Ok(b) => b,
            Err(_) => continue,
        };
        if blob.truncated || blob.binary {
            warnings.push(format!("{path} is too large or not text; skipped"));
            continue;
        }
        let found = sc::parse_lockfile(path, &blob.content);
        if found.is_empty() {
            warnings.push(format!("{path} lists no dependencies this server can read"));
        }
        components.extend(found);
        files.push(path.clone());
    }
    components.sort();
    components.dedup_by(|a, b| a.purl == b.purl);
    if files.is_empty() {
        warnings.push(format!(
            "no lockfiles found; supported: {}",
            sc::LOCKFILES.join(", ")
        ));
    }
    let subject = format!("{}/{}", project.slug, repo.slug);
    let document = sc::cyclonedx(
        &subject,
        &sha,
        &components,
        &sc::rfc3339(now_millis()),
        &uuid4(),
    );
    let user_ref = user.0.as_ref();
    let (sbom, findings) = save_sbom(
        &state,
        NewSbom {
            project_id: project.id,
            subject_kind: "repo".into(),
            subject_name: subject,
            subject_version: sha.clone(),
            subject_digest: digest,
            source: "generated".into(),
            format: "cyclonedx".into(),
            repo_id: Some(repo.id),
            commit_sha: sha,
            document,
            components,
            created_by: user_ref.map(|u| u.id),
        },
        user_ref,
        None,
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(SbomCreated {
            sbom,
            files,
            warnings,
            findings,
        }),
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadInput {
    subject_kind: String,
    subject_name: String,
    #[serde(default)]
    subject_version: String,
    #[serde(default)]
    subject_digest: String,
    document: Value,
}

async fn upload(
    state: &AppState,
    project_id: i64,
    input: UploadInput,
    user: Option<&User>,
    run_id: Option<i64>,
) -> ApiResult<SbomCreated> {
    let digest = check_subject(
        &input.subject_kind,
        &input.subject_name,
        &input.subject_version,
        &input.subject_digest,
    )?;
    let (format, mut components) = sc::read_bom(&input.document).map_err(ApiError::bad_request)?;
    if components.len() > 100_000 {
        return Err(ApiError::bad_request(
            "an SBOM may list at most 100000 components",
        ));
    }
    for c in &mut components {
        c.origin = "uploaded".into();
    }
    let (sbom, findings) = save_sbom(
        state,
        NewSbom {
            project_id,
            subject_kind: input.subject_kind,
            subject_name: input.subject_name.trim().to_string(),
            subject_version: input.subject_version.trim().to_string(),
            subject_digest: digest,
            source: "uploaded".into(),
            format: format.into(),
            repo_id: None,
            commit_sha: String::new(),
            document: input.document,
            components,
            created_by: user.map(|u| u.id),
        },
        user,
        run_id,
    )
    .await?;
    Ok(SbomCreated {
        sbom,
        files: Vec::new(),
        warnings: Vec::new(),
        findings,
    })
}

pub async fn upload_sbom(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<UploadInput>,
) -> ApiResult<(StatusCode, Json<SbomCreated>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::RegistryPush).await?;
    let created = upload(&state, project.id, input, user.0.as_ref(), None).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn list_sboms(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<Sbom>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    Ok(Json(state.store.sboms(project.id).await?))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SbomDetail {
    sbom: Sbom,
    components: Vec<crate::store::SbomComponent>,
    findings: Vec<crate::store::Finding>,
    licenses: BTreeMap<String, usize>,
}

pub async fn get_sbom(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<SbomDetail>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let (sbom, _) = state.store.sbom(project.id, id).await?;
    let components = state.store.sbom_components(id).await?;
    let findings = state.store.findings(project.id, None, Some(id)).await?;
    let mut licenses = BTreeMap::new();
    for c in &components {
        let l = if c.license.is_empty() {
            "unknown".to_string()
        } else {
            c.license.clone()
        };
        *licenses.entry(l).or_insert(0) += 1;
    }
    Ok(Json(SbomDetail {
        sbom,
        components,
        findings,
        licenses,
    }))
}

/// The SBOM document itself, as a download.
pub async fn sbom_document(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Response> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let (sbom, doc) = state.store.sbom(project.id, id).await?;
    let ext = if sbom.format == "spdx" {
        "spdx.json"
    } else {
        "cdx.json"
    };
    Ok((
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"sbom-{id}.{ext}\""),
            ),
        ],
        serde_json::to_string_pretty(&doc).unwrap_or_default(),
    )
        .into_response())
}

pub async fn delete_sbom(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::RegistryPush).await?;
    state.store.delete_sbom(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn rescan_sbom(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<Sbom>> {
    let (project, _) = load_project(&state, &user, &project, Perm::RegistryPush).await?;
    state.store.sbom(project.id, id).await?;
    scan(&state, project.id, id).await?;
    Ok(Json(state.store.sbom(project.id, id).await?.0))
}

#[derive(Deserialize)]
pub struct ComponentQuery {
    #[serde(default)]
    q: String,
}

/// Where a dependency is used across the project's SBOMs.
pub async fn find_components(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    Query(q): Query<ComponentQuery>,
) -> ApiResult<Json<Vec<crate::store::ComponentUse>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let q = q.q.trim();
    if q.is_empty() || char_len(q) > 200 {
        return Err(ApiError::bad_request(
            "search for 1-200 characters of a name or purl",
        ));
    }
    Ok(Json(
        state
            .store
            .find_components(project.id, q.to_string())
            .await?,
    ))
}

// -------------------------------------------------------------------------------------------------
// Vulnerabilities

/// Matches an SBOM's components against the advisories; returns how many findings it has.
pub(super) async fn scan(state: &AppState, project_id: i64, sbom_id: i64) -> ApiResult<usize> {
    let components = state.store.sbom_components(sbom_id).await?;
    let keys: BTreeSet<(String, String)> = components
        .iter()
        .filter(|c| !c.ecosystem.is_empty())
        .map(|c| {
            (
                c.ecosystem.clone(),
                sc::normalize_name(&c.ecosystem, &c.name),
            )
        })
        .collect();
    let matches = state
        .store
        .advisory_matches(keys.into_iter().collect())
        .await?;
    let mut by_key: BTreeMap<(String, String), Vec<&crate::store::AdvisoryMatch>> = BTreeMap::new();
    for (k, m) in &matches {
        by_key.entry(k.clone()).or_default().push(m);
    }
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    for c in &components {
        let key = (
            c.ecosystem.clone(),
            sc::normalize_name(&c.ecosystem, &c.name),
        );
        for m in by_key.get(&key).into_iter().flatten() {
            if m.withdrawn || !sc::affected(&c.version, &m.ranges, &m.versions) {
                continue;
            }
            if seen.insert((
                m.advisory_row,
                c.ecosystem.clone(),
                c.name.clone(),
                c.version.clone(),
            )) {
                found.push(NewFinding {
                    advisory_row: m.advisory_row,
                    ecosystem: c.ecosystem.clone(),
                    component_name: c.name.clone(),
                    component_version: c.version.clone(),
                    severity: m.severity.clone(),
                    fixed_version: match sc::fixed_for(&c.version, &m.ranges) {
                        f if f.is_empty() => m.fixed_version.clone(),
                        f => f,
                    },
                });
            }
        }
    }
    let n = found.len();
    state
        .store
        .replace_findings(project_id, sbom_id, found)
        .await?;
    Ok(n)
}

/// Rescans every SBOM, after the advisories change.
fn rescan_all(state: &AppState) {
    let state = state.clone();
    tokio::spawn(async move {
        let Ok(list) = state.store.all_sbom_ids().await else {
            return;
        };
        for (sbom, project) in list {
            if let Err(e) = scan(&state, project, sbom).await {
                tracing::warn!(sbom, error = %e.message(), "rescanning an SBOM failed");
            }
        }
    });
}

#[derive(Deserialize)]
pub struct FindingQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    sbom: Option<i64>,
}

pub async fn list_findings(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    Query(q): Query<FindingQuery>,
) -> ApiResult<Json<Vec<crate::store::Finding>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let status = q
        .status
        .filter(|s| matches!(s.as_str(), "open" | "ignored"));
    Ok(Json(
        state.store.findings(project.id, status, q.sbom).await?,
    ))
}

#[derive(Deserialize)]
pub struct FindingInput {
    status: String,
    #[serde(default)]
    reason: String,
}

/// Ignores a finding (with a reason) or opens it again.
pub async fn update_finding(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<FindingInput>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::RegistryPush).await?;
    let me = super::api::require_user(&user)?;
    if !matches!(input.status.as_str(), "open" | "ignored") {
        return Err(ApiError::bad_request("status must be open or ignored"));
    }
    let reason = input.reason.trim().to_string();
    if input.status == "ignored" && (reason.is_empty() || char_len(&reason) > 500) {
        return Err(ApiError::bad_request(
            "say why the finding is ignored (1-500 characters)",
        ));
    }
    state
        .store
        .set_finding_status(project.id, id, input.status, reason, me.id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// -------------------------------------------------------------------------------------------------
// Advisories

#[derive(Deserialize)]
pub struct AdvisoryQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    limit: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvisoryList {
    total: i64,
    advisories: Vec<crate::store::AdvisoryView>,
}

/// The advisory database; any signed-in user may read it.
pub async fn list_advisories(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<AdvisoryQuery>,
) -> ApiResult<Json<AdvisoryList>> {
    super::api::require_user(&user)?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let (total, advisories) = state
        .store
        .advisories(q.q.trim().to_string(), limit)
        .await?;
    Ok(Json(AdvisoryList { total, advisories }))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    imported: usize,
    added: usize,
}

async fn import(state: &AppState, doc: &Value) -> ApiResult<ImportResult> {
    let list = sc::parse_osv_batch(doc).map_err(ApiError::bad_request)?;
    if list.is_empty() {
        return Err(ApiError::bad_request("no advisories in the upload"));
    }
    let imported = list.len();
    let added = state.store.upsert_advisories(list).await?;
    rescan_all(state);
    Ok(ImportResult { imported, added })
}

/// Imports OSV records: one, a list, or `{"vulns": [...]}`.
pub async fn import_advisories(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(doc): JsonBody<Value>,
) -> ApiResult<Json<ImportResult>> {
    super::identity::require_org(&state, &user, Perm::OrgSettingsManage).await?;
    Ok(Json(import(&state, &doc).await?))
}

#[derive(Deserialize)]
pub struct SyncInput {
    url: String,
}

/// Downloads OSV records from a URL (an export of a feed) and imports them.
pub async fn sync_advisories(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<SyncInput>,
) -> ApiResult<Json<ImportResult>> {
    super::identity::require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let url = input.url.trim();
    if !(url.starts_with("https://") || url.starts_with("http://")) || char_len(url) > 2000 {
        return Err(ApiError::bad_request("url must be an http(s) URL"));
    }
    let client = crate::connectors::pinned_client(url, state.config.remotes_allow_private)
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let mut res = client
        .get(url)
        .timeout(std::time::Duration::from_secs(120))
        .send()
        .await
        .map_err(|e| ApiError::bad_request(format!("could not fetch the feed: {e}")))?;
    if !res.status().is_success() {
        return Err(ApiError::bad_request(format!(
            "the feed answered {}",
            res.status()
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|e| ApiError::bad_request(format!("reading the feed failed: {e}")))?
    {
        if body.len() + chunk.len() > MAX_DOCUMENT_BYTES {
            return Err(ApiError::bad_request("the feed is larger than 32 MiB"));
        }
        body.extend_from_slice(&chunk);
    }
    let doc: Value = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request(format!("the feed is not JSON: {e}")))?;
    Ok(Json(import(&state, &doc).await?))
}

pub async fn delete_advisory(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    super::identity::require_org(&state, &user, Perm::OrgSettingsManage).await?;
    state.store.delete_advisory(id).await?;
    rescan_all(&state);
    Ok(StatusCode::NO_CONTENT)
}

// -------------------------------------------------------------------------------------------------
// Attestations

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestInput {
    subject_name: String,
    subject_digest: String,
    predicate_type: String,
    #[serde(default)]
    predicate: Value,
}

fn check_attest(input: &AttestInput) -> ApiResult<String> {
    let n = char_len(input.subject_name.trim());
    if n == 0 || n > 300 {
        return Err(ApiError::bad_request("subjectName needs 1-300 characters"));
    }
    let pt = input.predicate_type.trim();
    if !(pt.starts_with("https://") || pt.starts_with("http://")) || char_len(pt) > 300 {
        return Err(ApiError::bad_request("predicateType must be a URI"));
    }
    if !input.predicate.is_object() {
        return Err(ApiError::bad_request("predicate must be a JSON object"));
    }
    sc::normalize_digest(&input.subject_digest)
        .ok_or_else(|| ApiError::bad_request("subjectDigest must be sha256:<64 hex characters>"))
}

pub async fn create_attestation(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<AttestInput>,
) -> ApiResult<(StatusCode, Json<Attestation>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::RegistryPush).await?;
    let digest = check_attest(&input)?;
    let a = attest(
        &state,
        project.id,
        input.subject_name.trim(),
        &digest,
        input.predicate_type.trim(),
        input.predicate,
        None,
        None,
        user.0.as_ref(),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(a)))
}

#[derive(Deserialize)]
pub struct AttestationQuery {
    #[serde(default)]
    digest: Option<String>,
    #[serde(default)]
    run: Option<i64>,
}

pub async fn list_attestations(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    Query(q): Query<AttestationQuery>,
) -> ApiResult<Json<Vec<Attestation>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let digest = match q.digest.filter(|d| !d.trim().is_empty()) {
        Some(d) => Some(
            sc::normalize_digest(&d)
                .ok_or_else(|| ApiError::bad_request("digest must be sha256:<hex>"))?,
        ),
        None => None,
    };
    Ok(Json(
        state.store.attestations(project.id, digest, q.run).await?,
    ))
}

/// The DSSE envelope, as a download.
pub async fn attestation_envelope(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Response> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let a = state.store.attestation(project.id, id).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"attestation-{id}.intoto.json\""),
            ),
        ],
        a.envelope.to_string(),
    )
        .into_response())
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct VerifyPolicy {
    /// Require SLSA provenance signed by this project.
    require_provenance: Option<bool>,
    /// Require a signed bill of materials.
    require_sbom: bool,
    /// The lowest severity of an open finding that fails verification: critical, high,
    /// medium, low, or none to ignore findings.
    fail_on: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyInput {
    digest: String,
    #[serde(default)]
    policy: VerifyPolicy,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedAttestation {
    id: i64,
    predicate_type: String,
    subject_name: String,
    key_id: String,
    signature_valid: bool,
    builder: Option<String>,
    run_id: Option<i64>,
    created_at: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResult {
    digest: String,
    verified: bool,
    attestations: Vec<VerifiedAttestation>,
    provenance: bool,
    sbom: bool,
    sboms: i64,
    vulnerabilities: FindingCounts,
    reasons: Vec<String>,
}

pub(super) async fn verify_digest(
    state: &AppState,
    project_id: i64,
    digest: &str,
    policy: &VerifyPolicy,
) -> ApiResult<VerifyResult> {
    let keys = state.store.project_signing_keys(project_id).await?;
    let list = state
        .store
        .attestations(project_id, Some(digest.to_string()), None)
        .await?;
    let hex = digest.trim_start_matches("sha256:");
    let mut out = Vec::new();
    let (mut provenance, mut sbom) = (false, false);
    for a in list {
        let checked = verify_envelope(&a.envelope, &keys);
        // The signed statement itself must be about this digest.
        let valid = checked.as_ref().is_some_and(|(_, st)| {
            st.get("subject")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .any(|s| {
                    s.get("digest")
                        .and_then(|d| d.get("sha256"))
                        .and_then(Value::as_str)
                        == Some(hex)
                })
                && st.get("predicateType").and_then(Value::as_str)
                    == Some(a.predicate_type.as_str())
        });
        let builder = checked.as_ref().and_then(|(_, st)| {
            st.pointer("/predicate/runDetails/builder/id")
                .and_then(Value::as_str)
                .map(str::to_string)
        });
        if valid && a.predicate_type == sc::SLSA_PROVENANCE {
            provenance = true;
        }
        if valid
            && (a.predicate_type == sc::CYCLONEDX_PREDICATE
                || a.predicate_type == "https://spdx.dev/Document")
        {
            sbom = true;
        }
        out.push(VerifiedAttestation {
            id: a.id,
            predicate_type: a.predicate_type,
            subject_name: a.subject_name,
            key_id: a.key_id,
            signature_valid: valid,
            builder,
            run_id: a.run_id,
            created_at: a.created_at,
        });
    }
    let (sboms, vulnerabilities) = state
        .store
        .findings_for_digest(project_id, digest.to_string())
        .await?;
    let mut reasons = Vec::new();
    if out.is_empty() {
        reasons.push("nothing signed by this project is about this digest".to_string());
    } else if !out.iter().any(|a| a.signature_valid) {
        reasons.push("no attestation has a valid signature".to_string());
    }
    if policy.require_provenance.unwrap_or(true) && !provenance {
        reasons.push("no signed SLSA provenance".to_string());
    }
    if policy.require_sbom && !sbom {
        reasons.push("no signed bill of materials".to_string());
    }
    let fail_on = policy.fail_on.as_deref().unwrap_or("critical");
    let threshold = sc::severity_rank(fail_on);
    if fail_on != "none" && threshold > 0 {
        let failing: i64 = [
            ("critical", vulnerabilities.critical),
            ("high", vulnerabilities.high),
            ("medium", vulnerabilities.medium),
            ("low", vulnerabilities.low),
        ]
        .iter()
        .filter(|(s, _)| sc::severity_rank(s) >= threshold)
        .map(|(_, n)| n)
        .sum();
        if failing > 0 {
            reasons.push(format!(
                "{failing} open vulnerabilities of {fail_on} severity or worse"
            ));
        }
    }
    Ok(VerifyResult {
        digest: digest.to_string(),
        verified: reasons.is_empty(),
        attestations: out,
        provenance,
        sbom,
        sboms,
        vulnerabilities,
        reasons,
    })
}

/// Checks what is signed about a digest against a policy.
pub async fn verify(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<VerifyInput>,
) -> ApiResult<Json<VerifyResult>> {
    let (project, _) = load_project(&state, &user, &project, Perm::Read).await?;
    let digest = sc::normalize_digest(&input.digest)
        .ok_or_else(|| ApiError::bad_request("digest must be sha256:<64 hex characters>"))?;
    if let Some(f) = &input.policy.fail_on
        && !matches!(f.as_str(), "critical" | "high" | "medium" | "low" | "none")
    {
        return Err(ApiError::bad_request(
            "failOn must be critical, high, medium, low or none",
        ));
    }
    Ok(Json(
        verify_digest(&state, project.id, &digest, &input.policy).await?,
    ))
}

// -------------------------------------------------------------------------------------------------
// Provenance

/// The SLSA v1 provenance of something a pipeline run built.
async fn run_predicate(
    state: &AppState,
    run_id: i64,
    job: Option<&str>,
) -> ApiResult<(i64, Value)> {
    let run = state.store.run_by_id(run_id).await?;
    let repo = state.store.repo(run.repo_id).await?;
    let project = state.store.project_by_id(repo.project_id).await?;
    let base = state.config.base_url.trim_end_matches('/');
    let ms = |t: Option<i64>| t.map(sc::rfc3339);
    let mut run_details = json!({
        "builder": { "id": format!("{base}/runners/{}", run.runner.clone().unwrap_or_else(|| "bytewharf".into())) },
        "metadata": {
            "invocationId": format!("{base}/{}/{}/pipelines/{}", project.slug, repo.slug, run.number),
            "startedOn": ms(run.started_at.or(Some(run.created_at))),
        },
    });
    if let Some(f) = ms(run.finished_at) {
        run_details["metadata"]["finishedOn"] = json!(f);
    }
    if let Some(j) = job {
        run_details["byproducts"] = json!([{ "name": format!("job:{j}") }]);
    }
    let predicate = json!({
        "buildDefinition": {
            "buildType": format!("{base}/pipeline/v1"),
            "externalParameters": {
                "repository": format!("{base}/{}/{}", project.slug, repo.slug),
                "ref": format!("refs/heads/{}", run.branch),
                "event": run.event,
                "pipeline": ".bytewharf/pipeline.yaml",
            },
            "internalParameters": { "runNumber": run.number, "triggeredBy": run.triggered_by },
            "resolvedDependencies": [{
                "uri": format!("git+{base}/git/{}/{}.git@refs/heads/{}", project.slug, repo.slug, run.branch),
                "digest": { "gitCommit": run.commit_sha },
            }],
        },
        "runDetails": run_details,
    });
    Ok((project.id, predicate))
}

/// Signs provenance for every artifact a successful run kept.
pub(super) async fn record_run_provenance(state: &AppState, run_id: i64) -> ApiResult<usize> {
    let artifacts = state.store.run_artifacts(run_id).await?;
    let mut signed = 0;
    for f in artifacts {
        let Some(digest) = sc::normalize_digest(&f.sha256) else {
            continue;
        };
        if state
            .store
            .has_run_attestation(run_id, digest.clone(), sc::SLSA_PROVENANCE.into())
            .await?
        {
            continue;
        }
        let (project_id, predicate) = run_predicate(state, run_id, f.job.as_deref()).await?;
        attest(
            state,
            project_id,
            &f.path,
            &digest,
            sc::SLSA_PROVENANCE,
            predicate,
            Some(run_id),
            None,
            None,
        )
        .await?;
        signed += 1;
    }
    Ok(signed)
}

/// Signs provenance for an image a pipeline job pushed.
pub(super) fn record_image_provenance(
    state: &AppState,
    run_id: i64,
    subject: String,
    digest: String,
) {
    let state = state.clone();
    tokio::spawn(async move {
        let result = async {
            if state
                .store
                .has_run_attestation(run_id, digest.clone(), sc::SLSA_PROVENANCE.into())
                .await?
            {
                return Ok(());
            }
            let (project_id, predicate) = run_predicate(&state, run_id, None).await?;
            attest(
                &state,
                project_id,
                &subject,
                &digest,
                sc::SLSA_PROVENANCE,
                predicate,
                Some(run_id),
                None,
                None,
            )
            .await
            .map(|_| ())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!(run_id, error = %e.message(), "signing image provenance failed");
        }
    });
}

// -------------------------------------------------------------------------------------------------
// Uploads from pipelines: /pkg/{project}/supply-chain/...

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SbomQuery {
    #[serde(default = "default_kind")]
    kind: String,
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    digest: String,
}

fn default_kind() -> String {
    "artifact".into()
}

/// `PUT sbom?kind&name&version&digest` with the document as the body, and `POST
/// attestations` with a JSON statement request. Pipeline jobs authenticate with their
/// registry password; people with a token that may push.
#[allow(clippy::too_many_arguments)]
pub async fn pkg_route(
    state: &AppState,
    user: Option<User>,
    pipeline: Option<PipelineRun>,
    project_slug: &str,
    tail: &str,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response {
    let result = async {
        let project = match state
            .store
            .project_by_slug(project_slug.to_ascii_lowercase())
            .await
        {
            Ok(p) => p,
            Err(StoreError::NotFound) => {
                return Err(ApiError::new(StatusCode::NOT_FOUND, "not found"));
            }
            Err(e) => return Err(e.into()),
        };
        let run_id = match (pipeline, &user) {
            (Some(p), _) if p.project_id == project.id => Some(p.run_id),
            (Some(_), _) => return Err(ApiError::new(StatusCode::NOT_FOUND, "not found")),
            (None, Some(u)) => {
                let access = state
                    .auth
                    .access(Some(u), &project, None)
                    .await
                    .map_err(ApiError::internal)?;
                if !access.has(Perm::Read) {
                    return Err(ApiError::new(StatusCode::NOT_FOUND, "not found"));
                }
                if !access.has(Perm::RegistryPush) {
                    return Err(ApiError::new(
                        StatusCode::FORBIDDEN,
                        "registry.push permission required",
                    ));
                }
                None
            }
            (None, None) => {
                return Err(ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "authentication required",
                ));
            }
        };
        let _ = headers;
        let doc: Value = serde_json::from_slice(body)
            .map_err(|e| ApiError::bad_request(format!("the body is not JSON: {e}")))?;
        match (tail, method) {
            ("sbom", &Method::PUT) | ("sbom", &Method::POST) => {
                let q = axum::extract::Query::<SbomQuery>::try_from_uri(uri)
                    .map_err(|_| {
                        ApiError::bad_request("give kind, name, version and digest in the query")
                    })?
                    .0;
                let created = upload(
                    state,
                    project.id,
                    UploadInput {
                        subject_kind: q.kind,
                        subject_name: q.name,
                        subject_version: q.version,
                        subject_digest: q.digest,
                        document: doc,
                    },
                    user.as_ref(),
                    run_id,
                )
                .await?;
                Ok((StatusCode::CREATED, Json(json!(created))).into_response())
            }
            ("attestations", &Method::POST) => {
                let input: AttestInput = serde_json::from_value(doc).map_err(|e| {
                    ApiError::bad_request(format!("invalid attestation request: {e}"))
                })?;
                let digest = check_attest(&input)?;
                let a = attest(
                    state,
                    project.id,
                    input.subject_name.trim(),
                    &digest,
                    input.predicate_type.trim(),
                    input.predicate,
                    run_id,
                    None,
                    user.as_ref(),
                )
                .await?;
                Ok((StatusCode::CREATED, Json(json!(a))).into_response())
            }
            ("verify", &Method::POST) => {
                let input: VerifyInput = serde_json::from_value(doc).map_err(|e| {
                    ApiError::bad_request(format!("invalid verification request: {e}"))
                })?;
                let digest = sc::normalize_digest(&input.digest).ok_or_else(|| {
                    ApiError::bad_request("digest must be sha256:<64 hex characters>")
                })?;
                let r = verify_digest(state, project.id, &digest, &input.policy).await?;
                let status = if r.verified {
                    StatusCode::OK
                } else {
                    StatusCode::CONFLICT
                };
                Ok((status, Json(json!(r))).into_response())
            }
            _ => Err(ApiError::new(StatusCode::NOT_FOUND, "not found")),
        }
    }
    .await;
    result.unwrap_or_else(IntoResponse::into_response)
}

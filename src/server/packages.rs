//! HTTP handlers for Phase 19 Registry Formats:
//! - Management JSON APIs for multi-format packages, Helm lint/package/publish, and external
//!   container registry integrations (org & project scoped, SSRF-safe health checks).
//! - Native protocol endpoints mounted under `/pkg/{project}/...` for:
//!   Helm (`index.yaml`, `charts/`, `api/charts`), npm, PyPI (PEP 503 + twine upload),
//!   Maven (`maven-metadata.xml`, `.pom`/`.jar`/checksums), NuGet v3, Go modules (`GOPROXY`),
//!   and Generic binary artifacts.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::api::{ApiResult, char_len, load_project};
use super::identity::require_org;
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_slug};
use crate::access::Perm;
use crate::auth::hash_token;
use crate::connectors::pinned_client;
use crate::packages::{HelmLintResult, lint_helm_chart, normalize_pypi, package_helm_chart};
use crate::store::{
    ContainerRegistryIntegration, Package, PackageFile, PackageVersion, Project, StoreError, User,
    now_millis,
};

const MAX_PACKAGE_BYTES: usize = 128 * 1024 * 1024;
/// The largest request body: a package base64-encoded in a JSON publish request, with room.
pub(super) const MAX_REQUEST_BYTES: usize = MAX_PACKAGE_BYTES / 3 * 4 + 1024 * 1024;

// -------------------------------------------------------------------------------------------------
// Storage, checksums, and multipart / archive helpers

pub(super) fn pkg_file_path(state: &AppState, file_id: i64) -> PathBuf {
    state
        .config
        .packages_dir()
        .join("files")
        .join(file_id.to_string())
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn sha1_hex(data: &[u8]) -> String {
    hex::encode(Sha1::digest(data))
}

pub(super) fn safe_filename(name: &str) -> Option<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
    {
        return None;
    }
    Some(trimmed.to_string())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn save_package_file(
    state: &AppState,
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
    bytes: &[u8],
) -> ApiResult<(Package, PackageVersion, PackageFile)> {
    if bytes.len() > MAX_PACKAGE_BYTES {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "package file exceeds 128 MiB limit",
        ));
    }
    super::operations::check_storage_quota(state, project_id, bytes.len() as i64).await?;
    let sha256 = sha256_hex(bytes);
    let sha1 = sha1_hex(bytes);
    let (pkg, ver, file) = state
        .store
        .upsert_package_version_file(
            project_id,
            format,
            name,
            normalized_name,
            description,
            pkg_meta,
            version,
            ver_meta,
            readme,
            published_by,
            filename,
            bytes.len() as i64,
            sha256,
            sha1,
        )
        .await?;

    let path = pkg_file_path(state, file.id);
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(ApiError::internal)?;
    }
    tokio::fs::write(&path, bytes)
        .await
        .map_err(ApiError::internal)?;
    Ok((pkg, ver, file))
}

pub(super) async fn delete_version_files_from_disk(state: &AppState, version_id: i64) {
    if let Ok(files) = state.store.list_package_files(version_id).await {
        for f in files {
            let _ = tokio::fs::remove_file(pkg_file_path(state, f.id)).await;
        }
    }
}

pub(super) fn serve_file_bytes(
    bytes: Vec<u8>,
    filename: &str,
    extra_sha256: Option<&str>,
) -> Response {
    let mime = mime_guess::from_path(filename)
        .first_raw()
        .unwrap_or("application/octet-stream");
    let mut res = (StatusCode::OK, Body::from(bytes)).into_response();
    if let Ok(v) = HeaderValue::from_str(mime) {
        res.headers_mut().insert(header::CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        res.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
    if let Some(sha) = extra_sha256
        && let Ok(v) = HeaderValue::from_str(sha)
    {
        res.headers_mut().insert("x-checksum-sha256", v);
    }
    res
}

struct MultipartPart {
    name: String,
    filename: Option<String>,
    data: Vec<u8>,
}

fn parse_multipart(content_type: &str, body: &[u8]) -> Option<Vec<MultipartPart>> {
    let boundary = content_type
        .split(';')
        .map(str::trim)
        .find_map(|p| p.strip_prefix("boundary="))?
        .trim_matches('"')
        .to_string();
    if boundary.is_empty() {
        return None;
    }
    let delim = format!("--{boundary}").into_bytes();
    let mut parts = Vec::new();
    let mut pos = find_subslice(body, &delim, 0)?;

    loop {
        pos += delim.len();
        if body.get(pos..pos + 2) == Some(b"--") {
            break;
        }
        if body.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        } else if body.get(pos..pos + 1) == Some(b"\n") {
            pos += 1;
        }
        let next = find_subslice(body, &delim, pos).unwrap_or(body.len());
        let raw_part = &body[pos..next];
        let (hdr_bytes, mut payload) = if let Some(h) = find_subslice(raw_part, b"\r\n\r\n", 0) {
            (&raw_part[..h], &raw_part[h + 4..])
        } else if let Some(h) = find_subslice(raw_part, b"\n\n", 0) {
            (&raw_part[..h], &raw_part[h + 2..])
        } else {
            pos = next;
            if next >= body.len() {
                break;
            }
            continue;
        };
        if let Some(s) = payload.strip_suffix(b"\r\n") {
            payload = s;
        } else if let Some(s) = payload.strip_suffix(b"\n") {
            payload = s;
        }
        let hdr_str = String::from_utf8_lossy(hdr_bytes);
        let mut field_name = String::new();
        let mut filename = None;
        for line in hdr_str.lines() {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("content-disposition:") {
                for seg in line.split(';').map(str::trim) {
                    if let Some(v) = seg.strip_prefix("name=") {
                        field_name = v.trim_matches('"').to_string();
                    } else if let Some(v) = seg.strip_prefix("filename=") {
                        filename = Some(v.trim_matches('"').to_string());
                    }
                }
            }
        }
        parts.push(MultipartPart {
            name: field_name,
            filename,
            data: payload.to_vec(),
        });
        pos = next;
        if pos >= body.len() {
            break;
        }
    }
    Some(parts)
}

fn find_subslice(haystack: &[u8], needle: &[u8], start: usize) -> Option<usize> {
    if needle.is_empty() || start + needle.len() > haystack.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|i| start + i)
}

/// Reads all stored (compression method = 0) entries from a ZIP archive matching a predicate.
fn read_stored_zip_entries(zip: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 30 <= zip.len() {
        if zip[i..i + 4] != 0x0403_4b50u32.to_le_bytes() {
            break;
        }
        let method = u16::from_le_bytes([zip[i + 8], zip[i + 9]]);
        let comp_size =
            u32::from_le_bytes([zip[i + 18], zip[i + 19], zip[i + 20], zip[i + 21]]) as usize;
        let name_len = u16::from_le_bytes([zip[i + 26], zip[i + 27]]) as usize;
        let extra_len = u16::from_le_bytes([zip[i + 28], zip[i + 29]]) as usize;
        let data_start = i + 30 + name_len + extra_len;
        let data_end = data_start.saturating_add(comp_size);
        if data_end > zip.len() {
            break;
        }
        let name = String::from_utf8_lossy(&zip[i + 30..i + 30 + name_len]).to_string();
        if method == 0 {
            out.push((name, zip[data_start..data_end].to_vec()));
        }
        i = data_end;
    }
    out
}

/// Extracts uncompressed tar payload from a stored-DEFLATE (BTYPE=00) GZIP archive built by
/// `pack_tgz`, if applicable. Returns tar entries `(path, bytes)`.
fn read_stored_tgz_entries(tgz: &[u8]) -> Vec<(String, Vec<u8>)> {
    if tgz.len() < 18 || tgz[0] != 0x1f || tgz[1] != 0x8b || tgz[2] != 0x08 {
        return Vec::new();
    }
    let flg = tgz[3];
    let mut pos = 10usize;
    if flg & 0x04 != 0 && pos + 2 <= tgz.len() {
        let xlen = u16::from_le_bytes([tgz[pos], tgz[pos + 1]]) as usize;
        pos = pos.saturating_add(2 + xlen);
    }
    for flag in [0x08u8, 0x10u8] {
        if flg & flag != 0 {
            while pos < tgz.len() && tgz[pos] != 0 {
                pos += 1;
            }
            pos += 1;
        }
    }
    if flg & 0x02 != 0 {
        pos = pos.saturating_add(2);
    }
    let mut tar = Vec::new();
    while pos + 5 <= tgz.len() {
        let bfinal = tgz[pos] & 1;
        let btype = (tgz[pos] >> 1) & 3;
        pos += 1;
        if btype != 0 {
            return Vec::new();
        }
        let len = u16::from_le_bytes([tgz[pos], tgz[pos + 1]]) as usize;
        pos += 4;
        if pos + len > tgz.len() {
            return Vec::new();
        }
        tar.extend_from_slice(&tgz[pos..pos + len]);
        pos += len;
        if bfinal == 1 {
            break;
        }
    }
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 512 <= tar.len() {
        let hdr = &tar[off..off + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name = String::from_utf8_lossy(&hdr[..100])
            .trim_end_matches('\0')
            .to_string();
        let size_cow = String::from_utf8_lossy(&hdr[124..136]);
        let size_s = size_cow.trim_matches(|c: char| c == '\0' || c == ' ');
        let size = usize::from_str_radix(size_s, 8).unwrap_or(0);
        let data_start = off + 512;
        let data_end = data_start + size;
        if data_end > tar.len() {
            break;
        }
        out.push((name, tar[data_start..data_end].to_vec()));
        let blocks = size.div_ceil(512) * 512;
        off = data_start + blocks;
    }
    out
}

fn parse_nuspec_xml(xml: &[u8]) -> (Option<String>, Option<String>, String) {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut current = String::new();
    let mut id = None;
    let mut version = None;
    let mut description = String::new();
    let mut buf = Vec::new();
    while let Ok(ev) = reader.read_event_into(&mut buf) {
        match ev {
            Event::Start(e) => {
                current = e.local_name().as_ref().to_string();
            }
            Event::Text(e) => {
                let text = e.as_ref().trim().to_string();
                match current.as_str() {
                    "id" if id.is_none() && !text.is_empty() => id = Some(text),
                    "version" if version.is_none() && !text.is_empty() => version = Some(text),
                    "description" if description.is_empty() => description = text,
                    _ => {}
                }
            }
            Event::End(_) => current.clear(),
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    (id, version, description)
}

fn split_name_version_tgz(filename: &str) -> Option<(String, String)> {
    let stem = filename.strip_suffix(".tgz")?;
    let idx = stem.rfind('-')?;
    let (name, ver) = (&stem[..idx], &stem[idx + 1..]);
    if name.is_empty() || ver.is_empty() {
        return None;
    }
    Some((name.to_string(), ver.to_string()))
}

fn split_query(uri: &Uri) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(q) = uri.query() {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                map.insert(percent_decode(k), percent_decode(v));
            }
        }
    }
    map
}

fn percent_decode(s: &str) -> String {
    let bytes = s.replace('+', " ").into_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn semver_matches(constraint: &str, version: &str) -> bool {
    let c = constraint.trim();
    if c.is_empty() || c == "*" {
        return true;
    }
    if let Some(exact) = c.strip_prefix('=') {
        return exact.trim() == version.trim();
    }
    if let Some(caret) = c.strip_prefix('^') {
        let maj_c = caret
            .trim()
            .trim_start_matches('v')
            .split('.')
            .next()
            .unwrap_or("");
        let maj_v = version
            .trim()
            .trim_start_matches('v')
            .split('.')
            .next()
            .unwrap_or("");
        return !maj_c.is_empty() && maj_c == maj_v;
    }
    if let Some(tilde) = c.strip_prefix('~') {
        let p_c: Vec<&str> = tilde
            .trim()
            .trim_start_matches('v')
            .split('.')
            .take(2)
            .collect();
        let p_v: Vec<&str> = version
            .trim()
            .trim_start_matches('v')
            .split('.')
            .take(2)
            .collect();
        return p_c.len() == 2 && p_c == p_v;
    }
    c == version.trim()
}

// -------------------------------------------------------------------------------------------------
// Management API handlers (/api/v1/projects/{project}/packages & helm & container-registries)

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageListQuery {
    #[serde(default)]
    pub format: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageSummary {
    #[serde(flatten)]
    pub package: Package,
    pub versions_count: usize,
    pub latest_version: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageVersionDetail {
    #[serde(flatten)]
    pub version: PackageVersion,
    pub files: Vec<PackageFile>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageDetail {
    #[serde(flatten)]
    pub package: Package,
    pub versions: Vec<PackageVersionDetail>,
}

pub async fn list_packages(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    Query(q): Query<PackageListQuery>,
) -> ApiResult<Json<Vec<PackageSummary>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let pkgs = state.store.list_packages(project.id, q.format).await?;
    let mut out = Vec::with_capacity(pkgs.len());
    for p in pkgs {
        let vers = state.store.list_package_versions(p.id).await?;
        let latest = vers.first().map(|v| v.version.clone());
        out.push(PackageSummary {
            package: p,
            versions_count: vers.len(),
            latest_version: latest,
        });
    }
    Ok(Json(out))
}

pub async fn get_package(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<PackageDetail>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let pkg = state.store.get_package(project.id, id).await?;
    let vers = state.store.list_package_versions(pkg.id).await?;
    let mut detail_vers = Vec::with_capacity(vers.len());
    for v in vers {
        let files = state.store.list_package_files(v.id).await?;
        detail_vers.push(PackageVersionDetail { version: v, files });
    }
    Ok(Json(PackageDetail {
        package: pkg,
        versions: detail_vers,
    }))
}

pub async fn delete_package(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let pkg = state.store.get_package(project.id, id).await?;
    let vers = state.store.list_package_versions(pkg.id).await?;
    for v in &vers {
        delete_version_files_from_disk(&state, v.id).await;
    }
    state.store.delete_package(project.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_package_version(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id, version)): Path<(String, i64, String)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let pkg = state.store.get_package(project.id, id).await?;
    let vers = state.store.list_package_versions(pkg.id).await?;
    if let Some(v) = vers.iter().find(|v| v.version == version) {
        delete_version_files_from_disk(&state, v.id).await;
    }
    state
        .store
        .delete_package_version(project.id, id, &version)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn download_package_file(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id, ver_id, filename)): Path<(String, i64, i64, String)>,
) -> ApiResult<Response> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let _pkg = state.store.get_package(project.id, id).await?;
    let file = state
        .store
        .get_package_file_in_project(project.id, ver_id, &filename)
        .await?;
    let bytes = tokio::fs::read(pkg_file_path(&state, file.id))
        .await
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "package file missing on disk"))?;
    Ok(serve_file_bytes(bytes, &file.filename, Some(&file.sha256)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HelmTemplateInput {
    pub path: String,
    pub content: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HelmLintInput {
    pub chart_yaml: String,
    #[serde(default)]
    pub values_yaml: String,
    #[serde(default)]
    pub templates: Vec<HelmTemplateInput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HelmPackageInput {
    pub chart_yaml: String,
    #[serde(default)]
    pub values_yaml: String,
    #[serde(default)]
    pub templates: Vec<HelmTemplateInput>,
    #[serde(default = "default_true")]
    pub publish: bool,
    #[serde(default = "default_true")]
    pub check_dependencies: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HelmResolvedDep {
    pub name: String,
    pub constraint: String,
    pub resolved_version: Option<String>,
    pub repository: String,
    pub satisfied: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HelmPackageResult {
    pub lint: HelmLintResult,
    pub filename: String,
    pub sha256: String,
    pub size_bytes: usize,
    pub published: bool,
    pub resolved_dependencies: Vec<HelmResolvedDep>,
    pub archive_base64: String,
}

pub async fn helm_lint(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<HelmLintInput>,
) -> ApiResult<Json<HelmLintResult>> {
    let (_project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let templates: Vec<(String, String)> = input
        .templates
        .into_iter()
        .map(|t| (t.path, t.content))
        .collect();
    Ok(Json(lint_helm_chart(
        &input.chart_yaml,
        &input.values_yaml,
        &templates,
    )))
}

pub async fn helm_package(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<HelmPackageInput>,
) -> ApiResult<(StatusCode, Json<HelmPackageResult>)> {
    let need = if input.publish {
        Perm::RegistryPush
    } else {
        Perm::Read
    };
    let (project, _) = load_project(&state, &user, &project_slug, need).await?;
    let templates: Vec<(String, String)> = input
        .templates
        .into_iter()
        .map(|t| (t.path, t.content))
        .collect();
    let lint = lint_helm_chart(&input.chart_yaml, &input.values_yaml, &templates);
    if !lint.valid {
        return Err(ApiError::bad_request(format!(
            "Helm chart validation failed: {}",
            lint.errors.join("; ")
        )));
    }

    let mut resolved_deps = Vec::new();
    for dep in &lint.dependencies {
        let local_repo = dep.repository.is_empty()
            || dep.repository == "local"
            || dep.repository.starts_with("bytewharf")
            || dep.repository.contains("/helm");
        let matched = match state
            .store
            .find_package_by_name(project.id, "helm", &dep.name.to_ascii_lowercase())
            .await
        {
            Ok(p) => {
                let vers = state.store.list_package_versions(p.id).await?;
                vers.into_iter()
                    .find(|v| semver_matches(&dep.version, &v.version))
                    .map(|v| v.version)
            }
            Err(StoreError::NotFound) => None,
            Err(e) => return Err(e.into()),
        };
        if input.check_dependencies && local_repo && matched.is_none() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!(
                    "missing Helm chart dependency {} ({}) in project Helm repository",
                    dep.name, dep.version
                ),
            ));
        }
        resolved_deps.push(HelmResolvedDep {
            name: dep.name.clone(),
            constraint: dep.version.clone(),
            resolved_version: matched.clone(),
            repository: dep.repository.clone(),
            satisfied: matched.is_some() || !local_repo,
        });
    }

    let archive = package_helm_chart(
        &lint.chart_name,
        &input.chart_yaml,
        &input.values_yaml,
        &templates,
    );
    let filename = format!("{}-{}.tgz", lint.chart_name, lint.version);
    let sha = sha256_hex(&archive);
    let size = archive.len();
    if input.publish {
        let uid = user.0.as_ref().map(|u| u.id);
        let ver_meta = json!({
            "chartYaml": input.chart_yaml,
            "valuesYaml": input.values_yaml,
            "dependencies": lint.dependencies,
            "resolvedDependencies": resolved_deps,
            "warnings": lint.warnings,
        });
        save_package_file(
            &state,
            project.id,
            "helm",
            &lint.chart_name,
            &lint.chart_name.to_ascii_lowercase(),
            &lint.description,
            json!({ "kind": "helm-chart" }),
            &lint.version,
            ver_meta,
            &input.values_yaml,
            uid,
            &filename,
            &archive,
        )
        .await?;
    }

    Ok((
        if input.publish {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(HelmPackageResult {
            lint,
            filename,
            sha256: sha,
            size_bytes: size,
            published: input.publish,
            resolved_dependencies: resolved_deps,
            archive_base64: STANDARD.encode(&archive),
        }),
    ))
}

// -------------------------------------------------------------------------------------------------
// External Container Registry Integrations

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerRegistryCreds {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContainerRegistryInput {
    #[serde(default)]
    pub slug: Option<String>,
    pub name: String,
    pub provider: String,
    pub url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

fn reg_ctx(id: i64) -> String {
    format!("container-registry:{id}")
}

fn valid_provider(p: &str) -> bool {
    matches!(p, "dockerhub" | "ghcr" | "ecr" | "acr" | "gar" | "custom")
}

fn validate_registry_input(input: &ContainerRegistryInput) -> ApiResult<(String, String)> {
    if input.name.trim().is_empty() || char_len(&input.name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    if !valid_provider(&input.provider) {
        return Err(ApiError::bad_request(
            "provider must be dockerhub, ghcr, ecr, acr, gar, or custom",
        ));
    }
    let url = input.url.trim().trim_end_matches('/').to_string();
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(ApiError::bad_request(
            "url must start with http:// or https://",
        ));
    }
    let slug = input
        .slug
        .clone()
        .unwrap_or_else(|| input.name.trim().to_ascii_lowercase().replace(' ', "-"));
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request("invalid container registry slug"));
    }
    Ok((slug, url))
}

async fn create_registry_inner(
    state: &AppState,
    project_id: Option<i64>,
    input: ContainerRegistryInput,
) -> ApiResult<ContainerRegistryIntegration> {
    let (slug, url) = validate_registry_input(&input)?;
    let reg = state
        .store
        .create_container_registry(
            project_id,
            slug,
            input.name.trim().to_string(),
            input.provider,
            url,
            input.username.trim().to_string(),
        )
        .await?;
    if !input.password.is_empty() || !input.username.is_empty() {
        let creds = serde_json::to_vec(&ContainerRegistryCreds {
            username: input.username.trim().to_string(),
            password: input.password,
        })
        .map_err(ApiError::internal)?;
        let cipher = state.secrets.seal(&creds, &reg_ctx(reg.id));
        state
            .store
            .set_container_registry_credentials(reg.id, cipher)
            .await?;
        return Ok(state.store.get_container_registry(reg.id).await?);
    }
    Ok(reg)
}

async fn test_registry_inner(
    state: &AppState,
    reg: &ContainerRegistryIntegration,
) -> ApiResult<ContainerRegistryIntegration> {
    let probe_url = format!("{}/v2/", reg.url.trim_end_matches('/'));
    let client = match pinned_client(&probe_url, state.config.remotes_allow_private).await {
        Ok(c) => c,
        Err(e) => {
            return Ok(state
                .store
                .record_container_registry_health(reg.id, "unreachable", e.to_string())
                .await?);
        }
    };

    let mut req = client.get(&probe_url);
    let cipher = state.store.container_registry_credentials(reg.id).await?;
    if !cipher.is_empty()
        && let Ok(raw) = state.secrets.open(&cipher, &reg_ctx(reg.id))
        && let Ok(creds) = serde_json::from_slice::<ContainerRegistryCreds>(&raw)
        && !creds.password.is_empty()
    {
        req = req.basic_auth(creds.username, Some(creds.password));
    }

    let (status, msg) = match req.send().await {
        Ok(resp) => {
            let code = resp.status();
            if code.is_success() {
                ("healthy", format!("connected (HTTP {})", code.as_u16()))
            } else if code == reqwest::StatusCode::UNAUTHORIZED {
                let challenge = resp
                    .headers()
                    .get(reqwest::header::WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("Bearer/Basic");
                (
                    "healthy",
                    format!("OCI endpoint reachable (auth challenge: {challenge})"),
                )
            } else {
                (
                    "unreachable",
                    format!("registry returned HTTP {}", code.as_u16()),
                )
            }
        }
        Err(e) => ("unreachable", format!("connection failed: {e}")),
    };
    Ok(state
        .store
        .record_container_registry_health(reg.id, status, msg)
        .await?)
}

pub async fn admin_list_container_registries(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<ContainerRegistryIntegration>>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    Ok(Json(
        state.store.list_container_registries(None, true).await?,
    ))
}

pub async fn admin_create_container_registry(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<ContainerRegistryInput>,
) -> ApiResult<(StatusCode, Json<ContainerRegistryIntegration>)> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let reg = create_registry_inner(&state, None, input).await?;
    Ok((StatusCode::CREATED, Json(reg)))
}

pub async fn admin_test_container_registry(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<ContainerRegistryIntegration>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let reg = state.store.get_container_registry(id).await?;
    if reg.project_id.is_some() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not found"));
    }
    Ok(Json(test_registry_inner(&state, &reg).await?))
}

pub async fn admin_delete_container_registry(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    state.store.delete_container_registry(id, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_project_container_registries(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ContainerRegistryIntegration>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .list_container_registries(Some(project.id), true)
            .await?,
    ))
}

pub async fn create_project_container_registry(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<ContainerRegistryInput>,
) -> ApiResult<(StatusCode, Json<ContainerRegistryIntegration>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let reg = create_registry_inner(&state, Some(project.id), input).await?;
    Ok((StatusCode::CREATED, Json(reg)))
}

pub async fn test_project_container_registry(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<ContainerRegistryIntegration>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let reg = state.store.get_container_registry(id).await?;
    if reg.project_id.is_some_and(|pid| pid != project.id) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "registry not found"));
    }
    Ok(Json(test_registry_inner(&state, &reg).await?))
}

pub async fn delete_project_container_registry(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    state
        .store
        .delete_container_registry(id, Some(project.id))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// -------------------------------------------------------------------------------------------------
// Native Package Protocol Dispatcher (/pkg/{project}/{*rest})

struct PkgContext {
    project: Project,
    user: Option<User>,
}

fn unauthorized_pkg(msg: &str) -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, r#"Basic realm="Bytewharf""#)],
        msg.to_string(),
    )
        .into_response()
}

async fn authorize_pkg(
    state: &AppState,
    ext_user: Option<User>,
    headers: &HeaderMap,
    project_slug: &str,
    write: bool,
) -> Result<PkgContext, Response> {
    let mut user = ext_user;
    if user.is_none()
        && let Some(api_key) = headers.get("x-nuget-apikey").and_then(|v| v.to_str().ok())
        && !api_key.trim().is_empty()
    {
        match state
            .store
            .token_user(hash_token(api_key.trim()), now_millis())
            .await
        {
            Ok(u) => user = Some(u),
            Err(_) => return Err(unauthorized_pkg("invalid NuGet API key")),
        }
    }

    let project = match state
        .store
        .project_by_slug(project_slug.trim().to_ascii_lowercase())
        .await
    {
        Ok(p) => p,
        Err(StoreError::NotFound) => {
            return Err((StatusCode::NOT_FOUND, "project not found").into_response());
        }
        Err(e) => return Err(ApiError::internal(e).into_response()),
    };

    let access = state
        .auth
        .access(user.as_ref(), &project, None)
        .await
        .map_err(|e| ApiError::internal(e).into_response())?;
    if write {
        if user.is_none() {
            return Err(unauthorized_pkg("authentication required"));
        }
        if !(access.has(Perm::RegistryPush) || access.has(Perm::CodeWrite)) {
            return Err(
                (StatusCode::FORBIDDEN, "registry.push permission required").into_response()
            );
        }
    } else if !access.has(Perm::Read) {
        if user.is_none() {
            return Err(unauthorized_pkg("authentication required"));
        }
        return Err((StatusCode::FORBIDDEN, "read permission required").into_response());
    }

    Ok(PkgContext { project, user })
}

#[allow(clippy::too_many_arguments)]
pub async fn dispatch(
    State(state): State<AppState>,
    Extension(ext_user): Extension<CurrentUser>,
    Path((project_slug, rest)): Path<(String, String)>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    pipeline: Option<Extension<super::supply_chain::PipelineRun>>,
    body: Bytes,
) -> Response {
    if let Some(tail) = rest.trim_start_matches('/').strip_prefix("supply-chain/") {
        return super::supply_chain::pkg_route(
            &state,
            ext_user.0,
            pipeline.map(|p| p.0),
            &project_slug,
            tail,
            &method,
            &uri,
            &headers,
            &body,
        )
        .await;
    }
    let write = matches!(method, Method::PUT | Method::POST | Method::DELETE);
    let ctx = match authorize_pkg(&state, ext_user.0, &headers, &project_slug, write).await {
        Ok(c) => c,
        Err(r) => return r,
    };

    let clean_rest = rest.trim_start_matches('/').to_string();
    let res = match clean_rest.split_once('/').unwrap_or((&clean_rest, "")) {
        ("helm", tail) => handle_helm(&state, &ctx, &method, tail, &uri, &headers, &body).await,
        ("npm", tail) => handle_npm(&state, &ctx, &method, tail, &body).await,
        ("pypi", tail) => handle_pypi(&state, &ctx, &method, tail, &uri, &headers, &body).await,
        ("maven", tail) => handle_maven(&state, &ctx, &method, tail, &body).await,
        ("nuget", tail) => handle_nuget(&state, &ctx, &method, tail, &uri, &headers, &body).await,
        ("go", tail) => handle_go(&state, &ctx, &method, tail, &body).await,
        ("generic", tail) => handle_generic(&state, &ctx, &method, tail, &body).await,
        ("replica", "") if method == Method::PUT => {
            super::registry_ops::receive_replica(
                &state,
                ctx.project.id,
                ctx.user.as_ref(),
                &uri,
                &body,
            )
            .await
        }
        _ => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "unknown package format",
        )),
    };

    match res {
        Ok(r) => r,
        Err(e) => e.into_response(),
    }
}

// -------------------------------------------------------------------------------------------------
// Helm repository protocol (/pkg/{project}/helm/...)

async fn handle_helm(
    state: &AppState,
    ctx: &PkgContext,
    method: &Method,
    tail: &str,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> ApiResult<Response> {
    let tail = tail.trim_start_matches('/');
    if *method == Method::GET && tail == "index.yaml" {
        let pkgs = state
            .store
            .list_packages(ctx.project.id, Some("helm".into()))
            .await?;
        let base = state.config.base_url.trim_end_matches('/');
        let mut entries: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for p in pkgs {
            let vers = state.store.list_package_versions(p.id).await?;
            let mut list = Vec::new();
            for v in vers {
                let files = state.store.list_package_files(v.id).await?;
                let Some(f) = files.first() else {
                    continue;
                };
                list.push(json!({
                    "apiVersion": "v2",
                    "name": p.name,
                    "version": v.version,
                    "description": p.description,
                    "digest": f.sha256,
                    "urls": [format!("{base}/pkg/{}/helm/charts/{}", ctx.project.slug, f.filename)],
                    "dependencies": v.metadata.get("dependencies").cloned().unwrap_or_else(|| json!([])),
                }));
            }
            if !list.is_empty() {
                entries.insert(p.name, list);
            }
        }
        let doc = json!({
            "apiVersion": "v1",
            "generated": now_millis().to_string(),
            "entries": entries,
        });
        let yaml = serde_yaml_ng::to_string(&doc).map_err(ApiError::internal)?;
        return Ok((
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/x-yaml; charset=utf-8")],
            yaml,
        )
            .into_response());
    }

    if *method == Method::GET
        && let Some(fname) = tail.strip_prefix("charts/")
    {
        let fname =
            safe_filename(fname).ok_or_else(|| ApiError::bad_request("invalid filename"))?;
        let (name, ver) = split_name_version_tgz(&fname)
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "chart file not found"))?;
        let file = state
            .store
            .get_package_file_by_name(
                ctx.project.id,
                "helm",
                &name.to_ascii_lowercase(),
                Some(&ver),
                &fname,
            )
            .await?;
        let bytes = tokio::fs::read(pkg_file_path(state, file.id))
            .await
            .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "chart file missing"))?;
        return Ok(serve_file_bytes(bytes, &file.filename, Some(&file.sha256)));
    }

    if (*method == Method::POST && tail == "api/charts")
        || (*method == Method::PUT && tail.starts_with("charts/"))
    {
        let q = split_query(uri);
        let ctype = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let (raw_bytes, mut fallback_name) = if ctype.starts_with("multipart/form-data")
            && let Some(parts) = parse_multipart(ctype, body)
        {
            let p = parts
                .into_iter()
                .find(|p| p.name == "chart" || p.filename.is_some())
                .ok_or_else(|| ApiError::bad_request("multipart upload missing chart file"))?;
            (p.data, p.filename)
        } else {
            (
                body.to_vec(),
                tail.strip_prefix("charts/").map(str::to_string),
            )
        };
        if fallback_name.is_none()
            && let (Some(n), Some(v)) = (q.get("name"), q.get("version"))
        {
            fallback_name = Some(format!("{n}-{v}.tgz"));
        }

        // Inspect uncompressed `.tgz` for Chart.yaml if available, otherwise parse `<name>-<ver>.tgz`.
        let entries = read_stored_tgz_entries(&raw_bytes);
        let chart_yaml_opt = entries
            .iter()
            .find(|(p, _)| p.ends_with("/Chart.yaml") || p == "Chart.yaml")
            .and_then(|(_, d)| std::str::from_utf8(d).ok().map(str::to_string));

        let (chart_name, version, description, ver_meta) = if let Some(cy) = chart_yaml_opt {
            let lint = lint_helm_chart(&cy, "", &[]);
            if !lint.valid {
                return Err(ApiError::bad_request(format!(
                    "invalid Helm chart: {}",
                    lint.errors.join("; ")
                )));
            }
            (
                lint.chart_name,
                lint.version,
                lint.description,
                json!({ "chartYaml": cy, "dependencies": lint.dependencies }),
            )
        } else if let Some(fname) = &fallback_name
            && let Some((n, v)) = split_name_version_tgz(fname)
        {
            (n, v, String::new(), json!({}))
        } else {
            return Err(ApiError::bad_request(
                "could not determine chart name and version",
            ));
        };

        let filename = format!("{chart_name}-{version}.tgz");
        let uid = ctx.user.as_ref().map(|u| u.id);
        let (_p, ver, file) = save_package_file(
            state,
            ctx.project.id,
            "helm",
            &chart_name,
            &chart_name.to_ascii_lowercase(),
            &description,
            json!({ "kind": "helm-chart" }),
            &version,
            ver_meta,
            "",
            uid,
            &filename,
            &raw_bytes,
        )
        .await?;
        return Ok((
            StatusCode::CREATED,
            Json(json!({
                "saved": true,
                "name": chart_name,
                "version": ver.version,
                "sha256": file.sha256,
            })),
        )
            .into_response());
    }

    Err(ApiError::new(StatusCode::NOT_FOUND, "unknown Helm route"))
}

// -------------------------------------------------------------------------------------------------
// npm registry protocol (/pkg/{project}/npm/...)

async fn handle_npm(
    state: &AppState,
    ctx: &PkgContext,
    method: &Method,
    tail: &str,
    body: &[u8],
) -> ApiResult<Response> {
    let tail = percent_decode(tail.trim_start_matches('/'));
    if tail.is_empty() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "missing npm package"));
    }

    if *method == Method::GET
        && let Some((pkg_part, file_part)) = tail.split_once("/-/")
    {
        let pkg_norm = pkg_part.to_ascii_lowercase();
        let fname = safe_filename(file_part)
            .ok_or_else(|| ApiError::bad_request("invalid tarball filename"))?;
        let file = state
            .store
            .get_package_file_by_name(ctx.project.id, "npm", &pkg_norm, None, &fname)
            .await?;
        let bytes = tokio::fs::read(pkg_file_path(state, file.id))
            .await
            .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "tarball missing"))?;
        return Ok(serve_file_bytes(bytes, &file.filename, Some(&file.sha256)));
    }

    if *method == Method::PUT && !tail.contains("/-/") {
        let doc: Value = serde_json::from_slice(body)
            .map_err(|_| ApiError::bad_request("invalid npm publish JSON"))?;
        let pkg_name = doc
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&tail)
            .to_string();
        let pkg_norm = pkg_name.to_ascii_lowercase();
        let desc = doc
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let dist_tags = doc.get("dist-tags").cloned().unwrap_or_else(|| json!({}));
        let versions_map = doc
            .get("versions")
            .and_then(|v| v.as_object())
            .ok_or_else(|| ApiError::bad_request("npm publish payload missing versions map"))?;
        let attachments = doc
            .get("_attachments")
            .and_then(|v| v.as_object())
            .ok_or_else(|| ApiError::bad_request("npm publish payload missing _attachments"))?;
        let (att_key, att_val) = attachments
            .iter()
            .next()
            .ok_or_else(|| ApiError::bad_request("npm _attachments is empty"))?;
        let b64 = att_val
            .get("data")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ApiError::bad_request("npm attachment missing base64 data"))?;
        let tgz_bytes = STANDARD
            .decode(b64.trim())
            .map_err(|_| ApiError::bad_request("invalid base64 tarball in _attachments"))?;

        let (ver_str, ver_obj) = versions_map
            .iter()
            .next()
            .ok_or_else(|| ApiError::bad_request("npm versions object is empty"))?;
        let base_fname = att_key.rsplit('/').next().unwrap_or(att_key);
        let fname = safe_filename(base_fname)
            .unwrap_or_else(|| format!("{}-{ver_str}.tgz", pkg_name.replace('/', "-")));
        let readme = ver_obj
            .get("readme")
            .or_else(|| doc.get("readme"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let uid = ctx.user.as_ref().map(|u| u.id);

        save_package_file(
            state,
            ctx.project.id,
            "npm",
            &pkg_name,
            &pkg_norm,
            &desc,
            json!({ "distTags": dist_tags }),
            ver_str,
            ver_obj.clone(),
            readme,
            uid,
            &fname,
            &tgz_bytes,
        )
        .await?;
        return Ok((StatusCode::CREATED, Json(json!({ "ok": true }))).into_response());
    }

    if *method == Method::GET {
        let pkg = state
            .store
            .find_package_by_name(ctx.project.id, "npm", &tail.to_ascii_lowercase())
            .await?;
        let vers = state.store.list_package_versions(pkg.id).await?;
        let base = state.config.base_url.trim_end_matches('/');
        let mut ver_map = serde_json::Map::new();
        let mut latest = None;
        for v in vers {
            if latest.is_none() {
                latest = Some(v.version.clone());
            }
            let files = state.store.list_package_files(v.id).await?;
            let tarball_url = files.first().map(|f| {
                format!(
                    "{base}/pkg/{}/npm/{}/-/{}",
                    ctx.project.slug, pkg.name, f.filename
                )
            });
            let mut obj = match v.metadata {
                Value::Object(m) => m,
                _ => serde_json::Map::new(),
            };
            obj.insert("name".into(), Value::String(pkg.name.clone()));
            obj.insert("version".into(), Value::String(v.version.clone()));
            if let Some(f) = files.first() {
                let integrity = format!(
                    "sha256-{}",
                    STANDARD.encode(hex::decode(&f.sha256).unwrap_or_default())
                );
                obj.insert(
                    "dist".into(),
                    json!({
                        "tarball": tarball_url,
                        "shasum": f.sha1,
                        "integrity": integrity,
                    }),
                );
            }
            ver_map.insert(v.version, Value::Object(obj));
        }
        return Ok(Json(json!({
            "_id": pkg.name,
            "name": pkg.name,
            "description": pkg.description,
            "dist-tags": { "latest": latest },
            "versions": Value::Object(ver_map),
        }))
        .into_response());
    }

    Err(ApiError::new(StatusCode::NOT_FOUND, "unknown npm route"))
}

// -------------------------------------------------------------------------------------------------
// PyPI protocol (PEP 503 + twine upload) (/pkg/{project}/pypi/...)

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn handle_pypi(
    state: &AppState,
    ctx: &PkgContext,
    method: &Method,
    tail: &str,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> ApiResult<Response> {
    let tail = tail.trim_matches('/');
    if *method == Method::GET && tail == "simple" {
        let pkgs = state
            .store
            .list_packages(ctx.project.id, Some("pypi".into()))
            .await?;
        let mut links = String::new();
        for p in pkgs {
            links.push_str(&format!(
                "    <a href=\"/pkg/{}/pypi/simple/{}/\">{}</a><br>\n",
                html_escape(&ctx.project.slug),
                html_escape(&p.normalized_name),
                html_escape(&p.name)
            ));
        }
        return Ok(Html(format!(
            "<!DOCTYPE html><html><head><title>Simple index</title></head><body>\n{links}</body></html>"
        ))
        .into_response());
    }

    if *method == Method::GET
        && let Some(name) = tail.strip_prefix("simple/")
    {
        let norm = normalize_pypi(name);
        let pkg = state
            .store
            .find_package_by_name(ctx.project.id, "pypi", &norm)
            .await?;
        let vers = state.store.list_package_versions(pkg.id).await?;
        let mut links = String::new();
        for v in vers {
            for f in state.store.list_package_files(v.id).await? {
                links.push_str(&format!(
                    "    <a href=\"/pkg/{}/pypi/files/{}/{}#sha256={}\">{}</a><br>\n",
                    html_escape(&ctx.project.slug),
                    v.id,
                    html_escape(&f.filename),
                    html_escape(&f.sha256),
                    html_escape(&f.filename),
                ));
            }
        }
        return Ok(Html(format!(
            "<!DOCTYPE html><html><head><title>Links for {}</title></head><body>\n{links}</body></html>",
            html_escape(&pkg.name)
        ))
        .into_response());
    }

    if *method == Method::GET
        && let Some(rest) = tail.strip_prefix("files/")
        && let Some((ver_s, fname)) = rest.split_once('/')
        && let Ok(ver_id) = ver_s.parse::<i64>()
    {
        let fname =
            safe_filename(fname).ok_or_else(|| ApiError::bad_request("invalid filename"))?;
        let file = state
            .store
            .get_package_file_in_project(ctx.project.id, ver_id, &fname)
            .await?;
        let bytes = tokio::fs::read(pkg_file_path(state, file.id))
            .await
            .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "wheel missing on disk"))?;
        return Ok(serve_file_bytes(bytes, &file.filename, Some(&file.sha256)));
    }

    if *method == Method::POST && tail.is_empty() {
        let ctype = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let q = split_query(uri);
        let (name, version, summary, filename, data) = if ctype.starts_with("multipart/form-data")
            && let Some(parts) = parse_multipart(ctype, body)
        {
            let mut fields = HashMap::<String, String>::new();
            let mut file_part = None;
            for p in parts {
                if p.filename.is_some() || p.name == "content" {
                    file_part = Some((p.filename, p.data));
                } else {
                    fields.insert(p.name, String::from_utf8_lossy(&p.data).trim().to_string());
                }
            }
            let name = fields
                .get("name")
                .cloned()
                .ok_or_else(|| ApiError::bad_request("PyPI upload missing name field"))?;
            let version = fields
                .get("version")
                .cloned()
                .ok_or_else(|| ApiError::bad_request("PyPI upload missing version field"))?;
            let summary = fields.get("summary").cloned().unwrap_or_default();
            let (fn_opt, bytes) = file_part
                .ok_or_else(|| ApiError::bad_request("PyPI upload missing content file"))?;
            let fname = fn_opt
                .and_then(|f| safe_filename(&f))
                .unwrap_or_else(|| format!("{}-{version}-py3-none-any.whl", normalize_pypi(&name)));
            (name, version, summary, fname, bytes)
        } else {
            let name = q
                .get("name")
                .cloned()
                .ok_or_else(|| ApiError::bad_request("missing PyPI package name"))?;
            let version = q
                .get("version")
                .cloned()
                .ok_or_else(|| ApiError::bad_request("missing PyPI package version"))?;
            let fname = q
                .get("filename")
                .and_then(|f| safe_filename(f))
                .unwrap_or_else(|| format!("{}-{version}-py3-none-any.whl", normalize_pypi(&name)));
            (name, version, String::new(), fname, body.to_vec())
        };

        let norm = normalize_pypi(&name);
        let uid = ctx.user.as_ref().map(|u| u.id);
        let (_p, ver, file) = save_package_file(
            state,
            ctx.project.id,
            "pypi",
            &name,
            &norm,
            &summary,
            json!({ "normalized": norm }),
            &version,
            json!({}),
            "",
            uid,
            &filename,
            &data,
        )
        .await?;
        return Ok((
            StatusCode::CREATED,
            Json(json!({ "name": name, "version": ver.version, "sha256": file.sha256 })),
        )
            .into_response());
    }

    Err(ApiError::new(StatusCode::NOT_FOUND, "unknown PyPI route"))
}

// -------------------------------------------------------------------------------------------------
// Maven repository protocol (/pkg/{project}/maven/...)

fn parse_maven_artifact_path(tail: &str) -> Option<(String, String, String, String)> {
    let segs: Vec<&str> = tail.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() < 4 {
        return None;
    }
    let filename = segs[segs.len() - 1].to_string();
    let version = segs[segs.len() - 2].to_string();
    let artifact = segs[segs.len() - 3].to_string();
    let group = segs[..segs.len() - 3].join(".");
    if group.is_empty() || artifact.is_empty() || version.is_empty() {
        return None;
    }
    Some((group, artifact, version, filename))
}

async fn handle_maven(
    state: &AppState,
    ctx: &PkgContext,
    method: &Method,
    tail: &str,
    body: &[u8],
) -> ApiResult<Response> {
    let tail = tail.trim_matches('/');
    if let Some(prefix) = tail.strip_suffix("/maven-metadata.xml") {
        let segs: Vec<&str> = prefix.split('/').filter(|s| !s.is_empty()).collect();
        if segs.len() < 2 {
            return Err(ApiError::bad_request("invalid Maven artifact path"));
        }
        let artifact = segs[segs.len() - 1];
        let group = segs[..segs.len() - 1].join(".");
        let coord = format!("{group}:{artifact}");
        if *method == Method::PUT {
            return Ok(StatusCode::OK.into_response());
        }
        let pkg = state
            .store
            .find_package_by_name(ctx.project.id, "maven", &coord.to_ascii_lowercase())
            .await?;
        let vers = state.store.list_package_versions(pkg.id).await?;
        let latest = vers.first().map(|v| v.version.as_str()).unwrap_or("");
        let mut versions_xml = String::new();
        for v in vers.iter().rev() {
            versions_xml.push_str(&format!(
                "      <version>{}</version>\n",
                html_escape(&v.version)
            ));
        }
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata>\n  <groupId>{}</groupId>\n  <artifactId>{}</artifactId>\n  <versioning>\n    <latest>{}</latest>\n    <release>{}</release>\n    <versions>\n{}    </versions>\n  </versioning>\n</metadata>\n",
            html_escape(&group),
            html_escape(artifact),
            html_escape(latest),
            html_escape(latest),
            versions_xml,
        );
        return Ok((
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/xml")],
            xml,
        )
            .into_response());
    }

    if tail.ends_with(".sha256") || tail.ends_with(".sha1") {
        if *method == Method::PUT {
            return Ok(StatusCode::OK.into_response());
        }
        let (base_tail, is_sha256) = if let Some(b) = tail.strip_suffix(".sha256") {
            (b, true)
        } else {
            (tail.trim_end_matches(".sha1"), false)
        };
        let (group, artifact, ver, fname) = parse_maven_artifact_path(base_tail)
            .ok_or_else(|| ApiError::bad_request("invalid Maven path"))?;
        let coord = format!("{group}:{artifact}");
        let file = state
            .store
            .get_package_file_by_name(
                ctx.project.id,
                "maven",
                &coord.to_ascii_lowercase(),
                Some(&ver),
                &fname,
            )
            .await?;
        let digest = if is_sha256 { file.sha256 } else { file.sha1 };
        return Ok((
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain")],
            digest,
        )
            .into_response());
    }

    let (group, artifact, version, fname) = parse_maven_artifact_path(tail)
        .ok_or_else(|| ApiError::bad_request("invalid Maven path"))?;
    let fname = safe_filename(&fname).ok_or_else(|| ApiError::bad_request("invalid filename"))?;
    let coord = format!("{group}:{artifact}");
    let coord_norm = coord.to_ascii_lowercase();

    if *method == Method::PUT {
        let uid = ctx.user.as_ref().map(|u| u.id);
        let (_p, _v, file) = save_package_file(
            state,
            ctx.project.id,
            "maven",
            &coord,
            &coord_norm,
            "",
            json!({ "groupId": group, "artifactId": artifact }),
            &version,
            json!({}),
            "",
            uid,
            &fname,
            body,
        )
        .await?;
        return Ok((
            StatusCode::CREATED,
            Json(json!({ "coordinate": coord, "version": version, "sha256": file.sha256 })),
        )
            .into_response());
    }

    if *method == Method::GET {
        let sub_path = format!("{}/{artifact}/{version}/{fname}", group.replace('.', "/"));
        return super::registry_ops::serve_or_proxy(
            state,
            ctx.project.id,
            ctx.user.as_ref(),
            super::registry_ops::ProxiedFile {
                format: "maven",
                sub_path: &sub_path,
                name: &coord,
                normalized_name: &coord_norm,
                version: &version,
                filename: &fname,
                pkg_meta: json!({ "groupId": group, "artifactId": artifact }),
            },
        )
        .await;
    }

    Err(ApiError::new(StatusCode::NOT_FOUND, "unknown Maven route"))
}

// -------------------------------------------------------------------------------------------------
// NuGet v3 protocol (/pkg/{project}/nuget/...)

async fn handle_nuget(
    state: &AppState,
    ctx: &PkgContext,
    method: &Method,
    tail: &str,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> ApiResult<Response> {
    let tail = tail.trim_matches('/');
    if *method == Method::GET && tail == "v3/index.json" {
        let base = state.config.base_url.trim_end_matches('/');
        return Ok(Json(json!({
            "version": "3.0.0",
            "resources": [
                {
                    "@id": format!("{base}/pkg/{}/nuget/api/v2/package", ctx.project.slug),
                    "@type": "PackagePublish/2.0.0",
                },
                {
                    "@id": format!("{base}/pkg/{}/nuget/v3-flatcontainer/", ctx.project.slug),
                    "@type": "PackageBaseAddress/3.0.0",
                },
            ]
        }))
        .into_response());
    }

    if matches!(*method, Method::PUT | Method::POST) && tail == "api/v2/package" {
        let ctype = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let bytes = if ctype.starts_with("multipart/form-data")
            && let Some(parts) = parse_multipart(ctype, body)
        {
            parts
                .into_iter()
                .find(|p| p.filename.is_some() || p.name == "package")
                .map(|p| p.data)
                .ok_or_else(|| ApiError::bad_request("NuGet push missing package file"))?
        } else {
            body.to_vec()
        };

        let entries = read_stored_zip_entries(&bytes);
        let nuspec = entries
            .iter()
            .find(|(n, _)| n.ends_with(".nuspec"))
            .map(|(_, d)| parse_nuspec_xml(d));
        let q = split_query(uri);
        let (parsed_id, parsed_ver, desc) = nuspec.unwrap_or((None, None, String::new()));
        let pkg_id = parsed_id
            .or_else(|| q.get("id").cloned())
            .ok_or_else(|| ApiError::bad_request("could not determine NuGet package id"))?;
        let ver = parsed_ver
            .or_else(|| q.get("version").cloned())
            .ok_or_else(|| ApiError::bad_request("could not determine NuGet package version"))?;
        let norm_id = pkg_id.to_ascii_lowercase();
        let norm_ver = ver.to_ascii_lowercase();
        let fname = format!("{norm_id}.{norm_ver}.nupkg");
        let uid = ctx.user.as_ref().map(|u| u.id);

        let (_p, _v, file) = save_package_file(
            state,
            ctx.project.id,
            "nuget",
            &pkg_id,
            &norm_id,
            &desc,
            json!({ "kind": "nuget" }),
            &norm_ver,
            json!({}),
            "",
            uid,
            &fname,
            &bytes,
        )
        .await?;
        return Ok((
            StatusCode::CREATED,
            Json(json!({ "id": pkg_id, "version": norm_ver, "sha256": file.sha256 })),
        )
            .into_response());
    }

    if *method == Method::GET
        && let Some(rest) = tail.strip_prefix("v3-flatcontainer/")
    {
        let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if segs.len() == 2 && segs[1] == "index.json" {
            let pkg = state
                .store
                .find_package_by_name(ctx.project.id, "nuget", &segs[0].to_ascii_lowercase())
                .await?;
            let vers = state.store.list_package_versions(pkg.id).await?;
            let list: Vec<String> = vers.into_iter().map(|v| v.version).collect();
            return Ok(Json(json!({ "versions": list })).into_response());
        }
        if segs.len() == 3 {
            let fname =
                safe_filename(segs[2]).ok_or_else(|| ApiError::bad_request("invalid filename"))?;
            let file = state
                .store
                .get_package_file_by_name(
                    ctx.project.id,
                    "nuget",
                    &segs[0].to_ascii_lowercase(),
                    Some(&segs[1].to_ascii_lowercase()),
                    &fname,
                )
                .await?;
            let bytes = tokio::fs::read(pkg_file_path(state, file.id))
                .await
                .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "nupkg missing"))?;
            return Ok(serve_file_bytes(bytes, &file.filename, Some(&file.sha256)));
        }
    }

    Err(ApiError::new(StatusCode::NOT_FOUND, "unknown NuGet route"))
}

// -------------------------------------------------------------------------------------------------
// Go modules protocol (GOPROXY) (/pkg/{project}/go/...)

async fn handle_go(
    state: &AppState,
    ctx: &PkgContext,
    method: &Method,
    tail: &str,
    body: &[u8],
) -> ApiResult<Response> {
    let tail = tail.trim_matches('/');
    if *method == Method::GET
        && let Some(module) = tail.strip_suffix("/@latest")
    {
        let pkg = state
            .store
            .find_package_by_name(ctx.project.id, "go", module)
            .await?;
        let vers = state.store.list_package_versions(pkg.id).await?;
        let v = vers
            .first()
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no module versions"))?;
        return Ok(Json(json!({
            "Version": v.version,
            "Time": "2026-01-01T00:00:00Z",
        }))
        .into_response());
    }

    let (module, rest) = tail
        .split_once("/@v/")
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "invalid Go module path"))?;
    if module.is_empty() {
        return Err(ApiError::bad_request("empty Go module path"));
    }

    if *method == Method::GET && rest == "list" {
        let pkg = state
            .store
            .find_package_by_name(ctx.project.id, "go", module)
            .await?;
        let vers = state.store.list_package_versions(pkg.id).await?;
        let text = vers
            .into_iter()
            .map(|v| v.version)
            .collect::<Vec<_>>()
            .join("\n");
        return Ok((StatusCode::OK, [(header::CONTENT_TYPE, "text/plain")], text).into_response());
    }

    let (ver, ext) = rest
        .rsplit_once('.')
        .ok_or_else(|| ApiError::bad_request("missing Go module file extension"))?;
    if !matches!(ext, "zip" | "mod" | "info") {
        return Err(ApiError::bad_request(
            "Go extension must be .zip, .mod, or .info",
        ));
    }
    let fname = safe_filename(rest).ok_or_else(|| ApiError::bad_request("invalid filename"))?;

    if *method == Method::PUT {
        let uid = ctx.user.as_ref().map(|u| u.id);
        let (_p, _v, file) = save_package_file(
            state,
            ctx.project.id,
            "go",
            module,
            module,
            "",
            json!({ "module": module }),
            ver,
            json!({}),
            "",
            uid,
            &fname,
            body,
        )
        .await?;
        return Ok((
            StatusCode::CREATED,
            Json(json!({ "module": module, "version": ver, "file": fname, "sha256": file.sha256 })),
        )
            .into_response());
    }

    if *method == Method::GET {
        match state
            .store
            .get_package_file_by_name(ctx.project.id, "go", module, Some(ver), &fname)
            .await
        {
            Ok(file) => {
                let bytes = tokio::fs::read(pkg_file_path(state, file.id))
                    .await
                    .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "Go module file missing"))?;
                let ctype = match ext {
                    "info" => "application/json",
                    "mod" => "text/plain; charset=utf-8",
                    _ => "application/zip",
                };
                return Ok((StatusCode::OK, [(header::CONTENT_TYPE, ctype)], bytes).into_response());
            }
            Err(StoreError::NotFound) if ext == "info" => {
                let pkg = state
                    .store
                    .find_package_by_name(ctx.project.id, "go", module)
                    .await?;
                let vers = state.store.list_package_versions(pkg.id).await?;
                if vers.iter().any(|v| v.version == ver) {
                    return Ok(Json(json!({
                        "Version": ver,
                        "Time": "2026-01-01T00:00:00Z",
                    }))
                    .into_response());
                }
                return Err(ApiError::new(StatusCode::NOT_FOUND, "Go version not found"));
            }
            Err(StoreError::NotFound) if ext == "mod" => {
                let pkg = state
                    .store
                    .find_package_by_name(ctx.project.id, "go", module)
                    .await?;
                let vers = state.store.list_package_versions(pkg.id).await?;
                if vers.iter().any(|v| v.version == ver) {
                    return Ok((
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                        format!("module {module}\n\ngo 1.22\n"),
                    )
                        .into_response());
                }
                return Err(ApiError::new(StatusCode::NOT_FOUND, "Go mod not found"));
            }
            Err(e) => return Err(e.into()),
        }
    }

    Err(ApiError::new(
        StatusCode::NOT_FOUND,
        "unknown Go module route",
    ))
}

// -------------------------------------------------------------------------------------------------
// Generic artifact storage (/pkg/{project}/generic/{name}/{version}/{filename})

async fn handle_generic(
    state: &AppState,
    ctx: &PkgContext,
    method: &Method,
    tail: &str,
    body: &[u8],
) -> ApiResult<Response> {
    let segs: Vec<&str> = tail.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() != 3 {
        return Err(ApiError::bad_request(
            "expected generic/{name}/{version}/{filename}",
        ));
    }
    let name = segs[0];
    let version = segs[1];
    let fname = safe_filename(segs[2]).ok_or_else(|| ApiError::bad_request("invalid filename"))?;
    let norm = name.to_ascii_lowercase();

    if *method == Method::PUT {
        let uid = ctx.user.as_ref().map(|u| u.id);
        let (_p, _v, file) = save_package_file(
            state,
            ctx.project.id,
            "generic",
            name,
            &norm,
            "",
            json!({ "kind": "generic" }),
            version,
            json!({}),
            "",
            uid,
            &fname,
            body,
        )
        .await?;
        return Ok((
            StatusCode::CREATED,
            Json(json!({
                "name": name,
                "version": version,
                "filename": fname,
                "sizeBytes": file.size_bytes,
                "sha256": file.sha256,
            })),
        )
            .into_response());
    }

    if *method == Method::GET {
        let sub_path = format!("{name}/{version}/{fname}");
        return super::registry_ops::serve_or_proxy(
            state,
            ctx.project.id,
            ctx.user.as_ref(),
            super::registry_ops::ProxiedFile {
                format: "generic",
                sub_path: &sub_path,
                name,
                normalized_name: &norm,
                version,
                filename: &fname,
                pkg_meta: json!({ "kind": "generic" }),
            },
        )
        .await;
    }

    Err(ApiError::new(
        StatusCode::NOT_FOUND,
        "unknown generic route",
    ))
}

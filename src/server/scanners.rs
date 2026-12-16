//! HTTP handlers & STO orchestration for Phase 22 Security Scanning & Findings.

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::api::{ApiResult, char_len, load_project};
use super::identity::require_org;
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_slug};
use crate::access::Perm;
use crate::connectors::pinned_client;
use crate::scanners::{
    ComplianceEvaluation, RawFinding, build_sarif_export, evaluate_compliance, fingerprint_of,
    parse_sarif, render_compliance_markdown, scan_container_file, scan_iac, scan_kubernetes,
    scan_licenses, scan_sast, scan_secrets, score_priority,
};
use crate::store::{
    NewScannerIntegration, NewSecurityPolicy, ScannerIntegration, SecurityAuditEvent,
    SecurityComplianceReport, SecurityFinding, SecurityPolicy, SecurityScanRun, User,
};
use crate::supply_chain::{self as sc, Component};

const MAX_SCAN_FILES: usize = 400;
const MAX_SCAN_FILE_BYTES: usize = 512 * 1024;

// -------------------------------------------------------------------------------------------------
// Helpers

fn scanner_ctx(id: i64) -> String {
    format!("scanner-integration:{id}")
}

fn valid_tool(t: &str) -> bool {
    matches!(
        t,
        "builtin"
            | "semgrep"
            | "trivy"
            | "grype"
            | "gitleaks"
            | "checkov"
            | "kubescape"
            | "sarif-webhook"
    )
}

fn valid_category(c: &str) -> bool {
    matches!(
        c,
        "all" | "sast" | "sca" | "container" | "iac" | "kubernetes" | "secret" | "license"
    )
}

async fn audit_sec(
    state: &AppState,
    project_id: i64,
    user: Option<&User>,
    action: &str,
    target_type: &str,
    target_id: &str,
    details: Value,
) {
    let uname = user.map_or_else(|| "system".to_string(), |u| u.username.clone());
    if let Err(e) = state
        .store
        .record_security_audit(
            project_id,
            user.map(|u| u.id),
            uname,
            action,
            target_type,
            target_id,
            details,
        )
        .await
    {
        tracing::warn!("record_security_audit failed: {e}");
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyViolation {
    pub policy_id: i64,
    pub policy_name: String,
    pub reason: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GateEvaluation {
    pub passed: bool,
    pub open_critical: i64,
    pub open_high: i64,
    pub open_medium: i64,
    pub open_secrets: i64,
    pub violations: Vec<PolicyViolation>,
}

fn evaluate_findings_against_policies(
    policies: &[SecurityPolicy],
    findings: &[SecurityFinding],
) -> GateEvaluation {
    let open: Vec<&SecurityFinding> = findings
        .iter()
        .filter(|f| matches!(f.status.as_str(), "open" | "in_progress"))
        .collect();
    let crit = open.iter().filter(|f| f.severity == "critical").count() as i64;
    let high = open.iter().filter(|f| f.severity == "high").count() as i64;
    let med = open.iter().filter(|f| f.severity == "medium").count() as i64;
    let secrets = open.iter().filter(|f| f.category == "secret").count() as i64;

    let mut violations = Vec::new();
    for p in policies.iter().filter(|p| p.enabled) {
        if crit > p.max_critical {
            violations.push(PolicyViolation {
                policy_id: p.id,
                policy_name: p.name.clone(),
                reason: format!(
                    "critical findings ({crit}) exceed limit ({})",
                    p.max_critical
                ),
            });
        }
        if high > p.max_high {
            violations.push(PolicyViolation {
                policy_id: p.id,
                policy_name: p.name.clone(),
                reason: format!("high findings ({high}) exceed limit ({})", p.max_high),
            });
        }
        if med > p.max_medium {
            violations.push(PolicyViolation {
                policy_id: p.id,
                policy_name: p.name.clone(),
                reason: format!("medium findings ({med}) exceed limit ({})", p.max_medium),
            });
        }
        if p.block_secrets && secrets > 0 {
            violations.push(PolicyViolation {
                policy_id: p.id,
                policy_name: p.name.clone(),
                reason: format!(
                    "{secrets} leaked secret(s) detected while blockSecrets is enabled"
                ),
            });
        }
        for f in open.iter().filter(|f| f.category == "license") {
            let denied = p
                .denied_licenses
                .iter()
                .any(|d| f.license_id.eq_ignore_ascii_case(d));
            if denied {
                violations.push(PolicyViolation {
                    policy_id: p.id,
                    policy_name: p.name.clone(),
                    reason: format!(
                        "denied license {} found on {}",
                        f.license_id, f.component_name
                    ),
                });
            }
        }
    }

    GateEvaluation {
        passed: violations.is_empty(),
        open_critical: crit,
        open_high: high,
        open_medium: med,
        open_secrets: secrets,
        violations,
    }
}

// -------------------------------------------------------------------------------------------------
// Security Scanner Integrations (Org & Project)

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScannerCreds {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub token: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScannerIntegrationInput {
    #[serde(default)]
    pub slug: Option<String>,
    pub name: String,
    pub tool: String,
    #[serde(default = "default_all")]
    pub category: String,
    #[serde(default)]
    pub endpoint_url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub token: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_all() -> String {
    "all".into()
}
fn default_true() -> bool {
    true
}

async fn create_scanner_inner(
    state: &AppState,
    project_id: Option<i64>,
    input: ScannerIntegrationInput,
) -> ApiResult<ScannerIntegration> {
    if input.name.trim().is_empty() || char_len(&input.name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    if !valid_tool(&input.tool) {
        return Err(ApiError::bad_request("invalid scanner tool"));
    }
    if !valid_category(&input.category) {
        return Err(ApiError::bad_request("invalid scanner category"));
    }
    let endpoint = input.endpoint_url.trim().trim_end_matches('/').to_string();
    if input.tool != "builtin"
        && !endpoint.is_empty()
        && !(endpoint.starts_with("http://") || endpoint.starts_with("https://"))
    {
        return Err(ApiError::bad_request(
            "endpointUrl must start with http:// or https://",
        ));
    }
    let slug = input
        .slug
        .unwrap_or_else(|| input.name.trim().to_ascii_lowercase().replace(' ', "-"));
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request("invalid scanner slug"));
    }
    let rec = state
        .store
        .create_scanner_integration(NewScannerIntegration {
            project_id,
            slug,
            name: input.name.trim().to_string(),
            tool: input.tool,
            category: input.category,
            endpoint_url: endpoint,
            username: input.username.trim().to_string(),
            enabled: input.enabled,
        })
        .await?;
    if !input.token.is_empty() || !input.username.is_empty() {
        let raw = serde_json::to_vec(&ScannerCreds {
            username: input.username.trim().to_string(),
            token: input.token,
        })
        .map_err(ApiError::internal)?;
        let cipher = state.secrets.seal(&raw, &scanner_ctx(rec.id));
        state
            .store
            .set_scanner_integration_credentials(rec.id, cipher)
            .await?;
        return Ok(state.store.get_scanner_integration(rec.id).await?);
    }
    Ok(rec)
}

async fn test_scanner_inner(
    state: &AppState,
    rec: &ScannerIntegration,
) -> ApiResult<ScannerIntegration> {
    if rec.tool == "builtin" || rec.endpoint_url.is_empty() {
        return Ok(state
            .store
            .record_scanner_integration_health(
                rec.id,
                "healthy",
                format!("built-in {} scanner ready", rec.tool),
            )
            .await?);
    }
    let client = match pinned_client(&rec.endpoint_url, state.config.remotes_allow_private).await {
        Ok(c) => c,
        Err(e) => {
            return Ok(state
                .store
                .record_scanner_integration_health(rec.id, "unreachable", e.to_string())
                .await?);
        }
    };
    let mut req = client.get(&rec.endpoint_url);
    if let Ok(cipher) = state.store.scanner_integration_credentials(rec.id).await
        && !cipher.is_empty()
        && let Ok(raw) = state.secrets.open(&cipher, &scanner_ctx(rec.id))
        && let Ok(creds) = serde_json::from_slice::<ScannerCreds>(&raw)
        && !creds.token.is_empty()
    {
        req = req.bearer_auth(creds.token);
    }
    let (status, msg) = match req.send().await {
        Ok(r) if r.status().is_success() => (
            "healthy",
            format!("scanner reachable (HTTP {})", r.status().as_u16()),
        ),
        Ok(r) => (
            "unreachable",
            format!("scanner returned HTTP {}", r.status().as_u16()),
        ),
        Err(e) => ("unreachable", format!("connection failed: {e}")),
    };
    Ok(state
        .store
        .record_scanner_integration_health(rec.id, status, msg)
        .await?)
}

pub async fn admin_list_scanners(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<ScannerIntegration>>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    Ok(Json(
        state.store.list_scanner_integrations(None, true).await?,
    ))
}

pub async fn admin_create_scanner(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(input): JsonBody<ScannerIntegrationInput>,
) -> ApiResult<(StatusCode, Json<ScannerIntegration>)> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    Ok((
        StatusCode::CREATED,
        Json(create_scanner_inner(&state, None, input).await?),
    ))
}

pub async fn admin_test_scanner(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<Json<ScannerIntegration>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let rec = state.store.get_scanner_integration(id).await?;
    if rec.project_id.is_some() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "scanner not found"));
    }
    Ok(Json(test_scanner_inner(&state, &rec).await?))
}

pub async fn admin_delete_scanner(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    state.store.delete_scanner_integration(id, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_project_scanners(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<ScannerIntegration>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .list_scanner_integrations(Some(project.id), true)
            .await?,
    ))
}

pub async fn create_project_scanner(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<ScannerIntegrationInput>,
) -> ApiResult<(StatusCode, Json<ScannerIntegration>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let rec = create_scanner_inner(&state, Some(project.id), input).await?;
    audit_sec(
        &state,
        project.id,
        user.0.as_ref(),
        "scanner_configured",
        "scanner",
        &rec.id.to_string(),
        json!({ "name": rec.name, "tool": rec.tool, "category": rec.category }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(rec)))
}

pub async fn test_project_scanner(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<ScannerIntegration>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let rec = state.store.get_scanner_integration(id).await?;
    if rec.project_id.is_some_and(|pid| pid != project.id) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "scanner not found"));
    }
    Ok(Json(test_scanner_inner(&state, &rec).await?))
}

pub async fn delete_project_scanner(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    state
        .store
        .delete_scanner_integration(id, Some(project.id))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

// -------------------------------------------------------------------------------------------------
// Security Policies & Gate Check

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecurityPolicyInput {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub max_critical: i64,
    #[serde(default = "default_five")]
    pub max_high: i64,
    #[serde(default = "default_twentyfive")]
    pub max_medium: i64,
    #[serde(default = "default_true")]
    pub block_secrets: bool,
    #[serde(default)]
    pub denied_licenses: Vec<String>,
    #[serde(default = "default_true")]
    pub enforce_on_pr: bool,
    #[serde(default = "default_true")]
    pub enforce_on_cd: bool,
}

fn default_five() -> i64 {
    5
}
fn default_twentyfive() -> i64 {
    25
}

pub async fn list_security_policies(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<SecurityPolicy>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_security_policies(project.id).await?))
}

pub async fn create_security_policy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<SecurityPolicyInput>,
) -> ApiResult<(StatusCode, Json<SecurityPolicy>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if input.name.trim().is_empty() || char_len(&input.name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    let pol = state
        .store
        .create_security_policy(NewSecurityPolicy {
            project_id: project.id,
            name: input.name.trim().to_string(),
            enabled: input.enabled,
            max_critical: input.max_critical.max(0),
            max_high: input.max_high.max(0),
            max_medium: input.max_medium.max(0),
            block_secrets: input.block_secrets,
            denied_licenses: input.denied_licenses,
            enforce_on_pr: input.enforce_on_pr,
            enforce_on_cd: input.enforce_on_cd,
        })
        .await?;
    audit_sec(
        &state,
        project.id,
        user.0.as_ref(),
        "policy_created",
        "policy",
        &pol.id.to_string(),
        json!({ "name": pol.name, "maxCritical": pol.max_critical, "blockSecrets": pol.block_secrets }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(pol)))
}

pub async fn delete_security_policy(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    state.store.delete_security_policy(project.id, id).await?;
    audit_sec(
        &state,
        project.id,
        user.0.as_ref(),
        "policy_deleted",
        "policy",
        &id.to_string(),
        json!({}),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn evaluate_security_gate(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<GateEvaluation>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let policies = state.store.list_security_policies(project.id).await?;
    let findings = state
        .store
        .list_security_findings(project.id, None, None, None)
        .await?;
    Ok(Json(evaluate_findings_against_policies(
        &policies, &findings,
    )))
}

// -------------------------------------------------------------------------------------------------
// STO Scan Orchestration & SARIF Ingestion

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RunSecurityScanInput {
    #[serde(default)]
    pub repo_id: Option<i64>,
    #[serde(default)]
    pub git_ref: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub image_ref: String,
    #[serde(default)]
    pub scanners: Vec<String>,
    #[serde(default = "default_trigger")]
    pub trigger_source: String,
    /// Optional inline path -> content map (useful for CI pre-commit / virtual workspace checks).
    #[serde(default)]
    pub files: BTreeMap<String, String>,
}

fn default_trigger() -> String {
    "manual".into()
}

fn check_policy_batch(policies: &[SecurityPolicy], raw: &[RawFinding]) -> (bool, Value) {
    let crit = raw.iter().filter(|f| f.severity == "critical").count() as i64;
    let high = raw.iter().filter(|f| f.severity == "high").count() as i64;
    let med = raw.iter().filter(|f| f.severity == "medium").count() as i64;
    let secrets = raw.iter().filter(|f| f.category == "secret").count() as i64;
    let mut violations = Vec::new();
    for p in policies.iter().filter(|p| p.enabled) {
        if crit > p.max_critical {
            violations.push(json!({ "policy": p.name, "reason": format!("critical ({crit}) > max ({})", p.max_critical) }));
        }
        if high > p.max_high {
            violations.push(json!({ "policy": p.name, "reason": format!("high ({high}) > max ({})", p.max_high) }));
        }
        if med > p.max_medium {
            violations.push(json!({ "policy": p.name, "reason": format!("medium ({med}) > max ({})", p.max_medium) }));
        }
        if p.block_secrets && secrets > 0 {
            violations.push(json!({ "policy": p.name, "reason": format!("{secrets} leaked secret(s) blocked") }));
        }
    }
    (violations.is_empty(), Value::Array(violations))
}

fn license_from_manifest(content: &str, name: &str) -> String {
    if name.ends_with("package.json")
        && let Ok(v) = serde_json::from_str::<Value>(content)
        && let Some(l) = v.get("license").and_then(|v| v.as_str())
    {
        return l.to_string();
    }
    String::new()
}

async fn scan_components_against_osv(
    state: &AppState,
    components: &[Component],
) -> ApiResult<Vec<RawFinding>> {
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
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let matches = state
        .store
        .advisory_matches(keys.into_iter().collect())
        .await?;
    let mut by_key: BTreeMap<(String, String), Vec<&crate::store::AdvisoryMatch>> = BTreeMap::new();
    for (k, m) in &matches {
        by_key.entry(k.clone()).or_default().push(m);
    }
    let mut out = Vec::new();
    for c in components {
        if c.ecosystem.is_empty() {
            continue;
        }
        let norm = sc::normalize_name(&c.ecosystem, &c.name);
        for m in by_key
            .get(&(c.ecosystem.clone(), norm))
            .into_iter()
            .flatten()
        {
            if !m.withdrawn && sc::affected(&c.version, &m.ranges, &m.versions) {
                let fix = match sc::fixed_for(&c.version, &m.ranges) {
                    f if f.is_empty() => m.fixed_version.clone(),
                    f => f,
                };
                let adv_label = format!("OSV-{}", m.advisory_row);
                let fp = fingerprint_of(&["sca", &adv_label, &c.ecosystem, &c.name, &c.version]);
                let (score, tier, _) = score_priority(&m.severity, "sca", !fix.is_empty(), false);
                out.push(RawFinding {
                    fingerprint: fp,
                    category: "sca".into(),
                    scanner: "bytewharf-sca".into(),
                    rule_id: adv_label.clone(),
                    cwe_or_cve: adv_label.clone(),
                    title: format!(
                        "Vulnerable dependency {}@{} ({adv_label})",
                        c.name, c.version
                    ),
                    description: format!(
                        "Dependency {}@{} matches known {} vulnerability in {}.",
                        c.name, c.version, m.severity, c.ecosystem
                    ),
                    severity: m.severity.clone(),
                    priority_score: score,
                    priority_tier: tier.into(),
                    file_path: c.origin.clone(),
                    start_line: 1,
                    end_line: 1,
                    snippet: format!("{}@{}", c.name, c.version),
                    component_name: c.name.clone(),
                    component_version: c.version.clone(),
                    license_id: c.license.clone(),
                    fixed_version: fix.clone(),
                    remediation_summary: if fix.is_empty() {
                        format!("Review advisory {adv_label} and restrict exposure.")
                    } else {
                        format!("Upgrade {} from {} to {}.", c.name, c.version, fix)
                    },
                    remediation_patch: if fix.is_empty() {
                        String::new()
                    } else {
                        format!("\"{}\": \"^{}\"", c.name, fix)
                    },
                });
            }
        }
    }
    Ok(out)
}

fn sbom_comp_to_component(c: crate::store::SbomComponent) -> Component {
    Component {
        ecosystem: c.ecosystem,
        name: c.name,
        version: c.version,
        purl: c.purl,
        license: c.license,
        origin: c.origin,
    }
}

pub async fn run_security_scan(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<RunSecurityScanInput>,
) -> ApiResult<(StatusCode, Json<SecurityScanRun>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if !matches!(
        input.trigger_source.as_str(),
        "manual" | "ci" | "pull_request" | "webhook" | "sarif"
    ) {
        return Err(ApiError::bad_request("invalid triggerSource"));
    }

    let requested: BTreeSet<String> = if input.scanners.is_empty() {
        [
            "sast",
            "sca",
            "container",
            "iac",
            "kubernetes",
            "secret",
            "license",
        ]
        .into_iter()
        .map(str::to_string)
        .collect()
    } else {
        input.scanners.iter().cloned().collect()
    };

    let mut files: BTreeMap<String, String> = input.files;
    let mut commit_sha = String::new();
    let mut branch = input.branch.unwrap_or_default();

    if let Some(repo_id) = input.repo_id {
        let repo = state.store.repo(repo_id).await?;
        if repo.project_id != project.id {
            return Err(ApiError::new(StatusCode::NOT_FOUND, "repository not found"));
        }
        let git_ref = input
            .git_ref
            .clone()
            .unwrap_or_else(|| repo.default_branch.clone());
        if branch.is_empty() {
            branch = git_ref.clone();
        }
        if let Ok(sha) = state.git.resolve_commit(repo.id, &git_ref).await {
            commit_sha = sha;
            if let Ok(paths) = state.git.list_files(repo.id, &commit_sha).await {
                for p in paths.into_iter().take(MAX_SCAN_FILES) {
                    if files.contains_key(&p) {
                        continue;
                    }
                    if let Ok(blob) = state.git.file(repo.id, &commit_sha, &p).await
                        && !blob.binary
                        && blob.size <= MAX_SCAN_FILE_BYTES as u64
                    {
                        files.insert(p, blob.content);
                    }
                }
            }
        }
    }

    let policies = state.store.list_security_policies(project.id).await?;
    let mut denied_licenses: Vec<String> = Vec::new();
    for p in policies.iter().filter(|p| p.enabled) {
        denied_licenses.extend(p.denied_licenses.clone());
    }

    let mut findings = Vec::new();
    let mut components = Vec::new();

    for (path, content) in &files {
        if requested.contains("sast") {
            findings.extend(scan_sast(path, content));
        }
        if requested.contains("secret") {
            findings.extend(scan_secrets(path, content));
        }
        if requested.contains("container") {
            findings.extend(scan_container_file(path, content));
        }
        if requested.contains("iac") {
            findings.extend(scan_iac(path, content));
        }
        if requested.contains("kubernetes") {
            findings.extend(scan_kubernetes(path, content));
        }
        if (requested.contains("sca") || requested.contains("license")) && sc::is_lockfile(path) {
            components.extend(sc::parse_lockfile(path, content));
        }
        if requested.contains("license") && path.ends_with("package.json") {
            let lic = license_from_manifest(content, path);
            if let Ok(v) = serde_json::from_str::<Value>(content)
                && let Some(name) = v.get("name").and_then(|s| s.as_str())
            {
                let ver = v.get("version").and_then(|s| s.as_str()).unwrap_or("0.0.0");
                let mut comp = Component {
                    ecosystem: "npm".into(),
                    name: name.into(),
                    version: ver.into(),
                    purl: sc::purl("npm", name, ver),
                    license: lic,
                    origin: path.clone(),
                };
                if comp.license.is_empty()
                    && let Some(l) = v.get("license").and_then(|x| x.as_str())
                {
                    comp.license = l.into();
                }
                components.push(comp);
            }
        }
    }

    // Also include existing project SBOM components for license & container vulnerability checks
    if requested.contains("sca") && !components.is_empty() {
        findings.extend(scan_components_against_osv(&state, &components).await?);
    }
    if requested.contains("license") {
        // Check lockfile components plus components from latest SBOMs
        let sboms = state.store.sboms(project.id).await?;
        for sb in sboms.iter().take(5) {
            if let Ok(cs) = state.store.sbom_components(sb.id).await {
                components.extend(cs.into_iter().map(sbom_comp_to_component));
            }
        }
        findings.extend(scan_licenses(&components, &denied_licenses));
    }
    if requested.contains("container") && !input.image_ref.is_empty() {
        let sboms = state.store.sboms(project.id).await?;
        for sb in sboms.into_iter().filter(|s| {
            s.subject_kind == "image"
                && (s.subject_name == input.image_ref || s.subject_digest == input.image_ref)
        }) {
            let cs: Vec<Component> = state
                .store
                .sbom_components(sb.id)
                .await?
                .into_iter()
                .map(sbom_comp_to_component)
                .collect();
            let mut img_vulns = scan_components_against_osv(&state, &cs).await?;
            for mut f in img_vulns.drain(..) {
                f.category = "container".into();
                f.scanner = "bytewharf-container".into();
                f.fingerprint = fingerprint_of(&[
                    "container",
                    &f.rule_id,
                    &sb.subject_name,
                    &f.component_name,
                    &f.component_version,
                ]);
                findings.push(f);
            }
        }
    }

    let (policy_passed, policy_summary) = check_policy_batch(&policies, &findings);
    let scanners_list: Vec<String> = requested.into_iter().collect();
    let run = state
        .store
        .record_security_scan_run(
            project.id,
            input.repo_id,
            commit_sha,
            branch,
            input.image_ref,
            scanners_list.clone(),
            input.trigger_source,
            user.0.as_ref().map(|u| u.id),
            findings,
            policy_passed,
            policy_summary,
        )
        .await?;

    audit_sec(
        &state,
        project.id,
        user.0.as_ref(),
        "scan_completed",
        "scan_run",
        &run.id.to_string(),
        json!({
            "scanners": scanners_list,
            "totalFindings": run.total_findings,
            "policyPassed": run.policy_passed,
            "riskScore": run.risk_score,
        }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(run)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IngestSarifInput {
    #[serde(default = "default_sarif_tool")]
    pub scanner: String,
    #[serde(default = "default_sast")]
    pub category: String,
    #[serde(default)]
    pub branch: String,
    #[serde(default)]
    pub commit_sha: String,
    pub sarif: Value,
}

fn default_sarif_tool() -> String {
    "sarif-external".into()
}
fn default_sast() -> String {
    "sast".into()
}

pub async fn ingest_sarif(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<IngestSarifInput>,
) -> ApiResult<(StatusCode, Json<SecurityScanRun>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let findings = parse_sarif(&input.scanner, &input.category, &input.sarif);
    let policies = state.store.list_security_policies(project.id).await?;
    let (policy_passed, policy_summary) = check_policy_batch(&policies, &findings);
    let run = state
        .store
        .record_security_scan_run(
            project.id,
            None,
            input.commit_sha,
            input.branch,
            String::new(),
            vec![input.scanner.clone()],
            "sarif".into(),
            user.0.as_ref().map(|u| u.id),
            findings,
            policy_passed,
            policy_summary,
        )
        .await?;
    audit_sec(
        &state,
        project.id,
        user.0.as_ref(),
        "sarif_ingested",
        "scan_run",
        &run.id.to_string(),
        json!({ "scanner": input.scanner, "findings": run.total_findings }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(run)))
}

pub async fn list_security_scans(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<SecurityScanRun>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_security_scan_runs(project.id).await?))
}

pub async fn export_sarif(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Value>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let findings = state
        .store
        .list_security_findings(project.id, None, None, Some("open".into()))
        .await?;
    let results: Vec<Value> = findings
        .into_iter()
        .map(|f| {
            json!({
                "ruleId": f.rule_id,
                "level": match f.severity.as_str() { "critical" | "high" => "error", "medium" => "warning", _ => "note" },
                "message": { "text": f.title },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file_path },
                        "region": { "startLine": f.start_line.max(1) }
                    }
                }],
                "properties": {
                    "category": f.category,
                    "priorityScore": f.priority_score,
                    "priorityTier": f.priority_tier,
                }
            })
        })
        .collect();
    Ok(Json(build_sarif_export(&project.slug, &results)))
}

// -------------------------------------------------------------------------------------------------
// Findings Management, Prioritization & Remediation

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingsQuery {
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
}

pub async fn list_security_findings(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    Query(q): Query<FindingsQuery>,
) -> ApiResult<Json<Vec<SecurityFinding>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(
        state
            .store
            .list_security_findings(project.id, q.category, q.severity, q.status)
            .await?,
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateFindingInput {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub priority_tier: Option<String>,
    #[serde(default)]
    pub priority_score: Option<f64>,
    #[serde(default)]
    pub assignee_id: Option<i64>,
    #[serde(default)]
    pub resolution_note: Option<String>,
}

pub async fn update_security_finding(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<UpdateFindingInput>,
) -> ApiResult<Json<SecurityFinding>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if let Some(st) = &input.status
        && !matches!(
            st.as_str(),
            "open" | "in_progress" | "resolved" | "suppressed" | "false_positive"
        )
    {
        return Err(ApiError::bad_request("invalid finding status"));
    }
    if let Some(t) = &input.priority_tier
        && !matches!(t.as_str(), "P0" | "P1" | "P2" | "P3")
    {
        return Err(ApiError::bad_request(
            "priorityTier must be P0, P1, P2, or P3",
        ));
    }
    let updated = state
        .store
        .update_security_finding(
            project.id,
            id,
            input.status.clone(),
            input.priority_tier.clone(),
            input.priority_score,
            input.assignee_id,
            input.resolution_note.clone(),
        )
        .await?;
    audit_sec(
        &state,
        project.id,
        user.0.as_ref(),
        "finding_triaged",
        "finding",
        &id.to_string(),
        json!({
            "status": updated.status,
            "priorityTier": updated.priority_tier,
            "resolutionNote": updated.resolution_note,
        }),
    )
    .await;
    Ok(Json(updated))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemediateFindingInput {
    #[serde(default = "default_true")]
    pub mark_resolved: bool,
    #[serde(default)]
    pub resolution_note: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemediationResult {
    pub finding: SecurityFinding,
    pub remediation_steps: Vec<String>,
    pub patch: String,
}

pub async fn remediate_security_finding(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    body: Option<Json<RemediateFindingInput>>,
) -> ApiResult<Json<RemediationResult>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let f = state.store.get_security_finding(project.id, id).await?;
    let mark_resolved = body.as_ref().is_none_or(|b| b.mark_resolved);
    let note = body
        .as_ref()
        .map(|b| b.resolution_note.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if f.remediation_summary.is_empty() {
                "Remediation applied".into()
            } else {
                f.remediation_summary.clone()
            }
        });

    let steps = vec![
        format!(
            "Locate `{}` around line {}.",
            f.file_path,
            f.start_line.max(1)
        ),
        f.remediation_summary.clone(),
        "Re-run Bytewharf STO scan to confirm finding closure.".into(),
    ];
    let patch = f.remediation_patch.clone();

    let next_status = if mark_resolved {
        "resolved"
    } else {
        "in_progress"
    };
    let updated = state
        .store
        .update_security_finding(
            project.id,
            id,
            Some(next_status.into()),
            None,
            None,
            user.0.as_ref().map(|u| u.id),
            Some(note.clone()),
        )
        .await?;

    audit_sec(
        &state,
        project.id,
        user.0.as_ref(),
        "finding_remediated",
        "finding",
        &id.to_string(),
        json!({ "ruleId": updated.rule_id, "status": updated.status, "note": note }),
    )
    .await;

    Ok(Json(RemediationResult {
        finding: updated,
        remediation_steps: steps,
        patch,
    }))
}

// -------------------------------------------------------------------------------------------------
// Security Dashboard, Audit Trail & Compliance Reporting

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityDashboard {
    pub total_open: usize,
    pub total_resolved: usize,
    pub total_suppressed: usize,
    pub overall_risk_score: f64,
    pub mttr_hours: f64,
    pub gate_passing: bool,
    pub by_severity: BTreeMap<String, usize>,
    pub by_category: BTreeMap<String, usize>,
    pub by_priority_tier: BTreeMap<String, usize>,
    pub top_risky_files: Vec<Value>,
    pub recent_scans: Vec<SecurityScanRun>,
    pub active_policies: usize,
}

pub async fn security_dashboard(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<SecurityDashboard>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let findings = state
        .store
        .list_security_findings(project.id, None, None, None)
        .await?;
    let policies = state.store.list_security_policies(project.id).await?;
    let scans = state.store.list_security_scan_runs(project.id).await?;
    let gate = evaluate_findings_against_policies(&policies, &findings);

    let mut total_open = 0usize;
    let mut total_resolved = 0usize;
    let mut total_suppressed = 0usize;
    let mut by_severity = BTreeMap::new();
    let mut by_category = BTreeMap::new();
    let mut by_priority_tier = BTreeMap::new();
    let mut file_scores: BTreeMap<String, (usize, f64)> = BTreeMap::new();
    let mut resolved_durations_ms = Vec::new();
    let mut open_score_sum = 0.0f64;

    for f in &findings {
        match f.status.as_str() {
            "open" | "in_progress" => {
                total_open += 1;
                open_score_sum += f.priority_score;
                *by_severity.entry(f.severity.clone()).or_insert(0) += 1;
                *by_category.entry(f.category.clone()).or_insert(0) += 1;
                *by_priority_tier.entry(f.priority_tier.clone()).or_insert(0) += 1;
                if !f.file_path.is_empty() {
                    let e = file_scores.entry(f.file_path.clone()).or_insert((0, 0.0));
                    e.0 += 1;
                    e.1 += f.priority_score;
                }
            }
            "resolved" => {
                total_resolved += 1;
                if let Some(ra) = f.resolved_at {
                    resolved_durations_ms.push((ra - f.first_seen_at).max(0) as f64);
                }
            }
            "suppressed" | "false_positive" => {
                total_suppressed += 1;
            }
            _ => {}
        }
    }

    let mut top_files: Vec<(String, usize, f64)> = file_scores
        .into_iter()
        .map(|(p, (c, s))| (p, c, s))
        .collect();
    top_files.sort_by(|a, b| b.2.total_cmp(&a.2));
    let top_risky_files: Vec<Value> = top_files
        .into_iter()
        .take(5)
        .map(|(file, count, score)| json!({ "filePath": file, "openCount": count, "riskWeight": score }))
        .collect();

    let mttr_hours = if resolved_durations_ms.is_empty() {
        0.0
    } else {
        (resolved_durations_ms.iter().sum::<f64>() / resolved_durations_ms.len() as f64)
            / 3_600_000.0
    };
    let overall_risk_score = if total_open == 0 {
        0.0
    } else {
        (open_score_sum / total_open as f64).min(100.0)
    };

    Ok(Json(SecurityDashboard {
        total_open,
        total_resolved,
        total_suppressed,
        overall_risk_score,
        mttr_hours,
        gate_passing: gate.passed,
        by_severity,
        by_category,
        by_priority_tier,
        top_risky_files,
        recent_scans: scans.into_iter().take(10).collect(),
        active_policies: policies.iter().filter(|p| p.enabled).count(),
    }))
}

pub async fn list_security_audit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<SecurityAuditEvent>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_security_audit(project.id).await?))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ComplianceReportInput {
    pub framework: String,
}

pub async fn list_compliance_reports(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<SecurityComplianceReport>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_compliance_reports(project.id).await?))
}

pub async fn generate_compliance_report(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<ComplianceReportInput>,
) -> ApiResult<(StatusCode, Json<SecurityComplianceReport>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if !matches!(
        input.framework.as_str(),
        "soc2" | "iso27001" | "owasp-top10" | "nist-800-53" | "pci-dss"
    ) {
        return Err(ApiError::bad_request(
            "framework must be soc2, iso27001, owasp-top10, nist-800-53, or pci-dss",
        ));
    }

    let findings = state
        .store
        .list_security_findings(project.id, None, None, None)
        .await?;
    let policies = state.store.list_security_policies(project.id).await?;
    let scans = state.store.list_security_scan_runs(project.id).await?;

    let mut open_by_cat = BTreeMap::new();
    let mut open_secrets = 0usize;
    for f in findings
        .iter()
        .filter(|f| matches!(f.status.as_str(), "open" | "in_progress"))
    {
        *open_by_cat.entry(f.category.clone()).or_insert(0) += 1;
        if f.category == "secret" {
            open_secrets += 1;
        }
    }

    let eval: ComplianceEvaluation = evaluate_compliance(
        &input.framework,
        &open_by_cat,
        open_secrets,
        policies.iter().filter(|p| p.enabled).count(),
        scans.len(),
    );
    let report_val = serde_json::to_value(&eval).map_err(ApiError::internal)?;
    let rec = state
        .store
        .insert_compliance_report(
            project.id,
            &eval.framework,
            &eval.overall_status,
            eval.pass_rate,
            eval.controls_passed,
            eval.controls_total,
            report_val,
            user.0.as_ref().map(|u| u.id),
        )
        .await?;

    audit_sec(
        &state,
        project.id,
        user.0.as_ref(),
        "compliance_report_generated",
        "compliance_report",
        &rec.id.to_string(),
        json!({
            "framework": rec.framework,
            "overallStatus": rec.overall_status,
            "passRate": rec.pass_rate,
        }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(rec)))
}

#[derive(Deserialize)]
pub struct ExportQuery {
    #[serde(default)]
    pub format: String,
}

pub async fn export_compliance_report(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
    Query(q): Query<ExportQuery>,
) -> ApiResult<Response> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let rec = state.store.get_compliance_report(project.id, id).await?;
    if q.format.eq_ignore_ascii_case("markdown") || q.format.eq_ignore_ascii_case("md") {
        let eval = ComplianceEvaluation {
            framework: rec.framework.clone(),
            overall_status: rec.overall_status.clone(),
            pass_rate: rec.pass_rate,
            controls_passed: rec.controls_passed,
            controls_total: rec.controls_total,
            controls: rec
                .report
                .get("controls")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .map(|c| crate::scanners::ComplianceControl {
                            control_id: c["controlId"].as_str().unwrap_or("").into(),
                            title: c["title"].as_str().unwrap_or("").into(),
                            status: c["status"].as_str().unwrap_or("").into(),
                            open_findings_count: c["openFindingsCount"].as_u64().unwrap_or(0)
                                as usize,
                            evidence: c["evidence"].as_str().unwrap_or("").into(),
                        })
                        .collect()
                })
                .unwrap_or_default(),
        };
        let md = render_compliance_markdown(&eval, &project.slug);
        return Ok((
            [
                (
                    header::CONTENT_TYPE,
                    "text/markdown; charset=utf-8".to_string(),
                ),
                (
                    header::CONTENT_DISPOSITION,
                    format!(
                        "attachment; filename=\"compliance-{}-{id}.md\"",
                        rec.framework
                    ),
                ),
            ],
            md,
        )
            .into_response());
    }
    Ok(Json(rec).into_response())
}

//! HTTP handlers for external secret connectors and versioned, policy-guarded secrets.

use std::collections::{BTreeSet, HashMap};

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::{ApiResult, char_len, load_project};
use super::identity::require_org;
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_slug};
use crate::access::Perm;
use crate::connectors::{self, validate_config};
use crate::store::{
    ConnectorInput, SecretConnector, SecretDetailMeta, SecretPolicy, SecretUpsert, StoreError,
};

const CONNECTOR_SECRET_CONTEXT: &str = "bytewharf secret connector auth";

pub(super) fn secret_context(project_id: i64, name: &str) -> String {
    format!("bytewharf secret / project {project_id} / {name}")
}

fn connector_secret(state: &AppState, c: &SecretConnector) -> ApiResult<String> {
    match &c.secret {
        Some(sealed) if !sealed.is_empty() => {
            let plain = state
                .secrets
                .open(sealed, CONNECTOR_SECRET_CONTEXT)
                .map_err(ApiError::internal)?;
            String::from_utf8(plain).map_err(ApiError::internal)
        }
        _ => Ok(String::new()),
    }
}

fn connector_error(e: StoreError) -> ApiError {
    match e {
        StoreError::Conflict => {
            ApiError::new(StatusCode::CONFLICT, "a connector with that id exists")
        }
        StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "connector not found"),
        other => other.into(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ConnectorBody {
    slug: String,
    name: String,
    kind: String,
    auth_mode: String,
    #[serde(default)]
    config: Value,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default = "yes")]
    enabled: bool,
}

fn yes() -> bool {
    true
}

/// A stored credential is only ever sent where it was first configured to go: changing a
/// connector's settings (its address, endpoint, account, ...) needs the secret entered again.
fn require_secret_for_new_settings(
    existing: &SecretConnector,
    input: &ConnectorInput,
) -> ApiResult<()> {
    if existing.has_secret
        && input.secret.is_none()
        && (existing.config != input.config || existing.auth_mode != input.auth_mode)
    {
        return Err(ApiError::bad_request(
            "enter the secret again when changing a connector's settings",
        ));
    }
    Ok(())
}

/// An external secret's path within its connector (`path#key`): no `..` segments, no leading
/// `/`, no escapes, so it cannot step outside the place the connector is meant to read from.
fn check_external_ref(r: &str) -> ApiResult<()> {
    let r = r.trim();
    if r.len() > 512
        || r.starts_with('/')
        || r.contains(['\\', '%', '?'])
        || r.chars().any(char::is_control)
        || r.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err(ApiError::bad_request(
            "externalRef must be a relative path (with an optional #key) without '..', '%', '?' or backslashes",
        ));
    }
    Ok(())
}

fn build_connector_input(
    state: &AppState,
    project_id: Option<i64>,
    body: ConnectorBody,
) -> ApiResult<ConnectorInput> {
    let slug = body.slug.trim().to_lowercase();
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request(
            "connector ids are 1-63 lowercase letters, digits, '.', '-' or '_'",
        ));
    }
    let name = body.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request("names are 1-100 characters"));
    }
    let config = validate_config(
        &body.kind,
        &body.auth_mode,
        &body.config,
        state.config.remotes_allow_private,
    )
    .map_err(ApiError::bad_request)?;
    Ok(ConnectorInput {
        project_id,
        slug,
        name,
        kind: body.kind,
        auth_mode: body.auth_mode,
        config,
        secret: body
            .secret
            .map(|s| state.secrets.seal(s.as_bytes(), CONNECTOR_SECRET_CONTEXT)),
        enabled: body.enabled,
    })
}

async fn run_connector_test(state: &AppState, c: &SecretConnector) -> ApiResult<Response> {
    let secret = connector_secret(state, c)?;
    let res = connectors::test_connector(
        &c.kind,
        &c.auth_mode,
        &c.config,
        &secret,
        state.config.remotes_allow_private,
    )
    .await;
    let (ok, err) = match &res {
        Ok(()) => (true, String::new()),
        Err(e) => (false, e.0.clone()),
    };
    let updated = state
        .store
        .record_connector_test(c.id, ok, err.clone())
        .await?;
    Ok(Json(json!({ "ok": ok, "error": err, "connector": updated })).into_response())
}

// ---------------------------------------------------------------------------------------------
// Organization connectors

pub async fn list_org_connectors(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<Vec<SecretConnector>>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    Ok(Json(state.store.list_connectors(None).await?))
}

pub async fn create_org_connector(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    JsonBody(body): JsonBody<ConnectorBody>,
) -> ApiResult<(StatusCode, Json<SecretConnector>)> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let input = build_connector_input(&state, None, body)?;
    let c = state
        .store
        .save_connector(None, None, input)
        .await
        .map_err(connector_error)?;
    Ok((StatusCode::CREATED, Json(c)))
}

pub async fn update_org_connector(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    JsonBody(body): JsonBody<ConnectorBody>,
) -> ApiResult<Json<SecretConnector>> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let existing = state.store.connector(id).await.map_err(connector_error)?;
    if existing.project_id.is_some() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "connector not found"));
    }
    if existing.kind != body.kind {
        return Err(ApiError::bad_request("a connector's kind cannot change"));
    }
    let input = build_connector_input(&state, None, body)?;
    require_secret_for_new_settings(&existing, &input)?;
    Ok(Json(
        state
            .store
            .save_connector(Some(id), None, input)
            .await
            .map_err(connector_error)?,
    ))
}

pub async fn delete_org_connector(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    state
        .store
        .delete_connector(id, None)
        .await
        .map_err(connector_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn test_org_connector(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> ApiResult<Response> {
    require_org(&state, &user, Perm::OrgSettingsManage).await?;
    let c = state.store.connector(id).await.map_err(connector_error)?;
    if c.project_id.is_some() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "connector not found"));
    }
    run_connector_test(&state, &c).await
}

// ---------------------------------------------------------------------------------------------
// Project connectors

pub async fn list_project_connectors(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<SecretConnector>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::SecretsManage).await?;
    Ok(Json(state.store.list_connectors(Some(project.id)).await?))
}

pub async fn create_project_connector(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(body): JsonBody<ConnectorBody>,
) -> ApiResult<(StatusCode, Json<SecretConnector>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::SecretsManage).await?;
    let input = build_connector_input(&state, Some(project.id), body)?;
    let c = state
        .store
        .save_connector(None, Some(project.id), input)
        .await
        .map_err(connector_error)?;
    Ok((StatusCode::CREATED, Json(c)))
}

pub async fn update_project_connector(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(body): JsonBody<ConnectorBody>,
) -> ApiResult<Json<SecretConnector>> {
    let (project, _) = load_project(&state, &user, &project, Perm::SecretsManage).await?;
    let existing = state.store.connector(id).await.map_err(connector_error)?;
    if existing.project_id != Some(project.id) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "connector not found"));
    }
    if existing.kind != body.kind {
        return Err(ApiError::bad_request("a connector's kind cannot change"));
    }
    let input = build_connector_input(&state, Some(project.id), body)?;
    require_secret_for_new_settings(&existing, &input)?;
    Ok(Json(
        state
            .store
            .save_connector(Some(id), Some(project.id), input)
            .await
            .map_err(connector_error)?,
    ))
}

pub async fn delete_project_connector(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::SecretsManage).await?;
    state
        .store
        .delete_connector(id, Some(project.id))
        .await
        .map_err(connector_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn test_project_connector(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Response> {
    let (project, _) = load_project(&state, &user, &project, Perm::SecretsManage).await?;
    let c = state.store.connector(id).await.map_err(connector_error)?;
    if c.project_id.is_some() && c.project_id != Some(project.id) {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "connector not found"));
    }
    run_connector_test(&state, &c).await
}

// ---------------------------------------------------------------------------------------------
// Project secrets (versioning, rotation, access policies, external references)

pub async fn list_secrets(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<SecretDetailMeta>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::SecretsManage).await?;
    Ok(Json(state.store.list_secret_details(project.id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SecretInput {
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    note: String,
    /// Rotation interval in days; `Some(0)` or `Some(None)` clears it.
    #[serde(default)]
    rotate_every_days: Option<Option<i64>>,
    /// Slug of an external connector; `Some("")` or `Some(None)` clears it.
    #[serde(default)]
    connector: Option<Option<String>>,
    #[serde(default)]
    external_ref: Option<String>,
    #[serde(default)]
    policy: Option<SecretPolicy>,
}

fn check_secret_name(name: &str) -> ApiResult<()> {
    let valid_name = name.len() <= 128
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid_name {
        return Err(ApiError::bad_request(
            "secret names use letters, digits and _, and do not start with a digit",
        ));
    }
    Ok(())
}

fn check_secret_value(v: &str) -> ApiResult<()> {
    if v.is_empty() || v.len() > 64 * 1024 {
        return Err(ApiError::bad_request("a secret must be 1 byte to 64 KiB"));
    }
    Ok(())
}

pub async fn set_secret(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, name)): Path<(String, String)>,
    JsonBody(input): JsonBody<SecretInput>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::SecretsManage).await?;
    check_secret_name(&name)?;
    let actor = user
        .0
        .as_ref()
        .map(|u| u.username.clone())
        .unwrap_or_default();
    let ciphertext = match &input.value {
        Some(v) => {
            check_secret_value(v)?;
            Some(
                state
                    .secrets
                    .seal(v.as_bytes(), &secret_context(project.id, &name)),
            )
        }
        None => None,
    };
    let connector_id = match input.connector {
        None => None,
        Some(None) => Some(None),
        Some(Some(slug)) if slug.trim().is_empty() => Some(None),
        Some(Some(slug)) => {
            let conn = state
                .store
                .connector_for_project(project.id, slug.trim().to_string())
                .await
                .map_err(|_| ApiError::bad_request(format!("no connector {slug:?}")))?;
            Some(Some(conn.id))
        }
    };
    if let Some(Some(days)) = input.rotate_every_days
        && days < 0
    {
        return Err(ApiError::bad_request(
            "rotation interval must be non-negative",
        ));
    }
    if let Some(r) = input.external_ref.as_deref() {
        check_external_ref(r)?;
    }
    let existing = state.store.secret_meta(project.id, name.clone()).await.ok();
    let final_connector = match connector_id {
        Some(c) => c,
        None => existing.as_ref().and_then(|e| e.connector_id),
    };
    if final_connector.is_some()
        && input
            .external_ref
            .as_deref()
            .or_else(|| existing.as_ref().map(|e| e.external_ref.as_str()))
            .is_none_or(|r| r.trim().is_empty())
    {
        return Err(ApiError::bad_request(
            "set externalRef when backing a secret with a connector",
        ));
    }
    if existing.is_none() && ciphertext.is_none() && final_connector.is_none() {
        return Err(ApiError::bad_request(
            "give a secret value or choose an external connector",
        ));
    }
    if char_len(&input.note) > 200 {
        return Err(ApiError::bad_request("note is too long"));
    }

    state
        .store
        .upsert_secret_v2(SecretUpsert {
            project_id: project.id,
            name,
            ciphertext,
            note: input.note,
            actor,
            rotate_every_days: input.rotate_every_days,
            connector_id,
            external_ref: input.external_ref,
            policy: input.policy,
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_secret(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, name)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::SecretsManage).await?;
    state
        .store
        .delete_secret_v2(project.id, name)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "secret not found"),
            other => other.into(),
        })?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_secret_versions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, name)): Path<(String, String)>,
) -> ApiResult<Response> {
    let (project, _) = load_project(&state, &user, &project, Perm::SecretsManage).await?;
    let versions = state
        .store
        .list_secret_versions(project.id, name)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "secret not found"),
            other => other.into(),
        })?;
    Ok(Json(versions).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackInput {
    version: i64,
}

pub async fn rollback_secret(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, name)): Path<(String, String)>,
    JsonBody(input): JsonBody<RollbackInput>,
) -> ApiResult<Json<SecretDetailMeta>> {
    let (project, _) = load_project(&state, &user, &project, Perm::SecretsManage).await?;
    let meta = state
        .store
        .rollback_secret(project.id, name, input.version)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => {
                ApiError::new(StatusCode::NOT_FOUND, "secret or version not found")
            }
            other => other.into(),
        })?;
    Ok(Json(meta))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateInput {
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    generate: bool,
    #[serde(default)]
    note: String,
}

pub async fn rotate_secret(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, name)): Path<(String, String)>,
    JsonBody(input): JsonBody<RotateInput>,
) -> ApiResult<Json<SecretDetailMeta>> {
    let (project, _) = load_project(&state, &user, &project, Perm::SecretsManage).await?;
    let existing = state
        .store
        .secret_meta(project.id, name.clone())
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "secret not found"),
            other => other.into(),
        })?;
    let actor = user
        .0
        .as_ref()
        .map(|u| u.username.clone())
        .unwrap_or_default();

    if existing.connector_id.is_some() && input.value.is_none() && !input.generate {
        let resolved = state
            .store
            .resolve_stored_secrets(project.id, vec![name.clone()])
            .await?;
        let Some(entry) = resolved.into_iter().next() else {
            return Err(ApiError::new(StatusCode::NOT_FOUND, "secret not found"));
        };
        let conn = entry
            .connector
            .ok_or_else(|| ApiError::bad_request("external connector no longer exists"))?;
        let auth = connector_secret(&state, &conn)?;
        connectors::fetch_secret(
            &conn.kind,
            &conn.auth_mode,
            &conn.config,
            &auth,
            &entry.external_ref,
            state.config.remotes_allow_private,
        )
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, e.0))?;
        return Ok(Json(
            state.store.touch_secret_rotation(project.id, name).await?,
        ));
    }

    let new_value = if input.generate {
        let mut bytes = [0u8; 32];
        rand::fill(&mut bytes);
        URL_SAFE_NO_PAD.encode(bytes)
    } else if let Some(v) = input.value {
        check_secret_value(&v)?;
        v
    } else {
        return Err(ApiError::bad_request(
            "provide a new value or set generate: true",
        ));
    };
    let sealed = state
        .secrets
        .seal(new_value.as_bytes(), &secret_context(project.id, &name));
    let note = if input.note.is_empty() {
        "Rotated".to_string()
    } else {
        input.note
    };
    let meta = state
        .store
        .upsert_secret_v2(SecretUpsert {
            project_id: project.id,
            name,
            ciphertext: Some(sealed),
            note,
            actor,
            rotate_every_days: None,
            connector_id: Some(None),
            external_ref: Some(String::new()),
            policy: None,
        })
        .await?;
    Ok(Json(meta))
}

/// Resolves all secrets needed by a job, enforcing each secret's access policy and fetching
/// external connector values on demand.
pub(super) async fn resolve_job_secrets(
    state: &AppState,
    project_id: i64,
    repo_slug: &str,
    branch: &str,
    event: &str,
    wanted: Vec<String>,
) -> ApiResult<HashMap<String, String>> {
    let unique: Vec<String> = wanted
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let stored = state
        .store
        .resolve_stored_secrets(project_id, unique)
        .await?;
    let mut out = HashMap::new();
    for s in stored {
        if !s.policy.allows(repo_slug, branch, event) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                format!(
                    "secret {} is not allowed for {repo_slug} on branch {branch} (event {event})",
                    s.name
                ),
            ));
        }
        let plain = if let Some(conn) = &s.connector {
            if !conn.enabled {
                return Err(ApiError::bad_request(format!(
                    "connector {} for secret {} is disabled",
                    conn.slug, s.name
                )));
            }
            let auth = connector_secret(state, conn)?;
            connectors::fetch_secret(
                &conn.kind,
                &conn.auth_mode,
                &conn.config,
                &auth,
                &s.external_ref,
                state.config.remotes_allow_private,
            )
            .await
            .map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    format!(
                        "could not read secret {} from {}: {}",
                        s.name, conn.slug, e.0
                    ),
                )
            })?
        } else {
            if s.ciphertext.is_empty() {
                return Err(ApiError::bad_request(format!(
                    "secret {} has no value and its connector was removed",
                    s.name
                )));
            }
            let bytes = state
                .secrets
                .open(&s.ciphertext, &secret_context(project_id, &s.name))
                .map_err(ApiError::internal)?;
            String::from_utf8_lossy(&bytes).into_owned()
        };
        out.insert(s.name, plain);
    }
    Ok(out)
}

//! HTTP handlers for Phase 24 Database DevOps.

use std::path::PathBuf;

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::api::{ApiResult, char_len, load_project};
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_slug};
use crate::access::Perm;
use crate::db_devops::{
    MigrationTestReport, SchemaDriftDiff, SchemaSnapshot, SqlValidationReport, diff_schemas,
    execute_sqlite_migration, introspect_sqlite_file, run_sandbox_migration_test,
    validate_migration_sql,
};
use crate::store::{DbAuditEvent, DbDeployment, DbEnvironment, DbPipeline, DbSchemaVersion, User};

fn db_file_path(state: &AppState, project_id: i64, env_id: i64) -> PathBuf {
    state
        .config
        .db_devops_dir()
        .join(project_id.to_string())
        .join(format!("env-{env_id}.db"))
}

async fn audit_db(
    state: &AppState,
    project_id: i64,
    db_env_id: Option<i64>,
    user: Option<&User>,
    action: &str,
    target_version: &str,
    details: Value,
) {
    let uname = user.map_or_else(|| "system".into(), |u| u.username.clone());
    if let Err(e) = state
        .store
        .record_db_audit(
            project_id,
            db_env_id,
            user.map(|u| u.id),
            uname,
            action,
            target_version,
            details,
        )
        .await
    {
        tracing::warn!("record_db_audit failed: {e}");
    }
}

// -------------------------------------------------------------------------------------------------
// Database Environments & Schema Introspection

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateDbEnvInput {
    #[serde(default)]
    pub slug: Option<String>,
    pub name: String,
    #[serde(default = "default_sqlite")]
    pub dialect: String,
    #[serde(default)]
    pub environment_id: Option<i64>,
    #[serde(default = "default_managed")]
    pub connection_mode: String,
    #[serde(default)]
    pub connection_url: String,
    #[serde(default)]
    pub requires_approval: bool,
    #[serde(default = "default_true")]
    pub auto_rollback: bool,
}

fn default_sqlite() -> String {
    "sqlite".into()
}
fn default_managed() -> String {
    "managed_sqlite".into()
}
fn default_true() -> bool {
    true
}

pub async fn list_db_environments(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<DbEnvironment>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_db_environments(project.id).await?))
}

pub async fn create_db_environment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateDbEnvInput>,
) -> ApiResult<(StatusCode, Json<DbEnvironment>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if input.name.trim().is_empty() || char_len(&input.name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    if !matches!(
        input.dialect.as_str(),
        "sqlite" | "postgres" | "mysql" | "sqlserver"
    ) {
        return Err(ApiError::bad_request("invalid database dialect"));
    }
    if !matches!(
        input.connection_mode.as_str(),
        "managed_sqlite" | "external_http"
    ) {
        return Err(ApiError::bad_request("invalid connectionMode"));
    }
    let slug = input
        .slug
        .unwrap_or_else(|| input.name.trim().to_ascii_lowercase().replace(' ', "-"));
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request("invalid environment slug"));
    }
    let env = state
        .store
        .create_db_environment(
            project.id,
            slug,
            input.name.trim().to_string(),
            input.dialect,
            input.environment_id,
            input.connection_mode,
            input.connection_url.trim().to_string(),
            input.requires_approval,
            input.auto_rollback,
        )
        .await?;
    audit_db(
        &state,
        project.id,
        Some(env.id),
        user.0.as_ref(),
        "environment_created",
        "",
        json!({ "name": env.name, "dialect": env.dialect }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(env)))
}

pub async fn delete_db_environment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    state.store.delete_db_environment(project.id, id).await?;
    let _ = tokio::fs::remove_file(db_file_path(&state, project.id, id)).await;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_db_schema(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<SchemaSnapshot>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let env = state.store.get_db_environment(project.id, id).await?;
    let snap = introspect_sqlite_file(&db_file_path(&state, project.id, env.id))
        .map_err(ApiError::internal)?;
    Ok(Json(snap))
}

// -------------------------------------------------------------------------------------------------
// Schema Versioning, Validation & Sandbox Migration Testing

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ValidateSqlInput {
    pub up_sql: String,
    #[serde(default)]
    pub down_sql: String,
    #[serde(default)]
    pub allow_destructive: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSchemaVersionInput {
    pub version: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub up_sql: String,
    #[serde(default)]
    pub down_sql: String,
    #[serde(default)]
    pub test_sql: String,
    #[serde(default)]
    pub allow_destructive: bool,
}

pub async fn validate_sql(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<ValidateSqlInput>,
) -> ApiResult<Json<SqlValidationReport>> {
    let (_project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(validate_migration_sql(
        &input.up_sql,
        &input.down_sql,
        input.allow_destructive,
    )))
}

pub async fn list_schema_versions(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<DbSchemaVersion>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_db_schema_versions(project.id).await?))
}

pub async fn create_schema_version(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateSchemaVersionInput>,
) -> ApiResult<(StatusCode, Json<DbSchemaVersion>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if input.version.trim().is_empty() || input.name.trim().is_empty() {
        return Err(ApiError::bad_request("version and name are required"));
    }
    let report = validate_migration_sql(&input.up_sql, &input.down_sql, input.allow_destructive);
    let rec = state
        .store
        .create_db_schema_version(
            project.id,
            input.version.trim().to_string(),
            input.name.trim().to_string(),
            input.description.trim().to_string(),
            input.up_sql,
            input.down_sql,
            input.test_sql,
            report.checksum_sha256,
            report.status,
            serde_json::to_value(&report.issues).unwrap_or(json!([])),
            input.allow_destructive,
            user.0.as_ref().map(|u| u.id),
        )
        .await?;
    audit_db(
        &state,
        project.id,
        None,
        user.0.as_ref(),
        "version_created",
        &rec.version,
        json!({ "name": rec.name, "validationStatus": rec.validation_status }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(rec)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TestMigrationInput {
    #[serde(default)]
    pub db_env_id: Option<i64>,
}

pub async fn test_schema_version(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, vid)): Path<(String, i64)>,
    body: Option<Json<TestMigrationInput>>,
) -> ApiResult<Json<MigrationTestReport>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let ver = state.store.get_db_schema_version(project.id, vid).await?;
    let src_path = if let Some(eid) = body.and_then(|b| b.0.db_env_id) {
        let env = state.store.get_db_environment(project.id, eid).await?;
        Some(db_file_path(&state, project.id, env.id))
    } else {
        None
    };
    let report = run_sandbox_migration_test(
        src_path.as_deref(),
        &ver.up_sql,
        &ver.down_sql,
        &ver.test_sql,
    );
    audit_db(
        &state,
        project.id,
        None,
        user.0.as_ref(),
        "migration_tested",
        &ver.version,
        json!({ "passed": report.passed, "rollbackVerified": report.rollback_verified }),
    )
    .await;
    Ok(Json(report))
}

// -------------------------------------------------------------------------------------------------
// Deployments, Approvals, Rollback & Pipeline Release Orchestration

async fn apply_to_env(
    state: &AppState,
    project_id: i64,
    env: &DbEnvironment,
    ver: &DbSchemaVersion,
    pipeline_id: Option<i64>,
    actor: Option<&User>,
    bypass_approval: bool,
) -> ApiResult<DbDeployment> {
    let validation = validate_migration_sql(&ver.up_sql, &ver.down_sql, ver.allow_destructive);
    if validation.status == "blocked" {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "migration failed validation checks",
        ));
    }
    let test_report = run_sandbox_migration_test(
        Some(&db_file_path(state, project_id, env.id)),
        &ver.up_sql,
        &ver.down_sql,
        &ver.test_sql,
    );
    let vr_val = serde_json::to_value(&validation).unwrap_or(json!({}));
    let tr_val = serde_json::to_value(&test_report).unwrap_or(json!({}));

    if env.requires_approval && !bypass_approval {
        let dep = state
            .store
            .insert_db_deployment(
                project_id,
                env.id,
                ver.id,
                pipeline_id,
                ver.version.clone(),
                "up",
                "pending_approval",
                vr_val,
                tr_val,
                0,
                0,
                String::new(),
                actor.map(|u| u.id),
                None,
            )
            .await?;
        audit_db(
            state,
            project_id,
            Some(env.id),
            actor,
            "deployment_requested",
            &ver.version,
            json!({ "deploymentId": dep.id, "environment": env.slug }),
        )
        .await;
        return Ok(dep);
    }

    let path = db_file_path(state, project_id, env.id);
    let started = crate::store::now_millis();
    match execute_sqlite_migration(&path, &ver.up_sql) {
        Ok((snap, rows)) => {
            let dur = (crate::store::now_millis() - started).max(0);
            let snap_val = serde_json::to_value(&snap).unwrap_or(json!({}));
            state
                .store
                .update_db_environment_state(
                    env.id,
                    Some(ver.version.clone()),
                    Some(snap_val),
                    "healthy",
                )
                .await?;
            let dep = state
                .store
                .insert_db_deployment(
                    project_id,
                    env.id,
                    ver.id,
                    pipeline_id,
                    ver.version.clone(),
                    "up",
                    "succeeded",
                    vr_val,
                    tr_val,
                    rows,
                    dur,
                    String::new(),
                    actor.map(|u| u.id),
                    if bypass_approval {
                        actor.map(|u| u.id)
                    } else {
                        None
                    },
                )
                .await?;
            audit_db(
                state,
                project_id,
                Some(env.id),
                actor,
                "migration_applied",
                &ver.version,
                json!({ "deploymentId": dep.id, "rowsAffected": rows }),
            )
            .await;
            Ok(dep)
        }
        Err(err) => {
            let dur = (crate::store::now_millis() - started).max(0);
            let status = if env.auto_rollback {
                "rolled_back"
            } else {
                "failed"
            };
            let dep = state
                .store
                .insert_db_deployment(
                    project_id,
                    env.id,
                    ver.id,
                    pipeline_id,
                    ver.version.clone(),
                    "up",
                    status,
                    vr_val,
                    tr_val,
                    0,
                    dur,
                    err.clone(),
                    actor.map(|u| u.id),
                    None,
                )
                .await?;
            audit_db(
                state,
                project_id,
                Some(env.id),
                actor,
                "migration_failed",
                &ver.version,
                json!({ "deploymentId": dep.id, "error": err }),
            )
            .await;
            Ok(dep)
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeployDbInput {
    pub db_env_id: i64,
    pub schema_version_id: i64,
}

pub async fn deploy_db_migration(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<DeployDbInput>,
) -> ApiResult<(StatusCode, Json<DbDeployment>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let env = state
        .store
        .get_db_environment(project.id, input.db_env_id)
        .await?;
    let ver = state
        .store
        .get_db_schema_version(project.id, input.schema_version_id)
        .await?;
    let dep = apply_to_env(&state, project.id, &env, &ver, None, user.0.as_ref(), false).await?;
    Ok((StatusCode::CREATED, Json(dep)))
}

pub async fn approve_db_deployment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<DbDeployment>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesApprove).await?;
    let dep = state.store.get_db_deployment(project.id, id).await?;
    if dep.status != "pending_approval" {
        return Err(ApiError::bad_request("deployment is not pending approval"));
    }
    let env = state
        .store
        .get_db_environment(project.id, dep.db_env_id)
        .await?;
    let ver = state
        .store
        .get_db_schema_version(project.id, dep.schema_version_id)
        .await?;
    let path = db_file_path(&state, project.id, env.id);
    let uid = user.0.as_ref().map(|u| u.id);
    match execute_sqlite_migration(&path, &ver.up_sql) {
        Ok((snap, rows)) => {
            let snap_val = serde_json::to_value(&snap).unwrap_or(json!({}));
            state
                .store
                .update_db_environment_state(
                    env.id,
                    Some(ver.version.clone()),
                    Some(snap_val),
                    "healthy",
                )
                .await?;
            let updated = state
                .store
                .update_db_deployment(dep.id, "succeeded", rows, String::new(), uid)
                .await?;
            audit_db(
                &state,
                project.id,
                Some(env.id),
                user.0.as_ref(),
                "deployment_approved",
                &ver.version,
                json!({ "deploymentId": dep.id }),
            )
            .await;
            Ok(Json(updated))
        }
        Err(err) => {
            let updated = state
                .store
                .update_db_deployment(dep.id, "failed", 0, err, uid)
                .await?;
            Ok(Json(updated))
        }
    }
}

pub async fn reject_db_deployment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, id)): Path<(String, i64)>,
) -> ApiResult<Json<DbDeployment>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::PipelinesApprove).await?;
    let dep = state.store.get_db_deployment(project.id, id).await?;
    let uid = user.0.as_ref().map(|u| u.id);
    let updated = state
        .store
        .update_db_deployment(dep.id, "rejected", 0, "rejected by approver".into(), uid)
        .await?;
    audit_db(
        &state,
        project.id,
        Some(dep.db_env_id),
        user.0.as_ref(),
        "deployment_rejected",
        &dep.version,
        json!({ "deploymentId": dep.id }),
    )
    .await;
    Ok(Json(updated))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RollbackDbInput {
    #[serde(default)]
    pub target_version: Option<String>,
}

pub async fn rollback_db_environment(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, env_id)): Path<(String, i64)>,
    body: Option<Json<RollbackDbInput>>,
) -> ApiResult<Json<DbDeployment>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let env = state.store.get_db_environment(project.id, env_id).await?;
    let ver_str = body
        .and_then(|b| b.0.target_version)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| env.current_version.clone());
    if ver_str.is_empty() {
        return Err(ApiError::bad_request("no version applied to roll back"));
    }
    let ver = state
        .store
        .find_db_schema_by_version(project.id, &ver_str)
        .await?;
    if ver.down_sql.trim().is_empty() {
        return Err(ApiError::bad_request(
            "schema version has no downSql script",
        ));
    }
    let path = db_file_path(&state, project.id, env.id);
    let (snap, rows) =
        execute_sqlite_migration(&path, &ver.down_sql).map_err(ApiError::bad_request)?;
    let snap_val = serde_json::to_value(&snap).unwrap_or(json!({}));
    state
        .store
        .update_db_environment_state(env.id, Some(String::new()), Some(snap_val), "healthy")
        .await?;
    let dep = state
        .store
        .insert_db_deployment(
            project.id,
            env.id,
            ver.id,
            None,
            ver.version.clone(),
            "down",
            "rolled_back",
            json!({}),
            json!({}),
            rows,
            0,
            String::new(),
            user.0.as_ref().map(|u| u.id),
            user.0.as_ref().map(|u| u.id),
        )
        .await?;
    audit_db(
        &state,
        project.id,
        Some(env.id),
        user.0.as_ref(),
        "rollback_executed",
        &ver.version,
        json!({ "deploymentId": dep.id }),
    )
    .await;
    Ok(Json(dep))
}

// -------------------------------------------------------------------------------------------------
// Pipelines & Release Orchestration

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateDbPipelineInput {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub stages: Vec<i64>,
    #[serde(default = "default_true")]
    pub require_tests: bool,
    #[serde(default = "default_true")]
    pub stop_on_drift: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrchestrateInput {
    pub schema_version_id: i64,
}

pub async fn list_db_pipelines(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<DbPipeline>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_db_pipelines(project.id).await?))
}

pub async fn create_db_pipeline(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
    JsonBody(input): JsonBody<CreateDbPipelineInput>,
) -> ApiResult<(StatusCode, Json<DbPipeline>)> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    if input.name.trim().is_empty() || input.stages.is_empty() {
        return Err(ApiError::bad_request(
            "name and at least one stage env required",
        ));
    }
    for eid in &input.stages {
        state.store.get_db_environment(project.id, *eid).await?;
    }
    let pipe = state
        .store
        .create_db_pipeline(
            project.id,
            input.name.trim().to_string(),
            input.description.trim().to_string(),
            input.stages,
            input.require_tests,
            input.stop_on_drift,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(pipe)))
}

pub async fn orchestrate_db_release(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, pid)): Path<(String, i64)>,
    JsonBody(input): JsonBody<OrchestrateInput>,
) -> ApiResult<Json<Vec<DbDeployment>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::RegistryPush).await?;
    let pipe = state.store.get_db_pipeline(project.id, pid).await?;
    let ver = state
        .store
        .get_db_schema_version(project.id, input.schema_version_id)
        .await?;
    if pipe.require_tests && ver.test_sql.trim().is_empty() {
        return Err(ApiError::bad_request(
            "pipeline requires migration testSql before orchestration",
        ));
    }

    let mut results = Vec::new();
    for env_id in &pipe.stages {
        let env = state.store.get_db_environment(project.id, *env_id).await?;
        if pipe.stop_on_drift && env.status == "drifted" {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!("pipeline halted: environment {} is drifted", env.name),
            ));
        }
        let dep = apply_to_env(
            &state,
            project.id,
            &env,
            &ver,
            Some(pipe.id),
            user.0.as_ref(),
            false,
        )
        .await?;
        let pause = dep.status != "succeeded";
        results.push(dep);
        if pause {
            break;
        }
    }
    Ok(Json(results))
}

// -------------------------------------------------------------------------------------------------
// Drift Detection & Audit Trail

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DriftProbeInput {
    /// Optional out-of-band SQL executed against the managed DB to simulate/reproduce schema drift.
    #[serde(default)]
    pub inject_drift_sql: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DbDriftResult {
    pub drifted: bool,
    pub diffs: Vec<SchemaDriftDiff>,
    pub live_schema: SchemaSnapshot,
}

pub async fn check_db_drift(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project_slug, env_id)): Path<(String, i64)>,
    body: Option<Json<DriftProbeInput>>,
) -> ApiResult<Json<DbDriftResult>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    let env = state.store.get_db_environment(project.id, env_id).await?;
    let path = db_file_path(&state, project.id, env.id);
    if let Some(sql) = body.and_then(|b| b.0.inject_drift_sql)
        && !sql.trim().is_empty()
    {
        execute_sqlite_migration(&path, &sql).map_err(ApiError::bad_request)?;
    }
    let live = introspect_sqlite_file(&path).map_err(ApiError::internal)?;
    let expected: SchemaSnapshot =
        serde_json::from_value(env.schema_snapshot.clone()).unwrap_or_default();
    let diffs = diff_schemas(&expected, &live);
    let drifted = !diffs.is_empty();
    let st = if drifted { "drifted" } else { "healthy" };
    state
        .store
        .update_db_environment_state(env.id, None, None, st)
        .await?;
    state
        .store
        .insert_db_drift_event(
            project.id,
            env.id,
            drifted,
            serde_json::to_value(&diffs).unwrap_or(json!([])),
        )
        .await?;
    audit_db(
        &state,
        project.id,
        Some(env.id),
        user.0.as_ref(),
        "drift_checked",
        &env.current_version,
        json!({ "drifted": drifted, "diffCount": diffs.len() }),
    )
    .await;
    Ok(Json(DbDriftResult {
        drifted,
        diffs,
        live_schema: live,
    }))
}

pub async fn list_db_deployments(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<DbDeployment>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_db_deployments(project.id).await?))
}

pub async fn list_db_audit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project_slug): Path<String>,
) -> ApiResult<Json<Vec<DbAuditEvent>>> {
    let (project, _) = load_project(&state, &user, &project_slug, Perm::Read).await?;
    Ok(Json(state.store.list_db_audit(project.id).await?))
}

//! Recording the audit trail, and reading and checking it.
//!
//! Every API request that changes something is recorded with who made it, the route, the
//! path, the project and the answer's status; request bodies are never stored, since they can
//! hold secrets. Sign-ins and refused sign-ins are recorded explicitly.

use std::net::SocketAddr;

use axum::Json;
use axum::extract::{ConnectInfo, Extension, MatchedPath, Path, Query, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::{ApiResult, load_project};
use super::identity::require_org;
use super::{AppState, CurrentUser};
use crate::access::Perm;
use crate::store::{AuditEvent, AuditFilter, AuditInput, AuditVerification, User};

/// The address a request came from, as the audit layer recorded it from the connection (any
/// value the client sent in that header is removed first).
pub fn client_ip(headers: &HeaderMap) -> String {
    headers
        .get("x-bytewharf-client-ip")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn record(
    state: &AppState,
    actor: Option<&User>,
    action: &str,
    target: &str,
    project_id: Option<i64>,
    ip: &str,
    status: u16,
    details: Value,
) {
    let input = AuditInput {
        actor_id: actor.map(|u| u.id),
        actor: actor
            .map(|u| u.username.clone())
            .unwrap_or_else(|| "anonymous".into()),
        action: action.to_string(),
        target: target.to_string(),
        project_id,
        ip: ip.to_string(),
        status,
        details,
    };
    if let Err(e) = state.store.append_audit(input).await {
        tracing::error!("could not record audit event {action}: {e}");
    }
}

pub(super) async fn record_login(
    state: &AppState,
    user: &User,
    action: &str,
    ip: &str,
    method: &str,
) {
    let status = if action.ends_with("failed") || action.ends_with("refused") {
        401
    } else {
        200
    };
    record(
        state,
        Some(user),
        action,
        &user.username,
        None,
        ip,
        status,
        json!({ "method": method }),
    )
    .await;
}

/// Requests not recorded by the layer: runner traffic (recorded as pipeline activity
/// elsewhere), sign-in endpoints (recorded explicitly, with outcomes), and housekeeping.
fn skipped(path: &str) -> bool {
    path.starts_with("/api/v1/runner/")
        || path.starts_with("/api/v1/sso/")
        || matches!(
            path,
            "/api/v1/auth/login"
                | "/api/v1/auth/login/two-factor"
                | "/api/v1/user/notifications/read"
        )
        || path.ends_with("/pipeline/validate")
}

/// Records every request that changes something.
pub async fn audit_layer(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_default();
    // Handlers read the address from here; a client-sent value is replaced.
    req.headers_mut().remove("x-bytewharf-client-ip");
    if let Ok(v) = ip.parse() {
        req.headers_mut().insert("x-bytewharf-client-ip", v);
    }
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    if matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) || skipped(&path) {
        return next.run(req).await;
    }
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|| path.clone());
    let user = req
        .extensions()
        .get::<CurrentUser>()
        .and_then(|u| u.0.clone());
    let res = next.run(req).await;
    let status = res.status().as_u16();
    if status == 404 && user.is_none() {
        return res;
    }
    let target = path.strip_prefix("/api/v1").unwrap_or(&path).to_string();
    let route = route.strip_prefix("/api/v1").unwrap_or(&route).to_string();
    let project_id = match target
        .strip_prefix("/projects/")
        .and_then(|r| r.split('/').next())
    {
        Some(slug) if !slug.is_empty() => state
            .store
            .project_by_slug(slug.to_string())
            .await
            .ok()
            .map(|p| p.id),
        _ => None,
    };
    let action = format!("{} {}", method.as_str(), route);
    record(
        &state,
        user.as_ref(),
        &action,
        &target,
        project_id,
        &ip,
        status,
        json!({}),
    )
    .await;
    res
}

#[derive(Deserialize)]
pub struct AuditQuery {
    actor: Option<String>,
    action: Option<String>,
    project: Option<String>,
    before: Option<i64>,
    since: Option<i64>,
    limit: Option<i64>,
}

async fn filter(state: &AppState, q: AuditQuery, max: i64) -> ApiResult<AuditFilter> {
    let project_id = match q.project.filter(|p| !p.is_empty()) {
        Some(slug) => Some(
            state
                .store
                .project_by_slug(slug)
                .await
                .map(|p| p.id)
                .unwrap_or(-1),
        ),
        None => None,
    };
    Ok(AuditFilter {
        project_id,
        actor: q.actor.filter(|a| !a.is_empty()),
        action: q.action.filter(|a| !a.is_empty()),
        before: q.before,
        since: q.since,
        limit: q.limit.unwrap_or(100).clamp(1, max),
    })
}

pub async fn org_audit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<Vec<AuditEvent>>> {
    require_org(&state, &user, Perm::OrgAuditRead).await?;
    let f = filter(&state, q, 500).await?;
    Ok(Json(state.store.list_audit(f).await?))
}

pub async fn verify(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResult<Json<AuditVerification>> {
    require_org(&state, &user, Perm::OrgAuditRead).await?;
    Ok(Json(state.store.verify_audit().await?))
}

#[derive(Deserialize)]
pub struct ExportQuery {
    format: Option<String>,
    #[serde(flatten)]
    q: AuditQuery,
}

fn csv_field(s: &str) -> String {
    // Leading formula characters are neutralised so spreadsheets do not run them.
    let s = if s.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// The trail as JSON Lines (with hashes, to check elsewhere) or CSV.
pub async fn export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<ExportQuery>,
) -> ApiResult<Response> {
    require_org(&state, &user, Perm::OrgAuditRead).await?;
    let mut f = filter(&state, q.q, 100_000).await?;
    if f.limit == 100 {
        f.limit = 100_000;
    }
    let events = state.store.list_audit(f).await?;
    let csv = q.format.as_deref() == Some("csv");
    let mut body = String::new();
    if csv {
        body.push_str("id,at,actor,action,target,project,ip,status,hash\n");
    }
    for e in events.iter().rev() {
        if csv {
            body.push_str(&format!(
                "{},{},{},{},{},{},{},{},{}\n",
                e.id,
                e.at,
                csv_field(&e.actor),
                csv_field(&e.action),
                csv_field(&e.target),
                csv_field(e.project.as_deref().unwrap_or("")),
                csv_field(&e.ip),
                e.status,
                e.hash
            ));
        } else {
            body.push_str(&serde_json::to_string(e).unwrap_or_default());
            body.push('\n');
        }
    }
    let (ctype, name) = if csv {
        ("text/csv", "audit.csv")
    } else {
        ("application/x-ndjson", "audit.jsonl")
    };
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, ctype.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        body,
    )
        .into_response())
}

pub async fn project_audit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(slug): Path<String>,
    Query(mut q): Query<AuditQuery>,
) -> ApiResult<Json<Vec<AuditEvent>>> {
    load_project(&state, &user, &slug, Perm::AuditRead).await?;
    q.project = Some(slug);
    let f = filter(&state, q, 500).await?;
    Ok(Json(state.store.list_audit(f).await?))
}

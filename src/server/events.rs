//! Events: what happens in a repository, sent to webhooks, and inbound triggers that start
//! pipelines.
//!
//! Each event is a JSON document POSTed to every active webhook subscribed to it, signed with
//! the webhook's secret (`X-Bytewharf-Signature-256: sha256=<hex HMAC-SHA256 of the body>`).
//! Deliveries are stored first and sent by a background worker, so a slow or failing receiver
//! never holds up a push or merge. Failed attempts are retried with growing delays, then marked
//! failed; any delivery can be sent again.
//!
//! Webhook URLs get the same checks as mirrors (http(s) only, no redirects, public addresses
//! unless the operator allows private ones), and each request connects to the addresses that
//! were checked.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, Semaphore};

use super::api::{ApiResult, char_len, load_project, load_repo, require_user};
use super::{ApiError, AppState, CurrentUser, JsonBody, valid_branch};
use crate::access::Perm;
use crate::auth::{hash_token, new_token};
use crate::gitrepo::{GitError, resolve_url};
use crate::store::{
    AttemptResult, Delivery, PipelineTrigger, PullRequest, Repo, Run, StoreError, User, Webhook,
    WebhookFields, now_millis,
};

/// Events webhooks can subscribe to.
pub const EVENTS: [&str; 6] = [
    "push",
    "pull_request",
    "pull_request_review",
    "pull_request_comment",
    "pipeline",
    "deployment",
];
pub const TRIGGER_TOKEN_PREFIX: &str = "bwh_";
const MAX_ATTEMPTS: i64 = 5;
/// Delay before each retry, by attempt number.
const RETRY_DELAYS_MS: [i64; 4] = [60_000, 5 * 60_000, 30 * 60_000, 2 * 60 * 60_000];
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);
/// The most of a response body kept for the delivery log.
const MAX_RESPONSE_KEPT: usize = 2048;
/// The largest request body an inbound trigger accepts.
const MAX_TRIGGER_PAYLOAD: usize = 64 * 1024;

/// Wakes the delivery worker.
#[derive(Clone, Default)]
pub struct Deliveries(Arc<Notify>);

// ---------------------------------------------------------------------------------------------
// Emitting

/// The parts of a payload that describe a repository.
async fn repository_json(state: &AppState, repo: &Repo) -> Value {
    let label = state.store.repo_label(repo.id).await.unwrap_or_default();
    let project = label.split('/').next().unwrap_or_default().to_string();
    json!({
        "project": project,
        "name": repo.slug,
        "fullName": label,
        "defaultBranch": repo.default_branch,
        "url": format!("{}/{label}", state.config.base_url),
        "cloneUrl": format!("{}/git/{label}.git", state.config.base_url),
    })
}

pub fn pull_request_json(state: &AppState, label: &str, pr: &PullRequest) -> Value {
    json!({
        "number": pr.number,
        "title": pr.title,
        "body": pr.body,
        "state": pr.state.as_str(),
        "sourceBranch": pr.source_branch,
        "targetBranch": pr.target_branch,
        "author": pr.author,
        "mergeSha": pr.merge_sha,
        "url": format!("{}/{label}/pulls/{}", state.config.base_url, pr.number),
    })
}

pub fn run_json(state: &AppState, label: &str, run: &Run) -> Value {
    json!({
        "number": run.number,
        "status": run.status,
        "event": run.event,
        "branch": run.branch,
        "commitSha": run.commit_sha,
        "pullRequest": run.pr_number,
        "error": run.error,
        "url": format!("{}/{label}/pipelines/{}", state.config.base_url, run.number),
    })
}

/// Sends an event about `repo` to the webhooks that want it, in the background. `data` is
/// merged into the payload next to `event`, `action`, `repository` and `sender`.
pub fn emit(
    state: &AppState,
    repo: &Repo,
    event: &'static str,
    action: &str,
    sender: Option<&User>,
    data: Value,
) {
    let state = state.clone();
    let repo = repo.clone();
    let action = action.to_string();
    let sender = sender.map(|u| json!({ "username": u.username }));
    tokio::spawn(async move {
        let mut payload = json!({
            "event": event,
            "action": action,
            "repository": repository_json(&state, &repo).await,
            "sender": sender,
        });
        if let (Some(p), Value::Object(extra)) = (payload.as_object_mut(), data) {
            p.extend(extra);
        }
        match state
            .store
            .queue_deliveries(
                repo.project_id,
                Some(repo.id),
                event.to_string(),
                payload.to_string(),
            )
            .await
        {
            Ok(ids) if !ids.is_empty() => state.deliveries.0.notify_one(),
            Ok(_) => {}
            Err(e) => tracing::error!(repo_id = repo.id, event, "queue webhook deliveries: {e}"),
        }
    });
}

/// Emits a `pull_request` event.
pub async fn emit_pr(
    state: &AppState,
    repo: &Repo,
    pr: &PullRequest,
    action: &str,
    sender: Option<&User>,
) {
    let label = state.store.repo_label(repo.id).await.unwrap_or_default();
    emit(
        state,
        repo,
        "pull_request",
        action,
        sender,
        json!({ "pullRequest": pull_request_json(state, &label, pr) }),
    );
}

/// Emits a `pipeline` event for a run that was queued or finished.
pub async fn emit_run(state: &AppState, run: &Run, action: &str) {
    let Ok(repo) = state.store.repo(run.repo_id).await else {
        return;
    };
    let label = state.store.repo_label(repo.id).await.unwrap_or_default();
    emit(
        state,
        &repo,
        "pipeline",
        action,
        None,
        json!({ "run": run_json(state, &label, run) }),
    );
}

/// Emits a `deployment` webhook event for a project's deployment lifecycle change.
pub fn emit_deployment(state: &AppState, deployment: &crate::store::Deployment, action: &str) {
    let state = state.clone();
    let d = deployment.clone();
    let action = action.to_string();
    tokio::spawn(async move {
        let project_slug = state
            .store
            .project_by_id(d.project_id)
            .await
            .map(|p| p.slug)
            .unwrap_or_default();
        let payload = json!({
            "event": "deployment",
            "action": action,
            "project": project_slug,
            "deployment": d,
        });
        match state
            .store
            .queue_deliveries(
                d.project_id,
                d.repo_id,
                "deployment".into(),
                payload.to_string(),
            )
            .await
        {
            Ok(ids) if !ids.is_empty() => state.deliveries.0.notify_one(),
            Ok(_) => {}
            Err(e) => tracing::error!(deployment_id = d.id, "queue deployment deliveries: {e}"),
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Delivering

/// HMAC-SHA256, as webhook receivers check it.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

fn secret_context(hook_id: i64) -> String {
    format!("webhook {hook_id}")
}

/// Sends due deliveries, a few at a time, whenever woken and every 15 seconds.
pub async fn maintenance(state: AppState) {
    let limit = Arc::new(Semaphore::new(8));
    let mut ticks = 0u64;
    loop {
        let woken = state.deliveries.0.notified();
        match state.store.due_deliveries(now_millis()).await {
            Ok(ids) => {
                for id in ids {
                    let Ok(permit) = limit.clone().acquire_owned().await else {
                        return;
                    };
                    let state = state.clone();
                    tokio::spawn(async move {
                        deliver(&state, id).await;
                        drop(permit);
                    });
                }
            }
            Err(e) => tracing::warn!("list due webhook deliveries: {e}"),
        }
        ticks += 1;
        if ticks.is_multiple_of(5000)
            && let Err(e) = state.store.delete_old_deliveries().await
        {
            tracing::warn!("delete old webhook deliveries: {e}");
        }
        let _ = tokio::time::timeout(Duration::from_secs(15), woken).await;
    }
}

async fn deliver(state: &AppState, id: i64) {
    match state.store.claim_delivery(id, 60_000).await {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => return tracing::warn!(delivery = id, "claim delivery: {e}"),
    }
    let Ok(delivery) = state.store.delivery(id).await else {
        return;
    };
    let result = match state.store.webhook_by_id(delivery.webhook_id).await {
        Ok(hook) if hook.active => attempt(state, &hook, &delivery).await,
        Ok(_) => failed_without_retry("the webhook is inactive"),
        Err(_) => return,
    };
    if let Err(e) = state.store.record_attempt(id, result).await {
        tracing::error!(delivery = id, "record webhook attempt: {e}");
    }
}

fn failed_without_retry(msg: &str) -> AttemptResult {
    AttemptResult {
        status: None,
        body: None,
        error: Some(msg.into()),
        duration_ms: 0,
        retry_at: None,
        delivered: false,
    }
}

async fn attempt(state: &AppState, hook: &Webhook, d: &Delivery) -> AttemptResult {
    let started = Instant::now();
    let retry_at = (d.attempts + 1 < MAX_ATTEMPTS).then(|| {
        now_millis() + RETRY_DELAYS_MS[(d.attempts as usize).min(RETRY_DELAYS_MS.len() - 1)]
    });
    let fail = |error: String, status: Option<i64>, body: Option<String>| AttemptResult {
        status,
        body,
        error: Some(error),
        duration_ms: started.elapsed().as_millis() as i64,
        retry_at,
        delivered: false,
    };

    let resolved = match resolve_url(&hook.url, state.config.remotes_allow_private).await {
        Ok(r) => r,
        Err(e) => return fail(e, None, None),
    };
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(DELIVERY_TIMEOUT)
        .user_agent("Bytewharf-Webhook/1");
    if let Some((host, addrs)) = &resolved {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => return fail(e.to_string(), None, None),
    };
    let mut req = client
        .post(&hook.url)
        .header("Content-Type", "application/json")
        .header("X-Bytewharf-Event", &d.event)
        .header("X-Bytewharf-Delivery", &d.guid)
        .header("X-Bytewharf-Hook-Id", hook.id.to_string());
    if let Some(sealed) = &hook.secret {
        match state.secrets.open(sealed, &secret_context(hook.id)) {
            Ok(secret) => {
                let mac = hmac_sha256(&secret, d.payload.as_bytes());
                req = req.header(
                    "X-Bytewharf-Signature-256",
                    format!("sha256={}", hex::encode(mac)),
                );
            }
            Err(e) => {
                return fail(
                    format!("the webhook's secret cannot be read: {e}"),
                    None,
                    None,
                );
            }
        }
    }
    match req.body(d.payload.clone()).send().await {
        Ok(res) => {
            let status = res.status().as_u16() as i64;
            let ok = res.status().is_success();
            let body = res.text().await.unwrap_or_default();
            let body: String = body.chars().take(MAX_RESPONSE_KEPT).collect();
            if ok {
                AttemptResult {
                    status: Some(status),
                    body: Some(body),
                    error: None,
                    duration_ms: started.elapsed().as_millis() as i64,
                    retry_at: None,
                    delivered: true,
                }
            } else {
                fail(
                    format!("the receiver answered {status}"),
                    Some(status),
                    Some(body),
                )
            }
        }
        Err(e) => {
            let msg = if e.is_timeout() {
                "timed out".to_string()
            } else if e.is_connect() {
                "could not connect".to_string()
            } else {
                "the request failed".to_string()
            };
            fail(msg, None, None)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Webhook API

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct WebhookInput {
    url: String,
    /// A repository of the project, or none for all of them.
    #[serde(default)]
    repo: Option<String>,
    events: Vec<String>,
    #[serde(default = "yes")]
    active: bool,
    /// The signing secret. On update, leave it out to keep the current one; "" removes it.
    #[serde(default)]
    secret: Option<String>,
}

fn yes() -> bool {
    true
}

async fn check_webhook(
    state: &AppState,
    project_id: i64,
    input: &WebhookInput,
) -> ApiResult<WebhookFields> {
    let url = input.url.trim().to_string();
    resolve_url(&url, state.config.remotes_allow_private)
        .await
        .map_err(ApiError::bad_request)?;
    let mut events: Vec<String> = Vec::new();
    for e in &input.events {
        if !EVENTS.contains(&e.as_str()) {
            return Err(ApiError::bad_request(format!(
                "unknown event {e:?}; choose from {}",
                EVENTS.join(", ")
            )));
        }
        if !events.contains(e) {
            events.push(e.clone());
        }
    }
    if events.is_empty() {
        return Err(ApiError::bad_request("choose at least one event"));
    }
    if input.secret.as_ref().is_some_and(|s| s.len() > 500) {
        return Err(ApiError::bad_request("the secret is too long"));
    }
    let repo_id = match input.repo.as_deref().filter(|r| !r.is_empty()) {
        Some(slug) => Some(
            state
                .store
                .repo_by_slug(project_id, slug.to_string())
                .await
                .map_err(|e| match e {
                    StoreError::NotFound => {
                        ApiError::bad_request("no such repository in this project")
                    }
                    other => other.into(),
                })?
                .id,
        ),
        None => None,
    };
    Ok(WebhookFields {
        repo_id,
        url,
        events,
        active: input.active,
    })
}

fn not_found(e: StoreError) -> ApiError {
    match e {
        StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "webhook not found"),
        other => other.into(),
    }
}

pub async fn list_webhooks(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
) -> ApiResult<Json<Vec<Webhook>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::WebhooksManage).await?;
    Ok(Json(state.store.webhooks(project.id).await?))
}

pub async fn create_webhook(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(project): Path<String>,
    JsonBody(input): JsonBody<WebhookInput>,
) -> ApiResult<(StatusCode, Json<Webhook>)> {
    let (project, _) = load_project(&state, &user, &project, Perm::WebhooksManage).await?;
    let fields = check_webhook(&state, project.id, &input).await?;
    let secrets = state.secrets.clone();
    let secret = input.secret.filter(|s| !s.is_empty());
    let hook = state
        .store
        .create_webhook(project.id, fields, move |id| {
            secret.map(|s| secrets.seal(s.as_bytes(), &secret_context(id)))
        })
        .await?;
    Ok((StatusCode::CREATED, Json(hook)))
}

pub async fn update_webhook(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
    JsonBody(input): JsonBody<WebhookInput>,
) -> ApiResult<Json<Webhook>> {
    let (project, _) = load_project(&state, &user, &project, Perm::WebhooksManage).await?;
    let fields = check_webhook(&state, project.id, &input).await?;
    let secrets = state.secrets.clone();
    let secret = input.secret;
    let hook = state
        .store
        .update_webhook(project.id, id, fields, move |id| {
            secret.map(|s| (!s.is_empty()).then(|| secrets.seal(s.as_bytes(), &secret_context(id))))
        })
        .await
        .map_err(not_found)?;
    Ok(Json(hook))
}

pub async fn delete_webhook(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::WebhooksManage).await?;
    state
        .store
        .delete_webhook(project.id, id)
        .await
        .map_err(not_found)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_deliveries(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<Json<Vec<Delivery>>> {
    let (project, _) = load_project(&state, &user, &project, Perm::WebhooksManage).await?;
    let hook = state
        .store
        .webhook(project.id, id)
        .await
        .map_err(not_found)?;
    Ok(Json(state.store.deliveries(hook.id, 50).await?))
}

pub async fn redeliver(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id, delivery)): Path<(String, i64, i64)>,
) -> ApiResult<StatusCode> {
    let (project, _) = load_project(&state, &user, &project, Perm::WebhooksManage).await?;
    let hook = state
        .store
        .webhook(project.id, id)
        .await
        .map_err(not_found)?;
    state
        .store
        .redeliver(hook.id, delivery)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "delivery not found"),
            other => other.into(),
        })?;
    state.deliveries.0.notify_one();
    Ok(StatusCode::ACCEPTED)
}

/// Sends a `ping` delivery to one webhook, to try it out.
pub async fn ping(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    let sender = require_user(&user)?.clone();
    let (project, _) = load_project(&state, &user, &project, Perm::WebhooksManage).await?;
    let hook = state
        .store
        .webhook(project.id, id)
        .await
        .map_err(not_found)?;
    let payload = json!({
        "event": "ping",
        "action": "ping",
        "project": project.slug,
        "hook": { "id": hook.id, "url": hook.url, "events": hook.events },
        "sender": { "username": sender.username },
    });
    state.store.queue_ping(hook.id, payload.to_string()).await?;
    state.deliveries.0.notify_one();
    Ok(StatusCode::ACCEPTED)
}

// ---------------------------------------------------------------------------------------------
// Inbound triggers

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriggerInput {
    name: String,
    branch: String,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewTrigger {
    #[serde(flatten)]
    trigger: PipelineTrigger,
    /// The URL to call; shown once.
    url: String,
}

type RepoPath = Path<(String, String)>;

pub async fn list_triggers(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): RepoPath,
) -> ApiResult<Json<Vec<PipelineTrigger>>> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::PipelinesManage).await?;
    Ok(Json(state.store.triggers(repo.id).await?))
}

pub async fn create_trigger(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo)): RepoPath,
    JsonBody(input): JsonBody<TriggerInput>,
) -> ApiResult<(StatusCode, Json<NewTrigger>)> {
    let creator = require_user(&user)?.clone();
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::PipelinesManage).await?;
    let name = input.name.trim().to_string();
    if name.is_empty() || char_len(&name) > 100 {
        return Err(ApiError::bad_request("name must be 1-100 characters"));
    }
    if !valid_branch(&input.branch) {
        return Err(ApiError::bad_request("invalid branch name"));
    }
    let (token, hash) = new_token(TRIGGER_TOKEN_PREFIX);
    let trigger = state
        .store
        .create_trigger(repo.id, name, input.branch, hash, creator.id)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(NewTrigger {
            trigger,
            url: format!("{}/hooks/{token}", state.config.base_url),
        }),
    ))
}

pub async fn delete_trigger(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((project, repo, id)): Path<(String, String, i64)>,
) -> ApiResult<StatusCode> {
    let (_, repo) = load_repo(&state, &user, &project, &repo, Perm::PipelinesManage).await?;
    state
        .store
        .delete_trigger(repo.id, id)
        .await
        .map_err(|e| match e {
            StoreError::NotFound => ApiError::new(StatusCode::NOT_FOUND, "trigger not found"),
            other => other.into(),
        })?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /hooks/<token>`: starts the trigger's pipeline on its branch. The request body (up to
/// 64 KiB) reaches the run's steps as `BYTEWHARF_TRIGGER_PAYLOAD`.
pub async fn call_trigger(
    State(state): State<AppState>,
    Path(token): Path<String>,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let unknown = || ApiError::new(StatusCode::NOT_FOUND, "unknown trigger");
    if !token.starts_with(TRIGGER_TOKEN_PREFIX) {
        return Err(unknown());
    }
    let trigger = state
        .store
        .trigger_by_token(hash_token(&token))
        .await
        .map_err(|e| match e {
            StoreError::NotFound => unknown(),
            other => other.into(),
        })?;
    if body.len() > MAX_TRIGGER_PAYLOAD {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "the request body is larger than 64 KiB",
        ));
    }
    let repo = state.store.repo(trigger.repo_id).await?;
    let sha = match state.git.branch_sha(repo.id, &trigger.branch).await {
        Ok(sha) => sha,
        Err(GitError::NotFound) => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!("branch {:?} does not exist", trigger.branch),
            ));
        }
        Err(e) => return Err(e.into()),
    };
    let payload = String::from_utf8_lossy(&body).into_owned();
    let run = super::ci::trigger(
        &state,
        &repo,
        &sha,
        &trigger.branch,
        super::ci::Trigger::Webhook(payload),
        None,
    )
    .await?;
    let label = state.store.repo_label(repo.id).await?;
    Ok(match run {
        Some(run) => (
            StatusCode::CREATED,
            Json(json!({ "run": run_json(&state, &label, &run) })),
        ),
        None => (
            StatusCode::OK,
            Json(json!({
                "run": null,
                "reason": "the branch has no pipeline file, or its triggers do not include webhook",
            })),
        ),
    })
}

//! Wires Bytewharf's HTTP API, Git endpoints and web UI together.

mod ai;
mod api;
mod appsec;
mod audit;
mod branch_rules;
mod builds;
mod cd;
mod chaos;
mod ci;
mod completions;
mod connectors;
mod cost;
mod db_devops;
mod events;
mod feature_flags;
mod git;
mod gitops;
mod iac;
mod identity;
mod insights;
mod integrations;
mod lfs;
mod observability;
mod operations;
mod packages;
mod portal;
mod progressive;
mod pulls;
mod ratelimit;
mod registry;
mod registry_ops;
mod releases;
mod review;
mod scale;
mod scanners;
mod settings;
mod sources;
mod ssh;
mod sso;
pub mod supply_chain;
mod targets;
mod testing;
mod ui;
mod workspaces;

pub use ci::maintenance as pipeline_maintenance;
pub use events::maintenance as webhook_maintenance;
pub use gitops::maintenance as gitops_maintenance;
pub use registry::maintenance as registry_maintenance;
pub use registry_ops::maintenance as artifact_retention_maintenance;
pub use review::init_signing;
pub use review::maintenance as merge_queue_maintenance;
pub use sources::maintenance as remote_maintenance;
pub use ssh::serve_ssh;
pub use workspaces::maintenance as workspace_maintenance;

use std::sync::{Arc, LazyLock};

use tokio::sync::Notify;

use axum::extract::{DefaultBodyLimit, FromRequest, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, patch, post, put};
use axum::{Json, Router};
use regex::Regex;
use serde::de::DeserializeOwned;
use serde_json::json;
use tower_http::trace::TraceLayer;

use crate::auth::{Auth, AuthError, SESSION_COOKIE};
use crate::config::Config;
use crate::crypto::SecretBox;
use crate::gitrepo::{GitError, GitManager};
use crate::registry::BlobStore;
use crate::store::{Store, StoreError, User};
use crate::workspace::{Docker, instance_id};

/// Everything handlers need. Cheap to clone.
#[derive(Clone)]
pub struct AppState {
    pub config: Config,
    pub store: Store,
    pub auth: Auth,
    pub git: GitManager,
    pub secrets: SecretBox,
    pub blobs: BlobStore,
    /// Wakes runners waiting for work when a run is queued.
    pub run_queued: Arc<Notify>,
    /// Runs workspace containers.
    pub docker: Docker,
    pub activity: workspaces::Activity,
    /// Remote syncs in progress.
    pub syncs: sources::Syncs,
    /// Wakes the webhook delivery worker.
    pub deliveries: events::Deliveries,
    pub queue_lock: review::QueueLock,
    pub run_lock: ci::RunLock,
    /// Organization settings, cached.
    pub settings: settings::SettingsCache,
    /// Failed sign-in attempts, for throttling.
    pub limiter: Arc<ratelimit::Limiter>,
    /// For talking to sign-in providers.
    pub http: reqwest::Client,
    /// Unix epoch milliseconds when the server started.
    pub started_at: i64,
}

impl AppState {
    pub fn new(config: Config, store: Store) -> anyhow::Result<Self> {
        let git = GitManager {
            root: config.repos_dir(),
            git: config.git_binary.clone(),
            allow_private_remotes: config.remotes_allow_private,
        };
        git.install_hooks()?;
        git.install_signing()?;
        let blobs = BlobStore {
            root: config.data_dir.join("registry"),
        };
        let secrets = SecretBox::load(config.secret_key.as_deref(), &config.secret_key_file())?;
        let docker = Docker {
            bin: config.docker.clone(),
            instance: instance_id(&config.data_dir)?,
        };
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()?;
        Ok(Self {
            started_at: crate::store::now_millis(),
            settings: settings::SettingsCache::new(store.clone(), config.open_signup),
            limiter: Default::default(),
            http,
            docker,
            activity: Default::default(),
            syncs: Default::default(),
            deliveries: Default::default(),
            queue_lock: Default::default(),
            run_lock: Default::default(),
            auth: Auth {
                store: store.clone(),
            },
            config,
            store,
            git,
            secrets,
            blobs,
            run_queued: Arc::new(Notify::new()),
        })
    }
}

/// The signed-in user, or `None` for an anonymous request, as worked out by [`authenticate`].
#[derive(Clone)]
pub struct CurrentUser(pub Option<User>);

pub fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/setup", get(api::setup_status))
        .route("/auth/signup", post(api::signup))
        .route("/auth/login", post(identity::login))
        .route(
            "/auth/login/two-factor",
            post(identity::login_second_factor),
        )
        .route("/auth/logout", post(api::logout))
        .route("/user", get(api::current_user))
        .route("/user/password", put(identity::change_password))
        .route("/user/sessions", get(identity::list_sessions))
        .route(
            "/user/sessions/others",
            axum::routing::delete(identity::end_other_sessions),
        )
        .route(
            "/user/sessions/{id}",
            axum::routing::delete(identity::end_session),
        )
        .route("/user/two-factor", get(identity::two_factor_status))
        .route("/user/two-factor/setup", post(identity::two_factor_setup))
        .route("/user/two-factor/enable", post(identity::two_factor_enable))
        .route(
            "/user/two-factor/disable",
            post(identity::two_factor_disable),
        )
        .route(
            "/user/two-factor/recovery-codes",
            post(identity::two_factor_recovery_codes),
        )
        .route("/user/identities", get(identity::list_identities))
        .route(
            "/user/identities/{provider}",
            axum::routing::delete(identity::unlink_identity),
        )
        .route("/user/access", get(identity::my_access))
        .route("/users", get(identity::search_users))
        .route("/permissions", get(identity::permission_catalog))
        .route("/roles", get(identity::list_roles))
        .route("/groups", get(identity::list_groups))
        .route("/groups/{id}/members", get(identity::group_members))
        .route(
            "/admin/users",
            get(identity::admin_list_users).post(identity::admin_create_user),
        )
        .route(
            "/admin/users/{username}",
            axum::routing::patch(identity::admin_update_user),
        )
        .route(
            "/admin/users/{username}/two-factor",
            axum::routing::delete(identity::admin_reset_two_factor),
        )
        .route(
            "/admin/users/{username}/access",
            get(identity::admin_user_access),
        )
        .route("/admin/roles", post(identity::create_role))
        .route(
            "/admin/roles/{id}",
            put(identity::update_role).delete(identity::delete_role),
        )
        .route("/admin/groups", post(identity::create_group))
        .route(
            "/admin/groups/{id}",
            put(identity::update_group).delete(identity::delete_group),
        )
        .route(
            "/admin/groups/{id}/members/{username}",
            put(identity::add_group_member).delete(identity::remove_group_member),
        )
        .route(
            "/admin/resource-groups",
            get(identity::list_resource_groups).post(identity::create_resource_group),
        )
        .route(
            "/admin/resource-groups/{id}",
            put(identity::update_resource_group).delete(identity::delete_resource_group),
        )
        .route(
            "/admin/resource-groups/{id}/access",
            get(identity::resource_group_bindings).post(identity::add_resource_group_binding),
        )
        .route(
            "/admin/resource-groups/{id}/access/{binding}",
            axum::routing::delete(identity::remove_resource_group_binding),
        )
        .route(
            "/admin/access",
            get(identity::org_bindings).post(identity::add_org_binding),
        )
        .route(
            "/admin/access/{id}",
            axum::routing::delete(identity::remove_org_binding),
        )
        .route(
            "/admin/settings",
            get(settings::get_org).patch(settings::update_org),
        )
        .route(
            "/admin/sso-providers",
            get(sso::list_providers).post(sso::create_provider),
        )
        .route(
            "/admin/sso-providers/{id}",
            put(sso::update_provider).delete(sso::delete_provider),
        )
        .route(
            "/admin/connectors",
            get(connectors::list_org_connectors).post(connectors::create_org_connector),
        )
        .route(
            "/admin/connectors/{id}",
            put(connectors::update_org_connector).delete(connectors::delete_org_connector),
        )
        .route(
            "/admin/connectors/{id}/test",
            post(connectors::test_org_connector),
        )
        .route(
            "/admin/workspace-templates",
            get(workspaces::list_org_templates).post(workspaces::create_org_template),
        )
        .route(
            "/admin/workspace-templates/{id}",
            put(workspaces::update_org_template).delete(workspaces::delete_org_template),
        )
        .route("/admin/audit", get(audit::org_audit))
        .route("/admin/audit/verify", get(audit::verify))
        .route("/admin/audit/export", get(audit::export))
        .route("/sso/providers", get(sso::public_providers))
        .route("/sso/{slug}/start", get(sso::start))
        .route("/sso/{slug}/callback", get(sso::callback))
        .route("/sso/{slug}/acs", post(sso::acs))
        .route("/sso/{slug}/metadata", get(sso::metadata))
        .route(
            "/projects/{project}/access",
            get(identity::project_bindings).post(identity::add_project_binding),
        )
        .route(
            "/projects/{project}/access/{id}",
            axum::routing::delete(identity::remove_project_binding),
        )
        .route(
            "/projects/{project}/repos/{repo}/access",
            get(identity::repo_bindings).post(identity::add_repo_binding),
        )
        .route(
            "/projects/{project}/repos/{repo}/access/{id}",
            axum::routing::delete(identity::remove_repo_binding),
        )
        .route(
            "/projects/{project}/settings",
            get(settings::get_project).patch(settings::update_project),
        )
        .route("/projects/{project}/audit", get(audit::project_audit))
        .route(
            "/user/tokens",
            get(api::list_tokens).post(api::create_token),
        )
        .route(
            "/user/tokens/{id}",
            axum::routing::delete(api::delete_token),
        )
        .route("/user/keys", get(sources::list_keys).post(sources::add_key))
        .route(
            "/user/keys/{id}",
            axum::routing::delete(sources::delete_key),
        )
        .route(
            "/user/gpg-keys",
            get(review::list_gpg_keys).post(review::add_gpg_key),
        )
        .route(
            "/user/gpg-keys/{id}",
            axum::routing::delete(review::delete_gpg_key),
        )
        .route(
            "/projects/{project}/webhooks",
            get(events::list_webhooks).post(events::create_webhook),
        )
        .route(
            "/projects/{project}/webhooks/{id}",
            put(events::update_webhook).delete(events::delete_webhook),
        )
        .route(
            "/projects/{project}/webhooks/{id}/deliveries",
            get(events::list_deliveries),
        )
        .route(
            "/projects/{project}/webhooks/{id}/deliveries/{delivery}/redeliver",
            post(events::redeliver),
        )
        .route("/projects/{project}/webhooks/{id}/ping", post(events::ping))
        .route(
            "/projects/{project}/repos/{repo}/triggers",
            get(events::list_triggers).post(events::create_trigger),
        )
        .route(
            "/projects/{project}/repos/{repo}/triggers/{id}",
            axum::routing::delete(events::delete_trigger),
        )
        .route(
            "/projects/{project}/repos/{repo}/queue",
            get(review::list_queue),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/queue",
            post(review::enqueue).delete(review::dequeue),
        )
        .route(
            "/projects",
            get(api::list_projects).post(api::create_project),
        )
        .route(
            "/projects/{project}",
            get(api::get_project).patch(settings::edit_project),
        )
        .route("/projects/{project}/members", get(api::list_members))
        .route(
            "/projects/{project}/members/{username}",
            put(api::set_member).delete(api::remove_member),
        )
        .route(
            "/projects/{project}/repos",
            get(api::list_repos).post(api::create_repo),
        )
        .route(
            "/projects/{project}/repos/{repo}",
            get(api::get_repo).delete(api::delete_repo),
        )
        .route(
            "/projects/{project}/repos/{repo}/branches",
            get(api::branches),
        )
        .route("/projects/{project}/repos/{repo}/tree", get(api::tree))
        .route("/projects/{project}/repos/{repo}/file", get(api::file))
        .route(
            "/projects/{project}/repos/{repo}/commits",
            get(api::commits),
        )
        .route(
            "/projects/{project}/repos/{repo}/branch-rules",
            get(branch_rules::list).post(branch_rules::create),
        )
        .route(
            "/projects/{project}/repos/{repo}/branch-rules/{id}",
            put(branch_rules::update).delete(branch_rules::delete),
        )
        .route(
            "/projects/{project}/repos/{repo}/remotes",
            get(sources::list_remotes).post(sources::add_remote),
        )
        .route(
            "/projects/{project}/repos/{repo}/remotes/{id}",
            axum::routing::delete(sources::delete_remote),
        )
        .route(
            "/projects/{project}/repos/{repo}/remotes/{id}/sync",
            post(sources::sync_remote),
        )
        .route(
            "/projects/{project}/repos/{repo}/compare",
            get(pulls::compare),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls",
            get(pulls::list).post(pulls::create),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}",
            get(pulls::get).patch(pulls::edit),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/events",
            get(pulls::events),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/diff",
            get(pulls::diff),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/comments",
            post(pulls::comment),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/reviews",
            post(pulls::review),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/merge",
            post(pulls::merge),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/close",
            post(pulls::close),
        )
        .route(
            "/projects/{project}/repos/{repo}/pulls/{number}/reopen",
            post(pulls::reopen),
        )
        .route(
            "/projects/{project}/repos/{repo}/runs",
            get(ci::list_runs).post(ci::start_run),
        )
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}",
            get(ci::get_run),
        )
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}/cancel",
            post(ci::cancel_run),
        )
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}/retry",
            post(ci::retry_run),
        )
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}/jobs/{job}/approve",
            post(ci::approve_job),
        )
        .route(
            "/projects/{project}/repos/{repo}/schedules",
            get(ci::list_schedules).post(ci::create_schedule),
        )
        .route(
            "/projects/{project}/repos/{repo}/schedules/{id}",
            put(ci::update_schedule).delete(ci::delete_schedule),
        )
        .route(
            "/projects/{project}/repos/{repo}/schedules/{id}/run",
            post(ci::run_schedule),
        )
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}/steps/{idx}/log",
            get(ci::step_log),
        )
        .route("/projects/{project}/secrets", get(connectors::list_secrets))
        .route(
            "/projects/{project}/secrets/{name}",
            put(connectors::set_secret).delete(connectors::delete_secret),
        )
        .route(
            "/projects/{project}/secrets/{name}/versions",
            get(connectors::list_secret_versions),
        )
        .route(
            "/projects/{project}/secrets/{name}/rollback",
            post(connectors::rollback_secret),
        )
        .route(
            "/projects/{project}/secrets/{name}/rotate",
            post(connectors::rotate_secret),
        )
        .route(
            "/projects/{project}/connectors",
            get(connectors::list_project_connectors).post(connectors::create_project_connector),
        )
        .route(
            "/projects/{project}/connectors/{id}",
            put(connectors::update_project_connector).delete(connectors::delete_project_connector),
        )
        .route(
            "/projects/{project}/connectors/{id}/test",
            post(connectors::test_project_connector),
        )
        .route(
            "/projects/{project}/workspace-templates",
            get(workspaces::list_project_templates).post(workspaces::create_project_template),
        )
        .route(
            "/projects/{project}/workspace-templates/{id}",
            put(workspaces::update_project_template).delete(workspaces::delete_project_template),
        )
        .route(
            "/admin/runners",
            get(builds::list_runners).post(ci::create_runner),
        )
        .route("/admin/runners/queue", get(builds::admin_queue))
        .route(
            "/admin/runners/autoscaler",
            get(completions::autoscaler_overview),
        )
        .route(
            "/admin/runners/autoscaler/policies",
            post(completions::upsert_autoscaler_policy),
        )
        .route(
            "/admin/runners/autoscaler/policies/{id}",
            axum::routing::delete(completions::delete_autoscaler_policy),
        )
        .route(
            "/admin/runners/autoscaler/tick",
            post(completions::tick_runner_autoscaler),
        )
        .route(
            "/admin/runners/{id}",
            axum::routing::delete(ci::delete_runner).put(builds::update_runner),
        )
        .route(
            "/projects/{project}/repos/{repo}/lfs/locks",
            get(completions::list_repo_lfs_locks).post(completions::create_repo_lfs_lock),
        )
        .route(
            "/projects/{project}/repos/{repo}/lfs/locks/{id}",
            axum::routing::delete(completions::unlock_repo_lfs_lock),
        )
        .route(
            "/projects/{project}/layer-cache",
            get(completions::list_project_layer_caches),
        )
        .route(
            "/projects/{project}/layer-cache/prune",
            post(completions::prune_project_layer_caches),
        )
        .route(
            "/projects/{project}/layer-cache/{id}",
            axum::routing::delete(completions::delete_project_layer_cache),
        )
        .route("/user/notifications", get(builds::notifications))
        .route("/user/notifications/read", post(builds::read_notifications))
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}/artifacts",
            get(builds::run_artifacts),
        )
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}/artifacts/{id}",
            get(builds::artifact_download),
        )
        .route(
            "/projects/{project}/repos/{repo}/runs/{number}/tests",
            get(builds::run_tests),
        )
        .route(
            "/projects/{project}/repos/{repo}/tests",
            get(builds::repo_tests),
        )
        .route(
            "/projects/{project}/repos/{repo}/tests/history",
            get(builds::test_history),
        )
        .route(
            "/projects/{project}/repos/{repo}/caches",
            get(builds::list_caches),
        )
        .route(
            "/projects/{project}/repos/{repo}/caches/{id}",
            axum::routing::delete(builds::delete_cache),
        )
        .route(
            "/projects/{project}/repos/{repo}/pipeline/validate",
            post(builds::validate_pipeline),
        )
        .route(
            "/projects/{project}/repos/{repo}/files",
            axum::routing::put(builds::commit_file),
        )
        .route(
            "/projects/{project}/images",
            get(registry::list_images).delete(registry::delete_image),
        )
        .route("/projects/{project}/images/tags", get(registry::image_tags))
        .route(
            "/projects/{project}/images/tags/{tag}",
            axum::routing::delete(registry::delete_tag),
        )
        .route(
            "/workspaces",
            get(workspaces::list).post(workspaces::create),
        )
        .route("/workspaces/snapshots", get(workspaces::list_snapshots))
        .route(
            "/workspaces/snapshots/{id}",
            axum::routing::delete(workspaces::delete_snapshot),
        )
        .route(
            "/workspaces/{id}",
            get(workspaces::get)
                .patch(workspaces::update_config)
                .delete(workspaces::delete),
        )
        .route("/workspaces/{id}/start", post(workspaces::start))
        .route("/workspaces/{id}/stop", post(workspaces::stop))
        .route("/workspaces/{id}/open", post(workspaces::open))
        .route("/workspaces/{id}/metrics", get(workspaces::metrics))
        .route(
            "/workspaces/{id}/snapshots",
            post(workspaces::create_snapshot),
        )
        .route("/runner/claim", post(ci::claim))
        .route("/runner/job/source", get(ci::job_source))
        .route("/runner/job/heartbeat", post(ci::job_heartbeat))
        .route("/runner/job/steps/{idx}/start", post(ci::job_step_start))
        .route("/runner/job/steps/{idx}/log", post(ci::job_step_log))
        .route("/runner/job/steps/{idx}/finish", post(ci::job_step_finish))
        .route("/runner/job/finish", post(ci::job_finish))
        .route("/runner/job/generated", post(ci::job_generated))
        .route(
            "/runner/job/artifacts/{index}",
            axum::routing::put(builds::upload_artifact),
        )
        .route(
            "/runner/job/reports/{index}",
            axum::routing::put(builds::upload_report),
        )
        .route("/runner/job/cache", post(builds::begin_cache))
        .route("/runner/job/cache/done", post(builds::finish_cache))
        .route(
            "/runner/job/cache/{index}",
            axum::routing::put(builds::upload_cache),
        )
        .route(
            "/runner/job/layer-cache",
            get(completions::list_job_layer_cache),
        )
        .route(
            "/runner/job/layer-cache/blobs/{digest}",
            get(completions::get_job_layer_cache_blob),
        )
        .route(
            "/runner/job/layer-cache/{scope_key}/{digest}",
            axum::routing::put(completions::put_job_layer_cache).layer(DefaultBodyLimit::disable()),
        )
        .route("/runner/job/files/{id}", get(builds::download))
        .route("/runner/queue", get(builds::runner_queue))
        .route("/health", get(operations::health))
        .route(
            "/projects/{project}/usage",
            get(operations::get_project_usage),
        )
        .route(
            "/projects/{project}/retention",
            get(operations::get_project_retention).put(operations::put_project_retention),
        )
        .route(
            "/projects/{project}/repos/{repo}/backups",
            get(operations::list_repo_backups).post(operations::create_repo_backup),
        )
        .route(
            "/projects/{project}/repos/{repo}/backups/{id}",
            axum::routing::delete(operations::delete_repo_backup),
        )
        .route(
            "/projects/{project}/repos/{repo}/backups/{id}/download",
            get(operations::download_repo_backup),
        )
        .route(
            "/projects/{project}/repos/{repo}/backups/{id}/restore",
            post(operations::restore_repo_backup),
        )
        .route(
            "/admin/backups",
            get(operations::list_full_backups).post(operations::create_full_backup),
        )
        .route(
            "/admin/backups/{id}",
            axum::routing::delete(operations::delete_full_backup),
        )
        .route(
            "/admin/backups/{id}/download",
            get(operations::download_full_backup),
        )
        .route(
            "/admin/backups/{id}/verify",
            post(operations::verify_full_backup),
        )
        .route(
            "/admin/backups/{id}/restore",
            post(operations::restore_full_backup),
        )
        .route(
            "/admin/retention",
            get(operations::get_org_retention).put(operations::put_org_retention),
        )
        .route("/admin/retention/run", post(operations::post_run_retention))
        .route("/admin/usage", get(operations::admin_usage))
        .route("/admin/quotas", get(operations::list_quotas))
        .route(
            "/admin/quotas/{project}",
            put(operations::put_project_quota),
        )
        .route("/admin/system", get(operations::admin_system))
        .route(
            "/admin/system/maintenance",
            post(operations::set_maintenance),
        )
        .route("/admin/system/vacuum", post(operations::post_vacuum))
        .route("/admin/deployment", get(operations::admin_deployment))
        .route(
            "/admin/freeze-windows",
            get(cd::list_org_freezes).post(cd::create_org_freeze),
        )
        .route(
            "/admin/freeze-windows/{id}",
            put(cd::update_org_freeze).delete(cd::delete_org_freeze),
        )
        .route(
            "/admin/deployment-templates",
            get(cd::list_org_templates).post(cd::create_org_template),
        )
        .route(
            "/admin/deployment-templates/{id}",
            put(cd::update_org_template).delete(cd::delete_org_template),
        )
        .route(
            "/projects/{project}/environment-groups",
            get(cd::list_groups).post(cd::create_group),
        )
        .route(
            "/projects/{project}/environment-groups/{id}",
            put(cd::update_group).delete(cd::delete_group),
        )
        .route(
            "/projects/{project}/environments",
            get(cd::list_environments).post(cd::create_environment),
        )
        .route(
            "/projects/{project}/environments/{id}",
            get(cd::get_environment)
                .put(cd::update_environment)
                .delete(cd::delete_environment),
        )
        .route(
            "/projects/{project}/environments/{id}/secrets/{name}",
            put(cd::set_env_secret).delete(cd::delete_env_secret),
        )
        .route(
            "/projects/{project}/freeze-windows",
            get(cd::list_project_freezes).post(cd::create_project_freeze),
        )
        .route(
            "/projects/{project}/freeze-windows/{id}",
            put(cd::update_project_freeze).delete(cd::delete_project_freeze),
        )
        .route(
            "/projects/{project}/deployment-templates",
            get(cd::list_project_templates).post(cd::create_project_template),
        )
        .route(
            "/projects/{project}/deployment-templates/{id}",
            put(cd::update_project_template).delete(cd::delete_project_template),
        )
        .route(
            "/projects/{project}/deployment-pipelines",
            get(cd::list_cd_pipelines).post(cd::create_cd_pipeline),
        )
        .route(
            "/projects/{project}/deployment-pipelines/{id}",
            axum::routing::delete(cd::delete_cd_pipeline),
        )
        .route(
            "/projects/{project}/deployment-pipelines/{id}/trigger",
            post(cd::trigger_cd_pipeline),
        )
        .route(
            "/projects/{project}/deployments",
            get(cd::list_deployments).post(cd::create_deployment),
        )
        .route(
            "/projects/{project}/deployments/{id}",
            get(cd::get_deployment),
        )
        .route(
            "/projects/{project}/deployments/{id}/approve",
            post(cd::approve_deployment),
        )
        .route(
            "/projects/{project}/deployments/{id}/reject",
            post(cd::reject_deployment),
        )
        .route(
            "/projects/{project}/deployments/{id}/complete",
            post(cd::complete_deployment),
        )
        .route(
            "/projects/{project}/deployments/{id}/promote",
            post(cd::promote_deployment),
        )
        .route(
            "/projects/{project}/deployments/{id}/rollback",
            post(cd::rollback_deployment),
        )
        .route(
            "/admin/targets",
            get(targets::list_org_targets).post(targets::create_org_target),
        )
        .route(
            "/admin/targets/{id}",
            put(targets::update_org_target).delete(targets::delete_org_target),
        )
        .route("/admin/targets/{id}/test", post(targets::test_org_target))
        .route(
            "/projects/{project}/targets",
            get(targets::list_project_targets).post(targets::create_project_target),
        )
        .route(
            "/projects/{project}/targets/deploy",
            post(targets::multi_target_deploy),
        )
        .route(
            "/projects/{project}/targets/{id}",
            put(targets::update_project_target).delete(targets::delete_project_target),
        )
        .route(
            "/projects/{project}/targets/{id}/test",
            post(targets::test_project_target),
        )
        .route(
            "/projects/{project}/helm-releases",
            get(targets::list_helm_releases).post(targets::install_helm_release),
        )
        .route(
            "/projects/{project}/helm-releases/{id}",
            get(targets::get_helm_release).delete(targets::delete_helm_release),
        )
        .route(
            "/projects/{project}/helm-releases/{id}/upgrade",
            post(targets::upgrade_helm_release),
        )
        .route(
            "/projects/{project}/helm-releases/{id}/rollback",
            post(targets::rollback_helm_release),
        )
        .route(
            "/projects/{project}/kube-manifests/validate",
            post(targets::validate_manifest),
        )
        .route(
            "/projects/{project}/kube-manifests",
            get(targets::list_manifests).post(targets::create_manifest),
        )
        .route(
            "/projects/{project}/kube-manifests/{id}",
            put(targets::update_manifest).delete(targets::delete_manifest),
        )
        .route(
            "/projects/{project}/kube-manifests/{id}/apply",
            post(targets::apply_manifest),
        )
        .route(
            "/projects/{project}/rollout-strategies",
            get(progressive::list_strategies).post(progressive::create_strategy),
        )
        .route(
            "/projects/{project}/rollout-strategies/{id}",
            axum::routing::delete(progressive::delete_strategy),
        )
        .route(
            "/projects/{project}/rollouts",
            get(progressive::list_rollouts).post(progressive::create_rollout),
        )
        .route(
            "/projects/{project}/rollouts/{id}",
            get(progressive::get_rollout),
        )
        .route(
            "/projects/{project}/rollouts/{id}/verify",
            post(progressive::verify_rollout),
        )
        .route(
            "/projects/{project}/rollouts/{id}/advance",
            post(progressive::advance_rollout),
        )
        .route(
            "/projects/{project}/rollouts/{id}/pause",
            post(progressive::pause_rollout),
        )
        .route(
            "/projects/{project}/rollouts/{id}/rollback",
            post(progressive::rollback_rollout),
        )
        .route(
            "/projects/{project}/gitops-apps",
            get(gitops::list_apps).post(gitops::create_app),
        )
        .route(
            "/projects/{project}/gitops-apps/{id}",
            get(gitops::get_app).delete(gitops::delete_app),
        )
        .route(
            "/projects/{project}/gitops-apps/{id}/sync",
            post(gitops::sync_app),
        )
        .route(
            "/projects/{project}/gitops-apps/{id}/drift",
            post(gitops::check_app_drift),
        )
        .route(
            "/projects/{project}/gitops-apps/{id}/remediate",
            post(gitops::remediate_app),
        )
        .route(
            "/projects/{project}/crds",
            get(gitops::list_crds).post(gitops::create_or_add_crd_version),
        )
        .route(
            "/projects/{project}/crds/installations",
            get(gitops::list_crd_installations),
        )
        .route(
            "/projects/{project}/crds/{id}",
            get(gitops::get_crd).delete(gitops::delete_crd),
        )
        .route(
            "/projects/{project}/crds/{id}/install",
            post(gitops::install_crd),
        )
        .route(
            "/projects/{project}/crds/{id}/versions/{ver}/publish",
            post(gitops::publish_crd_version),
        )
        .route(
            "/projects/{project}/crds/{id}/versions/{ver}/download",
            get(gitops::download_crd_version),
        )
        .route(
            "/projects/{project}/custom-resources",
            get(gitops::list_custom_resources).post(gitops::deploy_custom_resource),
        )
        .route("/projects/{project}/packages", get(packages::list_packages))
        .route(
            "/projects/{project}/packages/{id}",
            get(packages::get_package).delete(packages::delete_package),
        )
        .route(
            "/projects/{project}/packages/{id}/versions/{ver}",
            delete(packages::delete_package_version),
        )
        .route(
            "/projects/{project}/packages/{id}/versions/{ver}/files/{file}",
            get(packages::download_package_file),
        )
        .route("/projects/{project}/helm/lint", post(packages::helm_lint))
        .route(
            "/projects/{project}/helm/package",
            post(packages::helm_package),
        )
        .route(
            "/projects/{project}/container-registries",
            get(packages::list_project_container_registries)
                .post(packages::create_project_container_registry),
        )
        .route(
            "/projects/{project}/container-registries/{id}",
            delete(packages::delete_project_container_registry),
        )
        .route(
            "/projects/{project}/container-registries/{id}/test",
            post(packages::test_project_container_registry),
        )
        .route(
            "/admin/container-registries",
            get(packages::admin_list_container_registries)
                .post(packages::admin_create_container_registry),
        )
        .route(
            "/admin/container-registries/{id}",
            delete(packages::admin_delete_container_registry),
        )
        .route(
            "/admin/container-registries/{id}/test",
            post(packages::admin_test_container_registry),
        )
        .route(
            "/projects/{project}/registry/retention-policies",
            get(registry_ops::list_retention_policies).post(registry_ops::create_retention_policy),
        )
        .route(
            "/projects/{project}/registry/retention-policies/{id}",
            delete(registry_ops::delete_retention_policy),
        )
        .route(
            "/projects/{project}/registry/retention-policies/run",
            post(registry_ops::run_retention_policies),
        )
        .route(
            "/projects/{project}/registry/upstream-proxies",
            get(registry_ops::list_upstream_proxies).post(registry_ops::create_upstream_proxy),
        )
        .route(
            "/projects/{project}/registry/upstream-proxies/{id}",
            delete(registry_ops::delete_upstream_proxy),
        )
        .route(
            "/projects/{project}/registry/upstream-proxies/{id}/purge",
            post(registry_ops::purge_upstream_proxy_cache),
        )
        .route(
            "/projects/{project}/registry/replication-rules",
            get(registry_ops::list_replication_rules).post(registry_ops::create_replication_rule),
        )
        .route(
            "/projects/{project}/registry/replication-rules/{id}",
            delete(registry_ops::delete_replication_rule),
        )
        .route(
            "/projects/{project}/registry/replication-rules/{id}/run",
            post(registry_ops::run_replication_rule),
        )
        .route(
            "/projects/{project}/registry/replication-sync",
            post(registry_ops::sync_all_replications),
        )
        .route(
            "/projects/{project}/registry/replication-runs",
            get(registry_ops::list_replication_runs),
        )
        .route(
            "/projects/{project}/registry/promotions",
            get(registry_ops::list_artifact_promotions).post(registry_ops::promote_artifact),
        )
        .route(
            "/projects/{project}/registry/metadata",
            get(registry_ops::list_artifact_metadata).put(registry_ops::upsert_artifact_metadata),
        )
        .route(
            "/projects/{project}/registry/metadata/{id}",
            delete(registry_ops::delete_artifact_metadata),
        )
        .route(
            "/projects/{project}/registry/audit",
            get(registry_ops::list_artifact_audit),
        )
        // Supply chain
        .route(
            "/projects/{project}/supply-chain/keys",
            get(supply_chain::list_keys),
        )
        .route(
            "/projects/{project}/supply-chain/keys/rotate",
            post(supply_chain::rotate_key),
        )
        .route(
            "/projects/{project}/supply-chain/verify",
            post(supply_chain::verify),
        )
        .route(
            "/projects/{project}/sboms",
            get(supply_chain::list_sboms)
                .post(supply_chain::upload_sbom)
                .layer(DefaultBodyLimit::max(supply_chain::MAX_DOCUMENT_BYTES)),
        )
        .route(
            "/projects/{project}/sboms/generate",
            post(supply_chain::generate_sbom),
        )
        .route(
            "/projects/{project}/sboms/{id}",
            get(supply_chain::get_sbom).delete(supply_chain::delete_sbom),
        )
        .route(
            "/projects/{project}/sboms/{id}/document",
            get(supply_chain::sbom_document),
        )
        .route(
            "/projects/{project}/sboms/{id}/scan",
            post(supply_chain::rescan_sbom),
        )
        .route(
            "/projects/{project}/components",
            get(supply_chain::find_components),
        )
        .route(
            "/projects/{project}/vulnerabilities",
            get(supply_chain::list_findings),
        )
        .route(
            "/projects/{project}/vulnerabilities/{id}",
            axum::routing::patch(supply_chain::update_finding),
        )
        .route(
            "/projects/{project}/attestations",
            get(supply_chain::list_attestations).post(supply_chain::create_attestation),
        )
        .route(
            "/projects/{project}/attestations/{id}/envelope",
            get(supply_chain::attestation_envelope),
        )
        .route(
            "/advisories",
            get(supply_chain::list_advisories)
                .post(supply_chain::import_advisories)
                .layer(DefaultBodyLimit::max(supply_chain::MAX_DOCUMENT_BYTES)),
        )
        .route("/advisories/sync", post(supply_chain::sync_advisories))
        .route("/advisories/{id}", delete(supply_chain::delete_advisory))
        // Security scanning & findings (Phase 22)
        .route(
            "/admin/security/scanners",
            get(scanners::admin_list_scanners).post(scanners::admin_create_scanner),
        )
        .route(
            "/admin/security/scanners/{id}",
            delete(scanners::admin_delete_scanner),
        )
        .route(
            "/admin/security/scanners/{id}/test",
            post(scanners::admin_test_scanner),
        )
        .route(
            "/projects/{project}/security/scanners",
            get(scanners::list_project_scanners).post(scanners::create_project_scanner),
        )
        .route(
            "/projects/{project}/security/scanners/{id}",
            delete(scanners::delete_project_scanner),
        )
        .route(
            "/projects/{project}/security/scanners/{id}/test",
            post(scanners::test_project_scanner),
        )
        .route(
            "/projects/{project}/security/policies",
            get(scanners::list_security_policies).post(scanners::create_security_policy),
        )
        .route(
            "/projects/{project}/security/policies/{id}",
            delete(scanners::delete_security_policy),
        )
        .route(
            "/projects/{project}/security/evaluate",
            post(scanners::evaluate_security_gate),
        )
        .route(
            "/projects/{project}/security/scans",
            get(scanners::list_security_scans).post(scanners::run_security_scan),
        )
        .route(
            "/projects/{project}/security/ingest",
            post(scanners::ingest_sarif),
        )
        .route(
            "/projects/{project}/security/sarif",
            get(scanners::export_sarif),
        )
        .route(
            "/projects/{project}/security/findings",
            get(scanners::list_security_findings),
        )
        .route(
            "/projects/{project}/security/findings/{id}",
            patch(scanners::update_security_finding),
        )
        .route(
            "/projects/{project}/security/findings/{id}/remediate",
            post(scanners::remediate_security_finding),
        )
        .route(
            "/projects/{project}/security/dashboard",
            get(scanners::security_dashboard),
        )
        .route(
            "/projects/{project}/security/audit",
            get(scanners::list_security_audit),
        )
        .route(
            "/projects/{project}/security/compliance-reports",
            get(scanners::list_compliance_reports).post(scanners::generate_compliance_report),
        )
        .route(
            "/projects/{project}/security/compliance-reports/{id}/export",
            get(scanners::export_compliance_report),
        )
        // Infrastructure as code (Phase 23)
        .route(
            "/admin/iac/templates",
            get(iac::admin_list_templates).post(iac::admin_create_template),
        )
        .route(
            "/admin/iac/templates/{id}",
            delete(iac::admin_delete_template),
        )
        .route(
            "/projects/{project}/iac/templates",
            get(iac::list_project_templates).post(iac::create_project_template),
        )
        .route(
            "/projects/{project}/iac/templates/{id}",
            delete(iac::delete_project_template),
        )
        .route(
            "/projects/{project}/iac/modules",
            get(iac::list_modules).post(iac::publish_module),
        )
        .route(
            "/projects/{project}/iac/modules/{id}",
            get(iac::get_module).delete(iac::delete_module),
        )
        .route(
            "/projects/{project}/iac/policies",
            get(iac::list_iac_policies).post(iac::create_iac_policy),
        )
        .route(
            "/projects/{project}/iac/policies/{id}",
            delete(iac::delete_iac_policy),
        )
        .route(
            "/projects/{project}/iac/workspaces",
            get(iac::list_workspaces).post(iac::create_workspace),
        )
        .route(
            "/projects/{project}/iac/workspaces/{id}",
            get(iac::get_workspace).delete(iac::delete_workspace),
        )
        .route(
            "/projects/{project}/iac/workspaces/{id}/variables",
            get(iac::list_variables).put(iac::upsert_variable),
        )
        .route(
            "/projects/{project}/iac/workspaces/{id}/variables/{vid}",
            delete(iac::delete_variable),
        )
        .route(
            "/projects/{project}/iac/workspaces/{id}/lock",
            post(iac::lock_workspace),
        )
        .route(
            "/projects/{project}/iac/workspaces/{id}/unlock",
            post(iac::unlock_workspace),
        )
        .route(
            "/projects/{project}/iac/workspaces/{id}/plan",
            post(iac::run_workspace_plan_or_apply),
        )
        .route(
            "/projects/{project}/iac/workspaces/{id}/rollback",
            post(iac::rollback_workspace),
        )
        .route(
            "/projects/{project}/iac/workspaces/{id}/drift",
            post(iac::check_workspace_drift),
        )
        .route(
            "/projects/{project}/iac/workspaces/{id}/remediate",
            post(iac::remediate_workspace_drift),
        )
        .route(
            "/projects/{project}/iac/runs/{run_id}/approve",
            post(iac::approve_iac_run),
        )
        .route(
            "/projects/{project}/iac/runs/{run_id}/reject",
            post(iac::reject_iac_run),
        )
        .route(
            "/projects/{project}/iac/resources",
            get(iac::project_iac_resources),
        )
        // Database DevOps (Phase 24)
        .route(
            "/projects/{project}/db/environments",
            get(db_devops::list_db_environments).post(db_devops::create_db_environment),
        )
        .route(
            "/projects/{project}/db/environments/{id}",
            delete(db_devops::delete_db_environment),
        )
        .route(
            "/projects/{project}/db/environments/{id}/schema",
            get(db_devops::get_db_schema),
        )
        .route(
            "/projects/{project}/db/environments/{id}/drift",
            post(db_devops::check_db_drift),
        )
        .route(
            "/projects/{project}/db/environments/{id}/rollback",
            post(db_devops::rollback_db_environment),
        )
        .route(
            "/projects/{project}/db/validate",
            post(db_devops::validate_sql),
        )
        .route(
            "/projects/{project}/db/versions",
            get(db_devops::list_schema_versions).post(db_devops::create_schema_version),
        )
        .route(
            "/projects/{project}/db/versions/{id}/test",
            post(db_devops::test_schema_version),
        )
        .route(
            "/projects/{project}/db/pipelines",
            get(db_devops::list_db_pipelines).post(db_devops::create_db_pipeline),
        )
        .route(
            "/projects/{project}/db/pipelines/{id}/orchestrate",
            post(db_devops::orchestrate_db_release),
        )
        .route(
            "/projects/{project}/db/deploy",
            post(db_devops::deploy_db_migration),
        )
        .route(
            "/projects/{project}/db/deployments",
            get(db_devops::list_db_deployments),
        )
        .route(
            "/projects/{project}/db/deployments/{id}/approve",
            post(db_devops::approve_db_deployment),
        )
        .route(
            "/projects/{project}/db/deployments/{id}/reject",
            post(db_devops::reject_db_deployment),
        )
        .route(
            "/projects/{project}/db/audit",
            get(db_devops::list_db_audit),
        )
        // Feature flags & experiments (Phase 25)
        .route(
            "/projects/{project}/flags/segments",
            get(feature_flags::list_segments).post(feature_flags::create_segment),
        )
        .route(
            "/projects/{project}/flags/segments/{id}",
            delete(feature_flags::delete_segment),
        )
        .route(
            "/projects/{project}/flags",
            get(feature_flags::list_flags).post(feature_flags::create_flag),
        )
        .route(
            "/projects/{project}/flags/cleanup",
            post(feature_flags::cleanup_stale_flags),
        )
        .route(
            "/projects/{project}/flags/evaluate",
            post(feature_flags::project_evaluate),
        )
        .route(
            "/projects/{project}/flags/change-requests",
            get(feature_flags::list_change_requests),
        )
        .route(
            "/projects/{project}/flags/change-requests/{cr_id}/approve",
            post(feature_flags::approve_change_request),
        )
        .route(
            "/projects/{project}/flags/change-requests/{cr_id}/reject",
            post(feature_flags::reject_change_request),
        )
        .route(
            "/projects/{project}/flags/sdk-keys",
            get(feature_flags::list_sdk_keys).post(feature_flags::create_sdk_key),
        )
        .route(
            "/projects/{project}/flags/{id}",
            get(feature_flags::get_flag).delete(feature_flags::delete_flag),
        )
        .route(
            "/projects/{project}/flags/{id}/lifecycle",
            patch(feature_flags::set_flag_lifecycle),
        )
        .route(
            "/projects/{project}/flags/{id}/analytics",
            get(feature_flags::flag_analytics),
        )
        .route(
            "/projects/{project}/flags/{id}/environments/{env}",
            put(feature_flags::update_flag_environment),
        )
        .route(
            "/projects/{project}/flags/{id}/environments/{env}/advance",
            post(feature_flags::advance_progressive_flag),
        )
        .route(
            "/projects/{project}/flags/{id}/environments/{env}/rollback",
            post(feature_flags::rollback_flag_env),
        )
        .route(
            "/projects/{project}/experiments",
            get(feature_flags::list_experiments).post(feature_flags::create_experiment),
        )
        .route(
            "/projects/{project}/experiments/{id}",
            get(feature_flags::get_experiment),
        )
        .route(
            "/projects/{project}/experiments/{id}/complete",
            post(feature_flags::complete_experiment),
        )
        // Testing and quality (Phase 26)
        .route(
            "/projects/{project}/testing/dashboard",
            get(testing::testing_dashboard),
        )
        .route(
            "/projects/{project}/testing/environments",
            get(testing::list_environments).post(testing::create_environment),
        )
        .route(
            "/projects/{project}/testing/environments/{id}/teardown",
            post(testing::teardown_environment),
        )
        .route(
            "/projects/{project}/testing/environments/{id}",
            delete(testing::delete_environment),
        )
        .route(
            "/projects/{project}/testing/suites",
            get(testing::list_suites).post(testing::create_suite),
        )
        .route(
            "/projects/{project}/testing/suites/{id}",
            get(testing::get_suite)
                .patch(testing::update_suite)
                .delete(testing::delete_suite),
        )
        .route(
            "/projects/{project}/testing/suites/{id}/run",
            post(testing::run_suite),
        )
        .route("/projects/{project}/testing/runs", get(testing::list_runs))
        .route(
            "/projects/{project}/testing/runs/{id}",
            get(testing::get_run),
        )
        .route(
            "/projects/{project}/testing/coverage",
            get(testing::list_coverage).post(testing::ingest_coverage),
        )
        .route(
            "/projects/{project}/testing/coverage/{id}",
            get(testing::get_coverage),
        )
        .route(
            "/projects/{project}/testing/flakiness",
            get(testing::list_flakiness),
        )
        .route(
            "/projects/{project}/testing/quarantine",
            get(testing::list_quarantines).post(testing::set_quarantine),
        )
        .route(
            "/projects/{project}/testing/failures",
            get(testing::list_failures),
        )
        .route(
            "/projects/{project}/testing/failures/{id}",
            patch(testing::update_failure),
        )
        // Chaos engineering (Phase 27)
        .route(
            "/projects/{project}/chaos/policy",
            get(chaos::get_blast_policy).put(chaos::update_blast_policy),
        )
        .route(
            "/projects/{project}/chaos/experiments",
            get(chaos::list_experiments).post(chaos::create_experiment),
        )
        .route(
            "/projects/{project}/chaos/experiments/{id}",
            get(chaos::get_experiment).delete(chaos::delete_experiment),
        )
        .route(
            "/projects/{project}/chaos/experiments/{id}/run",
            post(chaos::run_experiment),
        )
        .route(
            "/projects/{project}/chaos/experiments/{id}/schedule",
            post(chaos::schedule_experiment),
        )
        .route("/projects/{project}/chaos/runs", get(chaos::list_runs))
        .route("/projects/{project}/chaos/runs/{id}", get(chaos::get_run))
        .route(
            "/projects/{project}/chaos/runs/{id}/samples",
            post(chaos::push_run_sample),
        )
        .route(
            "/projects/{project}/chaos/runs/{id}/rollback",
            post(chaos::rollback_run),
        )
        .route(
            "/projects/{project}/chaos/gamedays",
            get(chaos::list_gamedays).post(chaos::create_gameday),
        )
        .route(
            "/projects/{project}/chaos/gamedays/{id}/run",
            post(chaos::run_gameday),
        )
        .route(
            "/projects/{project}/chaos/report",
            get(chaos::resilience_report),
        )
        // Observability and reliability (Phase 28)
        .route(
            "/projects/{project}/observability/dashboard",
            get(observability::dashboard),
        )
        .route(
            "/projects/{project}/observability/integrations",
            get(observability::list_integrations).post(observability::create_integration),
        )
        .route(
            "/projects/{project}/observability/integrations/{id}/test",
            post(observability::test_integration),
        )
        .route(
            "/projects/{project}/observability/logs",
            get(observability::query_logs).post(observability::ingest_logs),
        )
        .route(
            "/projects/{project}/observability/metrics",
            get(observability::query_metrics).post(observability::ingest_metrics),
        )
        .route(
            "/projects/{project}/observability/traces",
            get(observability::list_traces).post(observability::ingest_spans),
        )
        .route(
            "/projects/{project}/observability/traces/{trace_id}",
            get(observability::get_trace),
        )
        .route(
            "/projects/{project}/observability/errors",
            get(observability::list_errors).post(observability::record_error),
        )
        .route(
            "/projects/{project}/observability/errors/{id}",
            patch(observability::update_error),
        )
        .route(
            "/projects/{project}/observability/slos",
            get(observability::list_slos).post(observability::create_slo),
        )
        .route(
            "/projects/{project}/observability/slos/{id}/record",
            post(observability::record_slo_events),
        )
        .route(
            "/projects/{project}/observability/alert-rules",
            get(observability::list_alert_rules).post(observability::create_alert_rule),
        )
        .route(
            "/projects/{project}/observability/alerts",
            get(observability::list_alerts),
        )
        .route(
            "/projects/{project}/observability/alerts/evaluate",
            post(observability::evaluate_alerts),
        )
        .route(
            "/projects/{project}/observability/incidents",
            get(observability::list_incidents).post(observability::create_incident),
        )
        .route(
            "/projects/{project}/observability/incidents/{id}",
            patch(observability::update_incident),
        )
        .route(
            "/projects/{project}/observability/incidents/{id}/correlate",
            post(observability::correlate_incident),
        )
        // Developer portal (Phase 29)
        .route(
            "/projects/{project}/portal/analytics",
            get(portal::analytics),
        )
        .route(
            "/projects/{project}/portal/catalog",
            get(portal::list_catalog).post(portal::create_entity),
        )
        .route(
            "/projects/{project}/portal/catalog/{id}",
            get(portal::get_entity).delete(portal::delete_entity),
        )
        .route(
            "/projects/{project}/portal/catalog/{id}/docs",
            axum::routing::put(portal::update_entity_docs),
        )
        .route(
            "/projects/{project}/portal/catalog/{id}/dependencies",
            get(portal::list_dependencies).post(portal::add_dependency),
        )
        .route(
            "/projects/{project}/portal/catalog/{id}/scorecard",
            post(portal::evaluate_entity_scorecard),
        )
        .route(
            "/projects/{project}/portal/templates",
            get(portal::list_templates).post(portal::create_template),
        )
        .route(
            "/projects/{project}/portal/templates/{id}/execute",
            post(portal::execute_template),
        )
        .route(
            "/projects/{project}/portal/workflows",
            get(portal::list_workflows),
        )
        .route(
            "/projects/{project}/portal/scorecard-rules",
            get(portal::list_scorecard_rules).post(portal::create_scorecard_rule),
        )
        .route(
            "/projects/{project}/portal/onboarding",
            get(portal::list_onboarding).post(portal::create_onboarding),
        )
        .route(
            "/projects/{project}/portal/onboarding/{id}",
            patch(portal::update_onboarding),
        )
        // Cost management (Phase 30)
        .route("/projects/{project}/cost/dashboard", get(cost::dashboard))
        .route(
            "/projects/{project}/cost/records",
            get(cost::list_records).post(cost::ingest_record),
        )
        .route(
            "/projects/{project}/cost/ai",
            get(cost::list_ai_costs).post(cost::record_ai_cost),
        )
        .route(
            "/projects/{project}/cost/budgets",
            get(cost::list_budgets).post(cost::create_budget),
        )
        .route(
            "/projects/{project}/cost/budgets/evaluate",
            post(cost::evaluate_budgets),
        )
        .route(
            "/projects/{project}/cost/anomalies",
            get(cost::list_anomalies),
        )
        .route(
            "/projects/{project}/cost/recommendations",
            get(cost::list_recommendations),
        )
        .route(
            "/projects/{project}/cost/recommendations/{id}/apply",
            post(cost::apply_recommendation),
        )
        // Engineering insights (Phase 31)
        .route(
            "/projects/{project}/insights/dashboard",
            get(insights::dashboard),
        )
        .route(
            "/projects/{project}/insights/signals",
            post(insights::ingest_signal),
        )
        .route(
            "/projects/{project}/insights/kpis",
            get(insights::list_kpis).post(insights::create_kpi),
        )
        .route(
            "/projects/{project}/insights/reports",
            get(insights::list_reports).post(insights::create_report),
        )
        // Release management (Phase 32)
        .route(
            "/projects/{project}/releases",
            get(releases::list_releases).post(releases::create_release),
        )
        .route(
            "/projects/{project}/releases/{id}",
            get(releases::get_release),
        )
        .route(
            "/projects/{project}/releases/{id}/approve",
            post(releases::approve_release),
        )
        .route(
            "/projects/{project}/releases/{id}/promote",
            post(releases::promote_release),
        )
        .route(
            "/projects/{project}/releases/{id}/rollback",
            post(releases::rollback_release),
        )
        .route(
            "/projects/{project}/releases/calendar",
            get(releases::list_calendar).post(releases::create_calendar_window),
        )
        // Integrations, GraphQL, OpenAPI & Terraform provider (Phase 33)
        .route("/openapi.json", get(integrations::openapi_json))
        .route("/graphql", post(integrations::graphql_endpoint))
        .route(
            "/terraform/providers/v1/schema",
            get(integrations::terraform_provider_schema),
        )
        .route(
            "/projects/{project}/integrations",
            get(integrations::list_integrations).post(integrations::create_integration),
        )
        .route(
            "/projects/{project}/integrations/{id}/health",
            post(integrations::check_health),
        )
        .route(
            "/projects/{project}/integrations/{id}/dispatch",
            post(integrations::dispatch_action),
        )
        .route(
            "/projects/{project}/integrations/orchestrations",
            get(integrations::list_orchestrations).post(integrations::create_orchestration),
        )
        .route(
            "/projects/{project}/integrations/deliveries",
            get(integrations::list_deliveries),
        )
        // Application and AI security (Phase 34)
        .route(
            "/projects/{project}/appsec/posture",
            get(appsec::posture_summary),
        )
        .route(
            "/projects/{project}/appsec/dast",
            get(appsec::list_dast).post(appsec::run_dast),
        )
        .route(
            "/projects/{project}/appsec/api-endpoints",
            get(appsec::list_api_posture).post(appsec::register_api_posture),
        )
        .route(
            "/projects/{project}/appsec/ai-firewall",
            axum::routing::put(appsec::upsert_ai_policy),
        )
        .route(
            "/projects/{project}/appsec/inspect",
            post(appsec::inspect_runtime),
        )
        .route(
            "/projects/{project}/appsec/threats",
            get(appsec::list_threats),
        )
        // AI & autonomous delivery (Phase 35)
        .route("/mcp", post(ai::mcp_rpc))
        .route("/ai/marketplace", get(ai::marketplace))
        .route(
            "/projects/{project}/ai/policy",
            get(ai::get_policy).put(ai::update_policy),
        )
        .route(
            "/projects/{project}/ai/agents",
            get(ai::list_agents).post(ai::create_agent),
        )
        .route("/projects/{project}/ai/run", post(ai::invoke_agent))
        .route("/projects/{project}/ai/runs", get(ai::list_runs))
        .route(
            "/projects/{project}/ai/runs/{id}/approve",
            post(ai::approve_run),
        )
        .route("/projects/{project}/ai/audit", get(ai::list_audit))
        .route(
            "/projects/{project}/ai/graph",
            get(ai::knowledge_graph).post(ai::add_graph_edge),
        )
        .route(
            "/projects/{project}/ai/mcp-servers",
            get(ai::list_mcp_servers).post(ai::register_mcp_server),
        )
        // Enterprise scale & resilience (Phase 36)
        .route("/admin/scale/overview", get(scale::overview))
        .route(
            "/admin/scale/nodes",
            get(scale::list_nodes).post(scale::heartbeat_node),
        )
        .route("/admin/scale/nodes/elect", post(scale::elect_leader))
        .route(
            "/admin/scale/autoscaling",
            get(scale::list_scaling).post(scale::upsert_scaling),
        )
        .route(
            "/admin/scale/autoscaling/evaluate",
            post(scale::evaluate_scaling),
        )
        .route(
            "/admin/scale/regions",
            get(scale::list_regions).post(scale::upsert_region),
        )
        .route(
            "/admin/scale/regions/{code}/failover",
            post(scale::region_failover),
        )
        .route("/admin/scale/dispatch", post(scale::dispatch_work))
        .route(
            "/admin/scale/compliance",
            get(scale::list_compliance).post(scale::generate_compliance),
        )
        .fallback(|| async { ApiError::new(StatusCode::NOT_FOUND, "no such API endpoint") })
        .layer(middleware::from_fn(require_json_for_writes))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_two_factor,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            audit::audit_layer,
        ));

    Router::new()
        .nest("/api/v1", api)
        .route(
            "/.well-known/terraform.json",
            get(integrations::terraform_well_known),
        )
        .route("/healthz", get(operations::health))
        .route("/git/{project}/{repo}/{*rest}", any(git::handle))
        .route("/hooks/{token}", post(events::call_trigger))
        .route("/v2", get(registry::root))
        .route("/v2/", get(registry::root))
        .route("/v2/{*rest}", any(registry::handle))
        .route(
            "/iac-registry/{project}/modules/{ns}/{name}/{provider}/versions",
            get(iac::native_module_versions),
        )
        .route(
            "/pkg/{project}/tfstate/{workspace}",
            any(iac::tf_http_state_handler),
        )
        .route("/sdk/flags/config", get(feature_flags::sdk_config))
        .route("/sdk/flags/evaluate", post(feature_flags::sdk_evaluate))
        .route("/sdk/flags/track", post(feature_flags::sdk_track))
        .route(
            "/pkg/{project}/{*rest}",
            // Uploads are buffered: allow whole packages (base64 in npm and NuGet requests).
            any(packages::dispatch).layer(DefaultBodyLimit::max(packages::MAX_REQUEST_BYTES)),
        )
        .fallback(ui::serve)
        .layer(middleware::from_fn(security_headers))
        .layer(middleware::from_fn_with_state(state.clone(), authenticate))
        // Workspace hosts are a separate site: they never reach the main site's routes or its
        // cookie authentication.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            workspaces::dispatch,
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Resolves the request's user. Invalid credentials are rejected here, so no handler ever sees
/// a request whose credentials failed.
async fn authenticate(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    // The registry and SDK endpoints authenticate their own requests, without cookies.
    let path = req.uri().path();
    if path == "/v2" || path.starts_with("/v2/") || path.starts_with("/sdk/") {
        return next.run(req).await;
    }
    // A workspace's Git token works for Git, on its own repository only.
    if path.starts_with("/git/")
        && let Some((username, secret)) = crate::auth::basic_credentials(req.headers())
        && secret.starts_with(workspaces::GIT_TOKEN_PREFIX)
    {
        return match state
            .store
            .workspace_git_token(crate::auth::hash_token(&secret))
            .await
        {
            Ok((user, repo_id)) if user.username.eq_ignore_ascii_case(&username) => {
                req.extensions_mut().insert(CurrentUser(Some(user)));
                req.extensions_mut().insert(workspaces::RepoScope(repo_id));
                next.run(req).await
            }
            Ok(_) | Err(StoreError::NotFound) => (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, r#"Basic realm="Bytewharf""#)],
                "invalid credentials",
            )
                .into_response(),
            Err(e) => ApiError::internal(e).into_response(),
        };
    }
    // Git LFS transfers carry a short-lived token for one repository.
    if path.starts_with("/git/")
        && path.contains("/info/lfs/")
        && let Some(token) = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .filter(|t| t.starts_with(lfs::LFS_TOKEN_PREFIX))
            .map(str::to_string)
    {
        return match lfs::token_grant(&state, &token).await {
            Some((user, repo_id, write)) => {
                req.extensions_mut().insert(CurrentUser(Some(user)));
                req.extensions_mut().insert(workspaces::RepoScope(repo_id));
                req.extensions_mut().insert(lfs::LfsWrite(write));
                next.run(req).await
            }
            None => (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, r#"Basic realm="Bytewharf""#)],
                "invalid or expired token",
            )
                .into_response(),
        };
    }
    // A pipeline job's registry password works for its project's supply-chain uploads.
    if path.starts_with("/pkg/")
        && path.contains("/supply-chain/")
        && let Some(token) = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                v.strip_prefix("Bearer ").map(str::to_string).or_else(|| {
                    crate::auth::basic_credentials(req.headers()).map(|(_, secret)| secret)
                })
            })
            .filter(|t| t.starts_with(registry::REGISTRY_TOKEN_PREFIX))
    {
        return match state
            .store
            .run_by_registry_token(crate::auth::hash_token(&token))
            .await
        {
            Ok((run, project_id)) => {
                req.extensions_mut().insert(CurrentUser(None));
                req.extensions_mut().insert(supply_chain::PipelineRun {
                    run_id: run.id,
                    project_id,
                });
                next.run(req).await
            }
            Err(StoreError::NotFound) => (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, r#"Basic realm="Bytewharf""#)],
                "invalid or expired pipeline token",
            )
                .into_response(),
            Err(e) => ApiError::internal(e).into_response(),
        };
    }
    // Account passwords sent with HTTP Basic auth count towards the same throttles as the
    // sign-in form: per account, and per client address (so one address cannot try a password
    // against every account).
    let basic_login = crate::auth::basic_credentials(req.headers())
        .filter(|(_, secret)| !secret.starts_with(crate::auth::TOKEN_PREFIX))
        .map(|(name, _)| format!("login:{}", name.to_lowercase()));
    let address_key = basic_login.as_ref().and_then(|_| {
        req.extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|c| format!("ip:{}", c.0.ip()))
    });
    if let Some(key) = &basic_login
        && (state.limiter.blocked(key, ratelimit::ACCOUNT_LIMIT)
            || address_key
                .as_ref()
                .is_some_and(|a| state.limiter.blocked(a, ratelimit::ADDRESS_LIMIT)))
    {
        return ratelimit::too_many().into_response();
    }
    let result = state.auth.authenticate(req.headers()).await;
    if let Some(key) = &basic_login {
        match &result {
            Err(AuthError::Invalid) => {
                state.limiter.fail(key);
                if let Some(a) = &address_key {
                    state.limiter.fail(a);
                }
            }
            Ok(Some(_)) => state.limiter.clear(key),
            _ => {}
        }
    }
    match result {
        Ok(Some(user)) if password_basic_refused(&state, req.headers(), &user).await => (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, r#"Basic realm="Bytewharf""#)],
            "password sign-in is limited to admins here: use an API token",
        )
            .into_response(),
        Ok(user) => {
            req.extensions_mut().insert(CurrentUser(user));
            next.run(req).await
        }
        Err(AuthError::Invalid) => {
            let path = req.uri().path().to_string();
            // An expired cookie must not lock the browser out of signing in again, so routes
            // that need no identity (the UI's files, login, sign-up) continue signed out.
            // Everything else is rejected rather than treated as anonymous.
            let mut res = if signed_out_route(&path) {
                req.extensions_mut().insert(CurrentUser(None));
                next.run(req).await
            } else if path.starts_with("/git/") {
                (
                    StatusCode::UNAUTHORIZED,
                    [(header::WWW_AUTHENTICATE, r#"Basic realm="Bytewharf""#)],
                    "invalid credentials",
                )
                    .into_response()
            } else {
                ApiError::new(StatusCode::UNAUTHORIZED, "invalid credentials").into_response()
            };
            // Clear the stale cookie, unless the handler (signing in) just set a new one.
            let sets_session = res
                .headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|v| v.starts_with(&format!("{}=", crate::auth::SESSION_COOKIE)));
            if !sets_session {
                res.headers_mut()
                    .append(header::SET_COOKIE, clear_session_cookie().parse().unwrap());
            }
            res
        }
        Err(e) => ApiError::internal(e).into_response(),
    }
}

fn signed_out_route(path: &str) -> bool {
    path.starts_with("/api/v1/runner/")
        || path.starts_with("/api/v1/sso/")
        || matches!(
            path,
            "/api/v1/setup"
                | "/api/v1/health"
                | "/api/v1/auth/login"
                | "/api/v1/auth/login/two-factor"
                | "/api/v1/auth/signup"
                | "/api/v1/auth/logout"
        )
        || !(path.starts_with("/api/") || path.starts_with("/git/"))
}

/// Blocks cross-site form posts: a request that changes data must be JSON (which browsers cannot
/// send cross-site without a CORS preflight) or carry the custom X-Bytewharf-Request header.
async fn require_json_for_writes(req: Request, next: Next) -> Response {
    // Identity providers post SAML responses as forms, from their own site; the response is
    // checked by its signature and the pending sign-in it answers, not by a cookie.
    let path = req
        .uri()
        .path()
        .strip_prefix("/api/v1")
        .unwrap_or(req.uri().path());
    let saml_post = path.starts_with("/sso/") && path.ends_with("/acs");
    let safe = saml_post || matches!(req.method().as_str(), "GET" | "HEAD" | "OPTIONS");
    let json = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    if safe || json || req.headers().contains_key("x-bytewharf-request") {
        next.run(req).await
    } else {
        ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "requests that change data must send Content-Type: application/json",
        )
        .into_response()
    }
}

pub(crate) fn session_cookie_header(token: &str, max_age_secs: i64, secure: bool) -> String {
    format!(
        "{SESSION_COOKIE}={token}; Path=/; Max-Age={max_age_secs}; HttpOnly; SameSite=Lax{}",
        if secure { "; Secure" } else { "" }
    )
}

/// With two-factor authentication required by the organization, someone signed in without
/// it can only reach what they need to turn it on.
async fn require_two_factor(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let needs = req
        .extensions()
        .get::<CurrentUser>()
        .and_then(|u| u.0.as_ref())
        .is_some_and(|u| !u.two_factor);
    if needs && state.settings.get().await.require_two_factor {
        let path = req
            .uri()
            .path()
            .strip_prefix("/api/v1")
            .unwrap_or(req.uri().path());
        let allowed = path == "/user"
            || path.starts_with("/user/two-factor")
            || path.starts_with("/auth/")
            || path.starts_with("/sso/")
            || path.starts_with("/runner/")
            || path == "/setup";
        if !allowed {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "your organization requires two-factor authentication; turn it on in your settings",
                    "code": "two_factor_required",
                })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

pub(crate) fn clear_session_cookie() -> String {
    format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
}

/// An error response: `{"error": "..."}` with a status code. Internal errors are logged and
/// reported without detail.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn internal(err: impl std::fmt::Display) -> Self {
        tracing::error!("internal error: {err}");
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => Self::new(StatusCode::NOT_FOUND, "not found"),
            StoreError::Conflict => Self::new(StatusCode::CONFLICT, "already exists"),
            StoreError::LastAdmin => {
                Self::new(StatusCode::CONFLICT, "a project needs at least one admin")
            }
            other => Self::internal(other),
        }
    }
}

impl From<GitError> for ApiError {
    fn from(e: GitError) -> Self {
        match e {
            GitError::NotFound => Self::new(StatusCode::NOT_FOUND, "not found at that ref"),
            GitError::Invalid(_) => Self::bad_request(e.to_string()),
            other => Self::internal(other),
        }
    }
}

impl From<AuthError> for ApiError {
    fn from(e: AuthError) -> Self {
        match e {
            AuthError::Invalid => Self::new(StatusCode::UNAUTHORIZED, "invalid credentials"),
            other => Self::internal(other),
        }
    }
}

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        Self::internal(e)
    }
}

/// A JSON request body, capped at 1 MiB, with rejections reported as JSON errors.
pub struct JsonBody<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for JsonBody<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let bytes = axum::body::Bytes::from_request(req, state)
            .await
            .map_err(|e| ApiError::bad_request(format!("could not read body: {e}")))?;
        if bytes.len() > 1 << 20 {
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body too large",
            ));
        }
        serde_json::from_slice(&bytes)
            .map(JsonBody)
            .map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))
    }
}

/// What project and repository names may look like.
static SLUG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9._-]{0,62}$").unwrap());

pub(crate) fn valid_slug(s: &str) -> bool {
    SLUG.is_match(s) && !s.ends_with(".git") && !s.contains("..")
}

pub(crate) fn valid_branch(b: &str) -> bool {
    !b.is_empty()
        && b.len() <= 200
        && !b.starts_with('-')
        && !b.contains([' ', '~', '^', ':', '?', '*', '[', '\\', '\0'])
        && !b.contains("..")
        && !b.ends_with(".lock")
        && !b.ends_with('/')
}

/// Headers that keep content stored by users from running as part of this site. Every response
/// gets `nosniff`, a referrer policy, and is not frameable by other sites; responses that carry
/// stored artifacts or repository content are also sandboxed, so a browser opening one directly
/// runs no script with this origin's cookies.
async fn security_headers(req: axum::extract::Request, next: middleware::Next) -> Response {
    let path = req.uri().path().to_string();
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.entry(header::REFERRER_POLICY)
        .or_insert(HeaderValue::from_static("same-origin"));
    h.entry(header::X_FRAME_OPTIONS)
        .or_insert(HeaderValue::from_static("SAMEORIGIN"));
    let stored_content = path.starts_with("/v2/")
        || path.starts_with("/pkg/")
        || path.starts_with("/git/")
        || (path.starts_with("/api/v1/") && (path.contains("/raw/") || path.contains("/download")));
    if stored_content {
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("sandbox; default-src 'none'"),
        );
    } else if !path.starts_with("/api/") && !path.starts_with("/hooks/") {
        // The web app: only its own scripts run, and it talks only to this site, so an HTML
        // injection cannot load or send anything elsewhere. Mantine sets inline styles.
        h.entry(header::CONTENT_SECURITY_POLICY)
            .or_insert(HeaderValue::from_static(UI_CSP));
    }
    res
}

const UI_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
    img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; \
    base-uri 'self'; form-action 'self'; frame-ancestors 'self'";

/// Whether a request authenticated with an account password over HTTP Basic auth must be
/// refused because the organization limits password sign-in to site admins. API tokens are
/// still accepted.
pub(super) async fn password_basic_refused(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    user: &crate::store::User,
) -> bool {
    if user.is_admin {
        return false;
    }
    let Some((_, secret)) = crate::auth::basic_credentials(headers) else {
        return false;
    };
    if secret.starts_with(crate::auth::TOKEN_PREFIX) {
        return false;
    }
    state.settings.get().await.password_login == "admins"
}

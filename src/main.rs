use std::time::Duration;

use anyhow::Context;
use bytewharf::config::Config;
use bytewharf::server::{
    AppState, RUNNER_SILENCE_LIMIT_MS, init_signing, merge_queue_maintenance, registry_maintenance,
    remote_maintenance, router, serve_ssh, webhook_maintenance, workspace_maintenance,
};
use bytewharf::store::{Store, now_millis};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "bytewharf=info,tower_http=info".into()),
        )
        .init();

    let config = Config::from_env()?;
    let git_ok = tokio::process::Command::new(&config.git_binary)
        .arg("--version")
        .output()
        .await;
    if !git_ok.is_ok_and(|o| o.status.success()) {
        anyhow::bail!(
            "git executable {:?} not found or not working",
            config.git_binary
        );
    }
    std::fs::create_dir_all(&config.data_dir).context("create data dir")?;

    let store = Store::open(&config.database_path()).context("open database")?;
    tokio::spawn(clean_sessions(store.clone()));
    tokio::spawn(expire_stale_runs(store.clone()));
    let state = AppState::new(config.clone(), store).context("load the secret encryption key")?;
    tokio::spawn(registry_maintenance(state.clone()));
    tokio::spawn(workspace_maintenance(state.clone()));
    tokio::spawn(remote_maintenance(state.clone()));
    init_signing(&state).await;
    tokio::spawn(webhook_maintenance(state.clone()));
    tokio::spawn(merge_queue_maintenance(state.clone()));
    if let Some(addr) = &config.ssh_addr {
        let ssh = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("listen for SSH on {addr}"))?;
        tracing::info!(%addr, "git over ssh listening");
        let ssh_state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = serve_ssh(ssh_state, ssh).await {
                tracing::error!("ssh server stopped: {e:#}");
            }
        });
    }

    let listener = tokio::net::TcpListener::bind(&config.addr)
        .await
        .with_context(|| format!("listen on {}", config.addr))?;
    tracing::info!(addr = %config.addr, url = %config.base_url, data = %config.data_dir.display(), "bytewharf listening");

    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("shutting down");
        })
        .await?;
    Ok(())
}

async fn clean_sessions(store: Store) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tick.tick().await;
        if let Err(e) = store.delete_expired_sessions(now_millis()).await {
            tracing::warn!("clean expired sessions: {e}");
        }
    }
}

/// Fails runs whose runner has gone quiet, so they do not stay "running" forever.
async fn expire_stale_runs(store: Store) {
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    loop {
        tick.tick().await;
        match store
            .expire_stale_runs(now_millis() - RUNNER_SILENCE_LIMIT_MS)
            .await
        {
            Ok(0) => {}
            Ok(n) => tracing::warn!("{n} pipeline run(s) failed: their runner stopped responding"),
            Err(e) => tracing::warn!("expire stale runs: {e}"),
        }
    }
}

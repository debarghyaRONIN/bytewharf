use std::time::Duration;

use anyhow::Context;
use bytewharf::config::Config;
use bytewharf::server::{AppState, router};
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

    let listener = tokio::net::TcpListener::bind(&config.addr)
        .await
        .with_context(|| format!("listen on {}", config.addr))?;
    tracing::info!(addr = %config.addr, url = %config.base_url, data = %config.data_dir.display(), "bytewharf listening");

    axum::serve(listener, router(AppState::new(config, store)))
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

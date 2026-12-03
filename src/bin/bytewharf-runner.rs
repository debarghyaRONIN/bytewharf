//! Runs Bytewharf pipelines: `BYTEWHARF_URL=… BYTEWHARF_RUNNER_TOKEN=bwr_… bytewharf-runner`.

use bytewharf::runner::{RunnerConfig, run_forever};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| "bytewharf=info".into()),
        )
        .init();
    let cfg = RunnerConfig::from_env()?;
    tokio::select! {
        result = run_forever(cfg) => result,
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("stopping");
            Ok(())
        }
    }
}

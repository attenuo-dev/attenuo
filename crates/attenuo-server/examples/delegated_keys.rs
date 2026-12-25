//! A server whose tokens delegated keys sign (ADR-0041 section 2), for the integration tests of
//! the SDKs (`sdk/python/tests/test_integration.py`, `sdk/typescript/test/integration.test.ts`).
//! **For tests only**: no setting of a real server turns these keys on yet, and this program does
//! it through a test-only constructor.
//!
//! ```sh
//! cargo run -p attenuo-server --features testing --example delegated_keys -- \
//!     --config attenuo.toml
//! ```
//!
//! It reads the config file as `attenuo-server` does (no environment overrides). The issuer key
//! the file names certifies the delegated keys, which have the default times. It serves every
//! listener the file names until SIGINT or SIGTERM.

use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;

use attenuo_server::config::DelegatedKeyTimes;
use attenuo_server::{AppState, Config};

#[derive(Parser)]
struct Args {
    /// The server config.
    #[arg(long)]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    let config = Config::load(&args.config)?;
    let clock = attenuo_core::clock::system_clock();
    let times = DelegatedKeyTimes::default();
    let state = AppState::from_config_with_delegated_keys_for_tests(&config, clock, times)?;
    let state = Arc::new(state);
    let app = attenuo_server::router(state.clone(), config.upstreams.clone(), &config);
    let listener = tokio::net::TcpListener::bind(config.server.listen).await?;
    println!("listening");
    attenuo_server::run(
        &config,
        state,
        app,
        listener,
        attenuo_server::shutdown_signal(),
    )
    .await
}

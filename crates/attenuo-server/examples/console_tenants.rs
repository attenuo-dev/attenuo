//! A server with tenancy on, for the console's browser test of the tenant views
//! (`scripts/console-smoke.sh`, `tests/console/tenants.test.cjs`). **For tests only**: it marks
//! its store for tenancy by itself, which `attenuo-server` never does (an operator runs `attenuo
//! store enable-tenancy`), through a test-only constructor
//! (`attenuo_server::build_with_tenancy_for_tests`, the crate's `testing` feature, never part of
//! a release build or the image).
//!
//! ```sh
//! cargo run -p attenuo-server --features testing --example console_tenants -- \
//!     --config console-tenants.toml
//! ```
//!
//! It reads the config file as `attenuo-server` does (no environment overrides), marks the
//! config's store for tenancy (a store in memory becomes a file beside the tenants directory),
//! builds the server with its `[tenancy]` on, and serves every listener the file names (the
//! main one, the console and the others) as `attenuo-server` does, until SIGINT or SIGTERM. It
//! prints `listening` once the main listener is bound. The mark stays: no server without tenancy
//! runs on that store afterwards, so use one made for the test.

use std::path::PathBuf;

use clap::Parser;

use attenuo_server::Config;

#[derive(Parser)]
struct Args {
    /// The server config, with `[tenancy]`, `[admin_ui]` and `[admin_ui.oidc]`.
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
    let (app, state) = attenuo_server::build_with_tenancy_for_tests(&config)?;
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

//! `attenuo-server --config <file>` (or `ATTENUO_CONFIG=<file>`). `ATTENUO__<SECTION>__<KEY>`
//! variables override keys of the file ([`attenuo_server::config::Config::load_with_env`]).
//!
//! Logging is controlled by `RUST_LOG` (default `info`), its format by `[logging]` and
//! `ATTENUO_LOG_FORMAT` ([`attenuo_server::logging`]). `[telemetry]` adds OpenTelemetry trace
//! export over OTLP/HTTP ([`attenuo_server::telemetry`]).

#![warn(missing_docs)]
#![warn(unreachable_pub)]

use std::path::PathBuf;

use attenuo_server::config::{Config, CONFIG_ENV};
use clap::Parser;

/// attenuo: delegation tokens, per-call policy and a hash-chained audit log for AI agents.
#[derive(Debug, Parser)]
#[command(name = "attenuo-server", version, about)]
struct Args {
    /// Path to the TOML config file. Falls back to the ATTENUO_CONFIG environment variable.
    #[arg(long, short)]
    config: Option<PathBuf>,
    /// Postgres store only: let a takeover of this node go ahead although its files differ
    /// from the digests in force. The value is <combined>@<epoch>.<seq>, exactly as the
    /// refused takeover's log line (accept_value) or GET /admin/cluster (in_force.accept_value)
    /// shows it: the files' combined digest and the record of the digests in force it
    /// overrides. For files changed on purpose while no leader ran. Spent after one takeover,
    /// also across restarts; remove the flag afterwards.
    #[arg(long, value_name = "COMBINED@EPOCH.SEQ")]
    accept_cluster_digests: Option<String>,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let path = args
        .config
        .or_else(|| std::env::var_os(CONFIG_ENV).map(PathBuf::from))
        .ok_or_else(|| {
            anyhow::anyhow!("no config file: pass --config <file> or set {CONFIG_ENV}")
        })?;
    // `ATTENUO__<SECTION>__<KEY>` variables override the file's keys here, before any check.
    let (mut config, overridden) = Config::load_with_env(&path, std::env::vars_os())?;
    config.apply_env();
    // A flag, never a key of the file: an acceptance stays one start's.
    config.store.accept_cluster_digests = args.accept_cluster_digests;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(attenuo_server::blocking_threads(&config))
        .build()?
        .block_on(run(&path, config, &overridden))
}

async fn run(
    path: &std::path::Path,
    config: Config,
    overridden: &[attenuo_server::config::EnvOverride],
) -> anyhow::Result<()> {
    // Before the first client is made: the span exporter's, below.
    config.outgoing_tls.apply()?;
    // The subscriber needs `[logging]` and `[telemetry]`, so it is installed once the file is
    // read. An unknown log format or a bad `[telemetry]` section stops the server here; an
    // unreachable collector does not.
    let telemetry = attenuo_server::telemetry::init(&config.logging, &config.telemetry)?;
    tracing::info!(config = %path.display(), "config loaded");
    if !overridden.is_empty() {
        // Names only: a value may be a secret.
        let keys: Vec<String> = overridden.iter().map(ToString::to_string).collect();
        tracing::info!(
            keys = %keys.join(", "),
            "config keys overridden from the environment"
        );
    }
    let res = attenuo_server::serve(config).await;
    // After the request drain: give queued spans a bounded moment to leave the host.
    if telemetry.exporting() {
        let _ = tokio::task::spawn_blocking(move || {
            telemetry.shutdown(attenuo_server::telemetry::TELEMETRY_SHUTDOWN_GRACE)
        })
        .await;
    }
    res
}

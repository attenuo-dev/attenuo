//! `[[audit.export]]` (ADR-0036): audit records streamed to a SIEM, one follower per sink.
//!
//! **Where it runs.** Each sink has one thread with its own single-threaded Tokio runtime, as
//! `[audit.sink]` has. It holds a weak reference to the log. Nothing on the request path calls
//! it or waits for it: it reads committed records through the log's read connection, by seq,
//! after its cursor, every `poll_interval_ms`, and writes only its own cursor row.
//!
//! **One batch.** Read up to `max_batch_records` records after the cursor; check that the
//! first links to the cursor (seq and hash) and each to the one before; keep those `kinds`
//! allows, as lines ([`wire`]), while the body stays under `max_batch_bytes` (a record larger
//! than that goes alone). Mark the batch in flight and sync the WAL
//! ([`attenuo_audit::AuditExportCursors::export_mark_inflight`]; a mark or sync that fails sends
//! nothing, and counts as a failure), send it, and retry the same bytes after a jittered, capped exponential backoff
//! until the receiver accepts it. Then commit the cursor
//! ([`attenuo_audit::AuditExportCursors::export_commit`]). A batch whose records the filter left
//! out entirely moves the cursor without a request.
//!
//! **What stops it.** A shutdown ([`AuditExport::shutdown`]) lets each sink deliver what is
//! committed until the grace runs out, then cuts the request in flight. A sink whose log does
//! not continue from its cursor (the first record's seq or `prev_hash` is not the cursor's, or
//! the cursor is ahead of the head) is `halted`: it sends nothing more and says why, until the
//! operator renames the sink or restores the file the cursor belongs to.
//!
//! **Drops.** A prune that `max_lag_records` let past the cursor moved the cursor itself, in
//! its transaction, and counted the records ([`attenuo_audit::ExportCursor::dropped_total`]).
//! The sink notices the count grow, logs an error naming the range, and the next record it
//! sends carries `stream.dropped`. A batch being retried when such a prune lands is given up
//! before its next attempt, and the next batch is built from the moved cursor. A cursor left below the log's start while the sink was not
//! configured is moved and counted the same way before anything is sent.
//!
//! **Omitted arguments.** With `omit_arguments` the lines carry no plain hash, only
//! HMAC-SHA256 of each under the sink's blind key, from its cursor row: the line's own hashes
//! and every hash or digest a record carries in its members (`stream.blinded`;
//! [`wire::omit_arguments`]).
//!
//! **Sealed records.** An entry sealed under a customer-held key (ADR-0040) goes out as the
//! sink's `content` says: opened, as its envelope, or both. Records are opened one by one as the
//! batch is built ([`attenuo_audit::AuditLog::open_entry`]), after the read of the batch
//! returned, with no lock of the store held, on the sink's own thread: a key service that is
//! slow holds up this sink and nothing else. A record is opened once for its batch, which is
//! then sent again as it is. When a key cannot be had for now, the batch ends before that
//! record; the next step stops there, and the sink backs off as for a failed delivery. It
//! neither skips the record nor sends its envelope instead. When the key was withdrawn or is
//! refused alone, or the record does not open, no later try may help: the line goes out with
//! the envelope and says so (`stream.unopened`), so that one destroyed key does not hold the
//! sink, and a prune with it, for ever. With `omit_arguments` and `content = "opened"` the sink
//! promises to send the omitted members in no form, so that line has only the clear header of
//! the envelope. A refused key is not asked for again for a minute (`refused_keys.rs`).
//!
//! **A stop during a key call.** The log stays open while a record is opened, and a key call
//! cannot be cut: a stopped sink ends once the call under way returns, at most the time limits
//! of the calls for one record later. It asks for no other key, sends nothing and writes no
//! cursor. A server that stops at that moment closes its store that much later, or not at all
//! when the process ends first.
//!
//! **Secrets.** Read once here, at start, from a variable or a secret file
//! (`upstream_credentials::read_secret`); kept in memory that is zeroed on drop, and
//! sent in a header marked sensitive. No log line, error, status or metric holds one, nor the
//! URL beyond its host.

pub mod config;
pub mod http;
pub mod wire;

use std::collections::HashSet;
use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use attenuo_audit::{
    AuditEntry, AuditError, AuditExportCursors, ExportCursor, ExportProgress, ExportSinkSpec,
    ExportStart, SealingFault, TenantAuditStore, Unopened,
};
use attenuo_core::{Clock, DecisionRecord, RecordKind, TenantId};
use serde::Serialize;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::config::NOTIFY_SECRET_MIN_LEN;
use crate::metrics::{ExportCounters, Metrics};
use crate::opened::unopened;
use crate::refused_keys::RefusedKeys;
use crate::sink::{Backoff, Jitter};
use config::{ExportContent, ExportFormat, ExportSinkConfig, StartAt};
use http::{Batch, Transport, TransportParts};
use wire::{Blind, HecFields, SealedAs, StreamInfo};

/// Most bytes of a CA or client certificate file.
const MAX_PEM_BYTES: u64 = 1024 * 1024;

/// One sink, ready to start: its configuration, its client and its secrets.
struct PreparedSink {
    cfg: ExportSinkConfig,
    transport: Transport,
    kinds: Option<HashSet<RecordKind>>,
    hec: HecFields,
    /// With `omit_arguments`: the blind key from the sink's cursor row, set at start.
    blind: Option<Blind>,
}

/// Every `[[audit.export]]` sink checked, with its secrets read and its client built, before
/// the log is opened, so that a sink that cannot work stops the server before anything
/// starts.
pub struct Prepared {
    sinks: Vec<PreparedSink>,
    /// The tenant whose chain the sinks follow: `None` for the platform's (the default
    /// chain), whose series carry no `tenant` label and whose threads are the platform's.
    tenant: Option<TenantId>,
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared")
            .field("sinks", &self.sinks.len())
            .finish()
    }
}

/// A secret: one trailing newline dropped, printable ASCII, 1 to 4096 bytes.
fn secret_text(
    at: &str,
    source: &str,
    raw: &Zeroizing<String>,
) -> anyhow::Result<Zeroizing<String>> {
    let text = crate::upstream_credentials::strip_one_newline(raw);
    if text.is_empty() {
        anyhow::bail!("{at}: {source}: the secret is empty");
    }
    if text.len() > attenuo_proxy::credential::MAX_SECRET_BYTES {
        anyhow::bail!(
            "{at}: {source}: the secret is longer than {} bytes",
            attenuo_proxy::credential::MAX_SECRET_BYTES
        );
    }
    if !text.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        anyhow::bail!(
            "{at}: {source}: the secret holds a byte that is not printable ASCII (a space, a \
             control character or a second line)"
        );
    }
    Ok(Zeroizing::new(text.to_owned()))
}

/// The bearer token of `cfg`, when it has one, from its variable (through `env`) or its file.
/// With `of_tenant`, for a sink of a tenant's file, it holds at least
/// [`attenuo_proxy::credential::MIN_SECRET_BYTES`] bytes.
fn token_of(
    cfg: &ExportSinkConfig,
    of_tenant: bool,
    env: &impl Fn(&str) -> Option<OsString>,
) -> anyhow::Result<Option<Zeroizing<String>>> {
    if cfg.token_env.is_none() && cfg.token_path.is_none() {
        return Ok(None);
    }
    let at = cfg.at();
    let (source, raw) = crate::upstream_credentials::read_secret(
        &at,
        "token",
        cfg.token_env.as_deref(),
        cfg.token_path.as_deref(),
        env,
    )?;
    let token = secret_text(&at, &source, &raw)?;
    let least = attenuo_proxy::credential::MIN_SECRET_BYTES;
    if of_tenant && token.len() < least {
        anyhow::bail!(
            "{at}: {source}: the token must be at least {least} bytes in a tenant's file"
        );
    }
    Ok(Some(token))
}

/// The tokens of the sinks of a tenant's file, read and checked as its sinks take them, so
/// that a tenants reload refuses one that they would not start with.
///
/// # Errors
///
/// A token that cannot be read or used, or is too short. No message holds one.
pub(crate) fn check_tenant_tokens(sinks: &[ExportSinkConfig]) -> anyhow::Result<()> {
    for cfg in sinks {
        token_of(cfg, true, &|_| None)?;
    }
    Ok(())
}

impl Prepared {
    /// Check every sink, read its secrets (through `env`, [`std::env::var_os`] at start) and
    /// files, and build its client.
    ///
    /// # Errors
    ///
    /// A rule of [`config::check`]; a secret that is missing, empty, too long, not printable
    /// ASCII, shorter than 32 bytes for an HMAC key, or in a file open to others; a CA file or
    /// client certificate that cannot be read or used. No message holds a secret or the URL.
    pub fn from_config(
        sinks: &[ExportSinkConfig],
        env: impl Fn(&str) -> Option<OsString>,
    ) -> anyhow::Result<Self> {
        Self::prepare(sinks, env, None, None)
    }

    /// The sinks of the tenant `tenant` (not the default), from its `tenant.toml`: as
    /// [`from_config`](Self::from_config), with no environment variable read (a tenant's file
    /// may not name one; its secrets are `*_path` files in its directory, read through the
    /// files its tenants reload checked), and every client built under `egress` and each
    /// request's URL checked against it ([`crate::tenancy::egress::Egress`]). Its cursors are
    /// its chain's, its series carry its `tenant` label, and its threads run as background
    /// work of the tenant's chain ([`attenuo_audit::BackgroundJob::Export`]).
    ///
    /// # Errors
    ///
    /// As [`from_config`](Self::from_config).
    pub fn for_tenant(
        sinks: &[ExportSinkConfig],
        tenant: TenantId,
        egress: crate::tenancy::egress::Egress,
    ) -> anyhow::Result<Self> {
        Self::prepare(sinks, |_| None, Some(tenant), Some(egress))
    }

    fn prepare(
        sinks: &[ExportSinkConfig],
        env: impl Fn(&str) -> Option<OsString>,
        tenant: Option<TenantId>,
        egress: Option<crate::tenancy::egress::Egress>,
    ) -> anyhow::Result<Self> {
        config::check(sinks)?;
        let mut out = Vec::new();
        for cfg in sinks {
            let at = cfg.at();
            let token = token_of(cfg, tenant.is_some(), &env)?;
            let hmac_key = if cfg.hmac_secret_env.is_some() || cfg.hmac_secret_path.is_some() {
                let (source, raw) = crate::upstream_credentials::read_secret(
                    &at,
                    "hmac_secret",
                    cfg.hmac_secret_env.as_deref(),
                    cfg.hmac_secret_path.as_deref(),
                    &env,
                )?;
                let key = secret_text(&at, &source, &raw)?;
                if key.len() < NOTIFY_SECRET_MIN_LEN {
                    anyhow::bail!(
                        "{at}: {source}: the HMAC key must be at least {NOTIFY_SECRET_MIN_LEN} \
                         bytes"
                    );
                }
                Some(Zeroizing::new(key.as_bytes().to_vec()))
            } else {
                None
            };
            let roots = match &cfg.ca_pem_path {
                None => Vec::new(),
                Some(p) => crate::idp::jwks::read_ca_pem(p)
                    .map_err(|e| anyhow::anyhow!("{at}: ca_pem_path {}: {e}", p.display()))?,
            };
            let identity_pem = match (&cfg.client_cert_pem_path, &cfg.client_key_pem_path) {
                (Some(c), Some(k)) => {
                    let cert = crate::tls::read_file(c, MAX_PEM_BYTES, false).map_err(|e| {
                        anyhow::anyhow!("{at}: client_cert_pem_path {}: {e}", c.display())
                    })?;
                    let key =
                        Zeroizing::new(crate::tls::read_file(k, MAX_PEM_BYTES, true).map_err(
                            |e| anyhow::anyhow!("{at}: client_key_pem_path {}: {e}", k.display()),
                        )?);
                    let mut pem = Zeroizing::new(Vec::with_capacity(cert.len() + key.len() + 1));
                    pem.extend_from_slice(&cert);
                    pem.push(b'\n');
                    pem.extend_from_slice(&key);
                    Some(pem)
                }
                _ => None,
            };
            let transport = Transport::new(TransportParts {
                sink: cfg.name.clone(),
                url: cfg.url.clone(),
                host: config::url_host(&cfg.url),
                format: cfg.format,
                token,
                hmac_key,
                roots,
                identity_pem,
                timeout: Duration::from_secs(cfg.timeout_seconds),
                egress: egress.clone().map(|e| {
                    (
                        e,
                        tenant.as_ref().map_or_else(String::new, |t| t.to_string()),
                    )
                }),
            })?;
            out.push(PreparedSink {
                kinds: cfg.kinds.as_ref().map(|k| k.iter().copied().collect()),
                hec: HecFields {
                    index: cfg.splunk_index.clone(),
                    source: cfg
                        .splunk_source
                        .clone()
                        .unwrap_or_else(|| wire::DEFAULT_SPLUNK_SOURCE.into()),
                    sourcetype: cfg
                        .splunk_sourcetype
                        .clone()
                        .unwrap_or_else(|| wire::DEFAULT_SPLUNK_SOURCETYPE.into()),
                    host: cfg.splunk_host.clone(),
                },
                transport,
                cfg: cfg.clone(),
                blind: None,
            });
        }
        Ok(Self { sinks: out, tenant })
    }

    /// Say of each sink of an encrypted chain that gets the records opened what that means.
    fn warn_of_clear_copies(&self) {
        let tenant = self.tenant.as_ref().map_or("default", TenantId::as_str);
        for s in &self.sinks {
            if s.cfg.content != ExportContent::Sealed {
                tracing::warn!(
                    sink = %s.cfg.name,
                    tenant,
                    content = s.cfg.content.as_str(),
                    "[[audit.export]]: the audit log of this tenant is encrypted, and this \
                     sink sends its records opened: the receiver's copy is in the clear, and \
                     it stays readable when the key is withdrawn or destroyed. Set content = \
                     \"sealed\" to send the records as they are stored"
                );
            }
        }
    }

    /// Register the sinks' cursors in `audit` (and mark every other row inactive), and start
    /// one thread per sink. `None` when no sink is configured; the rows of earlier sinks are
    /// still marked inactive then, so they hold back no prune.
    ///
    /// With a `gate` (ADR-0037 section 2; plan PR 7b-2b) each sink acts only while the node
    /// serves, every step in the term it began in, and registers the cursors again at the
    /// start of each new term. With `register_now` false nothing is read or written now (a
    /// node on Postgres may not lead yet): the first term registers them.
    ///
    /// # Errors
    ///
    /// The cursors cannot be registered, or a thread cannot be started.
    pub fn start(
        self,
        audit: &Arc<dyn TenantAuditStore>,
        metrics: Arc<Metrics>,
        clock: Arc<dyn Clock>,
        gate: Option<crate::cluster::Workers>,
        register_now: bool,
    ) -> anyhow::Result<Option<AuditExport>> {
        let specs: Vec<ExportSinkSpec> = self
            .sinks
            .iter()
            .map(|s| ExportSinkSpec {
                name: s.cfg.name.clone(),
                max_lag_records: s.cfg.max_lag_records,
                start: match s.cfg.start {
                    StartAt::Beginning => ExportStart::Beginning,
                    StartAt::Now => ExportStart::Now,
                },
            })
            .collect();
        if audit.seals_records() {
            self.warn_of_clear_copies();
        }
        if !register_now {
            if self.sinks.is_empty() {
                return Ok(None);
            }
            let specs = Arc::new(specs);
            let mut handles = Vec::new();
            for s in self.sinks {
                handles.push(SinkHandle::spawn(
                    s,
                    Arc::downgrade(audit),
                    self.tenant.clone(),
                    metrics.clone(),
                    clock.clone(),
                    None,
                    Gated {
                        gate: gate.clone(),
                        specs: specs.clone(),
                        registered: None,
                    },
                )?);
            }
            return Ok(Some(AuditExport { sinks: handles }));
        }
        let rows = audit.export_register(&specs, clock.now_utc())?;
        for r in rows.iter().filter(|r| !r.active) {
            tracing::info!(
                sink = %r.name,
                delivered_seq = r.delivered_seq,
                "[[audit.export]]: a cursor row of a sink that is not configured is kept, \
                 inactive; it holds back no prune"
            );
        }
        if self.sinks.is_empty() {
            return Ok(None);
        }
        let registered = gate.as_ref().and_then(crate::cluster::Workers::term);
        let specs = Arc::new(specs);
        let mut handles = Vec::new();
        for mut s in self.sinks {
            let cursor = rows.iter().find(|r| r.name == s.cfg.name).cloned();
            if s.cfg.omit_arguments {
                let key = audit.export_blind_key(&s.cfg.name)?.ok_or_else(|| {
                    anyhow::anyhow!("[[audit.export]] `{}` has no cursor row", s.cfg.name)
                })?;
                s.blind = Some(Blind::new(key));
            }
            handles.push(SinkHandle::spawn(
                s,
                Arc::downgrade(audit),
                self.tenant.clone(),
                metrics.clone(),
                clock.clone(),
                cursor,
                Gated {
                    gate: gate.clone(),
                    specs: specs.clone(),
                    registered,
                },
            )?);
        }
        Ok(Some(AuditExport { sinks: handles }))
    }
}

/// What a sink is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkState {
    /// Started, nothing tried yet.
    Starting,
    /// Delivering, or caught up.
    Ok,
    /// The last attempt failed; the batch is sent again after a backoff.
    Retrying,
    /// The log does not continue from the cursor; nothing is sent (see the module docs).
    Halted,
    /// The sink's thread has ended (shutdown).
    Stopped,
    /// The sink's thread stopped on an internal error (a panic): nothing more is sent until
    /// the server is restarted.
    Failed,
}

impl SinkState {
    /// The value as the status and the log write it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Ok => "ok",
            Self::Retrying => "retrying",
            Self::Halted => "halted",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }
}

/// Failed attempts in a row after which a sink is reported degraded, whatever its lag: with
/// the default backoff (0.5 s doubling) that is about 8 seconds of failures.
pub const DEGRADED_AFTER_FAILURES: u32 = 5;

/// What a sink's thread reports, for `/readyz`, the admin route and the metrics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SinkStatus {
    /// The sink's name.
    pub name: String,
    /// `webhook` or `splunk_hec`.
    pub format: &'static str,
    /// The URL's host (never the path or query).
    pub host: String,
    /// What it is doing.
    pub state: SinkState,
    /// Halted or failed, [`DEGRADED_AFTER_FAILURES`] failed attempts in a row, or its lag in
    /// seconds above `degraded_lag_seconds`.
    pub degraded: bool,
    /// Records after the cursor.
    pub lag_records: u64,
    /// Age of the oldest record not delivered, in seconds.
    pub lag_seconds: u64,
    /// Failed attempts in a row; 0 after a success.
    pub consecutive_failures: u32,
    /// Why the last attempt failed, or why the sink is halted. Never a secret or the URL.
    pub last_error: Option<String>,
    /// Records delivered since start.
    pub delivered_since_start: u64,
    /// After a restart: the records from just after the cursor through this seq were in a
    /// batch that may have arrived before the stop, and are sent again.
    pub possible_duplicates_through: Option<u64>,
    /// When a prune was last refused or skipped because this sink had not delivered the
    /// records (RFC 3339); `None` since start.
    pub prune_held_at: Option<String>,
}

struct Shared {
    stop: AtomicBool,
    /// Set by a shutdown: deliver until then.
    flush_until: Mutex<Option<Instant>>,
    wake: tokio::sync::Notify,
    status: Mutex<SinkStatus>,
    degraded_lag: u64,
    /// Tests: the kind of background work the sink's thread ran as.
    #[cfg(test)]
    job: std::sync::OnceLock<Option<attenuo_audit::BackgroundJob>>,
}

impl Shared {
    fn update(&self, f: impl FnOnce(&mut SinkStatus)) {
        let mut s = self
            .status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let was = (s.state, s.degraded);
        f(&mut s);
        s.degraded = matches!(s.state, SinkState::Halted | SinkState::Failed)
            || s.consecutive_failures >= DEGRADED_AFTER_FAILURES
            || s.lag_seconds > self.degraded_lag;
        // Logged when it changes, not on every probe of `/readyz`.
        if s.degraded && !was.1 {
            tracing::warn!(
                sink = %s.name,
                state = s.state.as_str(),
                lag_records = s.lag_records,
                lag_seconds = s.lag_seconds,
                consecutive_failures = s.consecutive_failures,
                "[[audit.export]]: the sink is degraded"
            );
        } else if !s.degraded && was.1 {
            tracing::info!(sink = %s.name, state = s.state.as_str(), "[[audit.export]]: the sink is no longer degraded");
        }
    }

    fn snapshot(&self) -> SinkStatus {
        self.status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Time left before the shutdown's deadline; `None` while not stopping.
    fn left(&self) -> Option<Duration> {
        if !self.stopping() {
            return None;
        }
        let until = *self
            .flush_until
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Some(until.map_or(Duration::ZERO, |u| {
            u.saturating_duration_since(Instant::now())
        }))
    }

    /// Resolves when a shutdown's deadline has passed; never while not stopping.
    async fn deadline(&self) {
        loop {
            match self.left() {
                Some(l) if l.is_zero() => return,
                Some(l) => tokio::time::sleep(l).await,
                None => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    }

    /// Wait `d`, or less when stopped meanwhile.
    async fn pause(&self, d: Duration) {
        let d = self.left().map_or(d, |left| d.min(left));
        tokio::select! {
            () = tokio::time::sleep(d) => {}
            () = self.wake.notified() => {}
        }
    }
}

struct SinkHandle {
    name: String,
    shared: Arc<Shared>,
    done: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

/// The terms a sink acts in (see [`Prepared::start`]).
struct Gated {
    /// The node's terms; `None` (tests) acts as the only node always did.
    gate: Option<crate::cluster::Workers>,
    /// Every configured sink, registered again at each new term.
    specs: Arc<Vec<ExportSinkSpec>>,
    /// The term whose start registered the cursors.
    registered: Option<(u64, u64)>,
}

/// How often a gated sink looks again at whether the node serves, while it does not.
const GATE_POLL: Duration = Duration::from_millis(200);

/// Note a batch the cursor says may have been in flight before a stop or a failover, and set
/// the counters from the cursor.
fn note_cursor(name: &str, counters: &ExportCounters, cursor: &ExportCursor) -> Option<u64> {
    let possible = cursor
        .inflight_through
        .filter(|t| *t > cursor.delivered_seq);
    if let Some(t) = possible {
        tracing::warn!(
            sink = %name,
            from = cursor.delivered_seq + 1,
            through = t,
            "[[audit.export]]: a batch was in flight when the last server that delivered it \
             stopped or lost the lead; its records are sent again and the receiver may see them \
             twice (it drops a seq it has)"
        );
    }
    counters
        .dropped
        .store(cursor.dropped_total, Ordering::Relaxed);
    counters
        .delivered_seq
        .store(cursor.delivered_seq, Ordering::Relaxed);
    possible
}

impl SinkHandle {
    #[allow(clippy::too_many_arguments)]
    fn spawn(
        s: PreparedSink,
        audit: Weak<dyn TenantAuditStore>,
        tenant: Option<TenantId>,
        metrics: Arc<Metrics>,
        clock: Arc<dyn Clock>,
        cursor: Option<ExportCursor>,
        gated: Gated,
    ) -> anyhow::Result<Self> {
        let name = s.cfg.name.clone();
        let counters = match &tenant {
            None => metrics.audit_export_sink(&name),
            Some(t) => metrics.tenant_export_sink(t.as_str(), &name),
        };
        // A tenant's sink reaches its chain as background work of its own kind (one
        // connection of the pool for every tenant's sinks in turn), never through a place of
        // the tenant's requests.
        let job = tenant
            .as_ref()
            .map(|_| attenuo_audit::BackgroundJob::Export);
        let possible = cursor
            .as_ref()
            .and_then(|c| note_cursor(&name, &counters, c));
        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            flush_until: Mutex::new(None),
            wake: tokio::sync::Notify::new(),
            degraded_lag: s.cfg.degraded_lag_seconds,
            #[cfg(test)]
            job: std::sync::OnceLock::new(),
            status: Mutex::new(SinkStatus {
                name: name.clone(),
                format: s.cfg.format.as_str(),
                host: s.transport.host().to_owned(),
                state: SinkState::Starting,
                degraded: false,
                lag_records: 0,
                lag_seconds: 0,
                consecutive_failures: 0,
                last_error: None,
                delivered_since_start: 0,
                possible_duplicates_through: possible,
                prune_held_at: None,
            }),
        });
        let (tx, rx) = std::sync::mpsc::channel();
        let watch = shared.clone();
        let worker = Worker {
            seen_dropped: cursor.as_ref().map_or(0, |c| c.dropped_total),
            sink: s,
            audit,
            counters,
            clock,
            shared: shared.clone(),
            jitter: Jitter::new(),
            gated,
            unopened_run: None,
            refused: RefusedKeys::default(),
        };
        let thread_name = match &tenant {
            None => format!("audit-export-{name}"),
            Some(t) => format!("export-{t}-{name}"),
        };
        let span = crate::sink::tenant_span(tenant.as_ref().map(TenantId::as_str));
        std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let _span = span.entered();
                let body = move || {
                    #[cfg(test)]
                    let _ = watch.job.set(attenuo_audit::BackgroundJob::current());
                    match tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    {
                        Ok(rt) => {
                            // The server's own thread: gated, each step reads the log and moves
                            // its cursor in the term it began in (`Worker::run`).
                            let run = std::panic::AssertUnwindSafe(|| rt.block_on(worker.run()));
                            if std::panic::catch_unwind(run).is_err() {
                                tracing::error!(
                                    sink = %watch.snapshot().name,
                                    "[[audit.export]]: the sink stopped on an internal error; \
                                     nothing more is sent until the server is restarted, which \
                                     resumes from the cursor"
                                );
                                watch.update(|s| {
                                    s.state = SinkState::Failed;
                                    s.last_error = Some(
                                        "the sink stopped on an internal error; restart the server"
                                            .into(),
                                    );
                                });
                            }
                        }
                        Err(e) => tracing::error!(
                            error = %e,
                            "[[audit.export]]: the sink's runtime could not start"
                        ),
                    }
                };
                match job {
                    Some(job) => job.run(body),
                    None => body(),
                }
                let _ = tx.send(());
            })?;
        Ok(Self {
            name,
            shared,
            done: Mutex::new(Some(rx)),
        })
    }

    fn stop(&self, until: Instant) {
        *self
            .shared
            .flush_until
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(until);
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.wake.notify_one();
    }
}

/// The running sinks.
pub struct AuditExport {
    sinks: Vec<SinkHandle>,
}

impl AuditExport {
    /// Tests: the kind of background work each sink's thread ran as, once it started.
    #[cfg(test)]
    pub(crate) fn jobs(&self) -> Vec<Option<Option<attenuo_audit::BackgroundJob>>> {
        self.sinks
            .iter()
            .map(|s| s.shared.job.get().copied())
            .collect()
    }
}

impl std::fmt::Debug for AuditExport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditExport")
            .field(
                "sinks",
                &self.sinks.iter().map(|s| &s.name).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl AuditExport {
    /// Each sink's status, in configuration order.
    pub fn status(&self) -> Vec<SinkStatus> {
        self.sinks.iter().map(|s| s.shared.snapshot()).collect()
    }

    /// Record on sink `name` that a prune was held back by it at `at`.
    fn prune_held(&self, name: &str, at: String) {
        if let Some(s) = self.sinks.iter().find(|s| s.name == name) {
            s.shared.update(|st| st.prune_held_at = Some(at));
        }
    }

    /// Stop every sink at once, waiting for nothing (a tenant served no more, or whose sinks
    /// changed): each cursor stays where it is, and the request in flight is cut. The threads
    /// end on their own.
    pub fn stop_now(&self) {
        let now = Instant::now();
        for s in &self.sinks {
            s.stop(now);
        }
    }

    /// Stop every sink: each delivers what was committed until `grace` has passed, then its
    /// request in flight is cut. Returns once every sink's thread has ended, or soon after
    /// `grace` (a thread still finishing its last statement is not waited for longer).
    pub fn shutdown(&self, grace: Duration) {
        let until = crate::sink::instant_after(Instant::now(), grace);
        self.stop_by(until);
        let end = crate::sink::instant_after(until, Duration::from_millis(500));
        for s in &self.sinks {
            let rx = s
                .done
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(rx) = rx {
                let _ = rx.recv_timeout(end.saturating_duration_since(Instant::now()));
            }
        }
    }
}

impl AuditExport {
    /// Begin a stop that delivers what was committed until `until`, without waiting.
    pub(crate) fn stop_by(&self, until: Instant) {
        for s in &self.sinks {
            s.stop(until);
        }
    }
}

impl Drop for AuditExport {
    fn drop(&mut self) {
        // No flush: a shutdown that wants one calls `shutdown` first.
        let now = Instant::now();
        for s in &self.sinks {
            s.stop(now);
        }
    }
}

/// What one step of a sink did.
enum Step {
    /// Nothing to send now.
    Idle,
    /// The cursor moved; look again at once.
    Progress,
    /// The log does not continue from the cursor.
    Halted(String),
    /// A store error; look again after the poll interval.
    Store(String),
    /// The key of the sealed record at this seq cannot be had now, and why.
    KeysUnavailable(u64, String),
    /// Stopped (shutdown, or the store is gone).
    Stopped,
}

/// How [`Worker::deliver`] ended.
enum Delivery {
    /// The receiver accepted the batch.
    Accepted,
    /// A prune moved the cursor while the batch was being retried.
    Superseded,
    /// Stopped first.
    Stopped,
}

struct Worker {
    sink: PreparedSink,
    audit: Weak<dyn TenantAuditStore>,
    counters: Arc<ExportCounters>,
    clock: Arc<dyn Clock>,
    shared: Arc<Shared>,
    jitter: Jitter,
    /// `dropped_total` as last reported.
    seen_dropped: u64,
    /// The terms it acts in.
    gated: Gated,
    /// Why the last sealed record it tried did not open; `None` when it did. Logged when it
    /// changes, not for each record.
    unopened_run: Option<Closed>,
    /// The keys that were refused a short while ago: no key is asked for the other records
    /// under them.
    refused: RefusedKeys,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Worker {
    fn name(&self) -> &str {
        &self.sink.cfg.name
    }

    /// The lag now, in the metrics and the status.
    fn set_lag(&self, records: u64, seconds: u64) {
        self.counters.lag_records.store(records, Ordering::Relaxed);
        self.counters.lag_seconds.store(seconds, Ordering::Relaxed);
        self.shared.update(|s| {
            s.lag_records = records;
            s.lag_seconds = seconds;
        });
    }

    fn backoff(&self) -> Backoff {
        Backoff {
            initial: Duration::from_millis(self.sink.cfg.initial_backoff_ms),
            max: Duration::from_secs(self.sink.cfg.max_backoff_seconds),
        }
    }

    /// The scope of the next step: [`crate::cluster::Scope::Term`] of the term served now
    /// (gated), after the cursors were registered in it; `Err(())` while the node does not
    /// serve, or the registration failed (`Err(Some)`).
    fn admit(&mut self) -> Result<Option<crate::cluster::Scope>, Option<String>> {
        let Some(gate) = self.gated.gate.clone() else {
            return Ok(None);
        };
        let scope = gate.scope().ok_or(None)?;
        let term = crate::cluster::term_of(Some(scope));
        // Registering again at each new term does not keep delivery right: every batch reads
        // its cursor from the database (`step`), and no cursor row is ever deleted. It
        // refreshes what this sink keeps in memory from its row, the drop count last reported
        // and the possible duplicates note, so drops another leader reported in between are
        // not counted again here. A sink that skipped it would only miscount those.
        if self.gated.registered != term {
            crate::cluster::Scope::run(Some(scope), || self.register())?;
            self.gated.registered = term;
        }
        Ok(Some(scope))
    }

    /// Register every configured sink's cursor (a new term: this node may not have led
    /// before, or another node led in between), and read this sink's cursor and blind key.
    fn register(&mut self) -> Result<(), Option<String>> {
        let Some(audit) = self.audit.upgrade() else {
            return Err(Some("the audit store is closed".into()));
        };
        let rows = audit
            .export_register(&self.gated.specs, self.clock.now_utc())
            .map_err(|e| Some(e.to_string()))?;
        let Some(cursor) = rows.iter().find(|r| r.name == self.sink.cfg.name) else {
            return Err(Some("the sink has no cursor row".into()));
        };
        if self.sink.cfg.omit_arguments {
            let key = audit
                .export_blind_key(&self.sink.cfg.name)
                .map_err(|e| Some(e.to_string()))?
                .ok_or_else(|| Some("the sink has no cursor row".to_owned()))?;
            self.sink.blind = Some(Blind::new(key));
        }
        let possible = note_cursor(&self.sink.cfg.name, &self.counters, cursor);
        self.seen_dropped = cursor.dropped_total;
        self.shared
            .update(|s| s.possible_duplicates_through = possible);
        Ok(())
    }

    async fn run(mut self) {
        let poll = Duration::from_millis(self.sink.cfg.poll_interval_ms);
        let mut halted_logged: Option<String> = None;
        let mut failures: u32 = 0;
        loop {
            if self.shared.left().is_some_and(|l| l.is_zero()) {
                break;
            }
            let step = match self.admit() {
                Ok(scope) => crate::cluster::scoped(scope, self.step(scope)).await,
                Err(None) => {
                    // Not serving: nothing is read, sent or committed by this node.
                    if self.shared.stopping() {
                        break;
                    }
                    self.shared.pause(GATE_POLL).await;
                    continue;
                }
                Err(Some(e)) => Step::Store(e),
            };
            if !matches!(step, Step::Store(_) | Step::KeysUnavailable(..)) {
                failures = 0;
            }
            match step {
                Step::Progress => {
                    halted_logged = None;
                }
                Step::Idle => {
                    halted_logged = None;
                    if self.shared.stopping() {
                        break;
                    }
                    self.shared.pause(poll).await;
                }
                Step::Halted(why) => {
                    if halted_logged.as_deref() != Some(why.as_str()) {
                        tracing::error!(
                            sink = %self.name(),
                            "[[audit.export]]: halted, nothing more is sent: {why}. Rename the \
                             sink to start a new cursor, or restore the database file the \
                             cursor belongs to"
                        );
                        halted_logged = Some(why.clone());
                    }
                    self.shared.update(|s| {
                        s.state = SinkState::Halted;
                        s.last_error = Some(why);
                    });
                    if self.shared.stopping() {
                        break;
                    }
                    self.shared.pause(poll.max(Duration::from_secs(5))).await;
                }
                // Counted and shown like a failed delivery, and backed off the same way, so a
                // store that keeps failing (a sync that cannot be made, say) or a key service
                // that stays away is visible and degrades the sink.
                Step::Store(e) => {
                    tracing::warn!(sink = %self.name(), error = %e, "[[audit.export]]: the audit store failed; trying again");
                    failures = failures.saturating_add(1);
                    let why = format!("the audit store failed: {e}");
                    if self.back_off(why, failures, poll).await {
                        break;
                    }
                }
                Step::KeysUnavailable(seq, e) => {
                    tracing::warn!(
                        sink = %self.name(),
                        seq,
                        error = %e,
                        "[[audit.export]]: the key of a sealed record cannot be had now; \
                         trying again. This record and the ones after it wait"
                    );
                    failures = failures.saturating_add(1);
                    // Fixed words: the status shows this to every operator.
                    let why = format!(
                        "the record at seq {seq} cannot be opened: {}",
                        SealingFault::Unavailable
                    );
                    if self.back_off(why, failures, poll).await {
                        break;
                    }
                }
                Step::Stopped => break,
            }
        }
        self.shared.update(|s| s.state = SinkState::Stopped);
    }

    /// Show `why` nothing was sent, the `failures`-th time in a row, and wait before the next
    /// try. `true` when the server is stopping instead.
    async fn back_off(&mut self, why: String, failures: u32, poll: Duration) -> bool {
        let wait = self.backoff().delay(failures - 1, self.jitter.unit());
        self.shared.update(|s| {
            s.state = SinkState::Retrying;
            s.consecutive_failures = s.consecutive_failures.saturating_add(1);
            s.last_error = Some(why);
        });
        if self.shared.stopping() {
            return true;
        }
        self.shared.pause(wait.max(poll)).await;
        false
    }

    /// Report a growth of `dropped_total`, once.
    fn report_drops(&mut self, c: &ExportCursor) {
        if c.dropped_total <= self.seen_dropped {
            return;
        }
        let new = c.dropped_total - self.seen_dropped;
        self.seen_dropped = c.dropped_total;
        self.counters
            .dropped
            .store(c.dropped_total, Ordering::Relaxed);
        let (from, through) = c.last_drop.as_ref().map_or((0, 0), |d| (d.from, d.through));
        tracing::error!(
            sink = %self.name(),
            dropped = new,
            dropped_total = c.dropped_total,
            from,
            through,
            "[[audit.export]]: audit records were pruned before this sink delivered them \
             (max_lag_records); the receiver does not get them. The next record sent \
             carries stream.dropped"
        );
    }

    async fn step(&mut self, scope: Option<crate::cluster::Scope>) -> Step {
        let Some(audit) = self.audit.upgrade() else {
            return Step::Stopped;
        };
        let now = self.clock.now_utc();
        let cursor = match audit.export_cursor(self.name()) {
            Ok(Some(c)) => c,
            Ok(None) => return Step::Halted("the sink has no cursor row".into()),
            Err(e) => return Step::Store(e.to_string()),
        };
        self.report_drops(&cursor);
        match audit.export_skip_pruned(self.name(), now) {
            Ok(Some(_)) => return Step::Progress,
            Ok(None) => {}
            Err(e) => return Step::Store(e.to_string()),
        }
        let head = match audit.export_head() {
            Ok(h) => h,
            Err(e) => return Step::Store(e.to_string()),
        };
        let delivered = cursor.delivered_seq;
        self.counters
            .delivered_seq
            .store(delivered, Ordering::Relaxed);
        if delivered > head {
            self.set_lag(0, 0);
            return Step::Halted(format!(
                "the cursor (seq {delivered}) is ahead of the log's head (seq {head})"
            ));
        }
        let lag_records = head - delivered;
        self.counters
            .lag_records
            .store(lag_records, Ordering::Relaxed);
        if lag_records == 0 {
            // Caught up: nothing is failing any more (a batch given up after a prune moved
            // the cursor past it leaves its failures behind otherwise).
            self.counters.lag_seconds.store(0, Ordering::Relaxed);
            self.shared.update(|s| {
                s.state = SinkState::Ok;
                s.consecutive_failures = 0;
                s.last_error = None;
                s.lag_records = 0;
                s.lag_seconds = 0;
            });
            return Step::Idle;
        }
        let entries = match audit.range(delivered + 1, self.sink.cfg.max_batch_records) {
            Ok(e) => e,
            Err(e) => return Step::Store(e.to_string()),
        };
        let Some(first) = entries.first() else {
            return Step::Idle;
        };
        let lag_seconds = u64::try_from((now - first.record.at).whole_seconds()).unwrap_or(0);
        // Before the continuity check, so a halted sink's lag keeps moving too.
        self.set_lag(lag_records, lag_seconds);
        if let Some(why) = continuity(&cursor, &entries) {
            // A prune that `max_lag_records` let past the cursor between the read of the
            // cursor and the read of the range moves the cursor: look again, do not halt.
            return match audit.export_cursor(self.name()) {
                Ok(Some(again)) if again != cursor => Step::Progress,
                Ok(_) => Step::Halted(why),
                Err(e) => Step::Store(e.to_string()),
            };
        }
        // The read has returned: no lock of the store is held while a key is asked for.
        let (shared, run) = (&self.shared, &mut self.unopened_run);
        let refused = &mut self.refused;
        let built = build(
            &self.sink.cfg,
            self.sink.kinds.as_ref(),
            &self.sink.hec,
            self.sink.blind.as_ref(),
            &cursor,
            &entries,
            |entry| {
                if shared.left().is_some_and(|l| l.is_zero()) {
                    return Err(Wait::Stopped);
                }
                open(&*audit, refused, entry)
            },
        );
        // The keys may have taken long. A sink stopped meanwhile writes no cursor: another one of
        // its name may run by now, from the same row.
        if self.shared.left().is_some_and(|l| l.is_zero()) {
            return Step::Stopped;
        }
        note_unopened(&self.sink.cfg.name, run, &built.opened);
        let progress = built.progress;
        match built.wait {
            Some(Wait::Stopped) => return Step::Stopped,
            // The first record after the cursor: there is nothing to send before it.
            Some(wait) if progress.through == cursor.delivered_seq => return wait.step(),
            // What comes before that record goes out first; the next step finds it again.
            _ => {}
        }
        let Some(batch) = built.batch else {
            // Nothing in this range is for the sink: move past it.
            return match audit.export_commit(self.name(), &progress, now) {
                Ok(_) => Step::Progress,
                Err(e) => Step::Store(e.to_string()),
            };
        };
        if let Err(e) = audit.export_mark_inflight(self.name(), progress.through) {
            return Step::Store(e.to_string());
        }
        // Not held while the receiver answers: a stopped server's store closes meanwhile. (It is
        // held while a key service answers, which `build` waited for above: the log opens the
        // record.)
        drop(audit);
        let term = crate::cluster::term_of(scope);
        match self
            .deliver(&batch, progress.after, first.record.at, term)
            .await
        {
            Delivery::Accepted => {}
            Delivery::Superseded => return Step::Progress,
            Delivery::Stopped => return Step::Stopped,
        }
        let Some(audit) = self.audit.upgrade() else {
            return Step::Stopped;
        };
        match audit.export_commit(self.name(), &progress, self.clock.now_utc()) {
            Ok(c) => {
                self.counters
                    .delivered
                    .fetch_add(batch.records as u64, Ordering::Relaxed);
                self.counters
                    .delivered_seq
                    .store(c.delivered_seq, Ordering::Relaxed);
                for closed in built.opened.iter().filter_map(|(_, closed)| *closed) {
                    self.counters
                        .unopened(closed.why)
                        .fetch_add(1, Ordering::Relaxed);
                }
                self.shared.update(|s| {
                    s.state = SinkState::Ok;
                    s.consecutive_failures = 0;
                    s.last_error = None;
                    s.delivered_since_start += batch.records as u64;
                    if s.possible_duplicates_through
                        .is_some_and(|t| t <= c.delivered_seq)
                    {
                        s.possible_duplicates_through = None;
                    }
                });
                Step::Progress
            }
            Err(e) => Step::Store(e.to_string()),
        }
    }

    /// Send `batch` (built after the cursor at `after`) until the receiver accepts it.
    /// [`Delivery::Stopped`] when the shutdown's grace ran out first (the batch stays in
    /// flight and is sent again after the next start); [`Delivery::Superseded`] when, between
    /// two attempts, a prune moved the cursor past `after` (the batch holds pruned records, so
    /// the next one is built from the new cursor and carries `stream.dropped`).
    ///
    /// Gated, each attempt is made only while `term` is still served: once it is not, the
    /// batch is given up ([`Delivery::Superseded`]) and the next step, in the term served
    /// then, builds it again from the cursor in the database.
    async fn deliver(
        &mut self,
        batch: &Batch,
        after: u64,
        oldest: OffsetDateTime,
        term: Option<(u64, u64)>,
    ) -> Delivery {
        let backoff = self.backoff();
        let cfg = &self.sink.cfg;
        let mut attempt: u32 = 0;
        loop {
            if self.shared.left().is_some_and(|l| l.is_zero()) {
                return Delivery::Stopped;
            }
            if let (Some(g), Some(t)) = (&self.gated.gate, term) {
                if !g.still(t) {
                    tracing::info!(
                        sink = %cfg.name,
                        first_seq = batch.first_seq,
                        last_seq = batch.last_seq,
                        "[[audit.export]]: the term this batch was built in is over: not sent \
                         by this node"
                    );
                    return Delivery::Superseded;
                }
            }
            // A shutdown that begins while the request is in flight cuts it at its deadline.
            let result = tokio::select! {
                r = self.sink.transport.send(batch, unix_now()) => r,
                () = self.shared.deadline() => return Delivery::Stopped,
            };
            match result {
                Ok(()) => return Delivery::Accepted,
                Err(f) => {
                    self.counters.failures.fetch_add(1, Ordering::Relaxed);
                    let wait = backoff.delay(attempt, self.jitter.unit());
                    attempt = attempt.saturating_add(1);
                    let msg = f.to_string();
                    tracing::warn!(
                        sink = %cfg.name,
                        host = %self.sink.transport.host(),
                        first_seq = batch.first_seq,
                        last_seq = batch.last_seq,
                        attempt,
                        retry_in_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                        error = %msg,
                        "[[audit.export]]: delivery failed; the same batch is sent again"
                    );
                    self.shared.update(|s| {
                        s.state = SinkState::Retrying;
                        s.consecutive_failures = attempt;
                        s.last_error = Some(msg);
                    });
                    if self.shared.left().is_some_and(|l| l.is_zero()) {
                        return Delivery::Stopped;
                    }
                    self.shared.pause(wait).await;
                    let Some(audit) = self.audit.upgrade() else {
                        return Delivery::Stopped;
                    };
                    if let Ok(Some(c)) = audit.export_cursor(&cfg.name) {
                        if c.delivered_seq != after {
                            return Delivery::Superseded;
                        }
                    }
                    // The log keeps growing while the batch waits: the lag is what it is now.
                    if let Ok(head) = audit.export_head() {
                        let lag_seconds =
                            u64::try_from((self.clock.now_utc() - oldest).whole_seconds())
                                .unwrap_or(0);
                        self.set_lag(head.saturating_sub(after), lag_seconds);
                    }
                }
            }
        }
    }
}

/// A prune (manual or automatic) was refused or skipped with `export_behind`: find the sink
/// that holds it back now, count it (`audit_export_prune_holds_total{sink}`) and show it on
/// the sink's status (`prune_held_at`), so an operator sees which sink blocks retention.
/// Reads the cursors; never fails (a store error leaves the count as it is). The status shown is
/// that of `tenant`'s sinks.
pub fn note_prune_held(state: &crate::AppState, tenant: &crate::tenant::TenantState) {
    let Ok(Some((_, name))) = tenant.stores.audit.export_prune_hold() else {
        return;
    };
    let counters = if tenant.id().is_default() {
        state.metrics.audit_export_sink(&name)
    } else {
        state.metrics.tenant_export_sink(tenant.name(), &name)
    };
    counters.prune_holds.fetch_add(1, Ordering::Relaxed);
    let at = state
        .now()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    if let Some(e) = &tenant.audit_export {
        e.prune_held(&name, at);
    }
    tracing::warn!(
        sink = %name,
        "[[audit.export]]: a prune of the audit log waits for this sink, which has not \
         delivered the records; fix the receiver, or set the sink's max_lag_records"
    );
}

/// Why a batch ends before a sealed record that is due.
enum Wait {
    /// The key of the record at this seq cannot be had now, and why.
    Keys(u64, String),
    /// The store failed.
    Store(String),
    /// The shutdown's grace ran out.
    Stopped,
}

impl Wait {
    fn step(self) -> Step {
        match self {
            Self::Keys(seq, e) => Step::KeysUnavailable(seq, e),
            Self::Store(e) => Step::Store(e),
            Self::Stopped => Step::Stopped,
        }
    }
}

/// The record that the sealed `entry` of `audit` holds, or why it goes out unopened. It may ask a
/// key service and wait for it, but not for keys that were `refused` a short while ago.
///
/// # Errors
///
/// Why the record has to wait: only a refusal that says the record itself cannot be opened
/// lets it go out unopened.
fn open(
    audit: &dyn TenantAuditStore,
    refused: &mut RefusedKeys,
    entry: &AuditEntry,
) -> Result<Result<DecisionRecord, Closed>, Wait> {
    if let Some(closed) = refused.holds(entry, Instant::now()).and_then(for_good) {
        return Ok(Err(closed));
    }
    // Asked first: a log that gets its keys between the two answers for them, not for their
    // absence.
    let has_keys = audit.seals_records();
    match audit.open_entry(entry) {
        Ok(record) => Ok(Ok(record)),
        // A log refuses every sealed entry while it has no keys. That says nothing of the entry,
        // which may open once the log has them.
        Err(AuditError::Sealing { detail, .. }) if !has_keys => Err(Wait::Keys(entry.seq, detail)),
        Err(AuditError::Sealing { kind, detail }) => {
            refused.note(entry, kind, Instant::now());
            match for_good(kind) {
                Some(closed) => Ok(Err(closed)),
                None => Err(Wait::Keys(entry.seq, detail)),
            }
        }
        Err(e) => Err(Wait::Store(e.to_string())),
    }
}

/// Why a sealed record goes out unopened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Closed {
    /// What the line and the metric say.
    why: Unopened,
    /// The log's answer, which tells more than one cause of [`Unopened::NotOpened`] apart.
    fault: SealingFault,
}

/// Why a record that failed to open with `fault` goes out unopened, or `None` when it waits
/// ([`unopened`]).
fn for_good(fault: SealingFault) -> Option<Closed> {
    unopened(fault).map(|why| Closed { why, fault })
}

/// Log the start of a run of sealed records that go out unopened for one cause, and the end of
/// the last such run. `run` is what the last one before `opened` ([`Built::opened`]) came to.
fn note_unopened(sink: &str, run: &mut Option<Closed>, opened: &[(u64, Option<Closed>)]) {
    for (seq, now) in opened {
        if run == now {
            continue;
        }
        match now {
            Some(closed) => tracing::warn!(
                sink,
                seq,
                why = closed.why.as_str(),
                cause = %closed.fault,
                "[[audit.export]]: a sealed record cannot be opened: it, and each one after it \
                 for as long as this lasts, is sent unopened, with stream.unopened"
            ),
            None => tracing::info!(
                sink,
                seq,
                "[[audit.export]]: the sealed records can be opened again"
            ),
        }
        *run = *now;
    }
}

/// What [`build`] made of the records read.
struct Built {
    /// `None` when no record is to be sent.
    batch: Option<Batch>,
    /// How far the cursor moves once the batch was accepted.
    progress: ExportProgress,
    /// Why the batch ends before the next record; `None` when it ends for another reason.
    wait: Option<Wait>,
    /// The sealed records of the batch that were opened, by seq, and why one could not be.
    opened: Vec<(u64, Option<Closed>)>,
}

/// The batch of `entries` (read after `cursor`) for sink `cfg`, and the progress it makes:
/// the records `kinds` keeps, as lines, while the body stays within `max_batch_bytes` (a
/// first record larger than that goes alone). `None` for the batch when the filter keeps none
/// of them; the progress then still moves past them.
///
/// A sealed record that `kinds` keeps is opened with `open`, unless `content` is `sealed`. The
/// batch and the progress end before the first one that has to wait.
fn build(
    cfg: &ExportSinkConfig,
    kinds: Option<&HashSet<RecordKind>>,
    hec: &HecFields,
    blind: Option<&Blind>,
    cursor: &ExportCursor,
    entries: &[AuditEntry],
    mut open: impl FnMut(&AuditEntry) -> Result<Result<DecisionRecord, Closed>, Wait>,
) -> Built {
    let mut body: Vec<u8> = Vec::new();
    let mut records = 0usize;
    let mut first_seq = 0;
    let mut prev_seq = cursor.last_sent_seq;
    let mut dropped = cursor.pending_dropped;
    let mut through = cursor.delivered_seq;
    let mut through_hash = String::new();
    let mut wait = None;
    let mut opened = Vec::new();
    for e in entries {
        if kinds.is_none_or(|k| k.contains(&e.record.kind)) {
            let record = if e.is_sealed() && cfg.content != ExportContent::Sealed {
                match open(e) {
                    Ok(record) => Some(record),
                    Err(w) => {
                        wait = Some(w);
                        break;
                    }
                }
            } else {
                None
            };
            let info = StreamInfo {
                sink: &cfg.name,
                prev_seq,
                dropped,
                omit_arguments: cfg.omit_arguments,
                blind,
                sealed: match &record {
                    None => SealedAs::Envelope,
                    Some(Ok(r)) if cfg.content == ExportContent::Both => SealedAs::Both(r),
                    Some(Ok(r)) => SealedAs::Opened(r),
                    // Its envelope holds the omitted members, sealed: whoever gets the key later
                    // reads them.
                    Some(Err(closed))
                        if cfg.omit_arguments && cfg.content == ExportContent::Opened =>
                    {
                        SealedAs::Header(closed.why)
                    }
                    Some(Err(closed)) => SealedAs::Unopened(closed.why),
                },
            };
            let line = match cfg.format {
                ExportFormat::Webhook => wire::webhook_line(e, &info),
                ExportFormat::SplunkHec => wire::hec_event(e, &info, hec),
            };
            if records > 0 && body.len() + line.len() + 1 > cfg.max_batch_bytes {
                break;
            }
            body.extend_from_slice(line.as_bytes());
            body.push(b'\n');
            if records == 0 {
                first_seq = e.seq;
            }
            if let Some(record) = &record {
                opened.push((e.seq, record.as_ref().err().copied()));
            }
            records += 1;
            prev_seq = e.seq;
            dropped = 0;
        }
        through = e.seq;
        through_hash.clone_from(&e.entry_hash);
    }
    let progress = ExportProgress {
        after: cursor.delivered_seq,
        through,
        through_hash,
        last_sent: (records > 0).then_some(prev_seq),
    };
    let batch = (records > 0).then_some(Batch {
        body,
        first_seq,
        last_seq: prev_seq,
        records,
    });
    Built {
        batch,
        progress,
        wait,
        opened,
    }
}

/// Why `entries` (read after `cursor`) do not continue the cursor's log, if they do not: the
/// first must be the next seq with `prev_hash` the cursor's hash (when it knows it), and each
/// must link to the one before.
fn continuity(cursor: &ExportCursor, entries: &[AuditEntry]) -> Option<String> {
    let first = entries.first()?;
    if first.seq != cursor.delivered_seq + 1 {
        return Some(format!(
            "the record after the cursor (seq {}) is seq {}",
            cursor.delivered_seq, first.seq
        ));
    }
    if let Some(h) = cursor.delivered_hash.as_deref() {
        if h != first.prev_hash {
            return Some(format!(
                "the record at seq {} does not link to the hash the cursor delivered at seq {}",
                first.seq, cursor.delivered_seq
            ));
        }
    }
    for w in entries.windows(2) {
        if w[1].seq != w[0].seq + 1 || w[1].prev_hash != w[0].entry_hash {
            return Some(format!(
                "the record at seq {} does not link to the one before it",
                w[1].seq
            ));
        }
    }
    None
}

#[cfg(test)]
mod sealed_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use attenuo_core::{DecisionRecord, ToolCall};
    use serde_json::json;

    fn entries(n: usize, pad: usize) -> Vec<AuditEntry> {
        let mut out: Vec<AuditEntry> = Vec::new();
        for i in 0..n {
            let call = ToolCall::new("bank", "send", json!({"i": i}));
            let kind = if i % 2 == 0 { "decision" } else { "admin" };
            let r: DecisionRecord = serde_json::from_value(json!({
                "id": format!("00000000-0000-4000-8000-{:012}", i + 1),
                "at": "2026-11-29T10:00:00Z",
                "kind": kind,
                "decision": "allow",
                "reason": "x".repeat(pad),
                "originating_subject": "alice",
                "agents": [],
                "chain_depth": 0,
                "chain_digest": "0".repeat(64),
                "leases": [],
                "server": "bank",
                "tool": "send",
                "arguments_digest": call.arguments_digest(),
            }))
            .unwrap();
            let next = AuditEntry::next(out.last(), r);
            out.push(next);
        }
        out
    }

    /// [`super::build`] of records in the clear, for which no key is asked.
    fn build(
        cfg: &ExportSinkConfig,
        kinds: Option<&HashSet<RecordKind>>,
        hec: &HecFields,
        blind: Option<&Blind>,
        cursor: &ExportCursor,
        entries: &[AuditEntry],
    ) -> (Option<Batch>, ExportProgress) {
        let open = |e: &AuditEntry| panic!("a key was asked for the clear record at seq {}", e.seq);
        let built = super::build(cfg, kinds, hec, blind, cursor, entries, open);
        assert!(built.wait.is_none() && built.opened.is_empty());
        (built.batch, built.progress)
    }

    fn cursor(delivered: u64, last_sent: u64, pending: u64) -> ExportCursor {
        ExportCursor {
            name: "siem".into(),
            delivered_seq: delivered,
            delivered_hash: None,
            last_sent_seq: last_sent,
            inflight_through: None,
            pending_dropped: pending,
            dropped_total: pending,
            last_drop: None,
            max_lag_records: None,
            active: true,
            delivered_at: None,
            created_at: "2026-11-29T10:00:00Z".into(),
        }
    }

    fn hec() -> HecFields {
        HecFields {
            index: None,
            source: wire::DEFAULT_SPLUNK_SOURCE.into(),
            sourcetype: wire::DEFAULT_SPLUNK_SOURCETYPE.into(),
            host: None,
        }
    }

    /// The body stops before the line that would pass `max_batch_bytes`, the progress ends at
    /// the last line taken, a first line larger than the bound goes alone, and `kinds` skips
    /// records while the progress moves past them.
    #[test]
    fn a_batch_keeps_to_its_byte_bound_and_its_filter() {
        let es = entries(10, 1000);
        let mut cfg = ExportSinkConfig::new("siem", ExportFormat::Webhook, "https://s.example/");
        let one = wire::webhook_line(
            &es[0],
            &StreamInfo {
                sink: "siem",
                prev_seq: 0,
                dropped: 0,
                omit_arguments: false,
                blind: None,
                sealed: wire::SealedAs::Envelope,
            },
        )
        .len()
            + 1;
        cfg.max_batch_bytes = one * 3 + one / 2;
        let (batch, progress) = build(&cfg, None, &hec(), None, &cursor(0, 0, 0), &es);
        let batch = batch.unwrap();
        assert_eq!(batch.records, 3);
        assert!(batch.body.len() <= cfg.max_batch_bytes);
        assert_eq!((batch.first_seq, batch.last_seq), (1, 3));
        assert_eq!((progress.after, progress.through), (0, 3));
        assert_eq!(progress.through_hash, es[2].entry_hash);
        assert_eq!(progress.last_sent, Some(3));

        cfg.max_batch_bytes = one / 2;
        let (batch, progress) = build(&cfg, None, &hec(), None, &cursor(0, 0, 0), &es);
        assert_eq!(batch.unwrap().records, 1, "a large first line goes alone");
        assert_eq!(progress.through, 1);

        // Only decisions (odd seqs); the progress reaches the last record read.
        cfg.max_batch_bytes = 1 << 20;
        let kinds: HashSet<RecordKind> = [RecordKind::Decision].into_iter().collect();
        let (batch, progress) = build(&cfg, Some(&kinds), &hec(), None, &cursor(0, 0, 4), &es);
        let batch = batch.unwrap();
        assert_eq!(batch.records, 5);
        let lines: Vec<serde_json::Value> = std::str::from_utf8(&batch.body)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let prevs: Vec<u64> = lines
            .iter()
            .map(|l| l["stream"]["prev_seq"].as_u64().unwrap())
            .collect();
        assert_eq!(prevs, [0, 1, 3, 5, 7]);
        assert_eq!(lines[0]["stream"]["dropped"], 4, "on the first line only");
        assert!(lines[1..]
            .iter()
            .all(|l| l["stream"].get("dropped").is_none()));
        assert_eq!(progress.through, 10);

        // Nothing kept: no batch, and the progress still moves.
        let only_search: HashSet<RecordKind> = [RecordKind::Search].into_iter().collect();
        let (batch, progress) = build(
            &cfg,
            Some(&only_search),
            &hec(),
            None,
            &cursor(0, 0, 0),
            &es,
        );
        assert!(batch.is_none());
        assert_eq!((progress.through, progress.last_sent), (10, None));
    }

    /// A gap, a wrong link to the cursor, or a broken link inside the range each halt.
    #[test]
    fn continuity_names_the_break() {
        let es = entries(4, 1);
        let mut c = cursor(0, 0, 0);
        assert_eq!(continuity(&c, &es), None);
        assert!(continuity(&c, &es[1..]).unwrap().contains("is seq 2"));
        c = cursor(1, 1, 0);
        c.delivered_hash = Some("f".repeat(64));
        assert!(continuity(&c, &es[1..])
            .unwrap()
            .contains("does not link to the hash"));
        c.delivered_hash = Some(es[0].entry_hash.clone());
        assert_eq!(continuity(&c, &es[1..]), None);
        let mut broken = es[1..].to_vec();
        broken[1].prev_hash = "e".repeat(64);
        assert!(continuity(&c, &broken)
            .unwrap()
            .contains("seq 3 does not link"));
    }

    /// Degraded: halted or failed whatever the lag and the failures; after
    /// [`DEGRADED_AFTER_FAILURES`] failures in a row; past `degraded_lag_seconds`; and not
    /// otherwise.
    #[test]
    fn what_makes_a_sink_degraded() {
        let shared = Shared {
            stop: AtomicBool::new(false),
            flush_until: Mutex::new(None),
            wake: tokio::sync::Notify::new(),
            degraded_lag: 300,
            job: std::sync::OnceLock::new(),
            status: Mutex::new(SinkStatus {
                name: "s".into(),
                format: "webhook",
                host: "h".into(),
                state: SinkState::Ok,
                degraded: false,
                lag_records: 0,
                lag_seconds: 0,
                consecutive_failures: 0,
                last_error: None,
                delivered_since_start: 0,
                possible_duplicates_through: None,
                prune_held_at: None,
            }),
        };
        let degraded = |f: &dyn Fn(&mut SinkStatus)| {
            shared.update(|s| {
                s.state = SinkState::Ok;
                s.lag_seconds = 0;
                s.consecutive_failures = 0;
                f(s);
            });
            shared.snapshot().degraded
        };
        assert!(!degraded(&|_| {}));
        assert!(degraded(&|s| s.state = SinkState::Halted));
        assert!(degraded(&|s| s.state = SinkState::Failed));
        assert!(!degraded(&|s| s.state = SinkState::Retrying));
        assert!(!degraded(
            &|s| s.consecutive_failures = DEGRADED_AFTER_FAILURES - 1
        ));
        assert!(degraded(
            &|s| s.consecutive_failures = DEGRADED_AFTER_FAILURES
        ));
        assert!(!degraded(&|s| s.lag_seconds = 300));
        assert!(degraded(&|s| s.lag_seconds = 301));
    }
}

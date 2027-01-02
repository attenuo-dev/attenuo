//! Prometheus metrics: hand-rolled counters and histograms, plus the text exposition writer.
//!
//! No dependency: a few atomics and two small maps behind mutexes. Label values come from
//! fixed sets (reason codes, route templates, status codes, limit kinds, approver kinds), so
//! cardinality stays bounded: nothing is labelled by lease, user, run or argument value.
//! The endpoint lives on its own listener (`[metrics] listen`), never on the proxy port.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use attenuo_audit::Unopened;
use attenuo_audit::{AppendStats, SignerStats, WalStats};
use attenuo_core::{LimitKind, OutputLabel};
use attenuo_proxy::guard::STREAM_END_TOOL;
use attenuo_proxy::records::is_lease_refusal_tool;
use attenuo_proxy::{DroppedResponsesOn, Stage, StreamEndCause, UpstreamRequestKind};
use axum::extract::{MatchedPath, Request, State};
use axum::http::{header, HeaderValue};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;

use crate::user_exchange::{CountOutcomes, Outcome};

/// Upper bounds (seconds) of the `authorize_duration_seconds` buckets.
pub const BUCKETS: [f64; 11] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0,
];

/// Upper bounds (seconds) of the `proxy_stage_seconds` buckets: 1 us to 1 s, five per decade,
/// fine enough to read a median off stages that take a few microseconds.
pub const STAGE_BUCKETS: [f64; 31] = [
    1e-6, 2e-6, 3e-6, 5e-6, 7e-6, 1e-5, 2e-5, 3e-5, 5e-5, 7e-5, 1e-4, 2e-4, 3e-4, 5e-4, 7e-4, 1e-3,
    2e-3, 3e-3, 5e-3, 7e-3, 1e-2, 2e-2, 3e-2, 5e-2, 7e-2, 0.1, 0.2, 0.3, 0.5, 0.7, 1.0,
];

pub(crate) const PREFIX: &str = "attenuo";

/// The `kind` label values of the run-limit series, in index order (see [`kind_index`]).
const LIMIT_KINDS: [LimitKind; 4] = [
    LimitKind::Calls,
    LimitKind::Sum,
    LimitKind::CallsPer,
    LimitKind::Distinct,
];

fn kind_index(kind: LimitKind) -> usize {
    match kind {
        LimitKind::Calls => 0,
        LimitKind::Sum => 1,
        LimitKind::CallsPer => 2,
        LimitKind::Distinct => 3,
    }
}

/// The `by` label values of the approval series, in index order.
const APPROVER_KINDS: [&str; 2] = ["user", "operator"];

/// The pools the tenants share, as the `pool` label of `tenant_shares_oversubscribed` names
/// them.
pub(crate) const SHARE_POOLS: [&str; 5] = [
    "max_in_flight",
    "replay_capacity",
    "audit_queue_max",
    "max_sessions",
    "max_streams",
];

fn approver_index(by: &str) -> Option<usize> {
    APPROVER_KINDS.iter().position(|k| *k == by)
}

/// Where a decision met an exhausted run limit (the `at` label of
/// `budget_exhausted_total`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExhaustedAt {
    /// The limit check before Cedar, on the counters as read.
    Check = 0,
    /// The store's re-check in the charge transaction: a concurrent call of the run spent the
    /// budget after this one read it.
    Charge = 1,
}

/// Which `[limits]` rate limit refused a request (the `limit` label of
/// `requests_rate_limited_total`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitedBy {
    /// `token_requests_per_minute`, per authenticated agent.
    Token = 0,
    /// `token_unauthenticated_requests_per_minute`, per peer address.
    TokenUnauthenticated = 1,
    /// `mcp_requests_per_minute`, per run.
    Mcp = 2,
    /// `authzen_search_requests_per_minute`, per run.
    AuthzenSearch = 3,
    /// `admin_failed_auth_per_minute`, failed admin sign-ins per peer address.
    AdminFailedAuth = 4,
    /// `tenant_reloads_per_minute`, a tenant's own keys and policy reloads.
    TenantReload = 5,
    /// The fixed bound on the key bundles of a tenant (`GET /admin/encryption/keys`), no key of
    /// `[limits]`. Its series are written from its first refusal on.
    KeyBundle = 6,
}

impl RateLimitedBy {
    /// Every limit, in index order.
    pub const ALL: [RateLimitedBy; 7] = [
        RateLimitedBy::Token,
        RateLimitedBy::TokenUnauthenticated,
        RateLimitedBy::Mcp,
        RateLimitedBy::AuthzenSearch,
        RateLimitedBy::AdminFailedAuth,
        RateLimitedBy::TenantReload,
        RateLimitedBy::KeyBundle,
    ];

    /// The label value.
    pub fn label(self) -> &'static str {
        match self {
            RateLimitedBy::Token => "token",
            RateLimitedBy::TokenUnauthenticated => "token_unauthenticated",
            RateLimitedBy::Mcp => "mcp",
            RateLimitedBy::AuthzenSearch => "authzen_search",
            RateLimitedBy::AdminFailedAuth => "admin_failed_auth",
            RateLimitedBy::TenantReload => "tenant_reload",
            RateLimitedBy::KeyBundle => "key_bundle",
        }
    }

    /// Whether the series of this limit, now at `counts`, are written. Those of the key bundles
    /// are not before the first refusal: no server without encryption keys has a use for them.
    fn written(self, counts: &[AtomicU64; 2]) -> bool {
        self != RateLimitedBy::KeyBundle || counts.iter().any(|n| n.load(Ordering::Relaxed) > 0)
    }
}

/// How a client authentication failed (the `reason` label of
/// `client_auth_failures_total`): the kind of credential that was refused, from a fixed set,
/// never anything the request sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientAuthFailure {
    /// A client secret (HTTP Basic or the body fields): an unknown id or a wrong secret.
    Secret = 0,
    /// A client assertion (`private_key_jwt`) that did not verify.
    Assertion = 1,
    /// A TLS client certificate that does not authenticate the id the request names.
    Certificate = 2,
    /// No client credential where one is needed.
    Missing = 3,
    /// Credentials that cannot be read, or more than one kind of them.
    Malformed = 4,
    /// The list (`[[agents]]` or `[[peps]]`) is empty.
    NotConfigured = 5,
}

impl ClientAuthFailure {
    /// Every reason, in index order.
    pub const ALL: [ClientAuthFailure; 6] = [
        ClientAuthFailure::Secret,
        ClientAuthFailure::Assertion,
        ClientAuthFailure::Certificate,
        ClientAuthFailure::Missing,
        ClientAuthFailure::Malformed,
        ClientAuthFailure::NotConfigured,
    ];

    /// The label value.
    pub fn label(self) -> &'static str {
        match self {
            ClientAuthFailure::Secret => "secret",
            ClientAuthFailure::Assertion => "assertion",
            ClientAuthFailure::Certificate => "certificate",
            ClientAuthFailure::Missing => "missing",
            ClientAuthFailure::Malformed => "malformed",
            ClientAuthFailure::NotConfigured => "not_configured",
        }
    }
}

/// The `kind` label values of `client_auth_failures_total`: `[[agents]]` then `[[peps]]`.
pub const CLIENT_AUTH_KINDS: [&str; 2] = ["agent", "pep"];

/// How an admin sign-in failed (the `reason` label of `admin_auth_failures_total`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminAuthFailure {
    /// No bearer token.
    Missing = 0,
    /// A bearer token that is no admin credential here.
    Invalid = 1,
    /// The bearer token of an operator whose `expires_at` has passed.
    Expired = 2,
}

impl AdminAuthFailure {
    /// Every reason, in index order.
    pub const ALL: [AdminAuthFailure; 3] = [
        AdminAuthFailure::Missing,
        AdminAuthFailure::Invalid,
        AdminAuthFailure::Expired,
    ];

    /// The label value.
    pub fn label(self) -> &'static str {
        match self {
            AdminAuthFailure::Missing => "missing",
            AdminAuthFailure::Invalid => "invalid",
            AdminAuthFailure::Expired => "expired",
        }
    }
}

/// Why a rate limit refused a request (the `cause` label of `requests_rate_limited_total`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitCause {
    /// The caller used up its requests of the minute.
    Limit = 0,
    /// A new caller, and every tracked caller is inside its minute
    /// (`[limits] rate_limit_max_keys`).
    TableFull = 1,
}

/// Which `[limits]` deadline a request missed (the `kind` label of `request_timeouts_total`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutKind {
    /// `request_body_timeout_seconds`.
    Body = 0,
    /// `request_timeout_seconds`.
    Handler = 1,
}

/// What the look-up of the session of a request's cookie came to (`result` of
/// `console_session_lookups_total`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsoleLookup {
    /// A live session.
    Live,
    /// No live session has this id, or the time in the cookie has passed.
    None,
    /// No server with this issuer key and these settings made the cookie. The store was not
    /// asked.
    Foreign,
    /// The look-up got no turn: too many others ran and waited.
    Overloaded,
    /// The store did not answer, or what it holds cannot be read.
    Failed,
}

impl ConsoleLookup {
    /// In the order of the variants, which index the counters.
    const ALL: [Self; 5] = [
        Self::Live,
        Self::None,
        Self::Foreign,
        Self::Overloaded,
        Self::Failed,
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::None => "none",
            Self::Foreign => "foreign",
            Self::Overloaded => "overloaded",
            Self::Failed => "failed",
        }
    }
}

/// The steps on the way to a new delegated token key ([`Metrics`]' `delegated_key_failures`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DelegatedKeyStep {
    /// Reading the rows in force, at the start.
    Read,
    /// Withdrawing the rows in force, after the first try.
    Withdraw,
    /// Making the key and having the issuer key certify it.
    Certify,
    /// Writing the audit record.
    Record,
    /// Writing the row.
    Store,
    /// Putting the keys in force.
    Publish,
}

impl DelegatedKeyStep {
    /// Every step, in the order of its place in the counts.
    pub(crate) const ALL: [Self; 6] = [
        Self::Read,
        Self::Withdraw,
        Self::Certify,
        Self::Record,
        Self::Store,
        Self::Publish,
    ];

    /// The value of the `step` label.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Withdraw => "withdraw",
            Self::Certify => "certify",
            Self::Record => "record",
            Self::Store => "store",
            Self::Publish => "publish",
        }
    }
}

/// Why a TLS handshake of the main listener failed (the `reason` label of
/// `tls_handshake_failures_total`). A fixed set: the reason is read from the kind of the
/// error, never from anything the peer sent (see `tls::handshake_failure`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeFailure {
    /// The client sent a certificate that cannot be parsed, or whose handshake signature
    /// does not verify.
    BadClientCertificate = 0,
    /// The peer does not speak TLS 1.3 with `http/1.1` as this listener does: another TLS
    /// version, no common cipher suite or ALPN protocol, a message out of order, or
    /// bytes that are not TLS (a plain-HTTP request).
    Protocol = 1,
    /// The peer ended the handshake with a TLS alert, for example because it does not trust
    /// the server's certificate.
    PeerAlert = 2,
    /// The handshake was not done within `[limits] header_read_timeout_seconds`.
    Timeout = 3,
    /// Anything else: the connection closed or broke during the handshake.
    Other = 4,
    /// The client offers no key exchange group the listener accepts: with `key_exchange =
    /// "require_post_quantum"`, a client without `X25519MLKEM768`.
    KeyExchange = 5,
}

impl HandshakeFailure {
    /// Every reason, in index order.
    pub const ALL: [HandshakeFailure; 6] = [
        HandshakeFailure::BadClientCertificate,
        HandshakeFailure::Protocol,
        HandshakeFailure::PeerAlert,
        HandshakeFailure::Timeout,
        HandshakeFailure::Other,
        HandshakeFailure::KeyExchange,
    ];

    /// The label value.
    pub fn label(self) -> &'static str {
        match self {
            HandshakeFailure::BadClientCertificate => "bad_client_certificate",
            HandshakeFailure::Protocol => "protocol",
            HandshakeFailure::PeerAlert => "peer_alert",
            HandshakeFailure::Timeout => "timeout",
            HandshakeFailure::Other => "other",
            HandshakeFailure::KeyExchange => "key_exchange",
        }
    }
}

/// Who returned a run-limit charge (the `source` label of `budget_refunds_total`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefundSource {
    /// `POST /admin/budgets/refund`.
    Operator = 0,
    /// The pipeline, because the allowed decision's record could not be written.
    AuditError = 1,
}

/// Reads the WAL checkpointer's counters at render time (see [`Metrics::set_wal_source`]).
struct WalSource(Box<dyn Fn() -> Option<WalStats> + Send + Sync>);

impl std::fmt::Debug for WalSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WalSource")
    }
}

/// Reads the audit store's shed appends at render time (see [`Metrics::set_append_source`]).
struct AppendSource(Box<dyn Fn() -> Option<AppendStats> + Send + Sync>);

impl std::fmt::Debug for AppendSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AppendSource")
    }
}

/// Reads the checkpoint signer's state at render time (see [`Metrics::set_signer_source`]).
struct SignerSource(Box<dyn Fn() -> Option<SignerStats> + Send + Sync>);

impl std::fmt::Debug for SignerSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignerSource")
    }
}

/// Reads the audit database's size at render time (see [`Metrics::set_db_size_source`]).
struct DbSizeSource(Box<dyn Fn() -> Option<(u64, u64)> + Send + Sync>);

impl std::fmt::Debug for DbSizeSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DbSizeSource")
    }
}

/// All server metrics. Cheap to share: clone the `Arc`.
#[derive(Debug)]
pub struct Metrics {
    /// (decision, reason) -> count
    decisions: Mutex<BTreeMap<(String, String), u64>>,
    /// (route, status) -> count
    http: Mutex<BTreeMap<(String, u16), u64>>,
    tokens_root: AtomicU64,
    tokens_exchange: AtomicU64,
    leases_revoked: AtomicU64,
    /// Session bindings deleted by retention (`[leases] session_retention_seconds`).
    lease_sessions_pruned: AtomicU64,
    /// Leases deleted by retention (`[leases] retention_seconds`).
    leases_pruned: AtomicU64,
    /// Run state deleted by retention (`[leases] run_state_retention_seconds`), by
    /// [`RUN_STATE_KINDS`].
    run_state_pruned: [AtomicU64; 4],
    audit_append_errors: AtomicU64,
    /// Appends that failed with their outcome open (`audit_append_outcome_unknown_total`).
    audit_outcome_unknown: AtomicU64,
    /// Allowed calls stopped by the lease re-check after the append whose follow-up `deny`
    /// record could not be written (ADR-0037 section 11).
    lease_recheck_unrecorded: AtomicU64,
    /// `cluster_pod_label_patches_total{result}`: ok, then failed.
    pod_label_patches: [AtomicU64; 2],
    /// Undos of an unrecorded change that failed, by [`UNDO_KINDS`] (`undo_failed_total`).
    undo_failed: [AtomicU64; UNDO_KINDS.len()],
    /// When the last audit append failed, as milliseconds since `epoch` plus one; 0 when the
    /// last append succeeded or none has failed (`/readyz`, see
    /// [`audit_append_failing`](Metrics::audit_append_failing)).
    audit_append_failed_at: AtomicU64,
    /// The instant `audit_append_failed_at` counts from.
    epoch: std::time::Instant,
    audit_checkpoints: AtomicU64,
    /// `[audit.sink]` (SR-21): checkpoints delivered, delivery attempts that failed,
    /// items dropped (from a full queue, or at the end of a retired lane), the queue depth, and
    /// when the oldest undelivered checkpoint was queued (unix seconds, 0 when none).
    audit_sink_delivered: AtomicU64,
    audit_sink_failures: AtomicU64,
    audit_sink_dropped: AtomicU64,
    audit_sink_queue_depth: AtomicU64,
    audit_sink_oldest_unix: AtomicU64,
    /// `[approvals.notify]`: notifications delivered, delivery attempts that failed,
    /// notifications dropped (queue full, every attempt failed, or too many approvals waiting
    /// for their expiry), the queue depth and the open outbox rows.
    approval_notify: NotifyCounters,
    /// `[leases.notify]`: the same, for `lease.revoked` notices.
    lease_notify: NotifyCounters,
    /// `[[audit.export]]`: one set of series per sink, by name, in configuration order.
    audit_export: Mutex<Vec<(String, Arc<ExportCounters>)>>,
    /// The notifiers of the tenants other than the default, by tenant name: the approval
    /// notifier's counters and the revocation notifier's. Shown with a `tenant` label in the
    /// families of `[approvals.notify]` and `[leases.notify]`.
    tenant_notify: Mutex<BTreeMap<String, [Arc<NotifyCounters>; 2]>>,
    /// The export sinks of the tenants other than the default, by tenant name and sink name.
    /// Shown with a `tenant` label in the families of `[[audit.export]]`.
    tenant_export: Mutex<BTreeMap<(String, String), Arc<ExportCounters>>>,
    /// Time to decide one tool call.
    authorize: Histogram,
    /// Time for one audit append, lock wait and commit included.
    audit_append: Histogram,
    /// Per-stage time of proxied calls, indexed by [`Stage::index`].
    stages: [Histogram; Stage::ALL.len()],
    /// Unix time of the newest signed audit checkpoint this process wrote, 0 before the first.
    audit_checkpoint_last_unix: AtomicU64,
    /// Run limits (ADR-0010), by [`kind_index`]: limit counters charged by allowed calls,
    /// and `budget_exhausted` decisions by where the limit was met ([`ExhaustedAt`]).
    budget_charges: [AtomicU64; 4],
    budget_exhausted: [[AtomicU64; 2]; 4],
    /// Charges returned, by [`RefundSource`].
    budget_refunds: [AtomicU64; 2],
    /// Approvals (ADR-0009): pending approvals stored, decided by (outcome granted/declined,
    /// approver kind), consumed by approver kind, and refused because they had expired.
    approvals_created: AtomicU64,
    approvals_decided: [[AtomicU64; 2]; 2],
    approvals_consumed: [AtomicU64; 2],
    approvals_expired: AtomicU64,
    /// Gated calls refused `approval_declined` (ADR-0029).
    approvals_reask_refused: AtomicU64,
    /// Tenant keys refused because another tenant claimed the same `kid` (plan PR 7, PR 13):
    /// the one tenant that signs with it keeps it, a tenant that only lists it is refused.
    tenant_keys_shared: AtomicU64,
    /// Tenant keys not read within their deadline at a takeover or a tenants reload (plan
    /// PR 7): that tenant has no keys until its keys reload.
    tenant_key_reads_late: AtomicU64,
    /// Builds of a tenant's state for its routes that failed (plan PR 8): a file that no longer
    /// loads, files that changed since the tenants reload checked them, or a panic.
    tenant_builds_failed: AtomicU64,
    /// Reads of the declined approvals that failed, so the call was asked as before (ADR-0029).
    approvals_decline_lookup_errors: AtomicU64,
    /// Output labelling (ADR-0009): results recorded, by label (trusted, untrusted), and
    /// decisions on calls whose arguments matched the run's span index (calls the server
    /// matches: destructive ones, or every call when a policy reads argument taint), by
    /// decision (allow, deny).
    results_recorded: [AtomicU64; 2],
    taint_matches: [AtomicU64; 2],
    /// Decisions on calls of a run whose span index may lack some of what it has read, by
    /// decision (allow, deny).
    index_incomplete: [AtomicU64; 2],
    /// SR-55: time to acquire a run's lock, observed once per guarded decision (its count is
    /// the guarded decisions).
    run_lock_wait: Histogram,
    turn_wait: Histogram,
    /// The background WAL checkpointer of the audit store, when there is one.
    wal: OnceLock<WalSource>,
    /// The audit store's shed appends (the SQLite store's `append_stats`, set at start).
    append: OnceLock<AppendSource>,
    signer: OnceLock<SignerSource>,
    /// The audit database's size, read at render time when the store is free.
    db_size: OnceLock<DbSizeSource>,
    /// The last size read: `page_count * page_size` and `freelist_count * page_size`.
    audit_db_size_bytes: AtomicU64,
    audit_db_free_bytes: AtomicU64,
    /// Audit entries deleted by prunes of the log (`[audit.retention]`).
    audit_pruned_entries: AtomicU64,
    /// Unix time of the newest prune of the audit log (its anchor's `at`), read from the
    /// file at start and set by every prune since; 0 for a log never pruned.
    audit_prune_last_unix: AtomicU64,
    /// Runs of the automatic prune (`[audit.retention] prune = "auto"`), by (outcome,
    /// reason). Outcomes and reasons come from a fixed set ([`crate::auto_prune`]).
    audit_auto_prune_runs: Mutex<BTreeMap<(&'static str, &'static str), u64>>,
    /// Unix time the automatic prune last ran, whatever its outcome; 0 before the first run.
    audit_auto_prune_last_run_unix: AtomicU64,
    /// `GET` listen streams ended, by [`StreamEndCause::index`].
    streams_ended: [AtomicU64; StreamEndCause::ALL.len()],
    /// `stream.end` records not written, by [`StreamEndCause::index`] of the reason (only the
    /// [`StreamEndCause::RECORDED`] ones, which lead the list).
    stream_end_suppressed: [AtomicU64; StreamEndCause::RECORDED.len()],
    /// Lease-refusal records of undecided requests not written, by (tool, index of the
    /// reason). Tools come from a fixed set ([`is_lease_refusal_tool`]), so the map stays
    /// small; a series appears once counted.
    lease_refusal_suppressed: Mutex<BTreeMap<(String, usize), u64>>,
    /// With tenancy on, the series of each tenant served now, other than the default, by name
    /// ([`Metrics::serve_tenants`]); `None` with tenancy off, when no tenant series is written.
    tenants: Mutex<Option<BTreeMap<String, Arc<TenantCounters>>>>,
    /// 1 while the shares of the tenants served add up to more than the tenants' total of a
    /// pool, by [`SHARE_POOLS`] index.
    shares_oversubscribed: [AtomicU64; SHARE_POOLS.len()],
    /// Tenant directories refused because their name is retired, at a start or a tenants
    /// reload (`tenant_name_reuse_refused_total`, written only with tenancy on).
    name_reuse_refused: AtomicU64,
    /// The waits and refusals of background work for its store connections (Postgres), from
    /// the audit store ([`Metrics::watch_job_connections`]).
    job_connections: std::sync::OnceLock<Arc<attenuo_audit::JobConnections>>,
    /// The streams open at the proxy ([`Metrics::watch_streams`]).
    streams: std::sync::OnceLock<Arc<attenuo_proxy::SessionPool>>,
    /// `tools/list` entries the list screen hid (ADR-0011), by [`LIST_HIDE_REASONS`] index.
    list_entries_hidden: [AtomicU64; LIST_HIDE_REASONS.len()],
    /// Upstream answers withheld because they held the upstream's own credential (ADR-0030).
    upstream_credential_echoes: AtomicU64,
    upstream_messages_withheld: AtomicU64,
    /// Requests for a user's own token (ADR-0046), set once at start
    /// ([`Metrics::user_tokens`]).
    user_tokens: OnceLock<Arc<UserTokenCounters>>,
    /// The same for each tenant other than the default that has such an upstream, by its name
    /// ([`Metrics::tenant_user_tokens`]).
    tenant_user_tokens: Mutex<BTreeMap<String, Arc<TenantUserTokenCounters>>>,
    /// Upstream responses dropped because they answer no awaited request, by
    /// [`DroppedResponsesOn::ALL`] index.
    responses_dropped: [AtomicU64; DroppedResponsesOn::ALL.len()],
    /// Requests an upstream sent on its own that the proxy refused (`[[upstreams]]`
    /// `allow_sampling`, `allow_elicitation`), by [`UpstreamRequestKind::ALL`] index.
    upstream_requests_refused: [AtomicU64; UpstreamRequestKind::ALL.len()],
    /// Client messages the proxy refused as not well-formed JSON-RPC (`malformed_message`).
    malformed_messages: AtomicU64,
    /// `[limits]`: requests refused by the in-flight cap, by a rate limit (by
    /// [`RateLimitedBy`] and [`RateLimitCause`]), and past a deadline (by [`TimeoutKind`]).
    requests_shed: AtomicU64,
    rate_limited: [[AtomicU64; 2]; RateLimitedBy::ALL.len()],
    request_timeouts: [AtomicU64; 2],
    /// Finished TLS handshakes of the main and the console listener, by key exchange
    /// ([`attenuo_tls::KEY_EXCHANGE_LABELS`]).
    tls_handshakes: [AtomicU64; attenuo_tls::KEY_EXCHANGE_LABELS.len()],
    /// Failed client authentications, by [`CLIENT_AUTH_KINDS`] and [`ClientAuthFailure`].
    client_auth_failures: [[AtomicU64; ClientAuthFailure::ALL.len()]; 2],
    /// Failed admin sign-ins, by [`AdminAuthFailure`].
    admin_auth_failures: [AtomicU64; AdminAuthFailure::ALL.len()],
    /// `[server.tls]`: failed handshakes of the main listener, by [`HandshakeFailure`]; the
    /// first certificate's `notAfter` (Unix seconds, 0 without `[server.tls]`); and
    /// `POST /admin/tls/reload` calls that reached the files, by result (ok, failed).
    tls_handshake_failures: [AtomicU64; HandshakeFailure::ALL.len()],
    tls_certificate_not_after_unix: AtomicU64,
    tls_reloads: [AtomicU64; 2],
    /// The delegated token keys: how many are trusted, when the one that signs ends (Unix
    /// seconds, 0 for none), and the steps to a new one that failed, by [`DelegatedKeyStep`].
    delegated_keys_listed: AtomicU64,
    delegated_key_not_after_unix: AtomicU64,
    delegated_key_failures: [AtomicU64; DelegatedKeyStep::ALL.len()],
    /// The node's leadership counters (Postgres), once [`Metrics::watch_cluster`] set them.
    cluster: std::sync::OnceLock<Arc<crate::cluster::ClusterCounters>>,
    /// The tenants' egress counters, once [`Metrics::watch_egress`] set them (tenancy on).
    egress: std::sync::OnceLock<Arc<crate::tenancy::egress::EgressCounters>>,
    /// The keys of `[encryption]`, once [`Metrics::watch_encryption`] set them (with the
    /// section).
    encryption: std::sync::OnceLock<crate::encryption::measure::KeyMetrics>,
    /// The series of the identity provider's listener, once [`Metrics::watch_scim`] set them
    /// (`[admin_ui.scim]` on).
    scim: std::sync::OnceLock<Arc<crate::scim::metrics::ScimMetrics>>,
    /// The store's tenancy state as this node last read it, once
    /// [`Metrics::watch_tenancy_store_state`] set it (tenancy on).
    tenancy_store_state: std::sync::OnceLock<Arc<crate::tenancy::platform::StoreStateSeen>>,
    /// Tenancy is on: the drift and mismatch series of the cluster's digests also name the
    /// sets of `[tenancy]` ([`Metrics::show_tenancy_digest_sets`]); without it they name the
    /// five they always named.
    tenancy_digest_sets: std::sync::atomic::AtomicBool,
    /// Client certificates accepted through an intermediate CA the client sent that has no
    /// CRL in its entry (`tls_client_crl_missing = "allow"`), by list (agents, peps).
    client_certificate_crl_unchecked: [AtomicU64; 2],
    /// Fetches of SPIFFE bundles for client certificates (`tls_client_spiffe_bundle_url`), by
    /// [`crate::client_spiffe::FetchResult`].
    spiffe_bundle_fetches: [AtomicU64; 3],
    /// The bundle sources of the lists, read at a render for the age and unusable gauges.
    spiffe_bundle_sources: crate::client_spiffe::StatusList,
    /// An external signer (`[issuer.vault]`, `[issuer.gcp_kms]`, `[issuer.pkcs11]`): signatures
    /// asked for, by result (`ok` then [`attenuo_token::SignerErrorKind::ALL`]), and the time
    /// each took, retries
    /// included.
    signer_requests: [AtomicU64; 1 + attenuo_token::SignerErrorKind::ALL.len()],
    signer_duration: Histogram,
    /// Signatures refused at once in the external signer's fail-fast window, without asking it.
    signer_fail_fast: AtomicU64,
    /// Signatures held back by `max_signatures_per_second`, by
    /// [`attenuo_token::SignatureClass::ALL`].
    signer_rate_limited: [AtomicU64; 2],
    /// Operator actions that took effect without their audit record, by tool
    /// ([`attenuo_audit::SLACK_TOOLS`]).
    admin_actions_unaudited: [AtomicU64; UNAUDITED_TOOLS.len()],
    /// Console sign-in (`[admin_ui.oidc]`) is on: `console_token_logins_total`, and the
    /// `console_roles` set of the cluster's drift and mismatch series, are written only then,
    /// so a server without it writes the series it always wrote.
    console_sso: std::sync::atomic::AtomicBool,
    /// Logins to the console with an admin token while sign-in is on (break-glass).
    console_token_logins: AtomicU64,
    /// Console sign-ins refused because sessions whose roles all come from tenant files had
    /// their share of the session cap (tenancy on).
    console_tenant_share_refusals: AtomicU64,
    /// Look-ups of the session of a request's cookie, by [`ConsoleLookup`].
    console_session_lookups: [AtomicU64; ConsoleLookup::ALL.len()],
    /// The callbacks of console sign-ins that ask the identity provider, or wait to.
    /// Those of the open places, and those of the kept ones.
    sign_in_callbacks: [std::sync::Arc<SignInCallbacks>; 2],
    /// How the last signature of each class asked of the external signer went: 0 none yet,
    /// 1 it verified, 2 it failed (for `/readyz`), by [`attenuo_token::SignatureClass::ALL`].
    signer_last: [std::sync::atomic::AtomicU8; 2],
    /// What `/readyz` last showed for the signer (0 nothing, 1 ok, 2 failing), so that it
    /// logs a change and not every probe.
    signer_shown: std::sync::atomic::AtomicU8,
    /// The access tokens of the external signers in use, for `/readyz`: one, or two while a keys
    /// reload puts another in its place. A signer that is dropped takes its own along.
    signer_credentials: Mutex<Vec<std::sync::Weak<crate::cloud::gcp::token::TokenProvider>>>,
}

/// The `kind` labels of `undo_failed_total`: what the undo that failed was for
/// (`authz::quarantine::UndoKind`, in its order).
pub const UNDO_KINDS: [&str; 4] = [
    "approval_request",
    "approval_decision",
    "lease_issue",
    "lease_renew",
];

/// The tools of `admin_actions_unaudited_total`: the actions that stand without
/// their audit record when it cannot be written ([`attenuo_audit::SLACK_TOOLS`] without the
/// promotion, a budget refund, the delete of a user's connections, and a new group of console
/// accounts), and
/// [`UNAUDITED_FOR_A_KEY`].
pub const UNAUDITED_TOOLS: [&str; 14] = [
    attenuo_audit::SLACK_TOOLS[0],
    attenuo_audit::SLACK_TOOLS[1],
    attenuo_audit::SLACK_TOOLS[2],
    attenuo_audit::SLACK_TOOLS[3],
    attenuo_audit::SLACK_TOOLS[4],
    "admin.budget.refund",
    crate::connect::deletion::TOOL,
    attenuo_audit::ACCOUNT_DEACTIVATE_TOOL,
    attenuo_audit::ACCOUNT_DELETE_TOOL,
    crate::scim::group_calls::CREATE_TOOL,
    attenuo_audit::GROUP_CHANGE_TOOL,
    attenuo_audit::GROUP_DELETE_TOOL,
    UNAUDITED_FOR_A_KEY[0],
    UNAUDITED_FOR_A_KEY[1],
];

/// Those of [`UNAUDITED_TOOLS`] that are counted only when the keys of a sealed audit log cannot
/// be used (ADR-0040): the console's. The series of each is written once it was counted, so a
/// server with no customer-held keys writes the series it always wrote.
pub const UNAUDITED_FOR_A_KEY: [&str; 2] =
    ["admin.console.logout", "admin.console.sessions.revoke"];

/// The reasons of `proxy_list_entries_hidden_total`, the list screen's hide reasons.
pub const LIST_HIDE_REASONS: [&str; 3] = [
    attenuo_policy::HIDE_POLICY,
    attenuo_policy::HIDE_NOT_IN_CATALOG,
    attenuo_policy::HIDE_INVALID_NAME,
];

impl Default for Metrics {
    fn default() -> Self {
        Self {
            decisions: Mutex::default(),
            http: Mutex::default(),
            tokens_root: AtomicU64::default(),
            tokens_exchange: AtomicU64::default(),
            leases_revoked: AtomicU64::default(),
            lease_sessions_pruned: AtomicU64::default(),
            leases_pruned: AtomicU64::default(),
            run_state_pruned: Default::default(),
            audit_append_errors: AtomicU64::default(),
            audit_outcome_unknown: AtomicU64::default(),
            lease_recheck_unrecorded: AtomicU64::default(),
            pod_label_patches: Default::default(),
            undo_failed: Default::default(),
            audit_append_failed_at: AtomicU64::default(),
            epoch: std::time::Instant::now(),
            audit_checkpoints: AtomicU64::default(),
            audit_sink_delivered: AtomicU64::default(),
            audit_sink_failures: AtomicU64::default(),
            audit_sink_dropped: AtomicU64::default(),
            audit_sink_queue_depth: AtomicU64::default(),
            audit_sink_oldest_unix: AtomicU64::default(),
            approval_notify: NotifyCounters::default(),
            lease_notify: NotifyCounters::default(),
            audit_export: Mutex::new(Vec::new()),
            tenant_notify: Mutex::new(BTreeMap::new()),
            tenant_export: Mutex::new(BTreeMap::new()),
            authorize: Histogram::new(&BUCKETS),
            audit_append: Histogram::new(&BUCKETS),
            stages: std::array::from_fn(|_| Histogram::new(&STAGE_BUCKETS)),
            audit_checkpoint_last_unix: AtomicU64::default(),
            budget_charges: Default::default(),
            budget_exhausted: Default::default(),
            budget_refunds: Default::default(),
            approvals_created: AtomicU64::default(),
            approvals_decided: Default::default(),
            approvals_consumed: Default::default(),
            approvals_expired: AtomicU64::default(),
            approvals_reask_refused: AtomicU64::default(),
            tenant_keys_shared: AtomicU64::default(),
            tenant_key_reads_late: AtomicU64::default(),
            tenant_builds_failed: AtomicU64::default(),
            approvals_decline_lookup_errors: AtomicU64::default(),
            results_recorded: Default::default(),
            taint_matches: Default::default(),
            index_incomplete: Default::default(),
            run_lock_wait: Histogram::new(&STAGE_BUCKETS),
            turn_wait: Histogram::new(&STAGE_BUCKETS),
            wal: OnceLock::new(),
            append: OnceLock::new(),
            signer: OnceLock::new(),
            db_size: OnceLock::new(),
            audit_db_size_bytes: AtomicU64::default(),
            audit_db_free_bytes: AtomicU64::default(),
            audit_pruned_entries: AtomicU64::default(),
            audit_prune_last_unix: AtomicU64::default(),
            audit_auto_prune_runs: Mutex::default(),
            audit_auto_prune_last_run_unix: AtomicU64::default(),
            streams_ended: Default::default(),
            stream_end_suppressed: Default::default(),
            lease_refusal_suppressed: Mutex::default(),
            tenants: Mutex::new(None),
            shares_oversubscribed: Default::default(),
            name_reuse_refused: AtomicU64::new(0),
            job_connections: std::sync::OnceLock::new(),
            streams: std::sync::OnceLock::new(),
            list_entries_hidden: Default::default(),
            upstream_credential_echoes: AtomicU64::default(),
            upstream_messages_withheld: AtomicU64::default(),
            user_tokens: OnceLock::new(),
            tenant_user_tokens: Mutex::new(BTreeMap::new()),
            responses_dropped: Default::default(),
            upstream_requests_refused: Default::default(),
            malformed_messages: AtomicU64::default(),
            requests_shed: AtomicU64::default(),
            rate_limited: Default::default(),
            request_timeouts: Default::default(),
            client_auth_failures: Default::default(),
            admin_auth_failures: Default::default(),
            tls_handshakes: Default::default(),
            tls_handshake_failures: Default::default(),
            tls_certificate_not_after_unix: AtomicU64::default(),
            delegated_keys_listed: AtomicU64::default(),
            delegated_key_not_after_unix: AtomicU64::default(),
            delegated_key_failures: Default::default(),
            tls_reloads: Default::default(),
            cluster: std::sync::OnceLock::new(),
            tenancy_digest_sets: std::sync::atomic::AtomicBool::new(false),
            egress: std::sync::OnceLock::new(),
            encryption: std::sync::OnceLock::new(),
            scim: std::sync::OnceLock::new(),
            tenancy_store_state: std::sync::OnceLock::new(),
            client_certificate_crl_unchecked: Default::default(),
            spiffe_bundle_fetches: Default::default(),
            spiffe_bundle_sources: crate::client_spiffe::StatusList::default(),
            signer_requests: Default::default(),
            signer_duration: Histogram::new(&BUCKETS),
            signer_fail_fast: AtomicU64::new(0),
            signer_rate_limited: Default::default(),
            admin_actions_unaudited: Default::default(),
            console_sso: std::sync::atomic::AtomicBool::new(false),
            console_token_logins: AtomicU64::new(0),
            console_tenant_share_refusals: AtomicU64::new(0),
            console_session_lookups: Default::default(),
            sign_in_callbacks: Default::default(),
            signer_last: Default::default(),
            signer_shown: std::sync::atomic::AtomicU8::new(0),
            signer_credentials: Mutex::default(),
        }
    }
}

/// The callbacks of console sign-ins that ask the identity provider, or wait to.
#[derive(Debug, Default)]
pub(crate) struct SignInCallbacks {
    asking: AtomicU64,
    waiting: AtomicU64,
    refused: AtomicU64,
}

impl SignInCallbacks {
    /// As many ask the provider now, and as many wait.
    pub(crate) fn show(&self, asking: usize, waiting: usize) {
        let n = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
        self.asking.store(n(asking), Ordering::Relaxed);
        self.waiting.store(n(waiting), Ordering::Relaxed);
    }

    /// Count one that got no place in time.
    pub(crate) fn refused(&self) {
        self.refused.fetch_add(1, Ordering::Relaxed);
    }

    /// The series of the open and of the kept places.
    fn render(both: &[std::sync::Arc<Self>; 2], out: &mut String) {
        let both = [("open", &both[0]), ("kept", &both[1])];
        header_lines(
            out,
            "console_sign_in_callbacks",
            "Callbacks of console sign-ins ([admin_ui.oidc]) by the places they use (open, or \
             kept for known browsers and step-ups) and state: asking the identity provider, or \
             waiting for a place to ask from. Written only when sign-in is on.",
            "gauge",
        );
        for (places, of) in both {
            for (state, n) in [("asking", &of.asking), ("waiting", &of.waiting)] {
                let n = n.load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "{PREFIX}_console_sign_in_callbacks{{places=\"{places}\",state=\"{state}\"}} \
                     {n}"
                );
            }
        }
        header_lines(
            out,
            "console_sign_ins_refused_total",
            "Console sign-ins refused because no place to ask the identity provider from came \
             free in time (console_sign_ins_full), by the places they waited for. Written only \
             when sign-in is on.",
            "counter",
        );
        for (places, of) in both {
            let n = of.refused.load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{PREFIX}_console_sign_ins_refused_total{{places=\"{places}\"}} {n}"
            );
        }
    }
}

/// A fixed-bucket histogram.
#[derive(Debug)]
pub(crate) struct Histogram {
    /// Upper bounds, ascending.
    bounds: &'static [f64],
    /// Non-cumulative per-bucket counts; the last slot is `+Inf`.
    buckets: Box<[AtomicU64]>,
    nanos: AtomicU64,
    count: AtomicU64,
}

impl Histogram {
    pub(crate) fn new(bounds: &'static [f64]) -> Self {
        Self {
            bounds,
            buckets: (0..=bounds.len()).map(|_| AtomicU64::new(0)).collect(),
            nanos: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    pub(crate) fn observe(&self, d: Duration) {
        let secs = d.as_secs_f64();
        let i = self
            .bounds
            .iter()
            .position(|b| secs <= *b)
            .unwrap_or(self.bounds.len());
        self.buckets[i].fetch_add(1, Ordering::Relaxed);
        let nanos = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        self.nanos.fetch_add(nanos, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    fn render(&self, out: &mut String, name: &str, help: &str) {
        header_lines(out, name, help, "histogram");
        self.render_samples(out, name, "");
    }

    /// The `_bucket`, `_sum` and `_count` lines. `labels` is empty or `key="value",` pairs,
    /// each followed by a comma, placed before `le`.
    pub(crate) fn render_samples(&self, out: &mut String, name: &str, labels: &str) {
        let mut cumulative = 0;
        for (i, bound) in self.bounds.iter().enumerate() {
            cumulative += self.buckets[i].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{PREFIX}_{name}_bucket{{{labels}le=\"{bound}\"}} {cumulative}"
            );
        }
        cumulative += self.buckets[self.bounds.len()].load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "{PREFIX}_{name}_bucket{{{labels}le=\"+Inf\"}} {cumulative}"
        );
        let braced = labels
            .strip_suffix(',')
            .map(|l| format!("{{{l}}}"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "{PREFIX}_{name}_sum{braced} {}",
            self.nanos.load(Ordering::Relaxed) as f64 / 1e9
        );
        let _ = writeln!(
            out,
            "{PREFIX}_{name}_count{braced} {}",
            self.count.load(Ordering::Relaxed)
        );
    }
}

/// Which kind of token was issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// A hop-0 token: IdP intake or the dev root mint (`kind="root"`).
    Root,
    /// A token exchanged from a parent (`kind="exchange"`).
    Exchange,
}

impl Metrics {
    /// A fresh set of metrics with every counter at zero, shared by the pipeline, the routes
    /// and the background tasks of one server.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Count one decision record (`decision` is `allow` or `deny`): a pipeline decision or a
    /// recorded proxy refusal.
    pub fn decision(&self, decision: &str, reason: &str) {
        if let Ok(mut m) = self.decisions.lock() {
            *m.entry((decision.to_string(), reason.to_string()))
                .or_default() += 1;
        }
    }

    /// Count one issued token in `tokens_issued_total`.
    pub fn token_issued(&self, kind: TokenKind) {
        let c = match kind {
            TokenKind::Root => &self.tokens_root,
            TokenKind::Exchange => &self.tokens_exchange,
        };
        c.fetch_add(1, Ordering::Relaxed);
    }

    /// Count leases that changed to revoked.
    pub fn leases_revoked(&self, n: u64) {
        self.leases_revoked.fetch_add(n, Ordering::Relaxed);
    }

    /// Count session bindings deleted by retention.
    pub fn lease_sessions_pruned(&self, n: u64) {
        self.lease_sessions_pruned.fetch_add(n, Ordering::Relaxed);
    }

    /// Count leases deleted by retention.
    pub fn leases_pruned(&self, n: u64) {
        self.leases_pruned.fetch_add(n, Ordering::Relaxed);
    }

    /// Count run state deleted by retention: counters, charge-log entries, approvals.
    pub fn run_state_pruned(&self, counters: u64, charges: u64, approvals: u64) {
        for (c, n) in self
            .run_state_pruned
            .iter()
            .zip([counters, charges, approvals])
        {
            c.fetch_add(n, Ordering::Relaxed);
        }
    }

    /// Count per-user window rows (windows and their charges) deleted by
    /// `[leases] user_window_retention_seconds`, as `run_state_pruned_total{kind="user_window"}`.
    pub fn user_windows_pruned(&self, n: u64) {
        self.run_state_pruned[3].fetch_add(n, Ordering::Relaxed);
    }

    /// Count one failed audit append (`audit_append_errors_total`).
    pub fn audit_append_error(&self) {
        self.audit_append_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// A patch of the pod label (`[store] pod_label`) that succeeded or failed
    /// (`cluster_pod_label_patches_total{result}`).
    pub fn pod_label_patch(&self, ok: bool) {
        self.pod_label_patches[usize::from(!ok)].fetch_add(1, Ordering::Relaxed);
    }

    /// Count one allowed call that was stopped after its append (by the lease re-check, or
    /// because its user has to sign in for the upstream first), whose follow-up `deny` record
    /// could not be written (`lease_recheck_unrecorded_total`, ADR-0037 section 11). The call
    /// was still refused.
    pub fn lease_recheck_unrecorded(&self) {
        self.lease_recheck_unrecorded
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Count one undo of an unrecorded change that failed (`undo_failed_total{kind}`): the
    /// change is held in memory instead (`authz::quarantine`).
    pub(crate) fn undo_failed(&self, kind: crate::authz::quarantine::UndoKind) {
        if let Some(i) = UNDO_KINDS.iter().position(|k| *k == kind.as_str()) {
            self.undo_failed[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Count one HTTP response by route template (`unmatched` for none) and status code.
    pub fn http_request(&self, route: &str, status: u16) {
        if let Ok(mut m) = self.http.lock() {
            *m.entry((route.to_string(), status)).or_default() += 1;
        }
    }

    /// Show what the whole of `[proxy] max_streams` holds (`proxy_streams_open`).
    pub(crate) fn watch_streams(&self, streams: Arc<attenuo_proxy::SessionPool>) {
        let _ = self.streams.set(streams);
    }

    /// Count one request refused by `[limits] max_in_flight`, for want of room for its long
    /// body (`crate::body_rooms`), or because its answer could be one stream too many
    /// (`crate::answer_rooms`).
    pub fn request_shed(&self) {
        self.requests_shed.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one request refused by a `[limits]` rate limit.
    pub fn rate_limited(&self, by: RateLimitedBy, cause: RateLimitCause) {
        self.rate_limited[by as usize][cause as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Count one failed client authentication of a `[[peps]]` entry (`pep`) or of an
    /// `[[agents]]` entry.
    pub fn client_auth_failed(&self, pep: bool, reason: ClientAuthFailure) {
        self.client_auth_failures[usize::from(pep)][reason as usize]
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Count one failed admin sign-in.
    pub fn admin_auth_failed(&self, reason: AdminAuthFailure) {
        self.admin_auth_failures[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Count `n` tenant directories refused because their name is retired.
    pub(crate) fn name_reuse_refused(&self, n: usize) {
        self.name_reuse_refused
            .fetch_add(n as u64, Ordering::Relaxed);
    }

    /// With tenancy on: write the series of the tenants `served` (each served tenant other
    /// than the default, with its share of the audit writer when the store has one) from now
    /// on. A tenant served before keeps its counts; one not in `served` loses its series. The
    /// label values are these names only, the operator's tenant directories, never a value a
    /// request sent, so the series are as many as the tenants.
    pub(crate) fn serve_tenants(&self, served: &[TenantShares]) {
        let mut tenants = self
            .tenants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let old = tenants.take().unwrap_or_default();
        let next = served
            .iter()
            .map(|t| {
                let counters = match old.get(&t.name) {
                    Some(c) => {
                        *c.audit
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) = t.audit.clone();
                        *c.sessions
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            t.sessions.as_ref().map(Arc::downgrade);
                        *c.streams
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            t.streams.as_ref().map(Arc::downgrade);
                        Arc::clone(c)
                    }
                    None => Arc::new(TenantCounters {
                        audit: Mutex::new(t.audit.clone()),
                        sessions: Mutex::new(t.sessions.as_ref().map(Arc::downgrade)),
                        streams: Mutex::new(t.streams.as_ref().map(Arc::downgrade)),
                        ..TenantCounters::default()
                    }),
                };
                (t.name.clone(), counters)
            })
            .collect();
        *tenants = Some(next);
    }

    /// The counters of the served tenant `name`; `None` for any other name.
    fn tenant(&self, name: &str) -> Option<Arc<TenantCounters>> {
        self.tenants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()?
            .get(name)
            .cloned()
    }

    /// Whether the shares of the tenants served add up to more than the tenants' total of
    /// the pool `SHARE_POOLS[pool]`.
    pub(crate) fn set_shares_oversubscribed(&self, pool: usize, over: bool) {
        if let Some(g) = self.shares_oversubscribed.get(pool) {
            g.store(u64::from(over), Ordering::Relaxed);
        }
    }

    /// Report the waits and refusals of background work for its connections from `jobs`.
    pub(crate) fn watch_job_connections(&self, jobs: Arc<attenuo_audit::JobConnections>) {
        let _ = self.job_connections.set(jobs);
    }

    /// Count one request of the served tenant `tenant` refused by its in-flight share.
    pub(crate) fn tenant_request_shed(&self, tenant: &str) {
        if let Some(c) = self.tenant(tenant) {
            c.shed.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Count one request of the served tenant `tenant` refused by one of its rate tables.
    pub(crate) fn tenant_rate_limited(
        &self,
        tenant: &str,
        by: RateLimitedBy,
        cause: RateLimitCause,
    ) {
        if let Some(c) = self.tenant(tenant) {
            c.rate_limited[by as usize][cause as usize].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Count one credential of the served tenant `tenant` refused because the tenant held its
    /// share of replay markers.
    pub(crate) fn tenant_replay_full(&self, tenant: &str) {
        if let Some(c) = self.tenant(tenant) {
            c.replay_full.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Count one decision record of `tenant` (`allow` or `deny`), when it is a served tenant
    /// other than the default.
    pub(crate) fn tenant_decision(&self, tenant: &attenuo_core::TenantId, decision: &str) {
        if tenant.is_default() {
            return;
        }
        if let Some(c) = self.tenant(tenant.as_str()) {
            let i = usize::from(decision != "allow");
            c.decisions[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The series of the tenants, with tenancy on.
    fn render_tenants(&self, out: &mut String) {
        let tenants: Vec<(String, Arc<TenantCounters>)> = match &*self
            .tenants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            None => return,
            Some(t) => t.iter().map(|(n, c)| (n.clone(), Arc::clone(c))).collect(),
        };
        let line = |out: &mut String, name: &str, labels: String, v: u64| {
            let _ = writeln!(out, "{PREFIX}_{name}{{{labels}}} {v}");
        };
        header_lines(
            out,
            "tenant_shares_oversubscribed",
            "1 while the shares of the tenants served add up to more than what all tenants may use together of a pool (max_in_flight, replay_capacity, audit_queue_max), 0 otherwise. Only shares set by hand can do so.",
            "gauge",
        );
        for (pool, g) in SHARE_POOLS.iter().zip(&self.shares_oversubscribed) {
            let _ = writeln!(
                out,
                "{PREFIX}_tenant_shares_oversubscribed{{pool=\"{pool}\"}} {}",
                g.load(Ordering::Relaxed)
            );
        }
        header_lines(
            out,
            "tenant_name_reuse_refused_total",
            "Tenant directories refused at a start or a tenants reload because their name was retired (POST /admin/tenants/{tenant}/retire) and no current confirmation in [tenancy] reuse_names served it again. Counted at each pass that refuses it.",
            "counter",
        );
        let _ = writeln!(
            out,
            "{PREFIX}_tenant_name_reuse_refused_total {}",
            self.name_reuse_refused.load(Ordering::Relaxed)
        );
        let jobs = self.job_connections.get();
        for (name, help, read) in [
            (
                "tenant_job_connection_waits_total",
                "Times background work on tenant chains (job: signer, delivery, notify, export) found no store connection of its kind free at once and waited for one (Postgres). Rising: the jobs fall behind the tenants' calls.",
                attenuo_audit::JobConnections::waits as fn(&attenuo_audit::JobConnections, attenuo_audit::BackgroundJob) -> u64,
            ),
            (
                "tenant_job_connection_refusals_total",
                "Times background work on tenant chains (job: signer, delivery, notify, export) waited the checkout timeout for its store connection and was refused (Postgres); the work runs again at its next pass.",
                attenuo_audit::JobConnections::refusals,
            ),
        ] {
            header_lines(out, name, help, "counter");
            for job in attenuo_audit::BackgroundJob::ALL {
                let v = jobs.map_or(0, |j| read(j, job));
                let _ = writeln!(out, "{PREFIX}_{name}{{job=\"{}\"}} {v}", job.name());
            }
        }
        header_lines(
            out,
            "tenant_requests_shed_total",
            "Requests of a tenant answered 503 overloaded because the tenant's share of [limits] max_in_flight ([tenancy] max_in_flight) was running. Also counted in requests_shed_total.",
            "counter",
        );
        for (t, c) in &tenants {
            let v = c.shed.load(Ordering::Relaxed);
            line(out, "tenant_requests_shed_total", tenant_label(t), v);
        }
        header_lines(
            out,
            "tenant_requests_rate_limited_total",
            "Requests of a tenant answered 429 by one of its own rate tables, by limit (token, mcp, authzen_search, tenant_reload) and cause (limit, table_full). Also counted in requests_rate_limited_total.",
            "counter",
        );
        for (t, c) in &tenants {
            for by in [
                RateLimitedBy::Token,
                RateLimitedBy::Mcp,
                RateLimitedBy::AuthzenSearch,
                RateLimitedBy::TenantReload,
                RateLimitedBy::KeyBundle,
            ] {
                if !by.written(&c.rate_limited[by as usize]) {
                    continue;
                }
                for (cause, n) in ["limit", "table_full"]
                    .iter()
                    .zip(&c.rate_limited[by as usize])
                {
                    let labels = format!(
                        "{},limit=\"{}\",cause=\"{cause}\"",
                        tenant_label(t),
                        by.label()
                    );
                    let v = n.load(Ordering::Relaxed);
                    line(out, "tenant_requests_rate_limited_total", labels, v);
                }
            }
        }
        header_lines(
            out,
            "tenant_replay_refused_total",
            "Credentials of a tenant refused 503 replay_cache_full because the tenant held its share of replay markers ([tenancy] replay_capacity).",
            "counter",
        );
        for (t, c) in &tenants {
            let v = c.replay_full.load(Ordering::Relaxed);
            line(out, "tenant_replay_refused_total", tenant_label(t), v);
        }
        header_lines(
            out,
            "tenant_audit_share_refused_total",
            "Audit appends of a tenant refused at once because the tenant's share of the audit writer ([tenancy] audit_queue_max) was held; the call failed closed.",
            "counter",
        );
        let audit = |c: &TenantCounters| {
            c.audit
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        };
        for (t, c) in &tenants {
            let v = audit(c).map_or(0, |a| a.refused());
            line(out, "tenant_audit_share_refused_total", tenant_label(t), v);
        }
        header_lines(
            out,
            "tenant_audit_share_held",
            "Audit appends of a tenant waiting for the writer or being written now.",
            "gauge",
        );
        for (t, c) in &tenants {
            let v = audit(c).map_or(0, |a| a.held() as u64);
            line(out, "tenant_audit_share_held", tenant_label(t), v);
        }
        let sessions = |c: &TenantCounters| {
            c.sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .and_then(std::sync::Weak::upgrade)
        };
        header_lines(
            out,
            "tenant_session_share_held",
            "MCP sessions a tenant's proxy holds bound in its share of [proxy] max_sessions, expired ones not yet swept included.",
            "gauge",
        );
        for (t, c) in &tenants {
            let v = sessions(c).map_or(0, |s| s.held() as u64);
            line(out, "tenant_session_share_held", tenant_label(t), v);
        }
        header_lines(
            out,
            "tenant_session_share_most",
            "The most MCP sessions a tenant's proxy may hold bound: its share of [proxy] max_sessions in force.",
            "gauge",
        );
        for (t, c) in &tenants {
            let v = sessions(c).map_or(0, |s| s.most() as u64);
            line(out, "tenant_session_share_most", tenant_label(t), v);
        }
        let streams = |c: &TenantCounters| {
            c.streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .and_then(std::sync::Weak::upgrade)
        };
        header_lines(
            out,
            "tenant_stream_share_held",
            "Response streams a tenant's proxy has open, its calls in progress included, in its share of [proxy] max_streams.",
            "gauge",
        );
        for (t, c) in &tenants {
            let v = streams(c).map_or(0, |s| s.held() as u64);
            line(out, "tenant_stream_share_held", tenant_label(t), v);
        }
        header_lines(
            out,
            "tenant_stream_share_most",
            "The most response streams a tenant's proxy may have open: its share of [proxy] max_streams in force.",
            "gauge",
        );
        for (t, c) in &tenants {
            let v = streams(c).map_or(0, |s| s.most() as u64);
            line(out, "tenant_stream_share_most", tenant_label(t), v);
        }
        header_lines(
            out,
            "tenant_decisions_total",
            "Decision records of a tenant, by decision (allow or deny). Also counted in decisions_total.",
            "counter",
        );
        for (t, c) in &tenants {
            for (d, n) in ["allow", "deny"].iter().zip(&c.decisions) {
                let labels = format!("{},decision=\"{d}\"", tenant_label(t));
                line(
                    out,
                    "tenant_decisions_total",
                    labels,
                    n.load(Ordering::Relaxed),
                );
            }
        }
    }

    /// Count one request past a `[limits]` deadline.
    pub fn request_timed_out(&self, kind: TimeoutKind) {
        self.request_timeouts[kind as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Count one finished TLS handshake, by the key exchange group it used.
    pub fn tls_handshake_done(&self, group: Option<rustls::NamedGroup>) {
        let label = attenuo_tls::key_exchange_label(group);
        for (name, count) in attenuo_tls::KEY_EXCHANGE_LABELS
            .iter()
            .zip(&self.tls_handshakes)
        {
            if *name == label {
                count.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Count one failed TLS handshake of the main listener.
    pub fn tls_handshake_failed(&self, reason: HandshakeFailure) {
        self.tls_handshake_failures[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Set the `notAfter` (Unix seconds) of the server certificate in force.
    pub fn tls_certificate_not_after(&self, unix: u64) {
        self.tls_certificate_not_after_unix
            .store(unix, Ordering::Relaxed);
    }

    /// Set how many delegated token keys are trusted now, and when the one that signs signs no
    /// more (Unix seconds, 0 when none signs).
    pub(crate) fn delegated_keys(&self, listed: usize, not_after: i64) {
        self.delegated_keys_listed
            .store(listed as u64, Ordering::Relaxed);
        self.delegated_key_not_after_unix
            .store(u64::try_from(not_after).unwrap_or(0), Ordering::Relaxed);
    }

    /// Count one step to a new delegated token key that failed.
    pub(crate) fn delegated_key_failed(&self, step: DelegatedKeyStep) {
        self.delegated_key_failures[step as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Count one signature of `class` asked of the external signer, and its time: `None` when
    /// it gave a signature that verified, else why not. A message refused for its size says
    /// nothing of how the signer does, so it leaves [`Metrics::signer_failing`] as it was.
    pub fn signer_request(
        &self,
        class: attenuo_token::SignatureClass,
        failed: Option<attenuo_token::SignerErrorKind>,
        d: Duration,
    ) {
        let i = failed.map_or(0, |k| {
            1 + attenuo_token::SignerErrorKind::ALL
                .iter()
                .position(|x| *x == k)
                .unwrap_or(0)
        });
        self.signer_requests[i].fetch_add(1, Ordering::Relaxed);
        self.signer_duration.observe(d);
        if failed != Some(attenuo_token::SignerErrorKind::MessageTooLarge) {
            self.signer_last[class_index(class)]
                .store(if failed.is_some() { 2 } else { 1 }, Ordering::Relaxed);
        }
    }

    /// Count one action (a lease revocation, a keys reload, a console account that was blocked,
    /// [`attenuo_audit::SLACK_TOOLS`]) that took effect without its audit record. Another tool
    /// is not counted.
    pub fn admin_action_unaudited(&self, tool: &str) {
        if let Some(i) = UNAUDITED_TOOLS.iter().position(|t| *t == tool) {
            self.admin_actions_unaudited[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Console sign-in is on: write `console_token_logins_total`, and the `console_roles` set
    /// of `cluster_digest_drift` and `cluster_takeover_digest_mismatches_total`, from now on.
    pub fn console_sso_on(&self) {
        self.console_sso.store(true, Ordering::Relaxed);
    }

    /// Count one console login with an admin token while sign-in is on.
    pub fn console_token_login(&self) {
        self.console_token_logins.fetch_add(1, Ordering::Relaxed);
    }

    /// The session of a request's cookie was looked up on the console.
    pub(crate) fn console_session_lookup(&self, found: ConsoleLookup) {
        self.console_session_lookups[found as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// The numbers of the callbacks of console sign-ins.
    pub(crate) fn sign_in_callbacks(&self, kept: bool) -> &std::sync::Arc<SignInCallbacks> {
        &self.sign_in_callbacks[usize::from(kept)]
    }

    /// Count one console sign-in refused at the tenant sessions' share of the cap.
    pub fn console_tenant_share_refused(&self) {
        self.console_tenant_share_refusals
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Count one signature refused in the external signer's fail-fast window.
    pub fn signer_fail_fast(&self) {
        self.signer_fail_fast.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one signature of `class` held back by `max_signatures_per_second`.
    pub fn signer_rate_limited(&self, class: attenuo_token::SignatureClass) {
        self.signer_rate_limited[class_index(class)].fetch_add(1, Ordering::Relaxed);
    }

    /// Whether the last signature of `class` asked of the external signer failed: `None`
    /// before any was asked (always, with a key file).
    pub fn signer_failing(&self, class: attenuo_token::SignatureClass) -> Option<bool> {
        match self.signer_last[class_index(class)].load(Ordering::Relaxed) {
            0 => None,
            1 => Some(false),
            _ => Some(true),
        }
    }

    /// Note what `/readyz` shows for the signer now (`failing` or not) and return what it
    /// showed last (`None` the first time), so that a change is logged once.
    pub fn signer_shown(&self, failing: bool) -> Option<bool> {
        match self
            .signer_shown
            .swap(if failing { 2 } else { 1 }, Ordering::Relaxed)
        {
            0 => None,
            1 => Some(false),
            _ => Some(true),
        }
    }

    /// Show the state of `tokens` in `/readyz` for as long as its signer lives.
    pub(crate) fn watch_signer_credentials(
        &self,
        tokens: &Arc<crate::cloud::gcp::token::TokenProvider>,
    ) {
        let mut watched = self
            .signer_credentials
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        watched.retain(|t| t.strong_count() > 0);
        watched.push(Arc::downgrade(tokens));
    }

    /// The state of the access token the external signer signs in with, `None` when no signer
    /// has one. With two (while a keys reload runs), the worse one.
    pub(crate) fn signer_credentials(&self) -> Option<crate::cloud::refresh::CredentialStatus> {
        use crate::cloud::refresh::CredentialStatus as S;
        self.signer_credentials
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter_map(std::sync::Weak::upgrade)
            .map(|tokens| tokens.status())
            .max_by_key(|status| match status {
                S::Ok => 0,
                S::Expiring => 1,
                S::Failing => 2,
            })
    }

    /// Read the leadership counters of this node at every render.
    pub fn watch_cluster(&self, counters: Arc<crate::cluster::ClusterCounters>) {
        let _ = self.cluster.set(counters);
    }

    /// Write the `[tenancy]` sets of `cluster_digest_drift` and
    /// `cluster_takeover_digest_mismatches_total` (`guard`, `tenants`, `tenant_keys`,
    /// `platform_keys`) from now on: set when tenancy is on; without it the series are as before.
    pub fn show_tenancy_digest_sets(&self) {
        self.tenancy_digest_sets.store(true, Ordering::Relaxed);
    }

    /// Show the tenants' egress counters (`egress_own_listener_refused_total`): set once,
    /// when tenancy is on; without it the series is not written.
    pub fn watch_egress(&self, counters: Arc<crate::tenancy::egress::EgressCounters>) {
        let _ = self.egress.set(counters);
    }

    /// Show the keys of `[encryption]` (`encryption_*`): set once, with the section; without it
    /// the series are not written.
    pub(crate) fn watch_encryption(&self, keys: crate::encryption::measure::KeyMetrics) {
        let _ = self.encryption.set(keys);
    }

    /// Write the series of the identity provider's listener from now on. Set once, when the
    /// server's state is made; without it they are not written.
    pub(crate) fn watch_scim(&self, counters: Arc<crate::scim::metrics::ScimMetrics>) {
        let _ = self.scim.set(counters);
    }

    /// Show the store's tenancy state (`tenancy_store_state`): set once, when tenancy is on;
    /// without it the series is not written.
    pub(crate) fn watch_tenancy_store_state(
        &self,
        seen: Arc<crate::tenancy::platform::StoreStateSeen>,
    ) {
        let _ = self.tenancy_store_state.set(seen);
    }

    /// Count one TLS certificate reload that read the files: `ok` when it put them in force.
    pub fn tls_reload(&self, ok: bool) {
        self.tls_reloads[usize::from(!ok)].fetch_add(1, Ordering::Relaxed);
    }

    /// Count one client certificate accepted through an intermediate CA the client sent that
    /// has no CRL in its entry: of a `[[peps]]` entry when `pep`, else of an `[[agents]]` one.
    pub fn client_certificate_crl_unchecked(&self, pep: bool) {
        self.client_certificate_crl_unchecked[usize::from(pep)].fetch_add(1, Ordering::Relaxed);
    }

    /// Count one fetch of a SPIFFE bundle for client certificates.
    pub(crate) fn spiffe_bundle_fetch(&self, result: crate::client_spiffe::FetchResult) {
        self.spiffe_bundle_fetches[result as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Read the SPIFFE bundle source `source` at every render, while it lives.
    pub(crate) fn spiffe_bundle_source(
        &self,
        source: std::sync::Weak<dyn crate::client_spiffe::BundleStatus>,
    ) {
        self.spiffe_bundle_sources.push(source);
    }

    /// Record how long one authorization decision took.
    pub fn observe_authorize(&self, d: Duration) {
        self.authorize.observe(d);
    }

    /// Record how long one audit append took, from asking for the store's lock to the commit
    /// (failed appends included).
    pub fn observe_audit_append(&self, d: Duration) {
        self.audit_append.observe(d);
    }

    /// Run an audit append, record its duration and note whether it failed (see
    /// [`audit_append_result`](Self::audit_append_result)), and count one that failed with
    /// its outcome open ([`audit_outcome_unknown`](Self::audit_outcome_unknown)).
    ///
    /// # Errors
    ///
    /// Whatever `append` returns, unchanged.
    pub fn time_audit_append<T>(
        &self,
        append: impl FnOnce() -> Result<T, attenuo_audit::AuditError>,
    ) -> Result<T, attenuo_audit::AuditError> {
        let started = std::time::Instant::now();
        let out = append();
        self.observe_audit_append(started.elapsed());
        self.note_audit_append(&out);
        if out
            .as_ref()
            .is_err_and(attenuo_audit::AuditError::may_be_in_log)
        {
            self.audit_outcome_unknown();
        }
        out
    }

    /// Count one audit append that failed with `OutcomeUnknown`: its commit failed and the
    /// store could not confirm its record absent (`audit_append_outcome_unknown_total`,
    /// ADR-0037 section 10).
    pub fn audit_outcome_unknown(&self) {
        self.audit_outcome_unknown.fetch_add(1, Ordering::Relaxed);
    }

    /// Note how an audit append ended, for `/readyz`: a failure marks the audit log failing,
    /// the next success clears it. Every append the server makes reports here.
    pub fn audit_append_result(&self, ok: bool) {
        let at = if ok {
            0
        } else {
            u64::try_from(self.epoch.elapsed().as_millis())
                .unwrap_or(u64::MAX - 1)
                .saturating_add(1)
        };
        self.audit_append_failed_at.store(at, Ordering::Relaxed);
    }

    /// [`audit_append_result`](Self::audit_append_result) for how `out` ended, except that a
    /// record the store refused for its content ([`attenuo_audit::AuditError::is_unstorable`],
    /// nothing written) changes nothing: the store is fine, and a caller who can put a
    /// character Postgres cannot store into a record must not take the server out of
    /// rotation with it.
    pub fn note_audit_append<T>(&self, out: &Result<T, attenuo_audit::AuditError>) {
        if out
            .as_ref()
            .is_err_and(attenuo_audit::AuditError::is_unstorable)
        {
            return;
        }
        self.audit_append_result(out.is_ok());
    }

    /// Whether the most recent audit append failed, less than `hold` ago. `/readyz` reports
    /// not ready while this holds (A-12). The flag clears on the next successful append; the
    /// `hold` bounds it too, because a server that readiness has taken out of rotation gets
    /// no traffic and so no append that could clear it: after `hold` it is offered traffic
    /// again, and the next failure takes it out once more.
    pub fn audit_append_failing(&self, hold: Duration) -> bool {
        let at = self.audit_append_failed_at.load(Ordering::Relaxed);
        if at == 0 {
            return false;
        }
        let failed = Duration::from_millis(at - 1);
        self.epoch.elapsed().saturating_sub(failed) < hold
    }

    /// Record how long one stage of a proxied call took (see [`Stage`]).
    pub fn observe_stage(&self, stage: Stage, d: Duration) {
        self.stages[stage.index()].observe(d);
    }

    /// Count one signed audit checkpoint, written now.
    pub fn audit_checkpoint(&self) {
        self.audit_checkpoints.fetch_add(1, Ordering::Relaxed);
        self.audit_checkpoint_last_unix
            .store(unix_secs(std::time::SystemTime::now()), Ordering::Relaxed);
    }

    /// Read the audit store's WAL checkpointer through `source` at every render. Set once;
    /// later calls are ignored. `source` returns `None` when no checkpointer runs, and the WAL
    /// series are then left out.
    pub fn set_wal_source(&self, source: impl Fn() -> Option<WalStats> + Send + Sync + 'static) {
        let _ = self.wal.set(WalSource(Box::new(source)));
    }

    /// Read the audit database's size, `(page_count * page_size, freelist_count *
    /// page_size)`, through `source` at every render (`audit_db_size_bytes`,
    /// `audit_db_free_bytes`). Set once; later calls are ignored. When `source` returns
    /// `None` (the store is busy) the last size read is shown; 0 until the first.
    pub fn set_db_size_source(
        &self,
        source: impl Fn() -> Option<(u64, u64)> + Send + Sync + 'static,
    ) {
        let _ = self.db_size.set(DbSizeSource(Box::new(source)));
    }

    /// Count `n` audit entries deleted by a prune of the log (`audit_pruned_entries_total`).
    pub fn audit_pruned_entries(&self, n: u64) {
        self.audit_pruned_entries.fetch_add(n, Ordering::Relaxed);
    }

    /// The newest prune of the audit log was made at `unix` seconds (its anchor's `at`); an
    /// older time than the one held changes nothing (`audit_prune_last_timestamp_seconds`).
    pub fn audit_pruned_at(&self, unix: u64) {
        self.audit_prune_last_unix
            .fetch_max(unix, Ordering::Relaxed);
    }

    /// Count one run of the automatic prune, by `outcome` (`pruned`, `skipped` or `failed`)
    /// and `reason`, and note that it ran at `at_unix` (`audit_auto_prune_runs_total`,
    /// `audit_auto_prune_last_run_timestamp_seconds`).
    pub fn audit_auto_prune_run(&self, outcome: &'static str, reason: &'static str, at_unix: u64) {
        if let Ok(mut m) = self.audit_auto_prune_runs.lock() {
            *m.entry((outcome, reason)).or_default() += 1;
        }
        self.audit_auto_prune_last_run_unix
            .store(at_unix, Ordering::Relaxed);
    }

    /// Read the audit store's shed appends and its single-writer latch through `source` at
    /// every render (`audit_append_shed_total`, `audit_single_writer_latched`). Set once; later
    /// calls are ignored. Until it is set, or when `source` returns `None`, the series read
    /// zero.
    pub fn set_append_source(
        &self,
        source: impl Fn() -> Option<AppendStats> + Send + Sync + 'static,
    ) {
        let _ = self.append.set(AppendSource(Box::new(source)));
    }

    /// Read the checkpoint signer's state through `source` at every render
    /// (`audit_unsigned_tail`, `audit_checkpoint_signer_failing`, the latch and the refused
    /// rows). Set once; later calls are ignored. Until it is set, or when `source` returns
    /// `None`, the series read zero.
    pub fn set_signer_source(
        &self,
        source: impl Fn() -> Option<SignerStats> + Send + Sync + 'static,
    ) {
        let _ = self.signer.set(SignerSource(Box::new(source)));
    }

    /// The audit store's append state now, from the source of [`Self::set_append_source`]
    /// (`None` before it is set). `/readyz` reads the single-writer latch from it.
    pub fn audit_append_stats(&self) -> Option<AppendStats> {
        self.append.get().and_then(|a| (a.0)())
    }

    /// The checkpoint signer's state now, from the source of [`Self::set_signer_source`]
    /// (`None` before it is set). `/readyz` reads the latch from it.
    pub fn checkpoint_signer_stats(&self) -> Option<SignerStats> {
        self.signer.get().and_then(|s| (s.0)())
    }

    /// Count one run-limit counter charged by an allowed call (ADR-0010).
    pub fn budget_charged(&self, kind: LimitKind) {
        self.budget_charges[kind_index(kind)].fetch_add(1, Ordering::Relaxed);
    }

    /// Count one `budget_exhausted` decision: the limit kind that was hit and where.
    pub fn budget_exhausted(&self, kind: LimitKind, at: ExhaustedAt) {
        self.budget_exhausted[kind_index(kind)][at as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Count one decision's charge returned to the run-limit counters.
    pub fn budget_refunded(&self, source: RefundSource) {
        self.budget_refunds[source as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Count one pending approval stored (a repeated gated call that finds the pending one
    /// does not count).
    pub fn approval_created(&self) {
        self.approvals_created.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one approval granted or declined, by `by` (`user` or `operator`; anything else
    /// is not counted).
    pub fn approval_decided(&self, granted: bool, by: &str) {
        if let Some(i) = approver_index(by) {
            self.approvals_decided[usize::from(!granted)][i].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Count one granted approval consumed by an allowed call, by who granted it.
    pub fn approval_consumed(&self, by: &str) {
        if let Some(i) = approver_index(by) {
            self.approvals_consumed[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Count one gated call refused `approval_declined`: its holder asked again for a call
    /// declined less than `[approvals] decline_blocks_retry_seconds` ago (ADR-0029).
    pub fn approval_reask_refused(&self) {
        self.approvals_reask_refused.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one tenant's key refused because another tenant claimed the same `kid` in the
    /// same read of the keyring (plan PR 7).
    pub fn tenant_key_shared(&self) {
        self.tenant_keys_shared.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one tenant's key not read within its deadline (plan PR 7), at a takeover, a tenants
    /// reload or its own keys reload.
    pub fn tenant_key_read_late(&self) {
        self.tenant_key_reads_late.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one failed build of a tenant's state for its routes (plan PR 8).
    pub fn tenant_build_failed(&self) {
        self.tenant_builds_failed.fetch_add(1, Ordering::Relaxed);
    }

    /// Tests: how many builds of a tenant's state failed.
    #[cfg(test)]
    pub(crate) fn tenant_builds_failed(&self) -> u64 {
        self.tenant_builds_failed.load(Ordering::Relaxed)
    }

    /// Count one failed read of a call's declined approvals: the decline block could not be
    /// checked, so the call was asked for as before (ADR-0029).
    pub fn approval_decline_lookup_error(&self) {
        self.approvals_decline_lookup_errors
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Count one attempt to decide or use an approval that had expired (expiry is not a
    /// state: an approval that lapses unseen is not counted).
    pub fn approval_expired(&self) {
        self.approvals_expired.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one tool result recorded, by its output label.
    pub fn result_recorded(&self, label: OutputLabel) {
        let i = usize::from(label == OutputLabel::Untrusted);
        self.results_recorded[i].fetch_add(1, Ordering::Relaxed);
    }

    /// Count one decision on a call with an argument that matched the run's span index (or
    /// could not be checked against it); see `Pipeline::arg_taint` for which calls are matched.
    pub fn taint_match(&self, allowed: bool) {
        self.taint_matches[usize::from(!allowed)].fetch_add(1, Ordering::Relaxed);
    }

    /// Count one decision of a run whose span index may lack some of what the run has read
    /// (`labels.index_incomplete` of its record).
    pub fn index_incomplete(&self, allowed: bool) {
        self.index_incomplete[usize::from(!allowed)].fetch_add(1, Ordering::Relaxed);
    }

    /// Record how long a piece of policy work waited for its turn.
    pub(crate) fn observe_turn_wait(&self, d: Duration) {
        self.turn_wait.observe(d);
    }

    /// How many waits for a turn were recorded.
    #[cfg(test)]
    pub(crate) fn turn_waits(&self) -> u64 {
        self.turn_wait.count.load(Ordering::Relaxed)
    }

    /// Record how long a guarded decision waited for its run's lock (SR-55).
    pub fn observe_run_lock_wait(&self, d: Duration) {
        self.run_lock_wait.observe(d);
    }

    /// Count one checkpoint delivered by `[audit.sink]`.
    pub fn audit_sink_delivered(&self) {
        self.audit_sink_delivered.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one failed delivery attempt (it is retried).
    pub fn audit_sink_failure(&self) {
        self.audit_sink_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one checkpoint dropped from a full sink queue, or one checkpoint or anchor that the
    /// lane of a tenant no longer served still held when it ended.
    pub fn audit_sink_dropped(&self) {
        self.audit_sink_dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Set the sink queue gauges: queued checkpoints, and when the oldest undelivered one
    /// (queued or in flight) was queued.
    pub fn audit_sink_queue(&self, depth: u64, oldest: Option<std::time::SystemTime>) {
        self.audit_sink_queue_depth.store(depth, Ordering::Relaxed);
        self.audit_sink_oldest_unix
            .store(oldest.map_or(0, unix_secs), Ordering::Relaxed);
    }

    /// The counters of `[approvals.notify]` (`attenuo_approval_notify_*`).
    pub fn approval_notify(&self) -> &NotifyCounters {
        &self.approval_notify
    }

    /// The counters of `[leases.notify]` (`attenuo_lease_notify_*`).
    pub fn lease_notify(&self) -> &NotifyCounters {
        &self.lease_notify
    }

    /// The series of `[[audit.export]]` sink `name`, registered on first use. Sink names are
    /// operator configuration (at most 16, letters, digits, `-` and `_`), so the `sink` label
    /// has a fixed set of values.
    pub fn audit_export_sink(&self, name: &str) -> Arc<ExportCounters> {
        let mut sinks = self
            .audit_export
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, c)) = sinks.iter().find(|(n, _)| n == name) {
            return c.clone();
        }
        let c = Arc::new(ExportCounters::default());
        sinks.push((name.to_owned(), c.clone()));
        c
    }

    /// The counters of the notifiers of the tenant `tenant` (not the default): the approval
    /// notifier's, then the revocation notifier's, registered on first use and kept while a
    /// notifier of the tenant runs. Tenant names are operator configuration (the tenants
    /// directory), so the `tenant` label has a fixed set of values.
    pub fn tenant_notify(&self, tenant: &str) -> [Arc<NotifyCounters>; 2] {
        self.tenant_notify
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(tenant.to_owned())
            .or_default()
            .clone()
    }

    /// The series of the export sink `name` of the tenant `tenant` (not the default),
    /// registered on first use.
    pub fn tenant_export_sink(&self, tenant: &str, name: &str) -> Arc<ExportCounters> {
        self.tenant_export
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry((tenant.to_owned(), name.to_owned()))
            .or_default()
            .clone()
    }

    /// Drop the series of the tenant `tenant`'s notifiers, or of its export sinks, once
    /// none of them runs (the tenant was removed or disabled, or its file no longer names
    /// them): the series of a tenant served no more are not kept.
    pub(crate) fn forget_tenant_workers(&self, tenant: &str, notify: bool, export: bool) {
        if notify {
            self.tenant_notify
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(tenant);
        }
        if export {
            self.tenant_export
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .retain(|(t, _), _| t != tenant);
        }
    }

    fn render_audit_export(&self, out: &mut String) {
        type Pick = fn(&ExportCounters) -> &AtomicU64;
        let series: [(&str, &str, &str, Pick); 7] = [
            (
                "audit_export_records_delivered_total",
                "counter",
                "Audit records an [[audit.export]] sink delivered (accepted by the receiver), \
                 since the server started.",
                |c| &c.delivered,
            ),
            (
                "audit_export_failures_total",
                "counter",
                "Batch deliveries by an [[audit.export]] sink that failed and will be retried.",
                |c| &c.failures,
            ),
            (
                "audit_export_dropped_records_total",
                "counter",
                "Audit records a prune deleted before an [[audit.export]] sink delivered them \
                 (max_lag_records), in all, as recorded in the database.",
                |c| &c.dropped,
            ),
            (
                "audit_export_lag_records",
                "gauge",
                "Records in the audit log after the last one an [[audit.export]] sink has \
                 delivered.",
                |c| &c.lag_records,
            ),
            (
                "audit_export_lag_seconds",
                "gauge",
                "Age in seconds of the oldest audit record an [[audit.export]] sink has not \
                 delivered; 0 when it has delivered every record.",
                |c| &c.lag_seconds,
            ),
            (
                "audit_export_delivered_seq",
                "gauge",
                "The seq of the last audit record an [[audit.export]] sink has delivered (its \
                 cursor).",
                |c| &c.delivered_seq,
            ),
            (
                "audit_export_prune_holds_total",
                "counter",
                "Prunes of the audit log, manual or automatic, refused or skipped because an \
                 [[audit.export]] sink had not delivered the records (export_behind).",
                |c| &c.prune_holds,
            ),
        ];
        let sinks = self
            .audit_export
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();
        let tenants = self
            .tenant_export
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();
        for (name, kind, help, pick) in series {
            header_lines(out, name, help, kind);
            for (sink, c) in &sinks {
                let _ = writeln!(
                    out,
                    "{PREFIX}_{name}{{sink=\"{}\"}} {}",
                    escape(sink),
                    pick(c).load(Ordering::Relaxed)
                );
            }
            for ((tenant, sink), c) in &tenants {
                let _ = writeln!(
                    out,
                    "{PREFIX}_{name}{{sink=\"{}\",{}}} {}",
                    escape(sink),
                    tenant_label(tenant),
                    pick(c).load(Ordering::Relaxed)
                );
            }
        }
        // Only from the first such record on: a server that seals nothing writes the series it
        // always wrote.
        let mut samples = String::new();
        let platform = sinks.iter().map(|(sink, c)| (sink, None, c));
        let tenants = tenants.iter().map(|((t, sink), c)| (sink, Some(t), c));
        for (sink, tenant, c) in platform.chain(tenants) {
            for why in [Unopened::KeyWithdrawn, Unopened::NotOpened] {
                let n = c.unopened(why).load(Ordering::Relaxed);
                if n > 0 {
                    let tenant =
                        tenant.map_or_else(String::new, |t| format!(",{}", tenant_label(t)));
                    let _ = writeln!(
                        samples,
                        "{PREFIX}_audit_export_unopened_records_total{{sink=\"{}\",reason=\"{}\"{tenant}}} {n}",
                        escape(sink),
                        why.as_str(),
                    );
                }
            }
        }
        if !samples.is_empty() {
            header_lines(
                out,
                "audit_export_unopened_records_total",
                "Sealed audit records an [[audit.export]] sink delivered unopened, by why they \
                 could not be opened, since the server started. key_withdrawn: the key was \
                 withdrawn or destroyed. not_opened: the record does not open under its keys, or \
                 the key service refuses its key alone, such as one that is damaged in the \
                 store: look into it. Written from the first such record on.",
                "counter",
            );
            out.push_str(&samples);
        }
    }

    /// Prometheus text exposition format (version 0.0.4).
    pub fn render(&self) -> String {
        let mut out = String::new();
        header_lines(
            &mut out,
            "decisions_total",
            "Decision records by outcome and reason code: pipeline decisions (MCP proxy and \
             AuthZEN), requests the proxy refused and recorded before a decision, \
             streams the proxy ended on revocation or expiry, and \
             refused token exchanges and lease renewals whose token verified. \
             Unauthenticated requests \
             are not counted.",
            "counter",
        );
        if let Ok(m) = self.decisions.lock() {
            for ((decision, reason), n) in m.iter() {
                let _ = writeln!(
                    out,
                    "{PREFIX}_decisions_total{{decision=\"{}\",reason=\"{}\"}} {n}",
                    escape(decision),
                    escape(reason)
                );
            }
        }
        header_lines(
            &mut out,
            "tokens_issued_total",
            "Delegation tokens issued, by kind.",
            "counter",
        );
        for (kind, c) in [
            ("root", &self.tokens_root),
            ("exchange", &self.tokens_exchange),
        ] {
            let _ = writeln!(
                out,
                "{PREFIX}_tokens_issued_total{{kind=\"{kind}\"}} {}",
                c.load(Ordering::Relaxed)
            );
        }
        simple_counter(
            &mut out,
            "leases_revoked_total",
            "Leases moved to revoked, including cascaded descendants.",
            &self.leases_revoked,
        );
        simple_counter(
            &mut out,
            "lease_sessions_pruned_total",
            "Session bindings (revoke by session) deleted because their chain was revoked or \
             expired longer ago than the retention period.",
            &self.lease_sessions_pruned,
        );
        let telemetry = crate::telemetry::counters();
        simple_counter(
            &mut out,
            "telemetry_spans_dropped_total",
            "Finished spans dropped before export ([telemetry]): the span queue was full or \
             export had shut down. Export fails open: a dropped span never changes an answer.",
            &telemetry.spans_dropped,
        );
        simple_counter(
            &mut out,
            "telemetry_export_failures_total",
            "OTLP export requests that failed or timed out ([telemetry]); their spans are not \
             retried.",
            &telemetry.export_failures,
        );
        simple_counter(
            &mut out,
            "leases_pruned_total",
            "Leases deleted from the registry because every lease of their chain was revoked or \
             expired longer ago than the retention period.",
            &self.leases_pruned,
        );
        header_lines(
            &mut out,
            "run_state_pruned_total",
            "Run-limit counters, charge-log entries and approvals deleted because their run's \
             leases were gone from the registry and the state was older than the retention \
             period, and per-user window rows deleted once their window had ended longer ago \
             than its retention.",
            "counter",
        );
        for (kind, c) in RUN_STATE_KINDS.iter().zip(&self.run_state_pruned) {
            let _ = writeln!(
                out,
                "{PREFIX}_run_state_pruned_total{{kind=\"{kind}\"}} {}",
                c.load(Ordering::Relaxed)
            );
        }
        simple_counter(
            &mut out,
            "audit_append_errors_total",
            "Audit log appends that failed.",
            &self.audit_append_errors,
        );
        simple_counter(
            &mut out,
            "audit_append_outcome_unknown_total",
            "Audit appends that failed with OutcomeUnknown: the commit failed and the store \
             could not confirm the record absent, so it may be in the log, now or after \
             recovery. The request was refused; see the server's error log to reconcile.",
            &self.audit_outcome_unknown,
        );
        simple_counter(
            &mut out,
            "lease_recheck_unrecorded_total",
            "Allowed calls stopped after the append, by the lease re-check or for a sign-in of \
             the user, whose follow-up deny record could not be written; each was still refused.",
            &self.lease_recheck_unrecorded,
        );
        header_lines(
            &mut out,
            "cluster_pod_label_patches_total",
            "Patches of this pod's attenuo.dev/role label ([store] pod_label), by result: ok, \
             failed. Always zero without the label.",
            "counter",
        );
        for (result, c) in ["ok", "failed"].iter().zip(&self.pod_label_patches) {
            let _ = writeln!(
                out,
                "{PREFIX}_cluster_pod_label_patches_total{{result=\"{result}\"}} {}",
                c.load(Ordering::Relaxed)
            );
        }
        header_lines(
            &mut out,
            "undo_failed_total",
            "Changes whose audit record could not be written and whose undo then failed too, \
             by kind (approval_request, approval_decision, lease_issue, lease_renew). Each is \
             refused in memory until it expires or the server restarts; the error log names \
             the lease or approval.",
            "counter",
        );
        for (kind, c) in UNDO_KINDS.iter().zip(&self.undo_failed) {
            let _ = writeln!(
                out,
                "{PREFIX}_undo_failed_total{{kind=\"{kind}\"}} {}",
                c.load(Ordering::Relaxed)
            );
        }
        let shed = self.append.get().and_then(|a| (a.0)()).unwrap_or_default();
        header_lines(
            &mut out,
            "audit_append_shed_total",
            "Audit appends that failed instead of waiting for the writer, by cause: queue_full \
             ([audit] append_queue_max appends already waiting) or timeout (no answer within \
             [audit] append_timeout_seconds). Their decisions are denied with audit_error.",
            "counter",
        );
        for (cause, n) in [("queue_full", shed.queue_full), ("timeout", shed.timeouts)] {
            let _ = writeln!(
                out,
                "{PREFIX}_audit_append_shed_total{{cause=\"{cause}\"}} {n}"
            );
        }
        header_lines(
            &mut out,
            "audit_single_writer_latched",
            "1 once another process wrote to this server's audit log: the server writes no \
             audit record, and denies every decision that needs one, also after a restart, \
             until an operator acknowledges the latch.",
            "gauge",
        );
        let _ = writeln!(
            out,
            "{PREFIX}_audit_single_writer_latched {}",
            u8::from(shed.single_writer_latched.is_some())
        );
        header_lines(
            &mut out,
            "audit_single_writer_marker_unwritten",
            "1 while the single-writer latch is closed and its marker is not in the database \
             yet (the server keeps trying): a restart now would start clean.",
            "gauge",
        );
        let _ = writeln!(
            out,
            "{PREFIX}_audit_single_writer_marker_unwritten {}",
            u8::from(shed.single_writer_marker_unwritten)
        );
        let signer = self.signer.get().and_then(|s| (s.0)()).unwrap_or_default();
        header_lines(
            &mut out,
            "audit_unsigned_tail",
            "Audit entries no signed checkpoint covers yet (head minus the newest checkpoint). \
             Near [audit] checkpoint_every with a healthy signer; it reaches the bound of \
             unsigned entries only while the signer cannot sign.",
            "gauge",
        );
        let _ = writeln!(out, "{PREFIX}_audit_unsigned_tail {}", signer.unsigned_tail);
        header_lines(
            &mut out,
            "audit_checkpoint_signer_failing",
            "1 while no audit checkpoint is signed: the signer's last attempt failed, its \
             thread did not start, or it is latched (audit_checkpoint_signer_latched).",
            "gauge",
        );
        let _ = writeln!(
            out,
            "{PREFIX}_audit_checkpoint_signer_failing {}",
            u8::from(signer.failing)
        );
        header_lines(
            &mut out,
            "audit_checkpoint_signer_latched",
            "1 once the audit checkpoint signer found a row this process committed changed \
             before its checkpoint was signed, or a sealed one this server cannot have \
             written: it signs nothing more until a restart.",
            "gauge",
        );
        let _ = writeln!(
            out,
            "{PREFIX}_audit_checkpoint_signer_latched {}",
            u8::from(signer.latched_at.is_some())
        );
        header_lines(
            &mut out,
            "audit_checkpoint_refused_rows_total",
            "Audit rows the checkpoint signer refused to sign: a row that does not decode, \
             hash or link where a checkpoint is owed, or one this process committed and found \
             changed. Each row counts once.",
            "counter",
        );
        let _ = writeln!(
            out,
            "{PREFIX}_audit_checkpoint_refused_rows_total {}",
            signer.refused_rows
        );
        simple_counter(
            &mut out,
            "audit_checkpoints_total",
            "Signed audit checkpoints written.",
            &self.audit_checkpoints,
        );
        simple_gauge(
            &mut out,
            "audit_checkpoint_last_timestamp_seconds",
            "Unix time the newest signed audit checkpoint was written by this process; 0 when \
             none.",
            &self.audit_checkpoint_last_unix,
        );
        if let Some(stats) = self.wal.get().and_then(|w| (w.0)()) {
            render_wal(&mut out, &stats);
        }
        if let Some((size, free)) = self.db_size.get().and_then(|d| (d.0)()) {
            self.audit_db_size_bytes.store(size, Ordering::Relaxed);
            self.audit_db_free_bytes.store(free, Ordering::Relaxed);
        }
        simple_gauge(
            &mut out,
            "audit_db_size_bytes",
            "Size of the SQLite database file of the audit log and lease registry, in bytes \
             (page_count * page_size), WAL not included.",
            &self.audit_db_size_bytes,
        );
        simple_gauge(
            &mut out,
            "audit_db_free_bytes",
            "Bytes of that file on SQLite's free list (freelist_count * page_size): freed by \
             deletes and reused by new rows. The server never shrinks the file; `attenuo \
             audit compact` does, with the server stopped.",
            &self.audit_db_free_bytes,
        );
        simple_counter(
            &mut out,
            "audit_pruned_entries_total",
            "Audit entries deleted by prunes of the log ([audit.retention]).",
            &self.audit_pruned_entries,
        );
        simple_gauge(
            &mut out,
            "audit_prune_last_timestamp_seconds",
            "Unix time of the newest prune of the audit log, manual or automatic (its anchor's \
             time); 0 for a log never pruned.",
            &self.audit_prune_last_unix,
        );
        header_lines(
            &mut out,
            "audit_auto_prune_runs_total",
            "Runs of the automatic prune of the audit log ([audit.retention] prune = \"auto\"), \
             by outcome (pruned, skipped, failed) and reason. A series appears once counted.",
            "counter",
        );
        if let Ok(m) = self.audit_auto_prune_runs.lock() {
            for ((outcome, reason), n) in m.iter() {
                let _ = writeln!(
                    out,
                    "{PREFIX}_audit_auto_prune_runs_total{{outcome=\"{outcome}\",reason=\"{reason}\"}} {n}"
                );
            }
        }
        simple_gauge(
            &mut out,
            "audit_auto_prune_last_run_timestamp_seconds",
            "Unix time the automatic prune of the audit log last ran, whatever its outcome; 0 \
             before the first run.",
            &self.audit_auto_prune_last_run_unix,
        );
        simple_counter(
            &mut out,
            "audit_sink_delivered_total",
            "Signed audit checkpoints delivered off the host by [audit.sink].",
            &self.audit_sink_delivered,
        );
        simple_counter(
            &mut out,
            "audit_sink_failures_total",
            "Checkpoint deliveries by [audit.sink] that failed and will be retried.",
            &self.audit_sink_failures,
        );
        simple_counter(
            &mut out,
            "audit_sink_dropped_total",
            "Checkpoints and prune anchors [audit.sink] dropped before delivery: a checkpoint from a full queue, and what the lane of a tenant no longer served still held when it ended.",
            &self.audit_sink_dropped,
        );
        simple_gauge(
            &mut out,
            "audit_sink_queue_depth",
            "Checkpoints waiting in the [audit.sink] queue.",
            &self.audit_sink_queue_depth,
        );
        simple_gauge(
            &mut out,
            "audit_sink_oldest_undelivered_timestamp_seconds",
            "Unix time the oldest undelivered checkpoint was queued; 0 when none.",
            &self.audit_sink_oldest_unix,
        );
        self.render_audit_export(&mut out);
        let tenant_notify = self
            .tenant_notify
            .lock()
            .map(|t| t.clone())
            .unwrap_or_default();
        let of = |i: usize| -> Vec<(String, Arc<NotifyCounters>)> {
            tenant_notify
                .iter()
                .map(|(t, c)| (t.clone(), Arc::clone(&c[i])))
                .collect()
        };
        self.approval_notify.render(
            &mut out,
            &of(0),
            "approval_notify",
            [
                "Approval notifications delivered by [approvals.notify].",
                "Approval notification deliveries that failed (retried until max_attempts).",
                "Approval notifications not delivered: queue full, every attempt failed, or too \
                 many approvals waiting for their expiry.",
                "Approval notifications waiting in the [approvals.notify] queue.",
                "Approval notifications stored in the outbox and not yet delivered or given up.",
            ],
        );
        self.lease_notify.render(
            &mut out,
            &of(1),
            "lease_notify",
            [
                "Revocation notices delivered by [leases.notify].",
                "Revocation notice deliveries that failed (retried until max_attempts).",
                "Revocation notices not delivered: queue full, or every attempt failed.",
                "Revocation notices waiting in the [leases.notify] queue.",
                "Revocation notices stored in the outbox and not yet delivered or given up.",
            ],
        );
        header_lines(
            &mut out,
            "http_requests_total",
            "HTTP requests by route template and status.",
            "counter",
        );
        if let Ok(m) = self.http.lock() {
            for ((route, status), n) in m.iter() {
                let _ = writeln!(
                    out,
                    "{PREFIX}_http_requests_total{{route=\"{}\",status=\"{status}\"}} {n}",
                    escape(route)
                );
            }
        }
        simple_counter(
            &mut out,
            "requests_shed_total",
            "Requests answered 503 overloaded at once because [limits] max_in_flight requests \
             were already being handled, or there was no room for a long request body or for one \
             more response stream. /healthz and /readyz are never shed.",
            &self.requests_shed,
        );
        header_lines(
            &mut out,
            "proxy_streams_open",
            "Response streams open at the proxy of every tenant, calls in progress included: \
             what counts in [proxy] max_streams.",
            "gauge",
        );
        let _ = writeln!(
            out,
            "{PREFIX}_proxy_streams_open {}",
            self.streams.get().map_or(0, |s| s.held())
        );
        header_lines(
            &mut out,
            "requests_rate_limited_total",
            "Requests answered 429 by a [limits] rate limit, by limit (token: per agent, \
             token_unauthenticated: per peer address, mcp: per run, authzen_search: action \
             searches per run, admin_failed_auth: failed admin sign-ins per peer address, \
             tenant_reload: a tenant's own keys and policy reloads) and cause (limit: the caller used up its minute; table_full: a new caller while rate_limit_max_keys \
             callers were inside their minute).",
            "counter",
        );
        for by in RateLimitedBy::ALL {
            if !by.written(&self.rate_limited[by as usize]) {
                continue;
            }
            for (cause, c) in ["limit", "table_full"]
                .iter()
                .zip(&self.rate_limited[by as usize])
            {
                let _ = writeln!(
                    out,
                    "{PREFIX}_requests_rate_limited_total{{limit=\"{}\",cause=\"{cause}\"}} {}",
                    by.label(),
                    c.load(Ordering::Relaxed)
                );
            }
        }
        header_lines(
            &mut out,
            "request_timeouts_total",
            "Requests past a [limits] deadline, by kind (body: the body did not arrive within \
             request_body_timeout_seconds; handler: no answer within request_timeout_seconds).",
            "counter",
        );
        for (kind, c) in ["body", "handler"].iter().zip(&self.request_timeouts) {
            let _ = writeln!(
                out,
                "{PREFIX}_request_timeouts_total{{kind=\"{kind}\"}} {}",
                c.load(Ordering::Relaxed)
            );
        }
        header_lines(
            &mut out,
            "client_auth_failures_total",
            "Failed client authentications of [[agents]] (POST /token) and [[peps]] (the \
             AuthZEN routes), by kind (agent, pep) and reason (secret, assertion, certificate, \
             missing, malformed, not_configured).",
            "counter",
        );
        for (kind, counts) in CLIENT_AUTH_KINDS.iter().zip(&self.client_auth_failures) {
            for (reason, c) in ClientAuthFailure::ALL.iter().zip(counts) {
                let _ = writeln!(
                    out,
                    "{PREFIX}_client_auth_failures_total{{kind=\"{kind}\",reason=\"{}\"}} {}",
                    reason.label(),
                    c.load(Ordering::Relaxed)
                );
            }
        }
        header_lines(
            &mut out,
            "admin_auth_failures_total",
            "Admin requests (the admin API and the console) refused because their bearer \
             token is missing, is no admin credential here, or is an expired operator's, by \
             reason (missing, invalid, expired).",
            "counter",
        );
        for (reason, c) in AdminAuthFailure::ALL.iter().zip(&self.admin_auth_failures) {
            let _ = writeln!(
                out,
                "{PREFIX}_admin_auth_failures_total{{reason=\"{}\"}} {}",
                reason.label(),
                c.load(Ordering::Relaxed)
            );
        }
        self.render_tenants(&mut out);
        if let Some(scim) = self.scim.get() {
            scim.render_into(&mut out);
        }
        self.render_tls(&mut out);
        self.render_cluster(&mut out);
        self.authorize.render(
            &mut out,
            "authorize_duration_seconds",
            "Time to decide one tool call (leases, labels, run limits, run lock, approval, \
             policy, charge, audit append).",
        );
        self.audit_append.render(
            &mut out,
            "audit_append_duration_seconds",
            "Time for one audit log append, including waiting for the store's lock.",
        );
        header_lines(
            &mut out,
            "signer_requests_total",
            "Signatures asked of the external signer that holds the issuer key ([issuer.vault], \
             [issuer.gcp_kms], [issuer.pkcs11]), by result: ok, unavailable, timeout, denied, \
             throttled, bad_response, bad_signature, message_too_large. Always zero with a key \
             file.",
            "counter",
        );
        let results = std::iter::once("ok").chain(
            attenuo_token::SignerErrorKind::ALL
                .iter()
                .map(|k| k.label()),
        );
        for (result, c) in results.zip(&self.signer_requests) {
            let _ = writeln!(
                out,
                "{PREFIX}_signer_requests_total{{result=\"{result}\"}} {}",
                c.load(Ordering::Relaxed)
            );
        }
        self.signer_duration.render(
            &mut out,
            "signer_request_duration_seconds",
            "Time to get one signature from the external signer, retries included.",
        );
        simple_counter(
            &mut out,
            "signer_fail_fast_total",
            "Signatures refused at once, without asking the external signer, in the 2 s after \
             one failed (one request is then let through as a probe). Always zero with a key \
             file.",
            &self.signer_fail_fast,
        );
        header_lines(
            &mut out,
            "signer_rate_limited_total",
            "Signatures the external signer's limit ([issuer.vault], [issuer.gcp_kms] or \
             [issuer.pkcs11] max_signatures_per_second) held back, by class: token (refused at \
             once) and audit (no slot came before the signature's deadline, or too late for the \
             answer). With [issuer.pkcs11] also those dropped because the HSM was behind. \
             Otherwise always zero without the limit.",
            "counter",
        );
        for class in attenuo_token::SignatureClass::ALL {
            let _ = writeln!(
                out,
                "{PREFIX}_signer_rate_limited_total{{class=\"{}\"}} {}",
                class.label(),
                self.signer_rate_limited[class_index(class)].load(Ordering::Relaxed)
            );
        }
        simple_gauge(
            &mut out,
            "delegated_keys_listed",
            "Delegated token keys whose tokens are trusted now: the one that signs, the next one \
             and those before it, of every node. 0 while the issuer key signs the tokens.",
            &self.delegated_keys_listed,
        );
        simple_gauge(
            &mut out,
            "delegated_key_not_after_timestamp_seconds",
            "Unix time from which the delegated key that signs the tokens signs no more; 0 when \
             none signs.",
            &self.delegated_key_not_after_unix,
        );
        header_lines(
            &mut out,
            "delegated_key_failures_total",
            "Tries to get the next delegated token key that failed, by step: withdraw (all of \
             them, as an operator asked), read (the rows of the store), certify (the issuer \
             key's signature), record (the audit record), store (the row), publish.",
            "counter",
        );
        for (step, c) in DelegatedKeyStep::ALL
            .iter()
            .zip(&self.delegated_key_failures)
        {
            let _ = writeln!(
                out,
                "{PREFIX}_delegated_key_failures_total{{step=\"{}\"}} {}",
                step.label(),
                c.load(Ordering::Relaxed)
            );
        }
        header_lines(
            &mut out,
            "proxy_stage_seconds",
            "Time spent in each stage of a proxied call (token verification, lease check, \
             policy, audit append, blocking-pool hop, upstream round trip, response handling, \
             total).",
            "histogram",
        );
        for stage in Stage::ALL {
            self.stages[stage.index()].render_samples(
                &mut out,
                "proxy_stage_seconds",
                &format!("stage=\"{}\",", stage.as_str()),
            );
        }
        self.render_limits_approvals_labels(&mut out);
        self.run_lock_wait.render(
            &mut out,
            "run_lock_wait_seconds",
            "Time a decision waited for its delegation run's lock (SR-55); only decisions whose \
             policy input includes run limits or run usage take it.",
        );
        self.turn_wait.render(
            &mut out,
            "turn_wait_seconds",
            "With tenancy on: time a piece of policy work (the evaluation of a call, or the \
             digest and fingerprints of a result) waited for its turn while other work of its tenant ran.",
        );
        self.render_stream_ends(&mut out);
        self.render_list_screen(&mut out);
        self.render_upstream_credentials(&mut out);
        self.render_user_tokens(&mut out);
        self.render_upstream_messages_withheld(&mut out);
        self.render_responses_dropped(&mut out);
        self.render_upstream_requests_refused(&mut out);
        self.render_malformed_messages(&mut out);
        if self.console_sso.load(Ordering::Relaxed) {
            header_lines(
                &mut out,
                "console_token_logins_total",
                "Console logins with an admin token while console sign-in ([admin_ui.oidc]) \
                 is on (break-glass, allow_token_login). Written only when sign-in is on.",
                "counter",
            );
            let n = self.console_token_logins.load(Ordering::Relaxed);
            let _ = writeln!(out, "{PREFIX}_console_token_logins_total {n}");
            header_lines(
                &mut out,
                "console_session_lookups_total",
                "Look-ups of the session of a request's cookie, by result: live, none (no live \
                 session has this id, or its time has passed), foreign (the cookie was not made \
                 with this issuer key and these settings, the store was not asked), overloaded (too many look-ups were waiting, answered 503) \
                 or failed (the store). Written only when sign-in is on.",
                "counter",
            );
            for (result, n) in ConsoleLookup::ALL.iter().zip(&self.console_session_lookups) {
                let _ = writeln!(
                    out,
                    "{PREFIX}_console_session_lookups_total{{result=\"{}\"}} {}",
                    result.as_str(),
                    n.load(Ordering::Relaxed)
                );
            }
            SignInCallbacks::render(&self.sign_in_callbacks, &mut out);
            // Only from the first refusal on: a server that never refused one (tenancy off
            // among them) writes the series it always wrote.
            let n = self.console_tenant_share_refusals.load(Ordering::Relaxed);
            if n > 0 {
                header_lines(
                    &mut out,
                    "console_tenant_sessions_refused_total",
                    "Console sign-ins refused because sessions whose roles all come from \
                     tenant files had their share of the session cap. Written from the first \
                     refusal on.",
                    "counter",
                );
                let _ = writeln!(out, "{PREFIX}_console_tenant_sessions_refused_total {n}");
            }
        }
        out
    }

    fn render_cluster(&self, out: &mut String) {
        let counters = self.cluster.get();
        header_lines(
            out,
            "cluster_takeover_reloads_total",
            "Takeover reloads of the file sets at a new term (Postgres), by result: ok (the node \
             serves) or failed (it does not, and steps down). Always 0 on SQLite.",
            "counter",
        );
        for (i, result) in ["ok", "failed"].iter().enumerate() {
            let n = counters.map_or(0, |c| c.takeover_reloads[i].load(Ordering::Relaxed));
            let _ = writeln!(
                out,
                "{PREFIX}_cluster_takeover_reloads_total{{result=\"{result}\"}} {n}"
            );
        }
        header_lines(
            out,
            "cluster_lease_tick_panics_total",
            "Ticks of the leader lease that panicked (Postgres); the thread goes on after a \
             longer wait. Always 0 on SQLite.",
            "counter",
        );
        let n = counters.map_or(0, |c| c.tick_panics.load(Ordering::Relaxed));
        let _ = writeln!(out, "{PREFIX}_cluster_lease_tick_panics_total {n}");
        header_lines(
            out,
            "cluster_takeover_reload_faults_total",
            "Failed takeover reloads that panicked or ran past their time limit (Postgres), by \
             fault; also counted as failed in cluster_takeover_reloads_total. Always 0 on \
             SQLite.",
            "counter",
        );
        for (fault, n) in [
            (
                "panic",
                counters.map_or(0, |c| c.takeover_panics.load(Ordering::Relaxed)),
            ),
            (
                "timeout",
                counters.map_or(0, |c| c.takeover_timeouts.load(Ordering::Relaxed)),
            ),
        ] {
            let _ = writeln!(
                out,
                "{PREFIX}_cluster_takeover_reload_faults_total{{fault=\"{fault}\"}} {n}"
            );
        }
        header_lines(
            out,
            "cluster_takeover_backoffs_total",
            "Times a node held a new term while it waited after failed takeover reloads, and \
             stepped down at once without a reload (Postgres). Always 0 on SQLite.",
            "counter",
        );
        let n = counters.map_or(0, |c| c.takeover_backoffs.load(Ordering::Relaxed));
        let _ = writeln!(out, "{PREFIX}_cluster_takeover_backoffs_total {n}");
        // The sets of `[tenancy]` only with tenancy on, and the console's role mappings only
        // with console sign-in on: without them the series are as before.
        let tenancy = self.tenancy_digest_sets.load(Ordering::Relaxed);
        let console = self.console_sso.load(Ordering::Relaxed);
        let sets: Vec<(usize, &str)> = crate::cluster_status::DRIFT_SETS
            .iter()
            .copied()
            .enumerate()
            .filter(|(i, set)| {
                if *i < crate::cluster_status::SETS.len() {
                    true
                } else if *set == crate::cluster_status::CONSOLE_ROLES {
                    console
                } else if *set == crate::cluster_status::CONFIG {
                    true
                } else {
                    tenancy
                }
            })
            .collect();
        header_lines(
            out,
            "cluster_takeover_digest_mismatches_total",
            "Takeovers refused because a file set's digest differs from the digests in force \
             the last leader recorded (Postgres), by set. Always 0 on SQLite.",
            "counter",
        );
        // `config` refuses no takeover: it is in the drift only.
        let refusing = sets
            .iter()
            .filter(|(_, set)| *set != crate::cluster_status::CONFIG);
        for &(i, set) in refusing {
            let n = counters.map_or(0, |c| {
                c.takeover_digest_mismatches[i].load(Ordering::Relaxed)
            });
            let _ = writeln!(
                out,
                "{PREFIX}_cluster_takeover_digest_mismatches_total{{set=\"{set}\"}} {n}"
            );
        }
        header_lines(
            out,
            "cluster_digest_drift",
            "1 when this node's files of a set differ from the digests in force at its last \
             check (its report every 5 s, or a refused takeover), 0 otherwise (Postgres), by \
             set. `config`, the settings only a start reads, refuses no takeover. Always 0 on \
             SQLite.",
            "gauge",
        );
        for &(i, set) in &sets {
            let n = counters.map_or(0, |c| c.digest_drift[i].load(Ordering::Relaxed));
            let _ = writeln!(out, "{PREFIX}_cluster_digest_drift{{set=\"{set}\"}} {n}");
        }
        // One more than the count, 0 while it is not known: no series then, since a 0 would say
        // that the pins are the leader's.
        let pins = counters.map_or(0, |c| c.import_pins_differing.load(Ordering::Relaxed));
        if let (true, Some(n)) = (tenancy, pins.checked_sub(1)) {
            header_lines(
                out,
                "cluster_import_pins_differing",
                "Tenants whose import pin on this node is not the leader's, at this node's last \
                 report (Postgres); a tenant that only one of them pins counts too. Not written \
                 on the leader, nor while the leader's pins are not known.",
                "gauge",
            );
            let _ = writeln!(out, "{PREFIX}_cluster_import_pins_differing {n}");
        }
        header_lines(
            out,
            "cluster_in_force_unrecorded",
            "1 while the digests of what the leader enforces wait to be recorded in force again \
             after a change (Postgres), because a record failed or a tenant was held during \
             its keys reload: its report tries every 5 s, and it is 0 once one is written. \
             Always 0 on SQLite.",
            "gauge",
        );
        let n = counters.map_or(0, |c| c.in_force_unrecorded.load(Ordering::Relaxed).min(1));
        let _ = writeln!(out, "{PREFIX}_cluster_in_force_unrecorded {n}");
        header_lines(
            out,
            "cluster_clock_skew_seconds",
            "The database's clock less this node's, at the last tick of the leader lease \
             (Postgres): positive when this node's clock is behind. 0 on SQLite and before the \
             first tick.",
            "gauge",
        );
        let skew = counters.map_or(0.0, |c| {
            if c.clock_skew_known.load(Ordering::Relaxed) {
                c.clock_skew_micros.load(Ordering::Relaxed) as f64 / 1e6
            } else {
                0.0
            }
        });
        let _ = writeln!(out, "{PREFIX}_cluster_clock_skew_seconds {skew}");
        header_lines(
            out,
            "cluster_takeover_skew_refusals_total",
            "Takeovers of the leader lease this node did not try because its clock was further \
             from the database's than the bound (2 s by default). Always 0 on SQLite.",
            "counter",
        );
        let n = counters.map_or(0, |c| c.takeover_skew_refusals.load(Ordering::Relaxed));
        let _ = writeln!(out, "{PREFIX}_cluster_takeover_skew_refusals_total {n}");
        header_lines(
            out,
            "cluster_key_ceiling_conflicts_total",
            "Ceilings of dropped audit keys this leader stored and found a lower row for, or \
             found capped at the audit head (Postgres): readers then trust the key less or not \
             at all. Always 0 on SQLite.",
            "counter",
        );
        let n = counters.map_or(0, |c| c.key_ceiling_conflicts.load(Ordering::Relaxed));
        let _ = writeln!(out, "{PREFIX}_cluster_key_ceiling_conflicts_total {n}");
        header_lines(
            out,
            "cluster_rollback_unjudged_total",
            "Tenant chains a full rollback check could not judge against the sink, counted once \
             per chain and run (Postgres): the sink holds a checkpoint of the chain and this \
             node holds no key of it (whether or not the database holds the chain), or, at a \
             start, a takeover or a reconnect, the checkpoint does not verify under the tenant's keys. The \
             tenant is held with no keys, and its chain is judged under its keys before they go \
             in force. A required reference changes nothing here. A tenant that this node knows \
             as disabled, removed or retired counts in cluster_rollback_unserved_total when the \
             database holds the record that this checkpoint is of, or a prune anchor that names \
             it. A chain with no key also counts \
             here while the sink shows no checkpoint to go by: its answer cannot be read, or is \
             older than a recorded delivery, or empty while there is one. Always 0 on SQLite.",
            "counter",
        );
        let n = counters.map_or(0, |c| c.rollback_unjudged.load(Ordering::Relaxed));
        let _ = writeln!(out, "{PREFIX}_cluster_rollback_unjudged_total {n}");
        header_lines(
            out,
            "cluster_rollback_unserved_total",
            "Chains of tenants that this node knows as disabled, removed or retired, which a full \
             rollback check did not judge, counted once per chain and run (Postgres): the sink \
             holds a checkpoint of the chain, the database holds the record it is of (or a prune \
             anchor that names that record), and this node has no keys of a tenant that is not \
             served. The chain is judged under its keys before \
             the tenant is served again. Always 0 on SQLite.",
            "counter",
        );
        let n = counters.map_or(0, |c| c.rollback_unserved.load(Ordering::Relaxed));
        let _ = writeln!(out, "{PREFIX}_cluster_rollback_unserved_total {n}");
        header_lines(
            out,
            "cluster_rollback_late_total",
            "Chains of tenants and of the platform that the sink did not answer for in the time \
             a full rollback check has for it (Postgres), counted once per chain and read: they \
             were not compared with what the sink holds. Always 0 on SQLite.",
            "counter",
        );
        let n = counters.map_or(0, |c| c.rollback_late.load(Ordering::Relaxed));
        let _ = writeln!(out, "{PREFIX}_cluster_rollback_late_total {n}");
        header_lines(
            out,
            "cluster_deliveries_unknown_total",
            "Reads of the deliveries the checkpoint sink made of a chain that found rows and \
             none that counts (Postgres): the keys file lists none of the keys that signed \
             them, they were recorded after their key was dropped, or they were inserted \
             outside attenuo. No delivery of the chain is known then. The log names the chain \
             and the keys. Always 0 on SQLite.",
            "counter",
        );
        let n = counters
            .and_then(|c| c.deliveries_unknown.get())
            .map_or(0, |n| n.load(Ordering::Relaxed));
        let _ = writeln!(out, "{PREFIX}_cluster_deliveries_unknown_total {n}");
        for (name, help, read) in [
            (
                "cluster_replication_refused",
                "1 while the last tick of the leader lease found that the Postgres replication \
                 settings do not give what [store] replication attests (the node does not lead), \
                 0 otherwise. Always 0 on SQLite.",
                (|c: &crate::cluster::ClusterCounters| &c.replication_refused)
                    as fn(&crate::cluster::ClusterCounters) -> &std::sync::atomic::AtomicU64,
            ),
            (
                "cluster_replication_warning",
                "1 while the last tick of the leader lease found a replication warning (no \
                 standby in sync, or async_accepted), 0 otherwise. Always 0 on SQLite.",
                |c| &c.replication_warning,
            ),
            (
                "cluster_rollback_detected",
                "1 once this node found that the database lost audit entries it had seen or \
                 shipped (audit_rollback_detected): it does not lead again until it restarts. \
                 Always 0 on SQLite.",
                |c| &c.rollback_detected,
            ),
        ] {
            header_lines(out, name, help, "gauge");
            let n = counters.map_or(0, |c| read(c).load(Ordering::Relaxed));
            let _ = writeln!(out, "{PREFIX}_{name} {n}");
        }
        header_lines(
            out,
            "cluster_rollback_checks_total",
            "Runs of the full rollback check (at start, takeover and reconnect; Postgres), by \
             result: ok, rollback or unavailable. Always 0 on SQLite.",
            "counter",
        );
        for (i, result) in ["ok", "rollback", "unavailable"].iter().enumerate() {
            let n = counters.map_or(0, |c| c.full_checks[i].load(Ordering::Relaxed));
            let _ = writeln!(
                out,
                "{PREFIX}_cluster_rollback_checks_total{{result=\"{result}\"}} {n}"
            );
        }
    }

    fn render_tls(&self, out: &mut String) {
        header_lines(
            out,
            "tls_handshakes_total",
            "Finished TLS handshakes of the main listener ([server.tls]), of the console \
             listener ([admin_ui.tls]) and of the identity provider's ([admin_ui.scim.tls]), by \
             key exchange (x25519mlkem768, x25519, secp256r1, secp384r1, other). Only \
             x25519mlkem768 is post-quantum. Always 0 without these sections.",
            "counter",
        );
        for (label, count) in attenuo_tls::KEY_EXCHANGE_LABELS
            .iter()
            .zip(&self.tls_handshakes)
        {
            let _ = writeln!(
                out,
                "{PREFIX}_tls_handshakes_total{{key_exchange=\"{label}\"}} {}",
                count.load(Ordering::Relaxed)
            );
        }
        header_lines(
            out,
            "outgoing_tls_key_exchanges_total",
            "Key exchanges of the TLS connections this process made, by what they went to and by \
             key exchange (as in tls_handshakes_total). In TLS 1.3 one is made before the \
             certificate is checked, so a connection whose certificate was then refused is in \
             it. A resumed TLS 1.2 session makes none.",
            "counter",
        );
        for (to, label, count) in attenuo_tls::outgoing_key_exchanges() {
            let _ = writeln!(
                out,
                "{PREFIX}_outgoing_tls_key_exchanges_total{{to=\"{to}\",\
                 key_exchange=\"{label}\"}} {count}"
            );
        }
        header_lines(
            out,
            "tls_handshake_failures_total",
            "Failed TLS handshakes of the main listener ([server.tls]), of the console \
             listener ([admin_ui.tls]) and of the identity provider's ([admin_ui.scim.tls]), by \
             reason (bad_client_certificate, protocol, peer_alert, timeout, other, \
             key_exchange). Always 0 without these sections.",
            "counter",
        );
        for reason in HandshakeFailure::ALL {
            let _ = writeln!(
                out,
                "{PREFIX}_tls_handshake_failures_total{{reason=\"{}\"}} {}",
                reason.label(),
                self.tls_handshake_failures[reason as usize].load(Ordering::Relaxed)
            );
        }
        simple_gauge(
            out,
            "tls_certificate_not_after_timestamp_seconds",
            "Unix time the main listener's certificate in force expires (notAfter of the first \
             certificate of [server.tls] cert_pem_path); 0 without [server.tls].",
            &self.tls_certificate_not_after_unix,
        );
        header_lines(
            out,
            "admin_actions_unaudited_total",
            "Actions of an operator or of the console's identity provider that took effect \
             without an audit record, by tool (admin.lease.revoke, admin.keys.reload, \
             admin.operators.reload, admin.agents.reload, admin.keys.withdraw, \
             admin.console.accounts.deactivate, admin.console.accounts.delete, \
             admin.console.groups.create, admin.console.groups.change, \
             admin.console.groups.delete, admin.budget.refund, admin.connections.delete): the \
             audit log failed, or it was at its bound of unsigned entries while the external signer could not sign and the \
             checkpoint slack was used up. The record each would have had is in the error log.",
            "counter",
        );
        for (tool, c) in UNAUDITED_TOOLS.iter().zip(&self.admin_actions_unaudited) {
            let n = c.load(Ordering::Relaxed);
            if n == 0 && UNAUDITED_FOR_A_KEY.contains(tool) {
                continue;
            }
            let _ = writeln!(
                out,
                "{PREFIX}_admin_actions_unaudited_total{{tool=\"{tool}\"}} {n}"
            );
        }
        header_lines(
            out,
            "tls_certificate_reloads_total",
            "POST /admin/tls/reload calls that read the files, by result: ok (the new \
             certificate is in force) or failed (refused; the old one stays in force).",
            "counter",
        );
        for (result, c) in ["ok", "failed"].iter().zip(&self.tls_reloads) {
            let _ = writeln!(
                out,
                "{PREFIX}_tls_certificate_reloads_total{{result=\"{result}\"}} {}",
                c.load(Ordering::Relaxed)
            );
        }
        header_lines(
            out,
            "client_certificate_crl_unchecked_total",
            "Client certificates accepted with no revocation check because their path goes \
             through an intermediate CA the client sent that has no CRL in its entry \
             (tls_client_crl_missing = \"allow\"), by list (agents, peps).",
            "counter",
        );
        for (list, c) in ["agents", "peps"]
            .iter()
            .zip(&self.client_certificate_crl_unchecked)
        {
            let _ = writeln!(
                out,
                "{PREFIX}_client_certificate_crl_unchecked_total{{list=\"{list}\"}} {}",
                c.load(Ordering::Relaxed)
            );
        }
        header_lines(
            out,
            "spiffe_bundle_fetches_total",
            "Fetches of the SPIFFE bundles that [[agents]] and [[peps]] entries take their \
             client CA certificates from (tls_client_spiffe_bundle_url), by result: ok (a \
             bundle was put in force), unavailable (the endpoint could not be read) or \
             refused (the document breaks a rule; the last good bundle stays in force).",
            "counter",
        );
        for result in crate::client_spiffe::FetchResult::ALL {
            let _ = writeln!(
                out,
                "{PREFIX}_spiffe_bundle_fetches_total{{result=\"{}\"}} {}",
                result.label(),
                self.spiffe_bundle_fetches[result as usize].load(Ordering::Relaxed)
            );
        }
        let (oldest, unusable) = self.spiffe_bundle_sources.read();
        header_lines(
            out,
            "spiffe_bundle_age_seconds",
            "Age, in seconds since the fetch that got it, of the oldest SPIFFE bundle in force \
             for client certificates; 0 when there is none. A bundle is used for at most 3600 \
             seconds after its fetch.",
            "gauge",
        );
        let _ = writeln!(out, "{PREFIX}_spiffe_bundle_age_seconds {oldest}");
        header_lines(
            out,
            "spiffe_bundles_unusable",
            "SPIFFE bundle endpoints of the lists in force whose entries authenticate no one \
             now: no bundle fetched yet, or the last good one is older than 3600 seconds.",
            "gauge",
        );
        let _ = writeln!(out, "{PREFIX}_spiffe_bundles_unusable {unusable}");
    }

    fn render_limits_approvals_labels(&self, out: &mut String) {
        header_lines(
            out,
            "budget_charges_total",
            "Run-limit counters charged by allowed calls, by limit kind (one per matching \
             limit in every hop).",
            "counter",
        );
        for kind in LIMIT_KINDS {
            let n = self.budget_charges[kind_index(kind)].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{PREFIX}_budget_charges_total{{kind=\"{}\"}} {n}",
                kind.as_str()
            );
        }
        header_lines(
            out,
            "budget_exhausted_total",
            "Calls denied with budget_exhausted, by the limit kind hit and where: check (the \
             counters as read) or charge (spent by a concurrent call of the run).",
            "counter",
        );
        for kind in LIMIT_KINDS {
            for (at, name) in ["check", "charge"].iter().enumerate() {
                let n = self.budget_exhausted[kind_index(kind)][at].load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "{PREFIX}_budget_exhausted_total{{kind=\"{}\",at=\"{name}\"}} {n}",
                    kind.as_str()
                );
            }
        }
        header_lines(
            out,
            "budget_refunds_total",
            "Decisions whose run-limit charge was returned, by source: operator (POST \
             /admin/budgets/refund) or audit_error (the decision could not be recorded).",
            "counter",
        );
        for (i, source) in ["operator", "audit_error"].iter().enumerate() {
            let n = self.budget_refunds[i].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{PREFIX}_budget_refunds_total{{source=\"{source}\"}} {n}"
            );
        }
        simple_counter(
            out,
            "approvals_created_total",
            "Pending approvals stored for approval_required calls.",
            &self.approvals_created,
        );
        header_lines(
            out,
            "approvals_decided_total",
            "Approvals granted or declined, by outcome and approver kind.",
            "counter",
        );
        for (o, outcome) in ["granted", "declined"].iter().enumerate() {
            for (i, by) in APPROVER_KINDS.iter().enumerate() {
                let n = self.approvals_decided[o][i].load(Ordering::Relaxed);
                let _ = writeln!(
                    out,
                    "{PREFIX}_approvals_decided_total{{outcome=\"{outcome}\",by=\"{by}\"}} {n}"
                );
            }
        }
        header_lines(
            out,
            "approvals_consumed_total",
            "Granted approvals spent by the allowed call they were for, by approver kind.",
            "counter",
        );
        for (i, by) in APPROVER_KINDS.iter().enumerate() {
            let n = self.approvals_consumed[i].load(Ordering::Relaxed);
            let _ = writeln!(out, "{PREFIX}_approvals_consumed_total{{by=\"{by}\"}} {n}");
        }
        simple_counter(
            out,
            "approvals_expired_total",
            "Attempts to grant, decline or present an approval that had expired.",
            &self.approvals_expired,
        );
        simple_counter(
            out,
            "approvals_reask_refused_total",
            "Gated calls refused approval_declined: the same holder asked again for a call \
             declined less than [approvals] decline_blocks_retry_seconds ago.",
            &self.approvals_reask_refused,
        );
        simple_counter(
            out,
            "tenant_keys_shared_total",
            "Tenant keys refused because another tenant's keys held the same kid (start, \
             tenants reload, takeover, a tenant's keys reload): the one tenant that signs with \
             it keeps it, a tenant that only lists it among its retired keys is refused and \
             fails closed, and with no signer, or two, each is refused.",
            &self.tenant_keys_shared,
        );
        simple_counter(
            out,
            "tenant_key_reads_late_total",
            "Tenant keys not read within the deadline of a takeover or a tenants reload (a slow \
             Vault): the tenant has no keys and fails closed until its keys reload. Also a \
             tenant's own keys reload that did not get the keys in time: the tenant keeps what \
             it had.",
            &self.tenant_key_reads_late,
        );
        simple_counter(
            out,
            "tenant_builds_failed_total",
            "Builds of a tenant's state for its routes that failed: a file that no longer loads, \
             files changed since the tenants reload checked them, or a panic. The tenant answers \
             tenant_unknown until a retry after a short backoff, or a reload, builds it.",
            &self.tenant_builds_failed,
        );
        if let Some(egress) = self.egress.get() {
            header_lines(
                out,
                "egress_own_listener_refused_total",
                "Connections of a tenant's client to one of this server's own listeners that \
                 were refused, by stage: resolve (an address a name resolved to, dropped before \
                 any connection), target (a URL's literal address or loopback name, before the \
                 request) or connect (a connection made, dropped before a request was written).",
                "counter",
            );
            for (stage, n) in egress.by_stage() {
                let _ = writeln!(
                    out,
                    "{PREFIX}_egress_own_listener_refused_total{{stage=\"{stage}\"}} {n}"
                );
            }
        }
        if let Some(keys) = self.encryption.get() {
            keys.render(out);
        }
        if let Some(n) = self.tenancy_store_state.get().and_then(|s| s.number()) {
            header_lines(
                out,
                "tenancy_store_state",
                "How far the store is on the way to tenancy, as this node last read it (at its \
                 start and at each takeover): 0 not enabled, 1 pending (marked by the command, \
                 the enable records not written yet), 2 enabled.",
                "gauge",
            );
            let _ = writeln!(out, "{PREFIX}_tenancy_store_state {n}");
        }
        simple_counter(
            out,
            "approvals_decline_lookup_errors_total",
            "Gated calls whose declined approvals could not be read, so the decline block was \
             not checked and the call was asked for as before.",
            &self.approvals_decline_lookup_errors,
        );
        header_lines(
            out,
            "results_recorded_total",
            "Tool results recorded after an allowed call, by output label; untrusted ones \
             label the run.",
            "counter",
        );
        for (i, label) in ["trusted", "untrusted"].iter().enumerate() {
            let n = self.results_recorded[i].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{PREFIX}_results_recorded_total{{label=\"{label}\"}} {n}"
            );
        }
        header_lines(
            out,
            "taint_matches_total",
            "Decisions on calls with an argument found in the run's untrusted results (or not \
             checkable), by decision.",
            "counter",
        );
        for (i, decision) in ["allow", "deny"].iter().enumerate() {
            let n = self.taint_matches[i].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{PREFIX}_taint_matches_total{{decision=\"{decision}\"}} {n}"
            );
        }
        header_lines(
            out,
            "index_incomplete_decisions_total",
            "Decisions in runs that have read more than the server indexed, so an argument with \
             no match may still copy it, by decision.",
            "counter",
        );
        for (i, decision) in ["allow", "deny"].iter().enumerate() {
            let n = self.index_incomplete[i].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{PREFIX}_index_incomplete_decisions_total{{decision=\"{decision}\"}} {n}"
            );
        }
    }
}

/// The WAL checkpointer's series.
fn render_wal(out: &mut String, s: &WalStats) {
    header_lines(
        out,
        "audit_wal_checkpoints_total",
        "Background WAL checkpoint rounds, by result: complete (nothing left in the WAL), \
         incomplete (frames left behind) or error.",
        "counter",
    );
    for (result, n) in [
        ("complete", s.rounds_complete),
        ("incomplete", s.rounds_incomplete),
        ("error", s.round_errors),
    ] {
        let _ = writeln!(
            out,
            "{PREFIX}_audit_wal_checkpoints_total{{result=\"{result}\"}} {n}"
        );
    }
    let counter = |out: &mut String, name: &str, help: &str, n: u64| {
        header_lines(out, name, help, "counter");
        let _ = writeln!(out, "{PREFIX}_{name} {n}");
    };
    counter(
        out,
        "audit_wal_locked_passes_total",
        "WAL catch-up passes run holding the store's lock (each pauses appends briefly).",
        s.locked_passes,
    );
    counter(
        out,
        "audit_wal_backstops_total",
        "WAL checkpoints the audit writer ran itself because the WAL outgrew the backstop.",
        s.backstops,
    );
    header_lines(
        out,
        "audit_wal_presyncs_total",
        "Syncs run off the request path: wal (ahead of a signed checkpoint) or db (before a \
         locked pass).",
        "counter",
    );
    for (file, n) in [("wal", s.wal_presyncs), ("db", s.db_presyncs)] {
        let _ = writeln!(
            out,
            "{PREFIX}_audit_wal_presyncs_total{{file=\"{file}\"}} {n}"
        );
    }
    let gauge = |out: &mut String, name: &str, help: &str, n: u64| {
        header_lines(out, name, help, "gauge");
        let _ = writeln!(out, "{PREFIX}_{name} {n}");
    };
    gauge(
        out,
        "audit_wal_frames",
        "Frames in the WAL at the last checkpoint pass.",
        s.wal_frames,
    );
    gauge(
        out,
        "audit_wal_last_complete_timestamp_seconds",
        "Unix time the last complete WAL checkpoint round finished; 0 before the first.",
        s.last_complete_unix,
    );
}

/// Unix seconds, at least 1 (0 is the gauges' "none").
fn unix_secs(t: std::time::SystemTime) -> u64 {
    t.duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs().max(1))
}

/// The `tenant` label of a served tenant's series. A tenant name is `a-z`, `0-9` and `-`,
/// so it needs no escaping; it is escaped all the same.
fn tenant_label(name: &str) -> String {
    format!("tenant=\"{}\"", escape(name))
}

/// The series of one tenant other than the default ([`Metrics::serve_tenants`]).
#[derive(Debug, Default)]
struct TenantCounters {
    /// Requests refused by the tenant's in-flight share.
    shed: AtomicU64,
    /// Requests refused by the tenant's rate tables, by [`RateLimitedBy`] and
    /// [`RateLimitCause`].
    rate_limited: [[AtomicU64; 2]; RateLimitedBy::ALL.len()],
    /// Credentials refused for the tenant's share of replay markers.
    replay_full: AtomicU64,
    /// Decision records: allow, deny.
    decisions: [AtomicU64; 2],
    /// The tenant's share of the audit writer, read at a render.
    audit: Mutex<Option<Arc<attenuo_audit::ChainShare>>>,
    /// The tenant's share of `[proxy] max_sessions`, read at a render. Held weakly: a share
    /// lives while a proxy holds it or its tenant is served, never for a gauge.
    sessions: Mutex<Option<std::sync::Weak<attenuo_proxy::SessionPool>>>,
    /// The tenant's share of `[proxy] max_streams`, as `sessions`.
    streams: Mutex<Option<std::sync::Weak<attenuo_proxy::SessionPool>>>,
}

/// One served tenant's shares whose sizes its gauges read ([`Metrics::serve_tenants`]).
pub(crate) struct TenantShares {
    /// The tenant's name.
    pub(crate) name: String,
    /// Its share of the audit writer, when the store has one.
    pub(crate) audit: Option<Arc<attenuo_audit::ChainShare>>,
    /// Its share of `[proxy] max_sessions`.
    pub(crate) sessions: Option<Arc<attenuo_proxy::SessionPool>>,
    /// Its share of `[proxy] max_streams`.
    pub(crate) streams: Option<Arc<attenuo_proxy::SessionPool>>,
}

pub(crate) fn header_lines(out: &mut String, name: &str, help: &str, kind: &str) {
    let _ = writeln!(out, "# HELP {PREFIX}_{name} {help}");
    let _ = writeln!(out, "# TYPE {PREFIX}_{name} {kind}");
}

/// The counts of `upstream_user_tokens_total`: for each configured upstream, by
/// [`Outcome::index`]. The names are fixed when it is made, so no request adds a label value.
#[derive(Debug)]
pub(crate) struct UserTokenCounters(BTreeMap<String, [AtomicU64; Outcome::ALL.len()]>);

impl UserTokenCounters {
    fn of<'a>(upstreams: impl IntoIterator<Item = &'a str>) -> Self {
        let zero = |name: &str| (name.to_owned(), Default::default());
        Self(upstreams.into_iter().map(zero).collect())
    }
}

impl CountOutcomes for UserTokenCounters {
    fn count(&self, upstream: &str, outcome: Outcome) {
        let counts = self.0.get(upstream);
        if let Some(count) = counts.and_then(|c| c.get(outcome.index())) {
            count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The counts of one tenant other than the default, whose upstreams a tenants reload can change.
/// The names are those of its file ([`of`](Self::of)), so no request adds a label value.
#[derive(Debug, Default)]
pub(crate) struct TenantUserTokenCounters {
    by_upstream: Mutex<CountsByUpstream>,
}

/// By [`Outcome::index`].
type CountsByUpstream = BTreeMap<String, [u64; Outcome::OF_A_TENANT.len()]>;

impl TenantUserTokenCounters {
    fn lock(&self) -> std::sync::MutexGuard<'_, CountsByUpstream> {
        self.by_upstream
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Count for `upstreams` and no others. One that was there before goes on from its counts.
    pub(crate) fn of<'a>(&self, upstreams: impl IntoIterator<Item = &'a str>) {
        let mut counts = self.lock();
        let kept = upstreams.into_iter().map(|name| {
            let old = counts.get(name).copied().unwrap_or_default();
            (name.to_owned(), old)
        });
        let kept = kept.collect();
        *counts = kept;
    }
}

impl CountOutcomes for TenantUserTokenCounters {
    fn count(&self, upstream: &str, outcome: Outcome) {
        if let Some(counts) = self.lock().get_mut(upstream) {
            counts[outcome.index()] += 1;
        }
    }
}

/// The series of one `[[audit.export]]` sink ([`Metrics::audit_export_sink`]).
#[derive(Debug, Default)]
pub struct ExportCounters {
    /// Records delivered since start.
    pub delivered: AtomicU64,
    /// Failed delivery attempts since start.
    pub failures: AtomicU64,
    /// Records dropped in all (from the cursor row).
    pub dropped: AtomicU64,
    /// Records after the cursor.
    pub lag_records: AtomicU64,
    /// Age of the oldest record not delivered.
    pub lag_seconds: AtomicU64,
    /// The cursor.
    pub delivered_seq: AtomicU64,
    /// Prunes refused or skipped because the sink had not delivered the records.
    pub prune_holds: AtomicU64,
    /// Sealed records delivered unopened because their key was withdrawn or destroyed.
    pub unopened_key_withdrawn: AtomicU64,
    /// Sealed records delivered unopened because they did not open, or because the key service
    /// refuses their key alone.
    pub unopened_not_opened: AtomicU64,
}

impl ExportCounters {
    /// The count of the sealed records delivered unopened because of `why`.
    pub fn unopened(&self, why: Unopened) -> &AtomicU64 {
        match why {
            Unopened::KeyWithdrawn => &self.unopened_key_withdrawn,
            Unopened::NotOpened => &self.unopened_not_opened,
        }
    }
}

/// The `kind` label values of `run_state_pruned_total`, in [`Metrics::run_state_pruned`]'s
/// argument order, then `user_window` ([`Metrics::user_windows_pruned`]).
pub const RUN_STATE_KINDS: [&str; 4] = ["counters", "charges", "approvals", "user_window"];

/// The metrics of one notifier (`[approvals.notify]` or `[leases.notify]`): notices
/// delivered, failed attempts, notices dropped, the queue depth, and the outbox rows still
/// open.
#[derive(Debug, Default)]
pub struct NotifyCounters {
    delivered: AtomicU64,
    failures: AtomicU64,
    dropped: AtomicU64,
    queue_depth: AtomicU64,
    outbox_rows: AtomicU64,
}

impl NotifyCounters {
    /// Count one notice delivered.
    pub fn delivered(&self) {
        self.delivered.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one failed delivery attempt.
    pub fn failure(&self) {
        self.failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one notice that will not be delivered.
    pub fn dropped(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Set the queue depth gauge.
    pub fn queue(&self, depth: u64) {
        self.queue_depth.store(depth, Ordering::Relaxed);
    }

    /// Set the open outbox rows gauge (at start, from the table).
    pub fn outbox_rows(&self, rows: u64) {
        self.outbox_rows.store(rows, Ordering::Relaxed);
    }

    /// The open outbox rows gauge now.
    pub fn outbox_rows_now(&self) -> u64 {
        self.outbox_rows.load(Ordering::Relaxed)
    }

    /// One notice stored in the outbox.
    pub fn outbox_opened(&self) {
        self.outbox_rows.fetch_add(1, Ordering::Relaxed);
    }

    /// One outbox row marked delivered or given up.
    pub fn outbox_closed(&self) {
        // A compare-and-swap loop that stops at zero (`fetch_update` is deprecated on newer
        // toolchains, `try_update` is too new for the MSRV).
        let rows = &self.outbox_rows;
        let mut n = rows.load(Ordering::Relaxed);
        while n > 0 {
            match rows.compare_exchange_weak(n, n - 1, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(now) => n = now,
            }
        }
    }

    /// `<name>_delivered_total`, `_failures_total`, `_dropped_total`, `_queue_depth` and
    /// `_outbox_rows`, with these help lines in that order: the platform's sample with no
    /// label, then one sample per tenant of `tenants` with its `tenant` label.
    fn render(
        &self,
        out: &mut String,
        tenants: &[(String, Arc<NotifyCounters>)],
        name: &str,
        help: [&str; 5],
    ) {
        type Pick = fn(&NotifyCounters) -> &AtomicU64;
        let series: [(&str, Pick); 5] = [
            ("delivered_total", |c| &c.delivered),
            ("failures_total", |c| &c.failures),
            ("dropped_total", |c| &c.dropped),
            ("queue_depth", |c| &c.queue_depth),
            ("outbox_rows", |c| &c.outbox_rows),
        ];
        for (i, ((suffix, pick), help)) in series.into_iter().zip(help).enumerate() {
            let full = format!("{name}_{suffix}");
            if i < 3 {
                simple_counter(out, &full, help, pick(self));
            } else {
                simple_gauge(out, &full, help, pick(self));
            }
            for (tenant, c) in tenants {
                let _ = writeln!(
                    out,
                    "{PREFIX}_{full}{{{}}} {}",
                    tenant_label(tenant),
                    pick(c).load(Ordering::Relaxed)
                );
            }
        }
    }
}

fn simple_counter(out: &mut String, name: &str, help: &str, c: &AtomicU64) {
    header_lines(out, name, help, "counter");
    let _ = writeln!(out, "{PREFIX}_{name} {}", c.load(Ordering::Relaxed));
}

fn simple_gauge(out: &mut String, name: &str, help: &str, c: &AtomicU64) {
    header_lines(out, name, help, "gauge");
    let _ = writeln!(out, "{PREFIX}_{name} {}", c.load(Ordering::Relaxed));
}

/// Escape a label value: backslash, double quote and newline.
fn escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Check `text` against the Prometheus text exposition format 0.0.4, as far as the server
/// uses it: `# HELP` and `# TYPE` lines, one `# TYPE` per family placed before its samples,
/// valid metric and label names, quoted label values with only `\\`, `\"` and `\n`
/// escapes, no repeated series, a numeric value on every sample, and histogram samples only
/// as `_bucket` (with `le`), `_sum` and `_count`. `Err` names the first offending line. For
/// tests.
#[doc(hidden)]
pub fn check_text_format(text: &str) -> Result<(), String> {
    use std::collections::{BTreeSet, HashMap};
    fn valid_name(n: &str, colon: bool) -> bool {
        let mut chars = n.chars();
        chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || (colon && c == ':'))
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || (colon && c == ':'))
    }
    let mut types: HashMap<String, String> = HashMap::new();
    let mut helps: BTreeSet<String> = BTreeSet::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    if !text.is_empty() && !text.ends_with('\n') {
        return Err("the text does not end with a newline".into());
    }
    for (i, line) in text.lines().enumerate() {
        let bad = |why: &str| Err(format!("line {}: {why}: {line}", i + 1));
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# ") {
            let mut parts = rest.splitn(3, ' ');
            let (kw, name, tail) = (parts.next(), parts.next(), parts.next());
            let Some(name) = name.filter(|n| valid_name(n, true)) else {
                return bad("bad metric name in a comment");
            };
            match kw {
                Some("HELP") => {
                    if !helps.insert(name.to_string()) {
                        return bad("second HELP for a family");
                    }
                }
                Some("TYPE") => {
                    let kind = tail.unwrap_or_default();
                    if !["counter", "gauge", "histogram", "summary", "untyped"].contains(&kind) {
                        return bad("unknown type");
                    }
                    if types.insert(name.to_string(), kind.to_string()).is_some() {
                        return bad("second TYPE for a family");
                    }
                }
                _ => {}
            }
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let (series, value) = match line.rsplit_once(' ') {
            Some(v) => v,
            None => return bad("no value"),
        };
        if value.parse::<f64>().is_err() && !["+Inf", "-Inf", "NaN"].contains(&value) {
            return bad("value is not a number");
        }
        let (name, labels) = match series.split_once('{') {
            Some((n, l)) => match l.strip_suffix('}') {
                Some(l) => (n, l),
                None => return bad("unclosed label set"),
            },
            None => (series, ""),
        };
        if !valid_name(name, true) {
            return bad("bad metric name");
        }
        let mut label_names = Vec::new();
        let mut rest = labels;
        while !rest.is_empty() {
            let Some((lname, after)) = rest.split_once("=\"") else {
                return bad("label without a quoted value");
            };
            if !valid_name(lname, false) || label_names.contains(&lname) {
                return bad("bad or repeated label name");
            }
            label_names.push(lname);
            let mut end = None;
            let mut escaped = false;
            for (j, c) in after.char_indices() {
                match (escaped, c) {
                    (true, '\\' | '"' | 'n') => escaped = false,
                    (true, _) => return bad("bad escape in a label value"),
                    (false, '\\') => escaped = true,
                    (false, '"') => {
                        end = Some(j);
                        break;
                    }
                    (false, _) => {}
                }
            }
            let Some(end) = end else {
                return bad("unterminated label value");
            };
            rest = &after[end + 1..];
            if let Some(r) = rest.strip_prefix(',') {
                rest = r;
            } else if !rest.is_empty() {
                return bad("labels not separated by commas");
            }
        }
        let family = match types.get(name) {
            Some(_) => name,
            None => {
                let base = ["_bucket", "_sum", "_count"]
                    .iter()
                    .find_map(|s| name.strip_suffix(s))
                    .filter(|b| types.get(*b).is_some_and(|t| t == "histogram"));
                match base {
                    Some(b) => b,
                    None => return bad("sample before its TYPE line"),
                }
            }
        };
        if types[family] == "histogram" {
            if name == family {
                return bad("histogram sample without _bucket, _sum or _count");
            }
            if name.ends_with("_bucket") != label_names.contains(&"le") {
                return bad("le belongs on _bucket samples only");
            }
        }
        if !seen.insert(series.to_string()) {
            return bad("repeated series");
        }
    }
    Ok(())
}

/// A router serving `GET /metrics` for `metrics`. Mount it on its own listener.
pub fn router(metrics: Arc<Metrics>) -> Router {
    Router::new()
        .route("/metrics", get(handler))
        .with_state(metrics)
}

async fn handler(State(metrics): State<Arc<Metrics>>) -> Response {
    let mut res = metrics.render().into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    res
}

/// Middleware counting every response by matched route template and status.
pub async fn track_http(State(metrics): State<Arc<Metrics>>, req: Request, next: Next) -> Response {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_string(), |p| p.as_str().to_string());
    let res = next.run(req).await;
    metrics.http_request(&route, res.status().as_u16());
    res
}

/// The proxy's listen-stream endings and the `stream.end` records it did not write.
impl Metrics {
    /// Count one `GET` listen stream that ended, by cause.
    pub fn stream_ended(&self, cause: StreamEndCause) {
        self.streams_ended[cause.index()].fetch_add(1, Ordering::Relaxed);
    }

    /// Count one audit record not written because an earlier one of the same chain, tool and
    /// reason stands for it: a `stream.end` of a listen stream, or a lease refusal of an
    /// undecided request (a tool of [`is_lease_refusal_tool`]), with a recorded reason.
    /// Anything else is ignored, so the label set stays fixed.
    pub fn record_suppressed(&self, tool: &str, reason: StreamEndCause) {
        if !StreamEndCause::RECORDED.contains(&reason) {
            return;
        }
        if tool == STREAM_END_TOOL {
            self.stream_end_suppressed[reason.index()].fetch_add(1, Ordering::Relaxed);
        } else if is_lease_refusal_tool(tool) {
            if let Ok(mut map) = self.lease_refusal_suppressed.lock() {
                *map.entry((tool.to_owned(), reason.index())).or_default() += 1;
            }
        }
    }

    /// Count one `tools/list` entry the list screen hid, by its reason (one of
    /// [`LIST_HIDE_REASONS`]; anything else is ignored, so the label set stays fixed).
    pub fn list_entry_hidden(&self, reason: &str) {
        if let Some(i) = LIST_HIDE_REASONS.iter().position(|r| *r == reason) {
            self.list_entries_hidden[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Count one upstream answer withheld because it held the credential the proxy sends to
    /// that upstream (ADR-0030).
    pub fn upstream_credential_echo(&self) {
        self.upstream_credential_echoes
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Count one message an upstream sent on its own that was withheld over the run's budget
    /// of recorded messages (`proxy_upstream_messages_withheld_total`).
    pub fn upstream_message_withheld(&self) {
        self.upstream_messages_withheld
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Count `n` upstream responses dropped on `on` because they answer no request the proxy
    /// forwarded and still awaits.
    pub fn responses_dropped(&self, on: DroppedResponsesOn, n: usize) {
        if let Some(i) = DroppedResponsesOn::ALL.iter().position(|o| *o == on) {
            self.responses_dropped[i].fetch_add(n as u64, Ordering::Relaxed);
        }
    }

    /// Count one request an upstream sent on its own that the proxy refused, of `kind`.
    pub fn upstream_request_refused(&self, kind: UpstreamRequestKind) {
        if let Some(i) = UpstreamRequestKind::ALL.iter().position(|k| *k == kind) {
            self.upstream_requests_refused[i].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Count `n` messages a client sent to the proxy that it refused as not well-formed
    /// JSON-RPC (`proxy_malformed_messages_total`).
    pub fn malformed_messages(&self, n: usize) {
        self.malformed_messages
            .fetch_add(n as u64, Ordering::Relaxed);
    }

    fn render_malformed_messages(&self, out: &mut String) {
        header_lines(
            out,
            "proxy_malformed_messages_total",
            "Messages a client sent to the proxy (POST /mcp/{server}, or the ext-authz route) \
             that it refused as not well-formed JSON-RPC (malformed_message), each counted; \
             the warn log line is bounded per upstream and minute.",
            "counter",
        );
        let n = self.malformed_messages.load(Ordering::Relaxed);
        let _ = writeln!(out, "{PREFIX}_proxy_malformed_messages_total {n}");
    }

    fn render_upstream_requests_refused(&self, out: &mut String) {
        header_lines(
            out,
            "proxy_upstream_requests_refused_total",
            "Requests an upstream sent to the client on its own that the proxy refused and did \
             not relay, because the upstream's [[upstreams]] entry does not allow their kind \
             (allow_sampling, allow_elicitation), and error answers asking for URL \
             elicitation (-32042) it replaced for the same reason (kind elicitation). Every \
             refusal is counted; the deny records with reason upstream_request_refused are \
             bounded by the record window. By kind: sampling, elicitation.",
            "counter",
        );
        for (i, kind) in UpstreamRequestKind::ALL.iter().enumerate() {
            let n = self.upstream_requests_refused[i].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{PREFIX}_proxy_upstream_requests_refused_total{{kind=\"{}\"}} {n}",
                kind.as_str()
            );
        }
    }

    fn render_responses_dropped(&self, out: &mut String) {
        header_lines(
            out,
            "proxy_responses_dropped_total",
            "Upstream responses the proxy dropped because their id is not exactly that of a \
             request it forwarded and still awaits in the scope (upstream, session, run): a \
             look-alike id, a second answer, an answer before its request, after its entry \
             expired or was evicted, or a message that is both a request and a response. By \
             stream: post (a POST answer), listen (the GET listen stream), other (the answer \
             to a DELETE, or an error answer to a GET).",
            "counter",
        );
        for (i, on) in DroppedResponsesOn::ALL.iter().enumerate() {
            let n = self.responses_dropped[i].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{PREFIX}_proxy_responses_dropped_total{{stream=\"{}\"}} {n}",
                on.as_str()
            );
        }
    }

    fn render_upstream_credentials(&self, out: &mut String) {
        header_lines(
            out,
            "proxy_upstream_credential_echoes_total",
            "Upstream answers the proxy withheld because they held, byte for byte, the \
             credential it sends to that upstream ([upstreams.credential], ADR-0030): a \
             forwarded header or a body it does not stream (answered 502), or an SSE event \
             (the stream ends there). Best effort: a copy in another encoding, or one split \
             across SSE events, is not found.",
            "counter",
        );
        let n = self.upstream_credential_echoes.load(Ordering::Relaxed);
        let _ = writeln!(out, "{PREFIX}_proxy_upstream_credential_echoes_total {n}");
    }

    /// The counters of the requests for a user's own token for each of `upstreams`, the
    /// configured upstreams with `kind = "user_exchange"` (ADR-0046). Called once, at start: a
    /// second call gives the counters of the first.
    pub(crate) fn user_tokens<'a>(
        &self,
        upstreams: impl IntoIterator<Item = &'a str>,
    ) -> Arc<UserTokenCounters> {
        let new = || Arc::new(UserTokenCounters::of(upstreams));
        self.user_tokens.get_or_init(new).clone()
    }

    /// The same counters of the tenant `tenant` (not the default), registered on first use and
    /// kept over the builds of its state. Tenant names are operator configuration (the tenants
    /// directory), so the `tenant` label has a fixed set of values.
    pub(crate) fn tenant_user_tokens(&self, tenant: &str) -> Arc<TenantUserTokenCounters> {
        self.tenant_user_tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(tenant.to_owned())
            .or_default()
            .clone()
    }

    /// Drop those of the tenant `tenant`, which is not served any more.
    pub(crate) fn forget_tenant_user_tokens(&self, tenant: &str) {
        self.tenant_user_tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(tenant);
    }

    fn render_user_tokens(&self, out: &mut String) {
        header_lines(
            out,
            "upstream_user_tokens_total",
            "What came of the requests for a user's own token for an upstream with \
             [upstreams.credential] kind = \"user_exchange\" (experimental, ADR-0046), by \
             upstream: one for each request to the token broker, and one for each call that was \
             refused without one. A call that found its token in memory is not counted. The \
             upstreams of a tenant other than the default have its name in the tenant label. \
             Only the header lines without such an upstream.",
            "counter",
        );
        for (upstream, counts) in self.user_tokens.get().iter().flat_map(|c| &c.0) {
            for outcome in Outcome::ALL {
                let _ = writeln!(
                    out,
                    "{PREFIX}_upstream_user_tokens_total{{upstream=\"{}\",outcome=\"{}\"}} {}",
                    escape(upstream),
                    outcome.label(),
                    counts[outcome.index()].load(Ordering::Relaxed)
                );
            }
        }
        let tenants = self
            .tenant_user_tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        for (tenant, counters) in &tenants {
            let counts = counters.lock().clone();
            for (upstream, counts) in &counts {
                for outcome in Outcome::OF_A_TENANT {
                    let _ = writeln!(
                        out,
                        "{PREFIX}_upstream_user_tokens_total{{upstream=\"{}\",outcome=\"{}\",{}}} \
                         {}",
                        escape(upstream),
                        outcome.label(),
                        tenant_label(tenant),
                        counts[outcome.index()]
                    );
                }
            }
        }
    }

    fn render_upstream_messages_withheld(&self, out: &mut String) {
        header_lines(
            out,
            "proxy_upstream_messages_withheld_total",
            "Requests and notifications an upstream sent on its own, and errors it sent with a \
             null or missing id or in answer to a request that got no decision, that the proxy \
             withheld because the run's budget of recorded messages for that upstream was used up for \
             the minute ([limits] upstream_messages_per_minute). Neither recorded nor relayed.",
            "counter",
        );
        let n = self.upstream_messages_withheld.load(Ordering::Relaxed);
        let _ = writeln!(out, "{PREFIX}_proxy_upstream_messages_withheld_total {n}");
    }

    fn render_list_screen(&self, out: &mut String) {
        header_lines(
            out,
            "proxy_list_entries_hidden_total",
            "tools/list entries the list screen hid ([proxy] list_filter = \"policy\", \
             ADR-0011), by reason: policy (no call could be allowed), not_in_catalog \
             (unknown_tools = \"deny\"), invalid_name. Not audited: nothing was decided.",
            "counter",
        );
        for (i, reason) in LIST_HIDE_REASONS.iter().enumerate() {
            let n = self.list_entries_hidden[i].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{PREFIX}_proxy_list_entries_hidden_total{{reason=\"{reason}\"}} {n}"
            );
        }
    }

    fn render_stream_ends(&self, out: &mut String) {
        header_lines(
            out,
            "proxy_streams_ended_total",
            "GET listen streams the proxy relayed that ended, by cause: the re-check cut them \
             (token_expired, lease_*, recheck_*), the client went away (client_disconnect), \
             the upstream finished or broke them (upstream_eof, upstream_error), or the \
             user's own credential they were opened with ended (upstream_credential_expired). \
             Each stream is counted once.",
            "counter",
        );
        for cause in StreamEndCause::ALL {
            let n = self.streams_ended[cause.index()].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{PREFIX}_proxy_streams_ended_total{{cause=\"{}\"}} {n}",
                cause.as_str()
            );
        }
        header_lines(
            out,
            "audit_records_suppressed_total",
            "Audit records not written because an earlier record of the same delegation \
             chain, tool and reason, less than [proxy] record_window_seconds older (default \
             60), stands for them: stream.end records of GET listen streams, and lease \
             refusals of undecided requests (initialize, the list methods, notifications, GET, \
             DELETE; these series appear once counted). Tool-call decisions, token exchanges \
             and renewals are never bounded.",
            "counter",
        );
        for reason in StreamEndCause::RECORDED {
            let n = self.stream_end_suppressed[reason.index()].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{PREFIX}_audit_records_suppressed_total{{tool=\"{STREAM_END_TOOL}\",reason=\"{}\"}} {n}",
                reason.as_str()
            );
        }
        if let Ok(map) = self.lease_refusal_suppressed.lock() {
            for ((tool, reason), n) in map.iter() {
                let reason = StreamEndCause::RECORDED[*reason].as_str();
                let _ = writeln!(
                    out,
                    "{PREFIX}_audit_records_suppressed_total{{tool=\"{tool}\",reason=\"{reason}\"}} {n}"
                );
            }
        }
    }
}

/// Where `class` is in the arrays of one value per [`attenuo_token::SignatureClass`].
fn class_index(class: attenuo_token::SignatureClass) -> usize {
    match class {
        attenuo_token::SignatureClass::Audit => 0,
        attenuo_token::SignatureClass::Token => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `upstream_user_tokens_total` has a series for each configured upstream and each outcome,
    /// at 0 from the start, and none for any other name.
    #[test]
    fn users_tokens_are_counted_by_configured_upstream_and_outcome() {
        let m = Metrics::new();
        let counts = m.user_tokens(["jira", "wiki"]);
        counts.count("jira", Outcome::Busy);
        counts.count("jira", Outcome::Busy);
        counts.count("wiki", Outcome::Broken);
        counts.count("made-up", Outcome::Fetched);
        let text = m.render();
        let of = |upstream: &str| {
            let start = format!("{PREFIX}_upstream_user_tokens_total{{upstream=\"{upstream}\"");
            text.lines()
                .filter(|l| l.starts_with(&start))
                .map(|l| l.rsplit_once(' ').unwrap().1.parse::<u64>().unwrap())
                .collect::<Vec<_>>()
        };
        let counted = |outcome: Outcome, n| {
            let mut expected = vec![0; Outcome::ALL.len()];
            expected[outcome.index()] = n;
            expected
        };
        assert_eq!(of("jira"), counted(Outcome::Busy, 2));
        assert_eq!(of("wiki"), counted(Outcome::Broken, 1));
        assert!(!text.contains("made-up"));
        check_text_format(&text).unwrap();
    }

    /// The counts of the other tenants stand beside the default's in the same family, each with
    /// its tenant's name and the upstreams of its file. They go on when the upstreams change, and
    /// go with the upstream or the tenant.
    #[test]
    fn users_tokens_of_the_tenants_are_counted_apart() {
        let m = Metrics::new();
        m.user_tokens(["jira"]).count("jira", Outcome::Fetched);
        // Never on the default tenant, whose settings do not change.
        m.user_tokens([]).count("jira", Outcome::SettingsChanged);
        let (acme, beta) = (m.tenant_user_tokens("acme"), m.tenant_user_tokens("beta"));
        acme.of(["jira", "wiki"]);
        beta.of(["jira"]);
        for counts in [&acme, &m.tenant_user_tokens("acme")] {
            counts.count("jira", Outcome::Fetched);
            counts.count("wiki", Outcome::SettingsChanged);
            counts.count("made-up", Outcome::Fetched);
        }
        beta.count("jira", Outcome::Busy);
        let lines = |m: &Metrics| -> Vec<String> {
            let text = m.render();
            check_text_format(&text).unwrap();
            let family = "attenuo_upstream_user_tokens_total";
            assert_eq!(text.matches(&format!("# TYPE {family} ")).count(), 1);
            text.lines()
                .filter_map(|l| l.strip_prefix(&format!("{family}{{")))
                .map(str::to_owned)
                .collect()
        };
        let counted = |lines: &[String]| -> Vec<String> {
            let not_0 = lines.iter().filter(|l| !l.ends_with("} 0"));
            not_0.cloned().collect()
        };
        let all = lines(&m);
        assert_eq!(all.len(), 11 + 3 * 12);
        assert_eq!(
            counted(&all),
            [
                "upstream=\"jira\",outcome=\"fetched\"} 1",
                "upstream=\"jira\",outcome=\"fetched\",tenant=\"acme\"} 2",
                "upstream=\"wiki\",outcome=\"settings_changed\",tenant=\"acme\"} 2",
                "upstream=\"jira\",outcome=\"busy\",tenant=\"beta\"} 1",
            ]
        );
        assert!(!all.concat().contains("made-up"));

        acme.of(["jira", "crm"]);
        m.forget_tenant_user_tokens("beta");
        beta.count("jira", Outcome::Busy);
        let left = lines(&m);
        assert_eq!(left.len(), 11 + 2 * 12);
        assert_eq!(counted(&left), counted(&all)[..2]);
        // Each outcome of the default is one of a tenant, at the same place.
        assert_eq!(Outcome::ALL[..], Outcome::OF_A_TENANT[..Outcome::ALL.len()]);
        for (i, outcome) in Outcome::OF_A_TENANT.into_iter().enumerate() {
            assert_eq!(outcome.index(), i);
        }
    }

    /// Each class of signature has its own last result and its own count of signatures held
    /// back; every kind the signer can answer with is a `result`, and the one it is never
    /// asked for is not.
    #[test]
    fn signer_metrics_are_kept_by_class() {
        use attenuo_token::{SignatureClass as C, SignerErrorKind as K};
        let m = Metrics::new();
        for (i, class) in C::ALL.into_iter().enumerate() {
            assert_eq!(class_index(class), i);
            assert_eq!(m.signer_failing(class), None);
        }
        m.signer_request(C::Audit, None, Duration::from_millis(1));
        m.signer_request(C::Token, Some(K::Throttled), Duration::from_millis(1));
        assert_eq!(m.signer_failing(C::Audit), Some(false));
        assert_eq!(m.signer_failing(C::Token), Some(true));
        m.signer_rate_limited(C::Token);
        let out = m.render();
        for line in [
            "attenuo_signer_requests_total{result=\"ok\"} 1",
            "attenuo_signer_requests_total{result=\"throttled\"} 1",
            "attenuo_signer_requests_total{result=\"bad_signature\"} 0",
            "attenuo_signer_rate_limited_total{class=\"audit\"} 0",
            "attenuo_signer_rate_limited_total{class=\"token\"} 1",
        ] {
            assert!(out.lines().any(|l| l == line), "{line}");
        }
        // A message refused for its size is counted and says nothing of how the signer does.
        for class in C::ALL {
            let before = m.signer_failing(class);
            m.signer_request(class, Some(K::MessageTooLarge), Duration::from_millis(1));
            assert_eq!(m.signer_failing(class), before);
        }
        let line = "attenuo_signer_requests_total{result=\"message_too_large\"} 2";
        assert!(m.render().lines().any(|l| l == line));
    }

    /// L-7: `/readyz` logs the signer's state when it changes, not on every probe.
    #[test]
    fn the_signer_state_shown_is_reported_once_per_change() {
        let m = Metrics::new();
        assert_eq!(m.signer_shown(true), None);
        assert_eq!(m.signer_shown(true), Some(true));
        assert_eq!(m.signer_shown(false), Some(true));
        assert_eq!(m.signer_shown(false), Some(false));
    }

    /// M-2d: an operator action without its audit record is counted by tool; another tool is
    /// not counted.
    #[test]
    fn unaudited_admin_actions_are_counted_by_tool() {
        let m = Metrics::new();
        m.admin_action_unaudited("admin.lease.revoke");
        m.admin_action_unaudited("admin.lease.revoke");
        m.admin_action_unaudited("admin.keys.reload");
        m.admin_action_unaudited("admin.budget.refund");
        m.admin_action_unaudited("admin.policies.reload");
        let text = m.render();
        assert!(
            text.contains("attenuo_admin_actions_unaudited_total{tool=\"admin.lease.revoke\"} 2\n")
        );
        assert!(
            text.contains("attenuo_admin_actions_unaudited_total{tool=\"admin.keys.reload\"} 1\n")
        );
        assert!(text
            .contains("attenuo_admin_actions_unaudited_total{tool=\"admin.budget.refund\"} 1\n"));
        assert!(text
            .contains("attenuo_admin_actions_unaudited_total{tool=\"admin.agents.reload\"} 0\n"));
        assert!(!text.contains("admin.policies.reload"));
        // The console's are written once there is one.
        for tool in UNAUDITED_FOR_A_KEY {
            assert!(!m.render().contains(tool));
            m.admin_action_unaudited(tool);
            let line = format!("attenuo_admin_actions_unaudited_total{{tool=\"{tool}\"}} 1\n");
            assert!(m.render().contains(&line), "{tool}");
        }
    }

    /// Responses the proxy dropped are counted by stream, every stream shown.
    #[test]
    fn dropped_responses_are_counted_by_stream() {
        let m = Metrics::new();
        m.responses_dropped(DroppedResponsesOn::Post, 2);
        m.responses_dropped(DroppedResponsesOn::Listen, 1);
        m.responses_dropped(DroppedResponsesOn::Post, 1);
        let text = m.render();
        for (stream, n) in [("post", 3), ("listen", 1), ("other", 0)] {
            let line =
                format!("attenuo_proxy_responses_dropped_total{{stream=\"{stream}\"}} {n}\n");
            assert!(text.contains(&line), "{line}");
        }
        assert!(text.contains("# TYPE attenuo_proxy_responses_dropped_total counter\n"));
    }

    /// Malformed client messages are counted, the series always shown.
    #[test]
    fn malformed_messages_are_counted() {
        let m = Metrics::new();
        assert!(m
            .render()
            .contains("attenuo_proxy_malformed_messages_total 0\n"));
        m.malformed_messages(3);
        m.malformed_messages(1);
        let text = m.render();
        assert!(text.contains("attenuo_proxy_malformed_messages_total 4\n"));
        assert!(text.contains("# TYPE attenuo_proxy_malformed_messages_total counter\n"));
    }

    /// Refused upstream requests are counted by kind, every kind shown.
    #[test]
    fn refused_upstream_requests_are_counted_by_kind() {
        let m = Metrics::new();
        m.upstream_request_refused(UpstreamRequestKind::Sampling);
        m.upstream_request_refused(UpstreamRequestKind::Sampling);
        let text = m.render();
        for (kind, n) in [("sampling", 2), ("elicitation", 0)] {
            let line =
                format!("attenuo_proxy_upstream_requests_refused_total{{kind=\"{kind}\"}} {n}\n");
            assert!(text.contains(&line), "{line}");
        }
        assert!(text.contains("# TYPE attenuo_proxy_upstream_requests_refused_total counter\n"));
    }

    #[test]
    fn renders_counters_and_histogram() {
        let m = Metrics::new();
        m.decision("allow", "policy_permit");
        m.decision("allow", "policy_permit");
        m.decision("deny", "lease \"x\"");
        m.token_issued(TokenKind::Root);
        m.leases_revoked(3);
        m.audit_append_error();
        m.http_request("/token", 200);
        m.observe_authorize(Duration::from_micros(200));
        m.observe_authorize(Duration::from_millis(30));
        m.observe_authorize(Duration::from_secs(5));
        let text = m.render();
        assert!(text
            .contains("attenuo_decisions_total{decision=\"allow\",reason=\"policy_permit\"} 2\n"));
        assert!(text.contains("reason=\"lease \\\"x\\\"\"} 1\n"));
        assert!(text.contains("attenuo_tokens_issued_total{kind=\"root\"} 1\n"));
        assert!(text.contains("attenuo_tokens_issued_total{kind=\"exchange\"} 0\n"));
        assert!(text.contains("attenuo_leases_revoked_total 3\n"));
        assert!(text.contains("attenuo_lease_sessions_pruned_total 0\n"));
        assert!(text.contains("attenuo_leases_pruned_total 0\n"));
        for kind in RUN_STATE_KINDS {
            assert!(text.contains(&format!(
                "attenuo_run_state_pruned_total{{kind=\"{kind}\"}} 0\n"
            )));
        }
        m.run_state_pruned(1, 2, 3);
        let text = m.render();
        assert!(text.contains("attenuo_run_state_pruned_total{kind=\"counters\"} 1\n"));
        assert!(text.contains("attenuo_run_state_pruned_total{kind=\"charges\"} 2\n"));
        assert!(text.contains("attenuo_run_state_pruned_total{kind=\"approvals\"} 3\n"));
        assert!(text.contains("attenuo_audit_append_errors_total 1\n"));
        assert!(text.contains("attenuo_http_requests_total{route=\"/token\",status=\"200\"} 1\n"));
        assert!(text.contains("authorize_duration_seconds_bucket{le=\"0.0005\"} 1\n"));
        assert!(text.contains("authorize_duration_seconds_bucket{le=\"0.05\"} 2\n"));
        assert!(text.contains("authorize_duration_seconds_bucket{le=\"+Inf\"} 3\n"));
        assert!(text.contains("authorize_duration_seconds_count 3\n"));
        assert!(text.contains("# TYPE attenuo_authorize_duration_seconds histogram\n"));
    }

    #[test]
    fn renders_audit_append_histogram_and_checkpoint_counter() {
        let m = Metrics::new();
        let text = m.render();
        assert!(text.contains("# TYPE attenuo_audit_append_duration_seconds histogram\n"));
        assert!(text.contains("attenuo_audit_append_duration_seconds_count 0\n"));
        assert!(text.contains("# TYPE attenuo_audit_checkpoints_total counter\n"));
        assert!(text.contains("attenuo_audit_checkpoints_total 0\n"));

        m.observe_audit_append(Duration::from_micros(300));
        m.observe_audit_append(Duration::from_millis(7));
        let slow = m.time_audit_append(|| {
            std::thread::sleep(Duration::from_millis(30));
            Ok::<_, attenuo_audit::AuditError>("done")
        });
        assert_eq!(slow.unwrap(), "done");
        m.audit_checkpoint();
        m.audit_checkpoint();
        let text = m.render();
        assert!(text.contains("audit_append_duration_seconds_bucket{le=\"0.0005\"} 1\n"));
        assert!(text.contains("audit_append_duration_seconds_bucket{le=\"0.01\"} 2\n"));
        assert!(text.contains("audit_append_duration_seconds_bucket{le=\"+Inf\"} 3\n"));
        assert!(text.contains("audit_append_duration_seconds_count 3\n"));
        assert!(text.contains("attenuo_audit_checkpoints_total 2\n"));
        // The two histograms are independent.
        assert!(text.contains("attenuo_authorize_duration_seconds_count 0\n"));
    }

    #[test]
    fn renders_limits_approvals_labels_and_run_lock() {
        let m = Metrics::new();
        let text = m.render();
        check_text_format(&text).unwrap();
        // Every fixed label combination is there at zero before anything happens.
        for kind in ["calls", "sum", "calls_per", "distinct"] {
            assert!(text.contains(&format!(
                "attenuo_budget_charges_total{{kind=\"{kind}\"}} 0\n"
            )));
            for at in ["check", "charge"] {
                assert!(text.contains(&format!(
                    "attenuo_budget_exhausted_total{{kind=\"{kind}\",at=\"{at}\"}} 0\n"
                )));
            }
        }
        assert!(text
            .contains("attenuo_approvals_decided_total{outcome=\"declined\",by=\"operator\"} 0\n"));
        assert!(text.contains("attenuo_run_lock_wait_seconds_count 0\n"));
        assert!(text.contains("attenuo_turn_wait_seconds_count 0\n"));
        assert!(text.contains("attenuo_audit_checkpoint_last_timestamp_seconds 0\n"));
        // No WAL source, no WAL series.
        assert!(!text.contains("audit_wal_"));

        m.budget_charged(LimitKind::Calls);
        m.budget_charged(LimitKind::Calls);
        m.budget_charged(LimitKind::Distinct);
        m.budget_exhausted(LimitKind::Sum, ExhaustedAt::Check);
        m.budget_exhausted(LimitKind::CallsPer, ExhaustedAt::Charge);
        m.budget_refunded(RefundSource::Operator);
        m.budget_refunded(RefundSource::AuditError);
        m.budget_refunded(RefundSource::AuditError);
        m.approval_created();
        m.approval_decided(true, "user");
        m.approval_decided(false, "operator");
        m.approval_decided(true, "somebody"); // not a known kind: not counted
        m.approval_consumed("user");
        m.approval_expired();
        m.result_recorded(OutputLabel::Untrusted);
        m.result_recorded(OutputLabel::Trusted);
        m.result_recorded(OutputLabel::Untrusted);
        m.taint_match(false);
        m.observe_run_lock_wait(Duration::from_micros(3));
        m.observe_run_lock_wait(Duration::from_millis(4));
        m.audit_checkpoint();
        m.set_wal_source(|| {
            Some(WalStats {
                rounds_complete: 5,
                rounds_incomplete: 1,
                wal_presyncs: 2,
                last_complete_unix: 1_790_000_000,
                wal_frames: 12,
                ..WalStats::default()
            })
        });
        let text = m.render();
        check_text_format(&text).unwrap();
        for line in [
            "attenuo_budget_charges_total{kind=\"calls\"} 2",
            "attenuo_budget_charges_total{kind=\"distinct\"} 1",
            "attenuo_budget_charges_total{kind=\"sum\"} 0",
            "attenuo_budget_exhausted_total{kind=\"sum\",at=\"check\"} 1",
            "attenuo_budget_exhausted_total{kind=\"calls_per\",at=\"charge\"} 1",
            "attenuo_budget_refunds_total{source=\"operator\"} 1",
            "attenuo_budget_refunds_total{source=\"audit_error\"} 2",
            "attenuo_approvals_created_total 1",
            "attenuo_approvals_decided_total{outcome=\"granted\",by=\"user\"} 1",
            "attenuo_approvals_decided_total{outcome=\"granted\",by=\"operator\"} 0",
            "attenuo_approvals_decided_total{outcome=\"declined\",by=\"operator\"} 1",
            "attenuo_approvals_consumed_total{by=\"user\"} 1",
            "attenuo_approvals_expired_total 1",
            "attenuo_results_recorded_total{label=\"untrusted\"} 2",
            "attenuo_results_recorded_total{label=\"trusted\"} 1",
            "attenuo_taint_matches_total{decision=\"deny\"} 1",
            "attenuo_taint_matches_total{decision=\"allow\"} 0",
            "attenuo_run_lock_wait_seconds_bucket{le=\"0.000003\"} 1",
            "attenuo_run_lock_wait_seconds_bucket{le=\"+Inf\"} 2",
            "attenuo_run_lock_wait_seconds_count 2",
            "attenuo_audit_wal_checkpoints_total{result=\"complete\"} 5",
            "attenuo_audit_wal_checkpoints_total{result=\"incomplete\"} 1",
            "attenuo_audit_wal_checkpoints_total{result=\"error\"} 0",
            "attenuo_audit_wal_presyncs_total{file=\"wal\"} 2",
            "attenuo_audit_wal_presyncs_total{file=\"db\"} 0",
            "attenuo_audit_wal_locked_passes_total 0",
            "attenuo_audit_wal_backstops_total 0",
            "attenuo_audit_wal_frames 12",
            "attenuo_audit_wal_last_complete_timestamp_seconds 1790000000",
        ] {
            assert!(text.contains(&format!("{line}\n")), "{line}\n{text}");
        }
        assert!(!text.contains("attenuo_audit_checkpoint_last_timestamp_seconds 0\n"));
    }

    /// Without tenancy the drift and mismatch series name the five sets they always named;
    /// with it, also the guard, the tenants, the tenants' keys and the platform chain's key,
    /// one sample each (no tenant label), with the counts the node keeps.
    #[test]
    fn the_tenancy_digest_sets_are_written_only_with_tenancy() {
        let m = Metrics::new();
        let counters = Arc::new(crate::cluster::ClusterCounters::default());
        m.watch_cluster(Arc::clone(&counters));
        let samples = |out: &str, name: &str| -> Vec<String> {
            out.lines()
                .filter(|l| l.starts_with(&format!("{PREFIX}_{name}{{")))
                .map(str::to_owned)
                .collect()
        };
        let out = m.render();
        for name in [
            "cluster_digest_drift",
            "cluster_takeover_digest_mismatches_total",
        ] {
            let got = samples(&out, name);
            // `config` refuses no takeover, so no refusal counts it.
            let config = (name == "cluster_digest_drift").then_some("config");
            let want: Vec<String> = crate::cluster_status::SETS
                .into_iter()
                .chain(config)
                .map(|set| format!("{PREFIX}_{name}{{set=\"{set}\"}} 0"))
                .collect();
            assert_eq!(got, want, "{name}");
        }
        counters.digest_drift[7].store(1, Ordering::SeqCst);
        counters.takeover_digest_mismatches[5].store(2, Ordering::SeqCst);
        m.show_tenancy_digest_sets();
        let out = m.render();
        let drift = samples(&out, "cluster_digest_drift");
        assert_eq!(drift.len(), 10, "{drift:?}");
        assert!(drift.contains(&format!(
            "{PREFIX}_cluster_digest_drift{{set=\"tenant_keys\"}} 1"
        )));
        assert!(drift.contains(&format!("{PREFIX}_cluster_digest_drift{{set=\"guard\"}} 0")));
        let mismatches = samples(&out, "cluster_takeover_digest_mismatches_total");
        assert_eq!(mismatches.len(), 9, "{mismatches:?}");
        assert!(mismatches.contains(&format!(
            "{PREFIX}_cluster_takeover_digest_mismatches_total{{set=\"guard\"}} 2"
        )));
        for set in ["tenants", "platform_keys"] {
            assert!(drift.contains(&format!("{PREFIX}_cluster_digest_drift{{set=\"{set}\"}} 0")));
        }
    }

    /// The series of the import pins is written only with tenancy on, and only while the
    /// leader's pins are known: a 0 says that they are this node's.
    #[test]
    fn the_import_pins_series_is_written_only_while_the_leaders_pins_are_known() {
        let m = Metrics::new();
        let counters = Arc::new(crate::cluster::ClusterCounters::default());
        m.watch_cluster(Arc::clone(&counters));
        let name = format!("{PREFIX}_cluster_import_pins_differing");
        let set = |n: u64| counters.import_pins_differing.store(n, Ordering::SeqCst);
        set(3);
        assert!(!m.render().contains(&name), "tenancy is off");
        m.show_tenancy_digest_sets();
        assert!(m.render().contains(&format!("\n{name} 2\n")));
        set(1);
        assert!(m.render().contains(&format!("\n{name} 0\n")));
        set(0);
        assert!(!m.render().contains(&name), "not known");
    }

    /// The `console_roles` set of the drift and mismatch series is written only with console
    /// sign-in on (finding C of the outside audit): one sample each, after the tenancy sets,
    /// with the count the node keeps.
    #[test]
    fn the_console_roles_digest_set_is_written_only_with_sign_in() {
        let m = Metrics::new();
        let counters = Arc::new(crate::cluster::ClusterCounters::default());
        m.watch_cluster(Arc::clone(&counters));
        let set = crate::cluster_status::drift_set("console_roles").unwrap();
        counters.digest_drift[set].store(1, Ordering::SeqCst);
        counters.takeover_digest_mismatches[set].store(3, Ordering::SeqCst);
        let drift = format!("{PREFIX}_cluster_digest_drift{{set=\"console_roles\"}} 1\n");
        let refused = format!(
            "{PREFIX}_cluster_takeover_digest_mismatches_total{{set=\"console_roles\"}} 3\n"
        );
        let out = m.render();
        assert!(!out.contains("set=\"console_roles\""), "{out}");
        m.console_sso_on();
        let out = m.render();
        assert!(out.contains(&drift), "{out}");
        assert!(out.contains(&refused), "{out}");
        assert!(!out.contains("set=\"guard\""), "tenancy is off: {out}");
        m.show_tenancy_digest_sets();
        let out = m.render();
        let sets: Vec<&str> = out
            .lines()
            .filter(|l| l.starts_with(&format!("{PREFIX}_cluster_digest_drift{{")))
            .map(|l| l.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(sets, crate::cluster_status::DRIFT_SETS);
    }

    /// The TLS series are written at zero from the start, with a fixed label set.
    #[test]
    fn renders_tls_series_with_fixed_labels() {
        let m = Metrics::new();
        let text = m.render();
        check_text_format(&text).unwrap();
        for reason in HandshakeFailure::ALL {
            assert!(
                text.contains(&format!(
                    "attenuo_tls_handshake_failures_total{{reason=\"{}\"}} 0\n",
                    reason.label()
                )),
                "{text}"
            );
        }
        assert!(text.contains("attenuo_tls_certificate_not_after_timestamp_seconds 0\n"));
        assert!(text.contains("attenuo_tls_certificate_reloads_total{result=\"ok\"} 0\n"));
        assert!(text.contains("attenuo_tls_certificate_reloads_total{result=\"failed\"} 0\n"));
        for list in ["agents", "peps"] {
            assert!(text.contains(&format!(
                "attenuo_client_certificate_crl_unchecked_total{{list=\"{list}\"}} 0\n"
            )));
        }
        for label in [
            "x25519mlkem768",
            "x25519",
            "secp256r1",
            "secp384r1",
            "other",
        ] {
            let line = format!("attenuo_tls_handshakes_total{{key_exchange=\"{label}\"}} 0\n");
            assert!(text.contains(&line), "{line}: {text}");
        }
        m.tls_handshake_done(Some(rustls::NamedGroup::X25519MLKEM768));
        m.tls_handshake_done(Some(rustls::NamedGroup::X25519MLKEM768));
        m.tls_handshake_done(Some(rustls::NamedGroup::X25519));
        m.tls_handshake_done(None);
        m.client_certificate_crl_unchecked(true);
        m.tls_handshake_failed(HandshakeFailure::Timeout);
        m.tls_handshake_failed(HandshakeFailure::Timeout);
        m.tls_handshake_failed(HandshakeFailure::PeerAlert);
        m.tls_certificate_not_after(1_900_000_000);
        m.tls_reload(true);
        m.tls_reload(false);
        m.tls_reload(false);
        let text = m.render();
        check_text_format(&text).unwrap();
        for line in [
            "attenuo_tls_handshakes_total{key_exchange=\"x25519mlkem768\"} 2",
            "attenuo_tls_handshakes_total{key_exchange=\"x25519\"} 1",
            "attenuo_tls_handshakes_total{key_exchange=\"secp256r1\"} 0",
            "attenuo_tls_handshakes_total{key_exchange=\"other\"} 1",
            "attenuo_tls_handshake_failures_total{reason=\"timeout\"} 2",
            "attenuo_tls_handshake_failures_total{reason=\"peer_alert\"} 1",
            "attenuo_tls_handshake_failures_total{reason=\"protocol\"} 0",
            "attenuo_tls_certificate_not_after_timestamp_seconds 1900000000",
            "attenuo_tls_certificate_reloads_total{result=\"ok\"} 1",
            "attenuo_tls_certificate_reloads_total{result=\"failed\"} 2",
            "attenuo_client_certificate_crl_unchecked_total{list=\"agents\"} 0",
            "attenuo_client_certificate_crl_unchecked_total{list=\"peps\"} 1",
        ] {
            assert!(text.contains(&format!("{line}\n")), "{line}: {text}");
        }
    }

    /// `audit_append_shed_total` and `audit_single_writer_latched` read zero until the store
    /// reports, then its counts and its latch.
    #[test]
    fn renders_audit_append_shedding() {
        let m = Metrics::new();
        let text = m.render();
        check_text_format(&text).unwrap();
        assert!(text.contains("attenuo_audit_append_shed_total{cause=\"queue_full\"} 0\n"));
        assert!(text.contains("attenuo_audit_append_shed_total{cause=\"timeout\"} 0\n"));
        assert!(text.contains("# TYPE attenuo_audit_single_writer_latched gauge\n"));
        assert!(text.contains("attenuo_audit_single_writer_latched 0\n"));
        assert!(text.contains("attenuo_audit_single_writer_marker_unwritten 0\n"));
        m.set_append_source(|| {
            Some(AppendStats {
                queue_full: 3,
                timeouts: 7,
                single_writer_latched: Some(attenuo_audit::SingleWriterLatch {
                    expected: 4,
                    found: 5,
                }),
                single_writer_marker_unwritten: true,
            })
        });
        let text = m.render();
        check_text_format(&text).unwrap();
        assert!(text.contains("attenuo_audit_append_shed_total{cause=\"queue_full\"} 3\n"));
        assert!(text.contains("attenuo_audit_append_shed_total{cause=\"timeout\"} 7\n"));
        assert!(text.contains("attenuo_audit_single_writer_latched 1\n"));
        assert!(text.contains("attenuo_audit_single_writer_marker_unwritten 1\n"));
    }

    /// `audit_unsigned_tail`, `audit_checkpoint_signer_failing`,
    /// `audit_checkpoint_signer_latched` and `audit_checkpoint_refused_rows_total` read zero
    /// until the store reports, then its state.
    #[test]
    fn renders_the_checkpoint_signer_state() {
        let m = Metrics::new();
        let text = m.render();
        check_text_format(&text).unwrap();
        assert!(text.contains("attenuo_audit_unsigned_tail 0\n"));
        assert!(text.contains("attenuo_audit_checkpoint_signer_failing 0\n"));
        assert!(text.contains("attenuo_audit_checkpoint_signer_latched 0\n"));
        assert!(text.contains("attenuo_audit_checkpoint_refused_rows_total 0\n"));
        m.set_signer_source(|| {
            Some(SignerStats {
                unsigned_tail: 1063,
                failing: true,
                failed_passes: 4,
                refused_rows: 2,
                latched_at: Some(1000),
                hook_panics: 0,
            })
        });
        let text = m.render();
        check_text_format(&text).unwrap();
        assert!(text.contains("# TYPE attenuo_audit_unsigned_tail gauge\n"));
        assert!(text.contains("attenuo_audit_unsigned_tail 1063\n"));
        assert!(text.contains("attenuo_audit_checkpoint_signer_failing 1\n"));
        assert!(text.contains("# TYPE attenuo_audit_checkpoint_signer_latched gauge\n"));
        assert!(text.contains("attenuo_audit_checkpoint_signer_latched 1\n"));
        assert!(text.contains("# TYPE attenuo_audit_checkpoint_refused_rows_total counter\n"));
        assert!(text.contains("attenuo_audit_checkpoint_refused_rows_total 2\n"));
    }

    #[test]
    fn text_format_check_rejects_malformed_output() {
        let ok = "# HELP attenuo_x_total X.\n# TYPE attenuo_x_total counter\nattenuo_x_total{a=\"q\\\"\"} 1\n";
        check_text_format(ok).unwrap();
        for bad in [
            "attenuo_x_total 1\n",                                  // no TYPE
            "# TYPE attenuo_x counter\nattenuo_x{a=\"1\"} one\n",   // value
            "# TYPE attenuo_x counter\nattenuo_x{a=1} 1\n",         // unquoted
            "# TYPE attenuo_x counter\nattenuo_x 1\nattenuo_x 2\n", // repeated
            "# TYPE attenuo_x counter\n# TYPE attenuo_x counter\n", // two TYPEs
            "# TYPE attenuo_h histogram\nattenuo_h 1\n",            // bare histogram
            "# TYPE attenuo_h histogram\nattenuo_h_bucket 1\n",     // no le
            "# TYPE attenuo_x counter\nattenuo_x{a=\"\\t\"} 1\n",   // bad escape
            "# TYPE attenuo_x counter\nattenuo_x 1",                // no newline
        ] {
            assert!(check_text_format(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn renders_stage_histograms_with_labels() {
        let m = Metrics::new();
        m.observe_stage(Stage::Policy, Duration::from_micros(12));
        m.observe_stage(Stage::Policy, Duration::from_micros(40));
        m.observe_stage(Stage::Upstream, Duration::from_millis(2));
        let text = m.render();
        assert!(text.contains("# TYPE attenuo_proxy_stage_seconds histogram\n"));
        assert!(text
            .contains("attenuo_proxy_stage_seconds_bucket{stage=\"policy\",le=\"0.00002\"} 1\n"));
        assert!(
            text.contains("attenuo_proxy_stage_seconds_bucket{stage=\"policy\",le=\"+Inf\"} 2\n")
        );
        assert!(text.contains("attenuo_proxy_stage_seconds_count{stage=\"policy\"} 2\n"));
        assert!(text.contains("attenuo_proxy_stage_seconds_sum{stage=\"policy\"} 0.000052\n"));
        assert!(text.contains("attenuo_proxy_stage_seconds_count{stage=\"upstream\"} 1\n"));
        // Every stage is rendered, observed or not, and only one TYPE line is written.
        for s in Stage::ALL {
            let line = format!(
                "attenuo_proxy_stage_seconds_count{{stage=\"{}\"}} ",
                s.as_str()
            );
            assert!(text.contains(&line), "{line}");
        }
        assert_eq!(
            text.matches("# TYPE attenuo_proxy_stage_seconds").count(),
            1
        );
        // The older histograms keep their label-free form.
        assert!(text.contains("attenuo_authorize_duration_seconds_bucket{le=\"+Inf\"} 0\n"));
        assert!(text.contains("attenuo_authorize_duration_seconds_sum 0\n"));
    }

    #[test]
    fn stream_ends_and_suppressed_records_have_fixed_labels() {
        let m = Metrics::new();
        m.stream_ended(StreamEndCause::TokenExpired);
        m.stream_ended(StreamEndCause::ClientDisconnect);
        m.stream_ended(StreamEndCause::ClientDisconnect);
        m.record_suppressed(STREAM_END_TOOL, StreamEndCause::TokenExpired);
        // Not a bounded record: ignored, no new label.
        m.record_suppressed("tools/call", StreamEndCause::TokenExpired);
        m.record_suppressed("lease.renew", StreamEndCause::LeaseRevoked);
        m.record_suppressed(STREAM_END_TOOL, StreamEndCause::UpstreamEof);
        m.record_suppressed("initialize", StreamEndCause::ClientDisconnect);
        let text = m.render();
        assert!(text.contains("# TYPE attenuo_proxy_streams_ended_total counter\n"));
        assert!(text.contains("attenuo_proxy_streams_ended_total{cause=\"token_expired\"} 1\n"));
        assert!(text.contains("attenuo_proxy_streams_ended_total{cause=\"client_disconnect\"} 2\n"));
        for c in StreamEndCause::ALL {
            let line = format!(
                "attenuo_proxy_streams_ended_total{{cause=\"{}\"}} ",
                c.as_str()
            );
            assert_eq!(text.matches(&line).count(), 1, "{line}");
        }
        assert!(text.contains(
            "attenuo_audit_records_suppressed_total{tool=\"stream.end\",reason=\"token_expired\"} 1\n"
        ));
        assert_eq!(
            text.matches("attenuo_audit_records_suppressed_total{")
                .count(),
            StreamEndCause::RECORDED.len()
        );
        assert!(!text.contains("tools/call"));
        assert!(!text.contains("lease.renew"));
        assert!(!text.contains("reason=\"upstream_eof\""));
        assert!(!text.contains("reason=\"client_disconnect\""));
    }

    #[test]
    fn suppressed_lease_refusals_appear_once_counted() {
        let m = Metrics::new();
        let text = m.render();
        assert!(!text.contains("tool=\"initialize\""));
        m.record_suppressed("initialize", StreamEndCause::LeaseRevoked);
        m.record_suppressed("initialize", StreamEndCause::LeaseRevoked);
        m.record_suppressed("http.GET", StreamEndCause::LeaseExpired);
        m.record_suppressed("http.GET", StreamEndCause::LeaseOther);
        // Request text never becomes a label.
        m.record_suppressed("vendor/x", StreamEndCause::LeaseRevoked);
        let text = m.render();
        assert!(text.contains(
            "attenuo_audit_records_suppressed_total{tool=\"initialize\",reason=\"lease_revoked\"} 2\n"
        ));
        assert!(text.contains(
            "attenuo_audit_records_suppressed_total{tool=\"http.GET\",reason=\"lease_expired\"} 1\n"
        ));
        assert!(text.contains(
            "attenuo_audit_records_suppressed_total{tool=\"http.GET\",reason=\"lease_other\"} 1\n"
        ));
        assert!(!text.contains("vendor/x"));
        assert_eq!(
            text.matches("attenuo_audit_records_suppressed_total{")
                .count(),
            StreamEndCause::RECORDED.len() + 3
        );
        assert_eq!(
            text.matches("# TYPE attenuo_audit_records_suppressed_total counter\n")
                .count(),
            1
        );
    }

    /// A-12: a failed append marks the audit log failing until the next success, or until
    /// the hold has passed.
    #[test]
    fn a_failed_append_marks_the_audit_log_failing_until_the_next_success() {
        let m = Metrics::new();
        let hold = Duration::from_secs(30);
        assert!(!m.audit_append_failing(hold));
        assert!(m
            .time_audit_append(|| Err::<(), _>(attenuo_audit::AuditError::Storage(
                "disk full".into()
            )))
            .is_err());
        assert!(m.audit_append_failing(hold));
        assert!(!m.audit_append_failing(Duration::ZERO), "past the hold");
        assert_eq!(m.time_audit_append(|| Ok(1)).unwrap(), 1);
        assert!(!m.audit_append_failing(hold));
        m.audit_append_result(false);
        assert!(m.audit_append_failing(hold));
        // A failure whose record may be in the log is counted as such; others are not.
        assert!(m
            .render()
            .contains("attenuo_audit_append_outcome_unknown_total 0\n"));
        assert!(m
            .time_audit_append(|| Err::<(), _>(attenuo_audit::AuditError::OutcomeUnknown {
                found: true
            }))
            .is_err());
        assert!(m
            .render()
            .contains("attenuo_audit_append_outcome_unknown_total 1\n"));
    }

    /// A record the store refused for its content (U+0000 on Postgres) does not mark the
    /// audit log failing, nor clear a failure before it (finding E2).
    #[test]
    fn an_unstorable_record_does_not_mark_the_audit_log_failing() {
        let m = Metrics::new();
        let hold = Duration::from_secs(30);
        let unstorable = || Err::<(), _>(attenuo_audit::AuditError::Unstorable("U+0000".into()));
        assert!(m.time_audit_append(unstorable).is_err());
        assert!(!m.audit_append_failing(hold));
        m.note_audit_append(&unstorable());
        assert!(!m.audit_append_failing(hold));
        m.audit_append_result(false);
        m.note_audit_append(&unstorable());
        assert!(m.audit_append_failing(hold), "an earlier failure stays");
    }
}

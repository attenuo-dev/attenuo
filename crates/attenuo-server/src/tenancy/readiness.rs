//! A tenant's readiness (ADR-0039; the tenancy design, D14): `GET /t/{tenant}/admin/readyz`
//! (role `viewer`, the tenant's own operators and a platform admin with a grant), and the
//! `ready` member of each tenant in `GET /admin/tenants` (the platform's admins).
//!
//! **Why an admin read.** `/readyz` needs no credential and stays the platform's and the
//! default tenant's: a public probe per tenant would let one tenant watch another's receivers
//! fail. So a tenant's readiness is behind its admin gate, and the answer names no other
//! tenant. One tenant that is not ready never makes the node unready: `/readyz` does not read
//! any of this. The platform chain is no tenant's: with tenancy on, `/readyz` shows it as
//! `checks.platform_chain` ([`platform_chain`]).
//!
//! **The checks.** Each is `ok`, `degraded`, `held`, `nokey` or `off` (and `chain` may be
//! `not_read`):
//!
//! - `keys`: the tenant's keys are in force (`ok`); its chain could not be judged under its
//!   keys against the rollback reference, so they were taken (`held`); or it has none: its key
//!   could not be read, or was refused (`nokey`).
//! - `chain`: its audit chain, with keys, answers a read of its head within
//!   [`HEAD_READ_TIMEOUT`] of the read's start (`ok`) or not (`degraded`: the read failed,
//!   or did not answer in time; a request during a read shares it); `not_read` in
//!   `GET /admin/tenants` when the list reached [`LIST_READS_DEADLINE`] before the head was
//!   read; without keys, as `keys` says. Both routes are served on the leader only, so the
//!   head is always read. A read past its bound keeps its place until the store call ends:
//!   on Postgres every call has a deadline (`io_timeout`), so it ends; on SQLite a call that
//!   never returns keeps the tenant `degraded` until it does.
//! - `approval_notifier`, `lease_notifier`: `off` when its file names none; `held` when it
//!   could not start (its notices are stored and sent once it starts); `degraded` on the rule
//!   `/readyz` applies to the platform's notifiers; else `ok`.
//! - `export`: `off` without `[[audit.export]]`; `degraded` when any of its sinks is; else
//!   `ok`.
//! - `checkpoint_lane`: `off` without `[audit.sink]`; without keys, as `keys` says (no lane
//!   ships a chain with no keys); `degraded` when the tenant's lane of the sink lags, fails or
//!   is full; else `ok`.
//!
//! `status` is `not_ready` (and the route answers `503`) when `keys` or `chain` is not `ok`:
//! the tenant cannot sign or record. Otherwise it is `degraded` when any other check is
//! `degraded` or `held`, else `ready`, and the route answers `200`: a receiver's outage is no
//! reason to stop deciding.
//!
//! The tenant route is served only for a tenant with routes (enabled, with keys), so there
//! `keys` is `ok`; a tenant held or with no keys answers `404 tenant_unknown`, as every route
//! of a tenant without routes does. The platform's admins see such a tenant's checks in
//! `GET /admin/tenants`.

use std::sync::Arc;
use std::time::Duration;

use attenuo_audit::AuditSink as _;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde_json::{json, Value};

use crate::state::AppState;
use crate::tenancy::keys::KeyLoadError;
use crate::tenancy::platform::ChainTrouble;
use crate::tenant::TenantCtx;

/// What one check of a tenant's readiness found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Check {
    Ok,
    Degraded,
    Held,
    NoKey,
    Off,
    /// The chain's head was not read: `GET /admin/tenants` reached its deadline first.
    NotRead,
}

impl Check {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Held => "held",
            Self::NoKey => "nokey",
            Self::Off => "off",
            Self::NotRead => "not_read",
        }
    }

    /// The check of a part whose status says it is `degraded`, `held` or not.
    fn of_part(held: bool, degraded: bool) -> Self {
        if held {
            Self::Held
        } else if degraded {
            Self::Degraded
        } else {
            Self::Ok
        }
    }
}

/// A tenant's readiness: one [`Check`] per part (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Readiness {
    keys: Check,
    chain: Check,
    approval_notifier: Check,
    lease_notifier: Check,
    export: Check,
    checkpoint_lane: Check,
}

impl Readiness {
    /// Whether the tenant can sign and record: its keys and its chain are `ok`.
    pub(crate) fn ready(&self) -> bool {
        self.keys == Check::Ok && self.chain == Check::Ok
    }

    /// `ready`, `degraded` or `not_ready`.
    fn status(&self) -> &'static str {
        if !self.ready() {
            "not_ready"
        } else if [
            self.approval_notifier,
            self.lease_notifier,
            self.export,
            self.checkpoint_lane,
        ]
        .iter()
        .any(|c| matches!(c, Check::Degraded | Check::Held))
        {
            "degraded"
        } else {
            "ready"
        }
    }

    /// `{"status", "checks": {...}}`, naming no tenant.
    pub(crate) fn json(&self) -> Value {
        json!({
            "status": self.status(),
            "checks": {
                "keys": self.keys.as_str(),
                "chain": self.chain.as_str(),
                "approval_notifier": self.approval_notifier.as_str(),
                "lease_notifier": self.lease_notifier.as_str(),
                "export": self.export.as_str(),
                "checkpoint_lane": self.checkpoint_lane.as_str(),
            },
        })
    }
}

/// How long one read of a tenant's chain head may take before the chain counts as not
/// answering (`degraded`, so the tenant is `not_ready`).
pub(crate) const HEAD_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// How many tenants' chain heads `GET /admin/tenants` reads at once.
pub(crate) const HEAD_READS_AT_ONCE: usize = 4;

/// How long `GET /admin/tenants` waits for the chain heads of all the tenants it lists; a
/// tenant whose head was not read by then is shown as [`HeadRead::NotRead`].
pub(crate) const LIST_READS_DEADLINE: Duration = Duration::from_secs(5);

/// What a read of a tenant's chain head found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeadRead {
    /// The read answered.
    Answered,
    /// The read failed.
    Failed,
    /// The read did not answer within [`HEAD_READ_TIMEOUT`] of its start; it goes on, and is
    /// not started again until it ends.
    TimedOut,
    /// A read of this tenant's head started more than [`HEAD_READ_TIMEOUT`] ago and has not
    /// ended, so none was started and none was waited for.
    Busy,
    /// `GET /admin/tenants` reached [`LIST_READS_DEADLINE`] before this tenant's head was read.
    NotRead,
}

/// A read of one tenant's chain head that has not ended ([`crate::tenancy::Tenancy::head_reads`]):
/// when it started, and where its result is published to every caller that waits for it.
#[derive(Debug, Clone)]
pub(crate) struct InFlightRead {
    started: std::time::Instant,
    done: tokio::sync::watch::Receiver<Option<Result<(), String>>>,
}

/// The platform's log of a tenant's chain head that cannot be read: one line per tenant a
/// minute, so a viewer who asks again and again during an outage cannot write log lines at
/// its request rate.
static HEAD_READ_LOG: attenuo_core::log_limit::LogLimit =
    attenuo_core::log_limit::LogLimit::new(Duration::from_secs(60));

/// The tenant's entry in [`crate::tenancy::Tenancy::head_reads`] while a read of its head
/// runs; taken out when the read ends, also after every caller stopped waiting.
struct ReadInFlight {
    state: Arc<AppState>,
    name: String,
}

impl Drop for ReadInFlight {
    fn drop(&mut self) {
        if let Some(t) = self.state.tenancy() {
            t.head_reads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&self.name);
        }
    }
}

/// Read the head of the tenant `name`'s chain through `audit`, on a blocking thread, bounded
/// by [`HEAD_READ_TIMEOUT`] from the read's start. At most one read per tenant runs at a time:
/// a caller that comes while one runs waits for that read and shares its result, within the
/// same bound; once a read is past its bound and still has not ended, a caller gets
/// [`HeadRead::Busy`] at once. So a healthy chain answers every overlapping caller, and a
/// chain that stalls holds one blocking thread, not one per request.
pub(crate) async fn read_head(
    state: &Arc<AppState>,
    name: &str,
    audit: Arc<attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>>,
) -> HeadRead {
    let Some(tenancy) = state.tenancy() else {
        return HeadRead::Failed;
    };
    #[cfg(test)]
    let timeout = tenancy
        .head_read_timeout
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .unwrap_or(HEAD_READ_TIMEOUT);
    #[cfg(not(test))]
    let timeout = HEAD_READ_TIMEOUT;
    let now = std::time::Instant::now();
    let (read, start) = {
        let mut reads = tenancy
            .head_reads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match reads.get(name) {
            Some(r) if now.duration_since(r.started) >= timeout => return HeadRead::Busy,
            Some(r) => (r.clone(), None),
            None => {
                let (tx, rx) = tokio::sync::watch::channel(None);
                let read = InFlightRead {
                    started: now,
                    done: rx,
                };
                reads.insert(name.to_owned(), read.clone());
                (read, Some(tx))
            }
        }
    };
    // Started once the lock is released: the read's guard takes the lock again when it is
    // dropped, which may happen at once (a runtime that shuts down drops the task unrun).
    if let Some(tx) = start {
        start_read(state, name, audit, tx);
    }
    let deadline =
        tokio::time::Instant::from_std(crate::sink::instant_after(read.started, timeout));
    let mut done = read.done;
    let found = tokio::time::timeout_at(deadline, done.wait_for(Option::is_some)).await;
    let (outcome, error) = match found {
        Ok(Ok(r)) => match r.clone() {
            Some(Ok(())) => return HeadRead::Answered,
            Some(Err(e)) => (HeadRead::Failed, e),
            None => (
                HeadRead::Failed,
                "the read ended without a result".to_owned(),
            ),
        },
        Ok(Err(_)) => (
            HeadRead::Failed,
            "the read ended without a result".to_owned(),
        ),
        Err(_) => (HeadRead::TimedOut, "no answer in time".to_owned()),
    };
    if let Some(left_out) = HEAD_READ_LOG.allow(name) {
        tracing::warn!(
            tenant = %name,
            error = %error,
            left_out,
            "readiness: the head of the tenant's audit chain (`platform`: the platform chain) \
             cannot be read"
        );
    }
    outcome
}

/// Start the read of `name`'s head on a blocking thread; it leaves
/// [`crate::tenancy::Tenancy::head_reads`] and then publishes its result on `tx`, whether
/// anyone still waits or not. In that order, so that a probe made after an answer never joins
/// the read that gave it.
fn start_read(
    state: &Arc<AppState>,
    name: &str,
    audit: Arc<attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>>,
    tx: tokio::sync::watch::Sender<Option<Result<(), String>>>,
) {
    let in_flight = ReadInFlight {
        state: Arc::clone(state),
        name: name.to_owned(),
    };
    #[cfg(test)]
    let hook = state.tenancy().and_then(|t| {
        t.before_head_read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    });
    #[cfg(test)]
    let hooked = name.to_owned();
    let state = Arc::clone(state);
    // Under the scope of the request that started the read (crate::cluster::Scope), which the
    // store checks, and with its place (crate::place): the task outlives that request's wait.
    let scope = crate::cluster::Scope::current();
    tokio::spawn(crate::place::along(crate::cluster::scoped(
        scope,
        async move {
            state
                .blocking(move |_| {
                    // Held until the read ends, also when every caller stopped waiting.
                    let held = in_flight;
                    let read = || {
                        #[cfg(test)]
                        if let Some(hook) = hook {
                            hook(&hooked)?;
                        }
                        audit.head().map(|_| ()).map_err(|e| e.to_string())
                    };
                    let found = read();
                    drop(held);
                    let _ = tx.send(Some(found));
                })
                .await;
        },
    )));
}

/// What `/readyz` says of the platform chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlatformCheck {
    /// The node holds the chain's key; a leader also read its head within
    /// [`HEAD_READ_TIMEOUT`].
    Ok,
    /// A node that does not lead started while the store was pending and has read no platform
    /// key yet, or a leader's takeover is not done: nothing failed.
    Pending,
    /// The leader's read of the chain's head failed, or did not answer in time.
    Error,
    /// The node could not take the chain at its last try.
    Trouble(ChainTrouble),
}

impl PlatformCheck {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Pending => "pending",
            Self::Error => "error",
            Self::Trouble(t) => t.as_str(),
        }
    }

    /// Whether the node is ready for all this check says. `pending` is: a standby waits like
    /// that until the first leader has written the enable records, so a rolling restart must
    /// not stop on it.
    pub(crate) fn ready(self) -> bool {
        matches!(self, Self::Ok | Self::Pending)
    }
}

/// `/readyz`'s `checks.platform_chain`; `None` without tenancy, where the check is absent. A
/// node that `leads` also reads the chain's head, bounded as a tenant's is ([`read_head`]); a
/// standby reads nothing of the store.
pub(crate) async fn platform_chain(state: &Arc<AppState>, leads: bool) -> Option<PlatformCheck> {
    if !state.platform_records_required() {
        return None;
    }
    let chain = state.platform_chain();
    if let Some(trouble) = chain.trouble() {
        return Some(PlatformCheck::Trouble(trouble));
    }
    if !chain.holds_key() {
        return Some(PlatformCheck::Pending);
    }
    if !leads {
        return Some(PlatformCheck::Ok);
    }
    let Some(audit) = crate::routes::platform_chain::to_read(state) else {
        return Some(PlatformCheck::Pending);
    };
    let head = read_head(state, attenuo_core::tenant::PLATFORM, audit).await;
    Some(match head {
        HeadRead::Answered => PlatformCheck::Ok,
        _ => PlatformCheck::Error,
    })
}

/// The readiness of the tenant `name` (not the default) from what the server holds in memory,
/// with `head` what a read of its chain's head found ([`read_head`]).
pub(crate) fn of(state: &AppState, name: &str, head: HeadRead) -> Readiness {
    let tenants = state.tenants();
    let keys = match tenants.tenant_keys(name) {
        Some(k) => match k.keys() {
            Ok(_) => Check::Ok,
            Err(KeyLoadError::Unjudged(_) | KeyLoadError::Chain(..)) => Check::Held,
            // An imported tenant waiting for its import records, or whose records do not
            // agree with its marker, is held; one whose keys hold a source's key has none.
            Err(KeyLoadError::Import(code, _))
                if *code != attenuo_audit::tenant_import::TENANT_KEY_IMPORTED =>
            {
                Check::Held
            }
            Err(_) => Check::NoKey,
        },
        None => Check::NoKey,
    };
    let chain = match (keys, head) {
        (Check::Ok, HeadRead::Answered) => Check::Ok,
        (Check::Ok, HeadRead::NotRead) => Check::NotRead,
        (Check::Ok, _) => Check::Degraded,
        (other, _) => other,
    };
    let workers = tenants.workers_of(name);
    let approval_notifier = workers
        .as_deref()
        .and_then(crate::tenancy::workers::TenantWorkers::approval_notifier)
        .map_or(Check::Off, |n| {
            Check::of_part(n.is_held(), n.status().degraded)
        });
    let lease_notifier = workers
        .as_deref()
        .and_then(crate::tenancy::workers::TenantWorkers::lease_notifier)
        .map_or(Check::Off, |n| {
            Check::of_part(n.is_held(), n.status().degraded)
        });
    let export = workers
        .as_deref()
        .and_then(crate::tenancy::workers::TenantWorkers::audit_export)
        .map_or(Check::Off, |e| {
            Check::of_part(false, e.status().iter().any(|s| s.degraded))
        });
    let checkpoint_lane = match (&state.checkpoint_sink, keys) {
        (None, _) => Check::Off,
        (Some(_), Check::Held | Check::NoKey) => keys,
        (Some(sink), _) => Check::of_part(false, sink.degraded_lanes().iter().any(|t| t == name)),
    };
    Readiness {
        keys,
        chain,
        approval_notifier,
        lease_notifier,
        export,
        checkpoint_lane,
    }
}

/// `GET /t/{tenant}/admin/readyz` (role `viewer`): the readiness of the tenant of the path,
/// `200` when it can sign and record, `503` when it cannot (see the module docs). Mounted only
/// under a tenant's prefix, where the dispatch has resolved the tenant from the path and the
/// admin gate has checked that the credential reaches it. Its place is one of the tenant's
/// admin share of in-flight requests (`crate::limits`), as every route under
/// `/t/{tenant}/admin/` but the two revokes takes.
pub(crate) async fn tenant_readyz(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
) -> (StatusCode, Json<Value>) {
    let head = read_head(&state, tenant.name(), Arc::clone(&tenant.stores.audit)).await;
    answer(&of(&state, tenant.name(), head))
}

/// The route's answer for `readiness`: `200` when the tenant can sign and record, else `503`,
/// with its JSON either way.
pub(crate) fn answer(readiness: &Readiness) -> (StatusCode, Json<Value>) {
    let code = if readiness.ready() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(readiness.json()))
}

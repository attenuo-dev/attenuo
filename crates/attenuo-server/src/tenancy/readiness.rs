//! A tenant's readiness (ADR-0039; the tenancy design, D14): `GET /t/{tenant}/admin/readyz`
//! (role `viewer`, the tenant's own operators and a platform admin with a grant), and the
//! `ready` member of each tenant in `GET /admin/tenants` (the platform's admins).
//!
//! **Why an admin read.** `/readyz` needs no credential and stays the platform's and the
//! default tenant's: a public probe per tenant would let one tenant watch another's receivers
//! fail. So a tenant's readiness is behind its admin gate, and the answer names no other
//! tenant. One tenant that is not ready never makes the node unready: `/readyz` does not read
//! any of this.
//!
//! **The checks.** Each is `ok`, `degraded`, `held`, `nokey` or `off`:
//!
//! - `keys`: the tenant's keys are in force (`ok`); its chain could not be judged under its
//!   keys against the rollback reference, so they were taken (`held`); or it has none: its key
//!   could not be read, or was refused (`nokey`).
//! - `chain`: its audit chain, with keys, answers a read of its head within
//!   [`HEAD_READ_TIMEOUT`] (`ok`) or not (`degraded`: the read failed, did not answer in
//!   time, or an earlier read has not ended); without keys, as `keys` says. Both routes are
//!   served on the leader only, so the head is always read.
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
use crate::tenant::TenantCtx;

/// What one check of a tenant's readiness found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Check {
    Ok,
    Degraded,
    Held,
    NoKey,
    Off,
}

impl Check {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Held => "held",
            Self::NoKey => "nokey",
            Self::Off => "off",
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

/// What a read of a tenant's chain head found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeadRead {
    /// The read answered.
    Answered,
    /// The read failed.
    Failed,
    /// The read did not answer within [`HEAD_READ_TIMEOUT`]; it goes on, and is not started
    /// again until it ends.
    TimedOut,
    /// An earlier read of this tenant's head has not ended yet, so none was started.
    Busy,
}

/// The platform's log of a tenant's chain head that cannot be read: one line per tenant a
/// minute, so a viewer who asks again and again during an outage cannot write log lines at
/// its request rate.
static HEAD_READ_LOG: crate::tenancy::log_limit::LogLimit =
    crate::tenancy::log_limit::LogLimit::new(Duration::from_secs(60));

/// The tenant's name in [`crate::tenancy::Tenancy::head_reads`] while a read of its head
/// runs; taken out when the read ends, also after the caller stopped waiting.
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

/// Read the head of the tenant `name`'s chain through `audit`, on a blocking thread, for at
/// most [`HEAD_READ_TIMEOUT`]. At most one read per tenant runs at a time: while one has not
/// ended (one that timed out included), the answer is [`HeadRead::Busy`] at once, so a chain
/// that stalls holds one blocking thread, not one per request.
pub(crate) async fn read_head(
    state: &Arc<AppState>,
    name: &str,
    audit: Arc<attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>>,
) -> HeadRead {
    let Some(tenancy) = state.tenancy() else {
        return HeadRead::Failed;
    };
    if !tenancy
        .head_reads
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(name.to_owned())
    {
        return HeadRead::Busy;
    }
    let in_flight = ReadInFlight {
        state: Arc::clone(state),
        name: name.to_owned(),
    };
    #[cfg(test)]
    let hook = tenancy
        .before_head_read
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    #[cfg(test)]
    let timeout = tenancy
        .head_read_timeout
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .unwrap_or(HEAD_READ_TIMEOUT);
    #[cfg(not(test))]
    let timeout = HEAD_READ_TIMEOUT;
    #[cfg(test)]
    let hooked = name.to_owned();
    let read = state.blocking(move |_| {
        // Held until the read ends, also when the caller stopped waiting.
        let _held = in_flight;
        #[cfg(test)]
        if let Some(hook) = hook {
            hook(&hooked)?;
        }
        audit.head().map(|_| ()).map_err(|e| e.to_string())
    });
    let (outcome, error) = match tokio::time::timeout(timeout, read).await {
        Ok(Ok(())) => return HeadRead::Answered,
        Ok(Err(e)) => (HeadRead::Failed, e),
        Err(_) => (HeadRead::TimedOut, "no answer in time".to_owned()),
    };
    if let Some(left_out) = HEAD_READ_LOG.allow(name) {
        tracing::warn!(
            tenant = %name,
            error = %error,
            left_out,
            "a tenant's readiness: its audit chain's head cannot be read"
        );
    }
    outcome
}

/// The readiness of the tenant `name` (not the default) from what the server holds in memory,
/// with `head` what a read of its chain's head found ([`read_head`]).
pub(crate) fn of(state: &AppState, name: &str, head: HeadRead) -> Readiness {
    let tenants = state.tenants();
    let keys = match tenants.tenant_keys(name) {
        Some(k) => match k.keys() {
            Ok(_) => Check::Ok,
            Err(KeyLoadError::Unjudged(_)) => Check::Held,
            Err(_) => Check::NoKey,
        },
        None => Check::NoKey,
    };
    let chain = match (keys, head) {
        (Check::Ok, HeadRead::Answered) => Check::Ok,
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
/// `/t/{tenant}/admin/` takes.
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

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
//! - `chain`: its audit chain, with keys, answers a read of its head (`ok`) or not
//!   (`degraded`); without keys, as `keys` says. On a node that does not serve (a standby) the
//!   head is not read.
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

/// The readiness of the tenant `name` (not the default) from what the server holds in memory,
/// with `head_read` whether a read of its chain's head answered (`None` when it was not
/// read).
pub(crate) fn of(state: &AppState, name: &str, head_read: Option<bool>) -> Readiness {
    let tenants = state.tenants();
    let keys = match tenants.tenant_keys(name) {
        Some(k) => match k.keys() {
            Ok(_) => Check::Ok,
            Err(KeyLoadError::Unjudged(_)) => Check::Held,
            Err(_) => Check::NoKey,
        },
        None => Check::NoKey,
    };
    let chain = match (keys, head_read) {
        (Check::Ok, Some(false)) => Check::Degraded,
        (Check::Ok, _) => Check::Ok,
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

/// Whether this node reads its stores now: not a node with a leader lease that does not
/// serve (a standby, whose reads are fenced).
pub(crate) fn reads_stores(state: &AppState) -> bool {
    !(state.leadership.has_lease() && !state.leadership.is_serving())
}

/// `GET /t/{tenant}/admin/readyz` (role `viewer`): the readiness of the tenant of the path,
/// `200` when it can sign and record, `503` when it cannot (see the module docs). Mounted only
/// under a tenant's prefix, where the dispatch has resolved the tenant from the path and the
/// admin gate has checked that the credential reaches it.
pub(crate) async fn tenant_readyz(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
) -> (StatusCode, Json<Value>) {
    let head_read = if reads_stores(&state) {
        let read = tenant
            .blocking(&state, |_, t| t.stores.audit.head().map(|_| ()))
            .await;
        if let Err(e) = &read {
            tracing::warn!(
                tenant = %tenant.name(),
                error = %e,
                "a tenant's readiness: its audit chain's head cannot be read"
            );
        }
        Some(read.is_ok())
    } else {
        None
    };
    answer(&of(&state, tenant.name(), head_read))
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

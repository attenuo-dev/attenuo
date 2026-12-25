//! Operational endpoints: `/readyz` and `/leaderz`.

use std::sync::Arc;

use attenuo_audit::{AuditSink, LeaseTree};
use attenuo_core::LeaseId;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde_json::{json, Value};

use crate::state::AppState;
use crate::tenant::TenantCtx;

/// How long a failed audit append keeps `/readyz` failing when no append succeeds after it
/// (see [`readyz`]).
pub const AUDIT_APPEND_FAILURE_HOLD: std::time::Duration = std::time::Duration::from_secs(30);

/// `GET /readyz`: can the server do its job right now?
///
/// Reads the audit log head and one lease row, and looks at how the last audit append
/// ended. The body has a fixed shape,
/// `{"ready":true,"checks":{"audit":"ok","audit_append":"ok","leases":"ok"}}`, with `"error"`
/// for a failing check and 503 when any check fails.
///
/// `checks.audit_append` is `"error"` when the most recent audit append failed (a full disk,
/// a read-only file, a storage fault): every decision is then denied with `audit_error`, so
/// the server is not ready, although reads still work. It goes back to `"ok"` with the next
/// append that succeeds, or [`AUDIT_APPEND_FAILURE_HOLD`] after the failure when no append
/// has been made since (a server out of rotation gets none), so the server is offered
/// traffic again and the next failing append takes it out again. No probe is written:
/// the check reads a flag the appends set. The storage error text (SQLite messages, file paths) goes to
/// the server log only: the endpoint needs no credentials (SR-38). `/healthz` stays
/// liveness-only.
///
/// With `[audit.sink]` configured, the body also has `"degraded"` and
/// `checks.checkpoint_sink` (`"ok"` or `"degraded"`): degraded when the sink queue is full or
/// the oldest undelivered checkpoint is older than `max_lag_seconds` (SR-21). A degraded sink
/// fails readiness only with `fail_readiness = true`.
///
/// With `[approvals.notify]` configured, `checks.approval_notifier` is `"ok"` or
/// `"degraded"` on the same rule (queue full, or the oldest undelivered notification or the
/// current run of failures older than its `max_lag_seconds`), and `"degraded"` is true when
/// either is. A degraded notifier never fails readiness: notifications are best effort. With
/// `[leases.notify]` configured, `checks.lease_notifier` follows the same rule.
///
/// When delegated keys sign the tokens (ADR-0041 section 2; no setting turns that on yet),
/// `checks.delegated_key` is `"ok"`, `"failing"` when a key signs and the next one could not be
/// made so far, `"waiting"` when none signs because so many are in force that the next one has
/// to wait, or `"none"` when no key signs for another reason. No token is issued in the last
/// two. When the issuer key signs the tokens the member is there only as `"failing"`: the keys
/// of a time before cannot be read, or their withdrawal is not made yet. It never fails
/// readiness: tokens already issued still verify here.
///
/// With `[issuer.gcp_kms]`, `checks.signer_credentials` is the state of the access token the
/// server signs in with at the key service: `"ok"`, `"expiring"` (within 5 minutes of its end) or
/// `"failing"` (it has expired and there is no other). It never fails readiness.
///
/// When the audit checkpoint signer is latched (it found an audit row this server wrote
/// changed on disk; see `audit_signer_latched`), `"degraded"` is true and
/// `checks.audit_checkpoint_signer` is `"latched"`; the member is absent otherwise. It never
/// fails readiness by itself: appends go on until the log reaches its bound of unsigned
/// entries, and then `checks.audit_append` fails.
///
/// When the audit log's single-writer latch is closed (another process wrote to this server's
/// audit log; see `audit_single_writer_latched`), the answer is 503 with
/// `checks.audit_single_writer` = `"latched"`, also after a restart, until an operator
/// acknowledges the latch offline (`attenuo audit single-writer`): it writes no audit
/// record, so it can make no decision that needs one. The member is absent otherwise. The store
/// logs the latch once; the probe says no more.
///
/// With `[encryption]` (which no release accepts yet), `checks.encryption` is `"ok"`;
/// `"degraded"` (and `"degraded"` is true) while the last call to the key service failed but
/// the keys are still held; `"run_limit_keys"` (and `"degraded"` is true) while the keys of the
/// run limits do not open and the others do; or, with 503 while the keys cannot be used,
/// `"wrong_key"` for another key than the one that wrapped the store's and `"error"` for any
/// other cause. The member is absent without the section.
///
/// When the lease store keeps a change whose audit record could not be written and whose
/// undo failed too (a lease or an approval held in memory, see `undo_failed_total`),
/// `"degraded"` is true and `checks.undo` is `"failed"` until the last such hold expires;
/// the member is absent otherwise. It never fails readiness: a restart would drop the holds.
///
/// Right after a quick restart, while the DPoP restart fence refuses every proof made now
/// (`crate::dpop`, "Restart fence"; at most about 21 seconds with the defaults), the answer is
/// 503 with `checks.dpop_restart_fence` = `"fenced"`, so a rolling deploy sends no DPoP traffic
/// to the new server yet. The member is absent otherwise. `/healthz` is not affected.
///
/// **On Postgres** (ADR-0037 section 2), `/readyz` still means "healthy", so it is 200 on a
/// healthy standby too: a node that does not lead cannot read its stores (their reads are
/// fenced), so there `checks.audit` and `checks.leases` say `"standby"` and the database's health is
/// whether a tick of the leader lease got an answer within the TTL (`checks.database`, `"ok"`
/// or `"error"`). `checks.leader` says `"leader"` or `"standby"`. Neither member is present on
/// SQLite. Whether the node serves is [`leaderz`]. A node that found the database rolled back
/// (`audit_rollback_detected`) is not ready, with `checks.rollback` = `"detected"`; one whose
/// lease refuses the replication settings shows `checks.replication` = `"refused"` (and does
/// not lead). A leader that has just taken over shows
/// `checks.dpop_restart_fence` = `"fenced"` while its DPoP fence refuses every proof made now,
/// and is still ready: there the fence holds [`leaderz`] instead.
pub async fn readyz(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
) -> (StatusCode, Json<Value>) {
    let leadership = &state.leadership;
    let leads = !leadership.has_lease() || leadership.is_serving();
    // With tenancy on only: without it the body has no such member.
    let platform_chain = crate::tenancy::readiness::platform_chain(&state, leads).await;
    if !leads {
        return standby_readyz(&state, platform_chain);
    }
    let (audit, leases) = tenant
        .blocking(&state, move |_, tenant| {
            let audit = tenant
                .stores
                .audit
                .head()
                .map(|_| ())
                .map_err(|e| e.to_string());
            let leases = tenant
                .stores
                .leases
                .get(&LeaseId::new("readyz-probe"))
                .map(|_| ())
                .map_err(|e| e.to_string());
            (audit, leases)
        })
        .await;
    let check = |name: &str, r: &Result<(), String>| match r {
        Ok(()) => "ok",
        Err(e) => {
            tracing::warn!(check = name, error = %e, "readiness check failed");
            "error"
        }
    };
    let (audit_status, leases_status) = (check("audit", &audit), check("leases", &leases));
    let appends_failing = state
        .metrics
        .audit_append_failing(AUDIT_APPEND_FAILURE_HOLD);
    if appends_failing {
        tracing::warn!(
            check = "audit_append",
            "readiness check failed: the last audit append failed"
        );
    }
    let fenced = state.dpop_fenced_until();
    // Another process wrote to the audit log: no record is written, also after a restart,
    // until an operator acknowledges the latch (`attenuo audit single-writer`).
    let single_writer_latched = state
        .metrics
        .audit_append_stats()
        .is_some_and(|s| s.single_writer_latched.is_some());
    // With a leader lease the fence holds `/leaderz` instead (see there): `/readyz` stays
    // "healthy" on Postgres.
    let mut ready = audit.is_ok()
        && leases.is_ok()
        && !appends_failing
        && (fenced.is_none() || leadership.has_lease())
        && !single_writer_latched;
    let mut body = json!({
        "ready": ready,
        "checks": {
            "audit": audit_status,
            "audit_append": if appends_failing { "error" } else { "ok" },
            "leases": leases_status,
        },
    });
    // An external signer (ADR-0035) whose last signature of a class failed. The token class:
    // no token can be minted. The audit class: the audit log stops at its next checkpoint.
    // Shown, not counted against readiness: tokens already issued still verify here, and
    // every replica shares the one signer. `signer` is failing while either class is.
    let word = |failing: bool| json!(if failing { "failing" } else { "ok" });
    let classes = [
        ("signer_audit", attenuo_token::SignatureClass::Audit),
        ("signer_token", attenuo_token::SignatureClass::Token),
    ];
    let mut signer = None;
    for (check, class) in classes {
        if let Some(failing) = state.metrics.signer_failing(class) {
            body["checks"][check] = word(failing);
            signer = Some(failing || signer == Some(true));
        }
    }
    if let Some(failing) = signer {
        body["checks"]["signer"] = word(failing);
        // Logged when it changes, not on every probe: a probe every few seconds during an
        // outage would fill the log with one line.
        let before = state.metrics.signer_shown(failing);
        if failing && before != Some(true) {
            tracing::warn!(
                check = "signer",
                "readiness: the last signature asked of the external signer failed"
            );
        } else if !failing && before == Some(true) {
            tracing::info!(
                check = "signer",
                "readiness: the external signer signs again"
            );
        }
    }
    // Delegated token keys: `failing` while the next one cannot be made, `none` while no token
    // can be signed. Shown and not counted, for the reasons of the signer above.
    // Without them it is there only while the rows of a time before are not read or not
    // withdrawn.
    if let Some(status) = state.delegated_keys().status() {
        body["checks"]["delegated_key"] = json!(status.as_str());
    }
    show_signer_credentials(&state, &mut body);
    if single_writer_latched {
        body["checks"]["audit_single_writer"] = json!("latched");
    }
    if fenced.is_some() {
        // Moments after a restart or a takeover, every DPoP proof made now is refused: keep
        // traffic away.
        body["checks"]["dpop_restart_fence"] = json!("fenced");
    }
    if let Some(sink) = &state.checkpoint_sink {
        let status = sink.status();
        if status.degraded {
            // Which tenants' lanes lag or fail, by name, in the log only: the probe is not
            // authenticated, so its body says no more than `degraded`.
            let lanes = sink.degraded_lanes().join(",");
            tracing::warn!(
                queued = status.queued,
                capacity = status.capacity,
                lag_seconds = status.lag.as_secs(),
                last_error = status.last_error.as_deref().unwrap_or(""),
                tenant_lanes = %lanes,
                "readiness: [audit.sink] is degraded"
            );
            if state.sink_fails_readiness {
                ready = false;
            }
        }
        body["ready"] = json!(ready);
        body["degraded"] = json!(status.degraded);
        body["checks"]["checkpoint_sink"] = json!(if status.degraded { "degraded" } else { "ok" });
    }
    let notifiers = [
        (
            "approval_notifier",
            "[approvals.notify]",
            tenant.approval_notifier.as_ref().map(|n| n.status()),
        ),
        (
            "lease_notifier",
            "[leases.notify]",
            tenant.lease_notifier.as_ref().map(|n| n.status()),
        ),
    ];
    for (check, section, status) in notifiers {
        let Some(status) = status else { continue };
        if status.degraded {
            tracing::warn!(
                queued = status.queued,
                capacity = status.capacity,
                lag_seconds = status.lag.as_secs(),
                last_error = status.last_error.as_deref().unwrap_or(""),
                "readiness: {section} is degraded"
            );
        }
        let degraded = status.degraded || body["degraded"].as_bool().unwrap_or(false);
        body["degraded"] = json!(degraded);
        body["checks"][check] = json!(if status.degraded { "degraded" } else { "ok" });
    }
    // `[[audit.export]]` (ADR-0036): one check, which sets `degraded` but never fails
    // readiness (a SIEM outage is no reason to take the authorization plane out of service).
    // The probe is not authenticated, so it says no more than that; each sink's state and
    // lag are on `GET /admin/audit/export/sinks`, and a change of state is logged by the
    // sink itself, not on each probe.
    if let Some(export) = &tenant.audit_export {
        let any = export.status().iter().any(|s| s.degraded);
        let degraded = any || body["degraded"].as_bool().unwrap_or(false);
        body["degraded"] = json!(degraded);
        body["checks"]["audit_export"] = json!(if any { "degraded" } else { "ok" });
    }
    // A latched audit checkpoint signer (it found an audit row this server wrote changed on
    // disk): degraded, never not ready, as a sink is. The member is absent otherwise. The
    // signer logs the latch once; the probe says no more.
    show_latched_signer(&state, &mut body);
    // A change the lease store keeps without its audit record, whose undo failed: refused
    // in memory (`authz::quarantine`) until it expires or the server restarts. Degraded,
    // never not ready: a restart would drop the hold. The member is absent otherwise; the
    // error log names each lease or approval.
    // Any tenant's hold counts; the answer names none of them (the probe needs no
    // credential).
    if state.any_undo_failed(state.now()) {
        body["degraded"] = json!(true);
        body["checks"]["undo"] = json!("failed");
    }
    if leadership.has_lease() {
        body["checks"]["leader"] = json!("leader");
        let database = leadership.database_answers();
        body["checks"]["database"] = json!(if database { "ok" } else { "error" });
        if !database {
            ready = false;
            body["ready"] = json!(false);
        }
    }
    // `[encryption]`: not ready while the keys cannot be used, since every decision is denied
    // then. While the key service fails and the keys kept from before still serve: degraded.
    // Another key than the store's is named, since no wait ends it; so are the keys of the run
    // limits when the data key they are sealed under does not open, which stops only the calls
    // that need them. Any other cause is in the log only.
    if let Some(keys) = state.encryption().keys() {
        use crate::encryption::outage::{KeyFault, KeyState};
        body["checks"]["encryption"] = json!(match keys.state() {
            KeyState::Up => "ok",
            KeyState::Degraded => {
                body["degraded"] = json!(true);
                "degraded"
            }
            KeyState::RunLimitKeys => {
                body["degraded"] = json!(true);
                "run_limit_keys"
            }
            KeyState::Down(fault) => {
                ready = false;
                body["ready"] = json!(false);
                if fault == KeyFault::WrongKey {
                    "wrong_key"
                } else {
                    "error"
                }
            }
        });
    }
    if let Some(chain) = platform_chain {
        body["checks"]["platform_chain"] = json!(chain.as_str());
        if !chain.ready() {
            ready = false;
            body["ready"] = json!(false);
        }
    }
    let code = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(body))
}

/// Say in `body` that the audit checkpoint signer is latched, if it is.
fn show_latched_signer(state: &AppState, body: &mut Value) {
    let stats = state.metrics.checkpoint_signer_stats();
    if stats.is_some_and(|s| s.latched_at.is_some()) {
        body["degraded"] = json!(true);
        body["checks"]["audit_checkpoint_signer"] = json!("latched");
    }
}

/// `/readyz` on a node with a leader lease that does not serve (see [`readyz`]): healthy when
/// the database answered its lease lately. Nothing else is checked: a standby appends nothing,
/// signs nothing and holds no queue. With tenancy on, a node that could not take the platform
/// chain at its last try is not ready: it cannot lead, and `platform_chain` says why.
fn standby_readyz(
    state: &AppState,
    platform_chain: Option<crate::tenancy::readiness::PlatformCheck>,
) -> (StatusCode, Json<Value>) {
    let database = state.leadership.database_answers();
    if !database {
        tracing::warn!(
            check = "database",
            "readiness check failed: the leader lease got no answer from the database within its TTL"
        );
    }
    // A node that found the database rolled back never leads again in this process
    // (`audit_rollback_detected`, plan PR 8): not ready, so it is seen.
    #[cfg(feature = "postgres")]
    let (rollback, refused) = {
        let facts = state.leadership.replication_facts().unwrap_or_default();
        (facts.rollback.is_some(), facts.refused.is_some())
    };
    #[cfg(not(feature = "postgres"))]
    let (rollback, refused) = (false, false);
    let ready = database && !rollback && platform_chain.is_none_or(|c| c.ready());
    let mut body = json!({
        "ready": ready,
        "checks": {
            "audit": "standby",
            "leases": "standby",
            "database": if database { "ok" } else { "error" },
            "leader": "standby",
        },
    });
    if rollback {
        body["checks"]["rollback"] = json!("detected");
    }
    if refused {
        body["checks"]["replication"] = json!("refused");
    }
    if let Some(chain) = platform_chain {
        body["checks"]["platform_chain"] = json!(chain.as_str());
    }
    // Latched while it led: only a restart ends that, so it is seen before the node leads again.
    show_latched_signer(state, &mut body);
    show_signer_credentials(state, &mut body);
    let code = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (code, Json(body))
}

/// `checks.signer_credentials`, for an external signer that signs in with a temporary access
/// token (`[issuer.gcp_kms]`): `"ok"`, `"expiring"` or `"failing"`. Never counted against
/// readiness, as the signer's other checks: `"expiring"` is normal for some minutes of each
/// token's life, and every replica shares the one key service. The log says why a refresh failed.
fn show_signer_credentials(state: &AppState, body: &mut Value) {
    if let Some(status) = state.metrics.signer_credentials() {
        body["checks"]["signer_credentials"] = json!(status.as_str());
    }
}

/// `GET /leaderz`: 200 `{"leader":true}` while this node leads and serves (its lease is
/// renewed and inside its self-fence), 503 `{"leader":false}` otherwise. Load balancers route
/// on it, and keep `/readyz` for health (ADR-0037 section 2). On SQLite the node is the only
/// one and always leads. No credentials, and nothing else in the body: not the epoch, not
/// the leader's name.
///
/// A node that has just taken the lease runs its takeover reload first ([`crate::takeover`]):
/// `/leaderz` starts it when no request has, and is 200 only once it is done. With DPoP on
/// (`[token] dpop` not `"off"`), it is 503 too while the takeover's DPoP fence refuses every
/// proof made now (some seconds, as after a quick restart on SQLite), so a load balancer
/// sends no DPoP traffic to the new leader that it would only refuse.
pub async fn leaderz(State(state): State<Arc<AppState>>) -> (StatusCode, Json<Value>) {
    if crate::pod_label::leads(&state).await {
        (StatusCode::OK, Json(json!({ "leader": true })))
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "leader": false })),
        )
    }
}

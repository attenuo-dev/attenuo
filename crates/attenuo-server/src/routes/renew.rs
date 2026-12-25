//! `POST /token/renew`: extend the lease of the token's last hop.
//!
//! The bearer is a delegation token. Only the last hop's lease is renewed: an agent keeps its
//! own lease alive and cannot refresh its parent's. The new expiry is
//!
//! ```text
//! min(now + [issuer] lease_interval_seconds, token exp, parent lease expiry)
//! ```
//!
//! and never earlier than the current expiry. Renewal fails (400 `invalid_grant`, with `code`
//! `lease_revoked`, `lease_expired` or `lease_unknown`) when the lease, or any ancestor lease, is
//! revoked or unknown, or when an ancestor lease has expired: a child cannot outlive a parent that
//! stopped renewing. It fails the same way with `chain_not_issued` when the token's chain is not
//! the one the server issued its leases for ([`crate::authz::Pipeline::check_leases`]), its own
//! lapsed lease included. An expired or invalid *token* is a
//! 401. A token bound to a key (`cnf.jkt`) needs a DPoP proof for `POST /token/renew`
//! ([`crate::dpop`]); a token bound to a TLS client certificate (`cnf.x5t#S256`) needs a
//! request that shows that certificate (`crate::cert_binding`). Every renewal is appended to
//! the audit log (`attenuo` / `lease.renew`, reason `lease_renewed`, with `dpop_bound`, and
//! `cert_bound` for a certificate-bound token).
//!
//! **Audited refusals.** Once the token has verified (signature, audience, expiry, chain) and
//! so has its DPoP proof, a refused renewal is recorded through
//! [`crate::authz::Pipeline::record_rejection`]: one `deny` record of kind `decision` against
//! the token's chain, server `attenuo`, tool `lease.renew` (the tool of a successful renewal,
//! so `--tool lease.renew` finds both), and a reason from [`RENEW_REFUSAL_REASONS`]:
//! `lease_revoked`, `lease_expired` (an ancestor's), `lease_unknown`, `chain_not_issued`,
//! `tenant_quota_exceeded` (a renewal that would make a lapsed lease live again while the
//! tenant holds its quota of live leases, answered `429`), or `encryption_key_unavailable` (the
//! keys the tenant's records are sealed with cannot be used, answered `503`; the record holds its
//! header only while they cannot). The arguments digest
//! covers `{lease, ancestor, dpop_bound}`, `ancestor` saying whether an ancestor lease or the
//! token's own lease refused. The answer carries the record id in `X-Attenuo-Decision-Id` and
//! `decision_id`, and the record is counted in `decisions_total{decision="deny",reason}`. Not
//! recorded: a missing token, a token or DPoP proof that does not verify (a log line only,
//! SR-18), and lease store faults (500).
//!
//! Response: `{ "lease": "<id>", "expires_at": "<RFC 3339>", "expires_in": <seconds> }`.

use std::sync::Arc;

use attenuo_audit::{AuditError, ChainOptions, LeaseRegistry, LeaseTree, RecordedChanges};
use attenuo_core::{DelegationChain, LeaseId, RecordKind, ToolCall};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::authz::quarantine::{retry_undo, UndoKind};
use crate::authz::{
    issued_here, CHAIN_NOT_ISSUED_DETAIL, REASON_CHAIN_NOT_ISSUED, REASON_LEASE_EXPIRED,
    REASON_LEASE_REVOKED, REASON_LEASE_UNKNOWN,
};

use super::{bearer_of, commit_recorded, event_record, no_store};
use crate::client_cert::ClientCertificate;
use crate::error::ApiError;
use crate::state::AppState;
use crate::tenant::{TenantCtx, TenantState};

/// `POST /token/renew`: extend the lease of the bearer token's last hop (see the module
/// docs).
///
/// # Errors
///
/// As the module docs say: 401 for a missing, invalid or expired token or a failed DPoP proof; 400
/// `invalid_grant` (audited, with its `decision_id`, and the lease reason as `code`) when the
/// lease or an ancestor lease is revoked or unknown, an ancestor lease has expired, or the chain
/// is not the one the leases were issued for; 503
/// `encryption_key_unavailable` (audited too) when the keys of the tenant cannot be used; 500
/// `server_error` when the lease store fails or the renewal cannot be audited.
pub async fn renew(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
) -> Result<Response, ApiError> {
    // Lease and audit I/O is SQLite: keep it off the async workers.
    state
        .blocking(move |s| renew_sync(s, &tenant, &headers, &extensions))
        .await
}

fn renew_sync(
    state: &AppState,
    tenant: &TenantState,
    headers: &HeaderMap,
    extensions: &axum::http::Extensions,
) -> Result<Response, ApiError> {
    let bearer = bearer_of(headers)?.ok_or_else(|| {
        ApiError::unauthorized(
            crate::error::REASON_MISSING_TOKEN,
            "a delegation token bearer is required",
        )
    })?;
    let now = state.now();
    let verified = tenant
        .keys()
        .verifier
        .verify_ignoring_resources(bearer, now)
        .map_err(|e| ApiError::bad_token(&e))?;
    // A request on a listener that shows no certificate has none here: a token bound to one
    // is then refused.
    let cert = extensions.get::<ClientCertificate>();
    let binding = crate::cert_binding::check_presented(
        &state.dpop,
        &crate::cert_binding::Presented {
            cnf: verified.claims.cnf.as_ref(),
            token: bearer,
            proof: crate::dpop::header_proof(headers)?,
            dpop_scheme: crate::cert_binding::dpop_scheme(headers),
            cert: cert.map(ClientCertificate::sha256),
            method: "POST",
            url: &state
                .dpop
                .expected_url_for(headers, &tenant.path("/token/renew")),
            tenant: tenant.id(),
        },
        now,
    )?;
    if binding.cert() {
        crate::cert_binding::check_revocation(&tenant.clients, &verified.chain, cert, now)?;
    }
    let dpop_bound = binding.dpop();
    let chain = verified.chain;
    match renew_verified(state, tenant, &chain, binding, now) {
        Ok(resp) => Ok(resp),
        Err(Failure::Other(e)) => Err(e),
        Err(Failure::Refused {
            reason,
            ancestor,
            error,
        }) => {
            // One `deny` record against the verified chain, under the fixed tool name of a
            // renewal. Lease ids are not secret and come from the signed token.
            let mut args = json!({
                "lease": chain.hops.last().map(|h| &h.lease),
                "ancestor": ancestor,
                "dpop_bound": dpop_bound,
            });
            binding.add_to(&mut args);
            let call = ToolCall::new(super::AUDIT_SERVER, RENEW_TOOL, args)
                .with_dpop_bound(dpop_bound)
                .with_cert_bound(binding.cert());
            let id = tenant.pipeline.record_rejection(&chain, &call, reason, now);
            Err(error.with_decision_id(id))
        }
    }
}

/// Every reason code a refused renewal can be audited with: the lease reasons, and the tenant's
/// quota. Once the token verified, the refusals the caller causes are a lease (its own, or an
/// ancestor's) that is revoked or unknown, an ancestor that has expired, and a renewal that would
/// make the token's lapsed lease live again while the tenant holds its quota of live leases
/// (`tenant_quota_exceeded`); the token's own lease may have lapsed, which is what renewal
/// repairs. A chain that is not the one its leases were issued for is refused as everywhere
/// (`chain_not_issued`). So there is no `renew_*` code. A renewal is refused too while the keys
/// its record is sealed with cannot be used (`encryption_key_unavailable`).
pub const RENEW_REFUSAL_REASONS: [&str; 6] = [
    REASON_LEASE_REVOKED,
    REASON_LEASE_EXPIRED,
    REASON_LEASE_UNKNOWN,
    REASON_CHAIN_NOT_ISSUED,
    crate::error::REASON_TENANT_QUOTA_EXCEEDED,
    crate::authz::REASON_KEY_UNAVAILABLE,
];

/// The audit `tool` of a renewal, successful or refused.
const RENEW_TOOL: &str = "lease.renew";

/// Why a renewal failed once its token verified.
enum Failure {
    /// Refused for a lease reason, or since the keys of its record cannot be used: audited as a
    /// `deny` record whose id the response carries. `ancestor` says whether an ancestor lease
    /// refused.
    Refused {
        reason: &'static str,
        ancestor: bool,
        error: ApiError,
    },
    /// A server fault (lease store, audit append): not audited.
    Other(ApiError),
}

impl From<ApiError> for Failure {
    fn from(e: ApiError) -> Self {
        if e.stable_code() == crate::authz::REASON_KEY_UNAVAILABLE {
            return Failure::Refused {
                reason: crate::authz::REASON_KEY_UNAVAILABLE,
                ancestor: false,
                error: e,
            };
        }
        Failure::Other(e)
    }
}

impl From<AuditError> for Failure {
    fn from(e: AuditError) -> Self {
        ApiError::of_token_request(e).into()
    }
}

/// A refusal of the token's own lease. `code` is the lease reason (`detail` has carried it
/// since before `code` existed, and still does).
fn own_lease_refused(reason: &'static str) -> Failure {
    Failure::Refused {
        reason,
        ancestor: false,
        error: ApiError::bad_request("invalid_grant", reason).with_code(reason),
    }
}

/// The renewal once the token (and its DPoP proof) verified: every refusal from here on that
/// the caller caused is a [`Failure::Refused`].
// A refusal is rare and answered once: it is not boxed, as elsewhere in the routes.
#[allow(clippy::result_large_err)]
fn renew_verified(
    state: &AppState,
    tenant: &TenantState,
    chain: &DelegationChain,
    binding: crate::cert_binding::Binding,
    now: OffsetDateTime,
) -> Result<Response, Failure> {
    let hop = chain
        .hops
        .last()
        .ok_or_else(|| ApiError::internal("token has no hops"))?;

    // Every ancestor must still be live. The hop's own lease may have lapsed, which is exactly
    // what renewal repairs, but it may not be revoked (`renew` below checks that again) or
    // unknown. One read for the state of all of them and the chain each was issued for.
    let leases = chain.leases();
    let ancestors = &leases[..leases.len() - 1];
    let status = tenant.stores.leases.check_all(&leases, now)?;
    let above = |found: &[LeaseId]| found.iter().any(|l| *l != hop.lease);
    let dead = if above(&status.revoked) {
        Some(REASON_LEASE_REVOKED)
    } else if above(&status.expired) {
        Some(REASON_LEASE_EXPIRED)
    } else if above(&status.unknown) {
        Some(REASON_LEASE_UNKNOWN)
    } else {
        None
    };
    if let Some(reason) = dead {
        return Err(Failure::Refused {
            reason,
            ancestor: true,
            error: ApiError::bad_request(
                "invalid_grant",
                format!("an ancestor lease is not live: {reason}"),
            )
            .with_code(reason),
        });
    }
    if !status.revoked.is_empty() {
        return Err(own_lease_refused(REASON_LEASE_REVOKED));
    }
    if !status.unknown.is_empty() {
        return Err(own_lease_refused(REASON_LEASE_UNKNOWN));
    }

    // Held in memory after an undo that failed (`authz::quarantine`): an ancestor held for
    // any reason refuses as the store would; the token's own lease only when it is held as
    // revoked, since renewing a lease whose expiry has passed is what renewal is for.
    let quarantine = tenant.pipeline.quarantine();
    // Renewals of one lease run one at a time from here (on this blocking thread), so that
    // one renewal's hold is never released or put back by another's, and each reads the
    // expiry the one before it recorded. The wait is bounded like a stalled append's, and
    // ends the same way: a 500 `server_error` with nothing changed; the caller retries.
    let Some(_one_at_a_time) = quarantine.renewal_lock(&hop.lease) else {
        tracing::warn!(
            lease = %hop.lease.0,
            "renewal refused: another renewal of this lease, or of one on its lock stripe, \
             held the renewal lock for longer than [audit] append_timeout_seconds"
        );
        return Err(Failure::Other(ApiError::internal(
            "timed out waiting for the renewal lock",
        )));
    };
    if let Some((reason, _)) = quarantine.lease_refusal(ancestors, now) {
        return Err(Failure::Refused {
            reason,
            ancestor: true,
            error: ApiError::bad_request(
                "invalid_grant",
                format!("an ancestor lease is not live: {reason}"),
            )
            .with_code(reason),
        });
    }
    if let Some((REASON_LEASE_REVOKED, _)) = quarantine.lease_refusal(&[&hop.lease], now) {
        return Err(own_lease_refused(REASON_LEASE_REVOKED));
    }
    // The second condition of `Pipeline::check_leases`, after the state of the leases and what
    // is held, as there.
    if !issued_here(tenant.id(), &status, chain) {
        return Err(Failure::Refused {
            reason: REASON_CHAIN_NOT_ISSUED,
            ancestor: false,
            error: ApiError::bad_request("invalid_grant", CHAIN_NOT_ISSUED_DETAIL)
                .with_code(REASON_CHAIN_NOT_ISSUED),
        });
    }

    // The expiries only: the reason of a revoked lease is not read, so a renewal of one is
    // refused as revoked below also when that reason cannot be opened.
    let Some(previous) = tenant.stores.leases.expires_at(&hop.lease)? else {
        return Err(own_lease_refused(REASON_LEASE_UNKNOWN));
    };
    #[cfg(test)]
    tests::after_read(&hop.lease, now);
    let mut new_expiry = tenant.initial_lease_expiry(now, hop.expires_at);
    if chain.hops.len() >= 2 {
        let parent_lease = &chain.hops[chain.hops.len() - 2].lease;
        if let Some(parent) = tenant.stores.leases.expires_at(parent_lease)? {
            new_expiry = new_expiry.min(parent);
        }
    }
    // Renewal extends; it never shortens a lease.
    let new_expiry = new_expiry.max(previous);

    // The token was checked against the tenant's state the request found, and the wait for the
    // renewal lock may have been long: that state is still the one in force.
    crate::tenancy::require_in_force_to_commit(state, tenant, "renew")?;

    // The time this renewal adds is not usable until its record is in: held from the old
    // expiry until the record is appended (or the renewal undone).
    let prior = quarantine.hold_renewal(&hop.lease, previous, new_expiry, now);
    // The renewal and its record commit together (one transaction on Postgres).
    let unit = tenant.stores.recorded.begin_change();
    if let Err(e) = unit.renew(&hop.lease, new_expiry, now) {
        quarantine.restore(&hop.lease, prior, now);
        return Err(match e {
            AuditError::LeaseRevoked(_) => own_lease_refused(REASON_LEASE_REVOKED),
            AuditError::UnknownLease(_) => own_lease_refused(REASON_LEASE_UNKNOWN),
            e @ AuditError::TenantQuotaExceeded { .. } => Failure::Refused {
                reason: crate::error::REASON_TENANT_QUOTA_EXCEEDED,
                ancestor: false,
                error: e.into(),
            },
            other => other.into(),
        });
    }

    let mut args = json!({
        "lease": hop.lease,
        "previous_expires_at": previous.format(&Rfc3339).unwrap_or_default(),
        "expires_at": new_expiry.format(&Rfc3339).unwrap_or_default(),
    });
    binding.add_to(&mut args);
    let record = event_record(
        RecordKind::LeaseRenew,
        RENEW_TOOL,
        chain,
        args,
        binding,
        now,
    );
    #[cfg(test)]
    tests::before_append(&hop.lease, now);
    if let Err(failed) = commit_recorded(state, unit, vec![record], ChainOptions::default()) {
        state.metrics.audit_append_error();
        // A renewal we cannot record does not happen. Nothing to take back when the unit
        // wrote nothing (Postgres); a lease revoked or gone meanwhile has no time left to
        // take back either.
        let undone = if failed.applied {
            retry_undo(
                || match tenant.stores.leases.renew(&hop.lease, previous, now) {
                    Ok(()) | Err(AuditError::LeaseRevoked(_) | AuditError::UnknownLease(_)) => {
                        Ok(())
                    }
                    Err(e) => Err(e),
                },
            )
        } else {
            Ok(())
        };
        match undone {
            Ok(()) => quarantine.restore(&hop.lease, prior, now),
            Err((undo_error, tries)) => {
                // The store keeps the new expiry: the hold stays, from the old one.
                quarantine.renewal_undo_failed(&hop.lease, previous, new_expiry, now);
                state.metrics.undo_failed(UndoKind::LeaseRenew);
                tracing::error!(
                    lease = %hop.lease.0,
                    error = %undo_error,
                    tries,
                    previous_expires_at = %previous,
                    expires_at = %new_expiry,
                    "could not undo a renewal that was not recorded; the lease is refused in \
                     memory from its previous expiry until it is renewed again, reaches the \
                     new expiry, or the server restarts"
                );
            }
        }
        return Err(failed.error.into());
    }
    quarantine.release_renewal(&hop.lease, now);
    tracing::info!(lease = %hop.lease.0, expires_at = %new_expiry, "lease renewed");

    let expires_in = (new_expiry - now).whole_seconds().max(0);
    let mut out = Json(json!({
        "lease": hop.lease,
        "expires_at": new_expiry.format(&Rfc3339).map_err(ApiError::internal)?,
        "expires_in": expires_in,
    }))
    .into_response();
    no_store(out.headers_mut());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use attenuo_core::{AgentId, Capability, CapabilitySet, LeaseId, OriginatingUser};
    use time::Duration;

    type Hook = Box<dyn FnOnce() + Send>;

    /// Hooks run by [`renew_verified`] between the store's renewal and its record, by lease
    /// and request time.
    static BEFORE_APPEND: Mutex<Vec<((String, OffsetDateTime), Hook)>> = Mutex::new(Vec::new());

    /// Hooks run by [`renew_verified`] between its read of the lease and its hold, by lease
    /// and request time.
    static AFTER_READ: Mutex<Vec<((String, OffsetDateTime), Hook)>> = Mutex::new(Vec::new());

    pub(super) fn after_read(lease: &LeaseId, now: OffsetDateTime) {
        run_hook(&AFTER_READ, lease, now);
    }

    pub(super) fn before_append(lease: &LeaseId, now: OffsetDateTime) {
        run_hook(&BEFORE_APPEND, lease, now);
    }

    fn run_hook(
        hooks: &Mutex<Vec<((String, OffsetDateTime), Hook)>>,
        lease: &LeaseId,
        now: OffsetDateTime,
    ) {
        let hook = {
            let mut hooks = hooks.lock().unwrap();
            let i = hooks
                .iter()
                .position(|((l, t), _)| *l == lease.0 && *t == now);
            i.map(|i| hooks.remove(i).1)
        };
        if let Some(f) = hook {
            f();
        }
    }

    fn on_append(lease: &LeaseId, now: OffsetDateTime, f: impl FnOnce() + Send + 'static) {
        BEFORE_APPEND
            .lock()
            .unwrap()
            .push(((lease.0.clone(), now), Box::new(f)));
    }

    /// A server with one root lease, `E0` = `t0 + 300 s`, and its chain. Each renewal at
    /// `t0 + n s` moves the expiry to `t0 + 300 + n s` (`lease_interval_seconds` is 300).
    struct Run {
        _dir: tempfile::TempDir,
        state: Arc<AppState>,
        chain: DelegationChain,
        lease: LeaseId,
        t0: OffsetDateTime,
    }

    impl Run {
        fn new(name: &str) -> Self {
            Self::with_config(name, |_| {})
        }

        fn with_config(name: &str, change: impl FnOnce(&mut crate::Config)) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let mut cfg = crate::Config::default();
            cfg.audit.sqlite_path = dir.path().join("a.sqlite").to_string_lossy().into_owned();
            change(&mut cfg);
            let (_router, state) = crate::build(&cfg).unwrap();
            let t0 = state.now();
            let lease = LeaseId::new(name);
            state
                .tenants()
                .default_tenant()
                .stores
                .leases
                .register(&lease, None, t0 + Duration::seconds(300))
                .unwrap();
            let chain = DelegationChain::root(
                OriginatingUser {
                    subject: "alice".into(),
                    issuer: "https://idp.example".into(),
                    authenticated_at: t0,
                    attributes: Default::default(),
                },
                AgentId::new("planner"),
                CapabilitySet::from_iter(vec![Capability::new("github", "*")]),
                t0,
                Duration::hours(10),
                lease.clone(),
            )
            .unwrap();
            let store = &state.tenants().default_tenant().stores.leases;
            let chain = crate::authz::bind_hops(&**store, chain);
            Self {
                _dir: dir,
                state,
                chain,
                lease,
                t0,
            }
        }

        fn at(&self, secs: f64) -> OffsetDateTime {
            self.t0 + Duration::seconds_f64(secs)
        }

        /// Renew at `t0 + secs`; `true` when it succeeded.
        fn renew(&self, secs: f64) -> bool {
            renew_verified(
                &self.state,
                self.state.tenants().default_tenant(),
                &self.chain,
                crate::cert_binding::Binding::None,
                self.at(secs),
            )
            .is_ok()
        }

        fn live_at(&self, secs: f64) -> Result<(), &'static str> {
            self.state
                .tenants()
                .default_tenant()
                .pipeline
                .check_leases(&self.chain, self.at(secs))
                .map_err(|(r, _)| r)
        }

        /// Every later change of the expiry fails (the undo of a renewal).
        fn fail_expiry_writes(&self) {
            self.state
                .unscoped_leases()
                .with_connection(|c| {
                    c.execute_batch(
                        "CREATE TRIGGER undo_fault BEFORE UPDATE OF expires_at ON leases \
                         BEGIN SELECT RAISE(ABORT, 'injected undo fault'); END;",
                    )
                    .map_err(|e| AuditError::Storage(e.to_string()))
                })
                .unwrap();
        }
    }

    fn wait_for(what: &str, cond: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !cond() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for {what}"
            );
            std::thread::yield_now();
        }
    }

    /// Two renewals of one lease: R1 at `t0 + 1 s`, R2 at `t0 + 2 s`. R1 stops between its
    /// store write and its record and starts R2, then goes on once R2 waits for the
    /// lease's renewal lock, or is done, or (when `r2_after_r1`) has reached its own stop.
    /// R2, at its stop, first waits for R1 to be done when `r2_after_r1`, then runs `at_r2`.
    fn two_renewals(
        run: &Arc<Run>,
        r2_after_r1: bool,
        at_r2: impl FnOnce(&Run) + Send + 'static,
    ) -> (bool, bool) {
        let r1_done = Arc::new(AtomicBool::new(false));
        let r2_done = Arc::new(AtomicBool::new(false));
        let r2_stopped = Arc::new(AtomicBool::new(false));
        let r2_thread: Arc<Mutex<Option<std::thread::JoinHandle<bool>>>> = Arc::default();
        {
            let (r1_done, r2_stopped, run2) = (r1_done.clone(), r2_stopped.clone(), run.clone());
            on_append(&run.lease, run.at(2.0), move || {
                r2_stopped.store(true, Ordering::SeqCst);
                if r2_after_r1 {
                    wait_for("R1 to be done", || r1_done.load(Ordering::SeqCst));
                }
                at_r2(&run2);
            });
        }
        {
            let (run1, r2_done, r2_stopped, slot) = (
                run.clone(),
                r2_done.clone(),
                r2_stopped.clone(),
                r2_thread.clone(),
            );
            on_append(&run.lease, run.at(1.0), move || {
                let run2 = run1.clone();
                let done = r2_done.clone();
                *slot.lock().unwrap() = Some(std::thread::spawn(move || {
                    let ok = run2.renew(2.0);
                    done.store(true, Ordering::SeqCst);
                    ok
                }));
                // R2 stopping lets R1 go on only when R2 waits there for R1; otherwise R1
                // waits for R2 to finish, so that without the lock R2 is undone (or not)
                // before R1's record.
                wait_for("R2 to wait for the lock, or for R1, or to finish", || {
                    run1.state
                        .tenants()
                        .default_tenant()
                        .pipeline
                        .quarantine()
                        .renewals_waiting()
                        > 0
                        || (r2_after_r1 && r2_stopped.load(Ordering::SeqCst))
                        || r2_done.load(Ordering::SeqCst)
                });
            });
        }
        let r1 = run.renew(1.0);
        r1_done.store(true, Ordering::SeqCst);
        let r2 = r2_thread
            .lock()
            .unwrap()
            .take()
            .expect("R1 started R2")
            .join()
            .unwrap();
        (r1, r2)
    }

    /// R2's record and its undo fail while R1's record is still to come: R1's record must
    /// not drop R2's hold, so R2's unrecorded time stays refused.
    #[test]
    fn a_failed_renewal_stays_held_when_another_renewal_is_recorded() {
        let run = Arc::new(Run::new("race-a"));
        let (r1, r2) = two_renewals(&run, false, |run| {
            run.fail_expiry_writes();
            run.state
                .unscoped_audit()
                .fail_next_commit(attenuo_audit::CommitFault::AutoRolledBack, true);
        });
        assert!(r1 && !r2, "R1 recorded, R2 not: {r1} {r2}");
        // The store holds R2's expiry (302 s) with no record for the part past R1's (301 s).
        assert_eq!(run.live_at(300.5), Ok(()));
        assert_eq!(run.live_at(301.5), Err(REASON_LEASE_EXPIRED));
        assert!(run
            .state
            .tenants()
            .default_tenant()
            .pipeline
            .quarantine()
            .undo_failed(run.at(3.0)));
    }

    /// R1 is recorded, then R2 is undone: R2 must not put R1's hold back, so R1's recorded
    /// time stays usable.
    #[test]
    fn an_undone_renewal_does_not_bring_back_another_renewals_hold() {
        let run = Arc::new(Run::new("race-b"));
        let (r1, r2) = two_renewals(&run, true, |run| {
            run.state
                .unscoped_audit()
                .fail_next_commit(attenuo_audit::CommitFault::AutoRolledBack, true);
        });
        assert!(r1 && !r2, "R1 recorded, R2 undone: {r1} {r2}");
        assert_eq!(run.live_at(300.5), Ok(()));
        assert_eq!(run.live_at(301.5), Err(REASON_LEASE_EXPIRED));
        assert!(!run
            .state
            .tenants()
            .default_tenant()
            .pipeline
            .quarantine()
            .undo_failed(run.at(3.0)));
    }

    /// R1 stops right after it read the lease, before its hold and store write, and starts
    /// R2. R2 must read the lease only once R1 is done, so its record's
    /// `previous_expires_at` is the expiry R1 recorded: a renewal that read before R1 wrote
    /// would record (and, if undone, put back) the expiry from before R1.
    #[test]
    fn a_renewal_reads_the_expiry_the_one_before_it_recorded() {
        let run = Arc::new(Run::new("race-read"));
        let r2_done = Arc::new(AtomicBool::new(false));
        let r2_thread: Arc<Mutex<Option<std::thread::JoinHandle<bool>>>> = Arc::default();
        {
            let (run1, done, slot) = (run.clone(), r2_done.clone(), r2_thread.clone());
            AFTER_READ.lock().unwrap().push((
                (run.lease.0.clone(), run.at(1.0)),
                Box::new(move || {
                    let run2 = run1.clone();
                    let done2 = done.clone();
                    *slot.lock().unwrap() = Some(std::thread::spawn(move || {
                        let ok = run2.renew(2.0);
                        done2.store(true, Ordering::SeqCst);
                        ok
                    }));
                    // R2 waits for the lock (it read nothing yet), or, with no lock, reads
                    // and waits for nothing: let it get past its read first.
                    wait_for("R2 to wait for the lock or finish", || {
                        run1.state
                            .tenants()
                            .default_tenant()
                            .pipeline
                            .quarantine()
                            .renewals_waiting()
                            > 0
                            || done.load(Ordering::SeqCst)
                    });
                }),
            ));
        }
        let r1 = run.renew(1.0);
        let r2 = r2_thread
            .lock()
            .unwrap()
            .take()
            .expect("R1 started R2")
            .join()
            .unwrap();
        assert!(r1 && r2, "{r1} {r2}");
        let renewals: Vec<_> =
            attenuo_audit::AuditSink::range(run.state.unscoped_audit().as_ref(), 1, 100)
                .unwrap()
                .into_iter()
                .filter(|e| e.record.kind == RecordKind::LeaseRenew)
                .map(|e| e.record.arguments_digest)
                .collect();
        let digest = |previous: f64, to: f64| {
            let args = json!({
                "lease": run.lease,
                "previous_expires_at": run.at(previous).format(&Rfc3339).unwrap(),
                "expires_at": run.at(to).format(&Rfc3339).unwrap(),
            });
            ToolCall::new(super::super::AUDIT_SERVER, RENEW_TOOL, args).arguments_digest()
        };
        assert_eq!(
            renewals,
            [digest(300.0, 301.0), digest(301.0, 302.0)],
            "R2 recorded an expiry it read before R1 wrote its own"
        );
    }

    /// A renewal that cannot take its lease's lock within `[audit] append_timeout_seconds`
    /// (another renewal of the lease is stuck on a stalled append) gives up as a stalled
    /// append does: 500 `server_error`, with nothing changed.
    #[test]
    fn a_renewal_gives_up_waiting_for_the_lock() {
        let run = Run::with_config("lock-wait", |c| c.audit.append_timeout_seconds = 1);
        let stuck = run
            .state
            .tenants()
            .default_tenant()
            .pipeline
            .quarantine()
            .renewal_lock(&run.lease)
            .expect("free");
        let started = std::time::Instant::now();
        let r = renew_verified(
            &run.state,
            run.state.tenants().default_tenant(),
            &run.chain,
            crate::cert_binding::Binding::None,
            run.at(1.0),
        );
        assert!(started.elapsed() >= std::time::Duration::from_secs(1));
        match r {
            Err(Failure::Other(e)) => {
                assert_eq!(e.status, axum::http::StatusCode::INTERNAL_SERVER_ERROR);
                assert_eq!(e.code, "server_error");
            }
            Err(Failure::Refused { reason, .. }) => panic!("refused as {reason}"),
            Ok(_) => panic!("renewed while another renewal held the lock"),
        }
        assert_eq!(
            run.state
                .tenants()
                .default_tenant()
                .stores
                .leases
                .get(&run.lease)
                .unwrap()
                .unwrap()
                .expires_at,
            run.at(300.0)
        );
        drop(stuck);
        assert!(run.renew(2.0));
    }

    /// R1's record must not release R2's hold while R2's record is still being written.
    #[test]
    fn a_recorded_renewal_does_not_release_one_still_being_recorded() {
        let run = Arc::new(Run::new("race-c"));
        let seen = Arc::new(Mutex::new(None));
        let at_r2 = {
            let seen = seen.clone();
            move |run: &Run| {
                *seen.lock().unwrap() = Some(run.live_at(301.5));
            }
        };
        let (r1, r2) = two_renewals(&run, true, at_r2);
        assert!(r1 && r2);
        assert_eq!(
            seen.lock().unwrap().take(),
            Some(Err(REASON_LEASE_EXPIRED)),
            "R2's added time was usable before its record"
        );
        assert_eq!(run.live_at(301.5), Ok(()));
    }

    /// While a renewal's record is being written, the time it adds cannot be used.
    #[test]
    fn a_renewal_adds_no_usable_time_before_its_record() {
        let run = Arc::new(Run::new("pre-hold"));
        let seen = Arc::new(Mutex::new(None));
        {
            let (seen, run2) = (seen.clone(), run.clone());
            on_append(&run.lease, run.at(1.0), move || {
                *seen.lock().unwrap() = Some((run2.live_at(299.5), run2.live_at(300.5)));
            });
        }
        assert!(run.renew(1.0));
        assert_eq!(
            seen.lock().unwrap().take(),
            Some((Ok(()), Err(REASON_LEASE_EXPIRED)))
        );
        assert_eq!(run.live_at(300.5), Ok(()));
    }

    /// The reason of a refused renewal of `chain` at `t0 + 1 s`, and whether an ancestor refused.
    fn refusal(run: &Run, chain: &DelegationChain) -> (&'static str, bool) {
        let tenant = run.state.tenants().default_tenant();
        match renew_verified(
            &run.state,
            tenant,
            chain,
            crate::cert_binding::Binding::None,
            run.at(1.0),
        ) {
            Err(Failure::Refused {
                reason, ancestor, ..
            }) => (reason, ancestor),
            Err(Failure::Other(_)) => panic!("a server fault"),
            Ok(_) => panic!("the renewal went through"),
        }
    }

    /// The order of [`crate::authz::Pipeline::check_leases`]: a lease that is held, the token's
    /// own or an ancestor's, is told before the chain is compared.
    #[test]
    fn a_held_lease_is_told_before_the_chain_is_compared() {
        let run = Run::new("held-own");
        let q = run.state.tenants().default_tenant().pipeline.quarantine();
        let mut other = run.chain.clone();
        other.hops[0].agent = AgentId::new("tester");
        assert_eq!(refusal(&run, &other), (REASON_CHAIN_NOT_ISSUED, false));
        q.hold_unrevoked(&run.lease, run.at(3600.0), run.t0);
        assert_eq!(refusal(&run, &other), (REASON_LEASE_REVOKED, false));

        let run = Run::new("held-parent");
        let tenant = run.state.tenants().default_tenant();
        let child = LeaseId::new("held-child");
        let store = &tenant.stores.leases;
        store
            .register(&child, Some(&run.lease), run.at(300.0))
            .unwrap();
        let mut chain = run.chain.clone();
        let mut hop = chain.hops[0].clone();
        hop.lease = child;
        hop.agent = AgentId::new("coder");
        chain.hops.push(hop);
        let mut other = crate::authz::bind_hops(&**store, chain);
        other.hops[1].agent = AgentId::new("tester");
        assert_eq!(refusal(&run, &other), (REASON_CHAIN_NOT_ISSUED, false));
        tenant
            .pipeline
            .quarantine()
            .hold_unrevoked(&run.lease, run.at(3600.0), run.t0);
        assert_eq!(refusal(&run, &other), (REASON_LEASE_REVOKED, true));
    }

    /// A renewal under a held ancestor is refused as the store would refuse it, and so is a
    /// renewal of a lease held as revoked; a lease held as expired may still be renewed.
    #[test]
    fn a_held_lease_refuses_renewal_as_the_store_would() {
        let run = Run::new("own");
        let q = run.state.tenants().default_tenant().pipeline.quarantine();
        // The token's own lease held as revoked.
        q.hold_unrevoked(&run.lease, run.at(3600.0), run.t0);
        let Err(Failure::Refused {
            reason, ancestor, ..
        }) = renew_verified(
            &run.state,
            run.state.tenants().default_tenant(),
            &run.chain,
            crate::cert_binding::Binding::None,
            run.at(1.0),
        )
        else {
            panic!("a renewal of a lease held as revoked went through");
        };
        assert_eq!((reason, ancestor), (REASON_LEASE_REVOKED, false));

        // A child under a held parent.
        let parent = Run::new("parent");
        let child = LeaseId::new("child");
        parent
            .state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .register(&child, Some(&parent.lease), parent.at(300.0))
            .unwrap();
        let mut chain = parent.chain.clone();
        let mut hop = chain.hops[0].clone();
        hop.lease = child.clone();
        hop.agent = AgentId::new("coder");
        chain.hops.push(hop);
        let store = &parent.state.tenants().default_tenant().stores.leases;
        let chain = crate::authz::bind_hops(&**store, chain);
        assert!(renew_verified(
            &parent.state,
            parent.state.tenants().default_tenant(),
            &chain,
            crate::cert_binding::Binding::None,
            parent.at(1.0)
        )
        .is_ok());
        let p = parent
            .state
            .tenants()
            .default_tenant()
            .pipeline
            .quarantine();
        let _ = p.hold_renewal(&parent.lease, parent.at(2.0), parent.at(400.0), parent.t0);
        let Err(Failure::Refused {
            reason, ancestor, ..
        }) = renew_verified(
            &parent.state,
            parent.state.tenants().default_tenant(),
            &chain,
            crate::cert_binding::Binding::None,
            parent.at(3.0),
        )
        else {
            panic!("a renewal under a held parent went through");
        };
        assert_eq!((reason, ancestor), (REASON_LEASE_EXPIRED, true));
    }

    #[test]
    fn renew_refusal_reasons_are_the_lease_reasons() {
        // The metric label set stays fixed: every reason is a known lease code, the chain not
        // being the one issued for its leases, the tenant's quota or keys that cannot be used,
        // none is `lease_error` (a store fault is a 500, not a refusal).
        for r in RENEW_REFUSAL_REASONS {
            assert!(
                r.starts_with("lease_")
                    || r == crate::error::REASON_TENANT_QUOTA_EXCEEDED
                    || r == crate::authz::REASON_KEY_UNAVAILABLE
                    || r == crate::authz::REASON_CHAIN_NOT_ISSUED,
                "{r}"
            );
            assert_ne!(r, crate::authz::REASON_LEASE_ERROR);
        }
        assert_eq!(RENEW_TOOL, "lease.renew");
    }
}

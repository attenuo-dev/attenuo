//! The lease re-check after the append (ADR-0037 section 11,
//! `docs/decisions/0037-postgres-and-high-availability.md`).
//!
//! A decision checks its leases first and appends its record last. A revocation that commits
//! in between used to let the call through: the allow was written, and the call forwarded.
//! Now an allowed call checks the leases of its whole chain again once its record is
//! committed, and before it is forwarded (or, for an external enforcement point, before the
//! allow is answered), with the rules of the first check ([`Pipeline::check_leases`]:
//! revoked, expired, unknown, or a store that cannot be read). A chain that is no longer live
//! stops the call: the caller gets the answer a lease denial gives, and a second `decision`
//! record follows the allow, `deny` with the lease reason and `decision_id` naming the allow.
//! So an allow record means "decided", and "forwarded" means an allow with no such follow-up.
//!
//! The charge of a stopped call is not refunded and an approval it took is not given back:
//! its allow is in the log (the safe side). If the follow-up cannot be appended, the call is
//! still stopped; the failure is logged and counted in `lease_recheck_unrecorded_total`.
//!
//! The re-check is one more lease read per allowed call (`LeaseStore::check_all`, the read of
//! the first check), made after the append returned, so it holds no lock of the audit log.

use std::time::Instant;

use attenuo_core::{Decision, DecisionRecord, DelegationChain, ToolCall};
use attenuo_policy::BudgetContext;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{Pipeline, PipelineDecision};

/// What stopped a call the lease re-check stopped, in its follow-up record's diagnostics.
const LEASES_RECHECKED: &str = "the leases were checked again after that decision was recorded";

/// An allowed call as it is kept until the re-check before its answer: what the follow-up
/// record of a stop names, so the digest of the arguments and not the arguments. An AuthZEN
/// batch keeps one for each allowed entry.
#[derive(Debug, Clone)]
pub(crate) struct KeptCall {
    /// The call without its arguments.
    call: ToolCall,
    /// [`ToolCall::arguments_digest`] of the call with them.
    arguments_digest: String,
    /// The decision that allowed it.
    allow: Uuid,
}

impl KeptCall {
    /// `call`, allowed in the decision `allow`. Its arguments are dropped here.
    pub(crate) fn new(mut call: ToolCall, allow: Uuid) -> Self {
        let arguments_digest = call.arguments_digest();
        call.arguments = std::collections::BTreeMap::new();
        Self {
            call,
            arguments_digest,
            allow,
        }
    }

    /// The call, without its arguments.
    pub(crate) fn call(&self) -> &ToolCall {
        &self.call
    }
}

impl Pipeline {
    /// The re-check of one decision, run by [`Pipeline::decide_with`] once the decision's
    /// records are written: `out` itself unless it is an allow whose record is in the log and
    /// the chain's leases are no longer live, in which case the call is stopped
    /// ([`Pipeline::stop_allowed`]). The leases are read at `now` plus the time the decision
    /// took, so a lease that expired meanwhile stops the call too.
    pub(super) fn recheck_after_append(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        out: PipelineDecision,
        now: OffsetDateTime,
        started: Instant,
    ) -> PipelineDecision {
        if !out.is_allow() || out.audit_seq.is_none() {
            return out;
        }
        let elapsed = time::Duration::try_from(started.elapsed()).unwrap_or(time::Duration::ZERO);
        let at = now.saturating_add(elapsed);
        match self.check_leases(chain, at) {
            Ok(()) => out,
            Err((reason, detail)) => self.stop_allowed(
                chain,
                call,
                None,
                out.decision_id,
                reason,
                LEASES_RECHECKED,
                detail,
                at,
            ),
        }
    }

    /// The re-check after the append for allowed calls of `chain` that were decided (and their
    /// records written) earlier and are about to be forwarded or answered together: the calls
    /// of a JSON-RPC batch the proxy forwards in one request, or the entries of an AuthZEN
    /// batch answered in one response. Each was re-checked when it was decided, but the
    /// decisions after it took time, so the chain is checked once more just before the
    /// forward. One lease read for all of them.
    ///
    /// `Ok` when the chain is live.
    ///
    /// # Errors
    ///
    /// When the chain is not live, every call of `allowed`, given with the decision id of its
    /// allow, is stopped: a follow-up `deny` record naming the allow is appended for it (a
    /// failed append is logged and counted in `lease_recheck_unrecorded_total`), and `Err`
    /// holds the decisions the calls are answered with, one per call, in order, shaped as a
    /// lease denial. Nothing is refunded or given back.
    pub fn recheck_allowed(
        &self,
        chain: &DelegationChain,
        allowed: &[(ToolCall, Uuid)],
        now: OffsetDateTime,
    ) -> Result<(), Vec<PipelineDecision>> {
        let (reason, detail) = match self.check_leases(chain, now) {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        Err(allowed
            .iter()
            .map(|(call, allow)| {
                self.stop_allowed(
                    chain,
                    call,
                    None,
                    *allow,
                    reason,
                    LEASES_RECHECKED,
                    detail.clone(),
                    now,
                )
            })
            .collect())
    }

    /// Stop every call of `allowed` (given with the decision id of its allow) for `reason`,
    /// without a lease read: as [`Pipeline::recheck_allowed`] when the chain is not live, for
    /// a reason found apart from the leases (a tenant's state that is no longer in force,
    /// `tenant_changed`; a user who has to sign in for the upstream first,
    /// `upstream_sign_in_required`). `why` says in the follow-up record's diagnostics
    /// what stopped them. Returns the decisions the calls are answered with, one per call, in
    /// order.
    pub fn stop_all_allowed(
        &self,
        chain: &DelegationChain,
        allowed: &[(ToolCall, Uuid)],
        reason: &'static str,
        why: &'static str,
        now: OffsetDateTime,
    ) -> Vec<PipelineDecision> {
        allowed
            .iter()
            .map(|(call, allow)| self.stop_one_allowed(chain, call, *allow, reason, why, now))
            .collect()
    }

    /// [`Pipeline::stop_all_allowed`] for one call, `call` allowed in the decision `allow`:
    /// always the decision of a stop, never the allow.
    pub fn stop_one_allowed(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        allow: Uuid,
        reason: &'static str,
        why: &'static str,
        now: OffsetDateTime,
    ) -> PipelineDecision {
        self.stop_allowed(chain, call, None, allow, reason, why, Vec::new(), now)
    }

    /// [`Pipeline::recheck_allowed`] for one call that was kept without its arguments.
    ///
    /// # Errors
    ///
    /// The decision of the stop when the chain is not live.
    pub(crate) fn recheck_kept(
        &self,
        chain: &DelegationChain,
        kept: &KeptCall,
        now: OffsetDateTime,
    ) -> Result<(), Box<PipelineDecision>> {
        self.check_leases(chain, now).map_err(|(reason, detail)| {
            Box::new(self.stop_allowed(
                chain,
                &kept.call,
                Some(&kept.arguments_digest),
                kept.allow,
                reason,
                LEASES_RECHECKED,
                detail,
                now,
            ))
        })
    }

    /// [`Pipeline::stop_one_allowed`] for a call that was kept without its arguments.
    pub(crate) fn stop_kept(
        &self,
        chain: &DelegationChain,
        kept: &KeptCall,
        reason: &'static str,
        why: &'static str,
        now: OffsetDateTime,
    ) -> PipelineDecision {
        self.stop_allowed(
            chain,
            &kept.call,
            Some(&kept.arguments_digest),
            kept.allow,
            reason,
            why,
            Vec::new(),
            now,
        )
    }

    /// Stop an allowed call whose chain the re-check found not live (or that `why` says was
    /// stopped for another reason): append the follow-up
    /// `decision` record (`deny`, `reason`, `decision_id` = `allow`), count it in
    /// `decisions_total`, and return the decision the caller is answered with, shaped as the
    /// first check's lease denial (no policy ids, no budget, usage or argument figures). Its
    /// `decision_id` is the follow-up's, which is not in the log when the append failed
    /// (`audit_seq` is then `None`, and `lease_recheck_unrecorded_total` counts it). Nothing
    /// is refunded or given back. `arguments_digest` is given for a call that was kept without
    /// its arguments ([`KeptCall`]), and is what the record says of them.
    #[allow(clippy::too_many_arguments)]
    fn stop_allowed(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        arguments_digest: Option<&str>,
        allow: Uuid,
        reason: &'static str,
        why: &'static str,
        mut diagnostics: Vec<String>,
        now: OffsetDateTime,
    ) -> PipelineDecision {
        self.metrics.decision(Decision::Deny.as_str(), reason);
        self.metrics
            .tenant_decision(&self.tenant, Decision::Deny.as_str());
        let mut record = DecisionRecord::new(now, Decision::Deny, reason, chain, call, Vec::new());
        record.decision_id = Some(allow);
        if let Some(digest) = arguments_digest {
            digest.clone_into(&mut record.arguments_digest);
        }
        let decision_id = record.id;
        diagnostics.push(format!(
            "allowed by decision {allow}, then stopped before it was forwarded: {why}"
        ));
        let audit_seq = match self.metrics.time_audit_append(|| self.audit.append(record)) {
            Ok(entry) => {
                // Server and tool come from the caller: Debug-format them (SR-18).
                tracing::warn!(
                    reason,
                    allow = %allow,
                    decision = %decision_id,
                    server = ?call.server,
                    tool = ?call.tool,
                    seq = entry.seq,
                    "allowed call stopped after its record was written, before it was forwarded"
                );
                Some(entry.seq)
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    reason,
                    allow = %allow,
                    server = ?call.server,
                    tool = ?call.tool,
                    "allowed call stopped, but its follow-up deny record could not be written; \
                     the log holds an allow for a call that was not forwarded"
                );
                self.metrics.audit_append_error();
                self.metrics.lease_recheck_unrecorded();
                diagnostics.push(format!(
                    "the follow-up deny record could not be written: {}",
                    super::told(&e)
                ));
                None
            }
        };
        PipelineDecision {
            decision: Decision::Deny,
            reason: reason.to_string(),
            decision_id,
            audit_seq,
            policy_ids: Vec::new(),
            policy_source: None,
            diagnostics,
            approval: None,
            declined: None,
            consumed_approval: None,
            approval_by_token: false,
            budget: BudgetContext::default(),
            limit: None,
            charged: None,
            untrusted_args: Vec::new(),
            untrusted_args_left_out: 0,
            index_incomplete: false,
            usage: None,
        }
    }
}

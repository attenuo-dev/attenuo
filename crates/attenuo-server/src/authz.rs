//! The decision pipeline and the proxy's real [`Authorizer`].
//!
//! [`Pipeline::decide`] is the one place a tool call is decided. Both the MCP proxy (through
//! [`ServerAuthorizer`]) and the AuthZEN endpoint call it, so they cannot disagree:
//!
//! 1. **Leases.** Every lease in the chain must be known, unrevoked and unexpired, and the
//!    chain must be the one the server issued them for: the binding of each hop's lease equals
//!    the digest of the chain up to that hop (one read, `LeaseRegistry::check_all`). Otherwise:
//!    deny with `lease_revoked`, `lease_expired`, `lease_unknown` or `chain_not_issued` (checked
//!    in that order), or `lease_error` if the store fails.
//! 2. **Labels and budgets.** The taint state of the delegation run (`RunState::labels`
//!    for the chain id, ADR-0009); a store that cannot be read counts as tainted. And the
//!    run limits (ADR-0010): every limited capability, in every hop, that matches the call
//!    ([`attenuo_core::limits::charges_for`]) and what its counters hold
//!    (`RunLimits::budget_used`), as `context.budget` and as the limit check of step 4.
//!    Unreadable counters deny a limited call with `budget_error`; an argument a limit
//!    cannot count denies it with `limit_arg_invalid`. In the same read, for a tool the
//!    catalog marks destructive, and only when the engine tracks usage
//!    ([`PolicyEngine::tracks_usage`]: something loaded can read it), the run's usage of it
//!    (design section 3.5,
//!    [`attenuo_core::limits::usage_charges`]): calls, the catalog's `amount` input summed,
//!    whether its `destination` was seen, as `context.usage`; with no limit matching,
//!    unreadable usage is the worst case ([`UNREADABLE_USAGE`]) and the policy decides. Then
//!    argument matching (ADR-0009
//!    phase 2, [`Pipeline::arg_taint`]): on a tainted run, for every call when a loaded
//!    policy reads `context.args_contain_untrusted` or `context.untrusted_args`
//!    ([`PolicyEngine::reads_arg_taint`]) and otherwise for a call to a destructive tool,
//!    every argument not pinned by an `equals` or `one_of` constraint is fingerprinted and
//!    looked up in the run's span index (`RunState::find_spans`), once per distinct
//!    fingerprint and with at most [`attenuo_audit::MAX_SEQS_PER_PROBE`] results each; the
//!    hits are `context.untrusted_args` and the record's `labels.untrusted_args`. At most
//!    [`MAX_ARG_PROBES`] fingerprints are looked up for a call, those of the arguments with the
//!    fewest first; an argument that does not fit counts as untrusted, and an unreadable index
//!    makes every unpinned argument untrusted (SR-91).
//! 3. **Approval.** A granted, unexpired approval for this call (same run, same calling hop's
//!    lease, same call hash) whose holder binding the request proves (the DPoP key or TLS
//!    client certificate of the request that asked for it, if any; ADR-0027) is taken from the
//!    lease store and marked consumed (`ApprovalStore::take_approval`); Cedar then sees
//!    `context.approval.present` and `by`. With tenancy on the approval is only read here, and
//!    taken once the policy has allowed the call, so that nothing is taken while the call waits
//!    for its turn (`turns`). If another call took it meanwhile, the call is decided again
//!    without it. A granted one the request does not prove the
//!    binding of denies the call with `approval_invalid` and stays granted.
//!    When the call presents a signed approval token ([`CallContext::approval_token`]), that
//!    token decides instead: its signature, `typ` and `exp` must verify under the issuer key,
//!    its `chain_id`, `lease`, `ch` and `cnf` (`jkt` or `x5t#S256`) must be the call's run, the
//!    calling hop's lease, the call hash and the hop's proved binding, and the approval it
//!    names (`jti`) is taken by id (`ApprovalStore::take_approval_by_id`), which checks the
//!    approval's binding again. A token that fails any of this, or
//!    names an approval that is consumed, declined, expired or bound to a dead lease, denies
//!    the call with `approval_invalid` before the policy runs (with tenancy on also after it,
//!    when another call took the approval meanwhile).
//! 4. **Policy.** `PolicyEngine::authorize_labelled`: the capability stage (including the
//!    limit check: a call that would take any matching counter past its `max` is denied with
//!    `budget_exhausted`, before Cedar), then Cedar, with the run's labels as
//!    `context.session`, the budget figures as `context.budget` and the run usage as
//!    `context.usage`. A deny through
//!    `@obligation("approval")` forbids only is `approval_required`.
//!    Such a call opens an approval only for a request that proves exactly the binding the
//!    lease store recorded for the hop's token (`LeaseRegistry::lease_cnf`, ADR-0033); a PEP's
//!    unsigned AuthZEN chain for a bound hop, or for a hop whose lease predates the record, is
//!    denied `approval_holder_required` instead, and steps 6 and 7 open nothing for it.
//! 5. **Charge.** For an allowed call that matched limits, every counter is re-checked and
//!    charged in one store transaction (`RunLimits::charge`), so concurrent calls cannot
//!    overspend: if one spent first, the decision becomes `budget_exhausted`; if the store
//!    fails, `budget_error`. The run-usage counters of a destructive call are charged in the
//!    same transaction; usage never refuses, and a failed charge of usage alone leaves the
//!    decision as it is (with a diagnostic). Denied calls are never charged. From the budget
//!    read in step 2 to this charge, a call that matches a limited hop or keeps run usage
//!    holds its run's lock (`Pipeline::run_guard`), so a policy over `context.usage` or
//!    `context.budget`, which the charge does not re-check, sees what every earlier call of
//!    the run charged (SR-55).
//! 6. **Audit.** A [`DecisionRecord`] is appended to the hash-chained log, and its id is the
//!    decision id returned to the caller. If the append fails the call is denied with
//!    `audit_error`: an action that cannot be recorded does not happen. An approval taken for
//!    the call is given back when the call is not allowed or its record cannot be written, so
//!    it is spent exactly when an allowed decision that names it is in the log. A charge made
//!    in step 5 is refunded the same way when the append fails (`RunLimits::refund`).
//! 7. **Pending approval.** For `approval_required`, a pending approval is stored (or the
//!    pending one for the same call reused) and an `approval_request` record appended; the
//!    caller gets its id and expiry ([`PipelineDecision::approval`]).
//!
//! After an allowed mediated call returns, [`Pipeline::record_result`] appends a
//! `tool_result` record and, for an untrusted result, labels the run and adds the result's
//! fingerprints (taken by [`ServerAuthorizer`] before the result is relayed) to the run's span
//! index; if any of these fails, the proxy withholds the result (`label_error`).
//!
//! The chain is assumed to be verified already (token signature, structure, expiry).
//!
//! [`Authorizer`]: attenuo_proxy::Authorizer
//! [`PolicyEngine::tracks_usage`]: attenuo_policy::PolicyEngine::tracks_usage
//! [`PolicyEngine::reads_arg_taint`]: attenuo_policy::PolicyEngine::reads_arg_taint
//! [`CallContext::approval_token`]: attenuo_proxy::CallContext::approval_token
//! [`DecisionRecord`]: attenuo_core::DecisionRecord

mod authorizer;
mod budgets;
mod labels;
mod pipeline;
pub(crate) mod quarantine;
mod shared_policy;
pub(crate) mod turns;
mod usage;
mod windows;

pub(crate) use authorizer::{stop_replaced, stop_replaced_kept, InForceCheck, TENANT_CHANGED};
pub use authorizer::{ServerAuthorizer, VERIFIED_TOKENS_CAPACITY, VERIFIED_TOKEN_MAX_BYTES};
pub use budgets::{
    budget_json, BudgetView, CounterSource, LimitHit, StatedBudget, StatedLimit, MAX_STATED_LIMITS,
};
pub use labels::{
    untrusted_args_json, ArgTaint, RunLabels, MAX_ARG_PROBES, MAX_UNTRUSTED_ARG_ENTRIES,
};
pub(crate) use pipeline::KeptCall;
#[cfg(test)]
pub(crate) use pipeline::KEY_UNAVAILABLE_DIAGNOSTIC;
#[cfg(test)]
pub(crate) use pipeline::SHORT_TEXTS;
pub(crate) use pipeline::{issued_here, CHAIN_NOT_ISSUED_DETAIL};
pub use pipeline::{
    Pipeline, PipelineDecision, DIAG_TENANT_QUOTA_EXCEEDED, DIAG_TOO_MANY_PENDING_APPROVALS,
    REASON_AUDIT_ERROR, REASON_CHAIN_NOT_ISSUED, REASON_DECISION_WAIT_EXCEEDED,
    REASON_KEY_UNAVAILABLE, REASON_LABEL_ERROR, REASON_LEASE_ERROR, REASON_LEASE_EXPIRED,
    REASON_LEASE_REVOKED, REASON_LEASE_UNKNOWN,
};
pub use shared_policy::SharedPolicy;
pub use usage::{result_digest, usage_json, UNREADABLE_USAGE};
pub use windows::UNREADABLE_WINDOW;

/// Unit tests: bind the registered lease of every hop of `chain` to the chain it is issued
/// for, as the issuer does, and return the chain.
#[cfg(test)]
pub(crate) fn bind_hops<S>(
    leases: &S,
    chain: attenuo_core::DelegationChain,
) -> attenuo_core::DelegationChain
where
    S: attenuo_audit::LeaseRegistry + ?Sized,
{
    for (hop, binding) in chain.hops.iter().zip(chain.prefix_digests()) {
        leases.bind(&hop.lease, &binding).unwrap();
    }
    chain
}

#[cfg(test)]
mod arg_taint_tests;
/// Run limits in the pipeline (ADR-0010). The multi-hop, concurrent and HTTP-level cases are
/// in `tests/run_limits.rs`; these use the pipeline directly, with a store or a log that can
/// be made to fail.
#[cfg(test)]
mod budget_tests;
/// Whole decisions and results that wait for a turn.
#[cfg(test)]
pub(crate) mod decision_turn_tests;
/// Runs that have read more than their span index holds.
#[cfg(test)]
mod index_incomplete_tests;
/// The place of the comparison with the issued chain, and its log line.
#[cfg(test)]
mod issued_tests;
#[cfg(test)]
mod outbound_tests;
#[cfg(test)]
mod outcome_unknown_tests;
#[cfg(test)]
mod recheck_tests;
#[cfg(test)]
mod run_lock_tests;
#[cfg(test)]
mod sealed_records_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod undo_tests;
#[cfg(test)]
mod usage_tracking_tests;

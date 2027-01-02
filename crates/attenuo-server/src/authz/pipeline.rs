//! [`Pipeline`]: the decision pipeline, steps 1 to 7 of the [module docs](super).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;
use std::time::Instant;

use attenuo_audit::{
    Approval, ApprovalLabel, ApprovalState, ApprovalTake, AuditSink, ChainOptions, ChangeUnit,
    ChargeOutcome, Holder, LeaseCnf, RecordedChanges, RunLabel, TenantLeaseStore, TwoStep,
};
use attenuo_core::fingerprint::{
    fingerprints_up_to, pinned_arguments, Fingerprint, TakenFingerprints,
};
use attenuo_core::limits::{
    charges_for, MAX_LIMIT, REASON_BUDGET_ERROR, REASON_BUDGET_EXHAUSTED, REASON_LIMIT_ARG_INVALID,
};
use attenuo_core::{
    chain_id_of, ApprovalInfo, BudgetCharge, Charge, Decision, DecisionRecord, DelegationChain,
    LeaseId, LimitKind, OutputLabel, RecordBudget, RecordKind, RecordLabels, ResultCall,
    ResultInfo, TenantId, ToolCall, UntrustedArg, UntrustedKind, OTHER_METHOD,
    REASON_APPROVAL_DECLINED, REASON_APPROVAL_HOLDER_REQUIRED, REASON_APPROVAL_INVALID,
    REASON_APPROVAL_REQUESTED, REASON_UPSTREAM_MESSAGES_WITHHELD,
};
use attenuo_policy::{
    ApprovalContext, ArgLabels, BudgetContext, BudgetRefusal, CallLabels, PolicyEngine,
    SessionLabels, UsageContext,
};
use attenuo_proxy::{otel_int, ApprovalTicket, CallContext, DeclinedApproval, Room, Stage};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::metrics::{ExhaustedAt, Metrics, RefundSource};

use super::budgets::{distinct_step, read_counters};
use super::quarantine::{retry_undo, Quarantine, UndoKind};
use super::turns::{Asker, Held, NoTurn, RunLock, Turns};
use super::usage::{micros, record_usage, run_usage_charges, UsageInputs};
use super::windows::{read_windows, user_stripe, USER_LOCK_STRIPES};
mod recheck;
pub(crate) use recheck::KeptCall;

use super::{
    ArgTaint, BudgetView, CounterSource, LimitHit, RunLabels, SharedPolicy, MAX_ARG_PROBES,
    MAX_UNTRUSTED_ARG_ENTRIES, UNREADABLE_USAGE,
};

/// Reason code: a lease in the chain (or an ancestor of one) was revoked.
pub const REASON_LEASE_REVOKED: &str = "lease_revoked";
/// Reason code: a lease in the chain has expired.
pub const REASON_LEASE_EXPIRED: &str = "lease_expired";
/// Reason code: a lease in the chain is not in the registry (fail closed).
pub const REASON_LEASE_UNKNOWN: &str = "lease_unknown";
/// Reason code: the leases of the chain are live, and this chain is not the one the server
/// issued them for ([`Pipeline::check_leases`]).
pub const REASON_CHAIN_NOT_ISSUED: &str = "chain_not_issued";
/// What a refusal with [`REASON_CHAIN_NOT_ISSUED`] says to the caller. It does not say which
/// hop differs; the server's log does.
pub(crate) const CHAIN_NOT_ISSUED_DETAIL: &str =
    "the chain is not the one this server issued for its leases";
/// Reason code: the lease registry could not be read (fail closed).
pub const REASON_LEASE_ERROR: &str = "lease_error";
/// Reason code: with tenancy on, the call waited `[limits] decision_wait_seconds` for its turn,
/// or for the calls of its run before it, and was not decided.
pub const REASON_DECISION_WAIT_EXCEEDED: &str = "decision_wait_exceeded";
/// Reason code: the decision could not be written to the audit log (fail closed).
pub const REASON_AUDIT_ERROR: &str = "audit_error";
/// The keys the tenant's records are sealed with cannot be used, so the call is denied
/// (ADR-0040 section 4). The denial is recorded, with its header only while they cannot.
pub const REASON_KEY_UNAVAILABLE: &str = crate::error::ENCRYPTION_KEY_UNAVAILABLE;
/// The one diagnostic of a call that is denied since its tenant's keys cannot be used.
pub(crate) const KEY_UNAVAILABLE_DIAGNOSTIC: &str =
    "the keys that the records of the audit log are \
    sealed with cannot be used; the server's log says more under the decision id";
/// What a diagnostic says of a store's `e`, which the server's log has. Why a key cannot be used,
/// and which key it is, is for the operator only.
pub(super) fn told(e: &attenuo_audit::AuditError) -> String {
    if e.is_key_unusable() {
        "a key that stored values are sealed with cannot be used".into()
    } else {
        e.to_string()
    }
}
/// Reason code: a result's `tool_result` record or the run's label could not be written, so
/// the result is withheld (ADR-0009).
pub const REASON_LABEL_ERROR: &str = attenuo_proxy::REASON_LABEL_ERROR;
/// The diagnostic of a gated call whose run already has
/// [`attenuo_audit::MAX_PENDING_APPROVALS_PER_RUN`] approvals pending (SR-92): the call is
/// denied `approval_required` with no approval to grant, as when the store fails.
pub const DIAG_TOO_MANY_PENDING_APPROVALS: &str = "too many pending approvals for this run";
/// The diagnostic of a gated call whose tenant already holds its quota of pending approvals
/// (`max_pending_approvals`, ADR-0039 section 8): the call is denied `approval_required` with
/// no approval to grant, as for [`DIAG_TOO_MANY_PENDING_APPROVALS`]. The error code
/// `tenant_quota_exceeded` itself.
pub const DIAG_TENANT_QUOTA_EXCEEDED: &str = crate::error::TENANT_QUOTA_EXCEEDED;

/// The result of running the pipeline once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineDecision {
    /// Allow or deny.
    pub decision: Decision,
    /// The reason code the record and any denial carry, such as `policy_allow`, `policy_deny`,
    /// `budget_exhausted` or `audit_error`.
    pub reason: String,
    /// Id of the audit record. When the append failed this id is not in the log.
    pub decision_id: Uuid,
    /// Audit sequence number of the record, if it was written.
    pub audit_seq: Option<u64>,
    /// Ids of the Cedar policies that determined the decision. Empty for a capability denial, a
    /// default deny, or a call refused before the policy ran (a lease or approval-token problem).
    pub policy_ids: Vec<String>,
    /// `Some("platform")` when the platform guard denied the call (ADR-0039 section 5,
    /// `attenuo_policy::Outcome::policy_source`), as the record says; `None` otherwise.
    pub policy_source: Option<String>,
    /// Human-readable details for the record: policy evaluation errors and lease, label, usage
    /// and approval problems.
    pub diagnostics: Vec<String>,
    /// For `approval_required`: the pending approval stored for the call. `None` otherwise,
    /// or when it could not be stored or recorded (the diagnostics say why).
    pub approval: Option<ApprovalTicket>,
    /// For `approval_declined` (ADR-0029): the declined approval that blocks asking again,
    /// and when the block ends. `None` otherwise.
    pub declined: Option<DeclinedApproval>,
    /// For an allowed call that consumed an approval: its id and `by` (`user` or `operator`).
    pub consumed_approval: Option<(Uuid, String)>,
    /// The consumed approval was presented as a signed approval token.
    pub approval_by_token: bool,
    /// The run limits that matched the call, as Cedar saw them (ADR-0010). The default when
    /// none matched or the call was decided before the budget was read.
    pub budget: BudgetContext,
    /// For `budget_exhausted`: the limit that was hit.
    pub limit: Option<LimitHit>,
    /// For an allowed call that matched limits: what it charged (the record's `budget`).
    pub charged: Option<RecordBudget>,
    /// The arguments that count as untrusted: they matched the run's span index, or were not
    /// looked up (the record's `labels.untrusted_args`). Empty when none do.
    pub untrusted_args: Vec<UntrustedArg>,
    /// How many more arguments do and have no entry there (`labels.untrusted_args_left_out`).
    pub untrusted_args_left_out: u64,
    /// The run has read more than its span index holds (`labels.index_incomplete`).
    pub index_incomplete: bool,
    /// For a call to a destructive tool: the run's usage of it before the call, as Cedar saw
    /// it (the record's `usage`). `None` for any other tool, or when the call was decided
    /// before usage was read.
    pub usage: Option<UsageContext>,
}

impl PipelineDecision {
    /// Whether the call is allowed.
    pub fn is_allow(&self) -> bool {
        self.decision.is_allow()
    }
}

/// Lease check, policy evaluation and audit, in that order.
pub struct Pipeline {
    pub(super) policy: Arc<SharedPolicy>,
    pub(super) leases: Arc<dyn TenantLeaseStore>,
    audit: Arc<dyn AuditSink>,
    /// Change units over `leases` and `audit`: a decision's charge and the approval it takes,
    /// an approval's creation, and a result's labels commit with their records
    /// ([`Pipeline::with_recorded`]).
    recorded: Arc<dyn RecordedChanges>,
    /// The store cannot record U+0000 (Postgres): a rejection record gets the caller's server
    /// and tool names without it ([`Pipeline::with_nul_free_rejections`]).
    nul_free_rejections: bool,
    metrics: Arc<Metrics>,
    /// `[approvals] ttl_seconds`.
    approval_ttl: time::Duration,
    /// `[approvals] decline_blocks_retry_seconds` (ADR-0029): how long a declined approval
    /// blocks asking again for the same call by the same holder. Zero is off.
    decline_block: time::Duration,
    /// Checks presented approval tokens: the issuer's public keys, `iss` and `aud`. `None`
    /// refuses every presented token (`approval_invalid`).
    approval_verifier: Option<crate::issuer_keys::VerifierSource>,
    /// The lease store and the audit log are the same database file, so the synced append of
    /// a decision also makes its `sum` charge durable: the charge leaves its sync to the
    /// append (one `fsync` per call instead of a synced charge then an append, and under load
    /// the append's group commit shares it). See [`RunLimits::charge_sync_deferred`].
    pub(super) charge_sync_on_append: bool,
    /// Serialises, per delegation run, the decisions whose policy input includes run usage or
    /// budget figures, from reading those figures to charging them (SR-55). See
    /// `Pipeline::run_guard`.
    run_locks: Box<[RunLock]>,
    /// The tenant whose stores the pipeline holds ([`Pipeline::with_tenant`]): the run and
    /// user lock stripes are hashed with it, so two tenants' runs of one id, or users of one
    /// issuer and subject, do not share a lock by name.
    tenant: TenantId,
    /// The same for every run of one originating user, for calls that keep a per-user window
    /// (run limits phase 3), taken after the run's lock. See `Pipeline::run_guard`.
    user_locks: Box<[RunLock]>,
    /// With turns, the places for the tenant's results and messages being recorded: see
    /// [`records_at_once`].
    records: Option<Arc<tokio::sync::Semaphore>>,
    /// The turns of policy work with tenancy on, one line for every tenant's pipeline
    /// ([`super::turns`]). `None`: no line.
    turns: Option<Arc<Turns>>,
    /// `[approvals.notify]`: told about each new pending approval; it only queues.
    approval_notifier: Option<crate::notify::NotifierHandle>,
    /// `[telemetry]`: the key of the subject digest on the exported `attenuo.decide` span
    /// ([`crate::telemetry::SubjectDigest`]); `None` when telemetry is off.
    subject_digest: Option<crate::telemetry::SubjectDigest>,
    /// Tests: run between the run-state stage and the policy stage, in a decision and for each
    /// tool of an action search.
    #[cfg(test)]
    pub(crate) mid_decision_hook: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// `[logging] redact_subjects`: how the decision and rejection log lines name the user.
    subject_log: attenuo_proxy::SubjectLog,
    /// Tests: run once a decision's records are written, before the re-check after the
    /// append. See [`Pipeline::set_after_append_hook`].
    #[cfg(test)]
    after_append_hook: Mutex<Option<AfterAppendHook>>,
    /// Changes the store keeps that their audit record does not show, refused here (see
    /// [`Quarantine`]).
    quarantine: Arc<Quarantine>,
}

/// A hook of [`Pipeline::set_after_append_hook`].
#[cfg(test)]
type AfterAppendHook = Box<dyn Fn(&PipelineDecision) + Send + Sync>;

/// The lookups [`Pipeline::arg_taint`] makes for a call: one probe per distinct fingerprint of
/// the arguments that are looked up, with those that carry it (SR-91).
#[derive(Debug, Default)]
pub(super) struct ArgProbes<'a> {
    /// The distinct fingerprints, in first-seen order.
    pub(super) probes: Vec<Fingerprint>,
    /// For each probe, the arguments that carry it, the one with the fewest fingerprints first.
    pub(super) owners: Vec<Vec<&'a str>>,
    /// Every unpinned argument with at least one fingerprint, or text that was not read, looked
    /// up or not, in argument order.
    pub(super) fingerprinted: Vec<&'a str>,
    /// Those that are not looked up, in argument order: too large, or without room in the
    /// bound of the call. Never clean: nothing is known of them.
    pub(super) too_large: Vec<&'a str>,
    /// `(argument, fingerprint)` pairs of the arguments that are looked up, a fingerprint that
    /// two arguments share counted twice. At most [`MAX_ARG_PROBES`].
    pub(super) pairs: usize,
}

/// The probes of `call`'s arguments not in `pinned`.
///
/// Each argument is fingerprinted up to [`MAX_ARG_PROBES`]. One that has more, or text past
/// what is read of a value ([`fingerprints_up_to`]), is not looked up. The others are taken
/// from the one with the fewest fingerprints to the one with the most, at equal numbers in the
/// order of their names, while their sum stays within [`MAX_ARG_PROBES`]; from the first that
/// does not fit on, none is looked up. So the choice does not depend on the order the arguments
/// come in, and a short argument is looked up beside a long one.
///
/// The bound limits the lookups and what they return, not the fingerprinting, whose cost is
/// that of the request body (SR-99); the fingerprints kept meanwhile are those of the arguments
/// that can still fit.
pub(super) fn arg_probes<'a>(call: &'a ToolCall, pinned: &BTreeSet<String>) -> ArgProbes<'a> {
    let mut out = ArgProbes::default();
    let mut fit: BTreeMap<(usize, &str), Vec<Fingerprint>> = BTreeMap::new();
    // The first argument, in the order above, that has no room. None after it has.
    let mut full: Option<(usize, &str)> = None;
    for (name, value) in &call.arguments {
        if pinned.contains(name) {
            continue;
        }
        let taken = fingerprints_up_to(value, MAX_ARG_PROBES);
        if taken.cut {
            out.fingerprinted.push(name);
            out.too_large.push(name);
            continue;
        }
        if taken.list.is_empty() {
            continue;
        }
        out.fingerprinted.push(name);
        let rank = (taken.list.len(), name.as_str());
        if full.is_some_and(|f| rank > f) {
            out.too_large.push(name);
            continue;
        }
        out.pairs += rank.0;
        fit.insert(rank, taken.list);
        while out.pairs > MAX_ARG_PROBES {
            let Some((last, _)) = fit.pop_last() else {
                break;
            };
            out.pairs -= last.0;
            out.too_large.push(last.1);
            full = Some(last);
        }
    }
    out.too_large.sort_unstable();
    let mut slot: HashMap<Fingerprint, usize> = HashMap::new();
    for ((_, name), fps) in fit {
        for f in fps {
            let i = *slot.entry(f).or_insert_with(|| {
                out.probes.push(f);
                out.owners.push(Vec::new());
                out.probes.len() - 1
            });
            out.owners[i].push(name);
        }
    }
    out
}

/// The most bytes of text in the arguments of a short call, or in a short result ([`is_short`]).
pub(crate) const SHORT_TEXTS: usize = 16 * 1024;

/// Whether the texts and names in `values`, the arguments of a call say, have at most
/// [`SHORT_TEXTS`] bytes. To compare them, or to take their fingerprints, takes no more memory
/// than what carried them may hold anyway, so it waits for nobody.
fn is_short<'a>(values: impl IntoIterator<Item = &'a serde_json::Value>) -> bool {
    use serde_json::Value;

    /// What is left of `room` after the texts in `value`, if anything.
    fn after(value: &Value, room: usize) -> Option<usize> {
        match value {
            Value::String(s) => room.checked_sub(s.len()),
            Value::Array(all) => all.iter().try_fold(room, |room, v| after(v, room)),
            Value::Object(all) => all.iter().try_fold(room, |room, (name, v)| {
                after(v, room.checked_sub(name.len())?)
            }),
            Value::Null | Value::Bool(_) | Value::Number(_) => Some(room),
        }
    }
    let mut values = values.into_iter();
    values
        .try_fold(SHORT_TEXTS, |room, v| after(v, room))
        .is_some()
}

/// The entries of `found` a decision carries, at most [`MAX_UNTRUSTED_ARG_ENTRIES`], in the order
/// of `found`: first the arguments that were not looked up, then an entry of each other argument
/// before a second one of any, so that an argument with many matches keeps no other one out. With
/// them, how many arguments of `found` have no entry.
fn shown_args(found: BTreeSet<UntrustedArg>) -> (Vec<UntrustedArg>, u64) {
    if found.len() <= MAX_UNTRUSTED_ARG_ENTRIES {
        return (found.into_iter().collect(), 0);
    }
    let all = arguments_of(&found);
    let mut ranked: Vec<((bool, usize), UntrustedArg)> = Vec::with_capacity(found.len());
    let mut nth = 0;
    for entry in found {
        // The entries of an argument stand together.
        nth = match ranked.last() {
            Some((_, last)) if last.arg == entry.arg => nth + 1,
            _ => 0,
        };
        ranked.push(((entry.kind != UntrustedKind::Unreadable, nth), entry));
    }
    ranked.sort();
    ranked.truncate(MAX_UNTRUSTED_ARG_ENTRIES);
    let mut shown: Vec<_> = ranked.into_iter().map(|(_, entry)| entry).collect();
    shown.sort();
    let left_out = all - arguments_of(&shown);
    (shown, left_out as u64)
}

/// How many arguments `entries` names.
fn arguments_of<'a>(entries: impl IntoIterator<Item = &'a UntrustedArg>) -> usize {
    let names: BTreeSet<&str> = entries.into_iter().map(|e| e.arg.as_str()).collect();
    names.len()
}

/// How many locks `Pipeline::run_guard` spreads runs over. Two runs that share one only
/// wait for each other's budgeted decisions; correctness needs only that one run always maps
/// to the same lock.
const RUN_LOCK_STRIPES: usize = 64;

#[cfg(test)]
pub(super) const RUN_LOCK_STRIPES_FOR_TESTS: usize = RUN_LOCK_STRIPES;

/// The stripe of a run's lock: SHA-256 of the chain id, and for a tenant other than the
/// default one of `tenant`, a NUL byte and the chain id (the default tenant keeps the stripe it
/// had before tenants). In process only.
pub(super) fn run_stripe(tenant: &TenantId, chain_id: &str, stripes: usize) -> usize {
    let digest = if tenant.is_default() {
        attenuo_core::digest::sha256_bytes(chain_id.as_bytes())
    } else {
        attenuo_core::digest::sha256_bytes(format!("{}\0{chain_id}", tenant.as_str()).as_bytes())
    };
    usize::from_str_radix(&digest[..8], 16).unwrap_or(0) % stripes.max(1)
}

impl Pipeline {
    /// A pipeline over this policy, lease store and audit log, with the default approval TTL and
    /// no approval-token verifier or approval notifier (see the `with_*` methods). When the lease
    /// store and the audit log are the same database file, a `sum` charge leaves its sync to the
    /// decision's append.
    pub fn new(
        policy: Arc<SharedPolicy>,
        leases: Arc<dyn TenantLeaseStore>,
        audit: Arc<dyn AuditSink>,
    ) -> Self {
        let charge_sync_on_append = matches!(
            (leases.sync_file(), audit.sync_file()),
            (Some(a), Some(b)) if a == b
        );
        let recorded: Arc<dyn RecordedChanges> =
            Arc::new(TwoStep::over_tenant(leases.clone(), audit.clone()));
        Self {
            charge_sync_on_append,
            policy,
            leases,
            audit,
            recorded,
            nul_free_rejections: false,
            metrics: Metrics::new(),
            approval_ttl: time::Duration::seconds(
                i64::try_from(crate::config::DEFAULT_APPROVAL_TTL_SECONDS).unwrap_or(i64::MAX),
            ),
            decline_block: time::Duration::ZERO,
            approval_verifier: None,
            run_locks: (0..RUN_LOCK_STRIPES).map(|_| RunLock::default()).collect(),
            tenant: TenantId::default_tenant(),
            user_locks: (0..USER_LOCK_STRIPES).map(|_| RunLock::default()).collect(),
            turns: None,
            records: None,
            approval_notifier: None,
            subject_digest: None,
            subject_log: attenuo_proxy::SubjectLog::clear(),
            #[cfg(test)]
            mid_decision_hook: Mutex::new(None),
            #[cfg(test)]
            after_append_hook: Mutex::new(None),
            quarantine: Arc::new(Quarantine::default()),
        }
    }

    /// How long a call that took an approval whose grant is still being recorded waits for
    /// that record (`[audit] append_timeout_seconds`).
    pub(crate) fn with_decide_wait(mut self, wait: std::time::Duration) -> Self {
        self.quarantine = Arc::new(Quarantine::new(wait));
        self
    }

    /// Use `quarantine` for this pipeline's holds: a tenant other than the default keeps one
    /// for as long as the process runs (`TenantRegistry::quarantine_of`), so a rebuild of its
    /// state for a reload keeps every hold in force (plan PR 8).
    pub(crate) fn with_quarantine(mut self, quarantine: Arc<Quarantine>) -> Self {
        self.quarantine = quarantine;
        self
    }

    /// What this server refuses in memory after an undo failed ([`Quarantine`]).
    pub(crate) fn quarantine(&self) -> &Quarantine {
        &self.quarantine
    }

    /// Tests: run `hook` in every decision once its records are written and before the lease
    /// re-check after the append, with the decision as written. A test revokes a lease there
    /// to land the revocation between the first check and the re-check.
    #[cfg(test)]
    pub fn set_after_append_hook(&self, hook: impl Fn(&PipelineDecision) + Send + Sync + 'static) {
        *self
            .after_append_hook
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(Box::new(hook));
    }

    /// Tests: run the hook set in `mid_decision_hook`, if any.
    #[cfg(test)]
    fn mid_decision(&self) {
        if let Some(hook) = self.mid_decision_hook.lock().unwrap().as_ref() {
            hook();
        }
    }

    /// Hold the run's lock while a decision reads budget or usage figures, evaluates the
    /// policy over them and charges them, so that the next decision of the same run sees what
    /// this one charged (SR-55). The store's charge re-checks token limits on its own, but
    /// nothing re-checks a policy over `context.usage` (a "hard" rule such as
    /// `usage.amount + input.amount > 2000`, or a soft rule that asks on the second call) or
    /// over `context.budget`: without the lock, concurrent calls of one run all read the same
    /// figures and are all allowed. `None` (no lock) for a call that neither matches a token
    /// limit's hop nor keeps run usage, so other calls never wait. A call that keeps a
    /// per-user window (run limits phase 3) also holds its user's lock, taken after the run's
    /// from a separate set of stripes, so a rule over `context.usage.user_window` sees what
    /// every earlier call of the user's other runs charged. The wait for both is one
    /// `run_lock_wait_seconds` observation, and ends at `until` with [`NoTurn`]. In process
    /// only: two servers on one store would not share them (not a supported deployment).
    fn run_guard(
        &self,
        engine: &PolicyEngine,
        chain: &DelegationChain,
        call: &ToolCall,
        until: Option<Instant>,
    ) -> Result<Option<(Held<'_>, Option<Held<'_>>)>, NoTurn> {
        let limited = chain
            .hops
            .iter()
            .any(|h| h.capabilities.iter().any(|c| !c.limits.is_empty()));
        if !limited && usage_inputs(engine, call).is_none() {
            return Ok(None);
        }
        let Some(chain_id) = chain_id_of(chain) else {
            return Ok(None);
        };
        let stripe = run_stripe(&self.tenant, &chain_id, self.run_locks.len());
        let waiting = Instant::now();
        // Run first, then user, from separate arrays: no deadlock and no self-block.
        let run = self.run_locks[stripe].lock(until);
        let both = run.and_then(|run| {
            if !keeps_user_window(engine, call) {
                return Some((run, None));
            }
            let user = user_stripe(&self.tenant, &chain.originating_user, self.user_locks.len());
            let user = self.user_locks[user].lock(until)?;
            Some((run, Some(user)))
        });
        self.metrics.observe_run_lock_wait(waiting.elapsed());
        both.map(Some).ok_or(NoTurn)
    }

    /// Add the originating user's per-user windows (run limits phase 3) to `view`, read from
    /// the lease store at `now`: the window charges go into `view.windows` and the figures into
    /// `view.usage.user_window`, for the kinds a loaded policy reads
    /// ([`PolicyEngine::user_window_kinds`]). Does nothing for a call that keeps no run usage.
    /// An unreadable store gives the worst case for every kept kind, and the policy decides.
    /// The admin dry run uses this when it reads usage from the store.
    pub fn add_user_windows(
        &self,
        engine: &PolicyEngine,
        view: &mut BudgetView,
        chain: &DelegationChain,
        call: &ToolCall,
        now: OffsetDateTime,
    ) {
        let Some(inputs) = usage_inputs(engine, call) else {
            return;
        };
        let amount = inputs.amount;
        let kinds = engine.user_window_kinds().to_vec();
        read_windows(
            self.leases.as_ref(),
            view,
            &chain.originating_user,
            call,
            amount.as_deref(),
            &kinds,
            now,
        );
    }

    /// Accept signed approval tokens that verify under `verifier` (the issuer's own verifier:
    /// its public keys, `iss` and `aud`; or the server's [`crate::issuer_keys::SharedKeys`],
    /// whose keys in force check each token). Without this every presented token is refused.
    pub fn with_approval_verifier(
        mut self,
        verifier: impl Into<crate::issuer_keys::VerifierSource>,
    ) -> Self {
        self.approval_verifier = Some(verifier.into());
        self
    }

    /// The subject digest and the subject log of `other` (the default tenant's pipeline): both
    /// are the platform's, keyed by the start-up key, so every tenant's decisions name a user
    /// the same way in the platform's logs and spans (ADR-0039 section 3).
    pub(crate) fn with_subjects_of(mut self, other: &Pipeline) -> Self {
        self.subject_digest.clone_from(&other.subject_digest);
        self.subject_log = other.subject_log.clone();
        self
    }

    /// How long a pending approval stays usable (`[approvals] ttl_seconds`, default 120 s).
    pub fn with_approval_ttl(mut self, ttl: time::Duration) -> Self {
        self.approval_ttl = ttl;
        self
    }

    /// Refuse, for `block` after a decline, to open a new approval for the same call by the
    /// same hop and holder (`[approvals] decline_blocks_retry_seconds`, ADR-0029): such a call
    /// is denied `approval_declined`. Zero (the default) turns it off.
    pub fn with_decline_block(mut self, block: time::Duration) -> Self {
        self.decline_block = block.max(time::Duration::ZERO);
        self
    }

    /// Queue an `approval.pending` notice for every new pending approval
    /// (`[approvals.notify]`). Queuing never waits on the receiver.
    pub fn with_approval_notifier(mut self, notifier: crate::notify::NotifierHandle) -> Self {
        self.approval_notifier = Some(notifier);
        self
    }

    /// Put a keyed digest of the originating subject on the exported `attenuo.decide` span
    /// (`[telemetry]`, design section 3.3): never the subject itself.
    pub fn with_subject_digest(mut self, digest: crate::telemetry::SubjectDigest) -> Self {
        self.subject_digest = Some(digest);
        self
    }

    /// Write user subjects into log lines as `log` says (`[logging] redact_subjects`). The
    /// audit records keep the subject either way.
    pub fn with_subject_log(mut self, log: attenuo_proxy::SubjectLog) -> Self {
        self.subject_log = log;
        self
    }

    /// How user subjects appear in log lines, for every log site that names one: the
    /// pipeline's, the routes' and, through the authorizer, the proxy's.
    pub fn subject_log(&self) -> &attenuo_proxy::SubjectLog {
        &self.subject_log
    }

    /// Write each change and its records through `recorded` (the server's stores' units:
    /// one transaction on Postgres) instead of the default, which applies each change and
    /// then appends its records. `recorded` must be over the same stores as the pipeline.
    pub fn with_recorded(mut self, recorded: Arc<dyn RecordedChanges>) -> Self {
        self.recorded = recorded;
        self
    }

    /// The tenant of the pipeline's stores (the default tenant unless set): the lock stripes
    /// of its runs and users are hashed with it (`run_stripe`, `user_stripe`).
    pub fn with_tenant(mut self, tenant: TenantId) -> Self {
        self.tenant = tenant;
        self
    }

    /// Take a turn of `turns` for each piece of policy work.
    pub(crate) fn with_turns(mut self, turns: Option<Arc<Turns>>) -> Self {
        self.records = turns
            .as_deref()
            .map(|t| Arc::new(tokio::sync::Semaphore::new(records_at_once(t))));
        self.turns = turns;
        self
    }

    /// A place to record a message of a stream in, for which the message waits as bytes.
    /// `None` without turns.
    pub(crate) async fn room_to_record(&self) -> Option<Room> {
        let places = Arc::clone(self.records.as_ref()?);
        // Never closed.
        Some(Room::new(places.acquire_owned().await))
    }

    /// The line the pipeline takes its turns in.
    pub(crate) fn turns(&self) -> Option<&Arc<Turns>> {
        self.turns.as_ref()
    }

    /// Run `work`, which takes a core for a while and waits for nothing, in a turn of the
    /// tenant's ([`super::turns`]). Blocks until the turn comes: `None` when it has not by
    /// `until`, or when the request that asked has gone. Without tenancy it runs at once.
    pub(crate) fn in_turn<R>(&self, until: Option<Instant>, work: impl FnOnce() -> R) -> Option<R> {
        let Some(turns) = &self.turns else {
            return Some(work());
        };
        let waiting = Instant::now();
        let turn = turns.take(&self.tenant, until, &Asker::current());
        self.metrics.observe_turn_wait(waiting.elapsed());
        let _turn = turn?;
        Some(work())
    }

    /// The turn to work on the texts of `values`, which take many times their bytes in memory
    /// meanwhile, when there is no line for it: without tenancy those that are not
    /// [short](is_short) wait for a turn of a core ([`crate::cpu_turn`]).
    fn turn_of_a_core<'a>(
        &self,
        values: impl IntoIterator<Item = &'a serde_json::Value>,
    ) -> Option<crate::cpu_turn::CpuTurn<'static>> {
        let needed = self.turns.is_none() && !is_short(values);
        needed.then(|| crate::cpu_turn::turns().take())
    }

    /// [`in_turn`](Self::in_turn) for work that is done whether or not its request still waits
    /// for it: the record of `result`, whose call has run. Without tenancy a long one waits for a
    /// turn of a core.
    pub(crate) fn in_turn_to_the_end<R>(
        &self,
        result: &serde_json::Value,
        work: impl FnOnce() -> R,
    ) -> R {
        let turn = self.turns.as_ref().map(|turns| {
            let waiting = Instant::now();
            let turn = turns.take_to_the_end(&self.tenant);
            self.metrics.observe_turn_wait(waiting.elapsed());
            turn
        });
        let core = self.turn_of_a_core([result]);
        let out = work();
        drop((turn, core));
        out
    }

    /// With `on`, a rejection record ([`Pipeline::record_rejection`]) names the caller's
    /// server and tool without the character U+0000, which a Postgres store cannot record
    /// (the request is refused all the same; on SQLite the names are kept as sent).
    pub fn with_nul_free_rejections(mut self, on: bool) -> Self {
        self.nul_free_rejections = on;
        self
    }

    /// Report decisions and audit failures to a shared [`Metrics`] instead of a private one.
    pub fn with_metrics(mut self, metrics: Arc<Metrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// The metrics this pipeline reports to.
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    /// The shared policy engine (for hot reload).
    pub fn policy(&self) -> &Arc<SharedPolicy> {
        &self.policy
    }

    /// The engine in force now: what a caller that runs several stages on its own (the admin
    /// dry run) passes to each, so they all see one policy set.
    pub fn policy_snapshot(&self) -> Arc<PolicyEngine> {
        self.policy.snapshot()
    }

    /// Decide `call` for the agent at the end of `chain`, and record the decision, with the
    /// default [`CallContext`]: no approval token, no binding proved, and a chain that is not
    /// known to be a presented token's own (`token_presented` false). So a call the policy
    /// gates opens an approval only for a lease recorded as bound to nothing (ADR-0033).
    pub fn decide(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        now: OffsetDateTime,
    ) -> PipelineDecision {
        self.decide_with(chain, call, &CallContext::default(), now)
    }

    /// [`decide`](Self::decide) with what the caller knows besides the chain: a presented
    /// approval token and the calling hop's key binding (`cnf.jkt`, when the request proved
    /// possession). The key binding is also stored with a pending approval, so the approval
    /// token a grant returns is bound to the same key.
    pub fn decide_with(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        ctx: &CallContext,
        now: OffsetDateTime,
    ) -> PipelineDecision {
        let span = crate::telemetry::decide_span(call);
        let entered = span.enter();
        let started = Instant::now();
        let out = self.decide_inner(chain, call, ctx, now);
        // Counted as written; a call the re-check stops counts its follow-up record too.
        self.metrics.decision(out.decision.as_str(), &out.reason);
        self.metrics
            .tenant_decision(&self.tenant, out.decision.as_str());
        #[cfg(test)]
        if let Some(hook) = self
            .after_append_hook
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            hook(&out);
        }
        // ADR-0037 section 11: after the append, before the caller forwards or answers.
        let out = self.recheck_after_append(chain, call, out, now, started);
        self.metrics.observe_authorize(started.elapsed());
        drop(entered);
        crate::telemetry::record_decision(&span, &out, chain, self.subject_digest.as_ref());
        out
    }

    /// The policy stage alone: `PolicyEngine::authorize_labelled` (the capability stage, the
    /// catalog, then Cedar) on `engine`, with `labels` as the run's output labels. No lease
    /// check, no audit record, no metrics.
    ///
    /// [`decide`](Self::decide) runs this after the lease check and the label read, on the
    /// snapshot it took first, and the admin dry run (`POST /admin/policies/evaluate`) runs it
    /// on its own snapshot ([`policy_snapshot`](Self::policy_snapshot)), so the two cannot
    /// disagree about what the policy says. With tenancy on it waits for the tenant's turn
    /// with no limit of its own, for as long as its request is there. `None` when the request
    /// has gone: nothing was evaluated.
    pub fn evaluate_policy(
        &self,
        engine: &PolicyEngine,
        chain: &DelegationChain,
        call: &ToolCall,
        labels: &CallLabels,
        now: OffsetDateTime,
    ) -> Option<attenuo_policy::Outcome> {
        self.in_turn(None, || engine.authorize_labelled(chain, call, labels, now))
    }

    /// The list screen (ADR-0011, `[proxy] list_filter = "policy"`): for each of `tools` on
    /// `server`, whether it stays listed for `chain` (`PolicyEngine::screen_tools`). No lease
    /// check, no audit record, no approval, no charge, no run state: a hidden tool that is
    /// called anyway is decided by [`decide`](Self::decide) as before. Hidden entries are
    /// counted by reason. One policy snapshot screens the whole list.
    pub fn screen_tools(
        &self,
        chain: &DelegationChain,
        server: &str,
        tools: &[String],
    ) -> Vec<bool> {
        let engine = self.policy.snapshot();
        // One turn: a list may cost what one decision may. None comes only when the request has
        // gone, and then nobody gets the answer.
        self.in_turn(None, || engine.screen_tools(chain, server, tools))
            .unwrap_or_default()
            .into_iter()
            .map(|verdict| match verdict {
                attenuo_policy::ListScreen::Keep => true,
                attenuo_policy::ListScreen::Hide(reason) => {
                    self.metrics.list_entry_hidden(reason);
                    false
                }
            })
            .collect()
    }

    /// Action search (AuthZEN `POST /access/v1/search/action`): for each of `tools` on
    /// `template.server`, whether [`decide`](Self::decide) would allow `template` with that tool
    /// now, as far as it can be known without acting. The same stages run, on one policy
    /// snapshot: the lease check (a dead lease allows nothing), the run's labels, budget
    /// counters, usage and per-user windows as they are in the store, argument taint, then the
    /// capability stage and Cedar ([`evaluate_policy`](Self::evaluate_policy)).
    ///
    /// Nothing is written: no audit record, no charge, no pending approval, no metrics, and no
    /// approval is looked up or taken, so Cedar sees `context.approval.present = false`. An
    /// approval-gated tool is therefore never in the answer, even when a granted approval for
    /// the exact call is waiting; a decision would take it. Every `true` is what `decide` would
    /// answer for the same call against the same state (it may still deny if the state changes
    /// in between, as when another call spends the last of a run limit).
    ///
    /// `None` when the request that asked has gone before every tool was looked at.
    pub fn would_allow(
        &self,
        engine: &PolicyEngine,
        chain: &DelegationChain,
        template: &ToolCall,
        tools: &[&str],
        now: OffsetDateTime,
    ) -> Option<Vec<bool>> {
        if let Err((reason, _)) = self.check_leases(chain, now) {
            tracing::debug!(reason, "action search: the chain's leases are not live");
            return Some(vec![false; tools.len()]);
        }
        let run = self.run_labels(chain);
        tools
            .iter()
            .map(|tool| {
                let mut call = template.clone();
                call.tool = (*tool).to_string();
                let mut budget = self.budget_view(engine, chain, &call);
                self.add_user_windows(engine, &mut budget, chain, &call, now);
                let mut session = run.session.clone();
                let args = self.arg_taint(engine, chain, &call, &mut session);
                #[cfg(test)]
                self.mid_decision();
                if args.no_turn {
                    return None;
                }
                let labels = CallLabels {
                    session,
                    args: args.context,
                    approval: ApprovalContext::default(),
                    budget: budget.context,
                    usage: budget.usage.unwrap_or_default(),
                };
                let o = self.evaluate_policy(engine, chain, &call, &labels, now)?;
                Some(o.decision.is_allow())
            })
            .collect()
    }

    fn decide_inner(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        ctx: &CallContext,
        now: OffsetDateTime,
    ) -> PipelineDecision {
        // One policy set for the whole decision (A-8): every stage below reads `engine`, so a
        // reload that lands meanwhile cannot mix its policies with the old ones.
        let engine = self.policy.snapshot();
        let engine = engine.as_ref();
        // Stage timings: one `Instant::now()` per boundary (see `Stage`).
        let t0 = Instant::now();
        let leases = crate::telemetry::stage_span!("attenuo.lease_check").in_scope(|| {
            let leases = self.check_leases(chain, now);
            if let Err((reason, _)) = &leases {
                tracing::Span::current().record("attenuo.reason", *reason);
            }
            leases
        });
        let t1 = Instant::now();
        let mut policy_time = None;
        let mut record_labels = RecordLabels::default();
        let mut label_sources = Vec::new();
        // The record id is fixed first: a taken approval names the decision that consumed it.
        let decision_id = Uuid::new_v4();
        // The approval the call takes, its charge and its record commit together (one
        // transaction on Postgres; on SQLite each write applies at once, as before units).
        let mut unit = self.recorded.begin_change();
        let mut taken: Option<Approval> = None;
        // A granted approval of another holder this call was refused (ADR-0027).
        let mut refused_approval: Option<String> = None;
        let mut budget = BudgetView::default();
        // Held from the budget read to the charge (SR-55).
        // With tenancy on, this wait and the one for a turn end together at `until`.
        let until = self.turns.as_ref().map(|t| t0 + t.wait());
        let (leases, run_guard) = match leases {
            Ok(()) => match self.run_guard(engine, chain, call, until) {
                Ok(guard) => (Ok(()), guard),
                Err(NoTurn) => (Err((REASON_DECISION_WAIT_EXCEEDED, Vec::new())), None),
            },
            refused => (refused, None),
        };
        // Who decided, when the platform guard did: set only from the policy's outcome.
        let mut policy_source: Option<String> = None;
        let (mut decision, mut reason, mut policy_ids, mut diagnostics) = match leases {
            Err((reason, detail)) => (Decision::Deny, reason.to_string(), Vec::new(), detail),
            Ok(()) => {
                let (run, args) =
                    crate::telemetry::stage_span!("attenuo.run_state").in_scope(|| {
                        let mut run = self.run_labels(chain);
                        budget = self.budget_view(engine, chain, call);
                        self.add_user_windows(engine, &mut budget, chain, call, now);
                        let args = self.arg_taint_by(until, engine, chain, call, &mut run.session);
                        run.record.index_incomplete = run.session.index_incomplete;
                        (run, args)
                    });
                tracing::Span::current().record("attenuo.tainted", run.session.tainted);
                let mut diagnostics = Vec::new();
                record_labels = run.record;
                record_labels.untrusted_args = args.record;
                record_labels.untrusted_args_left_out = args.left_out;
                label_sources = run.sources;
                // Leases are live, so a granted approval for this exact call may be used: the
                // one a presented token names, or else the one the identical retry finds.
                // Only by a request that proved the holder binding the approval was asked for
                // with (ADR-0027).
                let holder = holder_of(ctx);
                let call_hash = call.call_hash();
                let named = ctx
                    .approval_token
                    .as_deref()
                    .map(|token| self.presented(chain, &call_hash, token, holder, now))
                    .transpose();
                let mut labels = CallLabels {
                    session: run.session,
                    args: args.context,
                    approval: ApprovalContext::default(),
                    budget: budget.context.clone(),
                    usage: budget.usage.unwrap_or_default(),
                };
                let mut evaluate = |approval: Option<&Approval>| {
                    labels.approval = approved_by(approval);
                    #[cfg(test)]
                    self.mid_decision();
                    crate::telemetry::stage_span!("attenuo.policy")
                        .in_scope(|| {
                            if args.no_turn {
                                return None;
                            }
                            self.in_turn(until, || {
                                engine.authorize_labelled(chain, call, &labels, now)
                            })
                        })
                        .unwrap_or_else(no_turn)
                };
                let decided = named.and_then(|named| {
                    let wanted = Wanted {
                        chain,
                        call_hash: &call_hash,
                        named: named.as_deref(),
                        holder,
                        decision_id,
                        now,
                    };
                    if self.turns.is_none() {
                        taken = self.take(&*unit, &wanted, &mut diagnostics)?;
                        return Ok(evaluate(taken.as_ref()));
                    }
                    // With turns the approval is only looked at before the wait, and taken
                    // once the policy has said yes: a take holds the unit's transaction open,
                    // and no wait for a turn may come inside that.
                    let mut found = self.look(&wanted, &mut diagnostics)?;
                    let mut looked_again = false;
                    loop {
                        let o = evaluate(found.as_ref());
                        let Some(seen) = found.take() else {
                            // One more look before a new approval is asked for: it may have
                            // been granted while the call waited.
                            let asks = o.reason == attenuo_policy::REASON_APPROVAL_REQUIRED;
                            if asks && !looked_again {
                                looked_again = true;
                                found = self.look(&wanted, &mut diagnostics)?;
                                if found.is_some() {
                                    continue;
                                }
                            }
                            return Ok(o);
                        };
                        if !o.decision.is_allow() {
                            return Ok(o);
                        }
                        if let Some(a) = self.take(&*unit, &wanted, &mut diagnostics)? {
                            if approved_by(Some(&a)) == approved_by(Some(&seen)) {
                                taken = Some(a);
                                return Ok(o);
                            }
                            Self::give_back_in(&*unit, &a, decision_id);
                        }
                        // Another call took it meanwhile. Decide again with what there is
                        // now, and the second time with none: never with one not taken. The
                        // unit starts anew, so that it has no transaction open either.
                        unit = self.recorded.begin_change();
                        if !looked_again {
                            looked_again = true;
                            found = self.look(&wanted, &mut diagnostics)?;
                        }
                    }
                });
                match decided {
                    Err(refusal) => {
                        tracing::info!(detail = ?refusal.detail, "approval refused");
                        diagnostics.push(refusal.detail);
                        refused_approval = refusal.approval;
                        diagnostics.extend(run.error);
                        diagnostics.extend(args.error);
                        diagnostics.extend(budget.usage_error.clone());
                        (
                            Decision::Deny,
                            REASON_APPROVAL_INVALID.to_string(),
                            Vec::new(),
                            diagnostics,
                        )
                    }
                    Ok(o) => {
                        policy_time = Some(t1.elapsed());
                        diagnostics.extend(o.diagnostics);
                        diagnostics.extend(run.error);
                        diagnostics.extend(args.error);
                        diagnostics.extend(budget.usage_error.clone());
                        policy_source = o.policy_source;
                        (o.decision, o.reason, o.policy_ids, diagnostics)
                    }
                }
            }
        };
        let mut limit = (reason == REASON_BUDGET_EXHAUSTED)
            .then(|| budget.hit.clone())
            .flatten();
        // Where the limit was met, for `budget_exhausted_total`.
        let mut exhausted_at = ExhaustedAt::Check;
        // Charge an allowed call against every matching limit, re-checking in the store's
        // transaction: a concurrent call may have spent the budget since it was read.
        let mut charged: Option<RecordBudget> = None;
        // Something was charged, a limit or run usage: refunded if the append fails.
        let mut any_charged = false;
        // The charge left its sync to the decision's append (see `charge_sync_on_append`).
        let mut sync_on_append = false;
        if decision.is_allow() && !(budget.charges.is_empty() && budget.windows.is_empty()) {
            let id = decision_id.to_string();
            let charge_span = crate::telemetry::stage_span!("attenuo.charge");
            let charging = charge_span.enter();
            // Per-user windows go in the same transaction (run limits phase 3).
            let defer = self.charge_sync_on_append;
            let outcome = unit
                .charge_windowed(&id, &budget.charges, &budget.windows, now, defer)
                .map(|(outcome, owed)| {
                    sync_on_append = owed;
                    outcome
                });
            if matches!(outcome, Ok(ChargeOutcome::Exhausted { .. })) {
                charge_span.record("attenuo.budget.exhausted_at", "charge");
            }
            drop(charging);
            match outcome {
                Ok(ChargeOutcome::Charged { used_after }) => {
                    any_charged = true;
                    for c in budget.charges.iter().filter(|c| !c.usage) {
                        self.metrics.budget_charged(c.kind);
                    }
                    let limits: Vec<BudgetCharge> = budget
                        .charges
                        .iter()
                        .zip(used_after)
                        .filter(|(c, _)| !c.usage)
                        .map(|(c, used_after)| BudgetCharge {
                            hop: c.hop,
                            cap: c.cap,
                            kind: c.kind,
                            arg: c.arg.clone(),
                            used_after,
                            max: c.max,
                        })
                        .collect();
                    charged = (!limits.is_empty()).then_some(RecordBudget {
                        charged: limits,
                        refused: None,
                    });
                }
                Ok(ChargeOutcome::Exhausted {
                    index,
                    used,
                    before,
                    requested,
                }) => {
                    exhausted_at = ExhaustedAt::Charge;
                    let c = &budget.charges[index];
                    let hit = LimitHit::of(c, used, before, requested);
                    diagnostics.push(hit.detail());
                    limit = Some(hit);
                    (decision, reason, policy_ids) = (
                        Decision::Deny,
                        REASON_BUDGET_EXHAUSTED.to_string(),
                        Vec::new(),
                    );
                    policy_source = None;
                }
                Err(e) if budget.charges.iter().all(|c| c.usage) => {
                    // Only run usage: it is a policy input, not a limit, so the decision
                    // stands (design 3.4 denies only calls a limit applies to). The next read
                    // of an unreadable store sees the worst case (see `budget_view`).
                    tracing::error!(error = %e, "run usage could not be charged; deciding anyway");
                    diagnostics.push(format!("run usage could not be charged: {}", told(&e)));
                }
                Err(e) => {
                    tracing::error!(error = %e, "budget counters could not be charged; denying");
                    diagnostics.push(format!(
                        "budget counters could not be charged: {}",
                        told(&e)
                    ));
                    (decision, reason, policy_ids) =
                        (Decision::Deny, REASON_BUDGET_ERROR.to_string(), Vec::new());
                    policy_source = None;
                }
            }
        }
        // The charge is committed: the run's next decision may read the figures. Where the
        // charge commits with the record (Postgres), only once the unit commits, below.
        let run_guard = if self.recorded.atomic() {
            run_guard
        } else {
            drop(run_guard);
            None
        };
        // An approval is spent only by a call it let through.
        if !decision.is_allow() {
            if let Some(a) = taken.take() {
                Self::give_back_in(&*unit, &a, decision_id);
            }
        }
        // ADR-0033: the policy gates the call, and the request did not prove the binding of
        // the hop's token (a PEP's unsigned chain for a bound hop). No approval is opened or
        // joined, so the hop's own approval has no unbound twin.
        if reason == attenuo_policy::REASON_APPROVAL_REQUIRED
            && self.holder_refusal(chain, ctx, &mut diagnostics)
        {
            (decision, reason) = (Decision::Deny, REASON_APPROVAL_HOLDER_REQUIRED.to_string());
        }
        // ADR-0029: the policy gates the call, and its holder had the same call declined less
        // than `decline_block` ago. No new approval is opened; the call is refused as such.
        let declined = (reason == attenuo_policy::REASON_APPROVAL_REQUIRED)
            .then(|| self.declined_block(chain, call, holder_of(ctx), now, &mut diagnostics))
            .flatten();
        if declined.is_some() {
            (decision, reason) = (Decision::Deny, REASON_APPROVAL_DECLINED.to_string());
        }
        let consumed_approval = taken.as_ref().map(|a| {
            let by = a
                .approver
                .as_ref()
                .map(|p| p.method.by())
                .unwrap_or_default()
                .to_string();
            (Uuid::parse_str(&a.id).unwrap_or_default(), by)
        });

        let mut record =
            DecisionRecord::new(now, decision, reason, chain, call, policy_ids.clone())
                .with_labels(record_labels.clone());
        record.id = decision_id;
        record.policy_source.clone_from(&policy_source);
        let approval_by_token = consumed_approval.is_some() && ctx.approval_token.is_some();
        if let Some((id, by)) = &consumed_approval {
            let mut info = ApprovalInfo::new(*id);
            info.by = Some(by.clone());
            info.presented = approval_by_token.then(|| "token".to_string());
            record.approval = Some(info);
        } else if let Some(id) = &refused_approval {
            // The record names the approval the call was refused, with no `by`: it was not used.
            record.approval = Some(ApprovalInfo::new(Uuid::parse_str(id).unwrap_or_default()));
        } else if let Some(d) = &declined {
            // The record names the declined approval and when the block ends.
            let mut info = ApprovalInfo::new(d.approval_id);
            info.blocked_until = Some(d.blocked_until);
            record.approval = Some(info);
        }
        record.budget = charged.clone();
        if record.reason == REASON_BUDGET_EXHAUSTED {
            // Which limit refused the call and what it asked for (nothing was charged).
            if let Some(hit) = &limit {
                record.budget = Some(RecordBudget {
                    charged: Vec::new(),
                    refused: Some(hit.to_record()),
                });
            }
        }
        record.usage = budget
            .usage
            .as_ref()
            .map(|u| record_usage(u, &budget.windows));
        // For the log line of a call whose record cannot say it.
        let decided = record.reason.clone();
        // The record moves into the log; the entry hands it back, so it is never cloned. A
        // deferred `sum` charge is durable once this synced append returns, before the call is
        // answered or forwarded; if the append fails, the charge is refunded below.
        let t2 = Instant::now();
        let mut applied = false;
        let appended = crate::telemetry::stage_span!("attenuo.audit_append").in_scope(|| {
            let opts = ChainOptions {
                synced: sync_on_append,
                ..ChainOptions::default()
            };
            let appended = unit
                .commit_with(vec![record], opts)
                .map_err(|f| {
                    applied = f.applied;
                    f.error
                })
                .and_then(|mut entries| {
                    entries.pop().ok_or_else(|| {
                        attenuo_audit::AuditError::Storage("no entry for the record".into())
                    })
                });
            if let Ok(entry) = &appended {
                tracing::Span::current().record("attenuo.audit.seq", otel_int(entry.seq));
            }
            appended
        });
        let append_time = t2.elapsed();
        drop(run_guard);
        self.metrics.observe_audit_append(append_time);
        self.metrics.note_audit_append(&appended);
        let lease_time = t1 - t0;
        self.metrics.observe_stage(Stage::LeaseCheck, lease_time);
        if let Some(d) = policy_time {
            self.metrics.observe_stage(Stage::Policy, d);
        }
        self.metrics.observe_stage(Stage::AuditAppend, append_time);
        tracing::debug!(
            lease_check_us = micros(lease_time),
            policy_us = policy_time.map(micros),
            audit_append_us = micros(append_time),
            "decision stages"
        );
        // The denial of a call that was not decided, or whose decision is in no record.
        let undecided = |reason: &str, audit_seq, diagnostics| PipelineDecision {
            decision: Decision::Deny,
            reason: reason.into(),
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
        };
        // As that, for a tenant whose keys cannot be used: which call it was, what the policy and
        // the limits said of it, and why the keys failed when that is known here, are in the
        // server's log only. `decided` is the reason the call would have had. Debug-formatted as in the line "decision" below.
        // The log is in the clear and the tenant's records are not, so no value of the call's
        // arguments goes into it: of the limit neither the amount asked for nor what was used,
        // and of the diagnostics, in which a policy's error can quote one, their number.
        let told_nobody = diagnostics.len();
        let without_keys = |reason: &str, audit_seq, error: Option<&attenuo_audit::AuditError>| {
            let limit = limit.as_ref();
            let limit = limit.map(|l| (l.kind, l.hop, l.cap, l.arg.as_deref(), l.max));
            tracing::warn!(
                decision_id = %decision_id,
                seq = audit_seq,
                reason,
                ?decided,
                policy_ids = ?policy_ids,
                policy_source = ?policy_source,
                limit = ?limit,
                subject = ?self.subject_log.show(&chain.originating_user.subject),
                agent = ?chain.current_agent().map(|a| a.0.as_str()).unwrap_or(""),
                server = ?call.server,
                tool = ?call.tool,
                diagnostics = told_nobody,
                error = error.map(tracing::field::display),
                "a call was denied while the keys of its records cannot be used"
            );
            undecided(reason, audit_seq, vec![KEY_UNAVAILABLE_DIAGNOSTIC.into()])
        };
        match appended {
            // A denial recorded without the tenant's keys: what the call was refused for is in
            // no record, so it is not told either.
            Ok(entry) if entry.is_header_only() => {
                without_keys(&entry.record.reason, Some(entry.seq), None)
            }
            Ok(entry) => {
                // Of a sealed entry the record is its clear header: the kind, the decision and
                // the reason. What else is told below comes from the call itself.
                let record = entry.record;
                if let Some(hit) = limit
                    .as_ref()
                    .filter(|_| record.reason == REASON_BUDGET_EXHAUSTED)
                {
                    self.metrics.budget_exhausted(hit.kind, exhausted_at);
                    crate::telemetry::record_exhausted(hit.kind, exhausted_at);
                }
                if let Some((_, by)) = &consumed_approval {
                    self.metrics.approval_consumed(by);
                }
                if declined.is_some() {
                    self.metrics.approval_reask_refused();
                }
                if !record_labels.untrusted_args.is_empty() {
                    self.metrics.taint_match(record.decision.is_allow());
                }
                if record_labels.index_incomplete {
                    self.metrics.index_incomplete(record.decision.is_allow());
                }
                // Subject, agent, server and tool come from the caller: Debug-format them so
                // a newline cannot forge a log line (SR-18).
                tracing::info!(
                    decision = ?record.decision,
                    reason = ?record.reason,
                    subject = ?self.subject_log.show(&chain.originating_user.subject),
                    agent = ?chain.current_agent().map(|a| a.0.as_str()).unwrap_or(""),
                    server = ?call.server,
                    tool = ?call.tool,
                    seq = entry.seq,
                    "decision"
                );
                let approval = (record.reason == attenuo_policy::REASON_APPROVAL_REQUIRED)
                    .then(|| {
                        self.request_approval(
                            chain,
                            call,
                            holder_of(ctx),
                            decision_id,
                            &policy_ids,
                            &record_labels,
                            label_sources,
                            now,
                            &mut diagnostics,
                        )
                    })
                    .flatten();
                PipelineDecision {
                    decision: record.decision,
                    reason: record.reason,
                    decision_id,
                    audit_seq: Some(entry.seq),
                    policy_ids,
                    policy_source,
                    diagnostics,
                    approval,
                    declined,
                    consumed_approval,
                    approval_by_token,
                    budget: budget.context,
                    limit,
                    charged,
                    untrusted_args: record_labels.untrusted_args,
                    untrusted_args_left_out: record_labels.untrusted_args_left_out,
                    index_incomplete: record_labels.index_incomplete,
                    usage: budget.usage,
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "audit append failed; denying");
                self.metrics.audit_append_error();
                // ADR-0037 section 10: a record that may be in the log keeps its charge and
                // its approval; only a record confirmed absent gives them back. A unit that
                // wrote nothing (Postgres) has nothing to give back.
                if applied && e.may_be_in_log() {
                    self.keep_unsettled(decision_id, any_charged, taken.is_some());
                } else if applied {
                    if let Some(a) = &taken {
                        self.give_back(a, decision_id);
                    }
                    if any_charged {
                        self.refund_unrecorded(decision_id, now);
                    }
                }
                if e.is_key_unusable() {
                    // The record needs its content sealed, and the call may not go on without
                    // it: the denial of the call is recorded in its place.
                    return match self.record_no_key(chain, call, decision_id, now) {
                        Ok(seq) => without_keys(REASON_KEY_UNAVAILABLE, Some(seq), Some(&e)),
                        Err(_) => without_keys(REASON_AUDIT_ERROR, None, Some(&e)),
                    };
                }
                // The latch's seqs are for the operator's log, not for callers: they get the
                // fixed text the routes answer with.
                if matches!(e, attenuo_audit::AuditError::SingleWriterLatched { .. }) {
                    diagnostics.push(format!(
                        "audit append failed: {}",
                        crate::error::AUDIT_SINGLE_WRITER_LATCHED_DETAIL
                    ));
                } else {
                    diagnostics.push(format!("audit append failed: {e}"));
                }
                PipelineDecision {
                    budget: budget.context,
                    untrusted_args: record_labels.untrusted_args,
                    untrusted_args_left_out: record_labels.untrusted_args_left_out,
                    index_incomplete: record_labels.index_incomplete,
                    usage: budget.usage,
                    ..undecided(REASON_AUDIT_ERROR, None, diagnostics)
                }
            }
        }
    }

    /// Record that `call` was denied since the tenant's keys cannot be used, as decision
    /// `decision_id`: with its header only while they cannot, and in full, sealed, when they can
    /// again. The seq of its entry.
    fn record_no_key(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        decision_id: Uuid,
        now: OffsetDateTime,
    ) -> Result<u64, attenuo_audit::AuditError> {
        let reason = REASON_KEY_UNAVAILABLE;
        let mut record = DecisionRecord::new(now, Decision::Deny, reason, chain, call, Vec::new());
        record.id = decision_id;
        let appended = self.metrics.time_audit_append(|| self.audit.append(record));
        match appended {
            Ok(entry) => Ok(entry.seq),
            Err(e) => {
                tracing::error!(error = %e, "the denial of a call without keys was not recorded");
                self.metrics.audit_append_error();
                Err(e)
            }
        }
    }

    /// Take the approval `wanted` may use, marking it consumed by its decision: the one its
    /// token names, or else the granted one for the exact call (ADR-0009) that its holder
    /// satisfies (ADR-0027). A store error means no approval (fail closed) and a diagnostic,
    /// or a refusal when a token was presented. `Err` (the decision is then
    /// `approval_invalid`) when the call has a granted approval that was asked for with a
    /// holder binding this request did not prove: it is left granted for its holder, and the
    /// call is not gated again, so no second approval is asked for.
    fn take(
        &self,
        unit: &dyn ChangeUnit,
        wanted: &Wanted<'_>,
        diagnostics: &mut Vec<String>,
    ) -> Result<Option<Approval>, ApprovalRefusal> {
        let Some((chain_id, lease)) = wanted.hop() else {
            return Ok(None);
        };
        let (call_hash, holder, now) = (wanted.call_hash, wanted.holder, wanted.now);
        let by = wanted.decision_id.to_string();
        let took = match wanted.named {
            Some(id) => unit.take_approval_by_id(id, &chain_id, lease, call_hash, holder, &by, now),
            None => unit.take_approval(&chain_id, lease, call_hash, holder, &by, now),
        };
        match took {
            Ok(ApprovalTake::Consumed(a)) => self.settle_taken(*a, now).map(Some),
            Ok(ApprovalTake::Nothing) => self.nothing_usable(wanted),
            Ok(ApprovalTake::OtherHolder(id)) => Err(ApprovalRefusal::other_holder(id)),
            Err(e) => Self::unreadable(wanted, &e, diagnostics),
        }
    }

    /// The approval [`take`](Self::take) would take now, read and not taken. The answer is the
    /// same but for what only a take can tell: that the hop's lease is live, and that the
    /// grant's record is written.
    fn look(
        &self,
        wanted: &Wanted<'_>,
        diagnostics: &mut Vec<String>,
    ) -> Result<Option<Approval>, ApprovalRefusal> {
        let Some((chain_id, lease)) = wanted.hop() else {
            return Ok(None);
        };
        let read = match wanted.named {
            Some(id) => self
                .leases
                .approval(id)
                .map(|a| a.into_iter().collect::<Vec<_>>()),
            None => {
                self.leases
                    .approvals_for_call(&chain_id, wanted.call_hash, ApprovalState::Granted)
            }
        };
        let rows = match read {
            Ok(rows) => rows,
            Err(e) => return Self::unreadable(wanted, &e, diagnostics),
        };
        match Approval::to_take(&rows, &chain_id, lease, wanted.holder, wanted.now) {
            Ok(Some(a)) => Ok(Some(a.clone())),
            Ok(None) => self.nothing_usable(wanted),
            Err(id) => Err(ApprovalRefusal::other_holder(id)),
        }
    }

    /// No approval `wanted` may use: none is used, or the presented token is refused.
    fn nothing_usable(&self, wanted: &Wanted<'_>) -> Result<Option<Approval>, ApprovalRefusal> {
        let Some(id) = wanted.named else {
            return Ok(None);
        };
        let state = match self.leases.approval(id) {
            Ok(Some(a)) if a.is_expired(wanted.now) => {
                self.metrics.approval_expired();
                "expired".to_string()
            }
            Ok(Some(a)) => a.state.as_str().to_string(),
            Ok(None) => "unknown".to_string(),
            Err(_) => "unreadable".to_string(),
        };
        Err(
            format!("approval `{id}` cannot be used (state: {state}; or its lease is not live)")
                .into(),
        )
    }

    /// The approvals could not be read or taken: fails closed.
    fn unreadable(
        wanted: &Wanted<'_>,
        e: &attenuo_audit::AuditError,
        diagnostics: &mut Vec<String>,
    ) -> Result<Option<Approval>, ApprovalRefusal> {
        let detail = format!("approval store unreadable: {}", told(e));
        if wanted.named.is_some() {
            tracing::error!(error = %e, "approval store unreadable; refusing the approval token");
            return Err(detail.into());
        }
        tracing::error!(error = %e, "approval store unreadable; deciding without approval");
        diagnostics.push(detail);
        Ok(None)
    }

    /// An approval just taken may be used only once its grant is in the audit log: wait for a
    /// grant still being recorded ([`Quarantine::await_decided`]), then refuse one whose
    /// grant or request was not recorded ([`Quarantine::approval_held`]). A refused approval
    /// stays consumed by this (denied) decision, so it cannot be taken again either.
    ///
    /// The wait runs inside the decision, with the run's lock stripe (and the user's, for a
    /// call that keeps a per-user window) held: other budgeted calls of that run, and of runs
    /// that share the stripe, wait too, for at most `[audit] append_timeout_seconds`. It only
    /// happens when a call takes an approval in the moment between its grant and the grant's
    /// record. If the grant's record is appended after the wait ran out, the approval stays
    /// spent by this refused call (fail closed): the agent asks again.
    fn settle_taken(&self, a: Approval, now: OffsetDateTime) -> Result<Approval, ApprovalRefusal> {
        if !self.quarantine.await_decided(&a.id) {
            tracing::error!(
                approval = %a.id,
                "an approval was taken while its grant was being recorded, and the record did \
                 not come in time; refusing it"
            );
            return Err(format!(
                "approval `{}` cannot be used: its grant was not recorded in time",
                a.id
            )
            .into());
        }
        if self.quarantine.approval_held(&a.id, now) {
            tracing::error!(approval = %a.id, "refusing an approval whose grant or request was not recorded");
            return Err(format!(
                "approval `{}` cannot be used: its grant or its request was not recorded",
                a.id
            )
            .into());
        }
        Ok(a)
    }

    /// The id of the approval a presented approval token names, after checking the token (see
    /// the module docs, step 3). `Err` is the reason it was refused, for the diagnostics; the
    /// decision is then `approval_invalid`.
    fn presented(
        &self,
        chain: &DelegationChain,
        call_hash: &str,
        token: &str,
        holder: Holder<'_>,
        now: OffsetDateTime,
    ) -> Result<String, ApprovalRefusal> {
        let verifier = self
            .approval_verifier
            .as_ref()
            .ok_or("approval tokens are not accepted here (no issuer key to check them with)")?
            .current();
        let claims = verifier
            .verify_approval(token, now)
            .map_err(|e| format!("approval token refused: {e}"))?;
        let (Some(chain_id), Some(hop)) = (chain_id_of(chain), chain.hops.last()) else {
            return Err("chain has no hops".into());
        };
        claims
            .check_binding(
                &chain_id,
                &hop.lease.0,
                call_hash,
                proved_cnf(holder).as_ref(),
            )
            .map_err(|e| ApprovalRefusal {
                detail: e.to_string(),
                // A genuine token of another holder: the record names its approval.
                approval: matches!(e, attenuo_token::ApprovalMismatch::Key)
                    .then(|| claims.jti.clone()),
            })?;
        Ok(claims.jti)
    }

    /// The run limits that match `call` and what their counters hold (ADR-0010), and for a
    /// destructive tool the run's usage of it (design section 3.5; only when the engine tracks
    /// usage, [`PolicyEngine::tracks_usage`]), read without charging
    /// anything. Fails closed: an argument a limit cannot count refuses the call with
    /// `limit_arg_invalid`, counters that cannot be read refuse it with `budget_error` (usage
    /// counters too, when a limit matched; with no limit, unreadable usage is the worst case,
    /// [`UNREADABLE_USAGE`], and the policy decides), and a call that would
    /// take any limit counter past its `max` is refused with `budget_exhausted`. The admin dry
    /// run (`POST /admin/policies/evaluate`) uses this too.
    pub fn budget_view(
        &self,
        engine: &PolicyEngine,
        chain: &DelegationChain,
        call: &ToolCall,
    ) -> BudgetView {
        self.budget_view_from(engine, chain, call, CounterSource::Store)
    }

    /// [`budget_view`](Self::budget_view) with the counters read from `source`: the lease store
    /// ([`CounterSource::Store`], what `budget_view` does), or a stated run
    /// ([`CounterSource::Stated`], the admin dry run's `budget` block), which never touches the
    /// store. The matching limits, the limit check and the figures are the same code either
    /// way, so a stated run is refused with `budget_exhausted` exactly when a stored one
    /// holding the same counters would be.
    pub fn budget_view_from(
        &self,
        engine: &PolicyEngine,
        chain: &DelegationChain,
        call: &ToolCall,
        source: CounterSource<'_>,
    ) -> BudgetView {
        let refused = |limited: bool, reason: &str, detail: String| BudgetContext {
            limited,
            refusal: Some(BudgetRefusal {
                reason: reason.to_string(),
                detail,
            }),
            ..BudgetContext::default()
        };
        let mut charges = match charges_for(chain, call) {
            Ok(c) => c,
            Err(e) => {
                return BudgetView {
                    context: refused(true, REASON_LIMIT_ARG_INVALID, e.to_string()),
                    ..BudgetView::default()
                }
            }
        };
        let limited = !charges.is_empty();
        let keeps_usage = match (usage_inputs(engine, call), chain_id_of(chain)) {
            (Some(inputs), Some(chain_id)) => {
                charges.extend(run_usage_charges(&LeaseId::new(chain_id), call, &inputs));
                true
            }
            _ => false,
        };
        if charges.is_empty() {
            return BudgetView::default();
        }
        let read = match source {
            CounterSource::Store => read_counters(self.leases.as_ref(), &charges),
            CounterSource::Stated(stated) => Ok(stated.counters(&charges)),
        };
        let (used, counts) = match read {
            Ok(u) => u,
            Err(e) if !limited => {
                // Only run usage: no limit to enforce, so the policy decides on the worst case.
                tracing::error!(error = %e, "run usage unreadable; deciding on the worst case");
                return BudgetView {
                    charges,
                    usage: Some(UNREADABLE_USAGE),
                    usage_error: Some(format!(
                        "run usage unreadable, worst case assumed: {}",
                        told(&e)
                    )),
                    ..BudgetView::default()
                };
            }
            Err(e) => {
                tracing::error!(error = %e, "budget counters unreadable; denying the call");
                return BudgetView {
                    context: refused(
                        limited,
                        REASON_BUDGET_ERROR,
                        format!("budget counters unreadable: {}", told(&e)),
                    ),
                    charges,
                    usage: None,
                    usage_error: None,
                    hit: None,
                    windows: Vec::new(),
                };
            }
        };
        let left = |c: &Charge, u: u64| i64::try_from(c.max.saturating_sub(u)).unwrap_or(i64::MAX);
        let figure = |u: u64| i64::try_from(u.min(MAX_LIMIT)).unwrap_or(i64::MAX);
        let mut context = BudgetContext {
            limited,
            ..BudgetContext::default()
        };
        let mut usage = keeps_usage.then(UsageContext::default);
        let mut hit = None;
        // `distinct`: values new to a limit earlier in this call, per (hop, capability).
        let mut new_values: Vec<((usize, usize), u64)> = Vec::new();
        for ((c, &u), &count) in charges.iter().zip(&used).zip(&counts) {
            if c.usage {
                let usage = usage.get_or_insert_with(UsageContext::default);
                match c.kind {
                    LimitKind::Calls => usage.calls = figure(u),
                    LimitKind::Sum => usage.amount = figure(u),
                    LimitKind::CallsPer | LimitKind::Distinct => usage.destination_seen |= u > 0,
                }
                continue;
            }
            // What the limit's counter holds and what this charge adds to it. For `distinct`,
            // `u` says whether the value was seen; the counter is the limit's count of values.
            let (held, adds) = match c.kind {
                LimitKind::Distinct => distinct_step(&mut new_values, c, u, count),
                _ => (u, c.amount),
            };
            match c.kind {
                LimitKind::Calls => {
                    context.calls_remaining = context.calls_remaining.min(left(c, u))
                }
                LimitKind::Sum => {
                    context.amount_remaining = context.amount_remaining.min(left(c, u))
                }
                LimitKind::CallsPer | LimitKind::Distinct => context.destination_new &= u == 0,
            }
            if hit.is_none() && held.checked_add(adds).is_none_or(|n| n > c.max) {
                // The record's figures: for `distinct`, the count before the call and how
                // many of the call's values for this limit are new to it; else as charged.
                let (before, requested) = match c.kind {
                    LimitKind::Distinct => {
                        let new = charges
                            .iter()
                            .zip(&used)
                            .filter(|(o, &seen)| {
                                !o.usage
                                    && o.kind == LimitKind::Distinct
                                    && (o.hop, o.cap) == (c.hop, c.cap)
                                    && seen == 0
                            })
                            .count();
                        (count, u64::try_from(new).unwrap_or(u64::MAX))
                    }
                    _ => (held, adds),
                };
                hit = Some(LimitHit::of(c, held, before, requested));
            }
        }
        if let Some(h) = &hit {
            context.refusal = Some(BudgetRefusal {
                reason: REASON_BUDGET_EXHAUSTED.to_string(),
                detail: h.detail(),
            });
        }
        BudgetView {
            charges,
            usage,
            usage_error: None,
            context,
            hit,
            windows: Vec::new(),
        }
    }

    /// Refund the charge of a decision whose record could not be written, so a budget is spent
    /// exactly when an allowed decision that charged it is in the log. A failed refund leaves
    /// the budget spent (fails closed) and is logged.
    fn refund_unrecorded(&self, decision_id: Uuid, now: OffsetDateTime) {
        match self.leases.refund(&decision_id.to_string(), now) {
            Ok(_) => self.metrics.budget_refunded(RefundSource::AuditError),
            Err(e) => {
                tracing::error!(error = %e, decision = %decision_id, "could not refund an unrecorded charge")
            }
        }
    }

    /// A decision whose record may be in the log ([`attenuo_audit::AuditError::OutcomeUnknown`]):
    /// denied, and what it charged and the approval it took are kept (ADR-0037 section 10).
    /// Counted, and logged with the decision id, so that an operator can reconcile it: look
    /// the record up (`GET /admin/audit/records/{decision_id}`), and refund the charge
    /// (`POST /admin/budgets/refund`) when it is not in the log once that is final: after a
    /// later synced commit or a WAL checkpoint on that file, or a restart with no other
    /// process holding it open (until then WAL recovery may bring the record back).
    fn keep_unsettled(&self, decision_id: Uuid, charged: bool, approval: bool) {
        self.metrics.audit_outcome_unknown();
        tracing::error!(
            decision = %decision_id,
            charged,
            approval,
            "audit append outcome unknown; denying, and keeping the charge and the approval"
        );
    }

    /// Remove a pending approval whose `approval_request` record could not be written. It is
    /// held ([`Quarantine::hold_approval`]) before the removal is tried, so that no call
    /// takes or joins it and no one decides it while the removal runs, and the hold stays
    /// whether the removal works or not (a removed approval has nothing left to refuse). If
    /// the removal fails, the hold is shown on `/readyz` until the approval expires, and the
    /// failure is logged and counted (`undo_failed_total{kind="approval_request"}`).
    fn drop_unrecorded_request(&self, stored: &Approval, now: OffsetDateTime) {
        self.quarantine
            .hold_approval(&stored.id, stored.expires_at, false, now);
        #[cfg(test)]
        self.quarantine
            .run_hook(super::quarantine::HookPoint::BeforeRequestUndo);
        if let Err((e, tries)) = retry_undo(|| self.leases.remove_approval(&stored.id)) {
            self.quarantine
                .hold_approval(&stored.id, stored.expires_at, true, now);
            self.metrics.undo_failed(UndoKind::ApprovalRequest);
            tracing::error!(
                approval = %stored.id,
                error = %e,
                tries,
                expires_at = %stored.expires_at,
                "could not remove a pending approval whose request was not recorded; it is \
                 refused in memory until it expires or the server restarts"
            );
        }
    }

    /// Undo a take, in the decision's unit, for a decision that did not go through.
    fn give_back_in(unit: &dyn ChangeUnit, approval: &Approval, decision_id: Uuid) {
        if let Err(e) = unit.restore_approval(&approval.id, &decision_id.to_string()) {
            // The approval stays spent: the user approves again. Fails closed.
            tracing::error!(error = %e, approval = %approval.id, "could not give an approval back");
        }
    }

    /// Undo a take for a decision whose unit did not commit with its record.
    fn give_back(&self, approval: &Approval, decision_id: Uuid) {
        if let Err(e) = self
            .leases
            .restore_approval(&approval.id, &decision_id.to_string())
        {
            // The approval stays spent: the user approves again. Fails closed.
            tracing::error!(error = %e, approval = %approval.id, "could not give an approval back");
        }
    }

    /// Whether a call the policy gates must not open or join an approval for the last hop of
    /// `chain`, because the request did not prove the binding (`cnf`) of that hop's token
    /// (ADR-0033). The lease store records the binding of every lease issued since schema
    /// version 8 (`LeaseRegistry::record_cnf`):
    ///
    /// - recorded: the request must prove exactly it, member and thumbprint, or prove nothing
    ///   for a bearer token. A request with the hop's token always does; a PEP's unsigned
    ///   chain proves nothing, so it is refused for a bound hop;
    /// - not recorded (a lease issued before the upgrade): refused unless the chain is that
    ///   of a presented token (`ctx.token_presented`), whose request proved what the token
    ///   has. The default is "not presented", so a caller that does not say is refused (fail
    ///   safe);
    /// - a store error: refused unless `ctx.token_presented`, asked as before then.
    ///
    /// `true` adds the reason to `diagnostics`. One store read, only for a gated call.
    fn holder_refusal(
        &self,
        chain: &DelegationChain,
        ctx: &CallContext,
        diagnostics: &mut Vec<String>,
    ) -> bool {
        // A chain with no hops opens no approval (`request_approval`).
        let Some(hop) = chain.hops.last() else {
            return false;
        };
        let holder = holder_of(ctx);
        let detail = match self.leases.lease_cnf(&hop.lease) {
            Ok(LeaseCnf::Recorded(cnf)) if holder.proves(cnf.as_ref()) => return false,
            Ok(LeaseCnf::Recorded(Some(c))) => format!(
                "the hop's token is bound to a {}, which this request did not prove; no \
                 approval is opened for it: the hop asks with its own token",
                match c {
                    attenuo_token::Confirmation::Jkt(_) => "DPoP key",
                    attenuo_token::Confirmation::X5tS256(_) => "TLS client certificate",
                }
            ),
            Ok(LeaseCnf::Recorded(None)) => "the hop's token is bound to nothing, and this \
                 request proved a binding; no approval is opened"
                .to_string(),
            Ok(LeaseCnf::Unrecorded) if !ctx.token_presented => "the hop's lease was issued \
                 before this server recorded token bindings, so a chain without its token \
                 cannot tell whether it is bound; no approval is opened: the hop asks with \
                 its own token"
                .to_string(),
            Ok(LeaseCnf::Unrecorded) => return false,
            Err(e) if !ctx.token_presented => {
                tracing::error!(error = %e, "token binding of the hop unreadable; no approval for an unsigned chain");
                format!("the hop's token binding is unreadable ({e}); no approval is opened")
            }
            Err(e) => {
                tracing::warn!(error = %e, "token binding of the hop unreadable; the request proved its own");
                return false;
            }
        };
        diagnostics.push(detail);
        true
    }

    /// The block a declined approval puts on asking again for `call` (ADR-0029), when
    /// `decline_block` is set: the most recent decline of an approval of this run for this
    /// call hash, asked for by the same hop (its lease) with exactly the holder binding
    /// `holder` proves ([`Holder::is_holder_of`]), whose `decided_at` is less than
    /// `decline_block` before `now`. One read of the run's declined approvals for the call
    /// hash (an index lookup in SQLite); a repeat refused here writes nothing, so asking again
    /// while blocked cannot grow it. A store error, logged, noted in the diagnostics and
    /// counted in `approvals_decline_lookup_errors_total`, is no block: the call is gated as before, and a person still has to approve it.
    fn declined_block(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        holder: Holder<'_>,
        now: OffsetDateTime,
        diagnostics: &mut Vec<String>,
    ) -> Option<DeclinedApproval> {
        if self.decline_block <= time::Duration::ZERO {
            return None;
        }
        let (chain_id, hop) = (chain_id_of(chain)?, chain.hops.last()?);
        let declined = match self.leases.approvals_for_call(
            &LeaseId::new(chain_id),
            &call.call_hash(),
            ApprovalState::Declined,
        ) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(error = %e, "declined approvals unreadable; asking as before");
                self.metrics.approval_decline_lookup_error();
                diagnostics.push(format!("declined approvals unreadable: {}", told(&e)));
                return None;
            }
        };
        declined
            .iter()
            .filter(|a| a.lease == hop.lease && holder.is_holder_of(a))
            .filter_map(|a| {
                let until = a.decided_at?.saturating_add(self.decline_block);
                (until > now).then_some((until, a))
            })
            .max_by_key(|(until, _)| *until)
            .map(|(until, a)| DeclinedApproval {
                approval_id: Uuid::parse_str(&a.id).unwrap_or_default(),
                blocked_until: until,
            })
    }

    /// Store a pending approval for a call the policy gated (or find the pending one for the
    /// same call) and record an `approval_request` for a new one. `None`, with a diagnostic,
    /// when either write fails: the call stays gated, with no approval to grant.
    #[allow(clippy::too_many_arguments)]
    fn request_approval(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        holder: Holder<'_>,
        decision_id: Uuid,
        policy_ids: &[String],
        record_labels: &RecordLabels,
        labels: Vec<ApprovalLabel>,
        now: OffsetDateTime,
        diagnostics: &mut Vec<String>,
    ) -> Option<ApprovalTicket> {
        let (chain_id, hop) = (chain_id_of(chain)?, chain.hops.last()?);
        let call_hash = call.call_hash();
        let wanted = Approval {
            id: Uuid::new_v4().to_string(),
            chain_id: LeaseId::new(chain_id),
            lease: hop.lease.clone(),
            call_hash: call_hash.clone(),
            server: call.server.clone(),
            tool: call.tool.clone(),
            arguments: serde_json::to_value(&call.arguments).unwrap_or_default(),
            labels,
            untrusted_args: record_labels.untrusted_args.clone(),
            untrusted_args_left_out: record_labels.untrusted_args_left_out,
            index_incomplete: record_labels.index_incomplete,
            decision_id: decision_id.to_string(),
            chain: chain.clone(),
            created_at: now,
            // The store lowers this to the lease's expiry; the token's own expiry bounds it too.
            expires_at: (now + self.approval_ttl).min(hop.expires_at),
            state: ApprovalState::Pending,
            approver: None,
            decided_at: None,
            consumed_by: None,
            jkt: holder.jkt.map(str::to_owned),
            x5t_s256: holder.x5t_s256.map(str::to_owned),
        };
        // The approval and its request record commit together (one transaction on
        // Postgres). A call that joins a pending approval writes nothing.
        let unit = self.recorded.begin_change();
        let (stored, created) = match unit.create_approval(&wanted) {
            Ok(v) => v,
            // SR-92: the run has as many approvals waiting as an operator is asked to follow.
            Err(e @ attenuo_audit::AuditError::TooManyPendingApprovals { .. }) => {
                tracing::warn!(error = %e, "pending approval refused: too many for this run");
                diagnostics.push(DIAG_TOO_MANY_PENDING_APPROVALS.to_string());
                return None;
            }
            // The tenant holds its quota of pending approvals: the same answer as SR-92's.
            Err(e @ attenuo_audit::AuditError::TenantQuotaExceeded { .. }) => {
                tracing::warn!(error = %e, "pending approval refused: the tenant is at its quota");
                diagnostics.push(DIAG_TENANT_QUOTA_EXCEEDED.to_string());
                return None;
            }
            Err(e) => {
                tracing::error!(error = %e, "pending approval could not be stored");
                diagnostics.push(format!(
                    "pending approval could not be stored: {}",
                    told(&e)
                ));
                return None;
            }
        };
        if !created && self.quarantine.approval_held(&stored.id, now) {
            // The pending approval this call would join has no request record behind it.
            diagnostics.push(format!(
                "pending approval `{}` cannot be used: its request was not recorded",
                stored.id
            ));
            return None;
        }
        let approval_id = Uuid::parse_str(&stored.id).ok()?;
        if created {
            let mut record = DecisionRecord::new(
                now,
                Decision::Deny,
                REASON_APPROVAL_REQUESTED,
                chain,
                call,
                policy_ids.to_vec(),
            )
            .with_kind(RecordKind::ApprovalRequest)
            .with_labels(record_labels.clone());
            record.decision_id = Some(decision_id);
            let mut info = ApprovalInfo::new(approval_id);
            info.call_hash = Some(call_hash);
            info.expires_at = Some(stored.expires_at);
            record.approval = Some(info);
            let mut applied = false;
            let committed = self.metrics.time_audit_append(|| {
                unit.commit_with(vec![record], ChainOptions::default())
                    .map_err(|f| {
                        applied = f.applied;
                        f.error
                    })
            });
            if let Err(e) = committed {
                // A request that cannot be recorded is not offered for approval: nothing to
                // drop when the unit wrote nothing (Postgres).
                tracing::error!(error = %e, "approval_request append failed; dropping the approval");
                self.metrics.audit_append_error();
                if applied {
                    self.drop_unrecorded_request(&stored, now);
                }
                diagnostics.push(format!(
                    "approval request could not be recorded: {}",
                    told(&e)
                ));
                return None;
            }
            self.metrics.approval_created();
            if let Some(n) = &self.approval_notifier {
                n.pending(&stored);
            }
        }
        Some(ApprovalTicket {
            approval_id,
            expires_at: stored.expires_at,
        })
    }

    /// The output labels of `chain`'s delegation run (ADR-0009), read from the lease store by
    /// chain id, and whether its span index may lack some of what it has read. Fails closed: a
    /// store error, or a chain with no hops, is a tainted run with no known source and such an
    /// index.
    pub fn run_labels(&self, chain: &DelegationChain) -> RunLabels {
        let unknown = |error: String| RunLabels {
            session: SessionLabels::unknown(),
            record: RecordLabels {
                index_incomplete: true,
                ..RecordLabels::default()
            },
            sources: Vec::new(),
            error: Some(error),
        };
        let Some(chain_id) = chain_id_of(chain) else {
            return unknown("chain has no hops: no run to read labels for".into());
        };
        match self.leases.labels(&LeaseId::new(chain_id)) {
            Ok(labels) => RunLabels {
                session: SessionLabels {
                    index_incomplete: labels.iter().any(|l| l.left_out),
                    ..SessionLabels::from_sources(labels.iter().map(|l| l.source.clone()))
                },
                record: RecordLabels {
                    tainted_by: labels.iter().map(|l| l.seq).collect(),
                    index_incomplete: labels.iter().any(|l| l.left_out),
                    ..RecordLabels::default()
                },
                sources: labels
                    .iter()
                    .map(|l| ApprovalLabel {
                        source: l.source.clone(),
                        seq: l.seq,
                    })
                    .collect(),
                error: None,
            },
            Err(e) => {
                tracing::error!(error = %e, "run taint state unreadable; treating the run as tainted");
                unknown(format!(
                    "taint state unreadable, run treated as tainted: {}",
                    told(&e)
                ))
            }
        }
    }

    /// How the catalog labels the results of `call`'s tool (`output`): untrusted unless the
    /// entry says `trusted`.
    pub fn output_label(&self, call: &ToolCall) -> OutputLabel {
        self.output_label_of(&call.server, &call.tool)
    }

    /// How the catalog labels the results of `tool` on `server` ([`output_label`]).
    ///
    /// [`output_label`]: Self::output_label
    pub fn output_label_of(&self, server: &str, tool: &str) -> OutputLabel {
        self.policy
            .snapshot()
            .effective_attrs(server, tool)
            .map(|a| a.output)
            .unwrap_or_default()
    }

    /// Which arguments of `call` carry a verbatim span of an untrusted result of the run
    /// (ADR-0009 phase 2, design section 3.4). Only on a tainted run (`session.tainted`), and
    /// only for a call to a destructive tool unless some loaded policy reads
    /// `context.args_contain_untrusted` or `context.untrusted_args`
    /// ([`PolicyEngine::reads_arg_taint`]), in which case every call is matched (a fetch of a
    /// URL copied from a result, for example); otherwise nothing matches. Arguments pinned by an
    /// `equals` or `one_of` constraint of a hop that permits the call are skipped (the pin
    /// exemption). Every other argument is fingerprinted as results are
    /// ([`fingerprints_up_to`]) and looked up in the run's span index.
    ///
    /// A fingerprint that several arguments carry is looked up once and reported for each of
    /// them. The store returns at most [`MAX_SEQS_PER_PROBE`] results per fingerprint, lowest
    /// `seq` first.
    ///
    /// Fails closed. At most [`MAX_ARG_PROBES`] fingerprints are looked up for one call, those
    /// of the arguments with the fewest first; an argument that does not fit whole, or has more
    /// than that alone, is not looked up and counts as untrusted, with kind `unreadable` and no
    /// `seq`. When the index cannot be read, every unpinned argument that has a fingerprint
    /// counts so. The diagnostics say why.
    ///
    /// After a look-up, `session.index_incomplete` is read again: a result recorded since
    /// `session` was read can have taken an older one out of the index before the look-up.
    ///
    /// Empty for a call that has a name over [`attenuo_policy::MAX_ARGUMENT_NAME_BYTES`], which
    /// the engine denies for that alone.
    ///
    /// [`MAX_SEQS_PER_PROBE`]: attenuo_audit::MAX_SEQS_PER_PROBE
    pub fn arg_taint(
        &self,
        engine: &PolicyEngine,
        chain: &DelegationChain,
        call: &ToolCall,
        session: &mut SessionLabels,
    ) -> ArgTaint {
        self.arg_taint_by(None, engine, chain, call, session)
    }

    /// [`arg_taint`](Self::arg_taint) that waits for the turn to fingerprint the arguments until
    /// `until` at most. When it does not come they are not looked up, and all that are not
    /// pinned count as untrusted.
    fn arg_taint_by(
        &self,
        until: Option<Instant>,
        engine: &PolicyEngine,
        chain: &DelegationChain,
        call: &ToolCall,
        session: &mut SessionLabels,
    ) -> ArgTaint {
        if !session.tainted || !matches_arguments(engine, call) {
            return ArgTaint::default();
        }
        // The engine denies such a call before it reads any label, and a name is written once
        // for each result the argument matches.
        if attenuo_policy::check_argument_names(&call.arguments).is_err() {
            return ArgTaint::default();
        }
        let Some(chain_id) = chain_id_of(chain) else {
            return ArgTaint::default();
        };
        let pinned = pinned_arguments(chain, call);
        let unreadable = |args: &[&str]| -> BTreeSet<UntrustedArg> {
            args.iter()
                .map(|arg| UntrustedArg {
                    arg: arg.to_string(),
                    seq: None,
                    kind: UntrustedKind::Unreadable,
                })
                .collect()
        };
        let Some(ArgProbes {
            probes,
            owners,
            fingerprinted,
            too_large,
            pairs: _,
        }) = self.in_turn(until, || {
            let _core = self.turn_of_a_core(call.arguments.values());
            arg_probes(call, &pinned)
        })
        else {
            let names = call.arguments.keys().map(String::as_str);
            let all: Vec<&str> = names.filter(|n| !pinned.contains(*n)).collect();
            let (record, left_out) = shown_args(unreadable(&all));
            return ArgTaint {
                context: ArgLabels::from_args(all.iter().map(ToString::to_string)),
                record,
                left_out,
                error: Some("no turn came to match the arguments with untrusted results".into()),
                no_turn: true,
            };
        };
        let mut found = unreadable(&too_large);
        let mut error = None;
        if !too_large.is_empty() {
            tracing::warn!(
                arguments = too_large.len(),
                bound = MAX_ARG_PROBES,
                "arguments too large to match with untrusted results; treating them as untrusted"
            );
            error = Some(format!(
                "arguments too large to match with untrusted results (at most {MAX_ARG_PROBES} \
                 fingerprints for a call), treated as untrusted: {}",
                too_large.len()
            ));
        }
        if !probes.is_empty() {
            match self.leases.find_spans(&LeaseId::new(chain_id), &probes) {
                Ok(hits) => found.extend(hits.iter().flat_map(|h| {
                    let kind = probes[h.probe].kind.into();
                    owners[h.probe].iter().map(move |arg| UntrustedArg {
                        arg: arg.to_string(),
                        seq: Some(h.seq),
                        kind,
                    })
                })),
                Err(e) => {
                    tracing::error!(error = %e, "span index unreadable; treating the arguments as untrusted");
                    found = unreadable(&fingerprinted);
                    error = Some(format!(
                        "span index unreadable, unpinned arguments treated as untrusted: {}",
                        told(&e)
                    ));
                }
            }
            if !session.index_incomplete {
                let now = self.run_labels(chain);
                session.index_incomplete = now.session.index_incomplete;
                error = error.or(now.error);
            }
        }
        let context = ArgLabels::from_args(found.iter().map(|u| u.arg.clone()));
        let (record, left_out) = shown_args(found);
        ArgTaint {
            context,
            record,
            left_out,
            error,
            no_turn: false,
        }
    }

    /// Record the upstream's answer to an allowed mediated call (ADR-0009): append a
    /// `tool_result` record (digest and size from [`result_digest`], the fingerprint count, no
    /// content) and, unless the catalog marks the tool's output trusted ([`output_label`]),
    /// add a label `{source, decision_id, seq, at}` to the run's taint state and `spans` (the
    /// result's fingerprints) to the run's span index under the record's `seq`. When `spans` is
    /// cut, the label says so, and the run's index counts as incomplete from then on. A trusted
    /// result's `spans` are dropped and its record says 0. Returns the record's `seq`.
    ///
    /// [`output_label`]: Self::output_label
    /// [`result_digest`]: super::result_digest
    ///
    /// # Errors
    ///
    /// [`REASON_LABEL_ERROR`] when the `tool_result` append fails, when the chain has no first hop
    /// to name the run, or, for an untrusted result, when the run label or the span index cannot be
    /// written; the caller must then withhold the result.
    pub fn record_result(
        &self,
        call: &ResultCall,
        decision_id: Uuid,
        digest: (String, u64),
        spans: &TakenFingerprints,
        is_error: bool,
        now: OffsetDateTime,
    ) -> Result<u64, String> {
        let label = self.output_label_of(&call.server, &call.tool);
        let none = TakenFingerprints::default();
        let spans = if label == OutputLabel::Untrusted {
            spans
        } else {
            &none
        };
        let (digest, size) = digest;
        let info = ResultInfo {
            digest,
            size,
            error: is_error,
            label,
            fingerprints: spans.list.len() as u64,
        };
        let record = DecisionRecord::tool_result(now, call, decision_id, info);
        let append_failed = |e: attenuo_audit::AuditError| {
            tracing::error!(error = %e, "tool_result append failed; withholding the result");
            self.metrics.audit_append_error();
            REASON_LABEL_ERROR.to_string()
        };
        let entry = if label == OutputLabel::Untrusted {
            self.append_labelled(call, record, decision_id.to_string(), spans, now, false)?
        } else {
            self.metrics
                .time_audit_append(|| self.audit.append(record))
                .map_err(append_failed)?
        };
        self.metrics.result_recorded(label);
        // The proxy's `attenuo.record_result` span, carried onto this thread.
        let span = tracing::Span::current();
        span.record("attenuo.result.label", label.as_str());
        span.record("attenuo.audit.seq", otel_int(entry.seq));
        tracing::debug!(
            server = ?call.server,
            tool = ?call.tool,
            label = label.as_str(),
            seq = entry.seq,
            "result recorded"
        );
        Ok(entry.seq)
    }

    /// Append `record`, the `tool_result` record of an untrusted result or message of `call`'s
    /// run, label the run with source `<server>/<tool>` and the record's `seq`, and add `spans`
    /// to the run's span index under that `seq`. The three commit together (one transaction on
    /// Postgres). `decision_id` is what the label names: the call's decision, or empty for a
    /// message the upstream sent on its own (`message`), whose spans evict nothing and take
    /// only what is left of the messages' room in the index
    /// ([`attenuo_audit::RunState::add_message_spans`]).
    ///
    /// # Errors
    ///
    /// [`REASON_LABEL_ERROR`] when the chain names no run, or any of the writes fails.
    fn append_labelled(
        &self,
        call: &ResultCall,
        record: DecisionRecord,
        decision_id: String,
        spans: &TakenFingerprints,
        now: OffsetDateTime,
        message: bool,
    ) -> Result<attenuo_audit::AuditEntry, String> {
        let append_failed = |e: attenuo_audit::AuditError| {
            tracing::error!(error = %e, "tool_result append failed; withholding the result");
            self.metrics.audit_append_error();
            REASON_LABEL_ERROR.to_string()
        };
        // The run's root is held first, as the span index holds it, so that no unit waits for
        // the log's head while holding a run another waits for.
        let chain_id = call
            .chain
            .chain_id
            .clone()
            .ok_or_else(|| REASON_LABEL_ERROR.to_string())?;
        let chain_id = LeaseId::new(chain_id);
        let unit = self.recorded.begin_change();
        unit.hold_run(&chain_id).map_err(|e| {
            tracing::error!(error = %e, "run label write failed; withholding the result");
            REASON_LABEL_ERROR.to_string()
        })?;
        let entry = self
            .metrics
            .time_audit_append(|| {
                unit.chain(vec![record], ChainOptions::default())
                    .and_then(|mut entries| {
                        entries.pop().ok_or_else(|| {
                            attenuo_audit::AuditError::Storage("no entry for the record".into())
                        })
                    })
            })
            .map_err(append_failed)?;
        let run_label = RunLabel {
            source: format!("{}/{}", call.server, call.tool),
            decision_id,
            seq: entry.seq,
            at: now,
            left_out: spans.cut,
        };
        // Before the fingerprints: the store says on the run's labels what it has no room for.
        unit.add_label(&chain_id, &run_label).map_err(|e| {
            tracing::error!(error = %e, "run label write failed; withholding the result");
            REASON_LABEL_ERROR.to_string()
        })?;
        let spans_written = if message {
            unit.add_message_spans(&chain_id, entry.seq, &spans.list)
                .map(|_| ())
        } else {
            unit.add_spans(&chain_id, entry.seq, &spans.list)
        };
        spans_written.map_err(|e| {
            tracing::error!(error = %e, "span index write failed; withholding the result");
            REASON_LABEL_ERROR.to_string()
        })?;
        unit.commit().map_err(|f| append_failed(f.error))?;
        Ok(entry)
    }

    /// The name a message upstream `message.server` sent on its own is recorded and labelled
    /// under: its method (`message.tool`, as [`ResultCall::upstream_message`] named it) when
    /// that is one of [`SERVER_TO_CLIENT_METHODS`] or a catalog entry of that upstream, else
    /// [`OTHER_METHOD`]. So the methods an upstream sends add at most one label source each
    /// that the specification or the deployment names, and one more for all the rest.
    ///
    /// [`SERVER_TO_CLIENT_METHODS`]: attenuo_core::names::SERVER_TO_CLIENT_METHODS
    pub fn bounded_message(&self, message: &ResultCall) -> ResultCall {
        let method = message.tool.as_str();
        if attenuo_core::names::is_server_to_client_method(method)
            || (attenuo_core::names::is_method_name(method)
                && self
                    .policy
                    .snapshot()
                    .catalog()
                    .contains(&message.server, method))
        {
            message.clone()
        } else {
            message.named(OTHER_METHOD)
        }
    }

    /// How the catalog labels what upstream `server` sends on its own with `method`
    /// ([`ResultCall::upstream_message`] names it as the tool): as the results of a catalog
    /// entry of that name ([`output_label_of`]) when it is an MCP method name, so a deployment
    /// may mark one method of one upstream trusted (`[policy.catalog.<server>."<method>"]
    /// output = "trusted"`); untrusted otherwise, so a message never takes a tool's label.
    /// Trusting a method trusts every text that upstream puts in a message of it.
    ///
    /// [`output_label_of`]: Self::output_label_of
    pub fn message_label_of(&self, server: &str, method: &str) -> OutputLabel {
        if attenuo_core::names::is_method_name(method) {
            self.output_label_of(server, method)
        } else {
            OutputLabel::Untrusted
        }
    }

    /// Record a request or notification the upstream sent on its own (`message`, as
    /// [`ResultCall::upstream_message`] names it) before the proxy relays it (ADR-0009), under
    /// its bounded name ([`bounded_message`]). Unless the catalog marks the method trusted
    /// ([`message_label_of`]), as for an untrusted result: a `tool_result` record with no
    /// `decision_id` (digest and size from [`result_digest`] of what is recorded, the
    /// fingerprint count), a label `{source: "<server>/<name>", seq}` in the run's taint state,
    /// and `spans` in the run's span index under the record's `seq`, within the messages' room
    /// and evicting nothing. A trusted method records nothing, as before messages were
    /// labelled. Returns the record's `seq`, `None` when nothing was recorded.
    ///
    /// [`bounded_message`]: Self::bounded_message
    /// [`message_label_of`]: Self::message_label_of
    /// [`result_digest`]: super::result_digest
    ///
    /// # Errors
    ///
    /// [`REASON_LABEL_ERROR`] when the chain names no run, or a write fails; the caller must
    /// then withhold the message.
    pub fn record_upstream_message(
        &self,
        message: &ResultCall,
        digest: (String, u64),
        spans: &TakenFingerprints,
        now: OffsetDateTime,
    ) -> Result<Option<u64>, String> {
        let message = self.bounded_message(message);
        if self.message_label_of(&message.server, &message.tool) == OutputLabel::Trusted {
            return Ok(None);
        }
        let (digest, size) = digest;
        let info = ResultInfo {
            digest,
            size,
            error: false,
            label: OutputLabel::Untrusted,
            fingerprints: spans.list.len() as u64,
        };
        let record = DecisionRecord::upstream_message(now, &message, info);
        let entry = self.append_labelled(&message, record, String::new(), spans, now, true)?;
        // The method is the upstream's: Debug-format it (SR-18).
        tracing::debug!(
            server = ?message.server,
            method = ?message.tool,
            seq = entry.seq,
            "upstream message recorded"
        );
        Ok(Some(entry.seq))
    }

    /// Append the one `deny` record of a window in which messages `message`'s upstream sent on
    /// its own to the run were withheld over the run's budget of recorded messages
    /// ([`REASON_UPSTREAM_MESSAGES_WITHHELD`], [`DecisionRecord::upstream_messages_withheld`]),
    /// under the message's bounded name, and count it in `decisions_total`. Returns whether it
    /// was written; a failure is logged, and the message is withheld all the same.
    pub fn record_upstream_messages_withheld(
        &self,
        message: &ResultCall,
        now: OffsetDateTime,
    ) -> bool {
        let message = self.bounded_message(message);
        self.metrics
            .decision("deny", REASON_UPSTREAM_MESSAGES_WITHHELD);
        self.metrics.tenant_decision(&self.tenant, "deny");
        let record = DecisionRecord::upstream_messages_withheld(now, &message);
        match self.metrics.time_audit_append(|| self.audit.append(record)) {
            Ok(entry) => {
                // The method is the upstream's: Debug-format it (SR-18).
                tracing::warn!(
                    server = ?message.server,
                    method = ?message.tool,
                    seq = entry.seq,
                    "upstream messages withheld over the run's budget of recorded messages"
                );
                true
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "audit append failed for withheld upstream messages"
                );
                self.metrics.audit_append_error();
                false
            }
        }
    }

    /// Append a `deny` record for a request refused before any decision (the proxy's
    /// `session_mismatch`, `invalid_name` and `tool_not_listed`, or a lease refusal of a
    /// request that has no per-call decision, such as `initialize` on a revoked lease, a
    /// response stream the proxy ended on revocation or expiry, tool `stream.end`, or a
    /// refused token exchange whose subject token verified, tool `token.exchange`, or a
    /// refused lease renewal whose token verified, tool `lease.renew`) and count it in
    /// `decisions_total{decision="deny",reason}`, so every decision record in the log is
    /// counted there. Returns the record id, which is not in the log if the append failed;
    /// [`Pipeline::record_rejection_checked`] says which.
    ///
    /// `reason` comes from a fixed set of codes (the proxy's constants, the lease reasons,
    /// `token_expired`,
    /// [`crate::routes::token::EXCHANGE_REFUSAL_REASONS`] and
    /// [`crate::routes::renew::RENEW_REFUSAL_REASONS`]), so the metric's label set stays
    /// small.
    pub fn record_rejection(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        reason: &str,
        now: OffsetDateTime,
    ) -> Uuid {
        self.append_rejection(chain, call, reason, now).0
    }

    /// [`Pipeline::record_rejection`], returning the record id only if the append succeeded
    /// (`None` when it failed and the record is not in the log). The proxy opens a record
    /// window only on a written record (SR-81).
    pub fn record_rejection_checked(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        reason: &str,
        now: OffsetDateTime,
    ) -> Option<Uuid> {
        let (id, written) = self.append_rejection(chain, call, reason, now);
        written.then_some(id)
    }

    /// Append the rejection record; its id and whether the append succeeded.
    fn append_rejection(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        reason: &str,
        now: OffsetDateTime,
    ) -> (Uuid, bool) {
        self.metrics.decision("deny", reason);
        self.metrics.tenant_decision(&self.tenant, "deny");
        // The caller chose the server and tool names (an `invalid_name` refusal holds them as
        // sent); a store that cannot record U+0000 gets them without it.
        let stripped;
        let call = if self.nul_free_rejections
            && (call.server.contains('\0') || call.tool.contains('\0'))
        {
            let mut c = call.clone();
            c.server = call.server.replace('\0', "");
            c.tool = call.tool.replace('\0', "");
            stripped = c;
            &stripped
        } else {
            call
        };
        let record = DecisionRecord::new(now, Decision::Deny, reason, chain, call, Vec::new());
        let id = record.id;
        let written = match self.metrics.time_audit_append(|| self.audit.append(record)) {
            // Caller-controlled strings are Debug-formatted so they cannot forge log lines
            // (SR-18).
            Ok(entry) => {
                tracing::info!(
                    reason = ?reason,
                    subject = ?self.subject_log.show(&chain.originating_user.subject),
                    server = ?call.server,
                    tool = ?call.tool,
                    seq = entry.seq,
                    "request rejected"
                );
                if entry.is_header_only() {
                    tracing::warn!(
                        decision_id = %id,
                        seq = entry.seq,
                        "a rejection is recorded with its header only: the keys of its records \
                         cannot be used"
                    );
                }
                // The proxy's `attenuo.stream_end` span, carried onto this thread; a no-op
                // in any span that does not declare the field.
                tracing::Span::current().record("attenuo.audit.seq", otel_int(entry.seq));
                true
            }
            Err(e) => {
                tracing::error!(error = %e, reason = ?reason, "audit append failed for a rejection");
                false
            }
        };
        (id, written)
    }

    /// Record that upstream `server` opened the MCP session whose digest is `session` for a
    /// caller of `chain` (`RunState::record_session` with the chain id), so
    /// `POST /admin/leases/revoke` can find the chain by session. Best effort: a failure is
    /// logged and the session stays usable; revoking by chain id still works.
    pub fn record_session(
        &self,
        chain: &DelegationChain,
        server: &str,
        session: &str,
        now: OffsetDateTime,
    ) {
        let Some(root) = chain.hops.first().map(|h| &h.lease) else {
            return;
        };
        let tag = session.get(..12).unwrap_or(session);
        match self.leases.record_session(session, server, root, now) {
            // Server is caller-controlled (the URL path): Debug-format it (SR-18).
            Ok(true) => {
                tracing::debug!(session = %tag, server = ?server, chain_id = ?root.0, "session bound to its chain")
            }
            Ok(false) => {
                tracing::debug!(session = %tag, server = ?server, "session binding already recorded")
            }
            Err(e) => tracing::error!(
                error = %e,
                session = %tag,
                server = ?server,
                "session binding not recorded; this session cannot be revoked by id"
            ),
        }
    }

    /// `Ok` when every lease in the chain is live, and `chain` is the chain this server issued
    /// them for: the binding recorded with the lease of each hop equals the digest of the chain
    /// up to that hop (`LeaseStatus::first_hop_not_issued`).
    ///
    /// The second condition stands beside the signature of the token `chain` came in: a verified
    /// token is accepted only for what the lease store says was issued, user, agents, grants,
    /// times and leases of every hop. It costs no read of its own, since the store answers the
    /// state and the bindings together (`LeaseRegistry::check_all`), and it is made on every
    /// check: nothing remembers that a chain passed. A lease with no binding does not pass. The
    /// server has recorded one for every lease since its first release (0.1.0), before the token
    /// is handed out, so no token of a running deployment is without.
    ///
    /// # Errors
    ///
    /// [`REASON_LEASE_ERROR`] with the store's message when the lease store cannot be read, and
    /// otherwise, in this order of precedence, [`REASON_LEASE_REVOKED`], [`REASON_LEASE_EXPIRED`]
    /// or [`REASON_LEASE_UNKNOWN`] with the ids of the leases concerned, and last
    /// [`REASON_CHAIN_NOT_ISSUED`], which does not say which hop differs: the server's log does.
    pub fn check_leases(
        &self,
        chain: &DelegationChain,
        now: OffsetDateTime,
    ) -> Result<(), (&'static str, Vec<String>)> {
        let status = self
            .leases
            .check_all(&chain.leases(), now)
            .map_err(|e| (REASON_LEASE_ERROR, vec![e.to_string()]))?;
        if status.active {
            // Live in the store, but held here after an undo that failed.
            if let Some(refusal) = self.quarantine.lease_refusal(&chain.leases(), now) {
                return Err(refusal);
            }
            return if issued_here(&self.tenant, &status, chain) {
                Ok(())
            } else {
                Err((
                    REASON_CHAIN_NOT_ISSUED,
                    vec![CHAIN_NOT_ISSUED_DETAIL.to_string()],
                ))
            };
        }
        let ids = |v: &[attenuo_core::LeaseId]| {
            v.iter().map(|l| l.0.as_str()).collect::<Vec<_>>().join(",")
        };
        if !status.revoked.is_empty() {
            Err((
                REASON_LEASE_REVOKED,
                vec![format!("revoked leases: {}", ids(&status.revoked))],
            ))
        } else if !status.expired.is_empty() {
            Err((
                REASON_LEASE_EXPIRED,
                vec![format!("expired leases: {}", ids(&status.expired))],
            ))
        } else {
            Err((
                REASON_LEASE_UNKNOWN,
                vec![format!("unknown leases: {}", ids(&status.unknown))],
            ))
        }
    }
}

/// Whether `chain` is the chain its leases were issued for, by `status`, what the lease store of
/// `tenant` answered for `chain.leases()`. When it is not, the server's log says which hop
/// differs first, with the tenant and the run, since not every refusal has a record (an action
/// search, `GET /approvals/{id}`); what the caller is told does not. The line names no user: the
/// one in `chain` is what the chain claims.
pub(crate) fn issued_here(
    tenant: &TenantId,
    status: &attenuo_audit::LeaseStatus,
    chain: &DelegationChain,
) -> bool {
    let Some(hop) = status.first_hop_not_issued(chain) else {
        return true;
    };
    tracing::warn!(
        tenant = %tenant,
        chain_id = ?chain_id_of(chain).unwrap_or_default(),
        hop,
        lease = ?chain.hops.get(hop).map_or("", |h| h.lease.0.as_str()),
        "a chain is not the one this server issued for its leases"
    );
    false
}

/// Run a blocking pipeline step on tokio's blocking pool, so lease lookups and the audit append
/// (SQLite) never occupy an async worker. Appends from concurrent callers serialize on the
/// audit store's lock, so the hash chain stays linear.
/// The holder binding `ctx` says the request proved (ADR-0027).
fn holder_of(ctx: &CallContext) -> Holder<'_> {
    Holder {
        jkt: ctx.jkt.as_deref(),
        x5t_s256: ctx.x5t_s256.as_deref(),
    }
}

/// The `cnf` an approval token presented with a request that proved `holder` must carry:
/// the key or certificate thumbprint, `None` for a request that proved neither.
fn proved_cnf(holder: Holder<'_>) -> Option<attenuo_token::Confirmation> {
    match (holder.jkt, holder.x5t_s256) {
        (Some(k), _) => Some(attenuo_token::Confirmation::jkt(k)),
        (None, Some(t)) => Some(attenuo_token::Confirmation::x5t_s256(t)),
        (None, None) => None,
    }
}

/// The call an approval is looked for, and what its request proved.
struct Wanted<'a> {
    chain: &'a DelegationChain,
    /// [`ToolCall::call_hash`] of the call.
    call_hash: &'a str,
    /// The approval a presented token names.
    named: Option<&'a str>,
    holder: Holder<'a>,
    decision_id: Uuid,
    now: OffsetDateTime,
}

impl Wanted<'_> {
    /// The run and the lease of the calling hop.
    fn hop(&self) -> Option<(LeaseId, &LeaseId)> {
        let chain_id = chain_id_of(self.chain)?;
        Some((LeaseId::new(chain_id), &self.chain.hops.last()?.lease))
    }
}

/// What the policy reads of an approval: who decided it.
fn approved_by(approval: Option<&Approval>) -> ApprovalContext {
    approval
        .and_then(|a| a.approver.as_ref())
        .map(|a| ApprovalContext::by(a.method.by()))
        .unwrap_or_default()
}

/// Why an approval (by token or by identical retry) was refused: the diagnostic, and the
/// approval the refusal is about when the call found one granted for another holder, which
/// the decision record then names (ADR-0027).
#[derive(Debug)]
struct ApprovalRefusal {
    detail: String,
    approval: Option<String>,
}

impl ApprovalRefusal {
    /// A granted approval asked for with a holder binding this request did not prove: it is
    /// left for its holder.
    fn other_holder(id: String) -> Self {
        Self {
            detail: format!(
                "approval `{id}` was asked for with a DPoP key or TLS client certificate this \
                 request did not prove; it stays granted for the request that holds it"
            ),
            approval: Some(id),
        }
    }
}

impl From<String> for ApprovalRefusal {
    fn from(detail: String) -> Self {
        Self {
            detail,
            approval: None,
        }
    }
}

impl From<&str> for ApprovalRefusal {
    fn from(detail: &str) -> Self {
        detail.to_string().into()
    }
}

/// For a tool that keeps run usage (one the catalog marks destructive, design section 3.5, or
/// gives an `outbound` input, read-side exfiltration design option d): the inputs its catalog
/// entry names as `amount`, `destination` and `outbound`. `None` for any other tool, and for
/// every tool when `engine` does not track usage ([`PolicyEngine::tracks_usage`]: no loaded
/// policy reads `context.usage`, the catalog names no `amount` or `destination`, and
/// `[policy] track_usage` is `"auto"`), so an allowed call then pays no usage write and its
/// record carries no `usage`. A tool the engine knows nothing about counts as destructive with
/// neither input, as [`matches_arguments`] does.
fn usage_inputs(engine: &PolicyEngine, call: &ToolCall) -> Option<UsageInputs> {
    if !engine.tracks_usage() {
        return None;
    }
    match engine.effective_attrs(&call.server, &call.tool) {
        None => Some(UsageInputs::default()),
        Some(a) if a.is_destructive() || a.has_outbound() => Some(UsageInputs {
            amount: a.amount,
            destination: a.destination,
            outbound: a.outbound,
        }),
        Some(_) => None,
    }
}

/// Whether `call` keeps a per-user window: it keeps run usage and some policy of `engine`
/// reads a window kind.
fn keeps_user_window(engine: &PolicyEngine, call: &ToolCall) -> bool {
    usage_inputs(engine, call).is_some() && !engine.user_window_kinds().is_empty()
}

/// Whether [`Pipeline::arg_taint`] matches `call`'s arguments on a tainted run: when some
/// policy of `engine` reads argument taint ([`PolicyEngine::reads_arg_taint`]), or the catalog
/// marks the tool destructive (so the decision record says which arguments were copied even
/// when no policy asks). A tool the engine knows nothing about (its call is denied anyway)
/// counts as destructive.
fn matches_arguments(engine: &PolicyEngine, call: &ToolCall) -> bool {
    engine.reads_arg_taint()
        || engine
            .effective_attrs(&call.server, &call.tool)
            .is_none_or(|a| a.is_destructive())
}

/// The outcome of a call whose turn did not come.
fn no_turn() -> attenuo_policy::Outcome {
    attenuo_policy::Outcome {
        decision: Decision::Deny,
        reason: REASON_DECISION_WAIT_EXCEEDED.to_owned(),
        policy_ids: Vec::new(),
        diagnostics: Vec::new(),
        policy_source: None,
    }
}

pub(super) async fn on_blocking_pool<R: Send + 'static>(
    pipeline: &Arc<Pipeline>,
    f: impl FnOnce(&Pipeline) -> R + Send + 'static,
) -> R {
    let pipeline = Arc::clone(pipeline);
    // Carry the caller's span and trace context, so the decision's spans and log lines are
    // inside the request that asked for it (otel-export design, section 3.2).
    let carry = crate::telemetry::Carry::capture();
    // The guard is this future's: when the request goes, its work leaves the line of turns.
    let (asker, _present) = Asker::new();
    let run =
        move || crate::state::on_blocking_thread(|| carry.run(|| asker.scope(|| f(&pipeline))));
    match tokio::task::spawn_blocking(run).await {
        Ok(r) => r,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

/// How many results and messages of one tenant are recorded at once with tenancy on: as many as
/// there are turns, so that a tenant alone can use them all, and at least 8 and at most 64. Each
/// has a thread of its own while it waits for its turn and is written, and is in memory as the
/// value it was parsed to. Those of a streamed answer come after its request stopped counting
/// in `[limits] max_in_flight`: the others wait for a place without a thread, and a stream's
/// as bytes ([`Pipeline::room_to_record`]), so that one tenant's leave threads and
/// memory for the rest ([`crate::blocking_threads`]).
pub(super) fn records_at_once(turns: &Turns) -> usize {
    turns.places().clamp(8, 64)
}

/// [`on_blocking_pool`] for the record of a result or of a message, in a place of its tenant's
/// ([`records_at_once`]): the one that its stream took for it, else one it waits for here. It
/// is written whether or not its request still waits for it.
pub(super) async fn record_on_blocking_pool<R: Send + 'static>(
    pipeline: &Arc<Pipeline>,
    f: impl FnOnce(&Pipeline) -> R + Send + 'static,
) -> R {
    // And what the value takes at the proxy, which is free no sooner than the value.
    let message = Room::of_message();
    let f = move |p: &Pipeline| {
        let _message = message;
        f(p)
    };
    let Some(places) = pipeline.records.clone() else {
        return on_blocking_pool(pipeline, f).await;
    };
    let pipeline = Arc::clone(pipeline);
    let carry = crate::telemetry::Carry::capture();
    let room = Room::current();
    // A task of its own, so that a request that goes does not take the wait with it.
    let written = tokio::spawn(async move {
        let _room = match room {
            Some(room) => room,
            None => Room::new(places.acquire_owned().await),
        };
        let run = move || crate::state::on_blocking_thread(|| carry.run(|| f(&pipeline)));
        tokio::task::spawn_blocking(run).await
    });
    match written.await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) | Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

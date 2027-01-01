//! SR-55: a policy over run usage (or budget figures) is evaluated on figures read before
//! the call is charged. Without a per-run lock, concurrent calls of one run all read the
//! same figures and all pass a rule that should stop the second.

use super::*;
use attenuo_audit::{Approval, ChargeOutcome, RunLabel};
use attenuo_audit::{ApprovalStore, LeaseRegistry, RunLimits, RunState};
use attenuo_audit::{
    Approver, AuditError, CounterSummary, HopLimit, LeaseStatus, MemoryAudit, MemoryLeaseStore,
    SpanHit,
};
use attenuo_core::fingerprint::Fingerprint;
use attenuo_core::limits::REASON_BUDGET_EXHAUSTED;
use attenuo_core::REASON_APPROVAL_DECLINED;
use attenuo_core::{AgentId, Capability, CapabilitySet, Limits, OriginatingUser};
use attenuo_core::{Charge, DelegationChain, LeaseId, LimitKind, ToolCall, WindowCharge};
use attenuo_policy::{ArgType, PolicyEngine, PolicyEngineBuilder, ToolAttrs, ToolCatalog};
use attenuo_proxy::CallContext;
use serde_json::json;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::sync::{Barrier, Condvar};
use time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

/// A lease store whose budget reads wait (up to a bound) for a second reader, so two
/// concurrent decisions both read before either charges unless something serialises them.
pub(super) struct Rendezvous {
    pub(super) inner: MemoryLeaseStore,
    readers: Mutex<usize>,
    window_readers: Mutex<usize>,
    /// Signalled when a budget read arrives; waited on with `readers` only.
    arrived: Condvar,
    /// Signalled when a window read arrives; waited on with `window_readers` only. A
    /// condition variable is used with one mutex: macOS panics on a second.
    window_arrived: Condvar,
    /// Budget reads see empty counters, as if another process had not charged yet; only
    /// the store's charge transaction sees what was spent.
    stale: std::sync::atomic::AtomicBool,
    /// Per-user windows cannot be read or charged (a store that lost them).
    no_windows: std::sync::atomic::AtomicBool,
    /// Approvals cannot be looked up by call (ADR-0029's declined lookup fails).
    no_declined: std::sync::atomic::AtomicBool,
    /// The token bindings of leases cannot be read (ADR-0033).
    no_cnf: std::sync::atomic::AtomicBool,
    /// The lease check cannot read the store (`check_all` fails), for the re-check after the
    /// append (ADR-0037 section 11).
    pub(super) no_check: std::sync::atomic::AtomicBool,
    /// Run by a `check_all` that fails (`no_check`), before it answers: a test changes the
    /// world in the middle of the read.
    pub(super) on_failed_check: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// Run once, by the next look-up in a span index, before it reads.
    pub(super) before_find_spans: Mutex<Option<BeforeFindSpans>>,
}

/// What a test does to the store right before a look-up.
pub(super) type BeforeFindSpans = Box<dyn FnOnce(&MemoryLeaseStore) + Send>;

impl Rendezvous {
    /// A store over memory that waits for nothing: budget reads see the store as it is
    /// written, with no rendezvous.
    pub(super) fn plain() -> Self {
        Self {
            inner: MemoryLeaseStore::new(),
            readers: Mutex::new(0),
            window_readers: Mutex::new(0),
            arrived: Condvar::new(),
            window_arrived: Condvar::new(),
            stale: false.into(),
            no_windows: false.into(),
            no_declined: false.into(),
            no_cnf: false.into(),
            no_check: false.into(),
            on_failed_check: Mutex::new(None),
            before_find_spans: Mutex::new(None),
        }
    }
}

impl LeaseRegistry for Rendezvous {
    fn register(
        &self,
        l: &LeaseId,
        p: Option<&LeaseId>,
        e: OffsetDateTime,
    ) -> Result<(), AuditError> {
        self.inner.register(l, p, e)
    }

    fn register_issued(&self, i: &attenuo_audit::IssuedLease) -> Result<(), AuditError> {
        self.inner.register_issued(i)
    }

    fn revoke(&self, l: &LeaseId, r: &str, n: OffsetDateTime) -> Result<u64, AuditError> {
        self.inner.revoke(l, r, n)
    }

    fn renew(&self, l: &LeaseId, e: OffsetDateTime, n: OffsetDateTime) -> Result<(), AuditError> {
        self.inner.renew(l, e, n)
    }

    fn is_active(&self, l: &LeaseId, n: OffsetDateTime) -> Result<bool, AuditError> {
        self.inner.is_active(l, n)
    }

    fn bind(&self, l: &LeaseId, b: &str) -> Result<(), AuditError> {
        self.inner.bind(l, b)
    }

    fn binding(&self, l: &LeaseId) -> Result<Option<String>, AuditError> {
        self.inner.binding(l)
    }

    fn record_resources(&self, l: &LeaseId, r: &[String]) -> Result<(), AuditError> {
        self.inner.record_resources(l, r)
    }

    fn resources(&self, l: &LeaseId) -> Result<Vec<String>, AuditError> {
        self.inner.resources(l)
    }

    fn record_cnf(
        &self,
        l: &LeaseId,
        c: Option<&attenuo_token::Confirmation>,
    ) -> Result<(), AuditError> {
        self.inner.record_cnf(l, c)
    }

    fn lease_cnf(&self, l: &LeaseId) -> Result<attenuo_audit::LeaseCnf, AuditError> {
        if self.no_cnf.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(AuditError::Storage("lease_cnf unreadable".into()));
        }
        self.inner.lease_cnf(l)
    }

    fn record_subject(&self, l: &LeaseId, s: &str) -> Result<(), AuditError> {
        self.inner.record_subject(l, s)
    }

    fn subject(&self, l: &LeaseId) -> Result<Option<String>, AuditError> {
        self.inner.subject(l)
    }

    fn record_originating_user(&self, l: &LeaseId, i: &str, s: &str) -> Result<(), AuditError> {
        self.inner.record_originating_user(l, i, s)
    }

    fn originating_user(&self, l: &LeaseId) -> Result<Option<(String, String)>, AuditError> {
        self.inner.originating_user(l)
    }

    fn preview_selected(
        &self,
        s: &attenuo_audit::LeaseSelector,
    ) -> Result<attenuo_audit::SelectorRevocation, AuditError> {
        self.inner.preview_selected(s)
    }

    fn revoke_selected(
        &self,
        s: &attenuo_audit::LeaseSelector,
        r: &str,
        n: OffsetDateTime,
    ) -> Result<attenuo_audit::SelectorRevocation, AuditError> {
        self.inner.revoke_selected(s, r, n)
    }

    fn check_all(&self, l: &[&LeaseId], n: OffsetDateTime) -> Result<LeaseStatus, AuditError> {
        if self.no_check.load(std::sync::atomic::Ordering::SeqCst) {
            if let Some(f) = self.on_failed_check.lock().unwrap().as_ref() {
                f();
            }
            return Err(AuditError::Storage("leases unreadable".into()));
        }
        self.inner.check_all(l, n)
    }
}

impl RunState for Rendezvous {
    fn record_session(
        &self,
        s: &str,
        v: &str,
        c: &LeaseId,
        n: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        self.inner.record_session(s, v, c, n)
    }

    fn sessions(&self, s: &str) -> Result<Vec<attenuo_audit::SessionBinding>, AuditError> {
        self.inner.sessions(s)
    }

    fn add_label(&self, c: &LeaseId, l: &RunLabel) -> Result<(), AuditError> {
        self.inner.add_label(c, l)
    }

    fn labels(&self, c: &LeaseId) -> Result<Vec<RunLabel>, AuditError> {
        self.inner.labels(c)
    }

    fn add_spans(&self, c: &LeaseId, s: u64, f: &[Fingerprint]) -> Result<(), AuditError> {
        self.inner.add_spans(c, s, f)
    }

    fn add_message_spans(
        &self,
        c: &LeaseId,
        s: u64,
        f: &[Fingerprint],
    ) -> Result<usize, AuditError> {
        self.inner.add_message_spans(c, s, f)
    }

    fn find_spans(&self, c: &LeaseId, f: &[Fingerprint]) -> Result<Vec<SpanHit>, AuditError> {
        let before = self.before_find_spans.lock().unwrap().take();
        if let Some(f) = before {
            f(&self.inner);
        }
        self.inner.find_spans(c, f)
    }

    fn span_count_mismatches(&self) -> Result<Vec<attenuo_audit::SpanCountMismatch>, AuditError> {
        self.inner.span_count_mismatches()
    }
}

impl ApprovalStore for Rendezvous {
    fn create_approval(&self, a: &Approval) -> Result<(Approval, bool), AuditError> {
        self.inner.create_approval(a)
    }

    fn approval(&self, id: &str) -> Result<Option<Approval>, AuditError> {
        self.inner.approval(id)
    }

    fn approvals_for_call(
        &self,
        chain_id: &attenuo_core::LeaseId,
        call_hash: &str,
        state: attenuo_audit::ApprovalState,
    ) -> Result<Vec<Approval>, AuditError> {
        if self.no_declined.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(AuditError::Storage("approvals unreadable".into()));
        }
        self.inner.approvals_for_call(chain_id, call_hash, state)
    }

    fn approvals(
        &self,
        c: Option<&LeaseId>,
        s: Option<attenuo_audit::ApprovalState>,
        b: Option<u64>,
        n: usize,
    ) -> Result<Vec<(u64, Approval)>, AuditError> {
        self.inner.approvals(c, s, b, n)
    }

    fn decide_approval(
        &self,
        id: &str,
        g: bool,
        a: &Approver,
        n: OffsetDateTime,
    ) -> Result<Approval, AuditError> {
        self.inner.decide_approval(id, g, a, n)
    }

    fn take_approval(
        &self,
        c: &LeaseId,
        l: &LeaseId,
        h: &str,
        who: attenuo_audit::Holder<'_>,
        d: &str,
        n: OffsetDateTime,
    ) -> Result<attenuo_audit::ApprovalTake, AuditError> {
        self.inner.take_approval(c, l, h, who, d, n)
    }

    #[allow(clippy::too_many_arguments)]
    fn take_approval_by_id(
        &self,
        id: &str,
        c: &LeaseId,
        l: &LeaseId,
        h: &str,
        who: attenuo_audit::Holder<'_>,
        d: &str,
        n: OffsetDateTime,
    ) -> Result<attenuo_audit::ApprovalTake, AuditError> {
        self.inner.take_approval_by_id(id, c, l, h, who, d, n)
    }

    fn restore_approval(&self, id: &str, d: &str) -> Result<(), AuditError> {
        self.inner.restore_approval(id, d)
    }

    fn remove_approval(&self, id: &str) -> Result<(), AuditError> {
        self.inner.remove_approval(id)
    }

    fn pending_approvals(&self, limit: usize) -> Result<Vec<Approval>, AuditError> {
        self.inner.pending_approvals(limit)
    }
}

impl RunLimits for Rendezvous {
    fn budget_used(&self, c: &[Charge]) -> Result<Vec<u64>, AuditError> {
        if self.stale.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(vec![0; c.len()]);
        }
        let mut readers = self.readers.lock().unwrap();
        *readers += 1;
        self.arrived.notify_all();
        let (readers, _) = self
            .arrived
            .wait_timeout_while(readers, std::time::Duration::from_millis(300), |r| *r < 2)
            .unwrap();
        drop(readers);
        self.inner.budget_used(c)
    }

    fn charge(
        &self,
        d: &str,
        c: &[Charge],
        at: OffsetDateTime,
    ) -> Result<ChargeOutcome, AuditError> {
        self.inner.charge(d, c, at)
    }

    fn refund(&self, d: &str, at: OffsetDateTime) -> Result<u64, AuditError> {
        self.inner.refund(d, at)
    }

    fn window_used(&self, w: &[WindowCharge]) -> Result<Vec<u64>, AuditError> {
        if self.no_windows.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(AuditError::Storage("windows lost".into()));
        }
        // Wait for a second reader, as `budget_used` does: two runs of one user both read
        // their windows before either charges unless the user lock serialises them.
        let mut readers = self.window_readers.lock().unwrap();
        *readers += 1;
        self.window_arrived.notify_all();
        let (readers, _) = self
            .window_arrived
            .wait_timeout_while(readers, std::time::Duration::from_millis(300), |r| *r < 2)
            .unwrap();
        drop(readers);
        self.inner.window_used(w)
    }

    fn charge_windowed(
        &self,
        d: &str,
        c: &[Charge],
        w: &[WindowCharge],
        at: OffsetDateTime,
        defer: bool,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        if self.no_windows.load(std::sync::atomic::Ordering::SeqCst) && !w.is_empty() {
            return Err(AuditError::Storage("windows lost".into()));
        }
        self.inner.charge_windowed(d, c, w, at, defer)
    }

    fn record_hop_limits(&self, l: &LeaseId, h: &[HopLimit]) -> Result<(), AuditError> {
        self.inner.record_hop_limits(l, h)
    }

    fn hop_limits(&self, l: &LeaseId) -> Result<Option<Vec<HopLimit>>, AuditError> {
        self.inner.hop_limits(l)
    }

    fn budget_summary(&self, l: &LeaseId) -> Result<Vec<CounterSummary>, AuditError> {
        self.inner.budget_summary(l)
    }
}

fn run(policies: &str, limits: Limits) -> (Arc<Pipeline>, DelegationChain, OffsetDateTime) {
    run_with(policies, limits, false)
}

fn run_with(
    policies: &str,
    limits: Limits,
    stale: bool,
) -> (Arc<Pipeline>, DelegationChain, OffsetDateTime) {
    let (p, chain, now, _) = runs_with(policies, limits, stale, false);
    (p, chain, now)
}

/// As [`run_with`], plus a second run (`l2`) of the same user; with `no_windows`, per-user
/// windows cannot be read.
fn runs_with(
    policies: &str,
    limits: Limits,
    stale: bool,
    no_windows: bool,
) -> (
    Arc<Pipeline>,
    DelegationChain,
    OffsetDateTime,
    DelegationChain,
) {
    let (p, chain, now, other, _) = runs_with_audit(policies, limits, stale, no_windows);
    (p, chain, now, other)
}

/// As [`runs_with`], also handing back the audit log the pipeline writes to.
fn runs_with_audit(
    policies: &str,
    limits: Limits,
    stale: bool,
    no_windows: bool,
) -> (
    Arc<Pipeline>,
    DelegationChain,
    OffsetDateTime,
    DelegationChain,
    Arc<MemoryAudit>,
) {
    let now = OffsetDateTime::now_utc();
    let leases = Arc::new(Rendezvous {
        inner: MemoryLeaseStore::new(),
        readers: Mutex::new(0),
        window_readers: Mutex::new(0),
        arrived: Condvar::new(),
        window_arrived: Condvar::new(),
        stale: stale.into(),
        no_windows: no_windows.into(),
        no_declined: false.into(),
        no_cnf: false.into(),
        no_check: false.into(),
        on_failed_check: Mutex::new(None),
        before_find_spans: Mutex::new(None),
    });
    for l in ["l1", "l2"] {
        leases
            .register(&LeaseId::new(l), None, now + Duration::hours(1))
            .unwrap();
        // Bearer tokens issued by this build (ADR-0033): gated calls open approvals.
        leases.record_cnf(&LeaseId::new(l), None).unwrap();
    }
    let attrs = ToolAttrs::new()
        .with_input("amount", ArgType::Long)
        .with_amount("amount");
    let engine = PolicyEngineBuilder::new()
        .with_catalog(ToolCatalog::new().with("bank", "send", attrs))
        .with_policies_str(policies)
        .build()
        .unwrap();
    let audit = Arc::new(MemoryAudit::new());
    let pipeline = Pipeline::new(
        Arc::new(SharedPolicy::new(engine)),
        leases.clone(),
        audit.clone(),
    );
    let root = |lease: &str| {
        let chain = DelegationChain::root(
            OriginatingUser {
                subject: "alice".into(),
                issuer: "idp".into(),
                authenticated_at: now,
                attributes: Default::default(),
            },
            AgentId::new("planner"),
            CapabilitySet::from_iter([Capability::new("bank", "send").with_limits(limits.clone())]),
            now,
            Duration::hours(1),
            LeaseId::new(lease),
        )
        .unwrap();
        super::bind_hops(&*leases, chain)
    };
    (Arc::new(pipeline), root("l1"), now, root("l2"), audit)
}

/// The `budget` member of the last record in `audit`, as JSON.
fn last_budget(audit: &MemoryAudit) -> serde_json::Value {
    let records = audit.snapshot().unwrap();
    serde_json::to_value(&records.last().unwrap().record.budget).unwrap()
}

/// Two payments of one run, sent at the same moment.
fn pay_twice_at_once(
    p: &Arc<Pipeline>,
    chain: &DelegationChain,
    now: OffsetDateTime,
) -> Vec<PipelineDecision> {
    pay_at_once(p, [chain, chain], now)
}

/// One payment from each of two chains, sent at the same moment.
fn pay_at_once(
    p: &Arc<Pipeline>,
    chains: [&DelegationChain; 2],
    now: OffsetDateTime,
) -> Vec<PipelineDecision> {
    let start = Arc::new(Barrier::new(2));
    let threads: Vec<_> = chains
        .into_iter()
        .map(|chain| {
            let (p, chain, start) = (p.clone(), chain.clone(), start.clone());
            std::thread::spawn(move || {
                start.wait();
                let call = ToolCall::new("bank", "send", json!({"amount": 1500}));
                p.decide(&chain, &call, now)
            })
        })
        .collect();
    threads.into_iter().map(|t| t.join().unwrap()).collect()
}

#[test]
fn concurrent_calls_cannot_both_pass_a_run_usage_cap_sr55() {
    // The shipped example's "hard" cap: a run never sends more than 2000 in total.
    let (p, chain, now) = run(
        r#"
permit(principal, action, resource);
@id("run_spend_cap_2000")
forbid (principal, action == Action::"bank/send", resource)
when { context.input has amount && context.usage.amount + context.input.amount > 2000 };
"#,
        Limits::default(),
    );
    let out = pay_twice_at_once(&p, &chain, now);
    assert_eq!(out.iter().filter(|d| d.is_allow()).count(), 1, "{out:#?}");
    let denied = out.iter().find(|d| !d.is_allow()).unwrap();
    assert_eq!(denied.reason, attenuo_policy::REASON_POLICY_DENY);
    assert_eq!(denied.usage.map(|u| u.amount), Some(1500));
}

#[test]
fn concurrent_calls_cannot_both_pass_a_budget_rule_sr55() {
    // A policy over `context.budget`, which the store's charge does not re-check.
    let (p, chain, now) = run(
        r#"
permit(principal, action, resource);
@id("last_call_needs_an_approval")
@obligation("approval")
forbid (principal, action == Action::"bank/send", resource)
when { context.budget.calls_remaining <= 1 && !context.approval.present };
"#,
        Limits::default().with_calls(2),
    );
    let out = pay_twice_at_once(&p, &chain, now);
    let reasons: BTreeSet<&str> = out.iter().map(|d| d.reason.as_str()).collect();
    assert_eq!(
        reasons,
        BTreeSet::from([
            attenuo_policy::REASON_POLICY_ALLOW,
            attenuo_policy::REASON_APPROVAL_REQUIRED
        ]),
        "{out:#?}"
    );
}

/// The run lock is timed for every guarded decision, and a limit met only in the store's
/// charge transaction (the read saw room) is counted at `charge`, not `check`.
#[test]
fn metrics_time_the_run_lock_and_tell_a_charge_time_exhaustion() {
    let (p, chain, now, _, audit) = runs_with_audit(
        "permit(principal, action, resource);",
        Limits::default().with_calls(1),
        true,
        false,
    );
    let call = ToolCall::new("bank", "send", json!({"amount": 1}));
    assert!(p.decide(&chain, &call, now).is_allow());
    let d = p.decide(&chain, &call, now);
    assert_eq!(d.reason, REASON_BUDGET_EXHAUSTED);
    assert_eq!(d.limit.as_ref().map(|l| l.kind), Some(LimitKind::Calls));
    // The record names the limit the store's charge met, with what it held and was asked.
    assert_eq!(
        last_budget(&audit),
        json!({"refused": {"hop": 0, "cap": 0, "kind": "calls", "max": 1, "used": 1,
                           "requested": 1}})
    );
    let text = p.metrics().render();
    crate::metrics::check_text_format(&text).unwrap();
    for line in [
        "attenuo_budget_exhausted_total{kind=\"calls\",at=\"charge\"} 1\n",
        "attenuo_budget_exhausted_total{kind=\"calls\",at=\"check\"} 0\n",
        "attenuo_budget_charges_total{kind=\"calls\"} 1\n",
        "attenuo_run_lock_wait_seconds_count 2\n",
        "attenuo_run_lock_wait_seconds_bucket{le=\"+Inf\"} 2\n",
    ] {
        assert!(text.contains(line), "{line}{text}");
    }
    // A decision whose leases are not live never takes the lock.
    let dead = p.decide(&chain, &call, now + Duration::hours(2));
    assert_eq!(dead.reason, REASON_LEASE_EXPIRED);
    assert!(p
        .metrics()
        .render()
        .contains("attenuo_run_lock_wait_seconds_count 2\n"));
}

/// A `distinct` limit counting a list: the record says what the limit held before the call
/// and how many of the call's values were new to it, whether the limit is met at the check
/// or only in the store's charge. The denial's `data.limit.used` keeps counting the values
/// new earlier in the call, as it always has.
#[test]
fn a_distinct_refusal_records_the_count_before_the_call_and_the_new_values() {
    for stale in [false, true] {
        let (p, chain, now, _, audit) = runs_with_audit(
            "permit(principal, action, resource);",
            Limits::default().with_distinct("to", 2),
            stale,
            false,
        );
        let send = |to: serde_json::Value| ToolCall::new("bank", "send", json!({"to": to}));
        assert!(p.decide(&chain, &send(json!("a")), now).is_allow());
        let d = p.decide(&chain, &send(json!(["b", "c"])), now);
        assert_eq!(d.reason, REASON_BUDGET_EXHAUSTED, "stale {stale}");
        let hit = d.limit.as_ref().unwrap();
        assert_eq!(
            hit.to_json(),
            json!({"hop": 0, "kind": "distinct", "arg": "to", "max": 2, "used": 2}),
            "stale {stale}: the wire figure is unchanged"
        );
        assert_eq!(
            last_budget(&audit),
            json!({"refused": {"hop": 0, "cap": 0, "kind": "distinct", "arg": "to", "max": 2,
                               "used": 1, "requested": 2}}),
            "stale {stale}"
        );
        let at = if stale { "charge" } else { "check" };
        assert!(
            p.metrics().render().contains(&format!(
                "attenuo_budget_exhausted_total{{kind=\"distinct\",at=\"{at}\"}} 1\n"
            )),
            "stale {stale}"
        );
        if stale {
            continue;
        }
        // A seen value with two new ones, read from the store at the check: 2 new values
        // asked for, against a count of 1.
        let d = p.decide(&chain, &send(json!(["a", "b", "c"])), now);
        assert_eq!(d.reason, REASON_BUDGET_EXHAUSTED);
        assert_eq!(last_budget(&audit)["refused"]["requested"], 2);
        assert_eq!(last_budget(&audit)["refused"]["used"], 1);
    }
}

/// A user's daily cap over every run (run limits phase 3).
const USER_DAILY_CAP: &str = r#"
permit(principal, action, resource);
@id("user_daily_spend_cap_2000")
forbid (principal, action == Action::"bank/send", resource)
when { context.input has amount && context.usage.user_window.day.amount + context.input.amount > 2000 };
"#;

/// Two runs of one user hold different run stripes, so only the user stripe, taken after the
/// run's, keeps them from both reading the same window figure and both passing the cap.
#[test]
fn concurrent_runs_of_one_user_cannot_both_pass_a_window_cap() {
    let (p, a, now, b) = runs_with(USER_DAILY_CAP, Limits::default(), false, false);
    let stripe = |c: &DelegationChain| {
        let d =
            attenuo_core::digest::sha256_bytes(attenuo_core::chain_id_of(c).unwrap().as_bytes());
        usize::from_str_radix(&d[..8], 16).unwrap() % super::pipeline::RUN_LOCK_STRIPES_FOR_TESTS
    };
    assert_ne!(
        stripe(&a),
        stripe(&b),
        "the two runs must not share a run stripe"
    );
    let out = pay_at_once(&p, [&a, &b], now);
    assert_eq!(out.iter().filter(|d| d.is_allow()).count(), 1, "{out:#?}");
    let denied = out.iter().find(|d| !d.is_allow()).unwrap();
    assert_eq!(denied.reason, attenuo_policy::REASON_POLICY_DENY);
    assert_eq!(denied.usage.map(|u| u.user_window.day.amount), Some(1500));
    // The run's own usage is the other run's business: zero here.
    assert_eq!(denied.usage.map(|u| u.amount), Some(0));
    // Only the day kind is kept: the hour reads zero.
    assert_eq!(denied.usage.map(|u| u.user_window.hour.amount), Some(0));
    // Both decisions waited on the lock once.
    assert!(p
        .metrics()
        .render()
        .contains("attenuo_run_lock_wait_seconds_count 2\n"));
}

/// A window the store cannot read is the worst case: the amount rule overflows and denies,
/// with a diagnostic, and the call is not charged.
#[test]
fn an_unreadable_window_is_the_worst_case() {
    let (p, a, now, _) = runs_with(USER_DAILY_CAP, Limits::default(), false, true);
    let call = ToolCall::new("bank", "send", json!({"amount": 1}));
    let d = p.decide(&a, &call, now);
    assert!(!d.is_allow(), "{d:#?}");
    assert_eq!(
        d.usage.map(|u| u.user_window.day),
        Some(crate::authz::UNREADABLE_WINDOW)
    );
    assert!(
        d.diagnostics
            .iter()
            .any(|m| m.contains("per-user windows unreadable, worst case assumed")),
        "{:?}",
        d.diagnostics
    );
    // A count rule refuses too.
    let (p, a, now, _) = runs_with(
        "permit(principal, action, resource);\n\
         forbid (principal, action == Action::\"bank/send\", resource) \
         when { context.usage.user_window.hour.calls >= 5 };",
        Limits::default(),
        false,
        true,
    );
    assert_eq!(
        p.decide(&a, &call, now).reason,
        attenuo_policy::REASON_POLICY_DENY
    );
}

/// Sequentially, the second run sees what the first charged, and the record says so.
#[test]
fn a_new_run_does_not_reset_the_users_window() {
    let (p, a, now, b) = runs_with(USER_DAILY_CAP, Limits::default(), false, false);
    let call = ToolCall::new("bank", "send", json!({"amount": 1500}));
    assert!(p.decide(&a, &call, now).is_allow());
    let d = p.decide(&b, &call, now);
    assert_eq!(d.reason, attenuo_policy::REASON_POLICY_DENY, "{d:#?}");
    let small = ToolCall::new("bank", "send", json!({"amount": 500}));
    let d = p.decide(&b, &small, now);
    assert!(d.is_allow(), "{d:#?}");
    let w = d.usage.unwrap().user_window.day;
    assert_eq!((w.calls, w.amount), (1, 1500));
}

/// ADR-0029 in the pipeline: a run whose `bank/send` is gated on an approval, with the
/// decline block set to `block`, and its lease store.
fn declining_run(
    block: Duration,
) -> (
    Pipeline,
    DelegationChain,
    OffsetDateTime,
    Arc<Rendezvous>,
    Arc<MemoryAudit>,
) {
    let (p, chain, now, leases, audit, _) = declining_run_with_policy(block);
    (p, chain, now, leases, audit)
}

/// The policy of [`declining_run`]: everything permitted, `bank/send` gated on an approval
/// unless `gated` is false.
fn declining_engine(gated: bool) -> PolicyEngine {
    let gate = r#"
@id("ask")
@obligation("approval")
forbid (principal, action == Action::"bank/send", resource)
when { !context.approval.present };
"#;
    PolicyEngineBuilder::new()
        .with_catalog(ToolCatalog::new().with("bank", "send", ToolAttrs::new()))
        .with_policies_str(&format!(
            "permit(principal, action, resource);\n{}",
            if gated { gate } else { "" }
        ))
        .build()
        .unwrap()
}

/// [`declining_run`], with the shared policy so that a test can reload it.
#[allow(clippy::type_complexity)]
fn declining_run_with_policy(
    block: Duration,
) -> (
    Pipeline,
    DelegationChain,
    OffsetDateTime,
    Arc<Rendezvous>,
    Arc<MemoryAudit>,
    Arc<SharedPolicy>,
) {
    let now = OffsetDateTime::now_utc();
    let leases = Arc::new(Rendezvous {
        inner: MemoryLeaseStore::new(),
        readers: Mutex::new(0),
        window_readers: Mutex::new(0),
        arrived: Condvar::new(),
        window_arrived: Condvar::new(),
        stale: false.into(),
        no_windows: false.into(),
        no_declined: false.into(),
        no_cnf: false.into(),
        no_check: false.into(),
        on_failed_check: Mutex::new(None),
        before_find_spans: Mutex::new(None),
    });
    leases
        .register(&LeaseId::new("l1"), None, now + Duration::hours(1))
        .unwrap();
    let policy = Arc::new(SharedPolicy::new(declining_engine(true)));
    let audit = Arc::new(MemoryAudit::new());
    let pipeline =
        Pipeline::new(policy.clone(), leases.clone(), audit.clone()).with_decline_block(block);
    let chain = DelegationChain::root(
        OriginatingUser {
            subject: "alice".into(),
            issuer: "idp".into(),
            authenticated_at: now,
            attributes: Default::default(),
        },
        AgentId::new("planner"),
        CapabilitySet::from_iter([Capability::new("bank", "send")]),
        now,
        Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap();
    let chain = super::bind_hops(&*leases, chain);
    (pipeline, chain, now, leases, audit, policy)
}

/// A request that presented the hop's token and proved `jkt` (or nothing).
fn holder(jkt: Option<&str>) -> CallContext {
    CallContext {
        jkt: jkt.map(str::to_string),
        token_presented: true,
        ..CallContext::default()
    }
}

fn decline(leases: &Rendezvous, id: Uuid, now: OffsetDateTime) {
    decide(leases, id, false, now);
}

fn decide(leases: &Rendezvous, id: Uuid, grant: bool, now: OffsetDateTime) {
    let operator = Approver {
        subject: "urn:attenuo:admin".into(),
        method: attenuo_audit::ApprovalMethod::AdminToken,
    };
    leases
        .decide_approval(&id.to_string(), grant, &operator, now)
        .unwrap();
}

/// The block is checked only where the policy asks for an approval: a call the policy
/// allows (after a reload) is allowed inside the window, and a revoked lease is refused for
/// the lease, as before, without naming the declined approval.
#[test]
fn the_block_applies_only_to_a_call_the_policy_gates_adr0029() {
    let (p, chain, now, leases, audit, policy) = declining_run_with_policy(Duration::seconds(60));
    let call = ToolCall::new("bank", "send", json!({"to": "x"}));
    let k1 = holder(Some("k1"));
    let first = p
        .decide_with(&chain, &call, &k1, now)
        .approval
        .unwrap()
        .approval_id;
    decline(&leases, first, now);
    let at = now + Duration::seconds(10);
    assert_eq!(
        p.decide_with(&chain, &call, &k1, at).reason,
        REASON_APPROVAL_DECLINED
    );

    // The policy is reloaded to permit the call: allowed, though the block has not ended.
    policy.swap(
        Arc::new(declining_engine(false)),
        &crate::cluster::Changing::for_tests(),
    );
    let d = p.decide_with(&chain, &call, &k1, at);
    assert!(d.is_allow(), "{d:#?}");
    assert_eq!(d.reason, attenuo_policy::REASON_POLICY_ALLOW);
    assert!(d.declined.is_none());
    let record = audit.snapshot().unwrap().last().unwrap().record.clone();
    assert!(record.approval.is_none(), "{record:?}");

    // Gated again, the call is blocked again; once the lease is revoked it is refused for
    // the lease, and the declined approval is not named.
    policy.swap(
        Arc::new(declining_engine(true)),
        &crate::cluster::Changing::for_tests(),
    );
    assert_eq!(
        p.decide_with(&chain, &call, &k1, at).reason,
        REASON_APPROVAL_DECLINED
    );
    leases.revoke(&LeaseId::new("l1"), "test", at).unwrap();
    let d = p.decide_with(&chain, &call, &k1, at);
    assert_eq!(d.reason, "lease_revoked", "{d:#?}");
    assert!(d.declined.is_none());
    let record = audit.snapshot().unwrap().last().unwrap().record.clone();
    assert_eq!(record.reason, "lease_revoked");
    assert!(record.approval.is_none(), "{record:?}");
}

/// A granted approval is taken before the block is looked at: holder `k1`'s request was
/// declined, an unbound request for the same call was then granted, and `k1`'s next call
/// uses that grant (an unbound approval is any holder's, ADR-0027). The call after it,
/// with no grant left, is blocked again.
#[test]
fn a_granted_approval_is_used_before_the_block_is_checked_adr0029() {
    let (p, chain, now, leases, _) = declining_run(Duration::seconds(60));
    let call = ToolCall::new("bank", "send", json!({"to": "x"}));
    let k1 = holder(Some("k1"));
    let first = p
        .decide_with(&chain, &call, &k1, now)
        .approval
        .unwrap()
        .approval_id;
    decline(&leases, first, now);
    let at = now + Duration::seconds(5);
    let unbound = p
        .decide_with(&chain, &call, &holder(None), at)
        .approval
        .unwrap()
        .approval_id;
    assert_ne!(unbound, first);
    decide(&leases, unbound, true, at);

    let d = p.decide_with(&chain, &call, &k1, at + Duration::seconds(1));
    assert!(d.is_allow(), "{d:#?}");
    assert_eq!(d.reason, attenuo_policy::REASON_POLICY_ALLOW);
    assert_eq!(
        d.consumed_approval.as_ref().map(|(id, _)| *id),
        Some(unbound)
    );
    assert!(d.declined.is_none());

    let d = p.decide_with(&chain, &call, &k1, at + Duration::seconds(2));
    assert_eq!(d.reason, REASON_APPROVAL_DECLINED, "{d:#?}");
    assert_eq!(d.declined.unwrap().approval_id, first);
}

/// The block follows the exact holder binding: a decline asked for with key `k1` blocks
/// `k1` only, not `k2` nor a request with no binding; a decline asked for with no binding
/// blocks only requests with none. It ends `block` after the decline.
#[test]
fn a_decline_blocks_its_exact_holder_until_the_block_ends_adr0029() {
    let (p, chain, now, leases, audit) = declining_run(Duration::seconds(60));
    let call = ToolCall::new("bank", "send", json!({"to": "x"}));
    let k1 = holder(Some("k1"));
    let d = p.decide_with(&chain, &call, &k1, now);
    assert_eq!(d.reason, attenuo_policy::REASON_APPROVAL_REQUIRED);
    let first = d.approval.unwrap().approval_id;
    decline(&leases, first, now);

    let d = p.decide_with(&chain, &call, &k1, now + Duration::seconds(10));
    assert_eq!(d.reason, REASON_APPROVAL_DECLINED);
    assert!(!d.is_allow());
    assert!(d.approval.is_none());
    let blocked = d.declined.unwrap();
    assert_eq!(blocked.approval_id, first);
    assert_eq!(blocked.blocked_until, now + Duration::seconds(60));
    let record = audit.snapshot().unwrap().last().unwrap().record.clone();
    assert_eq!(record.reason, REASON_APPROVAL_DECLINED);
    let info = record.approval.as_ref().unwrap();
    assert_eq!(
        (info.id, info.blocked_until, info.by.as_deref()),
        (first, Some(now + Duration::seconds(60)), None)
    );

    // Another key, and no key at all, are other holders: asked as usual.
    for other in [holder(Some("k2")), holder(None)] {
        let d = p.decide_with(&chain, &call, &other, now + Duration::seconds(10));
        assert_eq!(
            d.reason,
            attenuo_policy::REASON_APPROVAL_REQUIRED,
            "{:?}",
            other.jkt
        );
        let id = d.approval.unwrap().approval_id;
        assert_ne!(id, first);
        if other.jkt.is_none() {
            // A decline of the unbound request blocks the unbound requests only.
            decline(&leases, id, now + Duration::seconds(10));
            let d = p.decide_with(&chain, &call, &other, now + Duration::seconds(20));
            assert_eq!(d.reason, REASON_APPROVAL_DECLINED);
            assert_eq!(d.declined.unwrap().approval_id, id);
        }
    }
    let d = p.decide_with(&chain, &call, &k1, now + Duration::seconds(59));
    assert_eq!(d.reason, REASON_APPROVAL_DECLINED);
    let d = p.decide_with(&chain, &call, &k1, now + Duration::seconds(60));
    assert_eq!(d.reason, attenuo_policy::REASON_APPROVAL_REQUIRED);
    assert!(p
        .metrics()
        .render()
        .contains("attenuo_approvals_reask_refused_total 3\n"));
}

/// Off (zero) never reads the declined approvals; a failed read asks as before, with a
/// diagnostic, so a person still has to approve the call.
#[test]
fn off_or_unreadable_the_call_is_asked_as_before_adr0029() {
    let call = ToolCall::new("bank", "send", json!({"to": "x"}));
    let (p, chain, now, leases, _) = declining_run(Duration::ZERO);
    let first = p
        .decide_with(&chain, &call, &holder(None), now)
        .approval
        .unwrap()
        .approval_id;
    decline(&leases, first, now);
    leases
        .no_declined
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let d = p.decide_with(&chain, &call, &holder(None), now);
    assert_eq!(d.reason, attenuo_policy::REASON_APPROVAL_REQUIRED);
    assert!(
        d.diagnostics.is_empty(),
        "off reads nothing: {:?}",
        d.diagnostics
    );
    assert!(p
        .metrics()
        .render()
        .contains("attenuo_approvals_decline_lookup_errors_total 0\n"));

    let (p, chain, now, leases, _) = declining_run(Duration::seconds(60));
    let first = p
        .decide_with(&chain, &call, &holder(None), now)
        .approval
        .unwrap()
        .approval_id;
    decline(&leases, first, now);
    leases
        .no_declined
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let d = p.decide_with(&chain, &call, &holder(None), now);
    assert_eq!(d.reason, attenuo_policy::REASON_APPROVAL_REQUIRED);
    assert!(d.approval.is_some());
    assert!(
        d.diagnostics
            .iter()
            .any(|m| m.starts_with("declined approvals unreadable")),
        "{:?}",
        d.diagnostics
    ); // Each failed read is counted, so a store that keeps failing shows.
    p.decide_with(&chain, &call, &holder(None), now);
    assert!(p
        .metrics()
        .render()
        .contains("attenuo_approvals_decline_lookup_errors_total 2\n"));
}

/// ADR-0033: a call the policy gates opens (or joins) an approval only for a request that
/// proves exactly the binding the lease store recorded for the hop's token. Each row: what is
/// recorded, whether the chain came without its token, what the request proved, and whether
/// an approval opens. Refused, the decision is `approval_holder_required`, the record says so,
/// no approval is stored, and the diagnostics say why.
#[test]
fn a_gated_call_opens_an_approval_only_for_the_tokens_holder_adr0033() {
    use attenuo_core::REASON_APPROVAL_HOLDER_REQUIRED;
    use base64::Engine as _;
    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
    let other = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([8u8; 32]);
    let jkt = attenuo_token::Confirmation::Jkt(key.clone());
    let x5t = attenuo_token::Confirmation::X5tS256(key.clone());
    let ctx = |token_presented: bool, jkt: Option<&str>, x5t: Option<&str>| CallContext {
        jkt: jkt.map(str::to_string),
        x5t_s256: x5t.map(str::to_string),
        token_presented,
        ..CallContext::default()
    };
    let cases: Vec<(
        Option<Option<&attenuo_token::Confirmation>>,
        CallContext,
        bool,
    )> = vec![
        // Recorded as bound to a key: only a request proving that key opens one.
        (Some(Some(&jkt)), ctx(false, None, None), false),
        (Some(Some(&jkt)), ctx(true, Some(&key), None), true),
        (Some(Some(&jkt)), ctx(true, Some(&other), None), false),
        (Some(Some(&jkt)), ctx(true, None, Some(&key)), false),
        // Recorded as bound to a certificate.
        (Some(Some(&x5t)), ctx(false, None, None), false),
        (Some(Some(&x5t)), ctx(true, None, Some(&key)), true),
        (Some(Some(&x5t)), ctx(true, Some(&key), None), false),
        // Recorded as a bearer token: a request that proves nothing, the PEP's too.
        (Some(None), ctx(false, None, None), true),
        (Some(None), ctx(true, None, None), true),
        (Some(None), ctx(true, Some(&key), None), false),
        // Not recorded (issued before the upgrade): refused only for a chain without its
        // token, whose holder says nothing about the token.
        (None, ctx(false, None, None), false),
        (None, ctx(true, None, None), true),
        (None, ctx(true, Some(&key), None), true),
        // The default context is a chain without its token (fail closed), so `decide`, which
        // passes it, opens no approval for a lease with no record.
        (None, CallContext::default(), false),
        (Some(Some(&jkt)), CallContext::default(), false),
        (Some(None), CallContext::default(), true),
    ];
    for (i, (recorded, ctx, opens)) in cases.into_iter().enumerate() {
        let (p, chain, now, leases, audit, _) = declining_run_with_policy(Duration::ZERO);
        let lease = LeaseId::new("l1");
        if let Some(cnf) = recorded {
            leases.record_cnf(&lease, cnf).unwrap();
        }
        let call = ToolCall::new("bank", "send", json!({"to": "x"}));
        let d = p.decide_with(&chain, &call, &ctx, now);
        assert!(!d.is_allow(), "{i}");
        let record = audit.snapshot().unwrap().last().unwrap().record.clone();
        let stored = leases
            .approvals_for_call(
                &lease,
                &call.call_hash(),
                attenuo_audit::ApprovalState::Pending,
            )
            .unwrap();
        if opens {
            assert_eq!(
                d.reason,
                attenuo_policy::REASON_APPROVAL_REQUIRED,
                "{i}: {d:#?}"
            );
            assert!(d.approval.is_some(), "{i}");
            assert_eq!(stored.len(), 1, "{i}");
        } else {
            assert_eq!(d.reason, REASON_APPROVAL_HOLDER_REQUIRED, "{i}: {d:#?}");
            assert!(d.approval.is_none() && d.declined.is_none(), "{i}");
            assert!(stored.is_empty(), "{i}");
            assert_eq!(record.reason, REASON_APPROVAL_HOLDER_REQUIRED, "{i}");
            assert_eq!(record.decision, attenuo_core::Decision::Deny, "{i}");
            assert!(record.approval.is_none(), "{i}");
            assert!(
                d.diagnostics
                    .iter()
                    .any(|m| m.contains("no approval is opened")),
                "{i}: {:?}",
                d.diagnostics
            );
        }
    }
}

/// ADR-0033: when the hop's token binding cannot be read, a chain without its token is
/// refused an approval (fail closed), and a request with the hop's token, which proved what
/// the token has, is asked as before.
#[test]
fn an_unreadable_token_binding_refuses_only_an_unsigned_chain_adr0033() {
    let (p, chain, now, leases, _audit, _) = declining_run_with_policy(Duration::ZERO);
    leases
        .no_cnf
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let call = ToolCall::new("bank", "send", json!({"to": "x"}));
    // The default context: a chain without its token.
    let d = p.decide_with(&chain, &call, &CallContext::default(), now);
    assert_eq!(
        d.reason,
        attenuo_core::REASON_APPROVAL_HOLDER_REQUIRED,
        "{d:#?}"
    );
    assert!(d.approval.is_none());
    assert!(
        d.diagnostics.iter().any(|m| m.contains("unreadable")),
        "{:?}",
        d.diagnostics
    );
    let presented = CallContext {
        token_presented: true,
        ..CallContext::default()
    };
    let d = p.decide_with(&chain, &call, &presented, now);
    assert_eq!(d.reason, attenuo_policy::REASON_APPROVAL_REQUIRED, "{d:#?}");
    assert!(d.approval.is_some());
}

/// ADR-0039, plan PR 3: the run and user lock stripes. The default tenant keeps the input it
/// had before tenants (the chain id; `[issuer, subject]`), so a single-tenant server
/// serialises the same runs and users together; any other tenant's input holds the tenant,
/// so two tenants' runs or users of one name do not share a stripe by that name. The values
/// are pinned against SHA-256 computed apart from this code.
#[test]
fn lock_stripes_keep_the_default_input_and_take_the_tenant_for_others() {
    use super::pipeline::run_stripe;
    use super::windows::user_stripe;
    let default = attenuo_core::TenantId::default_tenant();
    let team = attenuo_core::TenantId::parse("team-a").unwrap();
    for (chain, theirs, ours) in [
        ("chain-1", 209, 579),
        ("chain-2", 865, 722),
        ("run-xyz", 512, 279),
    ] {
        assert_eq!(run_stripe(&default, chain, 1024), theirs, "{chain}");
        assert_eq!(run_stripe(&team, chain, 1024), ours, "{chain}");
    }
    let user = OriginatingUser {
        issuer: "https://idp.example".into(),
        subject: "alice".into(),
        authenticated_at: OffsetDateTime::UNIX_EPOCH,
        attributes: Default::default(),
    };
    assert_eq!(user_stripe(&default, &user, 1024), 259);
    assert_eq!(user_stripe(&team, &user, 1024), 311);
}

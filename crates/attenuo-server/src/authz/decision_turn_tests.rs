//! Turns in whole decisions ([`super::turns`]): what a call gets that had none in time, that
//! nothing but work on a core holds one, and what becomes of work whose request has gone.

use super::turns::{Asker, Turn, Turns};
use super::*;
use attenuo_audit::{
    Approval, ApprovalMethod, ApprovalState, ApprovalStore, ApprovalTake, Approver, AuditEntry,
    AuditError, AuditSink, Holder, LeaseRegistry, MemoryAudit, SqliteLeaseStore, VerifyReport,
};
use attenuo_core::fingerprint::fingerprints;
use attenuo_core::tenant::TenantId;
use attenuo_core::{
    AgentId, ArgConstraint, Capability, CapabilitySet, DecisionRecord, DelegationChain, LeaseId,
    OriginatingUser, RecordKind, ResultCall, ToolCall, UntrustedKind,
};
use attenuo_policy::{PolicyEngineBuilder, ToolAttrs, ToolCatalog};
use attenuo_proxy::{Authorizer, CallContext};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use time::OffsetDateTime;

const ASKS: &str = r#"
permit(principal, action, resource);
@id("ask")
@obligation("approval")
forbid(principal, action == Action::"mail/send", resource)
when { !context.approval.present };
"#;

/// Reads the run's usage, so its calls are decided one after another.
const COUNTS: &str = r#"
permit(principal, action, resource) when { context.usage.calls < 100 };
"#;

const SHORT: Duration = Duration::from_millis(50);
const LONG: Duration = Duration::from_secs(60);

/// A memory log that says how many turns were free at each append.
struct Watched {
    log: MemoryAudit,
    turns: Arc<Turns>,
    free: Mutex<Vec<usize>>,
}

impl AuditSink for Watched {
    fn append(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        self.free.lock().unwrap().push(self.turns.free());
        self.log.append(record)
    }
    fn head(&self) -> Result<Option<AuditEntry>, AuditError> {
        self.log.head()
    }
    fn range(&self, from_seq: u64, limit: usize) -> Result<Vec<AuditEntry>, AuditError> {
        self.log.range(from_seq, limit)
    }
    fn verify_chain(&self) -> Result<VerifyReport, AuditError> {
        self.log.verify_chain()
    }
}

struct Setup {
    p: Arc<Pipeline>,
    turns: Arc<Turns>,
    issuer: attenuo_token::Issuer,
    audit: Arc<Watched>,
    leases: Arc<SqliteLeaseStore>,
    chain: DelegationChain,
    now: OffsetDateTime,
}

/// A pipeline with one turn, for which a decision waits `wait`.
fn setup(policies: &str, wait: Duration) -> Setup {
    setup_with(policies, wait, true)
}

/// As [`setup`]; without `line` the pipeline has no turns, as with tenancy off.
fn setup_with(policies: &str, wait: Duration, line: bool) -> Setup {
    let now = OffsetDateTime::now_utc();
    let leases = Arc::new(SqliteLeaseStore::open_in_memory().unwrap());
    let lease = LeaseId::new("run");
    let hour = time::Duration::hours(1);
    leases.register(&lease, None, now + hour).unwrap();
    leases.record_cnf(&lease, None).unwrap();
    let engine = PolicyEngineBuilder::new()
        .with_catalog(
            ToolCatalog::new()
                .with("mail", "read", ToolAttrs::new().readonly(true))
                .with("mail", "send", ToolAttrs::new()),
        )
        .with_policies_str(policies)
        .build()
        .unwrap();
    let turns = Turns::new(1, wait);
    let audit = Arc::new(Watched {
        log: MemoryAudit::new(),
        turns: Arc::clone(&turns),
        free: Mutex::default(),
    });
    let issuer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    });
    let p = Pipeline::new(
        Arc::new(SharedPolicy::new(engine)),
        leases.clone(),
        audit.clone(),
    )
    .with_approval_verifier(issuer.verifier())
    .with_turns(line.then(|| Arc::clone(&turns)));
    let user = OriginatingUser {
        subject: "alice".into(),
        issuer: "idp".into(),
        authenticated_at: now,
        attributes: Default::default(),
    };
    let pinned = ArgConstraint::Equals(json!("bob"));
    let caps = CapabilitySet::from_iter([
        Capability::new("mail", "read"),
        Capability::new("mail", "send").with_constraint("cc", pinned),
    ]);
    let chain = DelegationChain::root(user, AgentId::new("a"), caps, now, hour, lease).unwrap();
    Setup {
        p: Arc::new(p),
        turns,
        issuer,
        audit,
        chain: super::bind_hops(&*leases, chain),
        leases,
        now,
    }
}

impl Setup {
    /// The only turn, held by another call of the tenant.
    fn busy(&self) -> Turn {
        let of = TenantId::default_tenant();
        self.turns.take(&of, None, &Asker::default()).unwrap()
    }

    fn call(&self, tool: &str) -> PipelineDecision {
        self.call_with(tool, None)
    }

    /// [`call`](Self::call) with an approval token.
    fn call_with(&self, tool: &str, approval_token: Option<String>) -> PipelineDecision {
        let call = ToolCall::new("mail", tool, json!({"to": TEXT, "cc": "bob"}));
        let ctx = CallContext {
            token_presented: true,
            approval_token,
            ..CallContext::default()
        };
        self.p.decide_with(&self.chain, &call, &ctx, self.now)
    }

    fn authorizer(&self) -> ServerAuthorizer {
        let pipeline = Arc::clone(&self.p);
        ServerAuthorizer::new(self.issuer.verifier(), pipeline, TenantId::default_tenant())
    }

    /// An approval of `send`, granted.
    fn granted(&self) -> String {
        let asked = self.call("send").approval.expect("an approval is opened");
        let id = asked.approval_id.to_string();
        self.grant(&id);
        id
    }

    fn grant(&self, id: &str) {
        let by = Approver {
            subject: "operator".into(),
            method: ApprovalMethod::AdminToken,
        };
        let decided = self.leases.decide_approval(id, true, &by, self.now);
        decided.unwrap();
    }

    fn last(&self) -> DecisionRecord {
        self.audit.log.snapshot().unwrap().pop().unwrap().record
    }

    fn records(&self) -> usize {
        self.audit.log.snapshot().unwrap().len()
    }

    /// `read` was answered with `TEXT`, and the result is recorded.
    fn read(&self) {
        let call = ToolCall::new("mail", "read", json!({}));
        let d = self.p.decide(&self.chain, &call, self.now);
        assert!(d.is_allow(), "{d:?}");
        let result = json!({"text": TEXT});
        self.p
            .record_result(
                &ResultCall::of(&self.chain, &call),
                d.decision_id,
                result_digest(&result).unwrap(),
                &fingerprints(&result),
                false,
                self.now,
            )
            .unwrap();
    }

    /// Wait until `n` wait for a turn.
    fn until_waiting(&self, n: usize) {
        let end = Instant::now() + LONG;
        while self.turns.waiting() != n {
            assert!(Instant::now() < end, "never {n} in the line");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Wait until the log holds `n` records.
    fn until_recorded(&self, n: usize) {
        let end = Instant::now() + LONG;
        while self.records() < n {
            assert!(Instant::now() < end, "not recorded");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// Store `like` as an approval asked for now, and grant it.
pub(crate) fn grant_anew(
    leases: &dyn ApprovalStore,
    like: &Approval,
    method: ApprovalMethod,
    now: OffsetDateTime,
) {
    let asked = Approval {
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        ..like.clone()
    };
    leases.create_approval(&asked).unwrap();
    let by = Approver {
        subject: "who".into(),
        method,
    };
    leases.decide_approval(&asked.id, true, &by, now).unwrap();
}

const TEXT: &str = "mallory@evil.example";

/// A call whose turn does not come in time is denied for that and recorded, opens and spends no
/// approval, and the same call is allowed by its approval once there is a turn.
#[test]
fn a_call_without_a_turn_is_denied_and_keeps_its_approval() {
    let s = setup(ASKS, SHORT);
    let busy = s.busy();
    let d = s.call("send");
    assert_eq!(d.reason, REASON_DECISION_WAIT_EXCEEDED, "{d:?}");
    assert!(!d.is_allow() && d.approval.is_none() && d.policy_ids.is_empty());
    assert_eq!(s.records(), 1);
    assert_eq!(s.last().reason, REASON_DECISION_WAIT_EXCEEDED);
    assert!(s.leases.pending_approvals(10).unwrap().is_empty());
    drop(busy);

    let id = s.granted();
    let busy = s.busy();
    let d = s.call("send");
    assert_eq!(d.reason, REASON_DECISION_WAIT_EXCEEDED, "{d:?}");
    assert!(d.consumed_approval.is_none() && s.last().approval.is_none());
    drop(busy);

    let d = s.call("send");
    assert!(d.is_allow(), "{d:?}");
    let used = d.consumed_approval.map(|(id, _)| id.to_string());
    assert_eq!(used, Some(id));
}

/// An approval is taken once the turn has come and the policy has said yes: while the call
/// waits it can be read as granted. So also the one that a presented token names.
#[test]
fn an_approval_is_taken_after_the_wait() {
    for by_token in [false, true] {
        let s = setup(ASKS, LONG);
        let id = s.granted();
        let approval = s.leases.approval(&id).unwrap().unwrap();
        let token = crate::routes::approvals::approval_token(&s.issuer, &approval, s.now);
        let token = token.filter(|_| by_token);
        let busy = s.busy();
        let d = std::thread::scope(|t| {
            let call = t.spawn(|| s.call_with("send", token.clone()));
            s.until_waiting(1);
            let waiting = s.leases.approval(&id).unwrap().unwrap();
            assert_eq!(waiting.state, ApprovalState::Granted);
            drop(busy);
            call.join().unwrap()
        });
        assert!(d.is_allow(), "{d:?}");
        assert_eq!(d.approval_by_token, by_token);
        assert_eq!(d.consumed_approval.unwrap().0.to_string(), id);
        let taken = s.leases.approval(&id).unwrap().unwrap();
        assert_eq!(taken.state, ApprovalState::Consumed);

        // The token again: its approval is spent.
        if by_token {
            let d = s.call_with("send", token);
            assert_eq!(d.reason, attenuo_core::REASON_APPROVAL_INVALID, "{d:?}");
            assert!(d.diagnostics[0].contains("state: consumed"), "{d:?}");
        }
    }
}

/// Another call takes the approval while this one is decided, and there may be a new one then.
/// What this call gets is what the policy says about an approval that it took, never about one
/// it only saw.
#[test]
fn a_call_that_only_saw_an_approval_is_not_allowed_by_it() {
    use ApprovalMethod::{AdminToken, IdToken};
    const BY_OPERATOR: &str = r#"
permit(principal, action, resource);
@id("ask")
@obligation("approval")
forbid(principal, action == Action::"mail/send", resource)
when { !context.approval.present };
@id("operator")
forbid(principal, action == Action::"mail/send", resource)
when { context.approval.present && context.approval.by != "operator" };
"#;
    // (the policy, who grants the new one each time, how often the policy is asked, the
    // answer, how many approvals are left granted)
    type Case = (
        &'static str,
        &'static [Option<ApprovalMethod>],
        usize,
        &'static str,
        usize,
    );
    let cases: [Case; 6] = [
        (ASKS, &[None], 2, "approval_required", 0),
        (BY_OPERATOR, &[Some(AdminToken)], 1, "allow", 0),
        (BY_OPERATOR, &[Some(IdToken)], 2, "policy", 1),
        (ASKS, &[Some(IdToken)], 2, "allow", 0),
        (ASKS, &[Some(IdToken), None], 3, "approval_required", 0),
        // It looks twice at most.
        (
            ASKS,
            &[Some(IdToken), Some(AdminToken)],
            3,
            "approval_required",
            1,
        ),
    ];
    for (i, (policies, next, asked, answer, left)) in cases.into_iter().enumerate() {
        let s = setup(policies, LONG);
        let first = s.leases.approval(&s.granted()).unwrap().unwrap();
        let times = Arc::new(AtomicUsize::new(0));
        let (leases, count, now) = (s.leases.clone(), Arc::clone(&times), s.now);
        let next: Vec<Option<ApprovalMethod>> = next.to_vec();
        let of = first.clone();
        *s.p.mid_decision_hook.lock().unwrap() = Some(Box::new(move || {
            let n = count.fetch_add(1, Ordering::Relaxed);
            let Some(next) = next.get(n) else { return };
            let (run, hop, call) = (&of.chain_id, &of.lease, &of.call_hash);
            let took = leases.take_approval(run, hop, call, Holder::default(), "another", now);
            assert!(matches!(took, Ok(ApprovalTake::Consumed(_))), "{took:?}");
            let Some(method) = next else { return };
            let again = Approval {
                id: uuid::Uuid::new_v4().to_string(),
                ..of.clone()
            };
            grant_anew(&*leases, &again, *method, now);
        }));
        let d = s.call("send");
        assert_eq!(times.load(Ordering::Relaxed), asked, "{i}: {d:?}");
        assert_eq!(d.is_allow(), answer == "allow", "{i}: {d:?}");
        assert_eq!(
            d.consumed_approval.is_some(),
            answer == "allow",
            "{i}: {d:?}"
        );
        assert_eq!(
            d.approval.is_some(),
            answer == "approval_required",
            "{i}: {d:?}"
        );
        // One that was taken and did not help is given back.
        let (run, call) = (&first.chain_id, &first.call_hash);
        let granted = s
            .leases
            .approvals_for_call(run, call, ApprovalState::Granted);
        assert_eq!(granted.unwrap().len(), left, "{i}: {d:?}");
    }
}

/// An approval granted while the call waits is used, and no second one is asked for.
#[test]
fn an_approval_granted_during_the_wait_is_used() {
    let s = setup(ASKS, LONG);
    let id = s.call("send").approval.unwrap().approval_id.to_string();
    let busy = s.busy();
    let d = std::thread::scope(|t| {
        let call = t.spawn(|| s.call("send"));
        s.until_waiting(1);
        s.grant(&id);
        drop(busy);
        call.join().unwrap()
    });
    assert!(d.is_allow(), "{d:?}");
    assert_eq!(d.consumed_approval.unwrap().0.to_string(), id);
    assert!(s.leases.pending_approvals(10).unwrap().is_empty());
}

/// An approval that was asked for with a key the request did not prove is left to its holder,
/// and the call is refused before it waits.
#[test]
fn an_approval_of_another_holder_is_refused_before_the_wait() {
    let s = setup(ASKS, SHORT);
    let first = s.leases.approval(&s.granted()).unwrap().unwrap();
    let (run, hop, call) = (&first.chain_id, &first.lease, &first.call_hash);
    let none = Holder::default();
    s.leases
        .take_approval(run, hop, call, none, "another", s.now)
        .unwrap();
    let bound = Approval {
        id: uuid::Uuid::new_v4().to_string(),
        jkt: Some("its-key".into()),
        ..first.clone()
    };
    grant_anew(&*s.leases, &bound, ApprovalMethod::AdminToken, s.now);
    let busy = s.busy();
    let d = s.call("send");
    drop(busy);
    assert_eq!(d.reason, attenuo_core::REASON_APPROVAL_INVALID, "{d:?}");
    let named = s.last().approval.map(|a| a.id.to_string());
    assert_eq!(named.as_ref(), Some(&bound.id));
    let left = s.leases.approval(&bound.id).unwrap().unwrap();
    assert_eq!(left.state, ApprovalState::Granted);
}

/// In a run that has read an untrusted result the arguments wait for a turn as well. Without
/// one they count as untrusted, the call is denied for the wait, and waits only once.
#[test]
fn arguments_without_a_turn_count_as_untrusted() {
    let s = setup(ASKS, SHORT);
    s.read();
    let id = s.granted();
    let busy = s.busy();
    let waits = || s.p.metrics().turn_waits();
    let before = waits();
    let d = s.call("send");
    assert_eq!(waits() - before, 1, "it waited once");
    assert_eq!(d.reason, REASON_DECISION_WAIT_EXCEEDED, "{d:?}");
    assert!(d.consumed_approval.is_none());
    let args: Vec<_> = s.last().labels.unwrap().untrusted_args;
    assert_eq!(args.len(), 1, "{args:?}");
    assert_eq!(args[0].arg, "to");
    assert_eq!(args[0].kind, UntrustedKind::Unreadable);
    let said = "no turn came to match the arguments with untrusted results";
    assert!(d.diagnostics.iter().any(|m| m == said), "{d:?}");

    // What Cedar would see for them, and for the same call with a turn.
    let call = ToolCall::new("mail", "send", json!({"to": TEXT, "n": 1, "cc": "bob"}));
    let seen = || {
        let mut run = s.p.run_labels(&s.chain);
        let engine = s.p.policy_snapshot();
        s.p.arg_taint(&engine, &s.chain, &call, &mut run.session)
    };
    let (asker, present) = Asker::new();
    drop(present);
    let without = asker.scope(seen);
    assert_eq!(without.context.untrusted.len(), 2);
    assert!(without.context.contain_untrusted);
    drop(busy);
    assert_eq!(seen().context.untrusted.len(), 1);

    let d = s.call("send");
    assert!(d.is_allow(), "{d:?}");
    assert_eq!(d.consumed_approval.unwrap().0.to_string(), id);
}

/// A call whose arguments had no turn is denied for the wait, also when one is free right after:
/// the policy is not asked about arguments that nobody looked at.
#[test]
fn a_turn_after_the_arguments_comes_too_late() {
    let s = setup(ASKS, SHORT);
    s.read();
    let busy = Mutex::new(Some(s.busy()));
    *s.p.mid_decision_hook.lock().unwrap() = Some(Box::new(move || {
        busy.lock().unwrap().take();
    }));
    let d = s.call("send");
    assert_eq!(s.turns.free(), 1);
    assert_eq!(d.reason, REASON_DECISION_WAIT_EXCEEDED, "{d:?}");
    assert!(s.leases.pending_approvals(10).unwrap().is_empty());
}

/// A turn covers the work on a core: it is back before the record is written, and not asked
/// for before the store has been read.
#[test]
fn no_turn_is_held_while_the_store_is_used() {
    let s = setup(ASKS, LONG);
    s.read();
    let seen = Arc::new(AtomicUsize::new(0));
    let (turns, count) = (Arc::clone(&s.turns), Arc::clone(&seen));
    *s.p.mid_decision_hook.lock().unwrap() = Some(Box::new(move || {
        assert_eq!(turns.free(), 1, "before the policy");
        count.fetch_add(1, Ordering::Relaxed);
    }));
    let id = s.granted();
    assert!(s.call("send").is_allow(), "{id}");
    assert_eq!(seen.load(Ordering::Relaxed), 2);
    let free = s.audit.free.lock().unwrap().clone();
    assert!(free.len() >= 5 && free.iter().all(|n| *n == 1), "{free:?}");
}

/// The wait for the run's lock and the one for a turn end together.
#[test]
fn the_wait_for_the_runs_lock_is_part_of_the_wait() {
    let wait = Duration::from_secs(3);
    let s = setup(COUNTS, wait);
    let (held, is_held) = mpsc::channel();
    let (go_on, goes_on) = mpsc::channel::<()>();
    // The first decision stops here with the run's lock in hand. Each later one goes on.
    let first = Mutex::new(Some((held, goes_on)));
    *s.p.mid_decision_hook.lock().unwrap() = Some(Box::new(move || {
        if let Some((held, goes_on)) = first.lock().unwrap().take() {
            held.send(()).unwrap();
            let _ = goes_on.recv();
        }
    }));
    std::thread::scope(|t| {
        // Dropped with this closure, so that a failure here ends the first decision too.
        let go_on = go_on;
        let first = t.spawn(|| s.call("send"));
        is_held.recv().unwrap();
        let d = s.call("send");
        assert_eq!(d.reason, REASON_DECISION_WAIT_EXCEEDED, "{d:?}");
        assert_eq!(s.turns.free(), 1, "the turn was free all the time");
        // The next has the lock after more than half of its wait, and the rest of it for a turn.
        let busy = s.busy();
        let started = Instant::now();
        let next = t.spawn(|| s.call("send"));
        std::thread::sleep(wait.mul_f32(0.6));
        go_on.send(()).unwrap();
        let d = next.join().unwrap();
        assert_eq!(d.reason, REASON_DECISION_WAIT_EXCEEDED, "{d:?}");
        assert!(started.elapsed() >= wait);
        assert!(started.elapsed() < wait.mul_f32(1.5), "{d:?}");
        drop(busy);
        first.join().unwrap();
    });
    let d = s.call("send");
    assert!(d.is_allow(), "{d:?}");
    assert_eq!(d.usage.map(|u| u.calls), Some(0), "nothing was charged");
}

/// A dry run, an action search and the screen of a list wait for a turn too, without a bound
/// of their own.
#[test]
fn what_decides_nothing_waits_its_turn() {
    let s = setup(ASKS, SHORT);
    let call = ToolCall::new("mail", "read", json!({}));
    let engine = s.p.policy_snapshot();
    let works: [Box<dyn Fn() -> bool + Sync>; 3] = [
        Box::new(|| {
            let labels = attenuo_policy::CallLabels::default();
            let o =
                s.p.evaluate_policy(&engine, &s.chain, &call, &labels, s.now);
            o.is_some_and(|o| o.decision.is_allow())
        }),
        Box::new(|| {
            let found = s.p.would_allow(&engine, &s.chain, &call, &["read"], s.now);
            found == Some(vec![true])
        }),
        Box::new(|| {
            let tools = ["read".to_string(), "send".to_string()];
            s.p.screen_tools(&s.chain, "mail", &tools) == [true, true]
        }),
    ];
    for (i, work) in works.iter().enumerate() {
        let busy = s.busy();
        std::thread::scope(|t| {
            let done = t.spawn(work);
            s.until_waiting(1);
            std::thread::sleep(2 * SHORT);
            assert_eq!(s.turns.waiting(), 1, "{i}");
            drop(busy);
            assert!(done.join().unwrap(), "{i}");
        });
    }
    assert_eq!(s.records(), 0);

    // A request that has gone is told apart from one that nothing is allowed for.
    let busy = s.busy();
    let (asker, present) = Asker::new();
    drop(present);
    asker.scope(|| {
        let labels = attenuo_policy::CallLabels::default();
        let o =
            s.p.evaluate_policy(&engine, &s.chain, &call, &labels, s.now);
        assert!(o.is_none());
        let found = s.p.would_allow(&engine, &s.chain, &call, &["read"], s.now);
        assert!(found.is_none());
    });
    drop(busy);

    // The turn that its arguments would have had is not made up for by the next free one.
    s.read();
    let busy = Mutex::new(Some(s.busy()));
    *s.p.mid_decision_hook.lock().unwrap() = Some(Box::new(move || {
        busy.lock().unwrap().take();
    }));
    let (asker, present) = Asker::new();
    drop(present);
    let send = ToolCall::new("mail", "send", json!({"to": TEXT, "cc": "bob"}));
    let found = asker.scope(|| s.p.would_allow(&engine, &s.chain, &send, &["send"], s.now));
    assert!(found.is_none(), "{found:?}");
    assert_eq!(s.turns.free(), 1);
}

/// The work of a request that goes leaves the line: it runs no policy, and what it would have
/// been is a recorded denial.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_goes_leaves_the_line() {
    // Its own wait would end long after this test has given up.
    let s = Arc::new(setup(ASKS, 10 * LONG));
    let busy = s.busy();
    let of = Arc::clone(&s);
    let request = tokio::spawn(async move {
        let of_it = Arc::clone(&of);
        pipeline::on_blocking_pool(&of.p, move |_| of_it.call("read")).await
    });
    let of = Arc::clone(&s);
    tokio::task::spawn_blocking(move || of.until_waiting(1))
        .await
        .unwrap();
    request.abort();
    let of = Arc::clone(&s);
    tokio::task::spawn_blocking(move || {
        of.until_waiting(0);
        of.until_recorded(1);
    })
    .await
    .unwrap();
    assert_eq!(s.last().reason, REASON_DECISION_WAIT_EXCEEDED);
    assert_eq!(s.turns.free(), 0);
    drop(busy);
    assert_eq!(s.turns.free(), 1);
}

/// A result is recorded although its request went while it waited for its turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_result_is_recorded_whoever_goes() {
    let s = Arc::new(setup(ASKS, SHORT));
    let call = ToolCall::new("mail", "read", json!({}));
    let allowed = s.p.decide(&s.chain, &call, s.now);
    assert!(allowed.is_allow());
    let busy = s.busy();
    let authorizer = Arc::new(s.authorizer());
    for message in [false, true] {
        let (a, of) = (Arc::clone(&authorizer), ResultCall::of(&s.chain, &call));
        let (now, id) = (s.now, allowed.decision_id);
        let value: Arc<Value> = Arc::new(json!({"text": TEXT}));
        let request = tokio::spawn(async move {
            if message {
                a.record_upstream_message(&of, &value, now).await
            } else {
                a.record_result(&of, id, &value, false, now).await
            }
        });
        let of = Arc::clone(&s);
        let n = 1 + usize::from(message);
        tokio::task::spawn_blocking(move || of.until_waiting(n))
            .await
            .unwrap();
        request.abort();
    }
    tokio::time::sleep(2 * SHORT).await;
    assert_eq!((s.turns.waiting(), s.records()), (2, 1));
    drop(busy);
    let of = Arc::clone(&s);
    tokio::task::spawn_blocking(move || of.until_recorded(3))
        .await
        .unwrap();
    let log = s.audit.log.snapshot().unwrap();
    let results = log.iter().filter(|e| e.record.result.is_some());
    assert!(results.clone().count() == 2, "{log:?}");
    assert!(results
        .clone()
        .all(|e| e.record.kind != RecordKind::Decision));
}

/// A tenant's results and messages wait for their record with so many threads and no more, and
/// all are written in the end, whoever goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_records_take_so_many_threads() {
    let s = Arc::new(setup(ASKS, SHORT));
    let places = pipeline::records_at_once(&s.turns);
    let many = places + 20;
    let call = ToolCall::new("mail", "read", json!({}));
    let allowed = s.p.decide(&s.chain, &call, s.now);
    assert!(allowed.is_allow());
    let authorizer = Arc::new(s.authorizer());
    let busy = s.busy();
    let requests: Vec<_> = (0..many)
        .map(|i| {
            let (a, of) = (Arc::clone(&authorizer), ResultCall::of(&s.chain, &call));
            let (now, id) = (s.now, allowed.decision_id);
            let value: Arc<Value> = Arc::new(json!({"text": TEXT}));
            tokio::spawn(async move {
                if i % 2 == 0 {
                    a.record_upstream_message(&of, &value, now).await
                } else {
                    a.record_result(&of, id, &value, false, now).await
                }
            })
        })
        .collect();
    let of = Arc::clone(&s);
    tokio::task::spawn_blocking(move || of.until_waiting(places))
        .await
        .unwrap();
    tokio::time::sleep(4 * SHORT).await;
    assert_eq!(s.turns.waiting(), places);
    // The last ones first: they wait for a place.
    for request in requests.into_iter().rev() {
        request.abort();
        let _ = request.await;
    }
    tokio::time::sleep(SHORT).await;
    drop(busy);
    let of = Arc::clone(&s);
    tokio::task::spawn_blocking(move || of.until_recorded(1 + many))
        .await
        .unwrap();
}

/// A message of a stream has its place before it comes to be recorded, also when none is free
/// for another, and keeps it until it is written, whoever goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_streams_record_has_the_place_it_took() {
    let s = Arc::new(setup(ASKS, SHORT));
    let authorizer = Arc::new(s.authorizer());
    let mut rooms = Vec::new();
    for _ in 0..pipeline::records_at_once(&s.turns) {
        rooms.push(authorizer.room_to_record().await.expect("with turns"));
    }
    let another = || tokio::time::timeout(SHORT, authorizer.room_to_record());
    assert!(another().await.is_err(), "all are taken");
    let busy = s.busy();
    let call = ToolCall::new("mail", "read", json!({}));
    let (of, now) = (ResultCall::of(&s.chain, &call), s.now);
    let (a, room) = (Arc::clone(&authorizer), rooms.pop().unwrap());
    let request = tokio::spawn(async move {
        let value: Arc<Value> = Arc::new(json!({"text": TEXT}));
        room.hold(a.record_upstream_message(&of, &value, now)).await
    });
    let of = Arc::clone(&s);
    let waits = tokio::task::spawn_blocking(move || of.until_waiting(1));
    waits.await.unwrap();
    request.abort();
    let _ = request.await;
    assert!(another().await.is_err(), "the record is not written yet");
    drop(busy);
    let of = Arc::clone(&s);
    let written = tokio::task::spawn_blocking(move || of.until_recorded(1));
    written.await.unwrap();
    let free = tokio::time::timeout(LONG, authorizer.room_to_record());
    assert!(free.await.expect("its place is free").is_some());
    drop(rooms);
    // Without turns there is no count.
    let plain = setup_with(ASKS, SHORT, false).authorizer();
    assert!(plain.room_to_record().await.is_none());
}

/// A record keeps what its message takes at the proxy until it is written, whoever goes, with
/// turns and without.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_keeps_the_room_of_its_message() {
    for turns in [true, false] {
        let s = Arc::new(setup_with(ASKS, SHORT, turns));
        let authorizer = Arc::new(s.authorizer());
        let call = ToolCall::new("mail", "read", json!({}));
        let (of, now) = (ResultCall::of(&s.chain, &call), s.now);
        let held = Arc::new(());
        let room = attenuo_proxy::Room::new(Arc::clone(&held));
        let busy = turns.then(|| s.busy());
        let record = async move {
            let value: Arc<Value> = Arc::new(json!({"text": TEXT}));
            let record = authorizer.record_upstream_message(&of, &value, now);
            room.hold_message(record).await
        };
        if let Some(busy) = busy {
            let request = tokio::spawn(record);
            let of = Arc::clone(&s);
            let waits = tokio::task::spawn_blocking(move || of.until_waiting(1));
            waits.await.unwrap();
            request.abort();
            let _ = request.await;
            assert_eq!(Arc::strong_count(&held), 2, "the record is not written yet");
            drop(busy);
        } else {
            record.await.unwrap();
        }
        let of = Arc::clone(&s);
        let written = tokio::task::spawn_blocking(move || of.until_recorded(1));
        written.await.unwrap();
        for _ in 0..500 {
            if Arc::strong_count(&held) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(Arc::strong_count(&held), 1);
    }
}

/// A tenant has places for as many records as there are turns, within bounds.
#[test]
fn the_places_for_records_follow_the_turns() {
    for (turns, records) in [(1, 8), (8, 8), (9, 9), (64, 64), (65, 64), (4096, 64)] {
        let turns = Turns::new(turns, LONG);
        assert_eq!(pipeline::records_at_once(&turns), records);
    }
}

/// The server runs on as many threads as its config asks for.
#[test]
fn the_server_starts_with_the_threads_of_its_config() {
    let main = include_str!("../main.rs");
    assert!(main.contains(".max_blocking_threads(attenuo_server::blocking_threads(&config))"));
}

/// Without a line of turns every call is decided at once, also by an asker that has gone.
#[test]
fn without_a_line_nothing_waits() {
    let s = setup_with(ASKS, SHORT, false);
    let busy = s.busy();
    let (asker, present) = Asker::new();
    drop(present);
    assert!(asker.scope(|| s.call("read")).is_allow());
    drop(busy);
}

/// Every place that runs the policy or works out fingerprints does so in a turn. A new caller
/// takes one, or is named here with its reason.
#[test]
fn every_caller_takes_a_turn() {
    const WORK: [&str; 7] = [
        ".authorize_labelled(",
        ".authorize(&",
        "engine.screen_tool",
        "arg_probes(",
        "result_digest(",
        "fingerprints(",
        "fingerprints_up_to(",
    ];
    // (file, line of code without its indent): what runs inside the turn of its caller.
    const INSIDE: [(&str, &str); 2] = [
        (
            "authz/pipeline.rs",
            "let taken = fingerprints_up_to(value, MAX_ARG_PROBES);",
        ),
        (
            "authz/authorizer.rs",
            "OutputLabel::Untrusted => fingerprints(result),",
        ),
    ];
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut dirs = vec![src.clone()];
    let (mut seen, mut without) = (0, Vec::new());
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.strip_prefix(&src).unwrap().display().to_string();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            if name.contains("tests") || !name.ends_with(".rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let code = text.split("\nmod tests {").next().unwrap();
            let lines: Vec<&str> = code.lines().map(str::trim).collect();
            for (i, line) in lines.iter().enumerate() {
                let defines = line.starts_with("//") || line.contains("fn ");
                if defines || !WORK.iter().any(|w| line.contains(w)) {
                    continue;
                }
                seen += 1;
                let near = lines[i.saturating_sub(4)..=i].join(" ");
                if !near.contains(".in_turn") && !INSIDE.contains(&(name.as_str(), *line)) {
                    without.push(format!("{name}:{}: {line}", i + 1));
                }
            }
        }
    }
    assert!(without.is_empty(), "{without:#?}");
    assert!(seen >= 8, "{seen}");
}

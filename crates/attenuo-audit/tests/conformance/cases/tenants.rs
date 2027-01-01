//! Two tenants of one store (ADR-0039 section 7, multi-tenancy plan PR 3): every method of the
//! lease-store traits, called through one tenant's handle, neither reads nor changes the other
//! tenant's rows. Both tenants hold the same names: the same subject and issuer, the same
//! session digest and server, the same agent, the same call. Only the ids the server makes
//! (lease and approval ids) differ, as they are unique in the whole store.
//!
//! Each method is called here through the first tenant's handle on something of the second
//! tenant's (its lease, its approval, its decision): the answer must be the one the handle
//! gives for an id nobody holds, and the second tenant's state must be as it was. A write under
//! an id the other tenant holds is refused as [`AuditError::HeldByOtherTenant`] and changes
//! nothing. `coverage.rs` checks that this file calls every method of the traits it names.
//! It runs on every backend: memory, SQLite and Postgres.

use std::fmt::Debug;

use attenuo_audit::{
    Approval, ApprovalMethod, ApprovalState, ApprovalTake, Approver, AuditError, ChainOptions,
    Holder, HopLimit, IssuedLease, LeaseSelector, RunLabel,
};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::windows::window_charges;
use attenuo_core::{Charge, LeaseId, LimitKind, Limits, ToolCall, WindowCharge, WindowKind};
use serde_json::json;
use time::{Duration, OffsetDateTime};

use crate::common::{chain, t0, user};
use crate::factory::{Factory, Leases};

const SESSION: &str = "5e55101100000000000000000000000000000000000000000000000000000009";
const ISSUER: &str = "https://idp.example";
/// An id no tenant holds, for the answer the handle gives when it knows nothing.
const NOBODY: &str = "nobody-holds-this";

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

fn far() -> OffsetDateTime {
    t0() + Duration::days(3650)
}

/// `got` (about `theirs`, the other tenant's id) and `unknown` (about [`NOBODY`]) are the same
/// answer, once each id is written as the same placeholder.
fn same<T: Debug>(what: &str, theirs: &str, got: T, unknown: T) {
    same_ids(what, &[theirs], got, &[NOBODY], unknown);
}

/// [`same`] for answers that name several ids, each list in the same order.
fn same_ids<T: Debug>(what: &str, theirs: &[&str], got: T, unknown_ids: &[&str], unknown: T) {
    let mut got = format!("{got:?}");
    let mut unknown = format!("{unknown:?}");
    for (n, (t, u)) in theirs.iter().zip(unknown_ids).enumerate() {
        got = got.replace(t, &format!("<id{n}>"));
        unknown = unknown.replace(u, &format!("<id{n}>"));
    }
    assert_eq!(
        got, unknown,
        "{what}: the other tenant's id answers as an unknown one"
    );
}

fn held<T: Debug>(what: &str, got: Result<T, AuditError>) {
    assert!(
        matches!(got, Err(AuditError::HeldByOtherTenant(_))),
        "{what}: a write under the other tenant's id is refused, got {got:?}"
    );
}

fn calls(lease: &str) -> Vec<Charge> {
    vec![Charge {
        hop: 0,
        cap: 0,
        lease: id(lease),
        kind: LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max: 10,
        usage: false,
    }]
}

fn pay() -> ToolCall {
    ToolCall::new("bank", "send_money", json!({"amount": 5}))
}

/// The same user's windows in both tenants.
fn windows() -> Vec<WindowCharge> {
    window_charges(
        &user("alice"),
        &pay(),
        Some("amount"),
        &WindowKind::ALL,
        t0(),
    )
}

fn approval(n: u32, root: &str, child: &str) -> Approval {
    Approval {
        id: format!("00000000-0000-4000-8000-{n:012}"),
        chain_id: id(root),
        lease: id(child),
        call_hash: "same-call".into(),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({"repo": "alice/site"}),
        labels: vec![],
        untrusted_args: vec![],
        untrusted_args_left_out: 0,
        index_incomplete: false,
        decision_id: format!("d-gated-{n}"),
        chain: chain("alice", (root, child)),
        created_at: t0(),
        expires_at: t0() + Duration::hours(1),
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    }
}

fn approver() -> Approver {
    Approver {
        subject: "alice".into(),
        method: ApprovalMethod::IdToken,
    }
}

fn hop_limits() -> Vec<HopLimit> {
    vec![HopLimit {
        cap: 0,
        server: "github".into(),
        tool: "create_issue".into(),
        limits: Limits::default().with_calls(3),
    }]
}

fn label() -> RunLabel {
    RunLabel {
        source: "github/read_web".into(),
        decision_id: "d-label".into(),
        seq: 1,
        at: t0(),
        left_out: false,
    }
}

fn spans() -> Vec<Fingerprint> {
    vec![Fingerprint::of(FingerprintKind::Leaf, "same result")]
}

/// One tenant's run, under the names both share: `{p}-root -> {p}-child`, subject `alice`,
/// one session binding, a label, spans, a charge, a window charge, hop limits, a pending
/// approval (number `n`), and `{p}-old`, a run that ended long ago with a session binding, a
/// charge and an approval of its own (what a retention pass takes).
fn fill(s: &dyn Leases, p: &str, n: u32) {
    let (root, child, old) = (
        format!("{p}-root"),
        format!("{p}-child"),
        format!("{p}-old"),
    );
    let issued = IssuedLease::new(id(&root), None, far(), format!("bind-{p}"), ISSUER, "alice");
    s.register_issued(&issued).unwrap();
    s.register(&id(&child), Some(&id(&root)), far()).unwrap();
    s.record_subject(&id(&child), "alice").unwrap();
    s.record_resources(&id(&child), &["https://api.example/".to_string()])
        .unwrap();
    s.record_cnf(&id(&child), None).unwrap();
    assert!(s
        .record_session(SESSION, "github", &id(&root), t0())
        .unwrap());
    s.add_label(&id(&root), &label()).unwrap();
    s.add_spans(&id(&root), 1, &spans()).unwrap();
    s.charge_windowed(&format!("d-{p}"), &calls(&root), &windows(), t0(), false)
        .unwrap();
    s.record_hop_limits(&id(&child), &hop_limits()).unwrap();
    s.create_approval(&approval(n, &root, &child)).unwrap();
    // The ended run: expired long before `t0`, its state old.
    let long_ago = t0() - Duration::days(400);
    s.register(&id(&old), None, long_ago).unwrap();
    s.record_subject(&id(&old), "alice").unwrap();
    s.record_session(SESSION, "fs", &id(&old), long_ago)
        .unwrap();
    s.charge(&format!("d-{p}-old"), &calls(&old), long_ago)
        .unwrap();
}

/// What one tenant holds, read through its handle: compared before and after the other
/// tenant's calls.
fn snapshot(s: &dyn Leases, p: &str, n: u32) -> String {
    let (root, child, old) = (
        id(&format!("{p}-root")),
        id(&format!("{p}-child")),
        id(&format!("{p}-old")),
    );
    let ap = approval(n, &root.0, &child.0).id;
    format!(
        "{:?} {:?}",
        (
            s.check_all(&[&root, &child, &old], t0()).unwrap(),
            s.binding(&root).unwrap(),
            s.subjects(&[&root, &child, &old]).unwrap(),
            s.originating_user(&root).unwrap(),
            s.resources(&child).unwrap(),
            s.lease_cnf(&child).unwrap(),
            s.sessions(SESSION).unwrap(),
            s.labels(&root).unwrap(),
            s.find_spans(&root, &spans()).unwrap(),
        ),
        (
            s.budget_used(&calls(&root.0)).unwrap(),
            s.window_used(&windows()).unwrap(),
            s.hop_limits(&child).unwrap(),
            s.budget_summary(&root).unwrap(),
            s.approval(&ap).unwrap(),
            s.budget_used(&calls(&old.0)).unwrap(),
        )
    )
}

/// The case (see the module docs).
pub fn each_method_keeps_to_its_tenant(f: &dyn Factory) {
    let db = f.open();
    let theirs_db = db.in_tenant("tenant-x");
    let (a, b) = (&*db.leases, &*theirs_db.leases);
    fill(a, "a", 1);
    fill(b, "b", 2);
    let before = snapshot(b, "b", 2);
    let mine = snapshot(a, "a", 1);
    let (b_root, b_child, b_old) = ("b-root", "b-child", "b-old");
    let b_approval = approval(2, b_root, b_child).id;
    let now = t0() + Duration::minutes(1);

    // LeaseRegistry.
    held("register", a.register(&id(b_root), None, far()));
    held(
        "register_issued",
        a.register_issued(&IssuedLease::new(
            id(b_child),
            None,
            far(),
            "x",
            ISSUER,
            "alice",
        )),
    );
    same(
        "revoke",
        b_root,
        a.revoke(&id(b_root), "r", now),
        a.revoke(&id(NOBODY), "r", now),
    );
    same(
        "renew",
        b_root,
        a.renew(&id(b_root), far() + Duration::days(1), now),
        a.renew(&id(NOBODY), far() + Duration::days(1), now),
    );
    same(
        "is_active",
        b_root,
        a.is_active(&id(b_root), now),
        a.is_active(&id(NOBODY), now),
    );
    same(
        "bind",
        b_root,
        a.bind(&id(b_root), "x"),
        a.bind(&id(NOBODY), "x"),
    );
    same(
        "binding",
        b_root,
        a.binding(&id(b_root)),
        a.binding(&id(NOBODY)),
    );
    same(
        "record_resources",
        b_child,
        a.record_resources(&id(b_child), &["https://other.example/".into()]),
        a.record_resources(&id(NOBODY), &["https://other.example/".into()]),
    );
    same(
        "resources",
        b_child,
        a.resources(&id(b_child)),
        a.resources(&id(NOBODY)),
    );
    same(
        "record_cnf",
        b_child,
        a.record_cnf(&id(b_child), None),
        a.record_cnf(&id(NOBODY), None),
    );
    same(
        "lease_cnf",
        b_child,
        a.lease_cnf(&id(b_child)),
        a.lease_cnf(&id(NOBODY)),
    );
    same(
        "record_subject",
        b_child,
        a.record_subject(&id(b_child), "mallory"),
        a.record_subject(&id(NOBODY), "mallory"),
    );
    same(
        "record_originating_user",
        b_root,
        a.record_originating_user(&id(b_root), ISSUER, "mallory"),
        a.record_originating_user(&id(NOBODY), ISSUER, "mallory"),
    );
    same(
        "originating_user",
        b_root,
        a.originating_user(&id(b_root)),
        a.originating_user(&id(NOBODY)),
    );
    same(
        "subject",
        b_child,
        a.subject(&id(b_child)),
        a.subject(&id(NOBODY)),
    );
    same(
        "subjects",
        b_child,
        a.subjects(&[&id(b_child)]),
        a.subjects(&[&id(NOBODY)]),
    );
    same(
        "check_all",
        b_root,
        a.check_all(&[&id(b_root)], now),
        a.check_all(&[&id(NOBODY)], now),
    );
    // A selector of shared names sees the handle's own leases only.
    let by_user = LeaseSelector::Subject("alice".into());
    let preview = a.preview_selected(&by_user).unwrap();
    assert!(
        preview.revoked.iter().all(|l| l.0.starts_with("a-")),
        "{preview:?}"
    );
    let by_session = LeaseSelector::Session(SESSION.into());
    let preview = a.preview_selected(&by_session).unwrap();
    assert!(!preview.revoked.is_empty(), "{preview:?}");
    assert!(
        preview.revoked.iter().all(|l| l.0.starts_with("a-")),
        "{preview:?}"
    );
    same(
        "preview_selected by chain",
        b_root,
        a.preview_selected(&LeaseSelector::Chain(id(b_root))),
        a.preview_selected(&LeaseSelector::Chain(id(NOBODY))),
    );
    same(
        "revoke_selected by chain",
        b_root,
        a.revoke_selected(&LeaseSelector::Chain(id(b_root)), "r", now),
        a.revoke_selected(&LeaseSelector::Chain(id(NOBODY)), "r", now),
    );

    // RunState.
    same(
        "record_session",
        b_root,
        a.record_session(SESSION, "mail", &id(b_root), now),
        a.record_session(SESSION, "mail", &id(NOBODY), now),
    );
    let sessions = a.sessions(SESSION).unwrap();
    assert!(
        sessions.iter().all(|s| s.chain_id.0.starts_with("a-")),
        "{sessions:?}"
    );
    same(
        "add_label",
        b_root,
        a.add_label(&id(b_root), &label()),
        a.add_label(&id(NOBODY), &label()),
    );
    same(
        "labels",
        b_root,
        a.labels(&id(b_root)),
        a.labels(&id(NOBODY)),
    );
    same(
        "add_spans",
        b_root,
        a.add_spans(&id(b_root), 2, &spans()),
        a.add_spans(&id(NOBODY), 2, &spans()),
    );
    same(
        "add_message_spans",
        b_root,
        a.add_message_spans(&id(b_root), 2, &spans()),
        a.add_message_spans(&id(NOBODY), 2, &spans()),
    );
    same(
        "find_spans",
        b_root,
        a.find_spans(&id(b_root), &spans()),
        a.find_spans(&id(NOBODY), &spans()),
    );
    assert_eq!(a.span_count_mismatches().unwrap(), vec![]);

    // ApprovalStore.
    same_ids(
        "create_approval",
        &[b_child, b_root],
        a.create_approval(&approval(3, b_root, b_child)),
        &[NOBODY, "nobody-root"],
        a.create_approval(&approval(3, "nobody-root", NOBODY)),
    );
    same(
        "approval",
        &b_approval,
        a.approval(&b_approval),
        a.approval(NOBODY),
    );
    same(
        "approvals_for_call",
        b_root,
        a.approvals_for_call(&id(b_root), "same-call", ApprovalState::Pending),
        a.approvals_for_call(&id(NOBODY), "same-call", ApprovalState::Pending),
    );
    let listed = a.approvals(None, None, None, 100).unwrap();
    assert!(
        listed.iter().all(|(_, ap)| ap.chain_id.0.starts_with("a-")),
        "{listed:?}"
    );
    let pending = a.pending_approvals(100).unwrap();
    assert!(
        pending.iter().all(|ap| ap.chain_id.0.starts_with("a-")),
        "{pending:?}"
    );
    same(
        "decide_approval",
        &b_approval,
        a.decide_approval(&b_approval, true, &approver(), now),
        a.decide_approval(NOBODY, true, &approver(), now),
    );
    assert!(matches!(
        a.take_approval(
            &id(b_root),
            &id(b_child),
            "same-call",
            Holder::NONE,
            "d-t",
            now
        ),
        Ok(ApprovalTake::Nothing)
    ));
    same(
        "take_approval_by_id",
        &b_approval,
        a.take_approval_by_id(
            &b_approval,
            &id(b_root),
            &id(b_child),
            "same-call",
            Holder::NONE,
            "d-t",
            now,
        ),
        a.take_approval_by_id(
            NOBODY,
            &id(b_root),
            &id(b_child),
            "same-call",
            Holder::NONE,
            "d-t",
            now,
        ),
    );
    same(
        "restore_approval",
        &b_approval,
        a.restore_approval(&b_approval, "d-gated-2"),
        a.restore_approval(NOBODY, "d-gated-2"),
    );
    same(
        "remove_approval",
        &b_approval,
        a.remove_approval(&b_approval),
        a.remove_approval(NOBODY),
    );

    // RunLimits: counters of the other tenant's lease are not read, and not written.
    same(
        "budget_used",
        b_root,
        a.budget_used(&calls(b_root)),
        a.budget_used(&calls(NOBODY)),
    );
    held("charge", a.charge("d-x1", &calls(b_root), now));
    held(
        "charge_sync_deferred",
        a.charge_sync_deferred("d-x2", &calls(b_root), now),
    );
    held(
        "charge_windowed",
        a.charge_windowed("d-x3", &calls(b_root), &[], now, false),
    );
    same("refund", "d-b", a.refund("d-b", now), a.refund(NOBODY, now));
    // The same user's windows: each tenant counts its own charges only. A tenant that charged
    // nothing reads nothing; a second charge in the first tenant is not in the second's.
    let none = db.in_tenant("tenant-y");
    assert!(none
        .leases
        .window_used(&windows())
        .unwrap()
        .iter()
        .all(|n| *n == 0));
    let b_windows = b.window_used(&windows()).unwrap();
    assert!(b_windows.iter().all(|n| *n > 0), "{b_windows:?}");
    a.charge_windowed("d-a2", &[], &windows(), now, false)
        .unwrap();
    assert_ne!(a.window_used(&windows()).unwrap(), b_windows);
    assert_eq!(b.window_used(&windows()).unwrap(), b_windows);
    held(
        "record_hop_limits",
        a.record_hop_limits(&id(b_child), &hop_limits()),
    );
    same(
        "hop_limits",
        b_child,
        a.hop_limits(&id(b_child)),
        a.hop_limits(&id(NOBODY)),
    );
    same(
        "budget_summary",
        b_root,
        a.budget_summary(&id(b_root)),
        a.budget_summary(&id(NOBODY)),
    );
    assert_eq!(a.sync_file(), b.sync_file());

    // LeaseTree.
    let (ta, tb) = (db.tree.as_deref(), theirs_db.tree.as_deref());
    if let (Some(ta), Some(tb)) = (ta, tb) {
        same("get", b_root, ta.get(&id(b_root)), ta.get(&id(NOBODY)));
        same(
            "rows",
            b_root,
            ta.rows(&[&id(b_root)]),
            ta.rows(&[&id(NOBODY)]),
        );
        same(
            "expires_at",
            b_root,
            ta.expires_at(&id(b_root)),
            ta.expires_at(&id(NOBODY)),
        );
        same(
            "parents",
            b_child,
            ta.parents(&[&id(b_child)]),
            ta.parents(&[&id(NOBODY)]),
        );
        same(
            "subtree",
            b_root,
            ta.subtree(&id(b_root), 10),
            ta.subtree(&id(NOBODY), 10),
        );
        assert!(tb.get(&id(b_root)).unwrap().is_some());
        assert_eq!(tb.rows(&[&id(b_root)]).unwrap().len(), 1);
        assert!(tb.expires_at(&id(b_root)).unwrap().is_some());
    }

    // A child under the other tenant's lease: the same answer as under a parent nobody holds,
    // a lease with that parent id (never a top lease), outside the other tenant's tree.
    same(
        "register under the other tenant's parent",
        b_root,
        a.register(&id("a-orphan-1"), Some(&id(b_root)), far()),
        a.register(&id("a-orphan-2"), Some(&id(NOBODY)), far()),
    );
    same(
        "is_active under the other tenant's parent",
        b_root,
        a.check_all(&[&id("a-orphan-1")], now)
            .map(|s| format!("{s:?}").replace("a-orphan-1", "x")),
        a.check_all(&[&id("a-orphan-2")], now)
            .map(|s| format!("{s:?}").replace("a-orphan-2", "x")),
    );
    if let (Some(ta), Some(tb)) = (ta, tb) {
        let row = ta.get(&id("a-orphan-1")).unwrap().expect("registered");
        assert_eq!(row.parent, Some(id(b_root)), "not a top lease");
        let subtree = format!("{:?}", tb.subtree(&id(b_root), 100).unwrap());
        assert!(!subtree.contains("a-orphan-1"), "{subtree}");
    }

    // RecordedChanges: a unit of the first tenant writes as its handle does.
    let recorded = &*db.recorded;
    let _ = recorded.atomic();
    let _ = recorded.as_pending();
    let unit = recorded.begin_change();
    same(
        "unit revoke",
        b_root,
        unit.revoke(&id(b_root), "r", now),
        unit.revoke(&id(NOBODY), "r", now),
    );
    same(
        "unit renew",
        b_root,
        unit.renew(&id(b_root), far(), now),
        unit.renew(&id(NOBODY), far(), now),
    );
    same(
        "unit hold_run",
        b_root,
        unit.hold_run(&id(b_root)),
        unit.hold_run(&id(NOBODY)),
    );
    same(
        "unit add_label",
        b_root,
        unit.add_label(&id(b_root), &label()),
        unit.add_label(&id(NOBODY), &label()),
    );
    same(
        "unit decide_approval",
        &b_approval,
        unit.decide_approval(&b_approval, true, &approver(), now),
        unit.decide_approval(NOBODY, true, &approver(), now),
    );
    unit.commit_with(vec![], ChainOptions::default()).unwrap();

    // StoreRetention: the first tenant's passes, long after everything ended, leave the
    // second tenant's rows; the second tenant's own passes take its ended run.
    let much_later = far() + Duration::days(800);
    for _ in 0..10 {
        a.prune_sessions(much_later, Duration::seconds(1), 100)
            .unwrap();
        a.prune_leases(much_later, Duration::seconds(1), 100)
            .unwrap();
        a.prune_run_state(much_later, Duration::seconds(1), 100)
            .unwrap();
        a.prune_user_windows(much_later, Duration::seconds(1), 100)
            .unwrap();
    }
    assert!(a.check_all(&[&id("a-root")], t0()).is_ok());
    let after = snapshot(b, "b", 2);
    assert_eq!(
        after, before,
        "the first tenant's calls left the second tenant's rows as they were"
    );
    let not_mine = snapshot(a, "a", 1);
    assert_ne!(
        not_mine, mine,
        "the first tenant's own passes took its ended rows"
    );
    let mut pruned = 0;
    for _ in 0..10 {
        pruned += b
            .prune_sessions(t0(), Duration::seconds(1), 100)
            .unwrap()
            .pruned;
    }
    assert!(
        pruned > 0,
        "the second tenant's ended session is its own to prune"
    );
    let _ = b_old;
    window_of_a_tenant_with_no_rows(f);
}

/// A retention pass of a tenant that holds no row looks at no row, however many ended rows
/// another tenant of the store holds: each pass's window reads its own tenant's rows only
/// (it does not lock the other tenant's rows or start a sweep on its runs either).
fn window_of_a_tenant_with_no_rows(f: &dyn Factory) {
    let db = f.open();
    let full = &*db.leases;
    fill(full, "w", 3);
    let empty = db.in_tenant("tenant-y");
    let e = &*empty.leases;
    let later = far() + Duration::days(800);
    let keep = Duration::seconds(1);
    let sessions = e.prune_sessions(later, keep, 100).unwrap();
    assert_eq!((sessions.examined, sessions.pruned), (0, 0), "{sessions:?}");
    let leases = e.prune_leases(later, keep, 100).unwrap();
    assert_eq!(
        (leases.examined, leases.walked, leases.pruned),
        (0, 0, 0),
        "{leases:?}"
    );
    let state = e.prune_run_state(later, keep, 100).unwrap();
    assert_eq!(state.examined, 0, "{state:?}");
    // The other tenant's rows are still there.
    assert!(full.check_all(&[&id("w-root")], t0()).is_ok());
}

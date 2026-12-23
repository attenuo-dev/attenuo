//! What is used of an approval when the rows change between the moment a store opened them and
//! its transaction, and what a change unit can do with the tenant's keys once its transaction
//! is open.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::time::Duration;

use attenuo_audit::value_seal::testing::Call;
use attenuo_audit::{Approval, ApprovalTake, AuditError, ChainOptions, Holder, LeaseSelector};

use super::{elsewhere, is_unavailable, Bed, Mark};
use crate::common::{record, t0};
use crate::factory::{Cap, Factory};
use crate::support::revocation;

const A: Mark = Mark("a");
const B: Mark = Mark("b");

on_both!(
    an_approval_changed_since_it_was_opened_is_not_used,
    an_approval_granted_since_does_not_hide_the_one_opened,
    a_unit_asks_for_no_key_once_its_transaction_is_open,
    a_take_of_nothing_leaves_its_unit_able_to_use_keys,
);

/// Run `op`, and `change` once `op` has opened an approval's text and before it goes on: the
/// store holds nothing then.
fn changed_while_open<R: Send>(
    bed: &Bed<'_>,
    op: impl FnOnce() -> R + Send,
    change: impl FnOnce(),
) -> R {
    let (opened, wait_opened) = channel();
    let (go, wait_go) = channel::<()>();
    let wait_go = std::sync::Mutex::new(wait_go);
    let first = AtomicBool::new(true);
    bed.keys.on_call(move |_, call| {
        let text = matches!(call, Call::Open(t, c) if t == "approvals" && c == "chain");
        if text && first.swap(false, Ordering::SeqCst) {
            opened.send(()).unwrap();
            let changed = wait_go
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(20));
            changed.expect("the row is changed");
        }
        Ok(())
    });
    let out = std::thread::scope(|s| {
        let op = s.spawn(op);
        wait_opened
            .recv_timeout(Duration::from_secs(20))
            .expect("the approval is opened");
        change();
        go.send(()).unwrap();
        op.join().unwrap()
    });
    bed.keys.no_hook();
    out
}

/// An approval whose stored text is changed after it was opened is neither consumed nor
/// decided: what the call or the approver was shown is not what is stored any more.
fn an_approval_changed_since_it_was_opened_is_not_used(f: &dyn Factory) {
    let bed = Bed::new(f);
    A.issue(&bed.db);
    let store = &bed.db.leases;
    let a = A.approval();
    assert!(store.create_approval(&a).unwrap().1);
    let server = format!("SELECT server FROM approvals WHERE id = '{}'", a.id);
    let own = bed.text(&server);
    let put = |text: &str| {
        let set = format!(
            "UPDATE approvals SET server = '{text}' WHERE id = '{}'",
            a.id
        );
        bed.f.exec(&bed.db, &set);
    };
    let changed = own.replacen("dek-1", "dek-2", 1);
    assert_ne!(changed, own);

    let decide = || store.decide_approval(&a.id, true, &A.approver(), t0());
    let decided = changed_while_open(&bed, decide, || put(&changed));
    assert!(decided.is_err(), "{decided:?}");
    assert_eq!(bed.state(A), "pending");
    put(&own);
    decide().unwrap();

    let by_id = || {
        let (root, hop, hash) = (A.root(), A.hop(), A.of("call-hash"));
        store.take_approval_by_id(&a.id, &root, &hop, &hash, Holder::NONE, "d-2", t0())
    };
    let in_unit = || {
        let unit = bed.db.recorded.begin_change();
        let (root, hop, hash) = (A.root(), A.hop(), A.of("call-hash"));
        unit.take_approval(&root, &hop, &hash, Holder::NONE, "d-3", t0())
    };
    type Take<'a> = &'a (dyn Fn() -> Result<ApprovalTake, AuditError> + Sync);
    let takes: [(&str, Take<'_>); 3] = [
        ("a take", &|| A.take(&bed.db)),
        ("a take by id", &by_id),
        ("a take in a unit", &in_unit),
    ];
    for (what, take) in takes {
        let taken = changed_while_open(&bed, take, || put(&changed));
        assert!(
            matches!(taken, Ok(ApprovalTake::Nothing)),
            "{what}: {taken:?}"
        );
        assert_eq!(bed.state(A), "granted", "{what}");
        put(&own);
    }
    let taken = A.take(&bed.db).unwrap();
    assert!(matches!(taken, ApprovalTake::Consumed(t) if t.server == a.server));
}

/// Another approval of the same call that is granted after the take opened the ones it could
/// use is left for the next call, also when it is the older one, which a take prefers: the call
/// uses the one that was opened.
fn an_approval_granted_since_does_not_hide_the_one_opened(f: &dyn Factory) {
    let bed = Bed::new(f);
    A.issue(&bed.db);
    let store = &bed.db.leases;
    let mut opened = A.approval();
    opened.id = "00000000-0000-4000-8000-000000000009".into();
    opened.created_at = t0() + time::Duration::minutes(1);
    let grant = |a: &Approval| {
        store
            .decide_approval(&a.id, true, &A.approver(), t0())
            .map(|_| ())
    };
    assert!(store.create_approval(&opened).unwrap().1);
    grant(&opened).unwrap();
    let older = A.approval();
    assert!(store.create_approval(&older).unwrap().1);

    let taken = changed_while_open(&bed, || A.take(&bed.db), || grant(&older).unwrap());
    assert!(
        matches!(&taken, Ok(ApprovalTake::Consumed(t)) if t.id == opened.id),
        "{taken:?}"
    );
    assert_eq!(bed.state(A), "granted", "the older one");
    let taken = A.take(&bed.db).unwrap();
    assert!(matches!(taken, ApprovalTake::Consumed(t) if t.id == older.id));
}

/// Once a change unit's transaction is open, a call of it that needs a key it has not got is
/// refused and asks for none: a key record is an append to the chain whose turn the unit holds.
/// A revocation by lease goes on without its reason. A unit that is not atomic holds nothing.
fn a_unit_asks_for_no_key_once_its_transaction_is_open(f: &dyn Factory) {
    let bed = Bed::new(f);
    A.issue(&bed.db);
    B.issue(&bed.db);
    A.write_approval_granted(&bed.db);
    let atomic = f.has(Cap::AtomicRecords);
    let store = bed.db.leases.clone();
    let user = LeaseSelector::Subject(A.of("subject"));
    let (root, hop, hash) = (A.root(), A.hop(), A.of("call-hash"));
    let (limits, second) = (A.hop_limits(), B.approval());
    let unit = bed.db.recorded.begin_change();
    // The first write opens the transaction; it needs no key.
    unit.renew(&B.root(), t0() + time::Duration::hours(2), t0())
        .unwrap();
    let used = bed.keys.calls();
    if atomic {
        let calls = [
            unit.record_hop_limits(&root, &limits),
            unit.create_approval(&second).map(|_| ()),
            unit.revoke_selected(&user, "why", t0()).map(|_| ()),
            unit.take_approval(&root, &hop, &hash, Holder::NONE, "d-1", t0())
                .map(|_| ()),
        ];
        for (i, got) in calls.iter().enumerate() {
            assert!(is_unavailable(got), "call {i}: {got:?}");
        }
    }
    assert_eq!(unit.revoke(&B.root(), "why", t0()).unwrap(), 2);
    if atomic {
        assert_eq!(bed.keys.calls(), used, "a key was asked for");
    }
    // The chain is free for a key record as soon as the unit has ended.
    unit.commit_with(vec![revocation(1)], ChainOptions::default())
        .unwrap();
    elsewhere(move || store.record_hop_limits(&root, &limits)).unwrap();
    assert_eq!(bed.revoked(B), "2");
    assert_eq!(bed.revoked(A), "0");
}

/// A take that opens an approval and then consumes none ends its transaction, so the call that
/// follows in the same unit, which asks for a new approval, can use the tenant's keys.
fn a_take_of_nothing_leaves_its_unit_able_to_use_keys(f: &dyn Factory) {
    let bed = Bed::new(f);
    A.issue(&bed.db);
    // Opened, then changed, so that the take reaches its transaction and consumes nothing.
    A.write_approval_granted(&bed.db);
    let a = A.approval();
    let mut second = A.approval();
    second.id = "00000000-0000-4000-8000-000000000002".into();
    second.call_hash = A.of("second-call");
    let server = format!("SELECT server FROM approvals WHERE id = '{}'", a.id);
    let changed = bed.text(&server).replacen("dek-1", "dek-2", 1);
    let new = changed_while_open(
        &bed,
        || {
            let unit = bed.db.recorded.begin_change();
            let (root, hop, hash) = (A.root(), A.hop(), A.of("call-hash"));
            let taken = unit
                .take_approval(&root, &hop, &hash, Holder::NONE, "d-1", t0())
                .unwrap();
            assert!(matches!(taken, ApprovalTake::Nothing), "{taken:?}");
            let (_, new) = unit.create_approval(&second).expect("the keys can be used");
            unit.commit_with(vec![record(1)], ChainOptions::default())
                .unwrap();
            new
        },
        || {
            let set = format!(
                "UPDATE approvals SET server = '{changed}' WHERE id = '{}'",
                a.id
            );
            bed.f.exec(&bed.db, &set);
        },
    );
    assert!(new);
    assert_eq!(bed.count("approvals"), "2");
}

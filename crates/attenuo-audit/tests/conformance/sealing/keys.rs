//! Lookups by a value whose tags were made under several index keys, and the revocation of a
//! user whose leases are issued while an index key is made.

use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use attenuo_audit::value_seal::testing::{unavailable, Call};
use attenuo_audit::{
    Approval, ApprovalState, ApprovalTake, AuditError, ChainOptions, Holder, IssuedLease,
    LeaseSelector, SealingFault, SelectorRevocation,
};
use attenuo_core::tenant::DEFAULT_TENANT;
use attenuo_core::LeaseId;

use super::{elsewhere, in_part, is_refused, is_unavailable, Bed, Mark};
use crate::common::t0;
use crate::factory::{Cap, Factory};
use crate::logs::logged;
use crate::support::revocation;

const A: Mark = Mark("a");

/// Another call of the mark's hop.
fn second_call(m: Mark) -> Approval {
    let mut a = m.approval();
    a.id = "00000000-0000-4000-8000-000000000002".into();
    a.call_hash = m.of("second-call");
    a
}

/// A lease of the mark's user, issued late.
fn late(m: Mark) -> IssuedLease {
    let mut late = m.issued();
    late.lease = LeaseId::new("late");
    late
}

fn by_user(m: Mark) -> LeaseSelector {
    LeaseSelector::Subject(m.of("subject"))
}

on_both!(
    rows_tagged_under_every_index_key_are_found,
    an_approval_asked_for_twice_while_a_key_is_made_is_one,
    a_key_that_cannot_be_used_fails_every_lookup,
    a_lease_issued_under_a_new_key_during_a_revocation_is_revoked,
    a_lease_committed_before_or_during_the_revocations_transaction_is_not_missed,
    a_unit_that_misses_a_lease_of_the_user_says_so,
    a_revocation_that_cannot_finish_is_an_error,
    a_revocation_by_user_looks_the_user_up_before_it_seals,
);

/// A process that does not know the newest index keys yet reads them before it answers that
/// it found nothing, and before it answers a list or revokes.
fn rows_tagged_under_every_index_key_are_found(f: &dyn Factory) {
    let bed = Bed::new(f);
    let sealer = bed.keys.sealer(DEFAULT_TENANT);
    let store = &bed.db.leases;
    A.issue(&bed.db);
    let first = A.approval();
    assert!(store.create_approval(&first).unwrap().1);
    sealer.rotate_index();
    // The same call asked for again, under the new key, joins the pending approval.
    let mut again = first.clone();
    again.id = "00000000-0000-4000-8000-000000000009".into();
    let (twin, new) = store.create_approval(&again).unwrap();
    assert!(!new);
    assert_eq!(twin, first);
    let second = second_call(A);
    assert!(store.create_approval(&second).unwrap().1);
    store.register_issued(&late(A)).unwrap();
    // Also by a process that does not know the second key yet.
    bed.keys.remember(1);
    again.call_hash.clone_from(&second.call_hash);
    let (twin, new) = store.create_approval(&again).unwrap();
    assert!(!new);
    assert_eq!(twin.id, second.id);
    bed.keys.remember(0);
    for a in [&first, &second] {
        store
            .decide_approval(&a.id, true, &A.approver(), t0())
            .unwrap();
    }
    let tags = bed.text("SELECT CAST(count(DISTINCT subject) AS TEXT) FROM lease_subjects");
    assert_eq!(tags, "2", "the user's leases are under two keys");

    // Only the first key is known without another read.
    bed.keys.remember(1);
    let granted = ApprovalState::Granted;
    for a in [&first, &second] {
        let found = store
            .approvals_for_call(&A.root(), &a.call_hash, granted)
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, a.id);
        let take = store
            .take_approval(&A.root(), &A.hop(), &a.call_hash, Holder::NONE, "d-1", t0())
            .unwrap();
        assert!(
            matches!(&take, ApprovalTake::Consumed(t) if t.id == a.id && t.arguments == a.arguments),
            "{take:?}"
        );
    }
    let found = store.preview_selected(&by_user(A)).unwrap();
    assert_eq!(found.matched.len(), 3, "{found:?}");
    let out = store.revoke_selected(&by_user(A), "left", t0()).unwrap();
    assert_eq!(out.revoked.len(), 3, "{out:?}");
}

/// Two calls at once ask for the same approval, the second under an index key made since the
/// first looked for one: there is one approval, and both have it.
fn an_approval_asked_for_twice_while_a_key_is_made_is_one(f: &dyn Factory) {
    for in_unit in [false, true] {
        let bed = Bed::new(f);
        A.issue(&bed.db);
        let mut other = A.approval();
        other.id = "00000000-0000-4000-8000-000000000009".into();
        {
            let (store, other) = (bed.db.leases.clone(), other.clone());
            let sealer = bed.keys.sealer(DEFAULT_TENANT);
            let first = AtomicUsize::new(0);
            bed.keys.on_call(move |_, call| {
                if *call == Call::Prepare && first.fetch_add(1, Ordering::SeqCst) == 0 {
                    sealer.rotate_index();
                    let (store, other) = (store.clone(), other.clone());
                    elsewhere(move || store.create_approval(&other).map(|_| ()))
                        .expect("create the other");
                }
                Ok(())
            });
        }
        let (got, new) = if in_unit {
            let unit = bed.db.recorded.begin_change();
            unit.create_approval(&A.approval()).unwrap()
        } else {
            bed.db.leases.create_approval(&A.approval()).unwrap()
        };
        assert!(!new, "in a unit: {in_unit}");
        assert_eq!(got.id, other.id);
        assert_eq!(bed.count("approvals"), "1");
    }
}

/// A lookup that cannot use one of the tenant's keys fails, whatever it could have found, and
/// changes nothing. What needs no lookup goes on.
fn a_key_that_cannot_be_used_fails_every_lookup(f: &dyn Factory) {
    let bed = Bed::new(f);
    let store = &bed.db.leases;
    A.issue(&bed.db);
    A.write_approval_granted(&bed.db);
    assert!(store.create_approval(&second_call(A)).unwrap().1);
    bed.keys.on_call(|_, call| match call {
        Call::Lookup { .. } => Err(AuditError::Sealing {
            kind: SealingFault::Refused,
            detail: "a key does not open".into(),
        }),
        _ => Ok(()),
    });
    assert!(is_refused(&store.preview_selected(&by_user(A))));
    assert!(is_refused(&store.revoke_selected(
        &by_user(A),
        "left",
        t0()
    )));
    assert_eq!(bed.revoked(A), "0");
    assert!(is_refused(&A.take(&bed.db)));
    assert_eq!(bed.state(A), "granted");
    assert!(is_refused(&store.approvals_for_call(
        &A.root(),
        &A.of("call-hash"),
        ApprovalState::Granted
    )));
    let mut again = second_call(A);
    again.id = "00000000-0000-4000-8000-000000000009".into();
    assert!(is_refused(&store.create_approval(&again)));
    assert_eq!(bed.count("approvals"), "2");
    let chain = LeaseSelector::Chain(A.root());
    let out = store.revoke_selected(&chain, "left", t0()).unwrap();
    assert_eq!(out.revoked.len(), 2);
}

/// Issue [`late`] under a new index key at the `at`th read of the tenant's keys.
fn issue_at_read(bed: &Bed<'_>, at: usize) -> Arc<AtomicUsize> {
    let reads = Arc::new(AtomicUsize::new(0));
    let (seen, store) = (reads.clone(), bed.db.leases.clone());
    let sealer = bed.keys.sealer(DEFAULT_TENANT);
    bed.keys.on_call(move |_, call| {
        if *call == (Call::Lookup { fresh: true }) && seen.fetch_add(1, Ordering::SeqCst) + 1 == at
        {
            sealer.rotate_index();
            let store = store.clone();
            elsewhere(move || store.register_issued(&late(A))).expect("issue a lease");
        }
        Ok(())
    });
    reads
}

/// The run of [`Mark::issue`] and the lease issued while it was revoked.
fn all_three(out: &SelectorRevocation, bed: &Bed<'_>) {
    assert_eq!(out.revoked.len(), 3, "{out:?}");
    assert!(!bed
        .db
        .leases
        .is_active(&LeaseId::new("late"), t0())
        .unwrap());
}

/// A lease tagged under a key made after the revocation read the keys is found by the read
/// that follows, through the store and with a pending record.
fn a_lease_issued_under_a_new_key_during_a_revocation_is_revoked(f: &dyn Factory) {
    let bed = Bed::new(f);
    A.issue(&bed.db);
    let reads = issue_at_read(&bed, 2);
    let out = bed.db.leases.revoke_selected(&by_user(A), "left", t0());
    all_three(&out.unwrap(), &bed);
    assert_eq!(reads.load(Ordering::SeqCst), 3);

    let bed = Bed::new(f);
    let Some(pending) = &bed.db.pending else {
        return;
    };
    A.issue(&bed.db);
    issue_at_read(&bed, 2);
    let made = RefCell::new(Vec::new());
    let out = pending
        .revoke_selected_recorded(&by_user(A), "left", t0(), &|r| {
            let record = revocation(1 + r.revoked.len());
            made.borrow_mut()
                .push((record.id.to_string(), r.revoked.len()));
            record
        })
        .unwrap();
    all_three(&out.value, &bed);
    // Each pass that revoked has a record of its own, and the answer names the first.
    let made = made.into_inner();
    let revoked: Vec<usize> = made.iter().map(|(_, n)| *n).collect();
    assert_eq!(revoked, [2, 1]);
    assert_eq!(out.record_id, made[0].0);

    // A new key under which nothing of the user was issued needs no record.
    let bed = Bed::new(f);
    A.issue(&bed.db);
    let sealer = bed.keys.sealer(DEFAULT_TENANT);
    bed.keys.after_next_lookup(move || sealer.rotate_index());
    let written = Cell::new(0);
    let out = bed
        .db
        .pending()
        .revoke_selected_recorded(&by_user(A), "left", t0(), &|r| {
            written.set(written.get() + 1);
            revocation(r.revoked.len())
        })
        .unwrap();
    assert_eq!((out.value.revoked.len(), written.get()), (2, 1));
}

/// When the other process commits its lease, seen from the revocation that read the keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Commits {
    /// Before the revocation's transaction begins.
    Before,
    /// While that transaction is open, once it has read the leases it revokes. SQLite has one
    /// writer, so there the other process waits for its end.
    During,
}

/// Once the next revocation by user has read the keys, another process records a new index
/// key and issues [`late`] under it, committed as `when` says. The revocation's process does
/// not know that key until it reads the keys again.
fn issue_beside_the_transaction(bed: &Bed<'_>, when: Commits) {
    let other = bed.f.open_second(&bed.db).leases;
    let sealer = bed.keys.sealer(DEFAULT_TENANT);
    bed.keys.remember(1);
    if when == Commits::Before {
        bed.keys.after_next_lookup(move || {
            sealer.rotate_index();
            elsewhere(move || other.register_issued(&late(A))).expect("issue a lease");
        });
        return;
    }
    let commits_within = bed.f.has(Cap::AtomicRecords);
    let done = |rx: Receiver<Result<(), AuditError>>| {
        rx.recv_timeout(Duration::from_secs(20))
            .expect("no answer: a lock is held")
            .expect("issue a lease");
    };
    let waiting = Arc::new(Mutex::new(None));
    let kept = waiting.clone();
    bed.keys.at_next_seal("revoke_reason", move || {
        sealer.rotate_index();
        let (tx, rx) = channel();
        std::thread::spawn(move || tx.send(other.register_issued(&late(A))));
        if commits_within {
            done(rx);
        } else {
            *kept.lock().unwrap() = Some(rx);
        }
    });
    bed.keys.on_call(move |_, call| {
        if matches!(call, Call::Lookup { .. }) {
            if let Some(rx) = waiting.lock().unwrap().take() {
                done(rx);
            }
        }
        Ok(())
    });
}

/// A lease of the user that another process commits under a new index key, once the revocation
/// has read the keys, is revoked too: through the store and with a pending record. A change
/// unit revokes it or fails as applied, so that the server revokes again.
fn a_lease_committed_before_or_during_the_revocations_transaction_is_not_missed(f: &dyn Factory) {
    for when in [Commits::Before, Commits::During] {
        let bed = Bed::new(f);
        A.issue(&bed.db);
        issue_beside_the_transaction(&bed, when);
        let out = bed.db.leases.revoke_selected(&by_user(A), "left", t0());
        all_three(&out.unwrap(), &bed);

        let bed = Bed::new(f);
        A.issue(&bed.db);
        issue_beside_the_transaction(&bed, when);
        let unit = bed.db.recorded.begin_change();
        let first = unit.revoke_selected(&by_user(A), "left", t0()).unwrap();
        let committed = unit.commit_with(vec![revocation(1)], ChainOptions::default());
        let Some(pending) = &bed.db.pending else {
            committed.unwrap();
            all_three(&first, &bed);
            continue;
        };
        assert_eq!(first.revoked.len(), 2, "{when:?}");
        let failed = committed.expect_err("a lease of the user is active");
        assert!(failed.applied, "{when:?}");
        assert!(is_unavailable(&Err::<(), _>(failed.error)), "{when:?}");
        let again = pending
            .revoke_selected_recorded(&by_user(A), "left", t0(), &|_| revocation(2))
            .unwrap();
        all_three(&first.joined(again.value), &bed);

        let bed = Bed::new(f);
        A.issue(&bed.db);
        issue_beside_the_transaction(&bed, when);
        let out = bed
            .db
            .pending()
            .revoke_selected_recorded(&by_user(A), "left", t0(), &|_| revocation(1))
            .unwrap();
        all_three(&out.value, &bed);
    }
}

/// A change unit commits before the keys are read again. When that read finds a lease it did
/// not revoke, the unit fails as applied, and the same revocation made again covers it. A unit
/// that is not atomic revokes as the store does.
fn a_unit_that_misses_a_lease_of_the_user_says_so(f: &dyn Factory) {
    let bed = Bed::new(f);
    A.issue(&bed.db);
    issue_at_read(&bed, 2);
    let unit = bed.db.recorded.begin_change();
    let first = unit.revoke_selected(&by_user(A), "left", t0()).unwrap();
    let committed = unit.commit_with(vec![revocation(1)], ChainOptions::default());
    if !bed.db.recorded.atomic() {
        committed.unwrap();
        all_three(&first, &bed);
        return;
    }
    let failed = committed.expect_err("a lease of the user is active");
    assert!(failed.applied);
    assert!(is_unavailable(&Err::<(), _>(failed.error)));
    assert_eq!(first.revoked.len(), 2);
    let late = LeaseId::new("late");
    assert!(bed.db.leases.is_active(&late, t0()).unwrap());
    bed.keys.no_hook();
    let out = bed
        .db
        .pending()
        .revoke_selected_recorded(&by_user(A), "left", t0(), &|_| revocation(2))
        .unwrap();
    all_three(&first.joined(out.value), &bed);

    // Nothing was issued meanwhile: the unit answers as before.
    let bed = Bed::new(f);
    A.issue(&bed.db);
    let unit = bed.db.recorded.begin_change();
    let out = unit.revoke_selected(&by_user(A), "left", t0()).unwrap();
    assert_eq!(out.revoked.len(), 2);
    unit.commit_with(vec![revocation(1)], ChainOptions::default())
        .unwrap();
}

/// A revocation by user that cannot look the user up fails before it asks for a key to seal its
/// reason with: it waits for the key service once, and does not log that leases are revoked
/// without the reason, since none is. A read that fails after a pass that revoked nothing is not
/// a revocation in part either.
fn a_revocation_by_user_looks_the_user_up_before_it_seals(f: &dyn Factory) {
    let bed = Bed::new(f);
    A.issue(&bed.db);
    bed.keys.on_call(|_, _| Err(unavailable("no answer")));
    let user = by_user(A);
    type Revoke<'a> = Box<dyn Fn() -> Result<SelectorRevocation, AuditError> + 'a>;
    let mut each: Vec<Revoke<'_>> = vec![
        Box::new(|| bed.db.leases.revoke_selected(&user, "left", t0())),
        Box::new(|| {
            let unit = bed.db.recorded.begin_change();
            unit.revoke_selected(&user, "left", t0())
        }),
    ];
    if let Some(p) = &bed.db.pending {
        each.push(Box::new(|| {
            p.revoke_selected_recorded(&user, "left", t0(), &|_| revocation(1))
                .map(|r| r.value)
        }));
    }
    for (i, revoke) in each.iter().enumerate() {
        let before = bed.keys.calls();
        let (out, log) = logged(revoke);
        assert!(is_unavailable(&out), "revocation {i}: {out:?}");
        assert_eq!(bed.keys.calls() - before, 1, "revocation {i}");
        assert!(!log.contains("without it"), "revocation {i}: {log}");
    }
    assert_eq!(bed.revoked(A), "0");

    let reads = AtomicUsize::new(0);
    bed.keys.on_call(move |_, call| match call {
        Call::Lookup { .. } if reads.fetch_add(1, Ordering::SeqCst) > 0 => {
            Err(unavailable("the key service went away"))
        }
        _ => Ok(()),
    });
    let nobody = LeaseSelector::Subject("nobody".into());
    let out = bed.db.leases.revoke_selected(&nobody, "left", t0());
    assert!(is_unavailable(&out), "{out:?}");
}

/// The leases an unfinished revocation says it revoked: those with a record, and those with
/// none, each in order.
fn revoked_in_part(r: &Result<impl std::fmt::Debug, AuditError>) -> [Vec<String>; 2] {
    let Err(AuditError::RevokedInPart {
        recorded,
        unrecorded,
        ..
    }) = r
    else {
        panic!("not a revocation in part: {r:?}");
    };
    [recorded, unrecorded].map(|leases| {
        let mut ids: Vec<String> = leases.iter().map(|l| l.0.clone()).collect();
        ids.sort();
        ids
    })
}

/// When the read after the first pass fails, the call fails, though what it revoked stays
/// revoked: it never answers that the user has no active lease left. The error names what was
/// revoked and is in no record yet, for the caller's; the log names it too.
fn a_revocation_that_cannot_finish_is_an_error(f: &dyn Factory) {
    let failing = |bed: &Bed<'_>| {
        let reads = AtomicUsize::new(0);
        bed.keys.on_call(move |_, call| match call {
            Call::Lookup { fresh: true } if reads.fetch_add(1, Ordering::SeqCst) > 0 => {
                Err(unavailable("the key service went away"))
            }
            _ => Ok(()),
        });
    };
    let bed = Bed::new(f);
    A.issue(&bed.db);
    failing(&bed);
    let revoke = || bed.db.leases.revoke_selected(&by_user(A), "left", t0());
    let (out, log) = logged(revoke);
    let both = || Vec::from([A.hop(), A.root()].map(|l| l.0));
    assert_eq!(
        revoked_in_part(&out),
        [vec![], both()],
        "they have no record"
    );
    let cause = in_part(out).expect("it says that leases were revoked");
    assert!(is_unavailable(&Err::<(), _>(cause)));
    assert_eq!(bed.revoked(A), "2");
    let line = log.lines().find(|l| l.contains("did not finish"));
    let line = line.unwrap_or_else(|| panic!("nothing is logged: {log}"));
    assert!(
        line.contains("ERROR") && line.contains("revoked=2"),
        "{line}"
    );
    assert!(
        line.contains(&A.root().0) && line.contains(&A.hop().0),
        "{line}"
    );
    assert!(!line.contains(&A.of("subject")), "{line}");

    if let Some(pending) = &bed.db.pending {
        let bed = Bed::new(f);
        let pending_of = bed.db.pending.as_ref().unwrap_or(pending);
        A.issue(&bed.db);
        failing(&bed);
        let out =
            pending_of.revoke_selected_recorded(&by_user(A), "left", t0(), &|_| revocation(1));
        assert_eq!(
            revoked_in_part(&out),
            [both(), vec![]],
            "the first pass has its record"
        );
        let cause = in_part(out).expect("it says that leases were revoked");
        assert!(is_unavailable(&Err::<(), _>(cause)));
        assert_eq!(bed.revoked(A), "2");

        let bed = Bed::new(f);
        A.issue(&bed.db);
        failing(&bed);
        let unit = bed.db.recorded.begin_change();
        unit.revoke_selected(&by_user(A), "left", t0()).unwrap();
        let failed = unit
            .commit_with(vec![revocation(2)], ChainOptions::default())
            .expect_err("the keys were not read again");
        assert!(failed.applied && is_unavailable(&Err::<(), _>(failed.error)));
        assert_eq!(bed.revoked(A), "2");
    }
}

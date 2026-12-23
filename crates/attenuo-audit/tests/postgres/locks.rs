//! The locks of plan section 2, each shown by an interleaving made deterministic with a
//! transaction held open (`hold`) and a wait on `pg_locks` (`wait_blocked`): every test here
//! fails when the lock or the read it guards is taken out.

use std::sync::{mpsc, Arc};

use attenuo_audit::seal::TagField;
use attenuo_audit::value_seal::testing::TestSealing;
use attenuo_audit::value_seal::TenantSealer;
use attenuo_audit::{
    AuditError, ChargeOutcome, IssuedLease, LeaseRegistry, LeaseSelector, NewNotice, NoticeOutbox,
    PostgresLeaseStore, ReplayOutcome, ReplayStore, RunLimits,
};
use attenuo_core::{Charge, LeaseId, LimitKind, WindowCharge, WindowKind, WindowMeasure};

use crate::{base, eventually, fresh, hold, sqlstate, t0, wait_blocked, Schema};

/// An expiry far ahead, as stored.
const FAR: &str = "2099-01-01T00:00:00Z";

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

fn hour() -> time::OffsetDateTime {
    t0() + time::Duration::hours(1)
}

fn issue(lease: &str, parent: Option<&str>) -> IssuedLease {
    IssuedLease::new(
        id(lease),
        parent.map(id),
        hour(),
        "binding",
        "https://idp.example",
        "alice",
    )
}

/// An uncommitted insert of lease `lease`: a register of that id waits for it.
fn insert(lease: &str) -> String {
    format!("INSERT INTO leases (id, parent, expires_at) VALUES ('{lease}', NULL, '{FAR}')")
}

/// The schema, a store on it, a watcher and `n` more handles, or `None` without a database.
fn setup(test: &str) -> Option<Schema> {
    base(test).map(Schema::new)
}

fn store(schema: &Schema) -> PostgresLeaseStore {
    schema.open(|_| {})
}

/// A lease is registered above the root of a tree while a child is issued in it and its
/// parent revoked: the issue locks the old root, the revocation the new one. The register of
/// the new root locks the rows below it, so the three are ordered and the child is never live
/// under the revoked lease.
#[test]
fn a_root_registered_above_orders_an_issue_and_a_revocation() {
    let Some(schema) = setup("a_root_registered_above_orders_an_issue_and_a_revocation") else {
        return;
    };
    let (s, s2, s3, gate, w) = (
        store(&schema),
        store(&schema),
        store(&schema),
        store(&schema),
        store(&schema),
    );
    // R's parent U is not known yet; L is under R.
    s.register(&id("R"), Some(&id("U")), hour()).unwrap();
    s.register(&id("L"), Some(&id("R")), hour()).unwrap();
    std::thread::scope(|scope| {
        // An uncommitted row with C's id makes the issue of C stop at its insert, after its
        // locks.
        let c_gate = hold(scope, &gate, insert("C"), false);
        let child = scope.spawn(|| s2.register_issued(&issue("C", Some("L"))));
        assert!(wait_blocked(&w, c_gate.pid, 1, || child.is_finished()));
        // U is registered now. It locks R, which the issue holds, so it waits.
        let u = scope.spawn(|| s3.register(&id("U"), None, hour()));
        assert!(
            wait_blocked(&w, c_gate.pid, 2, || u.is_finished()),
            "the register of U did not wait for the issue under its tree"
        );
        c_gate.finish();
        let issued = child.join().unwrap();
        u.join().unwrap().unwrap();
        let revoked = s.revoke(&id("L"), "test", t0()).unwrap();
        assert!(issued.is_ok(), "{issued:?}");
        assert_eq!(revoked, 2, "L and C");
        assert!(!s.is_active(&id("C"), t0()).unwrap());
    });
}

/// The same race the other way round: the register of U is in flight first, holding R, and
/// the issue of C under L waits for it, then finds U above. A revocation of L afterwards
/// finds C.
#[test]
fn an_issue_waits_for_a_root_being_registered_above() {
    let Some(schema) = setup("an_issue_waits_for_a_root_being_registered_above") else {
        return;
    };
    let (s, s2, s3, gate, w) = (
        store(&schema),
        store(&schema),
        store(&schema),
        store(&schema),
        store(&schema),
    );
    s.register(&id("R"), Some(&id("U")), hour()).unwrap();
    s.register(&id("L"), Some(&id("R")), hour()).unwrap();
    std::thread::scope(|scope| {
        // U's register stops at its insert (a row with U's id is in flight), after its locks.
        let u_gate = hold(scope, &gate, insert("U"), false);
        let u = scope.spawn(|| s3.register(&id("U"), None, hour()));
        assert!(wait_blocked(&w, u_gate.pid, 1, || u.is_finished()));
        let child = scope.spawn(|| s2.register_issued(&issue("C", Some("L"))));
        assert!(
            wait_blocked(&w, u_gate.pid, 2, || child.is_finished()),
            "the issue did not wait for the register above its tree"
        );
        u_gate.finish();
        u.join().unwrap().unwrap();
        child.join().unwrap().unwrap();
        assert_eq!(s.revoke(&id("L"), "test", t0()).unwrap(), 2, "L and C");
        assert!(!s.is_active(&id("C"), t0()).unwrap());
    });
}

/// A register under a parent not known yet takes the parent id's lock, so the parent's
/// register waits for it, and a revocation of the parent then finds the child.
#[test]
fn a_register_under_an_unknown_parent_is_found_by_its_revocation() {
    let Some(schema) = setup("a_register_under_an_unknown_parent_is_found_by_its_revocation")
    else {
        return;
    };
    let (s, s2, gate, w) = (
        store(&schema),
        store(&schema),
        store(&schema),
        store(&schema),
    );
    std::thread::scope(|scope| {
        let c_gate = hold(scope, &gate, insert("C"), false);
        let child = scope.spawn(|| s2.register(&id("C"), Some(&id("P")), hour()));
        assert!(wait_blocked(&w, c_gate.pid, 1, || child.is_finished()));
        let parent = scope.spawn(|| {
            s.register(&id("P"), None, hour())?;
            s.revoke(&id("P"), "test", t0())
        });
        assert!(
            wait_blocked(&w, c_gate.pid, 2, || parent.is_finished()),
            "the parent's register did not wait for the child's"
        );
        c_gate.finish();
        child.join().unwrap().unwrap();
        assert_eq!(parent.join().unwrap().unwrap(), 2, "P and C");
        assert!(!s.is_active(&id("C"), t0()).unwrap());
    });
}

/// A child issue that saw its parent, then found it gone (a prune) once locked, runs again
/// with the subject lock: it is now a run's root.
#[test]
fn a_child_issue_whose_parent_goes_takes_the_subject_lock() {
    let Some(schema) = setup("a_child_issue_whose_parent_goes_takes_the_subject_lock") else {
        return;
    };
    let (s, s2, holder, gate, w) = (
        store(&schema),
        store(&schema),
        store(&schema),
        store(&schema),
        store(&schema),
    );
    s.register_issued(&issue("P", None)).unwrap();
    std::thread::scope(|scope| {
        let subject = hold(
            scope,
            &holder,
            format!(
                "SELECT pg_advisory_xact_lock({})",
                PostgresLeaseStore::lock_key(&schema.config.schema, "subject", &["alice"])
            ),
            true,
        );
        // P being deleted: the issue reads P, then waits for its row.
        let deleting = hold(
            scope,
            &gate,
            "DELETE FROM leases WHERE id = 'P'".into(),
            true,
        );
        let child = scope.spawn(|| s2.register_issued(&issue("C", Some("P"))));
        assert!(wait_blocked(&w, deleting.pid, 1, || child.is_finished()));
        deleting.finish();
        let queued =
            eventually(|| s.subject_lock_waiters("alice").unwrap() > 0 || child.is_finished())
                && !child.is_finished();
        subject.finish();
        let issued = child.join().unwrap();
        assert!(
            queued,
            "the issue went on without the subject lock: {issued:?}"
        );
        issued.unwrap();
    });
}

/// The user of an encrypted tenant is locked by the tag its rows hold, by an issue and by a
/// revocation of the user alike, and never by its name: `pg_locks` shows a digest of what is
/// locked.
#[test]
fn a_sealed_user_is_locked_by_its_tag_only() {
    let Some(schema) = setup("a_sealed_user_is_locked_by_its_tag_only") else {
        return;
    };
    let keys = Arc::new(TestSealing::default());
    let sealed = || store(&schema).with_value_sealing(keys.clone());
    let (s, s2, holder, w) = (sealed(), sealed(), store(&schema), store(&schema));
    let tag = keys
        .sealer("default")
        .lookup_tags(TagField::Subject, "alice", true)
        .unwrap()
        .remove(0);
    let lock =
        |subject: &str| PostgresLeaseStore::lock_key(&schema.config.schema, "subject", &[subject]);
    let user = LeaseSelector::Subject("alice".into());
    for (n, (held, waits)) in [("alice", false), (tag.as_str(), true)]
        .into_iter()
        .enumerate()
    {
        std::thread::scope(|scope| {
            let sql = format!("SELECT pg_advisory_xact_lock({})", lock(held));
            let hold = hold(scope, &holder, sql, true);
            let lease = format!("S{n}");
            let (s, s2, user) = (&s, &s2, &user);
            let issue = scope.spawn(move || s.register_issued(&issue(&lease, None)));
            let revoke = scope.spawn(move || s2.revoke_selected(user, "left", t0()));
            let done = || issue.is_finished() && revoke.is_finished();
            let queued = eventually(|| w.lock_waiters(lock(held)).unwrap() == 2 || done());
            let waited = queued && !done();
            hold.finish();
            issue.join().unwrap().unwrap();
            revoke.join().unwrap().unwrap();
            assert_eq!(waited, waits, "with the lock of `{held}` held");
        });
    }
}

/// A revocation by user locks the tag of the user under every index key of the tenant, not only
/// under the newest: a lease that another process issues under any of them is ordered with it.
#[test]
fn a_revocation_by_user_locks_the_tag_of_every_index_key() {
    let Some(schema) = setup("a_revocation_by_user_locks_the_tag_of_every_index_key") else {
        return;
    };
    let keys = Arc::new(TestSealing::default());
    let s = store(&schema).with_value_sealing(keys.clone());
    let (holder, w) = (store(&schema), store(&schema));
    let sealer = keys.sealer("default");
    sealer.rotate_index();
    sealer.rotate_index();
    let tags = sealer
        .lookup_tags(TagField::Subject, "alice", true)
        .unwrap();
    assert_eq!(tags.len(), 3);
    let user = LeaseSelector::Subject("alice".into());
    for (n, tag) in tags.iter().enumerate() {
        // A lease to revoke each time, under the newest key.
        s.register_issued(&issue(&format!("T{n}"), None)).unwrap();
        let key = PostgresLeaseStore::lock_key(&schema.config.schema, "subject", &[tag]);
        std::thread::scope(|scope| {
            let sql = format!("SELECT pg_advisory_xact_lock({key})");
            let hold = hold(scope, &holder, sql, true);
            let revoke = scope.spawn(|| s.revoke_selected(&user, "left", t0()));
            let waited = eventually(|| w.lock_waiters(key).unwrap() == 1 || revoke.is_finished())
                && !revoke.is_finished();
            hold.finish();
            let out = revoke.join().unwrap().unwrap();
            assert!(waited, "the tag under index key {} is not locked", n + 1);
            assert_eq!(out.revoked, [id(&format!("T{n}"))]);
        });
    }
}

/// A root row that is deleted and made again while it is being locked is not taken as locked:
/// the lock is taken on the new row.
#[test]
fn a_root_made_again_while_locked_is_locked_again() {
    let Some(schema) = setup("a_root_made_again_while_locked_is_locked_again") else {
        return;
    };
    let (s, s2, gate, w) = (
        store(&schema),
        store(&schema),
        store(&schema),
        store(&schema),
    );
    s.register(&id("R"), None, hour()).unwrap();
    s.register(&id("L"), Some(&id("R")), hour()).unwrap();
    std::thread::scope(|scope| {
        let remake = hold(
            scope,
            &gate,
            format!("DELETE FROM leases WHERE id = 'R'; {}", insert("R")),
            true,
        );
        let (locked, locked_rx) = mpsc::channel::<()>();
        let (release, release_rx) = mpsc::channel::<()>();
        let locker = scope.spawn(move || {
            s2.with_write_tx(|_, tx| {
                tx.lock_roots(&["L"])?;
                locked.send(()).unwrap();
                let _ = release_rx.recv();
                Ok(())
            })
        });
        assert!(wait_blocked(&w, remake.pid, 1, || locker.is_finished()));
        remake.finish();
        locked_rx.recv().unwrap();
        // The new R is locked: taking it at once fails.
        let taken = s.with_write_tx(|_, tx| {
            tx.batch("SELECT 1 FROM leases WHERE id = 'R' FOR UPDATE NOWAIT")
        });
        drop(release);
        locker.join().unwrap().unwrap();
        let err = taken.expect_err("R was not locked");
        assert_eq!(sqlstate(&err).as_deref(), Some("55P03"), "{err}");
    });
}

/// A renewal waits for a revocation in flight in its tree, then is refused.
#[test]
fn a_renewal_waits_for_a_revocation_in_flight() {
    let Some(schema) = setup("a_renewal_waits_for_a_revocation_in_flight") else {
        return;
    };
    let (s, gate, w) = (store(&schema), store(&schema), store(&schema));
    s.register(&id("R"), None, hour()).unwrap();
    s.register(&id("L"), Some(&id("R")), hour()).unwrap();
    std::thread::scope(|scope| {
        // A revocation of R as the store runs it, not committed yet.
        let revoking = hold(
            scope,
            &gate,
            format!(
                "SELECT id FROM leases WHERE id = 'R' FOR UPDATE; \
                 UPDATE leases SET revoked_at = '{FAR}', revoke_reason = 'r' \
                 WHERE id IN ('R', 'L')"
            ),
            true,
        );
        let s = &s;
        let renew = scope.spawn(move || s.renew(&id("L"), hour() + time::Duration::hours(1), t0()));
        assert!(wait_blocked(&w, revoking.pid, 1, || renew.is_finished()));
        revoking.finish();
        let out = renew.join().unwrap();
        assert!(matches!(out, Err(AuditError::LeaseRevoked(_))), "{out:?}");
    });
}

/// A renewal whose update finds the lease revoked after its read (by a write that holds the
/// lease's row but not its root's) is refused, never answered as renewed.
#[test]
fn a_renewal_that_updates_nothing_is_refused() {
    let Some(schema) = setup("a_renewal_that_updates_nothing_is_refused") else {
        return;
    };
    let (s, gate, w) = (store(&schema), store(&schema), store(&schema));
    s.register(&id("R"), None, hour()).unwrap();
    s.register(&id("L"), Some(&id("R")), hour()).unwrap();
    std::thread::scope(|scope| {
        let revoking = hold(
            scope,
            &gate,
            format!("UPDATE leases SET revoked_at = '{FAR}', revoke_reason = 'r' WHERE id = 'L'"),
            true,
        );
        let s = &s;
        // The renewal locks R, reads L unrevoked, and its update waits for L's row.
        let renew = scope.spawn(move || s.renew(&id("L"), hour() + time::Duration::hours(1), t0()));
        assert!(wait_blocked(&w, revoking.pid, 1, || renew.is_finished()));
        revoking.finish();
        let out = renew.join().unwrap();
        assert!(matches!(out, Err(AuditError::LeaseRevoked(_))), "{out:?}");
    });
}

/// A revocation by chain or by user waits for a child issue in flight in the tree and
/// revokes the child.
#[test]
fn a_revocation_by_selector_waits_for_an_issue_in_its_tree() {
    let Some(base) = base("a_revocation_by_selector_waits_for_an_issue_in_its_tree") else {
        return;
    };
    for selector in [
        LeaseSelector::Chain(id("R")),
        LeaseSelector::Subject("alice".into()),
    ] {
        let schema = Schema::new(base.clone());
        let (s, s2, gate, w) = (
            store(&schema),
            store(&schema),
            store(&schema),
            store(&schema),
        );
        s.register_issued(&issue("R", None)).unwrap();
        std::thread::scope(|scope| {
            let c_gate = hold(scope, &gate, insert("C"), false);
            let child = scope.spawn(|| s2.register_issued(&issue("C", Some("R"))));
            assert!(wait_blocked(&w, c_gate.pid, 1, || child.is_finished()));
            let (s, sel) = (&s, &selector);
            let revocation = scope.spawn(move || s.revoke_selected(sel, "test", t0()));
            assert!(
                wait_blocked(&w, c_gate.pid, 2, || revocation.is_finished()),
                "{selector:?}: the revocation did not wait for the issue"
            );
            c_gate.finish();
            let issued = child.join().unwrap();
            let out = revocation.join().unwrap().unwrap();
            let active = s.is_active(&id("C"), t0()).unwrap();
            assert!(
                !(issued.is_ok() && active),
                "{selector:?}: C live after the revocation ({:?})",
                out.revoked
            );
        });
    }
}

fn distinct(value: &str, max: u64) -> Charge {
    Charge {
        hop: 0,
        cap: 0,
        lease: id("run"),
        kind: LimitKind::Distinct,
        arg: Some("to".into()),
        value: Some(value.as_bytes().to_vec()),
        amount: 1,
        max,
        usage: false,
    }
}

fn calls(max: u64) -> Charge {
    Charge {
        hop: 0,
        cap: 0,
        lease: id("run"),
        kind: LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max,
        usage: false,
    }
}

fn window(amount: u64) -> WindowCharge {
    WindowCharge {
        issuer: "https://idp.example".into(),
        subject: "alice".into(),
        kind: WindowKind::Hour,
        // 1_800_000_000 is on an hour.
        start: 1_800_000_000,
        tool: "srv/tool".into(),
        measure: WindowMeasure::Calls,
        amount,
    }
}

/// A refund of D races a charge E of the same `distinct` value under a limit of one value.
/// With `in_flight`, D's charge is still committing when the refund first reads it (its rows
/// are an uncommitted insert under D's lock), so that read finds no counter to lock. The
/// refund must still wait for E and keep the value E uses: a third charge of a new value is
/// then refused. Without `in_flight` (the control), the first read finds the rows.
fn refund_race(test: &str, in_flight: bool) {
    let Some(schema) = setup(test) else {
        return;
    };
    let (s, s2, s3, hs, h3s, w) = (
        store(&schema),
        store(&schema),
        store(&schema),
        store(&schema),
        store(&schema),
        store(&schema),
    );
    s.register(&id("run"), None, hour()).unwrap();
    assert!(matches!(
        s.charge("D", &[distinct("v", 1)], t0()).unwrap(),
        ChargeOutcome::Charged { .. }
    ));
    let d_lock = PostgresLeaseStore::lock_key(&schema.config.schema, "decision", &["D"]);
    if in_flight {
        s.execute_batch(
            "CREATE TABLE stash AS SELECT * FROM budget_charges WHERE decision_id = 'D'; \
             DELETE FROM budget_charges WHERE decision_id = 'D';",
        )
        .unwrap();
    }
    std::thread::scope(|scope| {
        let charging = in_flight.then(|| {
            hold(
                scope,
                &hs,
                format!(
                    "SELECT pg_advisory_xact_lock({d_lock}); \
                     INSERT INTO budget_charges \
                     (decision_id, lease, cap, kind, arg, value, amount, at) \
                     SELECT decision_id, lease, cap, kind, arg, value, amount, at FROM stash"
                ),
                true,
            )
        });
        // Holds the value's counter row, so E stops at its write, holding its locks.
        let row = hold(
            scope,
            &h3s,
            "SELECT 1 FROM budget_counters WHERE kind = 'distinct_value' FOR UPDATE".into(),
            true,
        );
        let (refund, charge_e);
        if let Some(charging) = charging {
            refund = scope.spawn(|| s2.refund("D", t0()));
            assert!(wait_blocked(&w, charging.pid, 1, || refund.is_finished()));
            charge_e = scope.spawn(|| s3.charge("E", &[distinct("v", 1)], t0()));
            assert!(wait_blocked(&w, row.pid, 1, || charge_e.is_finished()));
            charging.finish();
        } else {
            charge_e = scope.spawn(|| s3.charge("E", &[distinct("v", 1)], t0()));
            assert!(wait_blocked(&w, row.pid, 1, || charge_e.is_finished()));
            refund = scope.spawn(|| s2.refund("D", t0()));
        }
        // The refund waits for E (its counter lock) or, without it, for the row.
        assert!(wait_blocked(&w, row.pid, 2, || refund.is_finished()));
        row.finish();
        let e = charge_e.join().unwrap();
        assert!(matches!(e, Ok(ChargeOutcome::Charged { .. })), "{e:?}");
        refund.join().unwrap().unwrap();
    });
    // E used `v` and is not refunded: a limit of one value has no room for `w`.
    let f = s.charge("F", &[distinct("w", 1)], t0()).unwrap();
    assert!(
        matches!(f, ChargeOutcome::Exhausted { .. }),
        "a second distinct value was admitted under a limit of one: {f:?}"
    );
}

#[test]
fn a_refund_keeps_a_distinct_value_another_charge_uses() {
    refund_race("a_refund_keeps_a_distinct_value_another_charge_uses", false);
}

#[test]
fn a_refund_whose_charge_was_committing_takes_its_counter_locks() {
    refund_race(
        "a_refund_whose_charge_was_committing_takes_its_counter_locks",
        true,
    );
}

/// Two charges of different values of one `distinct` limit share the count's lock: under a
/// limit of one value, one of them is refused.
#[test]
fn two_new_distinct_values_share_the_count_lock() {
    let Some(schema) = setup("two_new_distinct_values_share_the_count_lock") else {
        return;
    };
    let (s, s2, gate, w) = (
        store(&schema),
        store(&schema),
        store(&schema),
        store(&schema),
    );
    s.register(&id("run"), None, hour()).unwrap();
    std::thread::scope(|scope| {
        // An uncommitted insert of the count row: the first charge waits at its write.
        let count = hold(
            scope,
            &gate,
            "INSERT INTO budget_counters (lease, cap, kind, arg, value, used) \
             VALUES ('run', 0, 'distinct', 'to', '', 0)"
                .into(),
            false,
        );
        let a = scope.spawn(|| s.charge("A", &[distinct("v1", 1)], t0()));
        assert!(wait_blocked(&w, count.pid, 1, || a.is_finished()));
        let b = scope.spawn(|| s2.charge("B", &[distinct("v2", 1)], t0()));
        assert!(
            wait_blocked(&w, count.pid, 2, || b.is_finished()),
            "the second charge did not wait for the count's lock"
        );
        count.finish();
        let (a, b) = (a.join().unwrap().unwrap(), b.join().unwrap().unwrap());
        let charged = [&a, &b]
            .iter()
            .filter(|o| matches!(o, ChargeOutcome::Charged { .. }))
            .count();
        assert_eq!(
            charged, 1,
            "two distinct values under a limit of one: {a:?} {b:?}"
        );
    });
}

/// Two window charges of one counter at once add up.
#[test]
fn two_window_charges_at_once_add_up() {
    let Some(schema) = setup("two_window_charges_at_once_add_up") else {
        return;
    };
    let (s, s2, gate, w) = (
        store(&schema),
        store(&schema),
        store(&schema),
        store(&schema),
    );
    s.charge_windowed("W0", &[], &[window(1)], t0(), false)
        .unwrap();
    std::thread::scope(|scope| {
        let rows = hold(
            scope,
            &gate,
            "SELECT 1 FROM user_windows FOR UPDATE".into(),
            true,
        );
        let a = scope.spawn(|| s.charge_windowed("W1", &[], &[window(1)], t0(), false));
        assert!(wait_blocked(&w, rows.pid, 1, || a.is_finished()));
        let b = scope.spawn(|| s2.charge_windowed("W2", &[], &[window(1)], t0(), false));
        assert!(
            wait_blocked(&w, rows.pid, 2, || b.is_finished()),
            "the second window charge did not wait for the window's lock"
        );
        rows.finish();
        a.join().unwrap().unwrap();
        b.join().unwrap().unwrap();
    });
    assert_eq!(s.window_used(&[window(0)]).unwrap(), vec![3]);
}

/// Two refunds of one decision at once: one refunds, the other is refused, and the counter
/// goes down once.
#[test]
fn two_refunds_at_once_refund_once() {
    let Some(schema) = setup("two_refunds_at_once_refund_once") else {
        return;
    };
    let (s, s2, gate, w) = (
        store(&schema),
        store(&schema),
        store(&schema),
        store(&schema),
    );
    s.register(&id("run"), None, hour()).unwrap();
    s.charge("D", &[calls(5)], t0()).unwrap();
    s.charge("D2", &[calls(5)], t0()).unwrap();
    std::thread::scope(|scope| {
        let rows = hold(
            scope,
            &gate,
            "SELECT 1 FROM budget_counters FOR UPDATE".into(),
            true,
        );
        let a = scope.spawn(|| s.refund("D", t0()));
        assert!(wait_blocked(&w, rows.pid, 1, || a.is_finished()));
        let b = scope.spawn(|| s2.refund("D", t0()));
        assert!(
            wait_blocked(&w, rows.pid, 2, || b.is_finished()),
            "the second refund did not wait for the first"
        );
        rows.finish();
        let (a, b) = (a.join().unwrap(), b.join().unwrap());
        assert_eq!(
            [&a, &b].iter().filter(|r| r.is_ok()).count(),
            1,
            "{a:?} {b:?}"
        );
    });
    assert_eq!(s.budget_used(&[calls(5)]).unwrap(), vec![1]);
}

/// A charge aborted by a deadlock after it read its counter reads the counter again when it
/// runs again: the counter used up meanwhile refuses it.
///
/// Postgres aborts the waiter whose own deadlock check finds the cycle: the charge, which
/// waits first, unless the holder starts to wait more than `deadlock_timeout` after it (a
/// loaded machine). A round where the holder was the victim shows nothing about the charge,
/// so the scenario runs again, on a fresh schema, until the charge is the victim.
#[test]
fn a_retried_charge_reads_its_counter_again() {
    const ROUNDS: usize = 10;
    for _ in 0..ROUNDS {
        let Some(schema) = setup("a_retried_charge_reads_its_counter_again") else {
            return;
        };
        if retried_charge_round(&schema) {
            return;
        }
    }
    panic!("the holder was the deadlock's victim in all {ROUNDS} rounds");
}

/// One round of `a_retried_charge_reads_its_counter_again`: false when the holder, not the
/// charge, was the deadlock's victim.
fn retried_charge_round(schema: &Schema) -> bool {
    let (s, hs, w) = (store(schema), store(schema), store(schema));
    s.register(&id("run"), None, hour()).unwrap();
    s.charge("D0", &[calls(3)], t0()).unwrap();
    let counter = PostgresLeaseStore::lock_key(
        &schema.config.schema,
        "counter",
        &["run", "0", "calls", "", ""],
    );
    let (ready, ready_rx) = mpsc::channel::<i32>();
    let (go, go_rx) = mpsc::channel::<()>();
    let holder_attempts = std::sync::atomic::AtomicU32::new(0);
    std::thread::scope(|scope| {
        let (hs, holder_attempts) = (&hs, &holder_attempts);
        let holder = scope.spawn(move || {
            hs.with_write_tx(|attempt, tx| {
                holder_attempts.store(attempt, std::sync::atomic::Ordering::SeqCst);
                // The counter's row: the charge reads it, then waits here to write it.
                tx.batch("SELECT 1 FROM budget_counters FOR UPDATE")?;
                let _ = ready.send(tx.backend_pid()?);
                let _ = go_rx.recv();
                // The charge holds this lock: a deadlock, which the charge (waiting longer)
                // finds first.
                tx.batch(&format!("SELECT pg_advisory_xact_lock({counter})"))?;
                // The counter is used up while the charge runs again.
                tx.batch("UPDATE budget_counters SET used = 3")
            })
        });
        let pid = ready_rx.recv().unwrap();
        let s = &s;
        let charge = scope.spawn(move || s.charge("D1", &[calls(3)], t0()));
        let waited = wait_blocked(&w, pid, 1, || charge.is_finished());
        drop(go);
        holder.join().unwrap().unwrap();
        let out = charge.join().unwrap();
        assert!(waited, "the charge never waited for the counter's row");
        if holder_attempts.load(std::sync::atomic::Ordering::SeqCst) > 1 {
            // The holder was the victim: the charge went through first, as it should.
            assert!(matches!(out, Ok(ChargeOutcome::Charged { .. })), "{out:?}");
            return false;
        }
        assert!(
            matches!(out, Ok(ChargeOutcome::Exhausted { .. })),
            "{out:?}"
        );
        // The register, D0, and the charge twice.
        assert_eq!(s.write_counters().1, 4);
        true
    })
}

/// An outbox insert waits for one in flight, so ids commit in order.
#[test]
fn outbox_inserts_commit_in_id_order() {
    let Some(schema) = setup("outbox_inserts_commit_in_id_order") else {
        return;
    };
    let (s, gate, w) = (store(&schema), store(&schema), store(&schema));
    let lock = PostgresLeaseStore::lock_key(&schema.config.schema, "outbox", &[]);
    std::thread::scope(|scope| {
        let first = hold(
            scope,
            &gate,
            format!(
                "SELECT pg_advisory_xact_lock({lock}); \
                 INSERT INTO notice_outbox (event_id, kind, approval_id, body, created_at) \
                 VALUES ('e1', 'approval.x', 'a1', 'x', 1)"
            ),
            true,
        );
        let s = &s;
        let second = scope.spawn(move || {
            s.outbox_insert(
                NewNotice {
                    event_id: "e2",
                    kind: "approval.x",
                    approval_id: "a2",
                    body: b"x",
                },
                t0(),
            )
        });
        let waited = wait_blocked(&w, first.pid, 1, || second.is_finished());
        first.finish();
        second.join().unwrap().unwrap();
        assert!(waited, "a later id committed before an earlier one");
    });
}

/// A panic or an error in the middle of a write transaction, on a pool of one connection,
/// leaves no open transaction, no row and no advisory lock, and the connection of a panic is
/// not used again.
#[test]
fn a_panic_or_error_mid_transaction_leaves_a_clean_pool() {
    let Some(schema) = setup("a_panic_or_error_mid_transaction_leaves_a_clean_pool") else {
        return;
    };
    let s = schema.open(|c| c.pool_size = 1);
    let other = store(&schema);
    let lock = PostgresLeaseStore::lock_key(&schema.config.schema, "test", &[&fresh("k")]);
    for panic in [true, false] {
        let before = s.backend_pid().unwrap();
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            s.with_write_tx(|_, tx| {
                tx.batch(&format!(
                    "SELECT pg_advisory_xact_lock({lock}); {}",
                    insert("ghost")
                ))?;
                assert!(!panic, "a panic in the closure");
                tx.batch("SELECT 1/0")
            })
        }));
        match out {
            Err(_) => assert!(panic),
            Ok(r) => assert_eq!(sqlstate(&r.unwrap_err()).as_deref(), Some("22012")),
        }
        assert_eq!(
            s.backend_pid().unwrap() != before,
            panic,
            "only the connection of a panic is dropped"
        );
        s.register(&id("after"), None, hour()).unwrap();
        assert_eq!(s.check_all(&[&id("ghost")], t0()).unwrap().unknown.len(), 1);
        // Nobody holds the lock: another connection takes it at once.
        other
            .with_write_tx(|_, tx| {
                tx.batch(&format!(
                    "SET LOCAL lock_timeout = 500; SELECT pg_advisory_xact_lock({lock})"
                ))
            })
            .unwrap();
    }
}

/// Expired markers never keep the replay table full: with 90 expired markers and a capacity
/// of 20, the next use is recorded.
#[test]
fn expired_replay_markers_never_keep_the_table_full() {
    let Some(schema) = setup("expired_replay_markers_never_keep_the_table_full") else {
        return;
    };
    let s = store(&schema);
    s.execute_batch(
        "INSERT INTO used_credentials (key, expires_at) \
         SELECT sha256(convert_to('old' || g, 'UTF8')), 1000 FROM generate_series(1, 90) g",
    )
    .unwrap();
    assert_eq!(
        s.use_all_once(&[("new", 5000)], 2000, 20).unwrap(),
        ReplayOutcome::Recorded
    );
    assert!(s.replay_markers().unwrap() <= 20);
    // Live markers do fill it: the use is refused, its marker taken out, the expired ones
    // pruned all the same.
    s.execute_batch(
        "INSERT INTO used_credentials (key, expires_at) \
         SELECT sha256(convert_to('live' || g, 'UTF8')), 9000 FROM generate_series(1, 25) g; \
         INSERT INTO used_credentials (key, expires_at) \
         SELECT sha256(convert_to('gone' || g, 'UTF8')), 1000 FROM generate_series(1, 10) g",
    )
    .unwrap();
    assert_eq!(
        s.use_all_once(&[("full", 5000)], 2000, 20).unwrap(),
        ReplayOutcome::Full
    );
    assert!(!s.is_used("full", 2000).unwrap());
    assert_eq!(s.replay_markers().unwrap(), 26, "25 live and `new`");
}

/// The lease check and the approval read are fenced reads (plan section 2).
#[test]
fn lease_checks_and_the_approval_read_are_fenced() {
    use attenuo_audit::ApprovalStore;
    let Some(schema) = setup("lease_checks_and_the_approval_read_are_fenced") else {
        return;
    };
    let s = store(&schema);
    let before = s.fenced_reads();
    s.is_active(&id("x"), t0()).unwrap();
    assert_eq!(s.fenced_reads(), before + 1, "is_active");
    s.check_all(&[&id("x")], t0()).unwrap();
    assert_eq!(s.fenced_reads(), before + 2, "check_all");
    s.approval("x").unwrap();
    assert_eq!(s.fenced_reads(), before + 3, "approval");
    s.binding(&id("x")).unwrap();
    assert_eq!(s.fenced_reads(), before + 3, "a plain read");
}

//! Where the backends answer differently today, each answer asserted by name, so that a change
//! to either one is seen. The cases of the suite avoid these inputs; PR 5 decides, for each
//! one, which answer Postgres gives (and whether the others change).
//!
//! One test here is not a difference but a known gap of SQLite, named `known_gap_*` and
//! asserted as it is, for the same reason.

use attenuo_audit::{AuditError, LeaseStore, ReplayOutcome, RunLabel};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::LeaseId;
use time::Duration;

use crate::cases::leases::{known, prune_until_deleting, wide_run, RETAIN};
use crate::common::t0;
use crate::factory::{Factory, Memory, Sqlite};

/// A seq past `i64::MAX`, which an `INTEGER` column cannot hold.
const HUGE: u64 = i64::MAX as u64 + 1;

fn run(s: &dyn LeaseStore, lease: &str) -> LeaseId {
    let id = LeaseId::new(lease);
    s.register(&id, None, t0() + Duration::hours(1)).unwrap();
    id
}

fn fp(text: &str) -> Fingerprint {
    Fingerprint::of(FingerprintKind::Leaf, text)
}

fn label(seq: u64) -> RunLabel {
    RunLabel {
        source: "web/read".into(),
        decision_id: "d-1".into(),
        seq,
        at: t0(),
    }
}

/// A span seq past `i64::MAX`: the memory store indexes it, SQLite refuses it as a storage
/// error (the audit log never reaches such a seq, so neither answer is reached in use).
#[test]
fn span_seq_past_i64_max_memory_accepts_sqlite_refuses() {
    let db = Memory.open();
    let r = run(&*db.leases, "run");
    db.leases.add_spans(&r, HUGE, &[fp("x")]).unwrap();
    assert_eq!(db.leases.find_spans(&r, &[fp("x")]).unwrap().len(), 1);

    let db = Sqlite.open();
    let r = run(&*db.leases, "run");
    let err = db.leases.add_spans(&r, HUGE, &[fp("x")]).unwrap_err();
    assert!(
        matches!(&err, AuditError::Storage(m) if m.contains("out of range")),
        "{err:?}"
    );
    assert!(db.leases.find_spans(&r, &[fp("x")]).unwrap().is_empty());
}

/// The same span seq for a run the store does not know: the memory store checks the run
/// first (`UnknownLease`), SQLite checks the seq first (`Storage`).
#[test]
fn span_seq_past_i64_max_of_an_unknown_run_checks_in_another_order() {
    let ghost = LeaseId::new("ghost");
    let err = Memory
        .open()
        .leases
        .add_spans(&ghost, HUGE, &[fp("x")])
        .unwrap_err();
    assert!(
        matches!(&err, AuditError::UnknownLease(l) if l == "ghost"),
        "{err:?}"
    );
    let err = Sqlite
        .open()
        .leases
        .add_spans(&ghost, HUGE, &[fp("x")])
        .unwrap_err();
    assert!(matches!(&err, AuditError::Storage(_)), "{err:?}");
}

/// A label seq past `i64::MAX`: the memory store keeps it, SQLite refuses it as a storage
/// error. Both check the run first.
#[test]
fn label_seq_past_i64_max_memory_accepts_sqlite_refuses() {
    let db = Memory.open();
    let r = run(&*db.leases, "run");
    db.leases.add_label(&r, &label(HUGE)).unwrap();
    assert_eq!(db.leases.labels(&r).unwrap(), vec![label(HUGE)]);

    let db = Sqlite.open();
    let r = run(&*db.leases, "run");
    let err = db.leases.add_label(&r, &label(HUGE)).unwrap_err();
    assert!(
        matches!(&err, AuditError::Storage(m) if m.contains("out of range")),
        "{err:?}"
    );
    assert!(db.leases.labels(&r).unwrap().is_empty());

    for f in [&Memory as &dyn Factory, &Sqlite] {
        let err = f
            .open()
            .leases
            .add_label(&LeaseId::new("ghost"), &label(HUGE))
            .unwrap_err();
        assert!(matches!(&err, AuditError::UnknownLease(_)), "{err:?}");
    }
}

/// Expired replay markers: the memory store deletes them only when the next use would not
/// fit, SQLite deletes a batch of them on every use. So `replay_markers` (which counts the
/// expired ones not yet deleted) differs; whether a credential is live does not.
#[test]
fn expired_replay_markers_are_deleted_at_different_times() {
    let count = |f: &dyn Factory| {
        let db = f.open();
        let s = &*db.leases;
        assert_eq!(
            s.use_all_once(&[("a", 10)], 0, 100).unwrap(),
            ReplayOutcome::Recorded
        );
        assert_eq!(
            s.use_all_once(&[("b", 100)], 20, 100).unwrap(),
            ReplayOutcome::Recorded
        );
        assert!(!s.is_used("a", 20).unwrap());
        assert!(s.is_used("b", 20).unwrap());
        s.replay_markers().unwrap()
    };
    assert_eq!(count(&Memory), 2, "memory keeps the expired marker");
    assert_eq!(count(&Sqlite), 1, "SQLite deleted it");
}

/// Known gap, SQLite: the state of a lease-prune sweep (which run is being deleted) lives in
/// the handle's memory, so a second handle on the same file does not know a run is being
/// deleted and renews its root. The handle that started the deletion refuses the same renew
/// (`leases_a_wide_run_being_deleted_cannot_be_revived`). One server process has one handle,
/// so this is reached only with two processes on one file; Postgres, with many processes on
/// one database, must keep the sweep state in the database (PR 5).
///
/// The first handle's sweep is then stopped by its delete-phase recheck, which this test
/// pins on its own: the walk ended before the renewal.
#[test]
fn known_gap_sqlite_lease_prune_state_is_per_handle() {
    let exp = t0() + Duration::hours(1);
    let now = exp + RETAIN + Duration::seconds(1);
    let db = Sqlite.open();
    let first = &*db.leases;
    wide_run(first);
    assert!(prune_until_deleting(first, now));
    assert_eq!(known(first, &["w"]).len(), 1, "the root is still there");
    assert!(matches!(
        first.renew(&LeaseId::new("w"), now + Duration::hours(1), now),
        Err(AuditError::UnknownLease(_))
    ));
    let second = Sqlite.open_second(&db);
    second
        .leases
        .renew(&LeaseId::new("w"), now + Duration::hours(1), now)
        .unwrap();
    assert!(second.leases.is_active(&LeaseId::new("w"), now).unwrap());
    // What the first handle does next: its sweep goes on deleting the run from the bottom,
    // rereads each row before it deletes it, finds the renewed root live and stops there.
    // The root stays, live, with whatever of its run was not deleted yet, and no lease is
    // left without its parent (the delete phase's own guard; the walk had ended before the
    // renewal, so its guard cannot see it).
    for _ in 0..1000 {
        if first.prune_leases(now, RETAIN, 7).unwrap().wrapped {
            break;
        }
    }
    assert!(first.is_active(&LeaseId::new("w"), now).unwrap());
    let all: Vec<String> = std::iter::once("w".to_string())
        .chain((0..10).flat_map(|c| {
            std::iter::once(format!("w-c{c}")).chain((0..10).map(move |g| format!("w-c{c}-g{g}")))
        }))
        .collect();
    let refs: Vec<&str> = all.iter().map(String::as_str).collect();
    let left = known(first, &refs);
    assert!(left.contains(&"w".to_string()));
    for lease in &left {
        if let Some((parent, _)) = lease.rsplit_once('-') {
            assert!(
                left.iter().any(|l| l == parent),
                "{lease} left without {parent}"
            );
        }
    }
}

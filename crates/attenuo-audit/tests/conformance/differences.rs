//! Where the backends answer differently, each answer asserted by name, so that a change to
//! any one is seen. The cases of the suite avoid these inputs.
//!
//! One test here is not a difference but a known gap of SQLite, named `known_gap_*` and
//! asserted as it is, for the same reason.
//!
//! **Postgres** (PR 5), entry by entry, each asserted by a `postgres_*` test below (run when
//! the Postgres cases run, see `postgres.rs`):
//!
//! - A span or label seq past `i64::MAX`: refused as SQLite refuses it, in the same order
//!   (a span's seq before its run, a label's run before its seq). Its columns are `BIGINT`,
//!   SQLite's `INTEGER`, and the audit log never reaches such a seq, so there is nothing to
//!   gain from the memory store's answer.
//! - Expired replay markers: deleted a batch at a time on every use, as SQLite does, so
//!   `replay_markers` counts as SQLite counts. The capacity is a count in the use's own
//!   transaction, so uses committing at the same moment can leave a few markers more than the
//!   capacity (at most one call's keys per pooled connection); SQLite, with one writer, never
//!   does. Not asserted here: it needs a race, and the bound it keeps is what matters.
//! - The lease-prune sweep: its state is in the database, shared by every handle, so the gap
//!   of SQLite below is closed: a second handle refuses to renew a run being deleted.
//! - A new lease registered under a run being deleted: refused as unknown, as a renewal or a
//!   new registration of a lease of that run is. SQLite registers it (the run's leases are
//!   inactive, not revoked), and the lease is then left whose parent the sweep deletes; it
//!   becomes the top of a run of its own. An exchange never asks this (it needs its parent
//!   live), so the stricter answer costs nothing and leaves no lease without its parent.
//!
//! **Postgres** (PR 6):
//!
//! - An export cursor committed past the head of the log: refused (`AuditError::Storage`)
//!   and the cursor stays; SQLite moves the cursor there. The exporter only commits what it
//!   read, so neither answer is reached in use; Postgres takes the stricter one, fail closed.
//! - A record that holds the character U+0000 (in its JSON text, the escape `\u0000`):
//!   SQLite stores it; Postgres refuses it before anything is written
//!   (`AuditError::Storage`), because its JSON functions, which the chain trigger runs, cannot
//!   hold that character. A tool's arguments are kept as a digest, a session id as a digest
//!   and a revocation's reason in the arguments, so none of them brings it in. Two callers
//!   can: an MCP client, through the name of a call the proxy refuses as `invalid_name`, and
//!   whoever sets a user subject (the admin API, an IdP's `sub`). The server does not use the
//!   Postgres store yet; its wiring (PR 9) denies such a request before its record is built
//!   (ADR-0037, the note of PR 6).
//! - A stored checkpoint whose signature does not verify under the handle's keys:
//!   `checkpoints_between`, `checkpoints_before` and `checkpoint_covering` leave it out on
//!   Postgres, and list it on SQLite. On Postgres the runtime role may insert checkpoint rows,
//!   so the store hands out only the ones it verified (`postgres/trust.rs`); on SQLite only
//!   the store writes the file. A signed verify reports the row on both.
//! - The age of the rows a prune deletes: Postgres looks at the time of every row from the
//!   floor to the boundary, SQLite at the boundary's alone (its plan searches the times as if
//!   they grew with the seqs). On Postgres the runtime role can append a row of any time, so
//!   a row dated long ago at the boundary would otherwise let a prune delete young rows below
//!   it; on SQLite only the store writes the file, and its one writer stamps the records as
//!   they come. A caller that appends a record dated before the ones it follows sees the
//!   difference.
//! - One prune deletes at most 250,000 entries on Postgres, as its age check reads every one
//!   of them under the head's lock: the plan stops there (`prune_too_large`) and a prune past
//!   it is refused with that guard. SQLite has no cap. Not asserted here (it needs that many
//!   rows); `tests/postgres/audit_age.rs` runs it with a small cap.

use attenuo_audit::{
    AuditError, ExportProgress, ExportSinkSpec, ExportStart, ReplayOutcome, RunLabel,
};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::LeaseId;
use time::Duration;

use crate::cases::leases::{known, prune_until_deleting, wide_run, RETAIN};
use crate::common::{record, t0};
use crate::factory::{Factory, Leases, Memory, Sqlite};
use crate::postgres::factory_or_skip;

/// A seq past `i64::MAX`, which an `INTEGER` column cannot hold.
const HUGE: u64 = i64::MAX as u64 + 1;

fn run(s: &dyn Leases, lease: &str) -> LeaseId {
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
        left_out: false,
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

/// Postgres refuses a span or label seq past `i64::MAX` as SQLite does, in the same order.
#[test]
fn postgres_refuses_seqs_past_i64_max_as_sqlite_does() {
    let Some(f) = factory_or_skip("postgres_refuses_seqs_past_i64_max_as_sqlite_does") else {
        return;
    };
    let db = f.open();
    let r = run(&*db.leases, "run");
    let err = db.leases.add_spans(&r, HUGE, &[fp("x")]).unwrap_err();
    assert!(
        matches!(&err, AuditError::Storage(m) if m.contains("out of range")),
        "{err:?}"
    );
    assert!(db.leases.find_spans(&r, &[fp("x")]).unwrap().is_empty());
    let ghost = LeaseId::new("ghost");
    let err = db.leases.add_spans(&ghost, HUGE, &[fp("x")]).unwrap_err();
    assert!(matches!(&err, AuditError::Storage(_)), "{err:?}");

    let err = db.leases.add_label(&r, &label(HUGE)).unwrap_err();
    assert!(
        matches!(&err, AuditError::Storage(m) if m.contains("out of range")),
        "{err:?}"
    );
    assert!(db.leases.labels(&r).unwrap().is_empty());
    let err = db.leases.add_label(&ghost, &label(HUGE)).unwrap_err();
    assert!(matches!(&err, AuditError::UnknownLease(_)), "{err:?}");
}

/// Postgres deletes a batch of expired replay markers on every use, as SQLite does.
#[test]
fn postgres_deletes_expired_replay_markers_as_sqlite_does() {
    let Some(f) = factory_or_skip("postgres_deletes_expired_replay_markers_as_sqlite_does") else {
        return;
    };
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
    assert_eq!(s.replay_markers().unwrap(), 1, "Postgres deleted it");
}

/// The gap of SQLite above, closed on Postgres: the sweep's state is in the database, so a
/// second handle refuses to renew the root of a run the first handle is deleting, and the
/// first finishes deleting it.
#[test]
fn postgres_lease_prune_state_is_shared_by_every_handle() {
    let Some(f) = factory_or_skip("postgres_lease_prune_state_is_shared_by_every_handle") else {
        return;
    };
    let exp = t0() + Duration::hours(1);
    let now = exp + RETAIN + Duration::seconds(1);
    let db = f.open();
    let first = &*db.leases;
    wide_run(first);
    assert!(prune_until_deleting(first, now));
    let second = f.open_second(&db);
    assert!(matches!(
        second
            .leases
            .renew(&LeaseId::new("w"), now + Duration::hours(1), now),
        Err(AuditError::UnknownLease(_))
    ));
    // Either handle's passes go on with the same sweep.
    for _ in 0..1000 {
        if second.leases.prune_leases(now, RETAIN, 7).unwrap().wrapped {
            break;
        }
    }
    assert!(known(first, &["w"]).is_empty(), "the run is gone");
}

/// A new lease under a run being deleted: SQLite registers it, and it outlives its parent as
/// the top of a run of its own; Postgres refuses it as unknown.
#[test]
fn new_lease_under_a_run_being_deleted_sqlite_registers_postgres_refuses() {
    let exp = t0() + Duration::hours(1);
    let now = exp + RETAIN + Duration::seconds(1);
    let late = LeaseId::new("w-c0-late");
    let db = Sqlite.open();
    let s = &*db.leases;
    wide_run(s);
    assert!(prune_until_deleting(s, now));
    s.register(&late, Some(&LeaseId::new("w-c0")), now + Duration::hours(1))
        .unwrap();
    for _ in 0..1000 {
        if s.prune_leases(now, RETAIN, 7).unwrap().wrapped {
            break;
        }
    }
    assert!(known(s, &["w", "w-c0"]).is_empty());
    assert!(s.is_active(&late, now).unwrap(), "left without its parent");

    let Some(f) =
        factory_or_skip("new_lease_under_a_run_being_deleted_sqlite_registers_postgres_refuses")
    else {
        return;
    };
    let db = f.open();
    let s = &*db.leases;
    wide_run(s);
    assert!(prune_until_deleting(s, now));
    let err = s
        .register(&late, Some(&LeaseId::new("w-c0")), now + Duration::hours(1))
        .unwrap_err();
    assert!(
        matches!(&err, AuditError::UnknownLease(l) if l == "w-c0-late"),
        "{err:?}"
    );
    for _ in 0..1000 {
        if s.prune_leases(now, RETAIN, 7).unwrap().wrapped {
            break;
        }
    }
    assert!(known(s, &["w", "w-c0", "w-c0-late"]).is_empty());
}

/// An export cursor committed past the head: SQLite moves it there, Postgres refuses.
#[test]
fn export_commit_past_the_head_sqlite_moves_postgres_refuses() {
    let commit = |f: &dyn Factory| {
        let (_, _, db) = crate::cases::signed_log::signed(f, 5);
        let log = db.audit();
        crate::cases::signed_log::fill_signed(log, 0, 3);
        let sink = ExportSinkSpec {
            name: "s".into(),
            max_lag_records: None,
            start: ExportStart::Beginning,
        };
        log.export_register(&[sink], crate::cases::signed_log::now())
            .unwrap();
        let p = ExportProgress {
            after: 0,
            through: 9,
            through_hash: "0".repeat(64),
            last_sent: Some(9),
        };
        let out = log.export_commit("s", &p, crate::cases::signed_log::now());
        (out, log.export_cursor("s").unwrap().unwrap().delivered_seq)
    };
    let (out, delivered) = commit(&Sqlite);
    assert_eq!(out.unwrap().delivered_seq, 9);
    assert_eq!(delivered, 9);
    let Some(f) = factory_or_skip("export_commit_past_the_head_sqlite_moves_postgres_refuses")
    else {
        return;
    };
    let (out, delivered) = commit(&*f);
    assert!(matches!(out, Err(AuditError::Storage(_))), "{out:?}");
    assert_eq!(delivered, 0);
}

/// A record holding U+0000: SQLite stores it, Postgres refuses it and writes nothing.
#[test]
fn a_record_with_u0000_sqlite_stores_postgres_refuses() {
    let append = |f: &dyn Factory| {
        let db = f.open();
        let log = db.audit();
        log.append(record(0)).unwrap();
        let mut r = record(1);
        r.reason = "before\u{0}after".into();
        let out = log.append(r);
        (
            out,
            log.checkpoint().unwrap().0,
            log.append(record(2)).unwrap().seq,
        )
    };
    let (out, len, next) = append(&Sqlite);
    assert_eq!(out.unwrap().seq, 2);
    assert_eq!((len, next), (2, 3));
    let Some(f) = factory_or_skip("a_record_with_u0000_sqlite_stores_postgres_refuses") else {
        return;
    };
    let (out, len, next) = append(&*f);
    assert!(
        matches!(&out, Err(AuditError::Unstorable(m)) if m.contains("U+0000")),
        "{out:?}"
    );
    assert_eq!((len, next), (1, 2));
}

/// A checkpoint row that does not verify: SQLite lists it, Postgres leaves it out of every
/// checkpoint read; the signed verify reports it on both.
#[test]
fn a_checkpoint_that_does_not_verify_sqlite_lists_postgres_leaves_out() {
    use crate::cases::signed_log::{checkpoint_seqs, fill_signed, signed};
    use crate::support::keys;
    let run = |f: &dyn Factory| {
        let (_, issuer, db) = signed(f, 100);
        let log = db.audit();
        fill_signed(log, 0, 3);
        log.checkpoint_signed(t0() + Duration::hours(1)).unwrap();
        f.edit(
            &db,
            crate::factory::Edit::CheckpointHeadHash {
                seq: 3,
                hash: "0".repeat(64),
            },
        );
        (
            checkpoint_seqs(log),
            log.checkpoints_before(10, 5).unwrap().len(),
            log.checkpoint_covering(1).unwrap().map(|c| c.seq),
            log.verify_chain_signed(&keys(&issuer)).unwrap().ok,
        )
    };
    assert_eq!(run(&Sqlite), (vec![3], 1, Some(3), false));
    let Some(f) =
        factory_or_skip("a_checkpoint_that_does_not_verify_sqlite_lists_postgres_leaves_out")
    else {
        return;
    };
    assert_eq!(run(&*f), (vec![], 0, None, false));
}

/// A young row, then an old-dated one at a checkpoint: SQLite's plan prunes through the old
/// row (it looks at the boundary's time), Postgres's prunes nothing (the young row is in the
/// range).
#[test]
fn a_back_dated_boundary_sqlite_plans_through_it_postgres_does_not() {
    use crate::cases::signed_log::{limits, signed};
    use attenuo_audit::{PlanBound, PruneGuard};
    let run = |f: &dyn Factory| {
        let (_, _, db) = signed(f, 100);
        let log = db.audit();
        let limits = limits();
        let mut young = record(0);
        young.at = limits.now - Duration::hours(1);
        log.append(young).unwrap();
        log.append(record(1)).unwrap();
        log.checkpoint_signed(limits.now).unwrap();
        let plan = log.prune_plan(PlanBound::Through(2), &limits).unwrap();
        (plan.through, plan.guards.limited_by)
    };
    assert_eq!(run(&Sqlite), (Some(2), None));
    let Some(f) =
        factory_or_skip("a_back_dated_boundary_sqlite_plans_through_it_postgres_does_not")
    else {
        return;
    };
    assert_eq!(run(&*f), (None, Some(PruneGuard::TooRecent.code())));
}

/// The memory store keeps no tenancy marker: it is never enabled, and the marker's write is
/// refused as a chain the store does not serve. SQLite and Postgres keep it
/// (`cases/tenancy.rs`).
#[test]
fn the_memory_store_keeps_no_tenancy_marker() {
    use attenuo_audit::{AuditTenancy as _, MemoryAudit, TenancyMarker, TenancyState};
    let log = MemoryAudit::new();
    let marker = TenancyMarker::new("conformance", crate::common::t0()).unwrap();
    assert!(matches!(
        log.enable_mark(&marker),
        Err(AuditError::ChainNotServed(_))
    ));
    assert_eq!(log.tenancy_state().unwrap(), TenancyState::NotEnabled);
}

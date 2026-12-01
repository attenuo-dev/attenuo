//! The bound of unsigned entries with pending records (ADR-0037 section 5): a refund or a
//! grant takes a place below the bound only when one is free, counting its own row once and
//! every row other transactions hold; a slack record passes the ordinary rows that wait; a
//! pending row that does not decode stops the chain until an owner removes it. The signer is
//! switched off to bring the log to its bound.

use std::sync::Barrier;
use std::time::Duration as StdDuration;

use attenuo_audit::{
    ordinary_tail_limit, AuditError, AuditLog, AuditSink, LeaseRegistry, PendingRecords,
    PostgresAudit, PostgresLeaseStore, RunLimits,
};
use attenuo_core::{Charge, LeaseId, LimitKind};
use time::Duration;

use crate::audit::{
    copy_row, fill_to, head_to, log, pending_sql, revocation, setup, sql, switched_issuer, Switch,
};
use crate::common::{record, t0};
use crate::{hold, wait_blocked, Schema};

const EVERY: u64 = 4;

/// One call charged to `lease`.
fn calls(lease: &str) -> Vec<Charge> {
    vec![Charge {
        hop: 0,
        cap: 0,
        lease: LeaseId::new(lease),
        kind: LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max: 50,
        usage: false,
    }]
}

/// `n` handles on a log signed every [`EVERY`] whose signer is then switched off, with
/// `free` places left below the bound; decisions `d0`.. charged, each to its own lease.
struct AtBound {
    schema: Schema,
    switch: std::sync::Arc<Switch>,
    handles: Vec<PostgresAudit>,
    leases: PostgresLeaseStore,
}

fn at_bound(test: &str, n: usize, decisions: usize, free: u64) -> Option<AtBound> {
    let schema = setup(test)?;
    let (switch, issuer) = switched_issuer();
    let handles: Vec<PostgresAudit> = (0..n)
        .map(|_| log(&schema).with_checkpointing(issuer.detached_signer(), EVERY))
        .collect();
    let leases = schema.open(|_| {});
    for d in 0..decisions {
        let lease = format!("l{d}");
        leases
            .register(&LeaseId::new(&lease), None, t0() + Duration::hours(1))
            .unwrap();
        leases
            .charge(&format!("d{d}"), &calls(&lease), t0())
            .unwrap();
    }
    let a = &handles[0];
    for i in 0..4 {
        a.append(record(i)).unwrap();
    }
    a.settle_checkpoints().unwrap();
    assert_eq!(a.last_checkpoint().unwrap().unwrap().seq, 4);
    switch.set_down(true);
    // The newest entry the bound allows is 4 + limit - 1.
    fill_to(a, 4 + ordinary_tail_limit(EVERY) - 1 - free);
    Some(AtBound {
        schema,
        switch,
        handles,
        leases,
    })
}

fn refund(log: &PostgresAudit, d: usize) -> Result<String, AuditError> {
    log.refund_recorded(&format!("d{d}"), t0(), &|_| revocation(300 + d))
        .map(|r| r.record_id)
}

fn at_the_bound(r: &Result<String, AuditError>) -> bool {
    matches!(r, Err(AuditError::Signer(e)) if e.to_string().contains("bound of unsigned entries"))
}

/// With one place left, a refund takes it (its own row counted once) and the next is refused;
/// the record reaches the chain at that last place.
#[test]
fn a_refund_takes_the_last_place_below_the_bound() {
    let Some(b) = at_bound("a_refund_takes_the_last_place_below_the_bound", 1, 2, 1) else {
        return;
    };
    let a = &b.handles[0];
    let id = refund(a, 0).unwrap();
    let second = refund(a, 1);
    assert!(at_the_bound(&second), "{second:?}");
    let e = a.wait_recorded(&id, StdDuration::ZERO).unwrap().unwrap();
    assert_eq!(e.seq, 4 + ordinary_tail_limit(EVERY) - 1);
    b.switch.set_down(false);
}

/// A checkpoint every entry, the signer up and the log signed: a refund goes through.
#[test]
fn a_refund_goes_through_with_a_checkpoint_every_entry() {
    let Some(schema) = setup("a_refund_goes_through_with_a_checkpoint_every_entry") else {
        return;
    };
    let (_switch, issuer) = switched_issuer();
    let a = log(&schema).with_checkpointing(issuer.detached_signer(), 1);
    let leases = schema.open(|_| {});
    leases
        .register(&LeaseId::new("l0"), None, t0() + Duration::hours(1))
        .unwrap();
    leases.charge("d0", &calls("l0"), t0()).unwrap();
    for i in 0..4 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    let id = refund(&a, 0).unwrap();
    assert_eq!(
        a.wait_recorded(&id, StdDuration::ZERO)
            .unwrap()
            .unwrap()
            .seq,
        5
    );
}

/// Twelve refunds at once on twelve handles, each on its own lease (so that only the bound's
/// own locks order them), with one place left: exactly one is applied.
#[test]
fn one_of_twelve_refunds_takes_the_last_place() {
    for _ in 0..3 {
        let Some(b) = at_bound("one_of_twelve_refunds_takes_the_last_place", 12, 12, 1) else {
            return;
        };
        let barrier = Barrier::new(12);
        let results: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = b
                .handles
                .iter()
                .enumerate()
                .map(|(d, h)| {
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        refund(h, d)
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            1,
            "{results:?}"
        );
        assert!(
            results.iter().all(|r| r.is_ok() || at_the_bound(r)),
            "{results:?}"
        );
    }
}

/// A refund whose bound check runs while another transaction holds the bound's lock with its
/// own pending row (the place taken, not yet committed) waits for it, then counts that row and
/// is refused.
#[test]
fn a_refund_waits_for_a_place_another_holds() {
    let Some(b) = at_bound("a_refund_waits_for_a_place_another_holds", 1, 1, 1) else {
        return;
    };
    let a = &b.handles[0];
    let key = PostgresLeaseStore::lock_key(&b.schema.config.schema, "audit_pending_bound", &[]);
    let (gate, w) = (b.schema.open(|_| {}), b.schema.open(|_| {}));
    let holder = format!(
        "SELECT pg_advisory_xact_lock({key}); {}",
        pending_sql(&revocation(500), true)
    );
    let out = std::thread::scope(|scope| {
        let held = hold(scope, &gate, holder, true);
        let r = scope.spawn(|| refund(a, 0));
        assert!(
            wait_blocked(&w, held.pid, 1, || r.is_finished()),
            "the refund did not wait for the bound's lock"
        );
        held.finish();
        r.join().unwrap()
    });
    assert!(at_the_bound(&out), "{out:?}");
}

/// A refund whose bound check runs while an append is in flight (the head held, a row
/// written, not committed) waits for it, then counts its row and is refused.
#[test]
fn a_refund_waits_for_an_append_in_flight() {
    let Some(b) = at_bound("a_refund_waits_for_an_append_in_flight", 1, 1, 1) else {
        return;
    };
    let a = &b.handles[0];
    let head = a.checkpoint().unwrap().0;
    let (gate, w) = (b.schema.open(|_| {}), b.schema.open(|_| {}));
    let in_flight = format!(
        "SELECT 1 FROM audit_head WHERE id = 1 FOR UPDATE; {}; {}",
        copy_row(1, head + 1),
        head_to(head + 1)
    );
    let out = std::thread::scope(|scope| {
        let held = hold(scope, &gate, in_flight, true);
        let r = scope.spawn(|| refund(a, 0));
        assert!(
            wait_blocked(&w, held.pid, 1, || r.is_finished()),
            "the refund did not wait for the append in flight"
        );
        held.finish();
        r.join().unwrap()
    });
    assert!(at_the_bound(&out), "{out:?}");
}

/// At the bound, a slack revocation record is chained past 256 ordinary pending records that
/// wait (revocations that revoked nothing).
#[test]
fn a_slack_record_passes_256_waiting_rows() {
    let Some(b) = at_bound("a_slack_record_passes_256_waiting_rows", 1, 0, 0) else {
        return;
    };
    let a = &b.handles[0];
    let exp = t0() + Duration::hours(1);
    b.leases.register(&LeaseId::new("gone"), None, exp).unwrap();
    b.leases.register(&LeaseId::new("live"), None, exp).unwrap();
    let first = a
        .revoke_recorded(&LeaseId::new("gone"), "t", t0(), &|_| revocation(1))
        .unwrap();
    assert!(a
        .wait_recorded(&first.record_id, StdDuration::ZERO)
        .unwrap()
        .is_some());
    for k in 0..256 {
        a.revoke_recorded(&LeaseId::new("gone"), "again", t0(), &|n| {
            assert_eq!(n, 0);
            revocation(1000 + k)
        })
        .unwrap();
    }
    let head = a.checkpoint().unwrap().0;
    let slack = a
        .revoke_recorded(&LeaseId::new("live"), "t", t0(), &|n| {
            assert_eq!(n, 1);
            revocation(2000)
        })
        .unwrap();
    let e = a
        .wait_recorded(&slack.record_id, StdDuration::ZERO)
        .unwrap()
        .expect("the slack record is chained");
    assert_eq!(e.seq, head + 1);
    assert_eq!(a.pending_records().unwrap(), 256);
}

/// The slack flag of a pending row counts only for a record that may take the slack: at the
/// bound, an ordinary record flagged slack waits, and a revocation behind it is chained.
#[test]
fn the_slack_flag_counts_only_for_a_slack_record() {
    let Some(b) = at_bound("the_slack_flag_counts_only_for_a_slack_record", 1, 0, 0) else {
        return;
    };
    let a = &b.handles[0];
    let (ordinary, slack) = (record(60), revocation(61));
    sql(&b.schema, &pending_sql(&ordinary, true)).unwrap();
    sql(&b.schema, &pending_sql(&slack, true)).unwrap();
    assert!(a
        .wait_recorded(&slack.id.to_string(), StdDuration::ZERO)
        .unwrap()
        .is_some());
    assert!(a
        .entry_by_record_id(&ordinary.id.to_string())
        .unwrap()
        .is_none());
    assert_eq!(a.pending_records().unwrap(), 1);
}

/// A pending row that does not decode (here written by the superuser; the runtime role's
/// grant allows the same) stops every append, fail closed: it is never skipped. The repair is
/// the owner's: delete the row with the triggers off.
#[test]
fn an_undecodable_pending_row_stops_appends_until_removed() {
    let Some(schema) = setup("an_undecodable_pending_row_stops_appends_until_removed") else {
        return;
    };
    let a = log(&schema);
    a.append(record(0)).unwrap();
    sql(
        &schema,
        "INSERT INTO audit_pending (record_id, record_json, slack, created_at) \
         VALUES ('abc', '{\"id\":\"abc\"}', false, 'now')",
    )
    .unwrap();
    for i in 1..3 {
        let err = a.append(record(i)).unwrap_err();
        assert!(
            matches!(&err, AuditError::Corrupt { detail, .. } if detail.contains("does not decode")),
            "{err:?}"
        );
    }
    assert_eq!(a.len().unwrap(), 1);
    sql(
        &schema,
        "SET LOCAL session_replication_role = replica; \
         DELETE FROM audit_pending WHERE record_id = 'abc'",
    )
    .unwrap();
    assert_eq!(a.append(record(3)).unwrap().seq, 2);
    assert_eq!(a.pending_records().unwrap(), 0);
}

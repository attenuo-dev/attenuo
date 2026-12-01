//! The Postgres audit log (plan PR 6, ADR-0037 sections 5, 6, 8 and 10), beside the
//! conformance cases every backend runs: what the triggers refuse, what the runtime role may
//! not do, that the Rust and SQL entry hashes agree, how a commit whose answer is lost is
//! settled, and the races of the chain, each made deterministic with a transaction held open
//! (`hold`), a wait on `pg_locks` (`wait_blocked`) or a test hook, never a sleep.

use std::collections::BTreeSet;
use std::sync::{Arc, Barrier};
use std::time::Duration as StdDuration;

use attenuo_audit::postgres::{CommitFault, ROLES_SQL};
use attenuo_audit::{
    entry_hash_from_json, AuditError, AuditLog, AuditRetention, AuditSink, LeaseRegistry,
    PendingRecords, PostgresAudit, PruneLimits, PRUNE_TOOL,
};
use attenuo_core::{Decision, DecisionRecord, LeaseId, RecordKind, ToolCall};
use attenuo_token::{Issuer, IssuerConfig};
use proptest::prelude::*;
use serde_json::Value;
use time::{Duration, OffsetDateTime};

use crate::common::record;
use crate::{base, hold, sqlstate, wait_blocked, Schema};

fn setup(test: &str) -> Option<Schema> {
    base(test).map(Schema::new)
}

/// A handle on the log of `schema`, its drain timer an hour apart (so that only the appends
/// of a test drain pending rows, unless the test wakes it).
fn log(schema: &Schema) -> PostgresAudit {
    PostgresAudit::open(&schema.config)
        .expect("open the audit log")
        .with_drain_interval(StdDuration::from_secs(3600))
}

fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    })
}

fn signed(schema: &Schema, issuer: &Issuer, every: u64) -> PostgresAudit {
    log(schema).with_checkpointing(issuer.detached_signer(), every)
}

/// Run `sql` in one transaction on the admin handle (a superuser in the tests).
fn sql(schema: &Schema, sql: &str) -> Result<(), AuditError> {
    schema.admin.with_write_tx(|_, tx| tx.batch(sql))
}

fn refused_with(r: Result<(), AuditError>, code: &str, text: &str) {
    let err = r.expect_err("refused");
    assert_eq!(sqlstate(&err).as_deref(), Some(code), "{err}");
    assert!(err.to_string().contains(text), "{err}");
}

fn now() -> OffsetDateTime {
    crate::common::t0() + Duration::days(200)
}

fn limits() -> PruneLimits {
    PruneLimits {
        min_age: Duration::days(90),
        sink: None,
        now: now(),
    }
}

/// The prune record, as the server writes it.
fn prune_record(arguments: &Value) -> DecisionRecord {
    let mut r = record(0);
    let call = ToolCall::new("attenuo", PRUNE_TOOL, arguments.clone());
    r.kind = RecordKind::Admin;
    r.server = "attenuo".into();
    r.tool = call.tool.clone();
    r.arguments_digest = call.arguments_digest();
    r.decision = Decision::Allow;
    r.chain_id = None;
    r.reason = "admin_action".into();
    r.originating_subject = "urn:attenuo:admin".into();
    r.at = now();
    r
}

/// A copy of the row at `from`, linked and hashed as the row at `to` after it: what a writer
/// with an INSERT grant and knowledge of the construction could add.
fn copy_row(from: u64, to: u64) -> String {
    format!(
        "INSERT INTO audit (seq, prev_hash, entry_hash, record_id, at, decision, reason, \
         originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
         arguments_digest, session_id, policy_ids, record_json, kind, chain_id, epoch) \
         SELECT {to}, p.entry_hash, audit_entry_hash({to}, p.entry_hash, a.record_json), \
         a.record_id, a.at, a.decision, a.reason, a.originating_subject, a.agents, \
         a.chain_depth, a.chain_digest, a.leases, a.server, a.tool, a.arguments_digest, \
         a.session_id, a.policy_ids, a.record_json, a.kind, a.chain_id, a.epoch \
         FROM audit a, audit p WHERE a.seq = {from} AND p.seq = {} ",
        to - 1
    )
}

/// The triggers refuse every row that breaks the chain and every head that does not name the
/// newest row, even from a superuser; a row and a head that hold together commit.
#[test]
fn the_triggers_keep_the_chain_and_the_head() {
    let Some(schema) = setup("the_triggers_keep_the_chain_and_the_head") else {
        return;
    };
    let log = log(&schema);
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    // A row that does not link to the row before it.
    refused_with(
        sql(
            &schema,
            &format!(
                "{}; UPDATE audit_head SET seq = 4 WHERE id = 1",
                copy_row(1, 4).replace("p.entry_hash", "repeat('a', 64)")
            ),
        ),
        "P0001",
        "does not link",
    );
    // A row out of order: seq 5 with no row at 4.
    refused_with(
        sql(&schema, &copy_row(1, 5).replace("p.seq = 4", "p.seq = 3")),
        "P0001",
        "does not link",
    );
    // A row whose entry hash is not the hash of its fields.
    refused_with(
        sql(
            &schema,
            &copy_row(1, 4).replace(
                "audit_entry_hash(4, p.entry_hash, a.record_json)",
                "repeat('b', 64)",
            ),
        ),
        "P0001",
        "does not hash",
    );
    // A row that names another record id than its record's.
    refused_with(
        sql(&schema, &copy_row(1, 4).replace("a.record_id,", "'other',")),
        "P0001",
        "another record id",
    );
    // An epoch older than the head's.
    refused_with(
        sql(&schema, &copy_row(1, 4).replace("a.epoch FROM", "0 FROM")),
        "P0001",
        "older than the head",
    );
    // A row with the head not moved over it: refused at the commit.
    refused_with(
        sql(&schema, &copy_row(1, 4)),
        "P0001",
        "the newest row is seq 4",
    );
    // A head past the newest row, a head with another hash (a foreign head), a head moved
    // back: refused.
    refused_with(
        sql(&schema, "UPDATE audit_head SET seq = seq + 1 WHERE id = 1"),
        "P0001",
        "names seq 4",
    );
    refused_with(
        sql(
            &schema,
            "UPDATE audit_head SET entry_hash = repeat('c', 64) WHERE id = 1",
        ),
        "P0001",
        "names seq 3",
    );
    refused_with(
        sql(&schema, "UPDATE audit_head SET seq = seq - 1 WHERE id = 1"),
        "P0001",
        "only moves forward",
    );
    // Rows are never updated, deleted outside a prune, or truncated; neither are checkpoints,
    // the head or pending rows.
    for (stmt, text) in [
        ("UPDATE audit SET reason = 'x' WHERE seq = 2", "append-only"),
        (
            "DELETE FROM audit WHERE seq = 3",
            "not covered by a prune anchor",
        ),
        ("TRUNCATE audit", "append-only"),
        ("TRUNCATE checkpoints", "append-only"),
        ("DELETE FROM audit_head", "append-only"),
        ("TRUNCATE audit_pending", "append-only"),
        (
            "UPDATE audit_meta SET value = 'x' WHERE key = 'entry_hash'",
            "never changes",
        ),
        ("DELETE FROM audit_meta", "never deleted"),
    ] {
        refused_with(sql(&schema, stmt), "P0001", text);
    }
    // A row that links, hashes and moves the head over it commits.
    sql(
        &schema,
        &format!(
            "{}; UPDATE audit_head SET seq = 4, entry_hash = (SELECT entry_hash FROM audit \
             WHERE seq = 4) WHERE id = 1",
            copy_row(1, 4)
        ),
    )
    .unwrap();
    assert!(log.verify_chain().unwrap().ok);
    assert_eq!(log.append(record(9)).unwrap().seq, 5);
}

/// A pending row can be deleted only once its record is in the chain: the drain of an append
/// deletes it in the transaction that chains it.
#[test]
fn a_pending_row_goes_only_with_its_record_in_the_chain() {
    let Some(schema) = setup("a_pending_row_goes_only_with_its_record_in_the_chain") else {
        return;
    };
    let log = log(&schema);
    let r = record(1);
    let json = attenuo_audit::canonical_record_json(&r);
    sql(
        &schema,
        &format!(
            "INSERT INTO audit_pending (record_id, record_json, slack, created_at) \
             VALUES ('{}', '{}', false, 'now')",
            r.id,
            json.replace('\'', "''")
        ),
    )
    .unwrap();
    // Its record id must be its record's.
    refused_with(
        sql(
            &schema,
            &format!(
                "INSERT INTO audit_pending (record_id, record_json, slack, created_at) \
                 VALUES ('other', '{}', false, 'now')",
                json.replace('\'', "''")
            ),
        ),
        "P0001",
        "another record id",
    );
    refused_with(
        sql(&schema, "DELETE FROM audit_pending"),
        "P0001",
        "not in the audit log yet",
    );
    refused_with(
        sql(&schema, "UPDATE audit_pending SET slack = true"),
        "P0001",
        "append-only",
    );
    assert_eq!(log.pending_records().unwrap(), 1);
    // The next append chains it first and deletes it.
    let e = log.append(record(2)).unwrap();
    assert_eq!(e.seq, 2);
    assert_eq!(
        log.entry_by_record_id(&r.id.to_string())
            .unwrap()
            .unwrap()
            .seq,
        1
    );
    assert_eq!(log.pending_records().unwrap(), 0);
    assert!(log.verify_chain().unwrap().ok);
}

/// The runtime role inserts and reads the audit tables and can change or delete none of their
/// rows; the prune role deletes only what an anchor covers. Needs the roles of `roles.sql`:
/// made here on a throwaway cluster, used as they are when they exist, skipped otherwise.
#[test]
fn the_runtime_role_cannot_change_or_delete_audit_rows() {
    let Some(config) = base("the_runtime_role_cannot_change_or_delete_audit_rows") else {
        return;
    };
    {
        let probe = Schema::new(config.clone());
        let roles = probe.admin.with_write_tx(|_, tx| {
            tx.batch(
                "DO $$ BEGIN IF (SELECT count(*) FROM pg_roles WHERE rolname IN \
                 ('attenuo_runtime', 'attenuo_prune')) < 2 THEN RAISE EXCEPTION 'no roles'; \
                 END IF; END $$",
            )
        });
        if roles.is_err() {
            if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() == Ok("1") {
                probe.admin.execute_batch(ROLES_SQL).unwrap();
            } else {
                eprintln!(
                    "the_runtime_role_cannot_change_or_delete_audit_rows: skipped, the roles of \
                     roles.sql do not exist; set ATTENUO_TEST_POSTGRES_THROWAWAY=1 on a cluster \
                     made for the tests"
                );
                return;
            }
        }
    }
    // Migrated with the roles there, so the grants are made.
    let schema = Schema::new(config);
    let issuer = issuer();
    let log = signed(&schema, &issuer, 2);
    for i in 0..5 {
        log.append(record(i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    let as_role = |role: &str, stmt: &str| sql(&schema, &format!("SET LOCAL ROLE {role}; {stmt}"));
    // What it may do.
    as_role("attenuo_runtime", "SELECT count(*) FROM audit").unwrap();
    for stmt in [
        "UPDATE audit SET reason = 'x' WHERE seq = 1",
        "DELETE FROM audit WHERE seq = 1",
        "TRUNCATE audit",
        "UPDATE checkpoints SET kid = 'x'",
        "DELETE FROM checkpoints",
        "DELETE FROM audit_head",
        "INSERT INTO audit_head (id, seq, entry_hash, epoch) VALUES (2, 0, '', 0)",
        "UPDATE audit_anchors SET kid = 'x'",
        "DELETE FROM audit_anchors",
        "UPDATE audit_pending SET slack = true",
        "DELETE FROM audit_meta",
    ] {
        refused_with(as_role("attenuo_runtime", stmt), "42501", "");
    }
    // The prune role: only rows an anchor covers.
    refused_with(
        as_role("attenuo_prune", "DELETE FROM audit WHERE seq = 1"),
        "P0001",
        "not covered by a prune anchor",
    );
    refused_with(
        as_role(
            "attenuo_prune",
            "UPDATE audit SET reason = 'x' WHERE seq = 1",
        ),
        "42501",
        "",
    );
    log.prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    as_role("attenuo_prune", "DELETE FROM audit WHERE seq <= 2").unwrap();
    refused_with(
        as_role("attenuo_prune", "DELETE FROM audit WHERE seq = 3"),
        "P0001",
        "not covered by a prune anchor",
    );
    refused_with(
        as_role("attenuo_prune", "DELETE FROM checkpoints WHERE seq = 2"),
        "P0001",
        "not below a prune anchor",
    );
    refused_with(
        as_role("attenuo_runtime", "DELETE FROM audit WHERE seq <= 2"),
        "42501",
        "",
    );
}

/// The entry hash the chain trigger computes is the one the Rust code computes, for any
/// record text, seq and link.
#[test]
fn rust_and_sql_hash_entries_alike() {
    let Some(schema) = setup("rust_and_sql_hash_entries_alike") else {
        return;
    };
    let log = log(&schema);
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(256);
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    });
    let strategy = (
        1u64..=i64::MAX as u64,
        "[0-9a-f]{64}",
        "\\PC{0,40}",
        "[a-z_]{1,12}",
        any::<i64>(),
    );
    runner
        .run(&strategy, |(seq, prev, text, tool, n)| {
            let mut r = record(1);
            r.reason = text;
            r.tool = tool;
            r.chain_depth = usize::try_from(n.unsigned_abs() % 1000).unwrap();
            let json = attenuo_audit::canonical_record_json(&r);
            let rust = entry_hash_from_json(seq, &prev, &json);
            let sql = log.sql_entry_hash(seq, &prev, &json).unwrap();
            prop_assert_eq!(rust, sql);
            Ok(())
        })
        .unwrap();
}

/// A commit whose answer is lost is settled as ADR-0037 section 10 says, from a lookup of its
/// first record id on another connection.
#[test]
fn an_unconfirmable_commit_is_outcome_unknown() {
    let Some(schema) = setup("an_unconfirmable_commit_is_outcome_unknown") else {
        return;
    };
    let log = log(&schema);
    log.append(record(0)).unwrap();
    // The server refuses the commit (it rolled back): absent, a failure the caller may undo.
    log.fail_next_commit(CommitFault::ServerRefused, true);
    let err = log.append(record(1)).unwrap_err();
    assert!(
        matches!(&err, AuditError::Storage(m) if m.contains("not in the log")),
        "{err:?}"
    );
    assert_eq!(log.len().unwrap(), 1);
    // The connection is lost before the commit: the server rolled back, but the client
    // cannot know; no row is found, and that proves nothing.
    log.fail_next_commit(CommitFault::LostBeforeCommit, true);
    let err = log.append(record(2)).unwrap_err();
    assert!(
        matches!(err, AuditError::OutcomeUnknown { found: false }),
        "{err:?}"
    );
    assert_eq!(log.len().unwrap(), 1);
    // The commit went through and its answer was lost: the lookup finds the row.
    log.fail_next_commit(CommitFault::ErrorAfterCommit, true);
    let r = record(3);
    let id = r.id.to_string();
    let err = log.append(r).unwrap_err();
    assert!(
        matches!(err, AuditError::OutcomeUnknown { found: true }),
        "{err:?}"
    );
    assert_eq!(log.entry_by_record_id(&id).unwrap().unwrap().seq, 2);
    // The same, with the lookup failing too: unknown.
    log.fail_next_commit(CommitFault::ErrorAfterCommit, false);
    let err = log.append(record(4)).unwrap_err();
    assert!(
        matches!(err, AuditError::OutcomeUnknown { found: false }),
        "{err:?}"
    );
    assert_eq!(log.len().unwrap(), 3);
    assert!(log.verify_chain().unwrap().ok);
    assert_eq!(log.append(record(5)).unwrap().seq, 4);
}

/// Two appenders on two handles queue on the head row's lock: one waits for the other, and
/// the chain has no gap and no seq twice.
#[test]
fn two_appenders_queue_on_the_head() {
    let Some(schema) = setup("two_appenders_queue_on_the_head") else {
        return;
    };
    let (a, b, gate, w) = (
        log(&schema),
        log(&schema),
        schema.open(|_| {}),
        schema.open(|_| {}),
    );
    a.append(record(0)).unwrap();
    std::thread::scope(|scope| {
        let held = hold(
            scope,
            &gate,
            "SELECT 1 FROM audit_head WHERE id = 1 FOR UPDATE".into(),
            false,
        );
        let first = scope.spawn(|| a.append(record(1)));
        assert!(
            wait_blocked(&w, held.pid, 1, || first.is_finished()),
            "an append did not wait for the head's lock"
        );
        let second = scope.spawn(|| b.append(record(2)));
        assert!(
            wait_blocked(&w, held.pid, 2, || second.is_finished()),
            "the second append did not queue on the head"
        );
        held.finish();
        let seqs: BTreeSet<u64> = [first.join().unwrap(), second.join().unwrap()]
            .into_iter()
            .map(|e| e.unwrap().seq)
            .collect();
        assert_eq!(seqs, BTreeSet::from([2, 3]));
    });
    assert!(a.verify_chain().unwrap().ok);
    assert_eq!(b.len().unwrap(), 3);
}

/// Many appenders on four handles at once: the chain is gap-free and verifies.
#[test]
fn the_chain_is_gap_free_under_concurrent_appends() {
    let Some(schema) = setup("the_chain_is_gap_free_under_concurrent_appends") else {
        return;
    };
    let handles: Vec<PostgresAudit> = (0..4).map(|_| log(&schema)).collect();
    let barrier = Arc::new(Barrier::new(handles.len()));
    let seqs: Vec<u64> = std::thread::scope(|scope| {
        let threads: Vec<_> = handles
            .iter()
            .enumerate()
            .map(|(t, h)| {
                let barrier = barrier.clone();
                scope.spawn(move || {
                    barrier.wait();
                    (0..25)
                        .map(|i| h.append(record(t * 100 + i)).unwrap().seq)
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        threads
            .into_iter()
            .flat_map(|t| t.join().unwrap())
            .collect()
    });
    let set: BTreeSet<u64> = seqs.iter().copied().collect();
    assert_eq!(set.len(), 100);
    assert_eq!(set, (1..=100).collect());
    assert!(handles[0].verify_chain().unwrap().ok);
}

/// An append of another handle that moves the head while a prune signs makes the prune's
/// transaction refuse: nothing is written, and the prune made again goes through.
#[test]
fn an_append_racing_a_prune_makes_it_start_again() {
    let Some(schema) = setup("an_append_racing_a_prune_makes_it_start_again") else {
        return;
    };
    let issuer = issuer();
    let a = Arc::new(signed(&schema, &issuer, 2));
    let b = Arc::new(signed(&schema, &issuer, 2));
    for i in 0..4 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    let appender = b.clone();
    a.on_next_prune_signed(move || {
        appender.append(record(10)).unwrap();
    });
    let err = a
        .prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap_err();
    assert!(
        matches!(&err, AuditError::Storage(m) if m.contains("changed between the prune's signatures")),
        "{err:?}"
    );
    assert_eq!(a.newest_anchor().unwrap(), None);
    assert_eq!(a.len().unwrap(), 5);
    let done = a
        .prune_through_expecting(2, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    assert_eq!(done.anchor.anchor.prune_seq, 6);
    while !a.prune_step(100).unwrap().done {}
    // An append of the same handle waits for the prune: started while the prune signs, it
    // comes after the prune record. The hook returns once the append is blocked on the
    // handle's prune gate (or, without the gate, once it is done, and the prune is refused).
    let r = record(20);
    let id = r.id.to_string();
    let started = Arc::new(std::sync::Mutex::new(None));
    let (same, slot) = (a.clone(), started.clone());
    let waits = a.gate_waits();
    a.on_next_prune_signed(move || {
        let watch = same.clone();
        let thread = std::thread::spawn(move || same.append(r).unwrap());
        crate::common::wait_for(
            "the append at the prune gate",
            StdDuration::from_secs(10),
            || watch.gate_waits() > waits || thread.is_finished(),
        );
        *slot.lock().unwrap() = Some(thread);
    });
    a.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    let thread = started.lock().unwrap().take().expect("the hook ran");
    let after = thread.join().unwrap();
    assert_eq!(a.entry_by_record_id(&id).unwrap().unwrap().seq, after.seq);
    assert_eq!(
        a.newest_anchor().unwrap().unwrap().anchor.prune_seq + 1,
        after.seq
    );
    assert!(a.prune_step(100).unwrap().deleted > 0);
}

/// An append while a revocation's transaction is open with its pending row: the append does
/// not wait for it and does not see the row; the record reaches the chain after the
/// revocation commits, by the drain.
#[test]
fn an_append_racing_a_revocation_with_a_pending_record() {
    let Some(schema) = setup("an_append_racing_a_revocation_with_a_pending_record") else {
        return;
    };
    let (a, b) = (log(&schema), Arc::new(log(&schema)));
    let leases = schema.open(|_| {});
    let lease = LeaseId::new("root");
    leases
        .register(&lease, None, crate::common::t0() + Duration::hours(1))
        .unwrap();
    a.append(record(0)).unwrap();
    let appender = b.clone();
    let seen = Arc::new(std::sync::Mutex::new(None));
    let seen_in = seen.clone();
    a.on_next_pending_insert(move || {
        let e = appender.append(record(1)).unwrap();
        *seen_in.lock().unwrap() = Some((e.seq, appender.pending_records().unwrap()));
    });
    let revoked = a
        .revoke_recorded(&lease, "test", crate::common::t0(), &|_| record(2))
        .unwrap();
    // The append inside committed first, with no pending row to see.
    assert_eq!(*seen.lock().unwrap(), Some((2, 0)));
    let e = a
        .wait_recorded(&revoked.record_id, StdDuration::from_secs(10))
        .unwrap()
        .expect("drained");
    assert_eq!(e.seq, 3);
    assert!(!leases.is_active(&lease, crate::common::t0()).unwrap());
    assert_eq!(a.pending_records().unwrap(), 0);
}

/// Pending rows committed while an append waits for the head are drained by that append, in
/// the order they were written, before its own record.
#[test]
fn an_append_drains_what_committed_while_it_waited() {
    let Some(schema) = setup("an_append_drains_what_committed_while_it_waited") else {
        return;
    };
    let (a, gate, w) = (log(&schema), schema.open(|_| {}), schema.open(|_| {}));
    a.append(record(0)).unwrap();
    // Three pending rows written while the head is held: they reach the chain together, in
    // the order they were written, before the append that waited.
    let pending: Vec<DecisionRecord> = [1, 3, 4].into_iter().map(record).collect();
    std::thread::scope(|scope| {
        let held = hold(
            scope,
            &gate,
            "SELECT 1 FROM audit_head WHERE id = 1 FOR UPDATE".into(),
            false,
        );
        let append = scope.spawn(|| a.append(record(2)));
        assert!(wait_blocked(&w, held.pid, 1, || append.is_finished()));
        for r in &pending {
            let json = attenuo_audit::canonical_record_json(r);
            sql(
                &schema,
                &format!(
                    "INSERT INTO audit_pending (record_id, record_json, slack, created_at) \
                     VALUES ('{}', '{}', false, 'now')",
                    r.id,
                    json.replace('\'', "''")
                ),
            )
            .unwrap();
        }
        held.finish();
        assert_eq!(append.join().unwrap().unwrap().seq, 5);
    });
    let seqs: Vec<u64> = pending
        .iter()
        .map(|r| {
            a.entry_by_record_id(&r.id.to_string())
                .unwrap()
                .unwrap()
                .seq
        })
        .collect();
    assert_eq!(seqs, vec![2, 3, 4]);
    assert_eq!(a.pending_records().unwrap(), 0);
}

/// A row this handle committed, rewritten behind its back so that it still holds together
/// (as the owner could): the next append of the handle finds the head it committed changed,
/// writes nothing, and the signer stops.
#[test]
fn a_rewritten_head_latches_the_signer() {
    let Some(schema) = setup("a_rewritten_head_latches_the_signer") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 100);
    a.append(record(0)).unwrap();
    a.append(record(1)).unwrap();
    // Row 2 rewritten with another record text, its hash and the head's made to match.
    sql(
        &schema,
        "SET LOCAL session_replication_role = replica; \
         UPDATE audit SET reason = 'rewritten-' || reason, record_json = replace(record_json, \
         '\"reason\":\"', '\"reason\":\"rewritten-') WHERE seq = 2; \
         UPDATE audit SET entry_hash = audit_entry_hash(seq, prev_hash, record_json) \
         WHERE seq = 2; \
         UPDATE audit_head SET entry_hash = (SELECT entry_hash FROM audit WHERE seq = 2) \
         WHERE id = 1",
    )
    .unwrap();
    let err = a.append(record(2)).unwrap_err();
    assert!(
        matches!(err, AuditError::SignerLatched { seq: 2 }),
        "{err:?}"
    );
    assert_eq!(a.len().unwrap(), 2);
    assert_eq!(a.signer_state(), (true, Some(2)));
}

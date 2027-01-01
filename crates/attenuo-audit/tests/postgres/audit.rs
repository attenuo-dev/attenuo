//! The Postgres audit log (plan PR 6, ADR-0037 sections 5, 6, 8 and 10), beside the
//! conformance cases every backend runs: what the triggers refuse, what the runtime role may
//! not do, that the Rust and SQL entry hashes agree, how a commit whose answer is lost is
//! settled, and the races of the chain, each made deterministic with a transaction held open
//! (`hold`), a wait on `pg_locks` (`wait_blocked`) or a test hook, never a sleep.

use std::collections::BTreeSet;
use std::sync::{Arc, Barrier};
use std::time::Duration as StdDuration;

use attenuo_audit::postgres::{CommitFault, ROLES_SQL};
use attenuo_audit::AuditExportCursors;
use attenuo_audit::{
    entry_hash_from_json, AuditError, AuditLog, AuditRetention, AuditSink, LeaseRegistry,
    PendingRecords, PostgresAudit, PruneLimits, SignerStats, PRUNE_TOOL,
};
use attenuo_core::{Decision, DecisionRecord, LeaseId, RecordKind, ToolCall};
use attenuo_token::{Issuer, IssuerConfig};
use proptest::prelude::*;
use serde_json::Value;
use time::{Duration, OffsetDateTime};

use crate::common::record;
use crate::{base, hold, sqlstate, wait_blocked, Schema};

pub(crate) fn setup(test: &str) -> Option<Schema> {
    base(test).map(Schema::new)
}

/// A handle on the log of `schema`, its drain timer an hour apart (so that only the appends
/// of a test drain pending rows, unless the test wakes it).
pub(crate) fn log(schema: &Schema) -> PostgresAudit {
    PostgresAudit::open(&schema.config, &schema.fence)
        .expect("open the audit log")
        .with_drain_interval(StdDuration::from_secs(3600))
}

pub(crate) fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    })
}

pub(crate) fn signed(schema: &Schema, issuer: &Issuer, every: u64) -> PostgresAudit {
    log(schema).with_checkpointing(issuer.detached_signer(), every)
}

/// Run `sql` in one transaction on the admin handle (a superuser in the tests).
pub(crate) fn sql(schema: &Schema, sql: &str) -> Result<(), AuditError> {
    schema.admin.with_write_tx(|_, tx| tx.batch(sql))
}

#[track_caller]
pub(crate) fn refused_with(r: Result<(), AuditError>, code: &str, text: &str) {
    let err = r.expect_err("refused");
    assert_eq!(sqlstate(&err).as_deref(), Some(code), "{err}");
    assert!(err.to_string().contains(text), "{err}");
}

pub(crate) fn now() -> OffsetDateTime {
    crate::common::t0() + Duration::days(200)
}

pub(crate) fn limits() -> PruneLimits {
    PruneLimits {
        min_age: Duration::days(90),
        sink: None,
        now: now(),
    }
}

/// The prune record, as the server writes it, dated a day after the tests' first record: a
/// time in the past, so that rows the runtime role copies from it are not refused as dated
/// ahead of the clock (the tests' `now` is later than the real clock).
pub(crate) fn prune_record(arguments: &Value) -> DecisionRecord {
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
    r.at = crate::common::t0() + Duration::days(1);
    r
}

/// A copy of the row at `from`, linked and hashed as the row at `to` after it: what a writer
/// with an INSERT grant and knowledge of the construction could add. A record id is in a chain
/// once, so the copy's record (and its `record_id`) ends in `to` in place of the last twelve
/// digits of the id it copies.
pub(crate) fn copy_row(from: u64, to: u64) -> String {
    format!(
        "INSERT INTO audit (seq, prev_hash, entry_hash, record_id, at, decision, reason, \
         originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
         arguments_digest, session_id, policy_ids, record_json, kind, chain_id, epoch) \
         SELECT {to}, p.entry_hash, audit_entry_hash({to}, p.entry_hash, a.record_json), \
         a.record_id, a.at, a.decision, a.reason, a.originating_subject, a.agents, \
         a.chain_depth, a.chain_digest, a.leases, a.server, a.tool, a.arguments_digest, \
         a.session_id, a.policy_ids, a.record_json, a.kind, a.chain_id, a.epoch \
         FROM ({}) a, audit p WHERE a.seq = {from} AND p.seq = {} ",
        fresh_id_rows("audit", to),
        to - 1
    )
}

/// `r` as [`copy_row`] copies it to the row at `to`: its record id ends in `to` in place of
/// its last twelve digits.
pub(crate) fn copied_record(r: &DecisionRecord, to: u64) -> DecisionRecord {
    let id = r.id.to_string();
    let mut copy = r.clone();
    copy.id = format!("{}{to:012x}", &id[..24]).parse().unwrap();
    copy
}

/// The rows of `table`, each with a record id (in `record_id` and in its record) that ends in
/// `n` in place of its last twelve digits: a copy that keeps the record of the row it copies
/// would be refused as a second row of that record id.
pub(crate) fn fresh_id_rows(table: &str, n: u64) -> String {
    format!(
        "SELECT c.seq, c.prev_hash, c.entry_hash, i.id AS record_id, c.at, c.decision, \
         c.reason, c.originating_subject, c.agents, c.chain_depth, c.chain_digest, c.leases, \
         c.server, c.tool, c.arguments_digest, c.session_id, c.policy_ids, \
         pg_catalog.replace(c.record_json, c.record_id, i.id) AS record_json, c.kind, \
         c.chain_id, c.epoch{} FROM {table} c, LATERAL (SELECT pg_catalog.left(c.record_id, 24) \
         || pg_catalog.lpad(pg_catalog.to_hex({n}::bigint), 12, '0') AS id) i",
        if table == "tenant_audit" {
            ", c.tenant"
        } else {
            ""
        }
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
    // An epoch other than the leader epoch (1 here): older, or past it.
    for epoch in ["0", "a.epoch + 1", "a.epoch + 2"] {
        refused_with(
            sql(
                &schema,
                &copy_row(1, 4).replace("a.epoch FROM", &format!("{epoch} FROM")),
            ),
            "P0001",
            "the leader epoch is 1",
        );
    }
    // A row at or below the head, even where no row is (here one deleted with the triggers
    // off, as only the owner can): the chain grows at its head only.
    refused_with(
        sql(
            &schema,
            &format!(
                "SET LOCAL session_replication_role = replica; DELETE FROM audit WHERE seq = 3; \
                 SET LOCAL session_replication_role = origin; {}",
                copy_row(1, 3)
            ),
        ),
        "P0001",
        "is not past the head at seq 3",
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
    for stmt in [
        "UPDATE audit_head SET seq = seq - 1 WHERE id = 1",
        "UPDATE audit_head SET epoch = epoch - 1 WHERE id = 1",
    ] {
        refused_with(sql(&schema, stmt), "P0001", "only moves forward");
    }
    // The head's epoch is the leader epoch's, never one past it.
    for stmt in [
        "UPDATE audit_head SET epoch = epoch + 1 WHERE id = 1",
        "UPDATE audit_head SET epoch = epoch + 2 WHERE id = 1",
    ] {
        refused_with(sql(&schema, stmt), "P0001", "moves at the leader epoch 1");
    }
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

/// First statement of every batch of this binary that runs the role script: an advisory lock
/// held to the end of the batch's transaction. The tests run at once, and on a new cluster
/// several of them find no roles; without the lock two runs of the script could each find a
/// role missing and both create it. Roles belong to the whole cluster, so the key is a fixed
/// number, the one the conformance suite takes for the same script. An advisory lock belongs
/// to one database: the tests of a cluster share theirs.
const ROLE_SCRIPT_LOCK: &str = "SELECT pg_advisory_xact_lock(4174410012);";

/// Run the role script `script` on `admin`, one run at a time on the tests' database.
pub(crate) fn run_role_script(
    admin: &attenuo_audit::PostgresLeaseStore,
    script: &str,
) -> Result<(), AuditError> {
    admin.execute_batch(&format!("{ROLE_SCRIPT_LOCK} {script}"))
}

/// Whether the roles of `roles.sql` exist (made here on a throwaway cluster); `false` after
/// saying why `test` is skipped.
pub(crate) fn roles_ready(test: &str, config: &attenuo_audit::PostgresConfig) -> bool {
    let probe = Schema::new(config.clone());
    let roles = probe.admin.with_write_tx(|_, tx| {
        tx.batch(
            "DO $$ BEGIN IF (SELECT count(*) FROM pg_roles WHERE rolname IN \
             ('attenuo_runtime', 'attenuo_prune')) < 2 THEN RAISE EXCEPTION 'no roles'; \
             END IF; END $$",
        )
    });
    if roles.is_ok() {
        return true;
    }
    if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() == Ok("1") {
        run_role_script(&probe.admin, ROLES_SQL).unwrap();
        return true;
    }
    eprintln!(
        "{test}: skipped, the roles of roles.sql do not exist; set \
         ATTENUO_TEST_POSTGRES_THROWAWAY=1 on a cluster made for the tests"
    );
    false
}

/// Run `stmt` as `role` (`SET LOCAL ROLE`), in one transaction of the admin handle.
pub(crate) fn as_role(schema: &Schema, role: &str, stmt: &str) -> Result<(), AuditError> {
    sql(schema, &format!("SET LOCAL ROLE {role}; {stmt}"))
}

/// A row at `seq` that links to `prev` (an SQL expression) and hashes right, holding
/// `json` (a record id `id`) at `epoch`: what a writer with the INSERT grant can build. Its
/// `at` is the record's, as the chain trigger wants; a record with none gets one.
pub(crate) fn forged_row(seq: u64, prev: &str, id: &str, json: &str, epoch: &str) -> String {
    let json = match json.strip_prefix('{') {
        Some(rest) if !json.contains(r#""at":"#) => {
            format!(r#"{{"at":"2026-10-22T21:00:00Z",{rest}"#)
        }
        _ => json.to_string(),
    };
    format!(
        "INSERT INTO audit (seq, prev_hash, entry_hash, record_id, at, decision, reason, \
         originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
         arguments_digest, session_id, policy_ids, record_json, kind, chain_id, epoch) \
         SELECT {seq}, x.p, audit_entry_hash({seq}, x.p, x.j), '{id}', x.j::json ->> 'at', \
         'allow', 'r', \
         's', '[]', 0, 'd', '[]', 'srv', 'tool', 'ad', NULL, '[]', x.j, 'decision', NULL, \
         {epoch} FROM (SELECT ({prev})::text AS p, '{}'::text AS j) x",
        json.replace('\'', "''")
    )
}

/// The head moved over the row at `seq`.
pub(crate) fn head_to(seq: u64) -> String {
    format!(
        "UPDATE audit_head SET seq = {seq}, entry_hash = (SELECT entry_hash FROM audit \
         WHERE seq = {seq}) WHERE id = 1"
    )
}

/// The pending row of `r`, as a revocation's transaction writes it.
pub(crate) fn pending_sql(r: &DecisionRecord, slack: bool) -> String {
    format!(
        "INSERT INTO audit_pending (record_id, record_json, slack, created_at) \
         VALUES ('{}', '{}', {slack}, 'now')",
        r.id,
        attenuo_audit::canonical_record_json(r).replace('\'', "''")
    )
}

/// The runtime role inserts and reads the audit tables and can change or delete none of their
/// rows; the prune role deletes only what an anchor covers. Needs the roles of `roles.sql`:
/// made here on a throwaway cluster, used as they are when they exist, skipped otherwise.
#[test]
fn the_runtime_role_cannot_change_or_delete_audit_rows() {
    let Some(config) = base("the_runtime_role_cannot_change_or_delete_audit_rows") else {
        return;
    };
    if !roles_ready(
        "the_runtime_role_cannot_change_or_delete_audit_rows",
        &config,
    ) {
        return;
    }
    // Migrated with the roles there, so the grants are made.
    let schema = Schema::new(config);
    let issuer = issuer();
    let log = signed(&schema, &issuer, 2);
    for i in 0..5 {
        log.append(record(i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    let as_role = |role: &str, stmt: &str| as_role(&schema, role, stmt);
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
/// transaction refuse; the prune starts again from its signatures, with its record made once,
/// and goes through after the append.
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
    let r = record(10);
    let id = r.id.to_string();
    a.on_next_prune_signed(move || {
        appender.append(r).unwrap();
    });
    let made = std::sync::atomic::AtomicUsize::new(0);
    let done = a
        .prune_through_expecting(2, None, &Default::default(), &limits(), &|args| {
            made.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            prune_record(args)
        })
        .unwrap();
    assert_eq!(made.load(std::sync::atomic::Ordering::SeqCst), 1);
    // The append took seq 5; the prune record came after it.
    assert_eq!(a.entry_by_record_id(&id).unwrap().unwrap().seq, 5);
    assert_eq!(done.anchor.anchor.prune_seq, 6);
    assert_eq!(a.newest_anchor().unwrap().unwrap(), done.anchor);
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
    rewrite_head(&schema, 2);
    let err = a.append(record(2)).unwrap_err();
    assert!(
        matches!(err, AuditError::SignerLatched { seq: 2 }),
        "{err:?}"
    );
    assert_eq!(a.len().unwrap(), 2);
    assert_eq!(a.signer_state(), (true, Some(2)));
}

/// Rewrite row `seq`, the head, behind the back of the handle that committed it, so that it still
/// holds together.
fn rewrite_head(schema: &Schema, seq: u64) {
    sql(
        schema,
        &format!(
            "SET LOCAL session_replication_role = replica; \
             UPDATE audit SET reason = 'rewritten-' || reason, record_json = \
             replace(record_json, '\"reason\":\"', '\"reason\":\"rewritten-') WHERE seq = {seq}; \
             UPDATE audit SET entry_hash = audit_entry_hash(seq, prev_hash, record_json) \
             WHERE seq = {seq}; \
             UPDATE audit_head SET entry_hash = (SELECT entry_hash FROM audit WHERE seq = {seq}) \
             WHERE id = 1"
        ),
    )
    .unwrap();
}

/// What the metrics show of the signer: the entries no checkpoint covers after an append, a
/// pass and a prune, and of a log opened again; the passes that failed while it was down, a hook
/// that panicked, and a row it refused.
#[test]
fn the_signers_state_is_counted() {
    let Some(schema) = setup("the_signers_state_is_counted") else {
        return;
    };
    let (switch, issuer) = switched_issuer();
    let a = signed(&schema, &issuer, 4)
        .with_checkpoint_hook(|cp| assert_ne!(cp.seq, 4, "a hook panics on purpose"));
    let quiet = SignerStats::default();
    assert_eq!(a.signer_stats(), quiet);
    let append = |i| a.append(record(i)).unwrap().seq;
    (0..3).for_each(|i| assert_eq!(append(i), i as u64 + 1));
    let tail = |n| SignerStats {
        unsigned_tail: n,
        ..quiet
    };
    assert_eq!(a.signer_stats(), tail(3));
    append(3);
    a.settle_checkpoints().unwrap();
    let quiet = SignerStats {
        hook_panics: 1,
        ..quiet
    };
    assert_eq!(a.signer_stats(), quiet);
    // Down: the tail grows, and every pass that fails is counted.
    switch.set_down(true);
    (4..8).for_each(|i| _ = append(i));
    a.settle_checkpoints().unwrap_err();
    assert!(crate::eventually(|| a.signer_stats().failed_passes > 0));
    let down = a.signer_stats();
    assert!(down.failing, "{down:?}");
    assert_eq!((down.unsigned_tail, down.refused_rows), (4, 0));
    switch.set_down(false);
    assert!(crate::eventually(|| !a.signer_stats().failing));
    let up = a.signer_stats();
    assert_eq!((up.unsigned_tail, up.latched_at), (0, None));
    assert!(up.failed_passes >= down.failed_passes);
    // A log opened again counts what it finds.
    (8..11).for_each(|i| _ = append(i));
    let again = signed(&schema, &issuer, 4);
    again.settle_checkpoints().unwrap();
    assert_eq!(again.signer_stats(), tail(3));
    drop(again);
    // A prune signs the head before its record, and its record soon after.
    a.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    assert!(a.signer_stats().unsigned_tail <= 1);
    assert!(crate::eventually(|| a.signer_stats().unsigned_tail == 0));
    // A row that changed: refused, once, and the signer stops.
    let head = append(11);
    rewrite_head(&schema, head);
    for i in 0..2 {
        assert!(i == 1 || a.append(record(12)).is_err());
        let _ = a.settle_checkpoints();
        let latched = a.signer_stats();
        assert_eq!((latched.latched_at, latched.refused_rows), (Some(head), 1));
        assert!(latched.failing);
    }
    // A row that does not hold together counts once too, however often it is refused, and the
    // tail is known all the same.
    let zeros = "0".repeat(64);
    sql(
        &schema,
        &format!(
            "SET LOCAL session_replication_role = replica; \
             UPDATE audit SET entry_hash = '{zeros}' WHERE seq = {head}; \
             UPDATE audit_head SET entry_hash = '{zeros}' WHERE id = 1"
        ),
    )
    .unwrap();
    let another = signed(&schema, &issuer, 1_000);
    for _ in 0..2 {
        another.checkpoint_signed(now()).unwrap_err();
        let refused = another.signer_stats();
        assert_eq!((refused.refused_rows, refused.latched_at), (1, None));
        assert_eq!(refused.unsigned_tail, 1);
    }
}

/// A commit lost before the server saw it, in a transaction that drained a pending row before
/// its own record; another handle then chains the same pending row at the same seq. The lookup
/// asks for the transaction's last record, its own: not found, so the outcome is unknown, and
/// the signer is handed nothing that is not in the log.
#[test]
fn a_lost_commit_is_looked_up_by_its_last_record() {
    let Some(schema) = setup("a_lost_commit_is_looked_up_by_its_last_record") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 100);
    let b = Arc::new(log(&schema));
    a.append(record(0)).unwrap();
    let drained = record(1);
    sql(&schema, &pending_sql(&drained, false)).unwrap();
    a.fail_next_commit(CommitFault::LostBeforeCommit, true);
    let other = b.clone();
    a.before_next_lookup(move || {
        // The lost transaction's connection is gone, so its head lock is too.
        assert_eq!(other.append(record(3)).unwrap().seq, 3);
    });
    let own = record(2);
    let own_id = own.id.to_string();
    let err = a.append(own).unwrap_err();
    assert!(
        matches!(err, AuditError::OutcomeUnknown { found: false }),
        "{err:?}"
    );
    assert!(a.entry_by_record_id(&own_id).unwrap().is_none());
    assert_eq!(
        a.entry_by_record_id(&drained.id.to_string())
            .unwrap()
            .unwrap()
            .seq,
        2
    );
    // Nothing false was handed to the signer: the next append and a checkpoint go through.
    assert_eq!(a.append(record(4)).unwrap().seq, 4);
    a.settle_checkpoints().unwrap();
    assert_eq!(a.signer_state(), (false, None));
}

/// A commit lost before the server saw it, and a row written in the meantime under the same
/// record id with another content (here appended by another handle): the lookup finds a row,
/// but not the one the transaction wrote, so it is not taken as this handle's commit and
/// nothing latches.
#[test]
fn a_row_forged_under_a_lost_records_id_is_not_ours() {
    let Some(schema) = setup("a_row_forged_under_a_lost_records_id_is_not_ours") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 100);
    let b = Arc::new(log(&schema));
    a.append(record(0)).unwrap();
    let own = record(1);
    let mut forged = own.clone();
    forged.reason = "forged".into();
    let id = own.id.to_string();
    a.fail_next_commit(CommitFault::LostBeforeCommit, true);
    let other = b.clone();
    a.before_next_lookup(move || {
        assert_eq!(other.append(forged).unwrap().seq, 2);
    });
    let err = a.append(own).unwrap_err();
    assert!(
        matches!(err, AuditError::OutcomeUnknown { found: true }),
        "{err:?}"
    );
    assert_eq!(a.entry_by_record_id(&id).unwrap().unwrap().seq, 2);
    // Not handed to the signer as this handle's head, so its next append does not latch.
    assert_eq!(a.append(record(2)).unwrap().seq, 3);
    assert_eq!(a.signer_state(), (false, None));
}

/// A failed commit in a transaction that drained pending rows, for each way it can fail: the
/// pending rows stay when it rolled back and are chained once when it went through; a drain
/// alone whose answer is lost after its commit leaves its rows chained once.
#[test]
fn an_unconfirmable_commit_with_pending_rows() {
    let Some(schema) = setup("an_unconfirmable_commit_with_pending_rows") else {
        return;
    };
    let a = log(&schema);
    a.append(record(0)).unwrap();
    let seq_of = |r: &DecisionRecord| {
        a.entry_by_record_id(&r.id.to_string())
            .unwrap()
            .map(|e| e.seq)
    };
    // Refused by the server: rolled back, the pending row stays and goes with the next append.
    let d1 = record(100);
    sql(&schema, &pending_sql(&d1, false)).unwrap();
    a.fail_next_commit(CommitFault::ServerRefused, true);
    let err = a.append(record(1)).unwrap_err();
    assert!(
        matches!(&err, AuditError::Storage(m) if m.contains("not in the log")),
        "{err:?}"
    );
    assert_eq!((a.pending_records().unwrap(), seq_of(&d1)), (1, None));
    assert_eq!(a.append(record(2)).unwrap().seq, 3);
    assert_eq!(seq_of(&d1), Some(2));
    // Committed, its answer lost: found, the pending row chained once.
    let d2 = record(101);
    sql(&schema, &pending_sql(&d2, false)).unwrap();
    a.fail_next_commit(CommitFault::ErrorAfterCommit, true);
    let r = record(3);
    let err = a.append(r.clone()).unwrap_err();
    assert!(
        matches!(err, AuditError::OutcomeUnknown { found: true }),
        "{err:?}"
    );
    assert_eq!((seq_of(&d2), seq_of(&r)), (Some(4), Some(5)));
    // Lost before the commit: unknown; the pending row stays.
    let d3 = record(102);
    sql(&schema, &pending_sql(&d3, false)).unwrap();
    a.fail_next_commit(CommitFault::LostBeforeCommit, true);
    let err = a.append(record(4)).unwrap_err();
    assert!(
        matches!(err, AuditError::OutcomeUnknown { found: false }),
        "{err:?}"
    );
    assert_eq!(a.pending_records().unwrap(), 1);
    assert_eq!(a.append(record(5)).unwrap().seq, 7);
    assert_eq!(seq_of(&d3), Some(6));
    // A drain alone, its answer lost after its commit: chained once.
    let d4 = record(103);
    sql(&schema, &pending_sql(&d4, false)).unwrap();
    a.fail_next_commit(CommitFault::ErrorAfterCommit, true);
    let got = a
        .wait_recorded(&d4.id.to_string(), StdDuration::from_secs(10))
        .unwrap();
    assert_eq!(got.unwrap().seq, 8);
    assert_eq!(a.append(record(6)).unwrap().seq, 9);
    assert_eq!(a.pending_records().unwrap(), 0);
    assert!(a.verify_chain().unwrap().ok);
}

/// The signer's own pass checks the rows this handle handed it before it signs over them: a
/// handed-over row rewritten behind its back (so that it still holds together) latches the
/// signer, and no checkpoint is stored over it.
#[test]
fn the_signer_checks_the_rows_it_was_handed_before_signing() {
    let Some(schema) = setup("the_signer_checks_the_rows_it_was_handed_before_signing") else {
        return;
    };
    // The signer is off while the rows are written, so its own thread cannot sign over them
    // before they are rewritten.
    let (switch, issuer) = switched_issuer();
    let a = log(&schema).with_checkpointing(issuer.detached_signer(), 2);
    switch.set_down(true);
    a.append(record(0)).unwrap();
    a.append(record(1)).unwrap();
    sql(
        &schema,
        "SET LOCAL session_replication_role = replica; \
         UPDATE audit SET record_json = replace(record_json, '\"reason\":\"', \
         '\"reason\":\"rewritten-') WHERE seq = 2; \
         UPDATE audit SET entry_hash = audit_entry_hash(seq, prev_hash, record_json) \
         WHERE seq = 2; \
         UPDATE audit_head SET entry_hash = (SELECT entry_hash FROM audit WHERE seq = 2) \
         WHERE id = 1",
    )
    .unwrap();
    switch.set_down(false);
    let err = a.settle_checkpoints().unwrap_err();
    assert!(
        matches!(err, AuditError::SignerLatched { seq: 2 }),
        "{err:?}"
    );
    assert_eq!(a.last_checkpoint().unwrap(), None);
    assert_eq!(a.signer_state(), (true, Some(2)));
}

/// A verify reports what only the head shows: the newest rows gone (the log ends below the
/// head) and a row past the head. Both states are made with the triggers off, as only the
/// owner can.
#[test]
fn a_verify_checks_the_log_against_its_head() {
    let Some(schema) = setup("a_verify_checks_the_log_against_its_head") else {
        return;
    };
    let a = log(&schema);
    for i in 0..4 {
        a.append(record(i)).unwrap();
    }
    assert!(a.verify_chain().unwrap().ok);
    // A row past the head, linked and hashed as the next one.
    sql(
        &schema,
        &format!(
            "SET LOCAL session_replication_role = replica; {}",
            copy_row(1, 5)
        ),
    )
    .unwrap();
    let report = a.verify_chain().unwrap();
    assert!(!report.ok, "{report:?}");
    assert_eq!(report.first_bad_seq, Some(5));
    // The newest rows deleted, the head left: the log ends below it.
    sql(
        &schema,
        "SET LOCAL session_replication_role = replica; DELETE FROM audit WHERE seq >= 4",
    )
    .unwrap();
    let report = a.verify_chain().unwrap();
    assert!(!report.ok, "{report:?}");
    assert_eq!(report.first_bad_seq, Some(4));
}

/// A prune's transaction takes the head before it writes: an append in flight when it starts
/// (the head held, a row written) makes it wait, and then start again from its signatures, so
/// it goes through after the append instead of failing on the seq the append took.
#[test]
fn a_prune_waits_for_an_append_in_flight() {
    let Some(schema) = setup("a_prune_waits_for_an_append_in_flight") else {
        return;
    };
    let issuer = issuer();
    let a = signed(&schema, &issuer, 2);
    for i in 0..4 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    let (gate, w) = (schema.open(|_| {}), schema.open(|_| {}));
    let in_flight = format!(
        "SELECT 1 FROM audit_head WHERE id = 1 FOR UPDATE; {}; {}",
        copy_row(1, 5),
        head_to(5)
    );
    let made = std::sync::atomic::AtomicUsize::new(0);
    let out = std::thread::scope(|scope| {
        let held = hold(scope, &gate, in_flight, true);
        let prune = scope.spawn(|| {
            a.prune_through_expecting(2, None, &Default::default(), &limits(), &|args| {
                made.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                prune_record(args)
            })
        });
        assert!(
            wait_blocked(&w, held.pid, 1, || prune.is_finished()),
            "the prune did not wait for the head"
        );
        held.finish();
        prune.join().unwrap()
    });
    let done = out.unwrap();
    assert_eq!(done.anchor.anchor.prune_seq, 6);
    assert_eq!(made.load(std::sync::atomic::Ordering::SeqCst), 1);
    while !a.prune_step(100).unwrap().done {}
    assert!(a.verify_chain().unwrap().ok);
}

/// Registering the export sinks while a cursor writer holds its row: the registration waits
/// for the writer, and neither is a deadlock's victim (the writer's update would otherwise
/// queue behind the registration's table lock while the registration waits for its row).
#[test]
fn registering_export_sinks_waits_for_a_cursor_writer() {
    let Some(schema) = setup("registering_export_sinks_waits_for_a_cursor_writer") else {
        return;
    };
    let a = log(&schema);
    a.append(record(0)).unwrap();
    let sink = attenuo_audit::ExportSinkSpec {
        name: "s".into(),
        max_lag_records: None,
        start: attenuo_audit::ExportStart::Beginning,
    };
    a.export_register(std::slice::from_ref(&sink), now())
        .unwrap();
    let (writer, w) = (schema.open(|_| {}), schema.open(|_| {}));
    let attempts_before = a.store().write_counters().1;
    std::thread::scope(|scope| {
        let (pid_tx, pid_rx) = std::sync::mpsc::channel();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let cursor_writer = scope.spawn(move || {
            writer.with_write_tx(|attempt, tx| {
                assert_eq!(attempt, 1, "the cursor writer was a deadlock's victim");
                tx.batch("SELECT name FROM audit_export_cursors WHERE name = 's' FOR UPDATE")?;
                pid_tx.send(tx.backend_pid()?).unwrap();
                go_rx.recv().unwrap();
                tx.batch("UPDATE audit_export_cursors SET max_lag_records = 5 WHERE name = 's'")
            })
        });
        let pid = pid_rx.recv().unwrap();
        let register = scope.spawn(|| a.export_register(std::slice::from_ref(&sink), now()));
        assert!(
            wait_blocked(&w, pid, 1, || register.is_finished()),
            "the registration did not wait for the cursor writer"
        );
        go_tx.send(()).unwrap();
        cursor_writer.join().unwrap().unwrap();
        register.join().unwrap().unwrap();
    });
    // One attempt: the registration was not a deadlock's victim either.
    assert_eq!(a.store().write_counters().1, attempts_before + 1);
}

/// An external signer that can be switched off: the signer of a checkpointing handle that
/// goes down on demand.
pub(crate) struct Switch {
    key: aws_lc_rs::signature::Ed25519KeyPair,
    down: std::sync::Mutex<bool>,
}

impl Switch {
    pub(crate) fn set_down(&self, down: bool) {
        *self.down.lock().unwrap() = down;
    }
}

impl attenuo_token::ExternalSigner for Switch {
    fn backend(&self) -> &'static str {
        "switch"
    }

    fn public_key(&self) -> [u8; 32] {
        use aws_lc_rs::signature::KeyPair as _;
        self.key.public_key().as_ref().try_into().unwrap()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, attenuo_token::SignerError> {
        if *self.down.lock().unwrap() {
            return Err(attenuo_token::SignerError::new(
                "switch",
                attenuo_token::SignerErrorKind::Unavailable,
                "switched off",
            ));
        }
        Ok(self.key.sign(message).as_ref().to_vec())
    }
}

/// An issuer whose signer can be switched off.
pub(crate) fn switched_issuer() -> (Arc<Switch>, Issuer) {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let doc = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let switch = Arc::new(Switch {
        key: aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap(),
        down: std::sync::Mutex::new(false),
    });
    let issuer = Issuer::with_external_signer(
        IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: Duration::minutes(5),
        },
        switch.clone(),
    )
    .unwrap();
    (switch, issuer)
}

/// The checkpoint keys of `issuer`, as its JWKS gives them.
pub(crate) fn keys(issuer: &Issuer) -> attenuo_audit::CheckpointKeys {
    keys_of(&[issuer])
}

/// The keys of every issuer in `issuers`, as one keys file lists a current and older keys.
pub(crate) fn keys_of(issuers: &[&Issuer]) -> attenuo_audit::CheckpointKeys {
    attenuo_audit::CheckpointKeys::from_jwks(&jwks_of(issuers)).unwrap()
}

/// The JWK Set of the public keys of every issuer in `issuers`.
pub(crate) fn jwks_of(issuers: &[&Issuer]) -> Value {
    use base64::Engine as _;
    let keys: Vec<Value> = issuers
        .iter()
        .flat_map(|i| i.trusted_public_keys())
        .map(|(kid, pem)| {
            let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap();
            serde_json::json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
                "kid": kid,
                "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&der[der.len() - 32..])})
        })
        .collect();
    serde_json::json!({ "keys": keys })
}

/// A record the server writes for an admin action of `tool`.
pub(crate) fn admin_record(i: usize, kind: RecordKind, tool: &str) -> DecisionRecord {
    let mut r = record(i);
    let call = ToolCall::new("attenuo", tool, serde_json::json!({ "i": i }));
    r.kind = kind;
    r.server = "attenuo".into();
    r.tool = call.tool.clone();
    r.arguments_digest = call.arguments_digest();
    r.decision = Decision::Allow;
    r.chain_id = None;
    r.reason = "admin_action".into();
    r.originating_subject = "urn:attenuo:admin:ops".into();
    r
}

/// A lease revocation's record.
pub(crate) fn revocation(i: usize) -> DecisionRecord {
    admin_record(i, RecordKind::LeaseRevoke, "admin.lease.revoke")
}

/// Append until the head is `head`.
pub(crate) fn fill_to(log: &PostgresAudit, head: u64) {
    let mut i = 10_000;
    while log.checkpoint().unwrap().0 < head {
        log.append(record(i)).unwrap();
        i += 1;
    }
}

/// Prune with `prune`, paused right after its transaction (its gate still held) while `ask` has
/// a pass sign the prune record (`stored`): what the hooks of `log` saw from then on, up to
/// `last`. The pass has time to call the hook with that checkpoint before the prune goes on.
/// It never does then, so the time only lets a wrong order show.
pub(crate) fn hooks_of_a_paused_prune(
    log: &PostgresAudit,
    seen: &std::sync::Mutex<Vec<String>>,
    last: &str,
    prune: impl FnOnce() + Send,
    ask: impl FnOnce() + Send,
    stored: impl Fn() -> bool,
) -> Vec<String> {
    let long = StdDuration::from_secs(30);
    let handed = || seen.lock().unwrap().iter().any(|s| s == last);
    seen.lock().unwrap().clear();
    let (paused_tx, paused) = std::sync::mpsc::channel();
    let (go, go_rx) = std::sync::mpsc::channel::<()>();
    log.on_next_prune_committed(move || {
        let _ = paused_tx.send(());
        let _ = go_rx.recv_timeout(long * 2);
    });
    std::thread::scope(|s| {
        // Moved in, so that a panic here lets the prune go on.
        let go = go;
        s.spawn(prune);
        paused.recv_timeout(long).expect("the prune committed");
        s.spawn(ask);
        crate::common::wait_for("a pass that signs the prune record", long, &stored);
        let by = std::time::Instant::now() + StdDuration::from_millis(500);
        while !handed() && std::time::Instant::now() < by {
            std::thread::sleep(StdDuration::from_millis(5));
        }
        drop(go);
    });
    crate::common::wait_for("the checkpoint at the prune record", long, handed);
    let seen = seen.lock().unwrap().clone();
    seen
}

/// `log` with hooks that note each checkpoint and each anchor's prune record in the list.
pub(crate) fn noting_hooks(
    log: PostgresAudit,
) -> (PostgresAudit, Arc<std::sync::Mutex<Vec<String>>>) {
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let (s1, s2) = (seen.clone(), seen.clone());
    let log = log
        .with_checkpoint_hook(move |cp| {
            s1.lock().unwrap().push(format!("checkpoint {}", cp.seq));
        })
        .with_anchor_hook(move |an| {
            s2.lock().unwrap().push(format!("anchor {}", an.prune_seq));
        });
    (log, seen)
}

/// A pass that runs right after a prune's commit signs the prune record itself, also while the
/// prune still holds its gate. It hands that checkpoint to the hook only after the prune has
/// called its hooks: the "before" checkpoint, the anchor, then the checkpoint at the prune
/// record, once.
#[test]
fn a_pass_during_a_prune_ships_the_prune_records_checkpoint_after_the_anchor() {
    let Some(schema) =
        setup("a_pass_during_a_prune_ships_the_prune_records_checkpoint_after_the_anchor")
    else {
        return;
    };
    let issuer = issuer();
    let (log, seen) = noting_hooks(signed(&schema, &issuer, 4));
    for i in 0..6 {
        log.append(record(i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    let seqs = || -> Vec<u64> {
        let cps = log.checkpoints_between(0, 100).unwrap();
        cps.iter().map(|c| c.seq).collect()
    };
    assert_eq!(seqs(), [4]);
    let hooks = hooks_of_a_paused_prune(
        &log,
        &seen,
        "checkpoint 7",
        || {
            log.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
                .unwrap();
        },
        // It asks for a pass; whether that pass ends in time is not what is tested.
        || _ = log.settle_checkpoints(),
        || seqs().contains(&7),
    );
    assert_eq!(hooks, ["checkpoint 6", "anchor 7", "checkpoint 7"]);
    assert_eq!(seqs(), [4, 6, 7]);
}

/// `log` with hooks as [`noting_hooks`] sets them, the checkpoint one held in its call for the
/// checkpoint at 10: it says so on the receiver, and goes on once the sender is dropped.
#[allow(clippy::type_complexity)]
fn held_at_checkpoint_10(
    log: PostgresAudit,
) -> (
    PostgresAudit,
    Arc<std::sync::Mutex<Vec<String>>>,
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let (s1, s2) = (seen.clone(), seen.clone());
    let (paused_tx, paused) = std::sync::mpsc::channel();
    let (go, go_rx) = std::sync::mpsc::channel::<()>();
    let held = std::sync::Mutex::new((paused_tx, go_rx));
    let log = log
        .with_checkpoint_hook(move |cp| {
            s1.lock().unwrap().push(format!("checkpoint {}", cp.seq));
            if cp.seq == 10 {
                let held = held.lock().unwrap();
                let _ = held.0.send(());
                let _ = held.1.recv_timeout(StdDuration::from_secs(60));
            }
        })
        .with_anchor_hook(move |an| {
            s2.lock().unwrap().push(format!("anchor {}", an.prune_seq));
        });
    (log, seen, paused, go)
}

/// Two prunes of one chain of `log` (which signs every 4 entries and has 10 in the chain), by
/// `prune` (through 4, then through 8). The first is held in its "before" checkpoint's hook, and
/// the second signs its own "before" checkpoint at the first's record, 11 (`stored`). That one
/// reaches the hook after the first's anchor. `prune` first deletes what an earlier prune left
/// to delete: until then the next one is refused. No pass runs meanwhile, as none is asked for.
pub(crate) fn the_second_of_two_prunes_waits_for_the_firsts_anchor(
    log: PostgresAudit,
    prune: impl Fn(&PostgresAudit, u64) + Sync,
    fill: impl FnOnce(&PostgresAudit),
    stored: impl Fn(&PostgresAudit) -> bool,
) {
    let long = StdDuration::from_secs(30);
    let (log, seen, paused, go) = held_at_checkpoint_10(log);
    fill(&log);
    let handed = |what: &str| seen.lock().unwrap().iter().any(|s| s == what);
    std::thread::scope(|s| {
        // Moved in, so that a panic here lets the first prune go on.
        let go = go;
        s.spawn(|| prune(&log, 4));
        paused.recv_timeout(long).expect("the first prune's hook");
        s.spawn(|| prune(&log, 8));
        crate::common::wait_for("the second prune's commit", long, || stored(&log));
        let by = std::time::Instant::now() + StdDuration::from_millis(500);
        while !handed("checkpoint 11") && std::time::Instant::now() < by {
            std::thread::sleep(StdDuration::from_millis(5));
        }
        drop(go);
    });
    crate::common::wait_for("the last checkpoint", long, || handed("checkpoint 12"));
    let seen = seen.lock().unwrap();
    assert_eq!(
        seen[..],
        [
            "checkpoint 4",
            "checkpoint 8",
            "checkpoint 10",
            "anchor 11",
            "checkpoint 11",
            "anchor 12",
            "checkpoint 12"
        ]
    );
}

#[test]
fn a_prunes_before_checkpoint_waits_for_the_anchor_of_the_prune_it_follows() {
    let Some(schema) =
        setup("a_prunes_before_checkpoint_waits_for_the_anchor_of_the_prune_it_follows")
    else {
        return;
    };
    the_second_of_two_prunes_waits_for_the_firsts_anchor(
        signed(&schema, &issuer(), 4),
        |log, through| {
            while log.prune_step(100).unwrap().through_seq.is_some() {}
            log.prune_through_expecting(
                through,
                None,
                &Default::default(),
                &limits(),
                &prune_record,
            )
            .unwrap();
        },
        |log| {
            for i in 0..10 {
                log.append(record(i)).unwrap();
                log.settle_checkpoints().unwrap();
            }
        },
        |log| {
            let cps = log.checkpoints_between(0, 100).unwrap();
            cps.iter().any(|c| c.seq == 11)
        },
    );
}

/// Two prunes of one chain of `log`, by `prune` (through 4, then through 8), as in
/// [`the_second_of_two_prunes_waits_for_the_firsts_anchor`], but a pass signs at the first's
/// record, 11, while the first is held: `ask` has one run, and the second prune starts only
/// once that checkpoint is stored. So the second has no "before" checkpoint of its own to hand
/// over, and its anchor still reaches the hook after the first's. The first is held in its
/// first hook and not right after its commit, where it still has the gate that the second
/// needs. `seqs` are the checkpoints of the chain, `pruned` the seq it is pruned through.
pub(crate) fn the_second_of_two_prunes_waits_when_a_pass_signed_the_firsts_record(
    log: PostgresAudit,
    prune: impl Fn(&PostgresAudit, u64) + Sync,
    fill: impl FnOnce(&PostgresAudit),
    ask: impl FnOnce(&PostgresAudit) + Send,
    seqs: impl Fn(&PostgresAudit) -> Vec<u64>,
    pruned: impl Fn(&PostgresAudit) -> Option<u64>,
) {
    let long = StdDuration::from_secs(30);
    let (log, seen, paused, go) = held_at_checkpoint_10(log);
    fill(&log);
    assert_eq!(seqs(&log), [4, 8]);
    seen.lock().unwrap().clear();
    let handed = |what: &str| seen.lock().unwrap().iter().any(|s| s == what);
    // Time for a hook to run too early: it only lets a wrong order show.
    let time_for = |what: &str| {
        let by = std::time::Instant::now() + StdDuration::from_millis(500);
        while !handed(what) && std::time::Instant::now() < by {
            std::thread::sleep(StdDuration::from_millis(5));
        }
    };
    std::thread::scope(|s| {
        // Moved in, so that a panic here lets the first prune go on.
        let go = go;
        s.spawn(|| prune(&log, 4));
        paused.recv_timeout(long).expect("the first prune's hook");
        s.spawn(|| ask(&log));
        crate::common::wait_for("a pass that signs the first's record", long, || {
            seqs(&log).contains(&11)
        });
        time_for("checkpoint 11");
        s.spawn(|| prune(&log, 8));
        crate::common::wait_for("the second prune's commit", long, || {
            pruned(&log) == Some(8)
        });
        time_for("anchor 12");
        assert_eq!(*seen.lock().unwrap(), ["checkpoint 10"], "a hook ran ahead");
        drop(go);
    });
    crate::common::wait_for("the last checkpoints", long, || {
        handed("checkpoint 11") && handed("checkpoint 12")
    });
    let seen = seen.lock().unwrap();
    let mut all = seen.clone();
    all.sort();
    assert_eq!(
        all,
        [
            "anchor 11",
            "anchor 12",
            "checkpoint 10",
            "checkpoint 11",
            "checkpoint 12"
        ]
    );
    // Nothing orders the pass's checkpoint at 11 and the second's anchor.
    for (first, then) in [
        ("checkpoint 10", "anchor 11"),
        ("anchor 11", "anchor 12"),
        ("anchor 11", "checkpoint 11"),
        ("anchor 12", "checkpoint 12"),
    ] {
        let at = |what: &str| seen.iter().position(|s| s == what);
        assert!(at(first) < at(then), "{then} before {first}: {seen:?}");
    }
}

#[test]
fn two_prunes_ship_their_anchors_in_order_when_a_pass_signed_the_firsts_record() {
    let Some(schema) =
        setup("two_prunes_ship_their_anchors_in_order_when_a_pass_signed_the_firsts_record")
    else {
        return;
    };
    the_second_of_two_prunes_waits_when_a_pass_signed_the_firsts_record(
        signed(&schema, &issuer(), 4),
        |log, through| {
            while log.prune_step(100).unwrap().through_seq.is_some() {}
            log.prune_through_expecting(
                through,
                None,
                &Default::default(),
                &limits(),
                &prune_record,
            )
            .unwrap();
        },
        |log| {
            for i in 0..10 {
                log.append(record(i)).unwrap();
                log.settle_checkpoints().unwrap();
            }
        },
        // It asks for a pass; whether that pass ends in time is not what is tested.
        |log| _ = log.settle_checkpoints(),
        |log| {
            let cps = log.checkpoints_between(0, 100).unwrap();
            cps.iter().map(|c| c.seq).collect()
        },
        |log| log.pruned_through().unwrap(),
    );
}

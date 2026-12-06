//! Plan PR 8 at the SQL level: the delivery rows of the checkpoint sink
//! (`checkpoint_deliveries`), which the runtime role cannot fake; the replication settings
//! the lease judges at every tick; the cheap rollback check; the full check owed after the
//! lease's connection is opened again; and a commit that came with Postgres's
//! not-replicated warning.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use attenuo_audit::postgres::{CommitFault, DeliveryKind, RollbackVerdict};
use attenuo_audit::{
    AuditError, AuditLog, AuditRetention, AuditSink, LeaderRole, PlanBound, PostgresAudit,
    PruneLimits, ReplicationMode, SinkProgress,
};

use crate::audit::{issuer, keys, now, roles_ready};
use crate::base;
use crate::cluster::{leader, refused, Bare};
use crate::common::record;

/// A leader of a fresh schema at epoch 1 (lease of 30 s) and its signed audit log, a
/// checkpoint every 4 entries, kept for the sink `sink`.
pub(crate) fn led_log(
    db: &Bare,
    sink: &str,
    signer: &attenuo_token::Issuer,
) -> (attenuo_audit::LeaderLease, PostgresAudit) {
    let mut lease = db.lease("a", 30_000, 1_000, 1_000);
    assert_eq!(lease.tick().unwrap(), leader(1));
    let log = PostgresAudit::open(&db.config, &lease.fence())
        .unwrap()
        .with_checkpointing(signer.detached_signer(), 4)
        .with_delivery_sink(sink);
    (lease, log)
}

/// Append until a signed checkpoint covers seq `at` or more; its seq and head hash.
pub(crate) fn checkpointed(log: &PostgresAudit, at: u64) -> (u64, String) {
    let mut i = 0;
    loop {
        if let Some(cp) = log.last_checkpoint().unwrap().filter(|c| c.seq >= at) {
            return (cp.seq, cp.head_hash);
        }
        if log.len().unwrap() < at {
            log.append(record(i)).unwrap();
            i += 1;
        } else {
            log.checkpoint().unwrap();
        }
    }
}

fn sink_limits(delivered: Option<u64>) -> PruneLimits {
    PruneLimits {
        min_age: time::Duration::ZERO,
        sink: Some(SinkProgress {
            degraded: false,
            delivered_through: delivered,
        }),
        now: now(),
    }
}

/// A delivery row is inserted only at the leader epoch now, in its holder's name, for a
/// checkpoint or anchor stored with that seq and hash, and never changed or removed. What the
/// runtime role can still insert (the holder's name, a stored checkpoint, a signature it
/// cannot make) counts for no reader: the prune guard and `delivered_through` read only rows
/// that verify, whichever handle wrote them, and never what the caller's process says.
#[test]
fn the_runtime_role_cannot_fake_a_delivery() {
    const TEST: &str = "the_runtime_role_cannot_fake_a_delivery";
    let Some(config) = base(TEST) else {
        return;
    };
    if !roles_ready(TEST, &config) {
        return;
    }
    let db = Bare::new(TEST).unwrap();
    let key = issuer();
    let (lease, log) = led_log(&db, "sink-a", &key);
    let me = lease.node_id().to_string();
    let (seq, hash) = checkpointed(&log, 8);
    let runtime = |stmt: &str| db.sql(&format!("SET LOCAL ROLE attenuo_runtime; {stmt}"));
    let row = |kind: &str, seq: u64, digest: &str, epoch: i64, node: &str| {
        format!(
            "INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, node_id, kid, \
             signature, delivered_at) VALUES ('{kind}', {seq}, '{digest}', 'sink-a', {epoch}, \
             '{node}', '{}', 'AAAA', now())",
            key.detached_signer().kid()
        )
    };
    let not_now = "recorded only at the leader epoch now";
    refused(
        runtime(&row("checkpoint", seq, &hash, 1, "evil")),
        "P0001",
        not_now,
    );
    refused(
        runtime(&row("checkpoint", seq, &hash, 2, &me)),
        "P0001",
        not_now,
    );
    refused(
        runtime(&row("checkpoint", seq + 100, &hash, 1, &me)),
        "P0001",
        "names no stored checkpoint",
    );
    refused(
        runtime(&row("checkpoint", seq, "00ff", 1, &me)),
        "P0001",
        "names no stored checkpoint",
    );
    refused(
        runtime(&row("anchor", seq, &hash, 1, &me)),
        "P0001",
        "names no stored anchor",
    );
    // What the runtime role can write: its signature does not verify.
    runtime(&row("checkpoint", seq, &hash, 1, &me)).unwrap();
    assert_eq!(db.value("SELECT count(*) FROM checkpoint_deliveries"), 1);
    assert_eq!(
        log.delivered_through().unwrap(),
        None,
        "a planted row counts"
    );
    for stmt in [
        "UPDATE checkpoint_deliveries SET signature = 'x'",
        "DELETE FROM checkpoint_deliveries",
        "TRUNCATE checkpoint_deliveries",
    ] {
        refused(runtime(stmt), "42501", "");
        refused(db.sql(stmt), "P0001", "append-only");
    }
    refused(
        runtime("ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER"),
        "42501",
        "",
    );

    // The prune guard reads the rows that verify, not the caller's word: the caller says all
    // was delivered, the table says nothing was.
    let plan = log
        .prune_plan(PlanBound::Through(seq), &sink_limits(Some(u64::MAX)))
        .unwrap();
    assert_eq!(plan.guards.sink_delivered_through, None);
    assert_eq!(plan.guards.limited_by, Some("sink_behind"));

    // A delivery the node records: signed, read by every handle of the same sink only.
    assert!(log
        .record_delivery(DeliveryKind::Checkpoint, seq, &hash)
        .unwrap());
    assert!(
        !log.record_delivery(DeliveryKind::Checkpoint, seq, &hash)
            .unwrap(),
        "the same signed row twice"
    );
    assert_eq!(log.delivered_through().unwrap(), Some(seq));
    let other_node = PostgresAudit::open(&db.config, &lease.fence())
        .unwrap()
        .with_trusted_keys(&keys(&key))
        .with_delivery_sink("sink-a");
    assert_eq!(other_node.delivered_through().unwrap(), Some(seq));
    let plan = other_node
        .prune_plan(PlanBound::Through(seq), &sink_limits(None))
        .unwrap();
    assert_eq!(plan.guards.sink_delivered_through, Some(seq));
    let other_sink = PostgresAudit::open(&db.config, &lease.fence())
        .unwrap()
        .with_trusted_keys(&keys(&key))
        .with_delivery_sink("sink-b");
    assert_eq!(other_sink.delivered_through().unwrap(), None);
    // A handle that trusts another key only: the row does not count.
    let stranger = PostgresAudit::open(&db.config, &lease.fence())
        .unwrap()
        .with_trusted_keys(&keys(&issuer()))
        .with_delivery_sink("sink-a");
    assert_eq!(stranger.delivered_through().unwrap(), None);
    // A row for a seq and hash no checkpoint has is refused for the node too, and a node that
    // does not lead records nothing.
    assert!(log
        .record_delivery(DeliveryKind::Checkpoint, seq + 100, &hash)
        .is_err());
    let standby = PostgresAudit::open(&db.config, &attenuo_audit::Fence::new())
        .unwrap()
        .with_checkpointing(key.detached_signer(), 4)
        .with_delivery_sink("sink-a");
    assert!(matches!(
        standby.record_delivery(DeliveryKind::Checkpoint, seq, &hash),
        Err(AuditError::LeaderFenced { .. })
    ));
}

/// A delivery row signed with a key the keys file dropped counts only at or below that
/// key's ceiling: whoever holds the dropped key and the runtime credential can sign a row
/// for a newer checkpoint, and it moves nothing. Listed again, the key vouches for it.
#[test]
fn a_delivery_a_dropped_key_signs_later_counts_for_nothing() {
    let Some(db) = Bare::new("a_delivery_a_dropped_key_signs_later_counts_for_nothing") else {
        return;
    };
    let (dropped, current) = (issuer(), issuer());
    let (lease, log) = led_log(&db, "sink-a", &dropped);
    let me = lease.node_id().to_string();
    let (first, first_hash) = checkpointed(&log, 4);
    assert!(log
        .record_delivery(DeliveryKind::Checkpoint, first, &first_hash)
        .unwrap());
    log.set_checkpoint_signer(current.detached_signer())
        .unwrap();
    log.trust_checkpoint_keys(&keys(&current)).unwrap();
    assert_eq!(
        log.checkpoint_trust().ceiling(&dropped.key_id()),
        Some(first)
    );
    let (newer, newer_hash) = checkpointed(&log, first + 4);
    let row = attenuo_audit::postgres::Delivery::signed(
        DeliveryKind::Checkpoint,
        newer,
        &newer_hash,
        "sink-a",
        &dropped.detached_signer(),
    )
    .unwrap();
    db.sql(&format!(
        "INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, node_id, kid, \
         signature, delivered_at) VALUES ('checkpoint', {newer}, '{newer_hash}', 'sink-a', 1, \
         '{me}', '{}', '{}', now())",
        row.kid, row.signature
    ))
    .unwrap();
    assert_eq!(log.delivered_through().unwrap(), Some(first));
    log.trust_checkpoint_keys(&crate::audit::keys_of(&[&dropped, &current]))
        .unwrap();
    assert_eq!(log.delivered_through().unwrap(), Some(newer));
}

/// Rows that do not verify (the runtime login can insert them) in front of the newest
/// verified delivery hide it up to [`DELIVERY_SCAN_MAX`] of them; at that many the read
/// fails closed (finding C2): `delivered_through` and the rollback check's view are errors,
/// never "nothing delivered", which would skip the rollback check's stale-reference guards.
#[test]
fn delivery_rows_that_do_not_verify_cannot_hide_a_delivery() {
    use attenuo_audit::postgres::DELIVERY_SCAN_MAX;
    let Some(db) = Bare::new("delivery_rows_that_do_not_verify_cannot_hide_a_delivery") else {
        return;
    };
    let key = issuer();
    let (lease, log) = led_log(&db, "sink-a", &key);
    let me = lease.node_id().to_string();
    let (first, first_hash) = checkpointed(&log, 4);
    assert!(log
        .record_delivery(DeliveryKind::Checkpoint, first, &first_hash)
        .unwrap());
    let (newer, newer_hash) = checkpointed(&log, first + 4);
    let junk = |from: i64, to: i64| {
        db.sql(&format!(
            "INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, node_id, kid, \
             signature, delivered_at) SELECT 'checkpoint', {newer}, '{newer_hash}', 'sink-a', 1, \
             '{me}', '{}', 'junk' || i, now() FROM generate_series({from}, {to}) i",
            key.detached_signer().kid()
        ))
        .unwrap();
    };
    junk(1, DELIVERY_SCAN_MAX - 1);
    assert_eq!(log.delivered_through().unwrap(), Some(first));
    assert_eq!(log.rollback_view(None).unwrap().delivered_seq, Some(first));
    junk(DELIVERY_SCAN_MAX, DELIVERY_SCAN_MAX);
    let e = log.delivered_through().unwrap_err().to_string();
    assert!(e.contains("do not verify"), "{e}");
    let e = log.rollback_view(None).unwrap_err().to_string();
    assert!(e.contains("do not verify"), "{e}");
    // The prune guard fails closed too.
    assert!(log
        .prune_plan(PlanBound::Through(first), &sink_limits(None))
        .is_err());
}

/// The lease judges the replication settings at every tick: `synchronous` without a
/// standby named is refused (the node does not lead), and a leader whose standby names are
/// emptied lets its lease go at the next tick; `synchronous_commit = off` is refused in every
/// mode; `async_accepted` leads with a warning.
#[test]
fn the_lease_does_not_lead_on_refused_replication_settings() {
    let Some(db) = Bare::new("the_lease_does_not_lead_on_refused_replication_settings") else {
        return;
    };
    let mut config = db.config.clone();
    config.replication = Some(ReplicationMode::Synchronous);
    let lease_of = |config: &attenuo_audit::PostgresConfig| {
        let mut c = attenuo_audit::LeaderConfig::new("a");
        c.ttl = std::time::Duration::from_secs(30);
        attenuo_audit::LeaderLease::new(config, c).unwrap()
    };
    let mut lease = lease_of(&config);
    // The test server has no synchronous standby named (the CI service has none): refused.
    lease.override_settings_for_tests(Some(("on".into(), String::new())));
    assert!(matches!(
        lease.tick(),
        Err(AuditError::ReplicationRefused(_))
    ));
    assert!(lease.fence().epoch().is_none());
    let report = lease.replication_report().unwrap().clone();
    assert!(report
        .refusal
        .as_deref()
        .unwrap()
        .contains("synchronous_standby_names"));
    assert_eq!(db.value("SELECT epoch FROM cluster_epoch"), 0);

    // Named: it leads (a warning, since none is in sync now).
    lease.override_settings_for_tests(Some(("on".into(), "s1".into())));
    assert_eq!(lease.tick().unwrap(), leader(1));
    let report = lease.replication_report().unwrap();
    assert!(report.refusal.is_none());
    assert!(report.warning.is_some());
    // Emptied at runtime: the next tick refuses, the fence holds nothing and the lease is let
    // go, so a standby takes over at once.
    lease.override_settings_for_tests(Some(("on".into(), String::new())));
    assert!(matches!(
        lease.tick(),
        Err(AuditError::ReplicationRefused(_))
    ));
    assert!(lease.fence().epoch().is_none());
    assert_eq!(
        db.value("SELECT count(*) FROM cluster_lease WHERE lease_until = '-infinity'"),
        1
    );
    // Restored: it leads again.
    lease.override_settings_for_tests(Some(("remote_apply".into(), "ANY 1 (s1)".into())));
    assert!(matches!(lease.tick().unwrap(), LeaderRole::Leader { .. }));
    lease.step_down().unwrap();

    // `off` is refused in every mode, `async_accepted` warns.
    for mode in [ReplicationMode::Storage, ReplicationMode::AsyncAccepted] {
        let mut c = db.config.clone();
        c.replication = Some(mode);
        let mut l = lease_of(&c);
        l.override_settings_for_tests(Some(("off".into(), "s1".into())));
        assert!(
            matches!(l.tick(), Err(AuditError::ReplicationRefused(_))),
            "{mode}"
        );
        l.override_settings_for_tests(None);
        assert!(
            matches!(l.tick().unwrap(), LeaderRole::Leader { .. }),
            "{mode}"
        );
        let warned = l.replication_report().unwrap().warning.is_some();
        assert_eq!(warned, mode == ReplicationMode::AsyncAccepted, "{mode}");
        l.step_down().unwrap();
    }
}

/// The cheap rollback check: a head moved back (rows lost as a failover to a standby that was
/// behind loses them, made here by the schema's owner with the triggers off) is found at the
/// next tick by the leader and by a standby that saw the head, and they stay down for good;
/// a node that never saw the lost rows does not find it (the full check is for that).
#[test]
fn a_head_that_moved_back_stops_every_node_that_saw_it() {
    let Some(db) = Bare::new("a_head_that_moved_back_stops_every_node_that_saw_it") else {
        return;
    };
    let key = issuer();
    let (mut lease, log) = led_log(&db, "sink-a", &key);
    let mut standby = db.lease("b", 30_000, 1_000, 1_000);
    for i in 0..6 {
        log.append(record(i)).unwrap();
    }
    assert_eq!(lease.tick().unwrap(), leader(1));
    assert!(matches!(
        standby.tick().unwrap(),
        LeaderRole::Standby { .. }
    ));
    assert_eq!(lease.head_seen().map(|h| h.0), Some(6));
    assert_eq!(standby.head_seen().map(|h| h.0), Some(6));
    // The database loses its newest rows.
    db.sql(
        "SET session_replication_role = replica; \
         CREATE TABLE lost_audit AS SELECT * FROM audit WHERE seq > 3; \
         CREATE TABLE lost_checkpoints AS SELECT * FROM checkpoints WHERE seq > 3; \
         DELETE FROM checkpoints WHERE seq > 3; DELETE FROM audit WHERE seq > 3; \
         UPDATE audit_head SET seq = 3, entry_hash = (SELECT entry_hash FROM audit WHERE seq = 3); \
         SET session_replication_role = origin",
    )
    .unwrap();
    match lease.tick() {
        Err(AuditError::RollbackDetected(why)) => assert!(why.contains("moved back"), "{why}"),
        other => panic!("a rollback must be found: {other:?}"),
    }
    assert!(lease.fence().epoch().is_none());
    assert!(lease.rollback().is_some());
    // The standby that saw the head finds it too and never takes over.
    db.run_out();
    assert!(matches!(
        standby.tick(),
        Err(AuditError::RollbackDetected(_))
    ));
    // For good: the next tick refuses again, before it reads anything, even once the lost
    // rows are put back (a node does not trust this database again until it restarts).
    db.sql(
        "SET session_replication_role = replica; \
         INSERT INTO audit SELECT * FROM lost_audit; \
         INSERT INTO checkpoints SELECT * FROM lost_checkpoints; \
         UPDATE audit_head SET seq = 6, entry_hash = (SELECT entry_hash FROM audit WHERE seq = 6); \
         SET session_replication_role = origin",
    )
    .unwrap();
    assert!(matches!(lease.tick(), Err(AuditError::RollbackDetected(_))));
    assert!(
        log.append(record(99)).is_err(),
        "a stopped node appends nothing"
    );
    assert!(matches!(
        standby.tick(),
        Err(AuditError::RollbackDetected(_))
    ));
    assert_eq!(db.value("SELECT epoch FROM cluster_epoch"), 1);
    // A node that never saw the lost rows takes over: only the full check finds it then.
    let mut fresh = db.lease("c", 30_000, 1_000, 1_000);
    assert_eq!(fresh.tick().unwrap(), leader(2));
}

/// After the lease's connection broke, the server's full check runs before the new one is
/// used: while it cannot be made, the node renews nothing; once it passes, the node leads
/// again; a rollback it finds stops the node for good.
#[test]
fn the_full_check_runs_before_a_new_lease_connection_is_used() {
    let Some(db) = Bare::new("the_full_check_runs_before_a_new_lease_connection_is_used") else {
        return;
    };
    let mut lease = db.lease("a", 30_000, 1_000, 1_000);
    assert_eq!(lease.tick().unwrap(), leader(1));
    let calls = Arc::new(AtomicU32::new(0));
    let answer = Arc::new(AtomicU32::new(0)); // 0 ok, 1 unavailable, 2 rollback
    {
        let calls = calls.clone();
        let answer = answer.clone();
        lease.set_reconnect_check(Box::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            match answer.load(Ordering::SeqCst) {
                0 => Ok(()),
                1 => Err(RollbackVerdict::Unavailable("the sink is down".into())),
                _ => Err(RollbackVerdict::Rollback(
                    "the head is behind the sink".into(),
                )),
            }
        }));
    }
    // Renewals on the same connection: no check.
    assert_eq!(lease.tick().unwrap(), leader(1));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // End the lease's backend and wait until it is gone. The next tick sees the connection
    // closed and opens a new one; if the close has not reached the client yet, that tick
    // fails on the old connection and the one after opens a new one.
    let kill = |lease: &mut attenuo_audit::LeaderLease| {
        let pid = lease.backend_pid().unwrap();
        db.sql(&format!("SELECT pg_terminate_backend({pid})"))
            .unwrap();
        assert!(crate::eventually(|| db.value(&format!(
            "SELECT count(*) FROM pg_stat_activity WHERE pid = {pid}"
        )) == 0));
    };
    // Tick until a new connection was checked; every tick until then fails. The last answer.
    let tick_to_check = |lease: &mut attenuo_audit::LeaderLease| {
        let before = calls.load(Ordering::SeqCst);
        for _ in 0..2 {
            let out = lease.tick();
            if calls.load(Ordering::SeqCst) > before {
                return out;
            }
            assert!(out.is_err(), "{out:?}");
        }
        panic!("no new connection was checked");
    };
    kill(&mut lease);
    answer.store(1, Ordering::SeqCst);
    let opened = lease.connections_opened();
    let out = tick_to_check(&mut lease);
    assert!(out.is_err(), "{out:?}");
    assert_eq!(
        lease.connections_opened(),
        opened,
        "the new connection was used"
    );
    answer.store(0, Ordering::SeqCst);
    assert_eq!(lease.tick().unwrap(), leader(1));
    assert!(lease.connections_opened() > opened);
    // Again, and this time the check finds a rollback: down for good.
    kill(&mut lease);
    answer.store(2, Ordering::SeqCst);
    assert!(matches!(
        tick_to_check(&mut lease),
        Err(AuditError::RollbackDetected(_))
    ));
    answer.store(0, Ordering::SeqCst);
    assert!(matches!(lease.tick(), Err(AuditError::RollbackDetected(_))));
    assert!(lease.fence().epoch().is_none());
}

/// Finding C4: when the connection a tick opens again finds a new timeline (a standby was
/// promoted), the full check runs again before that tick's transaction, not at the next
/// tick: the check the tick ran first was made before the connection showed the promotion.
#[test]
fn a_new_timeline_found_by_a_new_connection_is_checked_before_it_is_used() {
    let Some(db) =
        Bare::new("a_new_timeline_found_by_a_new_connection_is_checked_before_it_is_used")
    else {
        return;
    };
    let mut lease = db.lease("a", 30_000, 1_000, 1_000);
    assert_eq!(lease.tick().unwrap(), leader(1));
    let Some(timeline) = lease.timeline() else {
        eprintln!("skipped: this login may not read the timeline");
        return;
    };
    // The answers of the check, one per run, then `Ok` for good.
    let answers: Arc<std::sync::Mutex<Vec<u32>>> = Arc::default();
    let calls = Arc::new(AtomicU32::new(0));
    {
        let (answers, calls) = (answers.clone(), calls.clone());
        lease.set_reconnect_check(Box::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            let next = answers.lock().unwrap().pop().unwrap_or(0);
            match next {
                0 => Ok(()),
                1 => Err(RollbackVerdict::Unavailable("the sink is down".into())),
                _ => Err(RollbackVerdict::Rollback(
                    "the head is behind the sink".into(),
                )),
            }
        }));
    }
    // The check before the tick passes; the new connection then finds another timeline, and
    // the check it owes cannot be made: the tick renews nothing.
    *answers.lock().unwrap() = vec![1, 0];
    lease.reconnect_from_timeline_for_tests(Some(timeline + 1));
    let out = lease.tick();
    assert!(matches!(out, Err(AuditError::Storage(_))), "{out:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    // Once it can, the node leads again on that connection.
    assert_eq!(lease.tick().unwrap(), leader(1));
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    // Again, and the second check finds a rollback: down in that tick, for good.
    *answers.lock().unwrap() = vec![2, 0];
    lease.reconnect_from_timeline_for_tests(Some(timeline + 1));
    assert!(matches!(lease.tick(), Err(AuditError::RollbackDetected(_))));
    assert_eq!(calls.load(Ordering::SeqCst), 5);
    assert!(lease.fence().epoch().is_none());
}

/// Finding C5: a plain write of the store (here a delivery row) whose `COMMIT` came with the
/// not-replicated warning answers `OutcomeUnknown`, as an append does: the row is in the
/// primary and a caller must keep what the write did. Before, it was a plain storage error,
/// which reads as "nothing written".
#[test]
fn a_plain_write_not_replicated_is_outcome_unknown() {
    let Some(db) = Bare::new("a_plain_write_not_replicated_is_outcome_unknown") else {
        return;
    };
    let key = issuer();
    let (_lease, log) = led_log(&db, "sink-a", &key);
    let (seq, hash) = checkpointed(&log, 4);
    log.store()
        .fail_next_write_commit(CommitFault::NotReplicated);
    match log.record_delivery(DeliveryKind::Checkpoint, seq, &hash) {
        Err(AuditError::OutcomeUnknown { found: false }) => {}
        other => panic!("outcome unknown expected: {other:?}"),
    }
    assert_eq!(
        log.delivered_through().unwrap(),
        Some(seq),
        "the row landed"
    );
}

/// A `COMMIT` that came with a warning (Postgres sends one when it stopped waiting for a
/// synchronous standby) is outcome-unknown: the record is in the log, the caller is denied.
#[test]
fn a_commit_with_the_not_replicated_warning_is_outcome_unknown() {
    let Some(db) = Bare::new("a_commit_with_the_not_replicated_warning_is_outcome_unknown") else {
        return;
    };
    let key = issuer();
    let (_lease, log) = led_log(&db, "sink-a", &key);
    log.append(record(1)).unwrap();
    log.fail_next_commit(CommitFault::NotReplicated, true);
    let r = record(2);
    let id = r.id;
    match log.append(r) {
        Err(AuditError::OutcomeUnknown { found }) => assert!(found),
        other => panic!("outcome unknown expected: {other:?}"),
    }
    assert_eq!(log.len().unwrap(), 2);
    assert_eq!(log.entry_at(2).unwrap().unwrap().record.id, id);
}

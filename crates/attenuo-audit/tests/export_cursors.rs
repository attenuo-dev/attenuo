//! The cursors of the audit export (`[[audit.export]]`, ADR-0036): registration and
//! activation, the in-flight marker, commits that never move back, the `export_behind` prune
//! guard and plan bound, `max_lag_records` drop accounting inside the prune, and the gap an
//! inactive sink finds after a prune.

mod common;

use attenuo_audit::{
    AuditError, AuditExportCursors, AuditLog, AuditRetention, AuditSink, ExportProgress,
    ExportSinkSpec, ExportStart, PlanBound, PruneGuard, PruneLimits, SqliteAudit, PRUNE_TOOL,
};
use attenuo_core::{Decision, DecisionRecord, RecordKind, ToolCall};
use attenuo_token::{Issuer, IssuerConfig};
use common::{record, t0};
use serde_json::Value;
use time::{Duration, OffsetDateTime};

fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    })
}

fn now() -> OffsetDateTime {
    t0() + Duration::days(200)
}

fn limits() -> PruneLimits {
    PruneLimits {
        min_age: Duration::days(90),
        sink: None,
        now: now(),
    }
}

fn prune_record(arguments: &Value) -> DecisionRecord {
    let call = ToolCall::new("attenuo", PRUNE_TOOL, arguments.clone());
    let mut r = record(0);
    r.at = now();
    r.kind = RecordKind::Admin;
    r.chain_id = None;
    r.decision = Decision::Allow;
    r.reason = "admin_action".into();
    r.server = "attenuo".into();
    r.tool = call.tool.clone();
    r.arguments_digest = call.arguments_digest();
    r
}

fn log_of(issuer: &Issuer, every: u64, n: usize) -> SqliteAudit {
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), every);
    for i in 0..n {
        log.append(record(i)).unwrap();
        // Checkpoints are signed after the commit: wait for each one, so every boundary
        // gets its own.
        log.settle_checkpoints().unwrap();
    }
    log
}

fn spec(name: &str, lag: Option<u64>, start: ExportStart) -> ExportSinkSpec {
    ExportSinkSpec {
        name: name.into(),
        max_lag_records: lag,
        start,
    }
}

fn hash_at(log: &SqliteAudit, seq: u64) -> String {
    log.entry_at(seq).unwrap().unwrap().entry_hash
}

fn commit(log: &SqliteAudit, name: &str, after: u64, through: u64) {
    log.export_commit(
        name,
        &ExportProgress {
            after,
            through,
            through_hash: hash_at(log, through),
            last_sent: Some(through),
        },
        now(),
    )
    .unwrap();
}

fn refused_with(r: Result<attenuo_audit::PruneOutcome, AuditError>) -> PruneGuard {
    match r {
        Err(AuditError::PruneRefused { guard, .. }) => guard,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn registration_creates_rows_where_start_says_and_marks_the_others_inactive() {
    let issuer = issuer();
    let log = log_of(&issuer, 5, 12);
    let rows = log
        .export_register(
            &[
                spec("all", None, ExportStart::Beginning),
                spec("new", Some(100), ExportStart::Now),
            ],
            now(),
        )
        .unwrap();
    assert_eq!(rows.len(), 2);
    let all = log.export_cursor("all").unwrap().unwrap();
    assert_eq!((all.delivered_seq, all.delivered_hash), (0, None));
    assert!(all.active);
    let new = log.export_cursor("new").unwrap().unwrap();
    assert_eq!(new.delivered_seq, 12);
    assert_eq!(new.delivered_hash, Some(hash_at(&log, 12)));
    assert_eq!(new.max_lag_records, Some(100));

    // A second start without `new`: its row is kept, inactive; `start` of an existing row is
    // not read again.
    commit(&log, "all", 0, 4);
    log.export_register(&[spec("all", Some(3), ExportStart::Now)], now())
        .unwrap();
    let all = log.export_cursor("all").unwrap().unwrap();
    assert_eq!(all.delivered_seq, 4);
    assert_eq!(all.max_lag_records, Some(3));
    assert!(!log.export_cursor("new").unwrap().unwrap().active);
    assert!(log.export_cursor("ghost").unwrap().is_none());
}

#[test]
fn a_commit_moves_the_cursor_forward_only_and_clears_the_inflight_marker() {
    let issuer = issuer();
    let log = log_of(&issuer, 5, 10);
    log.export_register(&[spec("s", None, ExportStart::Beginning)], now())
        .unwrap();
    log.export_mark_inflight("s", 6).unwrap();
    assert_eq!(
        log.export_cursor("s").unwrap().unwrap().inflight_through,
        Some(6)
    );
    commit(&log, "s", 0, 6);
    let c = log.export_cursor("s").unwrap().unwrap();
    assert_eq!((c.delivered_seq, c.last_sent_seq), (6, 6));
    assert_eq!(c.inflight_through, None);
    assert!(c.delivered_at.is_some());
    // A late commit of an older batch does not move it back.
    log.export_commit(
        "s",
        &ExportProgress {
            after: 0,
            through: 3,
            through_hash: hash_at(&log, 3),
            last_sent: Some(3),
        },
        now(),
    )
    .unwrap();
    let c = log.export_cursor("s").unwrap().unwrap();
    assert_eq!((c.delivered_seq, c.last_sent_seq), (6, 6));
    // A batch the filter emptied moves the cursor but not `last_sent_seq`.
    log.export_commit(
        "s",
        &ExportProgress {
            after: 6,
            through: 9,
            through_hash: hash_at(&log, 9),
            last_sent: None,
        },
        now(),
    )
    .unwrap();
    let c = log.export_cursor("s").unwrap().unwrap();
    assert_eq!((c.delivered_seq, c.last_sent_seq), (9, 6));
    assert!(matches!(
        log.export_mark_inflight("ghost", 1),
        Err(AuditError::Storage(_))
    ));
}

/// The in-flight marker is committed: a store opened again on the file sees it, which is
/// how a restart learns that a batch may have arrived before its commit.
#[test]
fn the_inflight_marker_survives_a_reopen() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    {
        let log = SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 5);
        for i in 0..8 {
            log.append(record(i)).unwrap();
        }
        log.export_register(&[spec("s", None, ExportStart::Beginning)], now())
            .unwrap();
        log.export_mark_inflight("s", 8).unwrap();
        // The process stops here, after the send and before the commit.
    }
    let log = SqliteAudit::open(&path).unwrap();
    let c = log.export_cursor("s").unwrap().unwrap();
    assert_eq!((c.delivered_seq, c.inflight_through), (0, Some(8)));
}

/// On a file with `durability = "normal"` (commits not synced), marking a batch in flight
/// syncs the WAL before it returns, so the batch is on disk before it is sent; the sync holds
/// no lock (an append from another thread does not wait for it, which a test cannot time
/// reliably, so only the sync itself is checked here).
#[test]
fn marking_a_batch_in_flight_syncs_the_wal() {
    use std::sync::atomic::Ordering;
    let dir = tempfile::tempdir().unwrap();
    let log = SqliteAudit::open(dir.path().join("audit.sqlite")).unwrap();
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    log.export_register(&[spec("s", None, ExportStart::Beginning)], now())
        .unwrap();
    let before = attenuo_audit::EXPORT_SYNCS.load(Ordering::SeqCst);
    log.export_mark_inflight("s", 3).unwrap();
    assert!(
        attenuo_audit::EXPORT_SYNCS.load(Ordering::SeqCst) > before,
        "the WAL is synced before the batch is sent"
    );
    // An unknown sink is refused before anything is synced or sent.
    assert!(log.export_mark_inflight("nope", 3).is_err());
}

/// The sync fails closed, and only a sync that was made counts: a sync that fails (the test
/// hook) is an error from the mark, so the batch is not sent, and so is a WAL file that is
/// missing, which an open store in WAL mode always has.
#[test]
fn a_sync_that_cannot_be_made_is_an_error_and_is_not_counted() {
    use std::sync::atomic::Ordering;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    let log = SqliteAudit::open(&path).unwrap();
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    log.export_register(&[spec("s", None, ExportStart::Beginning)], now())
        .unwrap();
    log.fail_export_syncs(true);
    let before = attenuo_audit::EXPORT_SYNCS.load(Ordering::SeqCst);
    let e = log.export_mark_inflight("s", 3).unwrap_err();
    assert!(e.to_string().contains("cannot sync the WAL"), "{e}");
    log.fail_export_syncs(false);
    log.export_mark_inflight("s", 3).unwrap();
    // Other tests of this binary may sync meanwhile; this one made exactly one more.
    assert!(attenuo_audit::EXPORT_SYNCS.load(Ordering::SeqCst) > before);

    let mut wal = path.clone().into_os_string();
    wal.push("-wal");
    std::fs::remove_file(&wal).unwrap();
    let e = log.export_mark_inflight("s", 3).unwrap_err();
    assert!(e.to_string().contains("cannot sync the WAL"), "{e}");
}

/// Each sink's blind key is 32 random bytes made with its row: kept across a reopen, not the
/// same for two sinks, and in no field of the cursor row the status shows.
#[test]
fn the_blind_key_is_made_once_per_sink_and_kept() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    let (a, b) = {
        let log = SqliteAudit::open(&path).unwrap();
        log.export_register(
            &[
                spec("a", None, ExportStart::Beginning),
                spec("b", None, ExportStart::Now),
            ],
            now(),
        )
        .unwrap();
        let a = log.export_blind_key("a").unwrap().unwrap();
        let b = log.export_blind_key("b").unwrap().unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0; 32]);
        assert!(log.export_blind_key("ghost").unwrap().is_none());
        let shown = serde_json::to_string(&log.export_cursors().unwrap()).unwrap();
        assert!(!shown.contains("blind"), "{shown}");
        (a, b)
    };
    let log = SqliteAudit::open(&path).unwrap();
    log.export_register(
        &[
            spec("a", None, ExportStart::Beginning),
            spec("b", None, ExportStart::Now),
        ],
        now(),
    )
    .unwrap();
    assert_eq!(log.export_blind_key("a").unwrap(), Some(a));
    assert_eq!(log.export_blind_key("b").unwrap(), Some(b));
}

#[test]
fn a_prune_waits_for_every_active_sink_and_the_plan_says_so() {
    let issuer = issuer();
    let log = log_of(&issuer, 5, 20);
    log.export_register(
        &[
            spec("fast", None, ExportStart::Beginning),
            spec("slow", None, ExportStart::Beginning),
        ],
        now(),
    )
    .unwrap();
    commit(&log, "fast", 0, 20);
    commit(&log, "slow", 0, 7);
    assert_eq!(
        refused_with(log.prune_through(10, None, &limits(), prune_record)),
        PruneGuard::ExportBehind
    );
    let plan = log.prune_plan(PlanBound::Through(20), &limits()).unwrap();
    assert_eq!(plan.through, Some(5));
    assert_eq!(plan.guards.limited_by, Some("export_behind"));
    // Nothing was written by the refusal.
    assert_eq!(log.pruned_through().unwrap(), None);
    // Once the slow sink has delivered, the prune goes through and drops nothing.
    commit(&log, "slow", 7, 15);
    log.prune_through(10, None, &limits(), prune_record)
        .unwrap();
    for name in ["fast", "slow"] {
        let c = log.export_cursor(name).unwrap().unwrap();
        assert_eq!(c.dropped_total, 0, "{name}");
    }
    // An inactive sink holds nothing back.
    log.export_register(&[spec("fast", None, ExportStart::Beginning)], now())
        .unwrap();
    log.prune_step(1000).unwrap();
    log.prune_through(20, None, &limits(), prune_record)
        .unwrap();
}

#[test]
fn max_lag_records_lets_a_prune_drop_and_the_drop_is_recorded() {
    let issuer = issuer();
    let log = log_of(&issuer, 5, 30);
    log.export_register(&[spec("lagging", Some(10), ExportStart::Beginning)], now())
        .unwrap();
    commit(&log, "lagging", 0, 3);
    // Head 30, lag 10: the sink lets a prune reach seq 20, not 25.
    assert_eq!(
        refused_with(log.prune_through(25, None, &limits(), prune_record)),
        PruneGuard::ExportBehind
    );
    let plan = log.prune_plan(PlanBound::Through(30), &limits()).unwrap();
    assert_eq!(plan.through, Some(20));
    log.prune_through(20, None, &limits(), prune_record)
        .unwrap();
    let c = log.export_cursor("lagging").unwrap().unwrap();
    assert_eq!(c.delivered_seq, 20);
    assert_eq!(
        c.delivered_hash,
        Some(log.newest_anchor().unwrap().unwrap().anchor.through_hash)
    );
    assert_eq!((c.dropped_total, c.pending_dropped), (17, 17));
    let drop = c.last_drop.unwrap();
    assert_eq!((drop.from, drop.through), (4, 20));
    assert_eq!(c.last_sent_seq, 3);

    // The next record sent carries the count, and the commit clears it.
    commit(&log, "lagging", 20, 22);
    let c = log.export_cursor("lagging").unwrap().unwrap();
    assert_eq!((c.dropped_total, c.pending_dropped), (17, 0));
}

/// A commit for a batch read before a prune moved the cursor keeps the drop's count for
/// the next record: the batch could not have carried it.
#[test]
fn a_commit_raced_by_a_prune_keeps_the_pending_drop() {
    let issuer = issuer();
    let log = log_of(&issuer, 5, 30);
    log.export_register(&[spec("s", Some(0), ExportStart::Beginning)], now())
        .unwrap();
    // The batch 1..=12 was read and is in flight when a prune through 20 commits.
    log.export_mark_inflight("s", 12).unwrap();
    log.prune_through(20, None, &limits(), prune_record)
        .unwrap();
    commit_after(&log, "s", 0, 12, Some(12));
    let c = log.export_cursor("s").unwrap().unwrap();
    assert_eq!(c.delivered_seq, 20);
    assert_eq!(c.pending_dropped, 20);
    assert_eq!(c.last_sent_seq, 12);
}

fn commit_after(log: &SqliteAudit, name: &str, after: u64, through: u64, sent: Option<u64>) {
    log.export_commit(
        name,
        &ExportProgress {
            after,
            through,
            through_hash: "0".repeat(64),
            last_sent: sent,
        },
        now(),
    )
    .unwrap();
}

#[test]
fn an_inactive_sink_finds_its_gap_after_a_prune() {
    let issuer = issuer();
    let log = log_of(&issuer, 5, 20);
    log.export_register(&[spec("s", None, ExportStart::Beginning)], now())
        .unwrap();
    commit(&log, "s", 0, 2);
    // Taken out of the configuration: it holds nothing back.
    log.export_register(&[], now()).unwrap();
    log.prune_through(15, None, &limits(), prune_record)
        .unwrap();
    let c = log.export_cursor("s").unwrap().unwrap();
    assert_eq!((c.delivered_seq, c.dropped_total), (2, 0));
    // Put back: the gap is counted before anything is sent.
    log.export_register(&[spec("s", None, ExportStart::Beginning)], now())
        .unwrap();
    assert_eq!(log.export_skip_pruned("s", now()).unwrap(), Some((3, 15)));
    let c = log.export_cursor("s").unwrap().unwrap();
    assert_eq!(
        (c.delivered_seq, c.dropped_total, c.pending_dropped),
        (15, 13, 13)
    );
    assert_eq!(log.export_skip_pruned("s", now()).unwrap(), None);
    // A new sink on a pruned log starts at its first retained record, with nothing dropped.
    log.export_register(&[spec("late", None, ExportStart::Beginning)], now())
        .unwrap();
    let late = log.export_cursor("late").unwrap().unwrap();
    assert_eq!((late.delivered_seq, late.dropped_total), (15, 0));
    let first = log.range(16, 1).unwrap();
    assert_eq!(late.delivered_hash, Some(first[0].prev_hash.clone()));
}

/// A sink taken out of the configuration while a prune passes its cursor, put back, and
/// pruned past again before its first step: the second prune counts every record after its
/// cursor, those the first prune removed included.
#[test]
fn a_sink_put_back_and_pruned_again_before_its_first_step_counts_the_whole_gap() {
    let issuer = issuer();
    let log = log_of(&issuer, 5, 20);
    log.export_register(&[spec("s", Some(0), ExportStart::Beginning)], now())
        .unwrap();
    commit(&log, "s", 0, 2);
    log.export_register(&[], now()).unwrap();
    log.prune_through(10, None, &limits(), prune_record)
        .unwrap();
    log.prune_step(1000).unwrap();
    log.export_register(&[spec("s", Some(0), ExportStart::Beginning)], now())
        .unwrap();
    log.prune_through(15, None, &limits(), prune_record)
        .unwrap();
    let c = log.export_cursor("s").unwrap().unwrap();
    assert_eq!(
        (c.delivered_seq, c.dropped_total, c.pending_dropped),
        (15, 13, 13)
    );
    let drop = c.last_drop.unwrap();
    assert_eq!((drop.from, drop.through), (3, 15));
    assert_eq!(log.export_skip_pruned("s", now()).unwrap(), None);
}

/// A restore of an older backup (`attenuo audit backup`, docs/guides/backup-restore.md)
/// brings back the cursors and blind keys of that time, with the log. The sink then sends
/// again every record after the backup's cursor (records the receiver had already, with the
/// same hashes), the restored server's new records reuse seqs the receiver holds with other
/// hashes, the blind key is the one in the backup, and a prune is held back by the restored
/// cursor even though the lost history had delivered further.
#[test]
fn a_restored_backup_brings_back_the_cursor_and_the_blind_key_of_its_time() {
    let issuer = issuer();
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let log = SqliteAudit::open(&db)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 5);
    for i in 0..12 {
        log.append(record(i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    log.export_register(&[spec("siem", None, ExportStart::Beginning)], now())
        .unwrap();
    commit(&log, "siem", 0, 8);
    log.export_mark_inflight("siem", 10).unwrap();
    let key = log.export_blind_key("siem").unwrap().unwrap();

    let copy = dir.path().join("backup.sqlite");
    let report = attenuo_audit::backup(&db, &copy).unwrap();
    assert!(report.consistent(), "{:?}", report.checkpoint_problems);
    let cursor_table = report
        .state
        .tables
        .iter()
        .find(|t| t.name == "audit_export_cursors")
        .expect("the backup's report lists the cursor table");
    assert_eq!(cursor_table.rows, 1);

    // The lost history: the sink delivers everything, more records are written.
    commit(&log, "siem", 8, 12);
    for i in 12..15 {
        log.append(record(i)).unwrap();
    }
    commit(&log, "siem", 12, 15);
    let lost: Vec<String> = (1..=15).map(|s| hash_at(&log, s)).collect();
    drop(log);

    // The restore: the backup's file, the same sink configured.
    let restored_db = dir.path().join("restored.sqlite");
    std::fs::copy(&copy, &restored_db).unwrap();
    let restored = SqliteAudit::open(&restored_db)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 5);
    restored
        .export_register(&[spec("siem", None, ExportStart::Beginning)], now())
        .unwrap();
    let c = restored.export_cursor("siem").unwrap().unwrap();
    assert_eq!(c.delivered_seq, 8);
    assert_eq!(c.inflight_through, Some(10));
    assert_eq!(restored.export_blind_key("siem").unwrap().unwrap(), key);

    // Sent again: seq 9 to 12, the same records with the same hashes.
    let again = restored.range(9, 100).unwrap();
    assert_eq!(
        again.iter().map(|e| e.seq).collect::<Vec<_>>(),
        vec![9, 10, 11, 12]
    );
    for e in &again {
        assert_eq!(e.entry_hash, lost[usize::try_from(e.seq).unwrap() - 1]);
    }
    // A new record reuses seq 13 with another hash.
    restored.append(record(100)).unwrap();
    assert_ne!(hash_at(&restored, 13), lost[12]);

    // The prune guard follows the restored cursor (8), not what was delivered before.
    assert_eq!(
        refused_with(restored.prune_through(10, None, &limits(), prune_record)),
        PruneGuard::ExportBehind
    );
    commit(&restored, "siem", 8, 13);
    restored
        .prune_through(10, None, &limits(), prune_record)
        .unwrap();

    // A sink under a new name gets a key of its own.
    restored
        .export_register(
            &[
                spec("siem", None, ExportStart::Beginning),
                spec("siem-2", None, ExportStart::Now),
            ],
            now(),
        )
        .unwrap();
    assert_ne!(restored.export_blind_key("siem-2").unwrap().unwrap(), key);
}

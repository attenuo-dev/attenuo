//! Plan item 9 (export): the cursors of `[[audit.export]]` (ADR-0036) as every backend with a
//! signed log must keep them. Registration places a new row where its `start` says and marks
//! the others inactive; a commit moves the cursor forward only, so a stale commit (of a batch
//! older than the cursor) changes nothing; a commit raced by a prune keeps the drop's count;
//! the prune hold is the most lagging active sink, never past the head; an inactive sink finds
//! the gap a prune left once it is put back; the blind key is made once per sink.

use attenuo_audit::{
    AuditError, ExportProgress, ExportSinkSpec, ExportStart, PlanBound, PruneGuard,
    TenantAuditStore,
};

use crate::cases::signed_log::{
    expect_of, fill_signed, guard, head, limits, now, prune, signed, DIGEST,
};
use crate::factory::Factory;

fn spec(name: &str, lag: Option<u64>, start: ExportStart) -> ExportSinkSpec {
    ExportSinkSpec {
        name: name.into(),
        max_lag_records: lag,
        start,
    }
}

fn hash_at(log: &dyn TenantAuditStore, seq: u64) -> String {
    log.entry_at(seq).unwrap().unwrap().entry_hash
}

/// Commit the batch `after+1..=through` of sink `name`, every record of it sent.
fn commit(log: &dyn TenantAuditStore, name: &str, after: u64, through: u64) {
    let p = ExportProgress {
        after,
        through,
        through_hash: hash_at(log, through),
        last_sent: Some(through),
    };
    log.export_commit(name, &p, now()).unwrap();
}

fn delivered(log: &dyn TenantAuditStore, name: &str) -> u64 {
    log.export_cursor(name).unwrap().unwrap().delivered_seq
}

pub fn register_places_new_rows_and_deactivates_the_rest(f: &dyn Factory) {
    let name = f.name();
    let (_, _, db) = signed(f, 5);
    let log = db.audit();
    fill_signed(log, 0, 12);
    assert_eq!(log.export_head().unwrap(), 12, "{name}");
    assert_eq!(log.export_head().unwrap(), head(log), "{name}");
    let rows = log
        .export_register(
            &[
                spec("new", Some(100), ExportStart::Now),
                spec("all", None, ExportStart::Beginning),
            ],
            now(),
        )
        .unwrap();
    let names: Vec<&str> = rows.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["all", "new"], "{name}: by name");
    assert_eq!(log.export_cursors().unwrap(), rows, "{name}");
    let all = log.export_cursor("all").unwrap().unwrap();
    assert_eq!((all.delivered_seq, all.delivered_hash), (0, None), "{name}");
    assert!(all.active, "{name}");
    let new = log.export_cursor("new").unwrap().unwrap();
    assert_eq!(new.delivered_seq, 12, "{name}: after the head");
    assert_eq!(new.delivered_hash, Some(hash_at(log, 12)), "{name}");
    assert_eq!(new.max_lag_records, Some(100), "{name}");
    // Registered again without `new`, and `all` with another start: the row of `all` keeps
    // its cursor, `start` is not read again; `new` is kept, inactive.
    commit(log, "all", 0, 4);
    log.export_register(&[spec("all", Some(3), ExportStart::Now)], now())
        .unwrap();
    let all = log.export_cursor("all").unwrap().unwrap();
    assert_eq!(
        (all.delivered_seq, all.max_lag_records),
        (4, Some(3)),
        "{name}"
    );
    assert!(!log.export_cursor("new").unwrap().unwrap().active, "{name}");
    assert!(log.export_cursor("ghost").unwrap().is_none(), "{name}");
    // The blind key: made once per sink, kept, distinct between sinks, never for a ghost.
    let key = log.export_blind_key("all").unwrap().unwrap();
    assert_eq!(log.export_blind_key("all").unwrap(), Some(key), "{name}");
    assert_ne!(log.export_blind_key("new").unwrap(), Some(key), "{name}");
    assert_eq!(log.export_blind_key("ghost").unwrap(), None, "{name}");
}

pub fn commit_moves_the_cursor_forward_only(f: &dyn Factory) {
    let name = f.name();
    let (_, _, db) = signed(f, 5);
    let log = db.audit();
    fill_signed(log, 0, 10);
    log.export_register(&[spec("s", None, ExportStart::Beginning)], now())
        .unwrap();
    log.export_mark_inflight("s", 6).unwrap();
    assert_eq!(
        log.export_cursor("s").unwrap().unwrap().inflight_through,
        Some(6),
        "{name}"
    );
    commit(log, "s", 0, 6);
    let c = log.export_cursor("s").unwrap().unwrap();
    assert_eq!((c.delivered_seq, c.last_sent_seq), (6, 6), "{name}");
    assert_eq!(c.delivered_hash, Some(hash_at(log, 6)), "{name}");
    assert_eq!(c.inflight_through, None, "{name}: the commit clears it");
    // A stale commit: a batch read after 0 through 3, committed late. Nothing moves back.
    log.export_commit(
        "s",
        &ExportProgress {
            after: 0,
            through: 3,
            through_hash: hash_at(log, 3),
            last_sent: Some(3),
        },
        now(),
    )
    .unwrap();
    let c = log.export_cursor("s").unwrap().unwrap();
    assert_eq!((c.delivered_seq, c.last_sent_seq), (6, 6), "{name}");
    assert_eq!(c.delivered_hash, Some(hash_at(log, 6)), "{name}");
    // A batch its filter emptied moves the cursor, not `last_sent_seq`.
    log.export_commit(
        "s",
        &ExportProgress {
            after: 6,
            through: 9,
            through_hash: hash_at(log, 9),
            last_sent: None,
        },
        now(),
    )
    .unwrap();
    let c = log.export_cursor("s").unwrap().unwrap();
    assert_eq!((c.delivered_seq, c.last_sent_seq), (9, 6), "{name}");
    // A sink with no row is refused, not created.
    for r in [
        log.export_mark_inflight("ghost", 1).map(|_| ()),
        log.export_commit(
            "ghost",
            &ExportProgress {
                after: 0,
                through: 1,
                through_hash: hash_at(log, 1),
                last_sent: Some(1),
            },
            now(),
        )
        .map(|_| ()),
        log.export_skip_pruned("ghost", now()).map(|_| ()),
    ] {
        assert!(matches!(r, Err(AuditError::Storage(_))), "{name}: {r:?}");
    }
    assert!(log.export_cursor("ghost").unwrap().is_none(), "{name}");
}

pub fn prune_hold_and_drops(f: &dyn Factory) {
    let name = f.name();
    let (_, _, db) = signed(f, 5);
    let log = db.audit();
    fill_signed(log, 0, 30);
    assert_eq!(log.export_prune_hold().unwrap(), None, "{name}: no sink");
    log.export_register(
        &[
            spec("fast", None, ExportStart::Beginning),
            spec("lagging", Some(10), ExportStart::Beginning),
            spec("slow", None, ExportStart::Beginning),
        ],
        now(),
    )
    .unwrap();
    commit(log, "fast", 0, 30);
    commit(log, "lagging", 0, 3);
    commit(log, "slow", 0, 7);
    // The hold is the lowest of: fast 30, lagging max(3, 30 - 10) = 20, slow 7.
    assert_eq!(
        log.export_prune_hold().unwrap(),
        Some((7, "slow".to_string())),
        "{name}"
    );
    let r = prune(log, 10, DIGEST, &expect_of(log, 1, 10), &limits());
    assert_eq!(guard(r), PruneGuard::ExportBehind, "{name}");
    assert_eq!(
        log.pruned_through().unwrap(),
        None,
        "{name}: nothing written"
    );
    let plan = log.prune_plan(PlanBound::Through(30), &limits()).unwrap();
    assert_eq!(
        plan.through,
        Some(5),
        "{name}: the last checkpoint at or below 7"
    );
    assert_eq!(plan.guards.limited_by, Some("export_behind"), "{name}");
    // Once `slow` has delivered, the hold is the lagging sink's allowance, never past the head.
    commit(log, "slow", 7, 30);
    assert_eq!(
        log.export_prune_hold().unwrap(),
        Some((20, "lagging".to_string())),
        "{name}"
    );
    let r = prune(log, 25, DIGEST, &expect_of(log, 1, 25), &limits());
    assert_eq!(guard(r), PruneGuard::ExportBehind, "{name}");
    prune(log, 20, DIGEST, &expect_of(log, 1, 20), &limits()).unwrap();
    // The prune moved the lagging sink to its boundary and counted what it dropped.
    let c = log.export_cursor("lagging").unwrap().unwrap();
    assert_eq!(c.delivered_seq, 20, "{name}");
    assert_eq!((c.dropped_total, c.pending_dropped), (17, 17), "{name}");
    let drop = c.last_drop.unwrap();
    assert_eq!((drop.from, drop.through), (4, 20), "{name}");
    // The next record sent carries the count, and its commit clears it.
    commit(log, "lagging", 20, 22);
    let c = log.export_cursor("lagging").unwrap().unwrap();
    assert_eq!((c.dropped_total, c.pending_dropped), (17, 0), "{name}");
    for s in ["fast", "slow"] {
        assert_eq!(
            log.export_cursor(s).unwrap().unwrap().dropped_total,
            0,
            "{name} {s}"
        );
    }
}

pub fn an_inactive_sink_finds_its_gap(f: &dyn Factory) {
    let name = f.name();
    let (_, _, db) = signed(f, 5);
    let log = db.audit();
    fill_signed(log, 0, 20);
    log.export_register(&[spec("s", None, ExportStart::Beginning)], now())
        .unwrap();
    commit(log, "s", 0, 2);
    assert_eq!(log.export_skip_pruned("s", now()).unwrap(), None, "{name}");
    // Out of the configuration, it holds nothing back, and a prune does not move it.
    log.export_register(&[], now()).unwrap();
    assert_eq!(log.export_prune_hold().unwrap(), None, "{name}");
    prune(log, 15, DIGEST, &expect_of(log, 1, 15), &limits()).unwrap();
    let c = log.export_cursor("s").unwrap().unwrap();
    assert_eq!((c.delivered_seq, c.dropped_total), (2, 0), "{name}");
    // Put back: the gap is counted before anything is sent, once.
    log.export_register(&[spec("s", None, ExportStart::Beginning)], now())
        .unwrap();
    assert_eq!(
        log.export_skip_pruned("s", now()).unwrap(),
        Some((3, 15)),
        "{name}"
    );
    let c = log.export_cursor("s").unwrap().unwrap();
    assert_eq!(
        (c.delivered_seq, c.dropped_total, c.pending_dropped),
        (15, 13, 13),
        "{name}"
    );
    assert_eq!(log.export_skip_pruned("s", now()).unwrap(), None, "{name}");
    // A new sink on a pruned log starts at its first retained record.
    log.export_register(&[spec("late", None, ExportStart::Beginning)], now())
        .unwrap();
    let late = log.export_cursor("late").unwrap().unwrap();
    assert_eq!((late.delivered_seq, late.dropped_total), (15, 0), "{name}");
    assert_eq!(delivered(log, "s"), 15, "{name}");
}

/// A cursor written through one handle is what another handle reads and moves: the export
/// of a server, and the prune guard of another process on the same database.
pub fn a_second_handle_sees_the_cursors(f: &dyn Factory) {
    let name = f.name();
    let (_, _, db) = signed(f, 5);
    let a = db.audit();
    fill_signed(a, 0, 10);
    a.export_register(&[spec("s", None, ExportStart::Beginning)], now())
        .unwrap();
    a.export_mark_inflight("s", 4).unwrap();
    let second = f.open_second(&db);
    let b = second.audit();
    assert_eq!(b.export_head().unwrap(), 10, "{name}");
    let c = b.export_cursor("s").unwrap().unwrap();
    assert_eq!(
        (c.delivered_seq, c.inflight_through),
        (0, Some(4)),
        "{name}"
    );
    assert_eq!(
        b.export_blind_key("s").unwrap(),
        a.export_blind_key("s").unwrap(),
        "{name}"
    );
    commit(b, "s", 0, 4);
    assert_eq!(delivered(a, "s"), 4, "{name}");
    // A stale commit through the first handle does not move back what the second committed.
    commit(a, "s", 0, 2);
    assert_eq!(delivered(b, "s"), 4, "{name}");
    assert_eq!(
        a.export_prune_hold().unwrap(),
        Some((4, "s".to_string())),
        "{name}"
    );
}

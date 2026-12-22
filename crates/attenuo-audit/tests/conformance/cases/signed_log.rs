//! Plan items 9 to 11, on a log that signs checkpoints: verify finds edited, deleted and
//! reordered rows; checkpoints at boundaries; a signer that is down at a boundary; the slack
//! for eligible records only; a prune behind its anchor and its guards; reads clamped to the
//! anchor; an export that never passes the head; a second checkpoint at a seq; a batch at a
//! boundary the signer cannot sign.
//!
//! Item 11 is the rule of ADR-0037 section 6, which PR 4a brought: checkpoints are signed
//! after the commit, so a boundary the signer cannot sign is passed, and records are written
//! up to the bound of unsigned entries ([`ordinary_tail_limit`]); past it a batch commits the
//! prefix the bound allows and the rest waits and then fails. Slack records go on to
//! [`slack_tail_limit`]. An append returns before its checkpoint exists, so a case that
//! asserts checkpoints fills the log with [`fill_signed`].

use std::sync::{Arc, Barrier};

use attenuo_audit::{
    checkpoint_slack, ordinary_tail_limit, slack_eligible, slack_tail_limit, AuditError, AuditSink,
    CheckpointGap, EntryFilter, Order, PruneExpect, PruneGuard, PruneLimits, PruneOutcome,
    TenantAuditStore, VerifyReport,
};
use attenuo_token::Issuer;
use time::{Duration, OffsetDateTime};

use crate::common::{record, t0};
use crate::factory::{Db, Edit, Factory, Options};
use crate::support::{
    keys, keys_of, policies_reload, prune_record, revocation, switched_issuer, Switch,
};

/// A fresh database whose log signs a checkpoint every `every` entries with a switchable key.
pub(crate) fn signed(f: &dyn Factory, every: u64) -> (Arc<Switch>, Issuer, Db) {
    let (switch, issuer) = switched_issuer();
    let db = f.open_with(Options {
        checkpoints: Some((issuer.detached_signer(), every)),
        ..Options::default()
    });
    (switch, issuer, db)
}

pub(crate) fn fill(log: &dyn AuditSink, from: usize, to: usize) {
    for i in from..to {
        log.append(record(i)).unwrap();
    }
}

/// [`fill`] on a log that signs checkpoints, waiting for the checkpoints each append owes:
/// they are signed after the commit, so an append returns before its checkpoint exists.
pub(crate) fn fill_signed(log: &dyn TenantAuditStore, from: usize, to: usize) {
    for i in from..to {
        log.append(record(i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
}

pub(crate) fn head(log: &dyn TenantAuditStore) -> u64 {
    log.head().unwrap().map_or(0, |e| e.seq)
}

pub(crate) fn checkpoint_seqs(log: &dyn TenantAuditStore) -> Vec<u64> {
    log.checkpoints_between(0, u64::MAX)
        .unwrap()
        .iter()
        .map(|c| c.seq)
        .collect()
}

fn is_signer_error<T: std::fmt::Debug>(r: &Result<T, AuditError>) -> bool {
    matches!(r, Err(AuditError::Signer(_)))
}

fn is_tenant_share_error<T: std::fmt::Debug>(r: &Result<T, AuditError>) -> bool {
    matches!(r, Err(AuditError::Overloaded(why)) if attenuo_audit::is_tenant_share(why))
}

/// Long after every record: nothing is too recent.
pub(crate) fn now() -> OffsetDateTime {
    t0() + Duration::days(200)
}

pub(crate) fn limits() -> PruneLimits {
    PruneLimits {
        min_age: Duration::days(90),
        sink: None,
        now: now(),
    }
}

pub(crate) fn guard(r: Result<PruneOutcome, AuditError>) -> PruneGuard {
    match r {
        Err(AuditError::PruneRefused { guard, .. }) => guard,
        other => panic!("expected a refused prune, got {other:?}"),
    }
}

/// A prune of `log` through `through`, describing its archive as `from..=through`.
pub(crate) fn prune(
    log: &dyn TenantAuditStore,
    through: u64,
    digest: &str,
    expect: &PruneExpect,
    limits: &PruneLimits,
) -> Result<PruneOutcome, AuditError> {
    log.prune_through_expecting(through, Some(digest.into()), expect, limits, &prune_record)
}

pub(crate) fn expect_of(log: &dyn TenantAuditStore, from: u64, through: u64) -> PruneExpect {
    PruneExpect {
        from: Some(from),
        through_hash: Some(log.entry_at(through).unwrap().unwrap().entry_hash),
    }
}

/// The stretch after `after_seq` through `through_seq`.
pub(crate) fn gap(after_seq: u64, through_seq: u64) -> CheckpointGap {
    CheckpointGap {
        after_seq,
        through_seq,
        entries: through_seq - after_seq,
    }
}

pub(crate) const DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";

pub fn verify_detects_edited_deleted_and_reordered_rows(f: &dyn Factory) {
    let db = f.open();
    fill(&*db.log, 0, 6);
    f.edit(
        &db,
        Edit::RecordTool {
            seq: 4,
            from: "create_issue".into(),
            to: "delete_repo".into(),
        },
    );
    assert_eq!(
        db.log.verify_chain().unwrap(),
        VerifyReport {
            entries: 4,
            ok: false,
            first_bad_seq: Some(4),
            unauthenticated_start: None
        }
    );

    let db = f.open();
    fill(&*db.log, 0, 7);
    f.edit(&db, Edit::DeleteEntry(4));
    let report = db.log.verify_chain().unwrap();
    assert!(!report.ok);
    assert_eq!(report.first_bad_seq, Some(5), "the row after the gap");
    assert_eq!(report.entries, 4, "three good rows plus the bad one");

    let db = f.open();
    fill(&*db.log, 0, 4);
    f.edit(&db, Edit::SwapEntries(2, 3));
    let report = db.log.verify_chain().unwrap();
    assert!(!report.ok);
    assert_eq!(report.first_bad_seq, Some(2));
}

pub fn checkpoints_at_boundaries(f: &dyn Factory) {
    let (_, issuer, db) = signed(f, 3);
    let log = db.audit();
    fill_signed(log, 0, 7);
    assert_eq!(checkpoint_seqs(log), [3, 6]);
    let report = log.verify_chain_signed(&keys(&issuer)).unwrap();
    assert!(report.ok, "{report:?}");
    assert_eq!(
        (report.entries, report.checkpoints, report.last_signed_seq),
        (7, 2, Some(6))
    );
    assert_eq!(report.unsigned_tail, 1);
    // Evenly spaced: the widest stretch is the interval, from genesis to the first one.
    assert_eq!(report.widest_checkpoint_gap, Some(gap(0, 3)));
    assert!(!report.widest_checkpoint_gap.unwrap().wider_than(3));
    assert_eq!(log.checkpoint_covering(4).unwrap().unwrap().seq, 6);
    assert_eq!(log.checkpoint_covering(7).unwrap(), None);
    // The timer's checkpoint of the head, once.
    let cp = log
        .checkpoint_if_new(now())
        .unwrap()
        .expect("the head is new");
    assert_eq!(cp.seq, 7);
    assert_eq!(cp.head_hash, log.entry_at(7).unwrap().unwrap().entry_hash);
    assert_eq!(log.checkpoint_if_new(now()).unwrap(), None);
    assert_eq!(checkpoint_seqs(log), [3, 6, 7]);
    let report = log.verify_chain_signed(&keys(&issuer)).unwrap();
    assert!(report.ok && report.unsigned_tail == 0, "{report:?}");
    // Keys that did not sign them: every checkpoint is reported bad.
    let (_, stranger) = switched_issuer();
    let report = log.verify_chain_signed(&keys(&stranger)).unwrap();
    assert!(!report.ok);
    assert_eq!(report.bad_checkpoints.len(), 3);
}

pub fn signer_down_at_a_boundary(f: &dyn Factory) {
    let (switch, issuer, db) = signed(f, 4);
    let log = db.audit();
    fill_signed(log, 0, 3);
    switch.set_down(true);
    // Checkpoints are signed after the commit: the boundary at 4 is passed unsigned, and
    // ordinary records are written up to the bound of unsigned entries.
    let bound = ordinary_tail_limit(4);
    assert_eq!(bound, 8);
    fill(log, 3, 7);
    assert_eq!(head(log), bound - 1);
    // At the bound nothing more is written, through either door.
    assert!(is_signer_error(&log.append(record(7))));
    assert!(is_signer_error(&log.append_synced(record(7))));
    assert!(is_signer_error(&log.checkpoint_signed(now())));
    assert!(is_signer_error(&log.settle_checkpoints()));
    assert_eq!(head(log), 7);
    assert!(checkpoint_seqs(log).is_empty());
    // Back up: the boundary was passed while the signer was down, so the head is signed,
    // with no append needed.
    switch.set_down(false);
    log.settle_checkpoints().unwrap();
    assert_eq!(checkpoint_seqs(log), [7]);
    fill_signed(log, 7, 8);
    assert_eq!(head(log), 8);
    assert_eq!(checkpoint_seqs(log), [7, 8]);
    let report = log.verify_chain_signed(&keys(&issuer)).unwrap();
    assert!(report.ok, "{report:?}");
    // The boundary at 4 was never signed: the checkpoint at 7 alone covers seq 1 to 7, wider
    // than the interval, and the verify still passes.
    assert_eq!(report.widest_checkpoint_gap, Some(gap(0, 7)));
    assert!(report.widest_checkpoint_gap.unwrap().wider_than(4));
}

pub fn slack_only_for_eligible_records(f: &dyn Factory) {
    let (switch, issuer, db) = signed(f, 4);
    let log = db.audit();
    fill_signed(log, 0, 3);
    switch.set_down(true);
    assert!(!slack_eligible(&policies_reload(3)));
    assert!(!slack_eligible(&record(3)));
    assert!(slack_eligible(&revocation(3)));
    // Ordinary records up to the bound.
    fill(log, 3, 7);
    assert_eq!(head(log), ordinary_tail_limit(4) - 1);
    assert!(is_signer_error(&log.append_with_slack(policies_reload(3))));
    assert!(is_signer_error(&log.append_with_slack(record(3))));
    // An eligible record through the ordinary door does not take the slack either.
    assert!(is_signer_error(&log.append(revocation(3))));
    assert_eq!(head(log), 7);
    let slack = checkpoint_slack(4);
    assert_eq!(slack, 4);
    assert_eq!(slack_tail_limit(4) - ordinary_tail_limit(4), slack);
    for i in 0..slack {
        let e = log.append_with_slack(revocation(10 + i as usize)).unwrap();
        assert_eq!(e.seq, 8 + i);
    }
    assert!(is_signer_error(&log.append_with_slack(revocation(20))));
    assert!(is_signer_error(&log.append(record(20))));
    assert_eq!(head(log), 7 + slack);
    assert!(checkpoint_seqs(log).is_empty());
    switch.set_down(false);
    log.settle_checkpoints().unwrap();
    assert_eq!(checkpoint_seqs(log), [11]);
    log.append(record(21)).unwrap();
    assert!(log.verify_chain_signed(&keys(&issuer)).unwrap().ok);
}

pub fn a_batch_at_an_unsignable_boundary(f: &dyn Factory) {
    let (switch, issuer, db) = signed(f, 4);
    let log = db.audit.clone().unwrap();
    fill_signed(&*log, 0, 3);
    switch.set_down(true);
    // Up to the bound of unsigned entries (the boundary at 4 passed unsigned).
    fill(&*log, 3, 7);
    let slack = checkpoint_slack(4);
    let ordinary = 6;
    let eligible = slack as usize + 2;
    let barrier = Arc::new(Barrier::new(ordinary + eligible));
    let results: Vec<(bool, Result<u64, AuditError>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..ordinary + eligible)
            .map(|i| {
                let (log, barrier) = (&log, &barrier);
                scope.spawn(move || {
                    let slack_record = i >= ordinary;
                    barrier.wait();
                    let r = if slack_record {
                        log.append_with_slack(revocation(100 + i))
                    } else {
                        log.append(record(100 + i))
                    };
                    (slack_record, r.map(|e| e.seq))
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    // An ordinary record is refused: by the signer, or, on a store that bounds a tenant's
    // connections, for want of a place before it reaches the chain. A slack record takes no
    // tenant share, so it is never refused for one.
    for (slack_record, r) in &results {
        if *slack_record {
            assert!(
                !is_tenant_share_error(r),
                "a slack record was held to a share: {r:?}"
            );
        } else {
            assert!(
                is_signer_error(r) || is_tenant_share_error(r),
                "an ordinary record was written: {r:?}"
            );
        }
    }
    let mut written: Vec<u64> = results
        .iter()
        .filter_map(|(_, r)| r.as_ref().ok().copied())
        .collect();
    written.sort_unstable();
    assert_eq!(written, (8..8 + slack).collect::<Vec<_>>());
    let refused = results
        .iter()
        .filter(|(s, r)| *s && is_signer_error(r))
        .count();
    assert_eq!(refused, eligible - slack as usize);
    assert_eq!(head(&*log), 7 + slack);
    for e in log.range(8, 100).unwrap() {
        assert_eq!(e.record.tool, "admin.lease.revoke", "seq {}", e.seq);
    }
    switch.set_down(false);
    log.settle_checkpoints().unwrap();
    assert_eq!(checkpoint_seqs(&*log), [11]);
    assert!(log.verify_chain_signed(&keys(&issuer)).unwrap().ok);
}

/// An empty log and a log of one entry have nothing to prune, and the refusal says why.
pub fn prune_of_a_short_log(f: &dyn Factory) {
    let (_, _, db) = signed(f, 1000);
    let log = db.audit();
    let refused =
        |through: u64| match prune(log, through, DIGEST, &PruneExpect::default(), &limits()) {
            Err(AuditError::PruneRefused { guard, detail }) => (guard, detail),
            other => panic!("expected a refused prune, got {other:?}"),
        };
    let nothing_below = |(guard, detail): (PruneGuard, String)| {
        assert_eq!(guard, PruneGuard::AlreadyPruned);
        assert!(detail.contains("first retained seq is 1"), "{detail}");
    };
    let no_checkpoint = |(guard, detail): (PruneGuard, String)| {
        assert_eq!(guard, PruneGuard::NotAtCheckpoint);
        assert!(detail.contains("no signed checkpoint"), "{detail}");
    };
    nothing_below(refused(0));
    no_checkpoint(refused(1));
    fill(log, 0, 1);
    nothing_below(refused(0));
    no_checkpoint(refused(1));
    no_checkpoint(refused(2));
    assert_eq!(head(log), 1);
    assert_eq!(checkpoint_seqs(log), Vec::<u64>::new());
}

/// A prune signs the head, so a head that cannot be read stops it before anything is signed, as
/// the same kind of error in every store.
pub fn prune_with_a_head_that_is_not_json(f: &dyn Factory) {
    let (_, _, db) = signed(f, 1000);
    fill(&*db.log, 0, 3);
    let log = db.audit();
    f.edit(
        &db,
        Edit::RecordTool {
            seq: 3,
            from: "create_issue".into(),
            to: "a\"b".into(),
        },
    );
    let r = prune(log, 1, DIGEST, &PruneExpect::default(), &limits());
    assert!(
        matches!(&r, Err(AuditError::Corrupt { seq: 3, .. })),
        "{r:?}"
    );
    assert_eq!(checkpoint_seqs(log), Vec::<u64>::new());
    assert_eq!(log.verify_chain().unwrap().first_bad_seq, Some(3));
}

pub fn prune_and_anchors(f: &dyn Factory) {
    let (_, issuer, db) = signed(f, 2);
    let log = db.audit();
    fill_signed(log, 0, 10);
    assert_eq!(log.pruned_through().unwrap(), None);
    assert_eq!(log.first_retained_seq().unwrap(), 1);
    // The guards, each with its own refusal, and nothing written.
    let at = |s| expect_of(log, 1, s);
    assert_eq!(
        guard(prune(log, 3, DIGEST, &at(3), &limits())),
        PruneGuard::NotAtCheckpoint
    );
    let early = PruneLimits {
        now: t0(),
        ..limits()
    };
    assert_eq!(
        guard(prune(log, 4, DIGEST, &at(4), &early)),
        PruneGuard::TooRecent
    );
    let wrong_start = PruneExpect {
        from: Some(2),
        ..at(4)
    };
    assert_eq!(
        guard(prune(log, 4, DIGEST, &wrong_start, &limits())),
        PruneGuard::ArchiveMismatch
    );
    let wrong_hash = PruneExpect {
        through_hash: Some("0".repeat(64)),
        ..at(4)
    };
    assert_eq!(
        guard(prune(log, 4, DIGEST, &wrong_hash, &limits())),
        PruneGuard::ArchiveMismatch
    );
    assert_eq!(head(log), 10);
    assert_eq!(log.newest_anchor().unwrap(), None);

    let out = prune(log, 4, DIGEST, &at(4), &limits()).unwrap();
    assert!(!out.already);
    assert_eq!(out.anchor.anchor.through_seq, 4);
    assert_eq!(
        out.anchor.anchor.prune_seq, 11,
        "the prune record follows the head"
    );
    assert_eq!(out.anchor.state, attenuo_audit::AnchorState::Deleting);
    assert_eq!(log.pruned_through().unwrap(), Some(4));
    assert_eq!(log.first_retained_seq().unwrap(), 5);
    assert_eq!(log.newest_anchor().unwrap(), Some(out.anchor.clone()));
    // The same request again finds it made; another archive digest is a conflict.
    let again = prune(log, 4, DIGEST, &PruneExpect::default(), &limits()).unwrap();
    assert!(again.already);
    assert_eq!(again.anchor.anchor, out.anchor.anchor);
    assert_eq!(
        guard(prune(
            log,
            4,
            &"2".repeat(64),
            &PruneExpect::default(),
            &limits()
        )),
        PruneGuard::Conflict
    );
    // Another prune waits for the deletes.
    assert_eq!(
        guard(prune(log, 6, DIGEST, &expect_of(log, 5, 6), &limits())),
        PruneGuard::InProgress
    );
    let mut deleted = 0;
    loop {
        let step = log.prune_step(3).unwrap();
        deleted += step.deleted;
        if step.done || step.through_seq.is_none() {
            break;
        }
    }
    assert_eq!(deleted, 4);
    assert_eq!(
        log.newest_anchor().unwrap().unwrap().state,
        attenuo_audit::AnchorState::Done
    );
    assert_eq!(
        guard(prune(log, 2, DIGEST, &PruneExpect::default(), &limits())),
        PruneGuard::AlreadyPruned
    );
    let report = log.verify_chain_signed(&keys(&issuer)).unwrap();
    assert!(report.ok, "{report:?}");
    assert_eq!((report.pruned_through, report.anchors), (Some(4), 1));
    // The stretches start at the prune boundary, whose checkpoint is kept.
    assert_eq!(checkpoint_seqs(log).first(), Some(&4));
    assert_eq!(report.widest_checkpoint_gap, Some(gap(4, 6)));
}

pub fn reads_clamp_to_the_anchor(f: &dyn Factory) {
    let (_, _, db) = signed(f, 2);
    let log = db.audit();
    fill_signed(log, 0, 10);
    prune(log, 4, DIGEST, &expect_of(log, 1, 4), &limits()).unwrap();
    // Committed, deletes not yet run: every read starts after the boundary already.
    for done in [false, true] {
        if done {
            while !log.prune_step(100).unwrap().done {}
        }
        assert_eq!(log.range(1, 100).unwrap()[0].seq, 5, "done {done}");
        assert_eq!(log.entry_at(2).unwrap(), None, "done {done}");
        assert_eq!(log.entry_at(5).unwrap().unwrap().seq, 5, "done {done}");
        let matching = log
            .entries_matching(1, 100, &EntryFilter::default(), Order::Ascending, 100)
            .unwrap();
        assert_eq!(matching[0].seq, 5, "done {done}");
        assert_eq!(matching.last().unwrap().seq, 11, "done {done}");
        let mut out = Vec::new();
        assert!(matches!(
            log.write_export(1, 6, "2026-01-01T00:00:00Z".into(), &mut out),
            Err(AuditError::Export(_))
        ));
        assert!(matches!(
            log.write_export(4, 6, "2026-01-01T00:00:00Z".into(), &mut out),
            Err(AuditError::Export(_))
        ));
        let mut out = Vec::new();
        assert_eq!(
            log.write_export(5, 11, "2026-01-01T00:00:00Z".into(), &mut out)
                .unwrap(),
            7
        );
    }
}

pub fn export_never_passes_the_head(f: &dyn Factory) {
    let (_, _, db) = signed(f, 2);
    let log = db.audit();
    fill_signed(log, 0, 5);
    let at = || "2026-01-01T00:00:00Z".to_string();
    for (from, through) in [(1, 6), (0, 3), (3, 2), (6, 6)] {
        let mut out = Vec::new();
        let r = log.write_export(from, through, at(), &mut out);
        assert!(
            matches!(r, Err(AuditError::Export(_))),
            "{from}..={through}: {r:?}"
        );
    }
    let mut out = Vec::new();
    assert_eq!(log.write_export(1, 5, at(), &mut out).unwrap(), 5);
    fill_signed(log, 5, 8);
    // Written again with the same time, the same range gives the same bytes; the entries
    // appended since are not in it.
    let mut again = Vec::new();
    assert_eq!(log.write_export(1, 5, at(), &mut again).unwrap(), 5);
    assert_eq!(out, again);
    let export = attenuo_audit::parse_export(std::str::from_utf8(&out).unwrap()).unwrap();
    let seqs: Vec<u64> = export.entries.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, [1, 2, 3, 4, 5]);
    assert!(export.checkpoints.iter().all(|c| c.seq <= 5));
    let mut out = Vec::new();
    assert_eq!(log.write_export(4, 8, at(), &mut out).unwrap(), 5);
}

pub fn a_second_checkpoint_at_a_seq_is_the_stored_one(f: &dyn Factory) {
    let (_, issuer, db) = signed(f, 100);
    let log = db.audit();
    fill_signed(log, 0, 3);
    let first = log.checkpoint_signed(t0() + Duration::hours(1)).unwrap();
    assert_eq!(first.seq, 3);
    // Asked again later, with nothing appended: the stored row, not a new signature.
    let second = log.checkpoint_signed(t0() + Duration::hours(2)).unwrap();
    assert_eq!(second, first);
    assert_eq!(log.checkpoint_if_new(now()).unwrap(), None);
    assert_eq!(checkpoint_seqs(log), [3]);
    assert!(log.verify_chain_signed(&keys(&issuer)).unwrap().ok);
    // A stored row at the head's seq that disagrees with the log: nothing is signed over it.
    f.edit(
        &db,
        Edit::CheckpointHeadHash {
            seq: 3,
            hash: "0".repeat(64),
        },
    );
    let r = log.checkpoint_signed(t0() + Duration::hours(3));
    assert!(
        matches!(r, Err(AuditError::Corrupt { seq: 3, .. })),
        "{r:?}"
    );
    // Nothing new is stored. (Postgres lists only the checkpoints that verify, so it leaves
    // the edited row out: see `differences.rs`.)
    assert!(checkpoint_seqs(log).iter().all(|&s| s == 3));
    assert!(!log.verify_chain_signed(&keys(&issuer)).unwrap().ok);
}

/// Plan item 10 across handles: two handles on one database ask for the checkpoint at the
/// same head, one after the other and then at once. Each gets the one stored row, and one
/// row is stored.
pub fn a_checkpoint_at_a_seq_is_one_row_across_handles(f: &dyn Factory) {
    let name = f.name();
    let (_, issuer, db) = signed(f, 100);
    let second = f.open_second(&db);
    let (a, b) = (db.audit(), second.audit());
    fill_signed(a, 0, 3);
    let first = a.checkpoint_signed(t0() + Duration::hours(1)).unwrap();
    assert_eq!(first.seq, 3, "{name}");
    let again = b.checkpoint_signed(t0() + Duration::hours(2)).unwrap();
    assert_eq!(again, first, "{name}: the stored row, not a new signature");
    // At once, at a new head.
    fill_signed(b, 3, 5);
    let barrier = Barrier::new(2);
    let (x, y) = std::thread::scope(|s| {
        let x = s.spawn(|| {
            barrier.wait();
            a.checkpoint_signed(t0() + Duration::hours(3)).unwrap()
        });
        let y = s.spawn(|| {
            barrier.wait();
            b.checkpoint_signed(t0() + Duration::hours(4)).unwrap()
        });
        (x.join().unwrap(), y.join().unwrap())
    });
    assert_eq!(x.seq, 5, "{name}");
    assert_eq!(x, y, "{name}: both handles answer with the one row");
    assert_eq!(checkpoint_seqs(a), [3, 5], "{name}");
    assert_eq!(checkpoint_seqs(b), [3, 5], "{name}");
    assert!(b.verify_chain_signed(&keys(&issuer)).unwrap().ok, "{name}");
}

/// A second handle that is given the keys a first handle rotated to goes on signing after
/// the first handle's checkpoints, as a standby does after a keys reload.
pub fn a_second_handle_signs_on_with_the_keys_it_is_given(f: &dyn Factory) {
    let name = f.name();
    let (_, first, db) = signed(f, 2);
    let second = f.open_second(&db);
    let (a, b) = (db.audit(), second.audit());
    fill_signed(a, 0, 2);
    let (_, rotated) = switched_issuer();
    a.set_checkpoint_signer(rotated.detached_signer()).unwrap();
    // The old key stays trusted, as a rotation that keeps it among the retired keys: a
    // tenant's chain trusts only the keys it is given (plan PR 7), the new signer alone here.
    a.trust_checkpoint_keys(&keys(&first)).unwrap();
    fill_signed(a, 2, 6);
    assert_eq!(checkpoint_seqs(a), [2, 4, 6], "{name}");
    // The second handle keeps its own signer and learns every listed key.
    b.trust_checkpoint_keys(&keys_of(&[&first, &rotated]))
        .unwrap();
    fill_signed(b, 6, 8);
    assert_eq!(checkpoint_seqs(b), [2, 4, 6, 8], "{name}");
    assert!(
        b.verify_chain_signed(&keys_of(&[&first, &rotated]))
            .unwrap()
            .ok,
        "{name}"
    );
}

/// The signer swap in two steps, and the trust plan put in force and put back: a swap that
/// is dropped changes nothing and holds nothing up; a committed one answers the key it
/// replaced; what a handle trusts, taken before a plan was put in force, comes back as it
/// was; and the handle signs on with the file's keys after each step.
pub fn the_signer_swap_and_the_trust_plan_go_in_steps(f: &dyn Factory) {
    let name = f.name();
    let (_, first, db) = signed(f, 2);
    let second = f.open_second(&db);
    let (a, b) = (db.audit(), second.audit());
    fill_signed(a, 0, 2);
    let (_, rotated) = switched_issuer();
    // Prepared and dropped: nothing changes, and signing goes on.
    drop(
        a.prepare_checkpoint_signer(rotated.detached_signer())
            .unwrap(),
    );
    assert_eq!(a.checkpoint_signer_kid(), Some(first.key_id()), "{name}");
    fill_signed(a, 2, 4);
    // Prepared and committed.
    let swap = a
        .prepare_checkpoint_signer(rotated.detached_signer())
        .unwrap();
    assert_eq!(swap.commit().unwrap(), first.key_id(), "{name}");
    assert_eq!(a.checkpoint_signer_kid(), Some(rotated.key_id()), "{name}");
    // The old key stays trusted (see `a_second_handle_signs_on_with_the_keys_it_is_given`).
    a.trust_checkpoint_keys(&keys(&first)).unwrap();
    fill_signed(a, 4, 6);
    assert_eq!(checkpoint_seqs(a), [2, 4, 6], "{name}");
    // The second handle: a plan for both keys, put in force, then put back.
    let before = b.checkpoint_trust();
    let plan = b
        .plan_checkpoint_trust(&keys_of(&[&first, &rotated]))
        .unwrap();
    b.apply_checkpoint_trust(plan);
    let both = b.checkpoint_trust();
    b.apply_checkpoint_trust(before.clone());
    assert_eq!(b.checkpoint_trust(), before, "{name}: put back as it was");
    // What a handle opened from both keys trusts (a takeover's plan): the same here, where
    // neither key was dropped.
    b.apply_checkpoint_trust(
        b.listed_checkpoint_trust(&keys_of(&[&first, &rotated]))
            .unwrap(),
    );
    assert_eq!(b.checkpoint_trust(), both, "{name}: the listed keys");
    b.apply_checkpoint_trust(before.clone());
    b.apply_checkpoint_trust(both);
    fill_signed(b, 6, 8);
    assert_eq!(checkpoint_seqs(b), [2, 4, 6, 8], "{name}");
    assert!(
        b.verify_chain_signed(&keys_of(&[&first, &rotated]))
            .unwrap()
            .ok,
        "{name}"
    );
}

//! Writing and signing one audit chain per tenant on SQLite (ADR-0039 section 6, points 6 and
//! 7; multi-tenancy plan PR 5, part 5b): the writer's batches take the chains in turn and move
//! several heads in one transaction, the signer serves every chain in turn, each chain has its
//! own bound and waits at it, and the single-writer latch watches every chain's head.
//!
//! Plan test 7 is `a_flood_in_one_chain_does_not_delay_anothers_checkpoint_past_one_round`,
//! plan test 8 is `a_down_signer_stops_each_chain_at_its_own_bound`.

use std::sync::{Arc, Mutex};

use attenuo_core::TenantId;
use time::macros::datetime;

use super::log::{SqliteAudit, TakeGate};
use super::tests::{checkpoint_keys, issuer, record, switched_issuer, switched_log, SwitchMode};
use crate::audit_store::AuditLog;
use crate::chain_engine::ordinary_tail_limit;
use crate::chains::AuditChainsIn;
use crate::error::AuditError;
use crate::log::AuditSink;
use crate::pending::ChainOptions;

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

fn t(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

fn now() -> time::OffsetDateTime {
    datetime!(2026-12-01 12:00 UTC)
}

fn seqs(log: &SqliteAudit, tenant: &TenantId) -> Vec<u64> {
    log.chain_checkpoints_between(tenant, 0, u64::MAX)
        .unwrap()
        .iter()
        .map(|c| c.seq)
        .collect()
}

/// Append to `tenant`'s chain until an append is refused; the entries written and the
/// refusal.
fn fill(log: &SqliteAudit, tenant: &TenantId, most: u64) -> (u64, AuditError) {
    for n in 0..most {
        if let Err(e) = log.chain_append(tenant, record(i64::try_from(n).unwrap()), PLAIN) {
            return (n, e);
        }
    }
    panic!("{most} appends to {tenant} and none refused");
}

/// Plan test 8: with the signer down, each chain is stopped at its own bound and no further,
/// and an append at the bound waits for the signer instead of writing past it. A's tail does
/// not count against B, nor against the default chain. Once the signer is back, the next
/// append to A waits at the bound for a checkpoint of A, and is written. B starts with a
/// checkpoint of its own, so that its bound is counted from it, and A's tail would show.
#[test]
fn a_down_signer_stops_each_chain_at_its_own_bound() {
    let every = 3;
    let (switch, external, log) = switched_log(every);
    let (a, b) = (t("acme"), t("beta"));
    for i in 0..every {
        log.chain_append(&b, record(i64::try_from(i).unwrap()), PLAIN)
            .unwrap();
    }
    log.chain_settle_checkpoints(&b).unwrap();
    assert_eq!(seqs(&log, &b), [every]);
    switch.set(SwitchMode::Down);
    // The most entries an ordinary append leaves past the newest checkpoint.
    let bound = ordinary_tail_limit(every) - 1;

    let (written, refused) = fill(&log, &a, 50);
    assert_eq!(written, bound, "A stops at its own bound");
    assert!(matches!(refused, AuditError::Signer(_)), "{refused:?}");
    // Asked again: refused again, and A's chain does not grow.
    assert!(log.chain_append(&a, record(99), PLAIN).is_err());
    assert_eq!(log.chain_head(&a).unwrap().unwrap().seq, bound);

    // B and the default chain each have a bound of their own, A's tail is not theirs.
    let (written, refused) = fill(&log, &b, 50);
    assert_eq!(
        written, bound,
        "B keeps appending until B's bound, past B's checkpoint"
    );
    assert!(matches!(refused, AuditError::Signer(_)), "{refused:?}");
    for i in 0..bound {
        log.append(record(i64::try_from(i).unwrap())).unwrap();
    }
    assert!(log.append(record(99)).is_err());
    assert!(seqs(&log, &a).is_empty());
    assert_eq!(seqs(&log, &b), [every]);

    // Back: A's next append waits at the bound for A's checkpoint, then is written.
    switch.set(SwitchMode::Good);
    let next = log.chain_append(&a, record(100), PLAIN).unwrap();
    assert_eq!(next.seq, bound + 1);
    assert!(
        log.chain_checkpoint_covering(&a, 1).unwrap().is_some(),
        "A was checkpointed before the append past its bound"
    );
    log.chain_settle_checkpoints(&a).unwrap();
    let report = log
        .chain_verify_signed(&a, &checkpoint_keys(&[&external]))
        .unwrap();
    assert!(report.ok, "{report:?}");
    assert!(report.unsigned_tail < bound, "{report:?}");
    // B is served on its own when it asks.
    assert_eq!(
        log.chain_append(&b, record(101), PLAIN).unwrap().seq,
        every + bound + 1
    );
}

/// Plan test 7: chain A appends without pause, and chains B and C owe a boundary too. Every
/// pass runs on a commit of A that owes a checkpoint (the signer runs inline, so the passes
/// are counted exactly), so A owes at every pass. With one chain served per pass, B is
/// checkpointed within one round of passes (one pass per chain that owes), not after A's
/// flood: a pass that always began at the first chain would serve A every time.
#[test]
fn a_flood_in_one_chain_does_not_delay_anothers_checkpoint_past_one_round() {
    let every = 2;
    let (switch, _external, log) = switched_log(every);
    let log = log.with_inline_signer().with_chains_per_pass(1);
    let (a, b, c) = (t("a-flood"), t("b-quiet"), t("c-quiet"));
    // While the signer is down, every chain comes to owe a boundary.
    switch.set(SwitchMode::Down);
    for tenant in [&a, &b, &c] {
        for i in 0..2 {
            let _ = log.chain_append(tenant, record(i), PLAIN);
        }
    }
    assert!(seqs(&log, &b).is_empty());
    switch.set(SwitchMode::Good);
    // Each round of the flood: two commits of A, each owing a checkpoint of A and running
    // one pass inline, as the signer's thread would run one after each.
    let owed = 3;
    let mut served_b_after = None;
    for round in 1..=owed * 2 {
        log.chain_append(&a, record(10), PLAIN).unwrap();
        log.chain_append(&a, record(11), PLAIN).unwrap();
        if !seqs(&log, &b).is_empty() {
            served_b_after = Some(round);
            break;
        }
    }
    let round = served_b_after.expect("B was never checkpointed while A flooded");
    assert!(round <= owed, "B waited {round} rounds of the flood");
    assert_eq!(seqs(&log, &b), [2]);
}

/// Hold the writer on a first record of the default chain, queue records of A, B, the
/// default chain and A again behind it, one at a time, then let the writer go: the four
/// entries, in the order queued.
fn one_held_batch(
    log: &Arc<SqliteAudit>,
    gate: &TakeGate,
    a: &TenantId,
    b: &TenantId,
) -> Vec<crate::log::AuditEntry> {
    let first = {
        let log = Arc::clone(log);
        std::thread::spawn(move || log.append(record(0)).unwrap())
    };
    gate.wait_taken();
    let mut threads = Vec::new();
    for (i, tenant) in [Some(a.clone()), Some(b.clone()), None, Some(a.clone())]
        .into_iter()
        .enumerate()
    {
        let appender = Arc::clone(log);
        let n = i64::try_from(i).unwrap() + 1;
        threads.push(std::thread::spawn(move || match &tenant {
            Some(t) => appender.chain_append(t, record(n), PLAIN).unwrap(),
            None => appender.append(record(n)).unwrap(),
        }));
        // One at a time, so that A's two records queue in order; each waited for until its
        // job is in the writer's channel (the first record's job is the first sent). An
        // append counts itself pending, and queued, before it sends its job, so a wait on
        // those counts could open the gate with the last job not yet sent: the writer's batch
        // would then miss it.
        while gate.sent() < i + 2 {
            std::thread::yield_now();
        }
    }
    gate.release();
    first.join().unwrap();
    threads.into_iter().map(|h| h.join().unwrap()).collect()
}

/// The writer's batch takes the chains in turn: records of the default chain, A and B queued
/// together are written in one transaction that moves the three heads, each record on its own
/// chain, in the order each chain's records came.
#[test]
fn one_batch_moves_several_heads_in_one_transaction() {
    let gate = Arc::new(TakeGate::default());
    let probe = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::new(
        SqliteAudit::open_in_memory()
            .unwrap()
            .with_probe(Arc::clone(&probe))
            .with_take_gate(Arc::clone(&gate)),
    );
    log.never_inline();
    let (a, b) = (t("acme"), t("beta"));
    let entries = one_held_batch(&log, &gate, &a, &b);
    assert_eq!(
        entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [1, 1, 2, 2],
        "A, B, default, A"
    );
    assert_eq!(entries[0].prev_hash, crate::chain::genesis_v2("acme"));
    assert_eq!(entries[3].prev_hash, entries[0].entry_hash);
    assert_eq!(entries[1].record.tenant.as_deref(), Some("beta"));
    assert_eq!(entries[2].record.tenant, None);
    let commits: Vec<String> = probe
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("commit"))
        .cloned()
        .collect();
    assert_eq!(commits.len(), 2, "{commits:?}");
    for head in ["acme:2", "beta:1", "2"] {
        assert!(
            commits[1].split([' ', ',']).any(|h| h == head),
            "the second commit moves {head}: {commits:?}"
        );
    }
    assert_eq!(log.chain_head(&a).unwrap().unwrap().seq, 2);
    assert_eq!(log.chain_head(&b).unwrap().unwrap().seq, 1);
    assert_eq!(log.head().unwrap().unwrap().seq, 2);
    for tenant in [&a, &b] {
        assert!(log.chain_verify(tenant).unwrap().ok);
    }
    assert!(log.verify_chain().unwrap().ok);
}

/// Every head one batch moves is recorded as this store's own, not only the first: with the
/// single-writer latch on, the next append to each chain the batch moved is written, and the
/// latch stays open.
#[test]
fn every_head_one_batch_moves_is_recorded_as_ours() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Arc::new(TakeGate::default());
    let log = Arc::new(
        SqliteAudit::open(dir.path().join("attenuo.sqlite"))
            .unwrap()
            .with_single_writer()
            .unwrap()
            .with_take_gate(Arc::clone(&gate)),
    );
    log.never_inline();
    let (a, b) = (t("acme"), t("beta"));
    let entries = one_held_batch(&log, &gate, &a, &b);
    assert_eq!(
        entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [1, 1, 2, 2]
    );
    // The gate stays open once released: each append below is a batch of its own.
    assert_eq!(log.chain_append(&b, record(20), PLAIN).unwrap().seq, 2);
    assert_eq!(log.chain_append(&a, record(21), PLAIN).unwrap().seq, 3);
    assert_eq!(log.append(record(22)).unwrap().seq, 3);
}

/// The single-writer latch (ADR-0038) watches each tenant's chain too: a store that keeps it
/// appends to a tenant's chain, and once another process appends to that chain, its next
/// append there is refused, nothing written, and the marker names the chain. The latch then
/// holds for every chain, the default one included.
#[test]
fn the_single_writer_latch_closes_on_a_tenant_chain_moved_by_another_writer() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attenuo.sqlite");
    let ours = SqliteAudit::open(&path)
        .unwrap()
        .with_single_writer()
        .unwrap();
    let a = t("acme");
    ours.append(record(0)).unwrap();
    ours.chain_append(&a, record(1), PLAIN).unwrap();
    ours.chain_append(&a, record(2), PLAIN).unwrap();

    let theirs = SqliteAudit::open(&path).unwrap();
    assert_eq!(theirs.chain_append(&a, record(3), PLAIN).unwrap().seq, 3);

    let r = ours.chain_append(&a, record(4), PLAIN);
    assert!(
        matches!(
            r,
            Err(AuditError::SingleWriterLatched {
                expected: 2,
                found: 3
            })
        ),
        "{r:?}"
    );
    assert_eq!(
        theirs.chain_head(&a).unwrap().unwrap().seq,
        3,
        "nothing written"
    );
    assert!(matches!(
        ours.append(record(5)),
        Err(AuditError::SingleWriterLatched { .. })
    ));
    assert!(matches!(
        ours.chain_append(&t("beta"), record(6), PLAIN),
        Err(AuditError::SingleWriterLatched { .. })
    ));
    drop(ours);
    drop(theirs);
    let marker = super::latch_marker::read(&rusqlite::Connection::open(&path).unwrap())
        .unwrap()
        .expect("the latch wrote its marker");
    assert_eq!(marker.chain.as_deref(), Some("acme"));
    assert_eq!((marker.expected_seq, marker.found_seq), (2, 3));
    // A restart keeps it closed.
    let again = SqliteAudit::open(&path)
        .unwrap()
        .with_single_writer()
        .unwrap();
    assert!(matches!(
        again.chain_append(&a, record(7), PLAIN),
        Err(AuditError::SingleWriterLatched { .. })
    ));
    drop(again);
    let shown = super::single_writer_latch(&path, super::SingleWriterAck::Show).unwrap();
    assert_eq!(shown.marker.unwrap().chain.as_deref(), Some("acme"));
    assert_eq!(shown.head.map(|h| h.0), Some(3), "the head of acme's chain");
}

/// A latch found on a tenant's chain is acknowledged with that chain's head seq, not the
/// default chain's: the next store writes the record of the acknowledgement into that chain,
/// naming it, and every chain is written again. The default chain gets no record.
#[test]
fn a_latch_on_a_tenant_chain_is_acknowledged_in_that_chain() {
    use super::{Acknowledged, SingleWriterAck};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attenuo.sqlite");
    let a = t("acme");
    let b = t("beta");
    {
        let ours = SqliteAudit::open(&path)
            .unwrap()
            .with_single_writer()
            .unwrap();
        ours.append(record(0)).unwrap();
        ours.chain_append(&a, record(1), PLAIN).unwrap();
        ours.chain_append(&b, record(2), PLAIN).unwrap();
        let theirs = SqliteAudit::open(&path).unwrap();
        theirs.chain_append(&a, record(3), PLAIN).unwrap();
        assert!(ours.chain_append(&a, record(4), PLAIN).is_err());
    }
    // Same name and seq in another chain: the default chain's head (1) and beta's (1) are
    // not acme's (2).
    for wrong in [1, 3] {
        let r = super::single_writer_latch(&path, SingleWriterAck::Head(wrong)).unwrap();
        assert_eq!(r.outcome, Acknowledged::WrongHead, "head {wrong}");
    }
    let r = super::single_writer_latch(&path, SingleWriterAck::Head(2)).unwrap();
    assert_eq!(r.outcome, Acknowledged::Acknowledged);
    assert_eq!((r.rows_after_expected, r.expected_row_intact), (1, true));
    assert_eq!(r.pending_acknowledgements, 1);
    let again = SqliteAudit::open(&path)
        .unwrap()
        .with_single_writer()
        .unwrap();
    let entries = again.chain_range(&a, 1, 10).unwrap();
    assert_eq!(entries.len(), 3, "{entries:?}");
    let ack = &entries[2].record;
    assert_eq!(ack.tool, super::ACKNOWLEDGE_TOOL);
    assert_eq!(ack.tenant.as_deref(), Some("acme"));
    let info = ack.single_writer.as_ref().unwrap();
    assert_eq!(info.chain.as_deref(), Some("acme"));
    assert_eq!(
        (info.expected_seq, info.found_seq, info.head_seq),
        (Some(1), Some(2), 2)
    );
    assert_eq!(info.head_hash, entries[1].entry_hash);
    // Nothing in the default chain or in beta's.
    assert_eq!(again.head().unwrap().map(|e| e.seq), Some(1));
    assert_eq!(again.chain_head(&b).unwrap().map(|e| e.seq), Some(1));
    // Every chain is written again, and acme's verifies.
    assert_eq!(again.chain_append(&a, record(5), PLAIN).unwrap().seq, 4);
    again.chain_append(&b, record(6), PLAIN).unwrap();
    again.append(record(7)).unwrap();
    assert!(again.chain_verify(&a).unwrap().ok, "acme's chain verifies");
    drop(again);
    let r = super::single_writer_latch(&path, SingleWriterAck::Show).unwrap();
    assert_eq!((r.marker, r.pending_acknowledgements), (None, 0));
}

/// A store reopened with the latch on remembers each tenant's head as the file holds it, so a
/// tenant's chain written before the start is no foreign append.
#[test]
fn the_single_writer_latch_takes_each_tenant_head_at_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attenuo.sqlite");
    let a = t("acme");
    {
        let before = SqliteAudit::open(&path).unwrap();
        before.chain_append(&a, record(0), PLAIN).unwrap();
    }
    let ours = SqliteAudit::open(&path)
        .unwrap()
        .with_single_writer()
        .unwrap();
    assert_eq!(ours.chain_append(&a, record(1), PLAIN).unwrap().seq, 2);
    // A chain the start did not see begins at its genesis: its first append is ours.
    assert_eq!(
        ours.chain_append(&t("beta"), record(2), PLAIN).unwrap().seq,
        1
    );
}

/// The store's own signing kids cover the tenants' checkpoints, so a key reload that drops
/// the key of a tenant's checkpoint is refused; a tenant's handle names its own chain's only.
#[test]
fn the_store_wide_signing_kids_include_the_tenant_checkpoints() {
    let issuer = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 1000);
    let a = t("acme");
    log.chain_append(&a, record(0), PLAIN).unwrap();
    assert!(log.signing_kids().unwrap().is_empty());
    log.chain_checkpoint_signed(&a, now()).unwrap();
    assert_eq!(
        log.signing_kids().unwrap().into_iter().collect::<Vec<_>>(),
        [issuer.key_id()]
    );
    assert!(log.checkpoints_between(0, u64::MAX).unwrap().is_empty());
}

/// Where each tenant's chain needs a key of its own, a chain with none is not the store's either:
/// what signed it is no key of the store's log.
#[test]
fn the_store_wide_signing_kids_leave_out_chains_that_need_their_own_key() {
    let own = issuer();
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer().detached_signer(), 1000);
    log.chains_require_own_keys();
    let a = t("acme");
    log.chain_set_signer(&a, Some(own.detached_signer()))
        .unwrap();
    log.chain_append(&a, record(0), PLAIN).unwrap();
    log.chain_checkpoint_signed(&a, now()).unwrap();
    log.chain_set_signer(&a, None).unwrap();
    assert!(log.signing_kids().unwrap().is_empty());
    assert_eq!(
        log.chain_signing_kids(&a)
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>(),
        [own.key_id()]
    );
}

/// The newest checkpoint of each chain, judged as one of that chain under the keys given.
#[test]
fn the_newest_checkpoint_is_the_chains_own_and_is_judged_under_the_keys_given() {
    let (one, two) = (issuer(), issuer());
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(one.detached_signer(), 1000);
    let (d, a, b) = (TenantId::default_tenant(), t("acme"), t("beta"));
    log.chain_set_signer(&a, Some(two.detached_signer()))
        .unwrap();
    let newest = |tenant: &TenantId, key| {
        log.chain_newest_checkpoint(tenant, &checkpoint_keys(&[key]))
            .unwrap()
    };
    for tenant in [&d, &a, &b] {
        assert_eq!(newest(tenant, &one), None);
    }
    for i in 0..2 {
        log.append(record(i)).unwrap();
        log.checkpoint_signed(now()).unwrap();
    }
    log.chain_append(&a, record(5), PLAIN).unwrap();
    log.chain_checkpoint_signed(&a, now()).unwrap();
    for (tenant, seq, key, other) in [(&d, 2, &one, &two), (&a, 1, &two, &one)] {
        let seen = newest(tenant, key).unwrap();
        assert_eq!(
            (seen.seq, seen.kid, seen.refused),
            (seq, key.key_id(), None)
        );
        let seen = newest(tenant, other).unwrap();
        assert_eq!((seen.seq, seen.kid), (seq, key.key_id()));
        assert!(seen.refused.is_some());
    }
    assert_eq!(newest(&b, &one), None);
}

/// Plan PR 7: a chain with no key fails closed on its own and is no failure of the signer:
/// its waiters are answered `NoCheckpointSigner`, and the signer is not reported failing
/// (`audit_checkpoint_signer_failing` stays 0) while the other chains are signed.
#[test]
fn a_keyless_chain_does_not_make_the_signer_failing() {
    let (_switch, _external, log) = switched_log(3);
    log.chains_require_own_keys();
    let (keyless, own) = (t("keyless"), t("owned"));
    log.chain_set_signer(&own, Some(issuer().detached_signer()))
        .unwrap();
    for i in 0..3 {
        log.chain_append(&own, record(i), PLAIN).unwrap();
        log.chain_append(&keyless, record(i), PLAIN).unwrap();
    }
    let r = log.chain_settle_checkpoints(&keyless);
    assert!(matches!(r, Err(AuditError::NoCheckpointSigner)), "{r:?}");
    log.chain_settle_checkpoints(&own).unwrap();
    assert!(
        !log.signer_stats().failing,
        "a keyless chain is no failure of the signer"
    );
}

/// Plan PR 11 ("A floods the writer: B's appends finish within one round"): while the writer
/// holds a batch, A sends more appends than its share. Those past the share are refused at
/// once and take no place in the queue; B's append still finds a place, and is written by the
/// first commit after the writer is let go, together with A's queued ones. Without the share,
/// A's flood fills the whole queue and B is refused.
#[test]
fn a_flood_of_one_tenant_leaves_another_a_place_in_the_writer() {
    let gate = Arc::new(TakeGate::default());
    let probe = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::new(
        SqliteAudit::open_in_memory()
            .unwrap()
            .with_append_limits(8, std::time::Duration::from_secs(60))
            .with_probe(Arc::clone(&probe))
            .with_take_gate(Arc::clone(&gate)),
    );
    log.never_inline();
    let (a, b) = (t("a-flood"), t("b-quiet"));
    log.chain_shares().set(&a, 4);
    let first = {
        let log = Arc::clone(&log);
        std::thread::spawn(move || log.append(record(0)).unwrap())
    };
    gate.wait_taken();
    let mut flood = Vec::new();
    let mut refused = 0;
    for n in 1..=14 {
        let appender = Arc::clone(&log);
        let tenant = a.clone();
        let before = log.pending_appends();
        let h = std::thread::spawn(move || appender.chain_append(&tenant, record(n), PLAIN));
        // Each append either queues or is refused at once; wait for whichever it is.
        while log.pending_appends() == before && !h.is_finished() {
            std::thread::yield_now();
        }
        if h.is_finished() {
            let r = h.join().unwrap();
            assert!(
                matches!(r, Err(AuditError::Overloaded(crate::SHARE_FULL))),
                "{r:?}"
            );
            refused += 1;
        } else {
            flood.push(h);
        }
    }
    assert_eq!((flood.len(), refused), (4, 10));
    let quiet = {
        let log = Arc::clone(&log);
        let b = b.clone();
        std::thread::spawn(move || log.chain_append(&b, record(100), PLAIN))
    };
    // Every job in the writer's channel (the first record's, A's four and B's), not only
    // counted as pending: see `one_held_batch`.
    while gate.sent() < 1 + 4 + 1 && !quiet.is_finished() {
        std::thread::yield_now();
    }
    probe.lock().unwrap().clear();
    gate.release();
    first.join().unwrap();
    let entry = quiet.join().unwrap().expect("B's append finds a place");
    assert_eq!(entry.seq, 1);
    for h in flood {
        h.join().unwrap().unwrap();
    }
    let commits: Vec<String> = probe
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.starts_with("commit"))
        .cloned()
        .collect();
    // The first commit is the batch the writer held; B is in the next one.
    assert!(
        commits
            .get(1)
            .is_some_and(|c| c.split([' ', ',']).any(|h| h == "b-quiet:1")),
        "B is in the first commit after the held batch: {commits:?}"
    );
    assert_eq!(log.chain_shares().get(&a).unwrap().held(), 0);
}

/// Two tenants at their shares together (ADR-0039 section 8; the room kept for the default
/// chain): with a queue of 8, the tenants may hold 7 places together, so when A holds its
/// share of 4 and B fills the rest (3), B's next append is refused at once, and an append of
/// the default chain still finds a place in the queue. Without the total, A and B at their
/// shares of 4 each fill the queue and the default chain's append is refused.
#[test]
fn two_tenants_at_their_shares_leave_the_default_chain_a_place() {
    let gate = Arc::new(TakeGate::default());
    let log = Arc::new(
        SqliteAudit::open_in_memory()
            .unwrap()
            .with_append_limits(8, std::time::Duration::from_secs(60))
            .with_take_gate(Arc::clone(&gate)),
    );
    log.never_inline();
    let (a, b) = (t("a-noisy"), t("b-noisy"));
    log.chain_shares().set(&a, 4);
    log.chain_shares().set(&b, 4);
    log.chain_shares().set_tenants_total(7);
    let first = {
        let log = Arc::clone(&log);
        std::thread::spawn(move || log.append(record(0)).unwrap())
    };
    gate.wait_taken();
    let mut queued = Vec::new();
    let mut refused = Vec::new();
    for (tenant, n) in [(&a, 5), (&b, 5)] {
        for i in 0..n {
            let appender = Arc::clone(&log);
            let tenant = tenant.clone();
            let before = log.pending_appends();
            let h =
                std::thread::spawn(move || appender.chain_append(&tenant, record(10 + i), PLAIN));
            while log.pending_appends() == before && !h.is_finished() {
                std::thread::yield_now();
            }
            if h.is_finished() {
                refused.push(h.join().unwrap());
            } else {
                queued.push(h);
            }
        }
    }
    assert_eq!(queued.len(), 7, "A's 4 and B's 3");
    assert_eq!(refused.len(), 3, "A's fifth, B's fourth and fifth");
    assert!(refused
        .iter()
        .all(|r| matches!(r, Err(AuditError::Overloaded(crate::SHARE_FULL)))));
    assert_eq!(log.chain_shares().tenants_held(), 7);
    let default = {
        let log = Arc::clone(&log);
        std::thread::spawn(move || log.append(record(100)))
    };
    // The default chain's append is in the queue (the eighth place) or was refused.
    while log.queued_appends() < 8 && !default.is_finished() {
        std::thread::yield_now();
    }
    assert!(!default.is_finished(), "the default chain's append queued");
    gate.release();
    first.join().unwrap();
    default
        .join()
        .unwrap()
        .expect("the default chain's append finds a place");
    for h in queued {
        h.join().unwrap().unwrap();
    }
    assert_eq!(log.chain_shares().tenants_held(), 0);
}

/// The table the list of the chains is read from, renamed away or back.
fn rename(log: &SqliteAudit, from: &str, to: &str) {
    log.inner
        .conn
        .lock()
        .unwrap()
        .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
        .unwrap();
}

fn eventually(ready: impl Fn() -> bool) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !ready() {
        if std::time::Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    true
}

/// The list of the chains cannot be read while no caller waits: the signer says that it fails,
/// and tries again by itself until it can.
#[test]
fn a_list_of_chains_that_cannot_be_read_is_read_again() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let log = SqliteAudit::open(&path)
        .unwrap()
        .with_checkpointing(issuer().detached_signer(), 3);
    let owed = t("owed");
    // Written by another handle, so that no commit wakes this one's signer.
    let other = SqliteAudit::open(&path).unwrap();
    log.append(record(0)).unwrap();
    log.checkpoint_signed(now()).unwrap();
    for i in 0..3 {
        other.chain_append(&owed, record(i), PLAIN).unwrap();
    }
    rename(&log, "chain_meta", "chain_meta_away");
    log.append(record(1)).unwrap();
    log.checkpoint_signed(now()).unwrap();
    assert!(eventually(|| log.signer_stats().failing));
    rename(&log, "chain_meta_away", "chain_meta");
    // Nothing asks for a pass from here on.
    assert!(eventually(|| seqs(&log, &owed) == [3]));
    assert!(eventually(|| !log.signer_stats().failing));
}

/// Callers wait on chains with nothing to sign while the list of the chains cannot be read: a
/// chain with no key, one with no record, and one whose checkpoints are all signed. The first is
/// told that it has no key, the others get the error of the read, and the signer counts as
/// failing until the list can be read again, not until those chains are asked for again.
#[test]
fn a_chain_waited_on_while_the_list_is_unread_is_not_left_failing() {
    let (_switch, _external, log) = switched_log(3);
    log.chains_require_own_keys();
    let (keyless, empty, settled) = (t("keyless"), t("empty"), t("settled"));
    for tenant in [&empty, &settled] {
        log.chain_set_signer(tenant, Some(issuer().detached_signer()))
            .unwrap();
    }
    for i in 0..3 {
        log.chain_append(&settled, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&settled).unwrap();
    rename(&log, "chain_meta", "chain_meta_away");
    let r = log.chain_settle_checkpoints(&keyless);
    assert!(matches!(r, Err(AuditError::NoCheckpointSigner)), "{r:?}");
    for tenant in [&empty, &settled] {
        let r = log.chain_settle_checkpoints(tenant);
        assert!(matches!(r, Err(AuditError::Storage(_))), "{r:?}");
    }
    assert!(log.signer_stats().failing);
    rename(&log, "chain_meta_away", "chain_meta");
    assert!(eventually(|| !log.signer_stats().failing));
}

/// A file with a log that has a checkpoint every three entries, where each tenant has a key of
/// its own, `own` for `tenant`, and serves one chain in a pass.
fn with_key(path: &std::path::Path, own: &attenuo_token::Issuer, tenant: &TenantId) -> SqliteAudit {
    let log = SqliteAudit::open(path)
        .unwrap()
        .with_checkpointing(issuer().detached_signer(), 3)
        .with_chains_per_pass(1);
    log.chains_require_own_keys();
    log.chain_set_signer(tenant, Some(own.detached_signer()))
        .unwrap();
    log
}

fn write(log: &SqliteAudit, tenant: &TenantId, rows: std::ops::Range<i64>) {
    for i in rows {
        log.chain_append(tenant, record(i), PLAIN).unwrap();
    }
}

/// The passes that run by themselves in a time in which a signer that looks again every second
/// does so twice. The one that runs now may end in it on a slow machine, so one says nothing.
fn passes_in_a_while(log: &SqliteAudit) -> u64 {
    std::thread::sleep(std::time::Duration::from_millis(300));
    let before = log.inner.signer.passes();
    std::thread::sleep(std::time::Duration::from_millis(2_500));
    log.inner.signer.passes() - before
}

/// A pass serves one chain. The one of `a-down` fails, the next serves `d-good` and fails at
/// nothing. When the key of `a-down` answers again its checkpoint is signed, though nothing
/// asks for a pass.
#[test]
fn a_chain_the_last_pass_left_out_is_signed_when_its_key_is_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let (switch, own) = switched_issuer();
    let (a, d) = (t("a-down"), t("d-good"));
    let log = with_key(&path, &own, &a);
    log.chain_set_signer(&d, Some(issuer().detached_signer()))
        .unwrap();
    log.append(record(0)).unwrap();
    log.checkpoint_signed(now()).unwrap();
    switch.set(SwitchMode::Down);
    // Another handle writes: it asks this one for nothing.
    let writer = SqliteAudit::open(&path).unwrap();
    write(&writer, &a, 0..3);
    write(&writer, &d, 0..3);
    log.append(record(1)).unwrap();
    let _ = log.checkpoint_signed(now());
    assert!(eventually(|| seqs(&log, &d) == [3]));
    assert!(seqs(&log, &a).is_empty() && log.signer_stats().failing);
    switch.set(SwitchMode::Good);
    assert!(eventually(|| seqs(&log, &a) == [3]));
    assert!(eventually(|| !log.signer_stats().failing));
    assert!(passes_in_a_while(&log) <= 1);
}

/// The key of a chain that failed is taken away: that is no failure of the signer, and no pass
/// runs for it. With a key again it is signed.
#[test]
fn a_failed_chain_that_lost_its_key_keeps_no_pass_running() {
    let dir = tempfile::tempdir().unwrap();
    let (switch, own) = switched_issuer();
    let a = t("a-down");
    let log = with_key(&dir.path().join("audit.db"), &own, &a);
    switch.set(SwitchMode::Down);
    write(&log, &a, 0..3);
    assert!(eventually(|| log.signer_stats().failing));
    log.chain_set_signer(&a, None).unwrap();
    assert!(eventually(|| !log.signer_stats().failing));
    assert!(passes_in_a_while(&log) <= 1);
    let r = log.chain_settle_checkpoints(&a);
    assert!(matches!(r, Err(AuditError::NoCheckpointSigner)), "{r:?}");
    assert!(!log.signer_stats().failing);
    switch.set(SwitchMode::Good);
    log.chain_set_signer(&a, Some(own.detached_signer()))
        .unwrap();
    log.chain_settle_checkpoints(&a).unwrap();
    assert_eq!(seqs(&log, &a), [3]);
}

/// A checkpoint of a head that owes none is asked for and fails, first for a chain with no record
/// in a store that has no tenant's chain at all. Each failure ends by itself: the next pass finds
/// that nothing is owed, and does not ask the key.
#[test]
fn a_failure_of_a_chain_that_owes_nothing_ends() {
    let dir = tempfile::tempdir().unwrap();
    let (switch, own) = switched_issuer();
    let a = t("acme");
    let log = with_key(&dir.path().join("audit.db"), &own, &a);
    switch.set(SwitchMode::Down);
    for rows in [0..0, 0..1] {
        write(&log, &a, rows);
        let r = log.chain_checkpoint_signed(&a, now());
        assert!(matches!(r, Err(AuditError::Signer(_))), "{r:?}");
        assert!(eventually(|| !log.signer_stats().failing));
    }
    assert!(passes_in_a_while(&log) <= 1);
}

/// Set `column` of `acme`'s row at `seq` to `value`, which the log's own trigger would refuse.
fn change_row(log: &SqliteAudit, seq: u64, column: &str, value: &str) {
    let sql = format!(
        "DROP TRIGGER tenant_audit_no_update; \
         UPDATE tenant_audit SET {column} = {value} WHERE tenant = 'acme' AND seq = {seq}"
    );
    log.inner.conn.lock().unwrap().execute_batch(&sql).unwrap();
}

/// A chain is stopped at a row that does not hold together, and then loses its key. The caller
/// who asks for it is told that it has no key, but the signer still counts as failing: the row
/// is no matter of the key. No pass is to run for it meanwhile.
#[test]
fn a_chain_with_a_bad_row_stays_failing_without_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let (own, a) = (issuer(), t("acme"));
    // Each pass runs when it is asked for: the one after the first would sign the head.
    let log = with_key(&path, &own, &a).with_inline_signer();
    write(&SqliteAudit::open(&path).unwrap(), &a, 0..5);
    change_row(&log, 3, "record_json", "'{'");
    let r = log.chain_settle_checkpoints(&a).unwrap_err().to_string();
    assert!(r.contains("corrupt audit entry at seq 3"), "{r}");
    assert!(log.inner.a_failed_chain_wants_a_pass());
    log.chain_set_signer(&a, None).unwrap();
    for _ in 0..2 {
        let r = log.chain_settle_checkpoints(&a);
        assert!(matches!(r, Err(AuditError::NoCheckpointSigner)), "{r:?}");
        let stats = log.signer_stats();
        assert_eq!((stats.failing, stats.refused_rows), (true, 1));
        assert!(!log.inner.a_failed_chain_wants_a_pass());
    }
    // With its key again its head is signed, as the pass after the first would have done.
    log.chain_set_signer(&a, Some(own.detached_signer()))
        .unwrap();
    log.chain_settle_checkpoints(&a).unwrap();
    assert_eq!(seqs(&log, &a), [5]);
    assert!(!log.signer_stats().failing);
}

/// The same for a row with a column of another type: the read of the row fails, as it does when
/// the database cannot be read, but this failure stays when the key goes.
#[test]
fn a_chain_with_a_row_that_cannot_be_read_stays_failing_without_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let (own, a) = (issuer(), t("acme"));
    let log = with_key(&path, &own, &a).with_inline_signer();
    write(&SqliteAudit::open(&path).unwrap(), &a, 0..5);
    change_row(&log, 3, "reason", "CAST(reason AS BLOB)");
    let r = log.chain_settle_checkpoints(&a).unwrap_err().to_string();
    assert!(r.contains("Invalid column type"), "{r}");
    log.chain_set_signer(&a, None).unwrap();
    for _ in 0..2 {
        let r = log.chain_settle_checkpoints(&a);
        assert!(matches!(r, Err(AuditError::NoCheckpointSigner)), "{r:?}");
        assert!(log.signer_stats().failing);
        assert!(!log.inner.a_failed_chain_wants_a_pass());
    }
    assert!(seqs(&log, &a).is_empty());
}

/// The key of a failed chain goes away after the pass that failed, as it does during a later pass
/// that leaves the chain out. The signer is to look again though the chain has no key, since only a
/// pass can take the failure away; the next pass does, and asks for no other.
#[test]
fn a_key_that_goes_during_a_pass_leaves_no_failure() {
    let dir = tempfile::tempdir().unwrap();
    let (switch, own) = switched_issuer();
    let a = t("a-down");
    let log = with_key(&dir.path().join("audit.db"), &own, &a).with_inline_signer();
    switch.set(SwitchMode::Down);
    write(&log, &a, 0..3);
    let r = log.chain_settle_checkpoints(&a);
    assert!(matches!(r, Err(AuditError::Signer(_))), "{r:?}");
    log.chain_set_signer(&a, None).unwrap();
    assert!(log.signer_stats().failing && log.inner.a_failed_chain_wants_a_pass());
    log.append(record(0)).unwrap();
    log.checkpoint_signed(now()).unwrap();
    assert!(!log.signer_stats().failing && !log.inner.a_failed_chain_wants_a_pass());
}

/// The signer is stopped for a row of a chain that changed after it was written: it stays
/// stopped, and says so, when that chain loses its key.
#[test]
fn a_changed_row_stops_the_signer_without_the_key_of_its_chain_too() {
    let dir = tempfile::tempdir().unwrap();
    let (own, a) = (issuer(), t("acme"));
    let log = with_key(&dir.path().join("audit.db"), &own, &a);
    write(&log, &a, 0..2);
    change_row(&log, 2, "entry_hash", "printf('%064d', 0)");
    let r = log.chain_checkpoint_signed(&a, now());
    assert!(
        matches!(r, Err(AuditError::SignerLatched { seq: 2 })),
        "{r:?}"
    );
    log.chain_set_signer(&a, None).unwrap();
    let r = log.chain_settle_checkpoints(&a);
    assert!(
        matches!(r, Err(AuditError::SignerLatched { seq: 2 })),
        "{r:?}"
    );
    let stats = log.signer_stats();
    assert_eq!((stats.failing, stats.latched_at), (true, Some(2)));
}

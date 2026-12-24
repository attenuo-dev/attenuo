//! Plan item 9 (reads and keys): what the server reads from a signed log besides its chain.
//! Filtered ranges, a record by its id, the first record of a kind after a seq, the issuance
//! record of each lease, checkpoints before a seq, the signing keys and a key rotation, the
//! flush at shutdown, the verify before an automatic prune, and the anchors a sink delivers.

use attenuo_audit::record_seal::PageEntry;
use attenuo_audit::{RecordFilter, TenantAuditStore};
use attenuo_core::{Decision, DelegationChain, LeaseId, RecordKind};
use time::Duration;

use crate::cases::signed_log::{
    checkpoint_seqs, expect_of, fill_signed, head, limits, prune, signed, DIGEST,
};
use crate::common::{chain, record_for, t0};
use crate::factory::Factory;
use crate::support::{keys, keys_of, policies_reload, switched_issuer};

fn seqs(entries: &[attenuo_audit::AuditEntry]) -> Vec<u64> {
    entries.iter().map(|e| e.seq).collect()
}

/// Six records of two chains: an exchange, decisions, a renewal.
fn kinded(log: &dyn TenantAuditStore) {
    let c1 = chain("user:mudit", ("l1", "l2"));
    let c2 = chain("user:other", ("m1", "m2"));
    let kinds = [
        (&c1, RecordKind::Exchange, Decision::Allow),
        (&c1, RecordKind::Decision, Decision::Allow),
        (&c2, RecordKind::Exchange, Decision::Allow),
        (&c2, RecordKind::Decision, Decision::Deny),
        (&c1, RecordKind::LeaseRenew, Decision::Allow),
        (&c2, RecordKind::Decision, Decision::Allow),
    ];
    for (i, (c, k, d)) in kinds.into_iter().enumerate() {
        log.append(record_for(c, i, d).with_kind(k)).unwrap();
    }
}

pub fn filtered_and_indexed_reads(f: &dyn Factory) {
    let name = f.name();
    let (_, _, db) = signed(f, 100);
    let log = db.audit();
    kinded(log);
    let filter = |kind, chain_id: Option<&str>, decision| RecordFilter {
        kind,
        chain_id: chain_id.map(str::to_owned),
        tool: None,
        decision,
    };
    let read =
        |from, to, f: &RecordFilter, limit| seqs(&log.range_filtered(from, to, f, limit).unwrap());
    assert_eq!(
        read(1, 6, &RecordFilter::default(), 100),
        [1, 2, 3, 4, 5, 6],
        "{name}"
    );
    assert_eq!(
        read(1, 6, &filter(Some(RecordKind::Exchange), None, None), 100),
        [1, 3],
        "{name}"
    );
    assert_eq!(
        read(1, 6, &filter(None, Some("m1"), None), 100),
        [3, 4, 6],
        "{name}"
    );
    assert_eq!(
        read(1, 6, &filter(None, Some("m1"), Some(Decision::Allow)), 100),
        [3, 6],
        "{name}"
    );
    assert_eq!(
        read(2, 5, &filter(None, Some("l1"), None), 100),
        [2, 5],
        "{name}: within the range"
    );
    assert_eq!(
        read(1, 6, &filter(Some(RecordKind::Decision), None, None), 2),
        [2, 4],
        "{name}: the limit"
    );
    assert!(
        read(7, 9, &RecordFilter::default(), 100).is_empty(),
        "{name}"
    );

    // A record by its id; an unknown id is no error.
    for seq in 1..=6 {
        let e = log.entry_at(seq).unwrap().unwrap();
        let got = log.entry_by_record_id(&e.record.id.to_string()).unwrap();
        assert_eq!(got.map(|g| g.seq), Some(seq), "{name}");
        // An entry in the clear gives its record as it is, and needs no key.
        assert_eq!(log.open_entry(&e).unwrap(), e.record, "{name}");
        let page = log.open_page(std::slice::from_ref(&e), None).unwrap();
        assert!(matches!(page[..], [PageEntry::Clear]), "{name}");
    }
    assert!(!log.seals_records(), "{name}: the log was given no keys");
    assert_eq!(
        log.entry_by_record_id("00000000-0000-4000-8000-000000000000")
            .unwrap(),
        None,
        "{name}"
    );

    // Nothing is sealed here: no range asks for the export format of a sealed log, and an
    // entry opens as the record it is.
    for (from, through) in [(1, 6), (2, 5), (1, u64::MAX), (7, 9), (5, 2)] {
        assert!(!log.holds_sealed(from, through).unwrap(), "{name}");
    }
    let e = log.entry_at(3).unwrap().unwrap();
    assert_eq!(log.open_entry(&e).unwrap(), e.record, "{name}");

    // The first record of a kind, tool and decision after a seq.
    let tool = log.entry_at(2).unwrap().unwrap().record.tool;
    let first = |after, kind, decision: Decision| {
        log.first_entry_after(after, kind, &tool, &decision)
            .unwrap()
            .map(|e| e.seq)
    };
    assert_eq!(
        first(0, RecordKind::Decision, Decision::Allow),
        Some(2),
        "{name}"
    );
    assert_eq!(
        first(2, RecordKind::Decision, Decision::Allow),
        Some(6),
        "{name}"
    );
    assert_eq!(
        first(0, RecordKind::Decision, Decision::Deny),
        Some(4),
        "{name}"
    );
    assert_eq!(
        first(6, RecordKind::Decision, Decision::Allow),
        None,
        "{name}"
    );
    log.append(policies_reload(7)).unwrap();
    assert_eq!(
        log.first_entry_after(
            0,
            RecordKind::Admin,
            "admin.policies.reload",
            &Decision::Allow
        )
        .unwrap()
        .map(|e| e.seq),
        Some(7),
        "{name}"
    );
}

/// The issuance record of each lease: the `root_token` or `exchange` record whose last lease
/// it is, the earliest when there are several; a decision is not one.
pub fn issuance_records_name_each_leases_record(f: &dyn Factory) {
    let name = f.name();
    let (_, _, db) = signed(f, 100);
    let log = db.audit();
    let two = chain("user:mudit", ("l1", "l2"));
    let one = DelegationChain {
        hops: two.hops[..1].to_vec(),
        ..two.clone()
    };
    log.append(record_for(&two, 0, Decision::Allow)).unwrap();
    log.append(record_for(&one, 1, Decision::Allow).with_kind(RecordKind::RootToken))
        .unwrap();
    log.append(record_for(&two, 2, Decision::Allow).with_kind(RecordKind::Exchange))
        .unwrap();
    log.append(record_for(&two, 3, Decision::Allow).with_kind(RecordKind::Exchange))
        .unwrap();
    let (l1, l2, l3) = (LeaseId::new("l1"), LeaseId::new("l2"), LeaseId::new("l3"));
    let got = log.issuance_records("l1", &[&l1, &l2, &l3]).unwrap();
    let by: Vec<(&str, u64)> = got
        .iter()
        .map(|e| (e.record.leases.last().unwrap().0.as_str(), e.seq))
        .collect();
    assert_eq!(by, [("l1", 2), ("l2", 3)], "{name}");
    assert!(
        log.issuance_records("nope", &[&l1]).unwrap().is_empty(),
        "{name}"
    );
}

/// The stored checkpoints before a seq, newest first; the keys that signed what the log
/// holds; a rotation that signs from then on with the new key and leaves the old checkpoints
/// as they were; and the flush at shutdown, which changes nothing a reader sees.
pub fn checkpoints_keys_and_rotation(f: &dyn Factory) {
    let name = f.name();
    let (_, first, db) = signed(f, 5);
    let log = db.audit();
    fill_signed(log, 0, 12);
    assert_eq!(checkpoint_seqs(log), [5, 10], "{name}");
    let before = |b, limit| -> Vec<u64> {
        log.checkpoints_before(b, limit)
            .unwrap()
            .iter()
            .map(|c| c.seq)
            .collect()
    };
    assert_eq!(before(u64::MAX, 10), [10, 5], "{name}: newest first");
    assert_eq!(before(10, 10), [5], "{name}: strictly before");
    assert_eq!(before(u64::MAX, 1), [10], "{name}");
    assert!(before(5, 10).is_empty(), "{name}");

    let old = log
        .checkpoint_signer_kid()
        .expect("a signing log has a kid");
    assert_eq!(
        log.signing_kids().unwrap().into_iter().collect::<Vec<_>>(),
        std::slice::from_ref(&old),
        "{name}"
    );
    let (_, second) = switched_issuer();
    assert_eq!(
        log.set_checkpoint_signer(second.detached_signer()).unwrap(),
        old,
        "{name}"
    );
    let new = log.checkpoint_signer_kid().unwrap();
    assert_ne!(new, old, "{name}");
    // The old key stays trusted, as a rotation that keeps it among the retired keys: a
    // tenant's chain trusts only the keys it is given (plan PR 7), the new signer alone here.
    log.trust_checkpoint_keys(&keys(&first)).unwrap();
    fill_signed(log, 12, 15);
    let cps = log.checkpoints_before(u64::MAX, 10).unwrap();
    let kids: Vec<(u64, &str)> = cps.iter().map(|c| (c.seq, c.kid.as_str())).collect();
    assert_eq!(
        kids,
        [(15, new.as_str()), (10, old.as_str()), (5, old.as_str())],
        "{name}"
    );
    let signing: Vec<String> = log.signing_kids().unwrap().into_iter().collect();
    let mut want = vec![old, new];
    want.sort();
    assert_eq!(signing, want, "{name}");
    // Both keys verify the log; either one alone does not.
    assert!(
        log.verify_chain_signed(&keys_of(&[&first, &second]))
            .unwrap()
            .ok,
        "{name}"
    );
    assert!(
        !log.verify_chain_signed(&keys(&first)).unwrap().ok,
        "{name}"
    );

    let at = head(log);
    log.flush_storage().unwrap();
    assert_eq!(head(log), at, "{name}");
    assert!(log.verify_chain().unwrap().ok, "{name}");
}

/// The verify an automatic prune runs first, over the part it removes; then the anchor of the
/// prune, queued for the sink until marked delivered (once), and listed before a seq.
pub fn retained_verify_and_anchor_shipping(f: &dyn Factory) {
    let name = f.name();
    let (_, issuer, db) = signed(f, 5);
    let log = db.audit();
    fill_signed(log, 0, 20);
    let r = log.verify_retained_through(10, &keys(&issuer)).unwrap();
    assert!(r.ok, "{name}: {r:?}");
    assert_eq!(r.last_signed_seq, Some(10), "{name}: {r:?}");
    assert!(r.bad_checkpoints.is_empty(), "{name}");
    assert!(log.unshipped_anchors().unwrap().is_empty(), "{name}");
    assert!(
        log.anchors_before(u64::MAX, 10).unwrap().is_empty(),
        "{name}"
    );

    prune(log, 10, DIGEST, &expect_of(log, 1, 10), &limits()).unwrap();
    let unshipped = log.unshipped_anchors().unwrap();
    assert_eq!(unshipped.len(), 1, "{name}");
    assert_eq!(unshipped[0].anchor.through_seq, 10, "{name}");
    assert_eq!(unshipped[0].shipped_at, None, "{name}");
    let listed = log.anchors_before(u64::MAX, 10).unwrap();
    assert_eq!(listed, unshipped, "{name}");
    assert!(
        log.anchors_before(10, 10).unwrap().is_empty(),
        "{name}: strictly before"
    );

    // Marked delivered: off the queue, and only the first delivery is kept.
    let at = t0() + Duration::days(201);
    log.mark_anchor_shipped(10, at).unwrap();
    assert!(log.unshipped_anchors().unwrap().is_empty(), "{name}");
    let shipped = log.newest_anchor().unwrap().unwrap().shipped_at;
    assert!(shipped.is_some(), "{name}");
    log.mark_anchor_shipped(10, at + Duration::days(1)).unwrap();
    assert_eq!(
        log.newest_anchor().unwrap().unwrap().shipped_at,
        shipped,
        "{name}"
    );
    // An unknown anchor changes nothing.
    log.mark_anchor_shipped(999, at).unwrap();
    assert_eq!(log.anchors_before(u64::MAX, 10).unwrap().len(), 1, "{name}");
    // The verify after the prune walks from the anchor.
    let r = log.verify_retained_through(15, &keys(&issuer)).unwrap();
    assert!(r.ok, "{name}: {r:?}");
    assert_eq!(r.pruned_through, Some(10), "{name}: {r:?}");
}

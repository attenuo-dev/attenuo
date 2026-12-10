//! A tenant's chain imported from a single-tenant store
//! ([`attenuo_audit::AuditChainsIn::chain_import`]):
//! the source's retained entries, checkpoints and anchors stored as they were, under a
//! `chain_meta` row of the imported form ([`ChainMeta`]); the chain verifies from its genesis or
//! its newest imported anchor, and goes on as the tenant's own from one past the imported head.

use attenuo_audit::{
    AuditChainsIn, AuditError, AuditStore, ChainImport, ChainMeta, ChainOptions, Checkpoint,
    CheckpointKeys, GENESIS_HASH, IMPORTED_GENESIS_VERSION, IMPORTED_HEAD_MAX,
};
use attenuo_core::TenantId;
use attenuo_token::Issuer;

use crate::cases::signed_log::{limits, now, signed, DIGEST};
use crate::common::record;
use crate::factory::Factory;
use crate::support::{keys, keys_of, prune_record, switched_issuer};

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

fn tenant(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

fn not_served<T: std::fmt::Debug>(r: &Result<T, AuditError>) -> bool {
    matches!(r, Err(AuditError::ChainNotServed(_)))
}

/// What `log`, a single-tenant store's default chain, retains: its entries, the checkpoints it
/// keeps and its anchors, oldest first.
fn export_of(log: &dyn AuditStore) -> ChainImport {
    let mut anchors = log.anchors_before(u64::MAX, 100).unwrap();
    anchors.sort_by_key(|a| a.anchor.through_seq);
    ChainImport {
        entries: log.range(1, 1000).unwrap(),
        checkpoints: log.checkpoints_between(0, u64::MAX).unwrap(),
        anchors,
    }
}

/// `import` is refused for `t` on `log` for the reason `why` (a part of the message), and
/// leaves `t` with no chain.
#[track_caller]
fn refused(
    log: &dyn AuditChainsIn,
    t: &TenantId,
    import: &ChainImport,
    keys: &CheckpointKeys,
    why: &str,
) {
    let r = log.chain_import(t, import, keys);
    match &r {
        Err(AuditError::ChainNotServed(m)) => assert!(m.contains(why), "{m} (wanted: {why})"),
        other => panic!("{other:?} (wanted: {why})"),
    }
    assert_eq!(log.chain_meta(t).unwrap(), None);
    assert_eq!(log.chain_head(t).unwrap(), None);
}

/// The refusal of what the source's keys do not authenticate.
const UNVERIFIED: &str = "does not verify under the keys given";
/// The refusal of an import whose head has no checkpoint that verifies.
const HEAD_UNSIGNED: &str = "has no checkpoint that verifies under the keys given";

/// A source never pruned: five entries signed every two, and its head signed, so it keeps
/// the checkpoints at 2, 4 and 5.
fn unpruned_source(f: &dyn Factory) -> (Issuer, ChainImport) {
    let (_s, source, src) = signed(f, 2);
    for i in 0..5 {
        src.raw_audit().append(record(i)).unwrap();
        src.raw_audit().settle_checkpoints().unwrap();
    }
    src.raw_audit().checkpoint_signed(now()).unwrap();
    (source, export_of(src.raw_audit()))
}

/// A source pruned once: ten entries signed every two, pruned through 4, so it keeps seqs 5 to
/// 11 (the prune record at 11), the checkpoints from 4 on and one anchor.
fn pruned_source(f: &dyn Factory) -> (Issuer, ChainImport) {
    let (_switch, issuer, db) = signed(f, 2);
    let log = db.raw_audit();
    for i in 0..10 {
        log.append(record(i)).unwrap();
        log.settle_checkpoints().unwrap();
    }
    let expect = attenuo_audit::PruneExpect {
        from: Some(1),
        through_hash: Some(log.entry_at(4).unwrap().unwrap().entry_hash),
    };
    log.prune_through_expecting(4, Some(DIGEST.into()), &expect, &limits(), &prune_record)
        .unwrap();
    while !log.prune_step(100).unwrap().done {}
    log.settle_checkpoints().unwrap();
    (issuer, export_of(log))
}

/// An imported chain is stored as its source held it: version 1 below `v2_from_seq`, from its
/// newest anchor; it verifies under the source's keys; the store signs nothing of its imported
/// section, and the tenant's own records go on from one past the imported head, as version 2.
/// A prune through the imported section is refused; one through the first version 2
/// checkpoint takes the imported rows with it.
pub fn an_imported_chain_goes_on_as_the_tenants(f: &dyn Factory) {
    let name = f.name();
    let (source, import) = pruned_source(f);
    let seqs: Vec<u64> = import.entries.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, (5..=11).collect::<Vec<_>>(), "{name}");
    assert_eq!(import.anchors.len(), 1, "{name}");
    assert_eq!(import.checkpoints.first().map(|c| c.seq), Some(4), "{name}");

    let (_switch, issuer, db) = signed(f, 3);
    let log = db.raw_audit();
    let a = tenant("chain-a");
    let both = keys_of(&[&source, &issuer]);

    assert_eq!(log.chain_meta(&a).unwrap(), None, "{name}");
    // Under the target's keys alone the source's checkpoints do not verify: nothing written.
    refused(log, &a, &import, &keys(&issuer), UNVERIFIED);

    let meta = log.chain_import(&a, &import, &both).unwrap();
    assert_eq!(
        meta,
        ChainMeta::from_row(IMPORTED_GENESIS_VERSION, 4, 12).unwrap(),
        "{name}"
    );
    assert!(meta.is_imported(), "{name}");
    assert_eq!(log.chain_meta(&a).unwrap(), Some(meta), "{name}");
    assert_eq!(
        log.chain_range(&a, 1, 100).unwrap(),
        import.entries,
        "{name}"
    );
    let head = log.chain_head(&a).unwrap().unwrap();
    assert_eq!(&head, import.entries.last().unwrap(), "{name}");
    assert_eq!(
        head.record.tenant, None,
        "{name}: an imported record names no tenant"
    );
    let report = log.chain_verify_signed(&a, &both).unwrap();
    assert!(report.ok, "{name}: {report:?}");
    assert_eq!(report.pruned_through, Some(4), "{name}");

    // A second import of the same tenant is refused, and changes nothing.
    let again = log.chain_import(&a, &import, &both);
    assert!(not_served(&again), "{name}: {again:?}");
    assert_eq!(log.chain_meta(&a).unwrap(), Some(meta), "{name}");
    assert_eq!(
        log.chain_range(&a, 1, 100).unwrap(),
        import.entries,
        "{name}"
    );

    // The store signs nothing of the imported section, its head included.
    assert_eq!(log.chains_checkpoint_if_new(now()).unwrap(), 0, "{name}");
    assert_eq!(
        log.chain_checkpoint_if_new(&a, now()).unwrap(),
        None,
        "{name}"
    );
    let r = log.chain_checkpoint_signed(&a, now());
    assert!(
        matches!(&r, Err(AuditError::ChainNotServed(m))
            if m.contains("a checkpoint of the head of an imported section")),
        "{name}: {r:?}"
    );
    let ra = log.chain_retention(&a).unwrap();
    let r = ra.prune_through_expecting(6, None, &Default::default(), &limits(), &prune_record);
    assert!(
        matches!(&r, Err(AuditError::ChainNotServed(m))
            if m.contains("a prune through the imported section")),
        "{name}: {r:?}"
    );

    // The tenant's own records go on from seq 12, naming the tenant; the first version 2
    // checkpoint covers it.
    let twelve = log.chain_append(&a, record(20), PLAIN).unwrap();
    assert_eq!(twelve.seq, 12, "{name}");
    assert_eq!(twelve.prev_hash, head.entry_hash, "{name}");
    assert_eq!(twelve.record.tenant.as_deref(), Some("chain-a"), "{name}");
    let cp = log.chain_checkpoint_signed(&a, now()).unwrap();
    assert_eq!(
        (cp.seq, cp.tenant.as_deref()),
        (12, Some("chain-a")),
        "{name}"
    );
    for i in 21..25 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    assert_eq!(log.chain_head(&a).unwrap().unwrap().seq, 16, "{name}");
    let report = log.chain_verify_signed(&a, &both).unwrap();
    assert!(report.ok, "{name}: {report:?}");
    // Under the target's keys alone the imported section does not verify.
    let report = log.chain_verify_signed(&a, &keys(&issuer)).unwrap();
    assert!(!report.ok, "{name}: {report:?}");

    // A prune through the first version 2 checkpoint takes the imported rows with it. Its
    // anchor follows the imported one, which a store that keeps to the keys it trusts (the
    // Postgres store) checks first: the chain is given the source's key with its own, as the
    // import's marker will give it.
    log.chain_apply_trust(&a, attenuo_audit::CheckpointTrust::of_keys(&both))
        .unwrap();
    // The source's prune record at seq 11 is dated after the clock of a database that checks
    // the age by its own time (the Postgres store), so this prune asks for no minimum age.
    let any_age = attenuo_audit::PruneLimits {
        min_age: time::Duration::ZERO,
        ..limits()
    };
    let out = ra
        .prune_through_expecting(12, None, &Default::default(), &any_age, &prune_record)
        .unwrap();
    assert_eq!(out.anchor.anchor.through_seq, 12, "{name}");
    assert_eq!(
        out.anchor.anchor.tenant.as_deref(),
        Some("chain-a"),
        "{name}"
    );
    assert_eq!(out.anchor.anchor.previous_through_seq, Some(4), "{name}");
    while !ra.prune_step(100).unwrap().done {}
    assert_eq!(log.chain_range(&a, 1, 100).unwrap()[0].seq, 13, "{name}");
    assert_eq!(log.chain_meta(&a).unwrap(), Some(meta), "{name}");
    let report = log.chain_verify_signed(&a, &both).unwrap();
    assert!(report.ok, "{name}: {report:?}");
    assert_eq!(report.pruned_through, Some(12), "{name}");
}

/// A source never pruned is imported from its genesis: `base_seq` 0, its first row links to
/// the default chain's genesis, and the tenant's records go on from one past its head.
pub fn an_unpruned_import_starts_at_the_genesis(f: &dyn Factory) {
    let name = f.name();
    let (source, import) = unpruned_source(f);
    assert!(import.anchors.is_empty(), "{name}");
    assert_eq!(import.checkpoints.last().map(|c| c.seq), Some(5), "{name}");

    let (_switch, issuer, db) = signed(f, 2);
    let log = db.raw_audit();
    let b = tenant("chain-b");
    let both = keys_of(&[&source, &issuer]);
    let meta = log.chain_import(&b, &import, &both).unwrap();
    assert_eq!((meta.base_seq(), meta.v2_from_seq()), (0, 6), "{name}");
    let first = log.chain_range(&b, 1, 1).unwrap().remove(0);
    assert_eq!(
        (first.seq, first.prev_hash.as_str()),
        (1, GENESIS_HASH),
        "{name}"
    );
    assert!(log.chain_verify_signed(&b, &both).unwrap().ok, "{name}");
    let six = log.chain_append(&b, record(9), PLAIN).unwrap();
    assert_eq!(
        (six.seq, six.record.tenant.as_deref()),
        (6, Some("chain-b")),
        "{name}"
    );
    log.chain_settle_checkpoints(&b).unwrap();
    assert!(log.chain_verify_signed(&b, &both).unwrap().ok, "{name}");
    // The default chain of the target is untouched by the import.
    assert_eq!(log.head().unwrap(), None, "{name}");
}

/// An import that is not the retained chain of a single-tenant store, as stored, is refused
/// for its own reason, and writes nothing: a changed record, a record that names a tenant or
/// is of a later record format, two records with one id, a version 2 checkpoint, a checkpoint
/// below the anchor, past the head or repeated, an anchor that is version 2, still deleting,
/// through seq 0, out of order or with its prune record at its boundary, a gap, a head past
/// the highest imported head.
pub fn an_import_that_is_not_as_stored_is_refused(f: &dyn Factory) {
    let name = f.name();
    let (source, import) = pruned_source(f);
    let (_switch, issuer, db) = signed(f, 2);
    let log = db.raw_audit();
    let c = tenant("chain-c");
    let both = keys_of(&[&source, &issuer]);
    let check = |i: &ChainImport, why: &str| refused(log, &c, i, &both, why);

    let mut changed = import.clone();
    changed.entries[2].record.reason = "changed".into();
    check(&changed, UNVERIFIED);

    let mut named = import.clone();
    named.entries[1].record.tenant = Some("chain-c".into());
    check(&named, "the record at seq 6 names a tenant");

    // A record of record format 2 that names no tenant: refused for its format, before the
    // verify (which its changed hash would fail too).
    let mut later = import.clone();
    later.entries[1].record.access = Some(attenuo_core::AccessInfo {
        tenant: "chain-c".into(),
        reason: "r".into(),
        expires_at: now(),
        tenant_record_id: later.entries[1].record.id,
        platform_record_id: later.entries[1].record.id,
    });
    check(
        &later,
        "the record at seq 6 is of a record format past the first",
    );

    let mut same_id = import.clone();
    same_id.entries[3].record.id = same_id.entries[2].record.id;
    check(
        &same_id,
        "the record at seq 8 has the id of an earlier record",
    );

    let mut v2 = import.clone();
    v2.checkpoints[0].tenant = Some("chain-c".into());
    check(&v2, "the checkpoint at seq 4 is not a version 1 checkpoint");

    let mut below = import.clone();
    below.checkpoints[0].seq = 2;
    check(&below, "the checkpoint at seq 2 is below the newest anchor");

    let mut past = import.clone();
    past.checkpoints[0].seq = 12;
    check(&past, "the checkpoint at seq 12 is past the head");

    let mut twice = import.clone();
    let again = twice.checkpoints[1].clone();
    twice.checkpoints.insert(1, again);
    check(&twice, "is in the import twice");

    let mut anchor_v2 = import.clone();
    anchor_v2.anchors[0].anchor.tenant = Some("chain-c".into());
    check(
        &anchor_v2,
        "the anchor through seq 4 is not a version 1 anchor",
    );

    let mut deleting = import.clone();
    deleting.anchors[0].state = attenuo_audit::AnchorState::Deleting;
    check(
        &deleting,
        "the anchor through seq 4 is still deleting its rows",
    );

    let mut zero = import.clone();
    zero.anchors[0].anchor.through_seq = 0;
    check(&zero, "an anchor is through seq 0");

    let mut unlinked = import.clone();
    unlinked.anchors[0].anchor.previous_through_seq = Some(1);
    check(&unlinked, "the anchor through seq 4 is out of order");

    let mut out_of_order = import.clone();
    let mut second = out_of_order.anchors[0].clone();
    second.anchor.through_seq = 2;
    second.anchor.previous_through_seq = Some(4);
    out_of_order.anchors.push(second);
    check(&out_of_order, "the anchor through seq 2 is out of order");

    let mut at_boundary = import.clone();
    at_boundary.anchors[0].anchor.prune_seq = 4;
    check(
        &at_boundary,
        "the anchor through seq 4 names a prune record at or below its boundary",
    );

    let mut gap = import.clone();
    gap.entries.remove(3);
    check(&gap, "do not run from seq 5 to its head without a gap");

    let mut no_anchor = import.clone();
    no_anchor.anchors.clear();
    check(&no_anchor, "do not run from seq 1");

    // A head past the highest imported head, after an anchor that says the chain starts
    // there: refused for its head, before anything else is looked at.
    let mut far = import.clone();
    far.anchors[0].anchor.through_seq = IMPORTED_HEAD_MAX;
    far.anchors[0].anchor.prune_seq = IMPORTED_HEAD_MAX + 7;
    far.entries.truncate(1);
    far.entries[0].seq = IMPORTED_HEAD_MAX + 1;
    far.checkpoints.clear();
    check(&far, "the highest imported head");

    check(&ChainImport::default(), "it holds no entry");
    // The default tenant's chain is the log itself: never a target.
    let r = log.chain_import(&TenantId::default_tenant(), &import, &both);
    assert!(not_served(&r), "{name}: {r:?}");
    // The import as stored still goes in after all of these.
    log.chain_import(&c, &import, &both).unwrap();
    assert!(log.chain_verify_signed(&c, &both).unwrap().ok, "{name}");
}

/// An import goes in only when a key given authenticates all of it: its head carries a
/// version 1 checkpoint that verifies under the keys given. Refused, writing nothing: no key
/// given, the checkpoints left out, entries past the last checkpoint, and a checkpoint of the
/// head signed by a key not given.
pub fn an_import_no_key_authenticates_is_refused(f: &dyn Factory) {
    let name = f.name();
    let (source, import) = unpruned_source(f);
    let (_switch, issuer, db) = signed(f, 2);
    let log = db.raw_audit();
    let d = tenant("chain-d");
    let both = keys_of(&[&source, &issuer]);

    // No key: nothing could authenticate it.
    refused(
        log,
        &d,
        &import,
        &CheckpointKeys::default(),
        "no key is given",
    );

    // The checkpoints left out: the hash chain alone links the entries, and nothing signed
    // them.
    let mut stripped = import.clone();
    stripped.checkpoints.clear();
    refused(log, &d, &stripped, &both, HEAD_UNSIGNED);

    // A tail past the last checkpoint: the entries after seq 4 are signed by no one.
    let mut tail = import.clone();
    tail.checkpoints.retain(|c| c.seq <= 4);
    refused(log, &d, &tail, &both, HEAD_UNSIGNED);

    // A checkpoint of the head signed by a key not given.
    let (_other_switch, other) = switched_issuer();
    let mut foreign = import.clone();
    let head = foreign.entries.last().unwrap().clone();
    let at = foreign.checkpoints.len() - 1;
    foreign.checkpoints[at] =
        Checkpoint::sign(&other.detached_signer(), head.seq, &head.entry_hash, now()).unwrap();
    refused(log, &d, &foreign, &both, UNVERIFIED);
    // Under that key too, it goes in: the key given is what authenticates it.
    let with_other = keys_of(&[&source, &issuer, &other]);
    assert!(
        log.chain_import(&d, &foreign, &with_other).is_ok(),
        "{name}"
    );

    // A pruned source whose head has no checkpoint: its tail is refused too.
    let (source, pruned) = pruned_source(f);
    let both = keys_of(&[&source, &issuer]);
    let e = tenant("chain-e");
    let mut tail = pruned.clone();
    tail.checkpoints.pop();
    refused(log, &e, &tail, &both, HEAD_UNSIGNED);
    log.chain_import(&e, &pruned, &both).unwrap();
}

/// A store whose trust for the chain lacks the source's keys never leaves the imported
/// section out without saying so. The Postgres store, whose checkpoint reads keep to the keys
/// it trusts, refuses the export and the prune of the chain until it is given them. The SQLite
/// store reads every stored row whatever the trust: its export carries the source's
/// checkpoints, which a verify of the export then judges.
pub fn an_imported_section_the_store_cannot_check_is_never_left_out(f: &dyn Factory) {
    let name = f.name();
    let (source, import) = pruned_source(f);
    let (_switch, issuer, db) = signed(f, 3);
    let log = db.raw_audit();
    let a = tenant("chain-f");
    let both = keys_of(&[&source, &issuer]);
    log.chain_import(&a, &import, &both).unwrap();
    // The tenant's first record of its own, signed, then four more, the head signed too.
    log.chain_append(&a, record(20), PLAIN).unwrap();
    assert_eq!(
        log.chain_checkpoint_signed(&a, now()).unwrap().seq,
        12,
        "{name}"
    );
    for i in 21..25 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    assert_eq!(
        log.chain_checkpoint_signed(&a, now()).unwrap().seq,
        16,
        "{name}"
    );
    log.chain_apply_trust(&a, attenuo_audit::CheckpointTrust::of_keys(&keys(&issuer)))
        .unwrap();
    let ra = log.chain_retention(&a).unwrap();
    let mut out = Vec::new();
    let export = ra.write_export(5, 16, "2026-01-01T00:00:00Z".into(), &mut out);
    let any_age = attenuo_audit::PruneLimits {
        min_age: time::Duration::ZERO,
        ..limits()
    };
    let prune = |ra: &dyn attenuo_audit::AuditRetention| {
        ra.prune_through_expecting(12, None, &Default::default(), &any_age, &prune_record)
    };
    if name == "postgres" {
        for r in [export.map(|_| ()), prune(&*ra).map(|_| ())] {
            assert!(
                matches!(&r, Err(AuditError::ChainNotServed(m))
                    if m.contains("of its imported section does not verify under the keys trusted")),
                "{name}: {r:?}"
            );
        }
        assert_eq!(log.chain_range(&a, 1, 1).unwrap()[0].seq, 5, "{name}");
        log.chain_apply_trust(&a, attenuo_audit::CheckpointTrust::of_keys(&both))
            .unwrap();
        out.clear();
        ra.write_export(5, 16, "2026-01-01T00:00:00Z".into(), &mut out)
            .unwrap();
    } else {
        export.unwrap();
    }
    // Whichever store: the export carries every checkpoint of the imported section.
    let text = String::from_utf8(out).unwrap();
    for cp in import.checkpoints.iter().filter(|c| c.seq >= 5) {
        assert!(
            text.contains(&cp.signature),
            "{name}: the checkpoint at seq {} is not in the export",
            cp.seq
        );
    }
    prune(&*ra).unwrap();
}

/// Every store answers the form of a chain: none before its first write, the native form for
/// a chain it started; the default tenant has no `chain_meta`. An import onto a tenant in use,
/// or of nothing, is refused on every store, the memory store included, which keeps no
/// imported chain.
pub fn the_form_of_a_chain_is_answered(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let log = &*db.raw_log;
    let (a, b) = (tenant("chain-a"), tenant("chain-b"));
    assert_eq!(log.chain_meta(&a).unwrap(), None, "{name}");
    log.chain_append(&a, record(1), PLAIN).unwrap();
    assert_eq!(
        log.chain_meta(&a).unwrap(),
        Some(ChainMeta::NATIVE),
        "{name}"
    );
    assert!(!ChainMeta::NATIVE.is_imported(), "{name}");
    let r = log.chain_meta(&TenantId::default_tenant());
    assert!(not_served(&r), "{name}: {r:?}");

    let keys = CheckpointKeys::default();
    let entries = log.chain_range(&a, 1, 10).unwrap();
    let import = ChainImport {
        entries,
        ..ChainImport::default()
    };
    let r = log.chain_import(&a, &import, &keys);
    assert!(not_served(&r), "{name}: {r:?}");
    assert_eq!(
        log.chain_meta(&a).unwrap(),
        Some(ChainMeta::NATIVE),
        "{name}"
    );
    let r = log.chain_import(&b, &ChainImport::default(), &keys);
    assert!(not_served(&r), "{name}: {r:?}");
    assert_eq!(log.chain_meta(&b).unwrap(), None, "{name}");
}

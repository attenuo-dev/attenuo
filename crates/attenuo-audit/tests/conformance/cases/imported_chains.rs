//! A tenant's chain imported from a single-tenant store
//! ([`attenuo_audit::AuditChainsIn::chain_import`]):
//! the source's retained entries, checkpoints and anchors stored as they were, under a
//! `chain_meta` row of the imported form ([`ChainMeta`]); the chain verifies from its genesis or
//! its newest imported anchor, and goes on as the tenant's own from one past the imported head.

use attenuo_audit::{
    AuditChainsIn, AuditError, AuditStore, ChainImport, ChainMeta, ChainOptions, CheckpointKeys,
    GENESIS_HASH, IMPORTED_GENESIS_VERSION,
};
use attenuo_core::TenantId;
use attenuo_token::Issuer;

use crate::cases::signed_log::{limits, now, signed, DIGEST};
use crate::common::record;
use crate::factory::Factory;
use crate::support::{keys, keys_of, prune_record};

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

/// `import` is refused for `t` on `log`, and leaves `t` with no chain.
fn refused(log: &dyn AuditChainsIn, t: &TenantId, import: &ChainImport, keys: &CheckpointKeys) {
    let r = log.chain_import(t, import, keys);
    assert!(not_served(&r), "{r:?}");
    assert_eq!(log.chain_meta(t).unwrap(), None);
    assert_eq!(log.chain_head(t).unwrap(), None);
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
    refused(log, &a, &import, &keys(&issuer));

    let meta = log.chain_import(&a, &import, &both).unwrap();
    assert_eq!(
        meta,
        ChainMeta {
            genesis_version: IMPORTED_GENESIS_VERSION,
            base_seq: 4,
            v2_from_seq: 12,
        },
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
    assert!(not_served(&r), "{name}: {r:?}");
    let ra = log.chain_retention(&a).unwrap();
    let r = ra.prune_through_expecting(6, None, &Default::default(), &limits(), &prune_record);
    assert!(not_served(&r), "{name}: {r:?}");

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
    let (_s, source, src) = signed(f, 2);
    for i in 0..5 {
        src.raw_audit().append(record(i)).unwrap();
        src.raw_audit().settle_checkpoints().unwrap();
    }
    let import = export_of(src.raw_audit());
    assert!(import.anchors.is_empty(), "{name}");

    let (_switch, issuer, db) = signed(f, 2);
    let log = db.raw_audit();
    let b = tenant("chain-b");
    let both = keys_of(&[&source, &issuer]);
    let meta = log.chain_import(&b, &import, &both).unwrap();
    assert_eq!((meta.base_seq, meta.v2_from_seq), (0, 6), "{name}");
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

/// An import that is not the retained chain of a single-tenant store, as stored, is refused,
/// and writes nothing: a changed record, a record that names a tenant, a version 2 checkpoint,
/// an anchor still deleting, a gap, a checkpoint outside the entries.
pub fn an_import_that_is_not_as_stored_is_refused(f: &dyn Factory) {
    let name = f.name();
    let (source, import) = pruned_source(f);
    let (_switch, issuer, db) = signed(f, 2);
    let log = db.raw_audit();
    let c = tenant("chain-c");
    let both = keys_of(&[&source, &issuer]);

    let mut changed = import.clone();
    changed.entries[2].record.reason = "changed".into();
    refused(log, &c, &changed, &both);

    let mut named = import.clone();
    named.entries[1].record.tenant = Some("chain-c".into());
    refused(log, &c, &named, &both);

    let mut v2 = import.clone();
    v2.checkpoints[0].tenant = Some("chain-c".into());
    refused(log, &c, &v2, &both);

    let mut deleting = import.clone();
    deleting.anchors[0].state = attenuo_audit::AnchorState::Deleting;
    refused(log, &c, &deleting, &both);

    let mut gap = import.clone();
    gap.entries.remove(3);
    refused(log, &c, &gap, &both);

    let mut outside = import.clone();
    outside.checkpoints[0].seq = 2;
    refused(log, &c, &outside, &both);

    let mut no_anchor = import.clone();
    no_anchor.anchors.clear();
    refused(log, &c, &no_anchor, &both);

    refused(log, &c, &ChainImport::default(), &both);
    // The default tenant's chain is the log itself: never a target.
    let r = log.chain_import(&TenantId::default_tenant(), &import, &both);
    assert!(not_served(&r), "{name}: {r:?}");
    // The import as stored still goes in after all of these.
    log.chain_import(&c, &import, &both).unwrap();
    assert!(log.chain_verify_signed(&c, &both).unwrap().ok, "{name}");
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

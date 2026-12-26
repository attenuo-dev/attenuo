//! A tenant's chain imported from a single-tenant store
//! ([`attenuo_audit::AuditChainsIn::chain_import`]):
//! the source's retained entries, checkpoints and anchors stored as they were, under a
//! `chain_meta` row of the imported form ([`ChainMeta`]); the chain verifies from its genesis or
//! its newest imported anchor, and goes on as the tenant's own from one past the imported head.

use attenuo_audit::tenant_import::{
    import_record, marker_for_tests, ImportRecord, TenantImportMarker, TENANT_IMPORT_MISMATCH,
    TENANT_IMPORT_PENDING, TENANT_IMPORT_UNRECORDED,
};
use attenuo_audit::{
    AuditChainsIn, AuditError, AuditStore, ChainImport, ChainMeta, ChainOptions, Checkpoint,
    CheckpointKeys, CheckpointTrust, GENESIS_HASH, IMPORTED_GENESIS_VERSION, IMPORTED_HEAD_MAX,
};
use attenuo_core::{DecisionRecord, TenantId};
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

/// What a tenant's chain imported from `source` trusts: the keys of `own` for every row, the
/// source's for its imported section only, as the import's marker will give it them.
fn scoped(own: &Issuer, source: &Issuer) -> CheckpointTrust {
    CheckpointTrust::of_keys(&keys(own)).with_source_keys(&keys(source))
}

/// Write the import marker of `t`, whose imported chain came from `source`, into `db`, as the
/// import command does, and answer the marker.
fn marked(
    f: &dyn Factory,
    db: &crate::factory::Db,
    t: &TenantId,
    source: &Issuer,
) -> TenantImportMarker {
    let head = db.raw_audit().chain_head(t).unwrap().unwrap();
    let marker = marker_for_tests(&head, source);
    f.edit(
        &db.in_default(),
        crate::factory::Edit::ImportMarker {
            tenant: t.to_string(),
            text: marker.to_text(),
        },
    );
    marker
}

/// [`marked`], and the first record the store takes in the chain's own section.
fn first_own(
    f: &dyn Factory,
    db: &crate::factory::Db,
    t: &TenantId,
    source: &Issuer,
) -> DecisionRecord {
    import_record(&marked(f, db, t, source), t, ImportRecord::Tenant, now())
}

/// The refusal of an export or a prune of an imported section the store cannot check.
const CANNOT_CHECK: &str =
    "of its imported section is missing or does not verify under the keys trusted";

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
    // The import is given the source's keys alone; the chain is verified under the target's
    // keys with the source's for its imported section.
    let source_keys = keys(&source);
    let both = scoped(&issuer, &source).uncapped_keys();

    assert_eq!(log.chain_meta(&a).unwrap(), None, "{name}");
    // Under the target's keys alone the source's checkpoints do not verify: nothing written.
    refused(log, &a, &import, &keys(&issuer), UNVERIFIED);

    let meta = log.chain_import(&a, &import, &source_keys).unwrap();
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
    let again = log.chain_import(&a, &import, &source_keys);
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
    let heads = log.chains_checkpoint_heads(std::slice::from_ref(&a), now());
    assert!(matches!(heads.unwrap().as_slice(), [Ok(())]), "{name}");
    let own_signature = || {
        let signed = log.tenant_chain_signed(&a).unwrap();
        (signed.head_seq, signed.signed_through)
    };
    assert_eq!(own_signature(), (11, None), "{name}: only the source's");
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
    let twelve = log
        .chain_append(&a, first_own(f, &db, &a, &source), PLAIN)
        .unwrap();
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
    let (head_seq, signed_through) = own_signature();
    assert_eq!(head_seq, 16, "{name}");
    assert!(signed_through >= Some(12), "{name}: {signed_through:?}");
    let report = log.chain_verify_signed(&a, &both).unwrap();
    assert!(report.ok, "{name}: {report:?}");
    // Under the target's keys alone the imported section does not verify.
    let report = log.chain_verify_signed(&a, &keys(&issuer)).unwrap();
    assert!(!report.ok, "{name}: {report:?}");

    // A prune through the first version 2 checkpoint takes the imported rows with it. Every
    // store first checks the imported section under the keys it trusts for the chain: the
    // chain is given the source's keys for that section, as the import's marker will give
    // them.
    log.chain_apply_trust(&a, scoped(&issuer, &source)).unwrap();
    // The source's prune record at seq 11 is dated after the clock of a database that checks
    // the age by its own time (the Postgres store), so this prune asks for no minimum age.
    let any_age = attenuo_audit::PruneLimits {
        min_age: time::Duration::ZERO,
        ..limits()
    };
    // The imported anchor keeps its shipped time: a source with no sink never shipped it, so
    // it is listed as not shipped. Nothing here ships it either, so with a sink the tenant's
    // first prune does not wait for it. It waits for a checkpoint of the tenant's own.
    let unshipped = || -> Vec<u64> {
        let listed = ra.unshipped_anchors().unwrap();
        listed.iter().map(|a| a.anchor.through_seq).collect()
    };
    assert_eq!(unshipped(), vec![4], "{name}");
    let delivered = |through: Option<u64>| attenuo_audit::PruneLimits {
        sink: Some(attenuo_audit::SinkProgress {
            degraded: false,
            delivered_through: through,
        }),
        ..any_age
    };
    let sink_behind = |r: &Result<attenuo_audit::PruneOutcome, AuditError>, why: &str| {
        matches!(r, Err(AuditError::PruneRefused { guard: attenuo_audit::PruneGuard::SinkBehind, detail })
            if detail.contains(why))
    };
    for through in [None, Some(11)] {
        let limits = delivered(through);
        let plan = ra
            .prune_plan(attenuo_audit::PlanBound::Through(16), &limits)
            .unwrap();
        assert!(!plan.guards.anchor_undelivered, "{name}: {plan:?}");
        assert_eq!(plan.through, None, "{name}: {plan:?}");
        assert_eq!(plan.guards.limited_by, Some("sink_behind"), "{name}");
        let r = ra.prune_through_expecting(12, None, &Default::default(), &limits, &prune_record);
        assert!(
            sink_behind(&r, "a checkpoint at or after seq 12"),
            "{name}: {r:?}"
        );
    }
    let with_sink = delivered(Some(16));
    let plan = ra
        .prune_plan(attenuo_audit::PlanBound::Through(12), &with_sink)
        .unwrap();
    assert!(!plan.guards.anchor_undelivered, "{name}: {plan:?}");
    assert_eq!(plan.through, Some(12), "{name}: {plan:?}");
    let out = ra
        .prune_through_expecting(12, None, &Default::default(), &with_sink, &prune_record)
        .unwrap();
    assert_eq!(out.anchor.anchor.through_seq, 12, "{name}");
    assert_eq!(
        out.anchor.anchor.tenant.as_deref(),
        Some("chain-a"),
        "{name}"
    );
    assert_eq!(out.anchor.anchor.previous_through_seq, Some(4), "{name}");
    // The boundary the newest anchor gives under the keys asked about, whatever the chain
    // trusts now: the same before the rows are deleted and after.
    let boundaries = || {
        let under = |trust: CheckpointTrust| log.pruned_through_under(&a, &trust).unwrap();
        let stranger = switched_issuer().1;
        [
            under(scoped(&issuer, &source)),
            under(scoped(&stranger, &source)),
            under(CheckpointTrust::of_keys(&keys(&stranger))),
        ]
    };
    assert_eq!(boundaries(), [Some(12), Some(4), None], "{name}");
    let r = log.pruned_through_under(&TenantId::default_tenant(), &scoped(&issuer, &source));
    assert!(not_served(&r), "{name}: {r:?}");
    while !ra.prune_step(100).unwrap().done {}
    assert_eq!(log.chain_range(&a, 1, 100).unwrap()[0].seq, 13, "{name}");
    assert_eq!(log.chain_meta(&a).unwrap(), Some(meta), "{name}");
    let report = log.chain_verify_signed(&a, &both).unwrap();
    assert!(report.ok, "{name}: {report:?}");
    assert_eq!(report.pruned_through, Some(12), "{name}");
    assert_eq!(boundaries(), [Some(12), Some(4), None], "{name}");

    // The tenant's own anchor holds the next prune until it is delivered, as on any chain.
    log.chain_settle_checkpoints(&a).unwrap();
    let head = log.chain_checkpoint_signed(&a, now()).unwrap().seq;
    let with_sink = delivered(Some(head));
    let bound = attenuo_audit::PlanBound::Through(head);
    let plan = ra.prune_plan(bound, &with_sink).unwrap();
    assert!(plan.guards.anchor_undelivered, "{name}: {plan:?}");
    assert_eq!(plan.through, None, "{name}: {plan:?}");
    assert_eq!(plan.guards.limited_by, Some("sink_behind"), "{name}");
    let r = ra.prune_through_expecting(head, None, &Default::default(), &with_sink, &prune_record);
    assert!(
        sink_behind(&r, "the anchor of the prune through seq 12"),
        "{name}: {r:?}"
    );
    ra.mark_anchor_shipped(12, now()).unwrap();
    assert_eq!(unshipped(), vec![4], "{name}");
    let plan = ra.prune_plan(bound, &with_sink).unwrap();
    assert!(!plan.guards.anchor_undelivered, "{name}: {plan:?}");
    assert_eq!(plan.through, Some(head), "{name}: {plan:?}");
    let out = ra
        .prune_through_expecting(head, None, &Default::default(), &with_sink, &prune_record)
        .unwrap();
    assert_eq!(out.anchor.anchor.previous_through_seq, Some(12), "{name}");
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
    let both = scoped(&issuer, &source).uncapped_keys();
    let meta = log.chain_import(&b, &import, &keys(&source)).unwrap();
    assert_eq!((meta.base_seq(), meta.v2_from_seq()), (0, 6), "{name}");
    let first = log.chain_range(&b, 1, 1).unwrap().remove(0);
    assert_eq!(
        (first.seq, first.prev_hash.as_str()),
        (1, GENESIS_HASH),
        "{name}"
    );
    assert!(log.chain_verify_signed(&b, &both).unwrap().ok, "{name}");
    let six = log
        .chain_append(&b, first_own(f, &db, &b, &source), PLAIN)
        .unwrap();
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
    let source_keys = keys(&source);
    let check = |i: &ChainImport, why: &str| refused(log, &c, i, &source_keys, why);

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
    let r = log.chain_import(&TenantId::default_tenant(), &import, &source_keys);
    assert!(not_served(&r), "{name}: {r:?}");
    // The import as stored still goes in after all of these.
    log.chain_import(&c, &import, &source_keys).unwrap();
    let both = scoped(&issuer, &source).uncapped_keys();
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
    let source_keys = keys(&source);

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
    refused(log, &d, &stripped, &source_keys, HEAD_UNSIGNED);

    // A tail past the last checkpoint: the entries after seq 4 are signed by no one.
    let mut tail = import.clone();
    tail.checkpoints.retain(|c| c.seq <= 4);
    refused(log, &d, &tail, &source_keys, HEAD_UNSIGNED);

    // A checkpoint of the head signed by a key not given.
    let (_other_switch, other) = switched_issuer();
    let mut foreign = import.clone();
    let head = foreign.entries.last().unwrap().clone();
    let at = foreign.checkpoints.len() - 1;
    foreign.checkpoints[at] =
        Checkpoint::sign(&other.detached_signer(), head.seq, &head.entry_hash, now()).unwrap();
    refused(log, &d, &foreign, &source_keys, UNVERIFIED);
    // The target's own key is no source key either.
    refused(log, &d, &foreign, &keys_of(&[&source, &issuer]), UNVERIFIED);
    // Under that key too, it goes in: the key given is what authenticates it.
    let with_other = keys_of(&[&source, &other]);
    assert!(
        log.chain_import(&d, &foreign, &with_other).is_ok(),
        "{name}"
    );

    // A pruned source whose head has no checkpoint: its tail is refused too.
    let (source, pruned) = pruned_source(f);
    let source_keys = keys(&source);
    let e = tenant("chain-e");
    let mut tail = pruned.clone();
    tail.checkpoints.pop();
    refused(log, &e, &tail, &source_keys, HEAD_UNSIGNED);
    log.chain_import(&e, &pruned, &source_keys).unwrap();
}

/// A store whose trust for the chain cannot check its imported section never leaves that
/// section out, nor deletes it, without saying so: while a checkpoint of the section, or an
/// imported anchor that still starts the chain, does not verify under the keys the store trusts
/// for the chain, every store refuses the prune and an export that reaches into the section.
/// An export wholly in the tenant's own section holds nothing of it and goes on. Once the
/// chain trusts the source's keys for the section, the export carries every imported
/// checkpoint in its range, and the prune takes the section; from then on the source's keys
/// are not needed for a prune or an export.
pub fn an_imported_section_the_store_cannot_check_is_never_left_out(f: &dyn Factory) {
    let name = f.name();
    let (source, import) = pruned_source(f);
    let (_switch, issuer, db) = signed(f, 3);
    let log = db.raw_audit();
    let a = tenant("chain-f");
    log.chain_import(&a, &import, &keys(&source)).unwrap();
    // The tenant's first record of its own, signed, then four more, the head signed too.
    log.chain_append(&a, first_own(f, &db, &a, &source), PLAIN)
        .unwrap();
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
    log.chain_apply_trust(&a, CheckpointTrust::of_keys(&keys(&issuer)))
        .unwrap();
    let ra = log.chain_retention(&a).unwrap();
    let any_age = attenuo_audit::PruneLimits {
        min_age: time::Duration::ZERO,
        ..limits()
    };
    let prune = |ra: &dyn attenuo_audit::AuditRetention, through: u64| {
        ra.prune_through_expecting(through, None, &Default::default(), &any_age, &prune_record)
    };
    let export = |ra: &dyn attenuo_audit::AuditRetention, from: u64| {
        let mut out = Vec::new();
        ra.write_export(from, 16, "2026-01-01T00:00:00Z".into(), &mut out)
            .map(|_| String::from_utf8(out).unwrap())
    };
    for r in [export(&*ra, 5).map(|_| ()), prune(&*ra, 12).map(|_| ())] {
        assert!(
            matches!(&r, Err(AuditError::ChainNotServed(m)) if m.contains(CANNOT_CHECK)),
            "{name}: {r:?}"
        );
    }
    // Nothing was deleted.
    assert_eq!(log.chain_range(&a, 1, 1).unwrap()[0].seq, 5, "{name}");
    // The tenant's own section alone: nothing of the imported section is in it.
    let own = export(&*ra, 12).unwrap();
    assert!(!own.contains(&import.checkpoints[0].signature), "{name}");
    log.chain_apply_trust(&a, scoped(&issuer, &source)).unwrap();
    let text = export(&*ra, 5).unwrap();
    // The source's anchor starts the range, as it was signed: it names no tenant.
    let source_anchor = &import.anchors[0].anchor;
    assert_eq!(source_anchor.tenant, None, "{name}");
    let header: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(
        header["anchor"],
        serde_json::to_value(source_anchor).unwrap(),
        "{name}"
    );
    for read in [
        ra.newest_anchor().unwrap().into_iter().collect(),
        ra.anchors_before(u64::MAX, 10).unwrap(),
        ra.unshipped_anchors().unwrap(),
    ] {
        assert_eq!(read, import.anchors, "{name}");
    }
    for cp in import.checkpoints.iter().filter(|c| c.seq >= 5) {
        assert!(
            text.contains(&cp.signature),
            "{name}: the checkpoint at seq {} is not in the export",
            cp.seq
        );
    }
    prune(&*ra, 12).unwrap();
    while !ra.prune_step(100).unwrap().done {}
    // Past the imported section, under the target's keys alone again: the imported
    // checkpoints are gone and the imported anchor no longer starts the chain, so the export
    // and the next prune go on.
    log.chain_apply_trust(&a, CheckpointTrust::of_keys(&keys(&issuer)))
        .unwrap();
    export(&*ra, 13).unwrap();
    assert_eq!(
        prune(&*ra, 16).unwrap().anchor.anchor.through_seq,
        16,
        "{name}"
    );
}

/// The source's keys are taken for an import only when the chain does not already trust them
/// for its own rows: an import signed by the chain's own signer, or by a key its trust holds
/// for every row, is refused, writing nothing. Given as the source's keys of the section, the
/// same key is taken.
pub fn an_import_signed_by_a_key_of_the_chain_is_refused(f: &dyn Factory) {
    let name = f.name();
    // The store's own default chain, imported into one of its tenants: its signer is the
    // tenant chain's (a chain never given keys is the store signer's).
    let (_s, source, src) = signed(f, 2);
    let log = src.raw_audit();
    for i in 0..3 {
        log.append(record(i)).unwrap();
    }
    log.checkpoint_signed(now()).unwrap();
    let import = export_of(log);
    let g = tenant("chain-g");
    let own = "one the chain trusts for its own rows";
    refused(log, &g, &import, &keys(&source), own);
    // The same, with the chain given a trust of its own that leaves the store's signer out:
    // the store's signer still signs the chain, so its key is refused as the signer's.
    let (_o, other) = switched_issuer();
    let g2 = tenant("chain-g2");
    log.chain_apply_trust(&g2, CheckpointTrust::of_keys(&keys(&other)))
        .unwrap();
    assert_eq!(log.chain_signer_kid(&g2), Some(source.key_id()), "{name}");
    refused(log, &g2, &import, &keys(&source), own);

    // Another store: the key trusted for every row of the chain, then as a source's key.
    let (_t, issuer, db) = signed(f, 2);
    let target = db.raw_audit();
    target
        .chain_apply_trust(&g, CheckpointTrust::of_keys(&keys_of(&[&source, &issuer])))
        .unwrap();
    refused(target, &g, &import, &keys(&source), own);
    target
        .chain_apply_trust(&g, scoped(&issuer, &source))
        .unwrap();
    let meta = target.chain_import(&g, &import, &keys(&source)).unwrap();
    assert!(meta.is_imported(), "{name}");
    let trust = target.chain_trust(&g);
    assert_eq!(
        trust.source_kids().collect::<Vec<_>>(),
        keys(&source).kids().collect::<Vec<_>>(),
        "{name}"
    );
    assert!(
        target
            .chain_verify_signed(&g, &trust.uncapped_keys())
            .unwrap()
            .ok,
        "{name}"
    );
}

/// A source's key never vouches for the tenant's own rows, whichever order the keys and the
/// import come in: after the import, the chain refuses it as its signer and refuses a trust
/// that holds it for every row (the store reads the keys that signed the imported section,
/// so this holds before the chain is given the source's keys, and after a restart); given
/// first as a source's key, it is refused as the signer too. Held for every row and as a
/// source's key in one trust, the mark wins, so the trust is taken.
pub fn a_source_key_never_vouches_for_the_tenants_own_rows(f: &dyn Factory) {
    let name = f.name();
    let (source, import) = unpruned_source(f);
    let (_switch, issuer, db) = signed(f, 2);
    let log = db.raw_audit();
    let promoted = |r: Result<(), AuditError>, why: &str| match r {
        Err(AuditError::ChainNotServed(m)) => assert!(m.contains(why), "{name}: {m}"),
        other => panic!("{name}: {other:?} (wanted: {why})"),
    };
    let as_signer = "it is a source's key";
    let for_every_row = "it signed a row of the chain's imported section";
    // The import first, with no trust given yet.
    let h = tenant("chain-h");
    log.chain_import(&h, &import, &keys(&source)).unwrap();
    promoted(
        log.chain_set_signer(&h, Some(source.detached_signer()))
            .map(drop),
        as_signer,
    );
    promoted(
        log.chain_apply_trust(&h, CheckpointTrust::of_keys(&keys_of(&[&source, &issuer]))),
        for_every_row,
    );
    let all =
        CheckpointTrust::of_keys(&keys_of(&[&source, &issuer])).with_source_keys(&keys(&source));
    log.chain_apply_trust(&h, all).unwrap();
    assert_eq!(
        log.chain_trust(&h).source_kids().collect::<Vec<_>>(),
        vec![source.key_id().as_str()],
        "{name}"
    );
    promoted(
        log.chain_set_signer(&h, Some(source.detached_signer()))
            .map(drop),
        as_signer,
    );
    // A signer that is no source's key is taken.
    let (_other_switch, other) = switched_issuer();
    log.chain_set_signer(&h, Some(other.detached_signer()))
        .unwrap();
    // The source's key first, the signer after.
    let i = tenant("chain-i");
    log.chain_apply_trust(&i, scoped(&issuer, &source)).unwrap();
    promoted(
        log.chain_set_signer(&i, Some(source.detached_signer()))
            .map(drop),
        as_signer,
    );
    log.chain_import(&i, &import, &keys(&source)).unwrap();
    assert_eq!(log.chain_signer_kid(&i), Some(issuer.key_id()), "{name}");
}

/// What an imported section holds is not the tenant's to ship: its checkpoints and its anchor
/// name no tenant, and the sink is owed none of them, though the chain trusts the source's key.
/// The tenant's own checkpoint is owed. A chain asked for twice has the same answer twice.
pub fn an_imported_section_is_not_owed_to_the_sink(f: &dyn Factory) {
    let name = f.name();
    let (source, import) = pruned_source(f);
    assert!(import.anchors[0].shipped_at.is_none(), "{name}");
    let (_switch, issuer, db) = signed(f, 3);
    let log = db.raw_audit();
    let a = tenant("chain-a");
    log.chain_import(&a, &import, &keys(&source)).unwrap();
    log.chain_apply_trust(&a, scoped(&issuer, &source)).unwrap();
    let owed = || {
        let once = std::slice::from_ref(&a);
        let mut all = log.chains_owed(once, &keys(&issuer)).unwrap();
        all.extend(
            log.chains_owed(&[a.clone(), a.clone()], &keys(&issuer))
                .unwrap(),
        );
        let mut all: Vec<_> = all
            .into_iter()
            .map(|o| {
                let o = o.unwrap();
                assert!(o.anchors.is_empty(), "{name}: {o:?}");
                o.checkpoint.map(|cp| (cp.seq, cp.tenant))
            })
            .collect();
        assert_eq!(all.len(), 3, "{name}");
        all.dedup();
        assert_eq!(all.len(), 1, "{name}: {all:?}");
        all.remove(0)
    };
    assert_eq!(owed(), None, "{name}");
    log.chain_append(&a, first_own(f, &db, &a, &source), PLAIN)
        .unwrap();
    let own = log.chain_checkpoint_signed(&a, now()).unwrap();
    assert_eq!(own.seq, 12, "{name}");
    assert_eq!(owed(), Some((12, Some("chain-a".into()))), "{name}");
}

/// While the imported section is there, its head's checkpoint is what vouches for it: with no
/// checkpoint at `v2_from_seq - 1` to judge, a prune and an export that reaches into the
/// section are refused, as for one that does not verify. An export from `v2_from_seq` on holds
/// nothing of the section and goes on.
pub fn an_imported_section_with_no_head_checkpoint_is_never_left_out(f: &dyn Factory) {
    let name = f.name();
    let (source, import) = unpruned_source(f);
    // The source's checkpoints at 2 and 4 stay; its head's at 5 is removed from the chain
    // after the import (the import itself needs it), as someone who can write the store could.
    let (_switch, issuer, db) = signed(f, 3);
    let log = db.raw_audit();
    let a = tenant("chain-j");
    log.chain_import(&a, &import, &keys(&source)).unwrap();
    log.chain_apply_trust(&a, scoped(&issuer, &source)).unwrap();
    log.chain_append(&a, first_own(f, &db, &a, &source), PLAIN)
        .unwrap();
    assert_eq!(
        log.chain_checkpoint_signed(&a, now()).unwrap().seq,
        6,
        "{name}"
    );
    let ra = log.chain_retention(&a).unwrap();
    let export = |from: u64| {
        let mut out = Vec::new();
        ra.write_export(from, 6, "2026-01-01T00:00:00Z".into(), &mut out)
            .map(|_| ())
    };
    // With the head's checkpoint, both go on; from v2_from_seq the check is not needed.
    export(1).unwrap();
    export(6).unwrap();
    f.edit(
        &db.in_tenant("chain-j"),
        crate::factory::Edit::DeleteCheckpoint(5),
    );
    let r = export(1);
    assert!(
        matches!(&r, Err(AuditError::ChainNotServed(m)) if m.contains(CANNOT_CHECK) && m.contains("at seq 5")),
        "{name}: {r:?}"
    );
    export(6).unwrap();
    let any_age = attenuo_audit::PruneLimits {
        min_age: time::Duration::ZERO,
        ..limits()
    };
    let r = ra.prune_through_expecting(6, None, &Default::default(), &any_age, &prune_record);
    assert!(
        matches!(&r, Err(AuditError::ChainNotServed(m)) if m.contains("at seq 5")),
        "{name}: {r:?}"
    );
    assert_eq!(log.chain_range(&a, 1, 1).unwrap()[0].seq, 1, "{name}");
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

/// The first record of an imported chain's own section is the `tenant.import` record its
/// import marker names, or nothing: the store checks it in the append's own transaction. With
/// no marker nothing goes in; with a marker of another head nothing goes in; with the marker,
/// only its record does, once. After it the chain goes on as any other. A plain record, the
/// platform's twin, the record under another id, and a batch that starts with another record
/// are all refused, and leave the chain as the import left it.
pub fn the_first_own_record_of_an_import_is_its_import_record(f: &dyn Factory) {
    let name = f.name();
    let (source, import) = unpruned_source(f);
    let (_switch, _issuer, db) = signed(f, 3);
    let log = db.raw_audit();
    let source_keys = keys(&source);
    let refused_as = |t: &TenantId, r: DecisionRecord, want: &str| {
        for opts in [
            PLAIN,
            ChainOptions {
                slack: true,
                synced: true,
            },
        ] {
            match log.chain_append(t, r.clone(), opts) {
                Err(AuditError::Tenancy { code, detail }) => {
                    assert_eq!(code, want, "{name}: {detail}");
                }
                other => panic!("{name}: {other:?} (wanted: {want})"),
            }
        }
        assert_eq!(
            log.chain_head(t).unwrap().unwrap(),
            *import.entries.last().unwrap(),
            "{name}: nothing was appended"
        );
    };

    // No marker: nothing goes in, not even a record that looks like the import's.
    let k = tenant("chain-k");
    log.chain_import(&k, &import, &source_keys).unwrap();
    let head = log.chain_head(&k).unwrap().unwrap();
    let unwritten = marker_for_tests(&head, &source);
    refused_as(&k, record(20), TENANT_IMPORT_UNRECORDED);
    refused_as(
        &k,
        import_record(&unwritten, &k, ImportRecord::Tenant, now()),
        TENANT_IMPORT_UNRECORDED,
    );

    // A marker that names another head than the chain's.
    let l = tenant("chain-l");
    log.chain_import(&l, &import, &source_keys).unwrap();
    let mut other = marker_for_tests(&head, &source);
    other.source_head_hash = "ab".repeat(32);
    f.edit(
        &db.in_default(),
        crate::factory::Edit::ImportMarker {
            tenant: l.to_string(),
            text: other.to_text(),
        },
    );
    refused_as(
        &l,
        import_record(&other, &l, ImportRecord::Tenant, now()),
        TENANT_IMPORT_MISMATCH,
    );

    // The marker: its record, and no other, starts the chain's own section.
    let m = tenant("chain-m");
    log.chain_import(&m, &import, &source_keys).unwrap();
    let marker = marked(f, &db, &m, &source);
    refused_as(&m, record(20), TENANT_IMPORT_PENDING);
    let twin = import_record(&marker, &m, ImportRecord::Platform, now());
    refused_as(&m, twin, TENANT_IMPORT_PENDING);
    let first = import_record(&marker, &m, ImportRecord::Tenant, now());
    let mut other_id = first.clone();
    other_id.id = record(21).id;
    refused_as(&m, other_id, TENANT_IMPORT_PENDING);
    let written = log.chain_append(&m, first.clone(), PLAIN).unwrap();
    assert_eq!(written.seq, head.seq + 1, "{name}");
    assert_eq!(written.prev_hash, head.entry_hash, "{name}");
    // A plain read finds it, and no twin until the platform chain holds one.
    let rows = log
        .import_rows(&m, head.seq + 1, marker.platform_record_id, None)
        .unwrap();
    assert_eq!(rows.first_own.as_ref(), Some(&written), "{name}");
    assert_eq!(rows.twin, None, "{name}");
    let twin = log
        .chain_append(
            &TenantId::platform(),
            import_record(&marker, &m, ImportRecord::Platform, now()),
            PLAIN,
        )
        .unwrap();
    let rows = log
        .import_rows(&m, head.seq + 1, marker.platform_record_id, None)
        .unwrap();
    assert_eq!(rows.twin, Some(twin), "{name}");
    let r = log.import_rows(&k, head.seq + 1, marker.platform_record_id, None);
    assert_eq!(r.unwrap().first_own, None, "{name}: nothing of its own");
    let r = log.import_rows(
        &TenantId::default_tenant(),
        1,
        marker.platform_record_id,
        None,
    );
    assert!(not_served(&r), "{name}: {r:?}");
    // Once: a second run that raced the first is refused.
    match log.chain_append(&m, first, PLAIN) {
        Err(AuditError::Tenancy { code, .. }) => assert_eq!(code, TENANT_IMPORT_MISMATCH),
        other => panic!("{name}: {other:?}"),
    }
    assert_eq!(
        log.chain_append(&m, record(22), PLAIN).unwrap().seq,
        head.seq + 2,
        "{name}"
    );
    // The facts name each imported chain, with or without its marker.
    let facts = log.tenancy_facts().unwrap();
    let own = head.seq + 1;
    assert_eq!(
        facts.imported_chains,
        vec![
            ("chain-k".to_owned(), own),
            ("chain-l".to_owned(), own),
            ("chain-m".to_owned(), own)
        ],
        "{name}"
    );
}

//! A tenant's chain whose first part was imported from an encrypted source, checked the same way
//! on every store: the rule on clear entries starts again at the `tenant.import` record. The
//! rows are those of the golden files (`testdata/sealed-logs/`), put in as they are: the import
//! takes no such source yet.

use std::path::PathBuf;
use std::sync::Arc;

use attenuo_audit::record_seal::ChainKeyRecords;
use attenuo_audit::tenant_import::{
    import_record, ImportRecord, TenantImportMarker, IMPORT_MARKER_DONE,
};
use attenuo_audit::{
    parse_export, Anchor, AuditChainsIn, AuditEntry, AuditError, AuditLog, AuditRetention,
    ChainMeta, ChainRef, Checkpoint,
};
use attenuo_core::TenantId;

use super::opening::{reopened, TakesSealing};
use super::sealed::{acme, Sealed, PLAIN};
use super::{record, t0};

/// The rows a store holds of an imported chain of `acme`.
pub struct Rows {
    pub chain: ChainRef,
    /// Of the source's prune before the import.
    pub anchor: Option<Anchor>,
    pub entries: Vec<AuditEntry>,
    pub checkpoints: Vec<Checkpoint>,
    /// The import marker, as it is stored.
    pub marker: String,
}

fn golden(name: &str) -> String {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/sealed-logs");
    std::fs::read_to_string(dir.join(name)).unwrap()
}

fn marker(head: &AuditEntry) -> TenantImportMarker {
    let source_jwks: serde_json::Value = serde_json::from_str(&golden("jwks.json")).unwrap();
    let keys = source_jwks["keys"].as_array().unwrap();
    let kids = keys.iter().map(|k| k["kid"].as_str().unwrap().to_owned());
    TenantImportMarker {
        state: IMPORT_MARKER_DONE.into(),
        source_head_seq: head.seq,
        source_head_hash: head.entry_hash.clone(),
        source_digest: "cd".repeat(32),
        source_kids: kids.collect(),
        operator: "ops".into(),
        at: t0(),
        tenant_record_id: "00000000-0000-0000-0000-0000000001f5".parse().unwrap(),
        platform_record_id: "00000000-0000-0000-0000-0000000001f6".parse().unwrap(),
        source_jwks,
    }
}

/// The rows of the golden file `name`, all of them, with no checkpoint of the tenant's own.
fn rows_of(name: &str) -> Rows {
    let export = parse_export(&golden(name)).unwrap();
    let header = export.header.unwrap();
    let chain = header.chain.unwrap().chain_ref().unwrap();
    let own = chain.meta().v2_from_seq();
    let source = export.entries.iter().take_while(|e| e.seq < own);
    let head = source.last().unwrap_or(&export.entries[0]);
    Rows {
        marker: marker(head).to_text(),
        checkpoints: Vec::from_iter(export.checkpoints.into_iter().filter(|cp| cp.seq < own)),
        anchor: header.anchor,
        entries: export.entries,
        chain,
    }
}

/// The golden files whose rows a store can hold, and the first entry that is a break.
pub const WHOLE: [(&str, Option<u64>); 15] = [
    ("imported-sealed.jsonl", None),
    ("imported-after-enable.jsonl", None),
    ("imported-clear-in-section.jsonl", Some(6)),
    ("imported-clear-after-enable.jsonl", Some(3)),
    ("imported-clear-after-own-key.jsonl", Some(8)),
    ("imported-clear-after-own-sealed.jsonl", Some(13)),
    ("imported-twice.jsonl", Some(13)),
    ("imported-other-record.jsonl", Some(6)),
    ("imported-of-another-tenant.jsonl", Some(6)),
    ("imported-sealed-import.jsonl", Some(7)),
    ("imported-pruned-source.jsonl", None),
    ("imported-pruned-source-clear-in-section.jsonl", Some(8)),
    ("imported-enable-in-own-section.jsonl", None),
    ("tenant-import-after-sealed.jsonl", Some(4)),
    ("tenant-import-first.jsonl", None),
];

/// The walk of a store gives the answer the golden file has.
pub fn a_store_judges_the_golden_file<L>(
    s: &Sealed<L>,
    (name, bad): (&str, Option<u64>),
    plant: impl Fn(&Rows),
) where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let rows = rows_of(name);
    plant(&rows);
    trust(s, &rows.marker);
    assert_eq!(s.entries(&acme()), rows.entries, "{name}");
    let report = s.log.chain_verify(&acme()).unwrap();
    assert_eq!(report.first_bad_seq, bad, "{name}: {report:?}");
    assert_eq!(report.ok, bad.is_none(), "{name}");
}

/// Trust the keys that the import's `marker` names for the source's section of `acme`'s chain.
fn trust<L: AuditChainsIn>(s: &Sealed<L>, marker: &str) {
    let source = TenantImportMarker::parse(marker).unwrap().source_keys();
    let plan = s
        .log
        .chain_trust(&acme())
        .with_source_keys(&source.unwrap());
    s.log.chain_apply_trust(&acme(), plan).unwrap();
}

/// The source's section of the golden file `name` and, after it, the `tenant.import` record and a
/// clear entry of the tenant, written by a handle with no keys, which is given with the marker.
fn grown<L>(s: &Sealed<L>, name: &str, plant: impl Fn(&Rows), log: L) -> (Sealed<L>, String)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let mut rows = rows_of(name);
    let own = rows.chain.meta().v2_from_seq();
    rows.entries.retain(|e| e.seq < own);
    plant(&rows);
    let head = rows.entries.last().unwrap();
    let clear = Sealed {
        log: Arc::new(log),
        sealing: s.sealing.clone(),
    };
    let made = import_record(&marker(head), &acme(), ImportRecord::Tenant, t0());
    let import = clear.append(&acme(), made, PLAIN).unwrap();
    assert_eq!(import.seq, own);
    clear.append(&acme(), record(0), PLAIN).unwrap();
    trust(s, &rows.marker);
    s.verifies(&acme());
    (clear, rows.marker)
}

/// A checkpoint of `t`'s chain is refused, by a signer that latched at `at`.
fn refused<L>(s: &Sealed<L>, t: &TenantId, at: u64, what: &str)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let e = s.checkpoint(t).unwrap_err();
    assert!(
        matches!(e, AuditError::SignerLatched { seq } if seq == at),
        "{what}: {e}"
    );
}

/// As [`refused`], and the chain has the checkpoints `held`.
fn latched<L>(s: &Sealed<L>, t: &TenantId, at: u64, held: &[u64], what: &str)
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    refused(s, t, at, what);
    assert_eq!(s.checkpoints(t), held, "{what}");
}

/// The tenant's own section starts in the clear and is sealed from its first key on. The signer
/// signs past the source's section, from its end or from a checkpoint in the clear part of the
/// tenant's own (`from_checkpoint`), and opens the tenant's entries only. A clear entry of another
/// writer past the tenant's first sealed one is a break, and latches it. `name` is the golden file
/// whose source this is, pruned before the import or not.
pub fn an_imported_chain_starts_its_own_encryption<L>(
    s: &Sealed<L>,
    name: &str,
    from_checkpoint: bool,
    plant: impl Fn(&Rows),
    open: impl Fn() -> L,
    signed: impl Fn() -> L,
) where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + TakesSealing + 'static,
{
    let t = acme();
    let what = format!("{name}, from a checkpoint: {from_checkpoint}");
    let (clear, marker) = grown(s, name, plant, open());
    // The last seq of the source's section.
    let source = s.entries(&t).last().unwrap().seq - 2;
    if from_checkpoint {
        assert_eq!(s.checkpoint(&t).unwrap().seq, source + 2);
    }
    let first = reopened(signed(), &s.sealing);
    trust(&first, &marker);
    first.append_all(&t, 0..3);
    first.verifies(&t);
    // Two records of the tenant's keys, then three sealed entries.
    assert_eq!(first.checkpoint(&t).unwrap().seq, source + 7, "{what}");
    assert_eq!(s.sealing.sealer(&t).opened(), 3, "{what}");
    let next = reopened(signed(), &s.sealing);
    trust(&next, &marker);
    next.append_all(&t, 3..4);
    let head = next.checkpoint(&t).unwrap().seq;
    next.verifies(&t);

    let held = s.checkpoints(&t);
    let planted = clear.append(&t, record(10), PLAIN).unwrap().seq;
    assert_eq!(planted, head + 1, "{what}");
    let report = s.log.chain_verify(&t).unwrap();
    assert_eq!(report.first_bad_seq, Some(planted), "{what}: {report:?}");
    latched(&next, &t, planted, &held, &what);
    let last = reopened(signed(), &s.sealing);
    trust(&last, &marker);
    latched(&last, &t, planted, &held, &what);
}

/// The row that says which form `acme`'s chain has is changed under a server: a sealed chain that
/// the store started for its tenant is called an imported one, whose own section starts right
/// after its head, with a `tenant.import` record and a clear entry there. `form` writes the row of
/// a chain, and the marker of an import with it. No handle signs over those entries: not the one
/// that opened the chain before, not a new one, and neither once the row is as it was.
pub fn a_changed_form_is_not_followed<L>(
    s: &Sealed<L>,
    form: impl Fn(&ChainRef, &str),
    open: impl Fn() -> L,
    signed: impl Fn() -> L,
) where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + TakesSealing + 'static,
{
    let t = acme();
    s.append_all(&t, 0..3);
    let last = s.checkpoint(&t).unwrap().seq;
    let held = s.checkpoints(&t);
    let marker = marker(s.entries(&t).last().unwrap());
    let native = ChainRef::of(&t);
    let imported = ChainMeta::imported(0, last + 1).unwrap();
    form(
        &ChainRef::with_meta(&t, imported).unwrap(),
        &marker.to_text(),
    );
    let clear = Sealed {
        log: Arc::new(open()),
        sealing: s.sealing.clone(),
    };
    let made = import_record(&marker, &t, ImportRecord::Tenant, t0());
    assert_eq!(clear.append(&t, made, PLAIN).unwrap().seq, last + 1);
    clear.append(&t, record(10), PLAIN).unwrap();

    refused(s, &t, last + 1, "the handle that opened the chain");
    let next = reopened(signed(), &s.sealing);
    let e = next.checkpoint(&t).unwrap_err();
    assert!(e.to_string().contains(&format!("seq {last}")), "{e}");

    form(&native, &marker.to_text());
    latched(s, &t, last + 1, &held, "the row put back");
    for (next, what) in [
        (next, "the row put back, the second handle"),
        (
            reopened(signed(), &s.sealing),
            "the row put back, a new one",
        ),
    ] {
        latched(&next, &t, last + 1, &held, what);
    }
}

/// With another record where the tenant's own section starts, the source's encryption counts: the
/// record is a break, and nothing is signed over it.
pub fn another_record_after_the_source_latches<L>(s: &Sealed<L>, plant: impl Fn(&Rows))
where
    L: AuditLog + AuditChainsIn + ChainKeyRecords + 'static,
{
    let rows = rows_of("imported-other-record.jsonl");
    plant(&rows);
    let held = s.checkpoints(&acme());
    latched(
        s,
        &acme(),
        rows.chain.meta().v2_from_seq(),
        &held,
        "another record",
    );
}

/// The tenant prunes its chain, the source's section with it, and goes on: with this handle, with
/// one that opened the chain before the prune, and with one that opened nothing yet. A clear entry of another writer is a break still. The source
/// here has the record that encryption was turned on and no record of a key: a prune does not take
/// one of another chain's keys, which the import of an encrypted source has to settle first.
pub fn an_imported_chain_is_pruned<L>(
    s: &Sealed<L>,
    plant: impl Fn(&Rows),
    open: impl Fn() -> L,
    signed: impl Fn() -> L,
) where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + TakesSealing + 'static,
{
    let t = acme();
    // A prune asks who signed the source's section: every handle here trusts its keys.
    let (clear, marker) = grown(s, "imported-after-enable.jsonl", plant, open());
    let through = s.checkpoint(&t).unwrap().seq;
    let before = reopened(signed(), &s.sealing);
    trust(&before, &marker);
    before.append_all(&t, 5..6);
    assert_eq!(before.checkpoint(&t).unwrap().seq, through + 3);
    s.append_all(&t, 0..3);
    s.checkpoint(&t).unwrap();
    assert!(!s.prune(&t, through).unwrap().already);
    s.verifies(&t);
    let next = reopened(signed(), &s.sealing);
    trust(&next, &marker);
    next.append_all(&t, 3..5);
    next.checkpoint(&t).unwrap();
    s.finish(&t);
    assert_eq!(s.entries(&t).first().unwrap().seq, through + 1);
    before.append_all(&t, 6..7);
    before.checkpoint(&t).unwrap();
    next.verifies(&t);
    let held = s.checkpoints(&t);
    let planted = clear.append(&t, record(10), PLAIN).unwrap().seq;
    let report = s.log.chain_verify(&t).unwrap();
    assert_eq!(report.first_bad_seq, Some(planted), "{report:?}");
    latched(&next, &t, planted, &held, "after a prune");
    latched(
        &before,
        &t,
        planted,
        &held,
        "after the prune of another handle",
    );
}

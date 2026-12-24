//! The golden files of chains of the imported form whose source was encrypted: the rule on clear
//! entries starts again where the tenant's own section starts, at the header's `v2_from_seq`, when
//! the entry there is that tenant's `tenant.import` record, and nowhere else.
//!
//! The source's section is signed by the key of `jwks.json`, the tenant's own by that of
//! `imported-jwks.json`. `imported-verdicts.json` holds what this crate answers for each file, cut
//! and edited, and for sets of files read as one log; every one is read as the chain of `acme`.

use attenuo_audit::tenant_import::{import_record, ImportRecord, TenantImportMarker};
use attenuo_audit::{verify_entries_in, ChainMeta, CheckpointTrust};

use super::*;

/// The last seq of the source's section of the files, but for the one with a clear entry in it.
const HEAD: u64 = 5;

fn own_issuer() -> Issuer {
    issuer_of(32)
}

fn marker(head: u64, hash: &str) -> TenantImportMarker {
    TenantImportMarker {
        state: "done".into(),
        source_head_seq: head,
        source_head_hash: hash.into(),
        source_digest: "cd".repeat(32),
        source_kids: vec![issuer().key_id().to_string()],
        source_jwks: jwks(),
        operator: "ops".into(),
        at: at(100),
        tenant_record_id: id(501),
        platform_record_id: id(502),
    }
}

/// The `tenant.import` record of `tenant` for a source whose head is `head`.
fn import_of(tenant: &TenantId, head: (u64, &str)) -> DecisionRecord {
    let marker = marker(head.0, head.1);
    import_record(&marker, tenant, ImportRecord::Tenant, at(101))
}

fn imported_chain(v2_from: u64) -> ChainRef {
    ChainRef::with_meta(&acme(), ChainMeta::imported(0, v2_from).unwrap()).unwrap()
}

/// A chain as it is built: each record stamped as its seq needs.
struct Imported(Log);

impl Imported {
    fn new(chain: ChainRef) -> Self {
        Self(Log::new(chain))
    }

    fn next(&self) -> u64 {
        self.0.entries.len() as u64 + 1
    }

    fn stamp(&self, record: DecisionRecord) -> DecisionRecord {
        let tenant = self.0.chain.tenant_at(self.next());
        DecisionRecord {
            tenant: tenant.map(|t| t.as_str().to_owned()),
            ..record
        }
    }

    fn clear(&mut self, record: DecisionRecord) -> &mut Self {
        let record = self.stamp(record);
        self.raw(record)
    }

    /// `record` as it is, whatever tenant it names.
    fn raw(&mut self, record: DecisionRecord) -> &mut Self {
        let next = AuditEntry::next_in(&self.0.chain, self.0.entries.last(), record);
        self.0.entries.push(next);
        self
    }

    fn seal(&mut self, dek: &SealingDek, index: &IndexKey, record: DecisionRecord) -> &mut Self {
        let envelope = dek.seal_record(index, &self.stamp(record)).unwrap();
        let next =
            AuditEntry::next_sealed_in(&self.0.chain, self.0.entries.last(), envelope).unwrap();
        self.0.entries.push(next);
        self
    }

    /// The `tenant.import` record of `acme`, for the entries so far.
    fn import(&mut self) -> &mut Self {
        let head = self.next() - 1;
        let hash = match head {
            0 => GENESIS_HASH.to_owned(),
            _ => self.0.hash(head).to_owned(),
        };
        self.clear(import_of(&acme(), (head, &hash)))
    }

    /// A checkpoint at `seq`: the source's in its section, the tenant's own past it.
    fn cp(&self, seq: u64) -> Checkpoint {
        let (by, chain) = match self.0.chain.tenant_at(seq) {
            Some(_) => (own_issuer(), self.0.chain.clone()),
            None => (issuer(), ChainRef::default_chain()),
        };
        Checkpoint::sign_in(
            &by.detached_signer(),
            &chain,
            seq,
            self.0.hash(seq),
            at(200),
        )
        .unwrap()
    }

    fn export(&self, from: u64, to: u64, anchor: Option<Anchor>, cps: &[u64]) -> String {
        let mut text = self.0.export(from, to, anchor, &[]);
        for seq in cps {
            text.push_str(&checkpoint_line(&self.cp(*seq)));
        }
        text
    }

    fn whole(&self, cps: &[u64]) -> String {
        self.export(1, self.next() - 1, None, cps)
    }
}

/// The source's section: two clear entries that say it is encrypted, then three sealed ones.
fn source(v2_from: u64) -> Imported {
    let keys = Keys::new("default");
    let d1 = keys.dek(1);
    let mut log = Imported::new(imported_chain(v2_from));
    log.clear(index_record(&keys.index, 1))
        .clear(dek_record(&d1, 2))
        .seal(&d1, &keys.index, plain(3))
        .seal(&d1, &keys.index, plain(4))
        .seal(&d1, &keys.index, plain(5));
    log
}

/// The chain of a tenant whose source was encrypted: a clear entry of its own before its first
/// key, then its keys, sealed entries, and a denial with no key between them.
fn imported_log() -> Imported {
    let keys = Keys::new("acme");
    let d1 = keys.dek(1);
    let mut log = source(HEAD + 1);
    log.import()
        .clear(plain(7))
        .clear(index_record(&keys.index, 8))
        .clear(dek_record(&d1, 9))
        .seal(&d1, &keys.index, plain(10))
        .clear(denial(11))
        .seal(&d1, &keys.index, plain(12));
    log
}

/// The last seq that [`pruned_source`] had pruned when it was imported, and the last one it had.
const BASE: u64 = 3;
const BASE_HEAD: u64 = 7;

/// An encrypted source that was pruned through [`BASE`] before the import, with the records of its
/// keys written again before that of the prune, and the anchor of the prune. Then `more` of its own.
fn pruned_source(more: &[DecisionRecord]) -> (Imported, Anchor) {
    let keys = Keys::new("default");
    let d1 = keys.dek(1);
    let mut source = Log::new(ChainRef::default_chain());
    source
        .clear(index_record(&keys.index, 1))
        .clear(dek_record(&d1, 2))
        .seal(&d1, &keys.index, plain(3))
        .seal(&d1, &keys.index, plain(4))
        .clear(index_record(&keys.index, 5))
        .clear(dek_record(&d1, 6));
    let prune = prune_record(&source, BASE_HEAD, BASE, &[BASE]);
    source.seal(&d1, &keys.index, prune);
    for r in more {
        source.clear(r.clone());
    }
    let anchor = Anchor::sign_in(
        &issuer().detached_signer(),
        &source.chain,
        BASE,
        source.hash(BASE),
        BASE_HEAD,
        source.hash(BASE_HEAD),
        None,
        Some(sha(&source.export(1, BASE, None, &[BASE]))),
        at(200),
    )
    .unwrap();
    let form = ChainMeta::imported(BASE, source.entries.len() as u64 + 1).unwrap();
    source.chain = ChainRef::with_meta(&acme(), form).unwrap();
    (Imported(source), anchor)
}

/// The files `imported-*` but the verdicts, by name.
fn golden() -> BTreeMap<&'static str, String> {
    let mut out = BTreeMap::new();
    let cps = &[2, 5, 6, 7, 9, 12];
    out.insert("imported-jwks.json", pretty(&jwks_of(&own_issuer())));
    let log = imported_log();
    out.insert("imported-sealed.jsonl", log.whole(cps));

    // The tenant's own prune through 7, its record sealed at 13.
    let keys = Keys::new("acme");
    let d1 = keys.dek(1);
    let mut pruned = imported_log();
    let (through, cps_below) = (7, &[2, 5, 6, 7]);
    let archive = pruned.export(1, through, None, cps_below);
    let hash = pruned.0.hash(through).to_owned();
    let digest = sha(&archive);
    let mut prune = import_of(&acme(), (0, ""));
    prune.id = id(13);
    prune.at = at(13);
    prune.tool = PRUNE_TOOL.into();
    prune.arguments_digest = attenuo_core::digest::sha256_json(&Anchor::prune_arguments(
        through,
        &hash,
        None,
        Some(&digest),
    ));
    pruned.seal(&d1, &keys.index, prune);
    let anchor = Anchor::sign_in(
        &own_issuer().detached_signer(),
        &pruned.0.chain,
        through,
        &hash,
        13,
        pruned.0.hash(13),
        None,
        Some(digest),
        at(200),
    )
    .unwrap();
    out.insert("imported-sealed-archive.jsonl", archive);
    out.insert(
        "imported-sealed-pruned.jsonl",
        pruned.export(8, 13, Some(anchor), &[9, 12, 13]),
    );

    // A clear entry in the source's section, after its sealed ones.
    let mut inside = source(HEAD + 2);
    inside.clear(plain(6)).import().clear(plain(8));
    out.insert("imported-clear-in-section.jsonl", inside.whole(&[5, 6, 8]));

    // The same after the record that the source's encryption was turned on, with nothing sealed.
    let mut enabled_source = Imported::new(imported_chain(4));
    enabled_source
        .clear(plain(1))
        .clear(enabled(2))
        .clear(plain(3))
        .import()
        .clear(plain(5));
    out.insert(
        "imported-clear-after-enable.jsonl",
        enabled_source.whole(&[2, 3, 5]),
    );
    // And with nothing after that record: the tenant's own section starts in the clear.
    let mut enabled_last = Imported::new(imported_chain(3));
    enabled_last
        .clear(plain(1))
        .clear(enabled(2))
        .import()
        .clear(plain(4));
    out.insert(
        "imported-after-enable.jsonl",
        enabled_last.whole(&[2, 3, 4]),
    );

    // A clear entry after the record of the tenant's first own key, and after a sealed one.
    let mut own_key = source(HEAD + 1);
    own_key
        .import()
        .clear(index_record(&keys.index, 7))
        .clear(plain(8));
    out.insert(
        "imported-clear-after-own-key.jsonl",
        own_key.whole(&[5, 7, 8]),
    );
    let mut own_sealed = imported_log();
    own_sealed.clear(plain(13));
    out.insert(
        "imported-clear-after-own-sealed.jsonl",
        own_sealed.whole(&[5, 12, 13]),
    );

    // The tenant's `tenant.import` record once more, past where its own section starts.
    let mut twice = imported_log();
    let again = DecisionRecord {
        id: id(503),
        ..import_of(&acme(), (0, ""))
    };
    twice.clear(again.clone()).clear(plain(14));
    out.insert("imported-twice.jsonl", twice.whole(&[5, 12, 13, 14]));

    // Another record where the tenant's own section starts: a clear one, the `tenant.import`
    // record of another tenant, and a sealed one that is that record when it is opened.
    let mut other = source(HEAD + 1);
    other.clear(plain(6)).clear(plain(7));
    out.insert("imported-other-record.jsonl", other.whole(&[5, 7]));
    let mut foreign = source(HEAD + 1);
    let of_beta = DecisionRecord {
        tenant: Some("beta".into()),
        ..import_of(&TenantId::parse("beta").unwrap(), (HEAD, "0"))
    };
    foreign.raw(of_beta).clear(plain(7));
    out.insert("imported-of-another-tenant.jsonl", foreign.whole(&[5, 7]));
    let mut hidden = source(HEAD + 1);
    let record = import_of(&acme(), (HEAD, hidden.0.hash(HEAD)));
    hidden.seal(&d1, &keys.index, record).clear(plain(7));
    out.insert("imported-sealed-import.jsonl", hidden.whole(&[5, 7]));

    // A chain the store started, with a `tenant.import` record after a sealed entry.
    let mut native = Imported::new(ChainRef::of(&acme()));
    native
        .clear(index_record(&keys.index, 1))
        .clear(dek_record(&d1, 2))
        .seal(&d1, &keys.index, plain(3))
        .clear(again)
        .clear(plain(5));
    out.insert("tenant-import-after-sealed.jsonl", native.whole(&[3, 5]));
    // Such a chain whose first record is one: not the start of a tenant's own section either.
    let mut first = Imported::new(ChainRef::of(&acme()));
    first.import().clear(plain(2));
    out.insert("tenant-import-first.jsonl", first.whole(&[2]));

    // A source that was pruned before the import, and one with a clear entry after what its prune
    // left sealed.
    let (mut based, anchor) = pruned_source(&[]);
    based
        .import()
        .clear(plain(9))
        .clear(index_record(&keys.index, 10))
        .clear(dek_record(&d1, 11))
        .seal(&d1, &keys.index, plain(12));
    out.insert(
        "imported-pruned-source.jsonl",
        based.export(BASE + 1, 12, Some(anchor), &[4, 7, 8, 12]),
    );
    let (mut based, anchor) = pruned_source(&[plain(8)]);
    based.import().clear(plain(10));
    out.insert(
        "imported-pruned-source-clear-in-section.jsonl",
        based.export(BASE + 1, 10, Some(anchor), &[7, 8, 10]),
    );

    // The record that encryption was turned on in the tenant's own section. No verifier knows it
    // there: the rule starts at the tenant's first key or sealed entry.
    let mut own_enable = source(HEAD + 1);
    own_enable.import().clear(enabled(7)).clear(plain(8));
    out.insert(
        "imported-enable-in-own-section.jsonl",
        own_enable.whole(&[5, 6, 8]),
    );
    out
}

/// The entries `from` to `to` of a golden file, with the checkpoints in that range and with
/// `replace` made in its header.
struct Cut {
    file: &'static str,
    range: Option<(u64, u64)>,
    replace: &'static [(&'static str, &'static str)],
}

const fn all(file: &'static str) -> Cut {
    Cut {
        file,
        range: None,
        replace: &[],
    }
}

const fn cut(file: &'static str, from: u64, to: u64) -> Cut {
    Cut {
        file,
        range: Some((from, to)),
        replace: &[],
    }
}

const SEALED: &str = "imported-sealed.jsonl";
const ARCHIVE: &str = "imported-sealed-archive.jsonl";
const PRUNED: &str = "imported-sealed-pruned.jsonl";
const IN_SECTION: &str = "imported-clear-in-section.jsonl";
const OWN_KEY: &str = "imported-clear-after-own-key.jsonl";
const OWN_SEALED: &str = "imported-clear-after-own-sealed.jsonl";
const ENABLE: &str = "imported-clear-after-enable.jsonl";
const AFTER_ENABLE: &str = "imported-after-enable.jsonl";
const OWN_ENABLE: &str = "imported-enable-in-own-section.jsonl";
const BASED: &str = "imported-pruned-source.jsonl";
const BASED_CLEAR: &str = "imported-pruned-source-clear-in-section.jsonl";
const AGAIN: &str = "imported-twice.jsonl";
const NATIVE: &str = "tenant-import-after-sealed.jsonl";
const FIRST: &str = "tenant-import-first.jsonl";
/// The form that a header gives, and the native one.
const FORM: &str = r#""base_seq":0,"genesis_version":1,"tenant":"acme","v2_from_seq":6"#;
const NATIVE_FORM: &str = r#""base_seq":0,"genesis_version":2,"tenant":"acme","v2_from_seq":1"#;
const LATER_FORM: &str = r#""base_seq":0,"genesis_version":1,"tenant":"acme","v2_from_seq":7"#;
const TWICE_FORM: &str = r#""base_seq":0,"genesis_version":1,"tenant":"acme","v2_from_seq":13"#;

/// What is read, and as what: `through` is what `--imported-through` says, with the source's key;
/// `None` gives neither.
struct Case {
    name: &'static str,
    files: &'static [Cut],
    through: Option<u64>,
}

/// Each file, and each set of files read as one log.
#[rustfmt::skip]
const CASES: &[Case] = &[
    Case { name: "an imported chain of an encrypted source", files: &[all(SEALED)], through: Some(5) },
    Case { name: "its head and its tail, cut where the import is", files: &[cut(SEALED, 1, 5), cut(SEALED, 6, 12)], through: Some(5) },
    Case { name: "cut in the source's section, before its first sealed entry", files: &[cut(SEALED, 1, 2), cut(SEALED, 3, 12)], through: Some(5) },
    Case { name: "cut after the import record", files: &[cut(SEALED, 1, 6), cut(SEALED, 7, 12)], through: Some(5) },
    Case { name: "cut after the tenant's keys, in four files", files: &[cut(SEALED, 1, 2), cut(SEALED, 3, 5), cut(SEALED, 6, 9), cut(SEALED, 10, 12)], through: Some(5) },
    Case { name: "a window that starts in the source's section", files: &[cut(SEALED, 4, 12)], through: Some(5) },
    Case { name: "a window that starts after the import record", files: &[cut(SEALED, 7, 12)], through: Some(5) },
    Case { name: "the archive of the tenant's own prune", files: &[all(ARCHIVE)], through: Some(5) },
    Case { name: "the chain after the tenant's own prune", files: &[all(PRUNED)], through: Some(5) },
    Case { name: "the archive and the chain after the prune", files: &[all(ARCHIVE), all(PRUNED)], through: Some(5) },
    Case { name: "a source that ends as its encryption was turned on", files: &[all(AFTER_ENABLE)], through: Some(2) },
    Case { name: "that source and the tenant's own section in two files", files: &[cut(AFTER_ENABLE, 1, 2), cut(AFTER_ENABLE, 3, 4)], through: Some(2) },
    Case { name: "a source that was pruned before the import", files: &[all(BASED)], through: Some(7) },
    Case { name: "a clear entry after encryption.enable in the tenant's own section", files: &[all(OWN_ENABLE)], through: Some(5) },
    Case { name: "a native chain that starts with an import record", files: &[all(FIRST)], through: None },
    // A clear entry in the source's section, after what says that the source is sealed.
    Case { name: "a clear entry after the sealed ones of the section", files: &[all(IN_SECTION)], through: Some(6) },
    Case { name: "the same over two files", files: &[cut(IN_SECTION, 1, 5), cut(IN_SECTION, 6, 8)], through: Some(6) },
    Case { name: "a clear entry after what the source's prune left sealed", files: &[all(BASED_CLEAR)], through: Some(8) },
    Case { name: "a clear entry after the source's encryption was turned on", files: &[all(ENABLE)], through: Some(3) },
    Case { name: "a clear entry after the source's encryption was turned on, over two files", files: &[cut(ENABLE, 1, 2), cut(ENABLE, 3, 5)], through: Some(3) },
    // A clear entry after the tenant's own section is sealed.
    Case { name: "a clear entry after the tenant's first key", files: &[all(OWN_KEY)], through: Some(5) },
    Case { name: "a clear entry after the tenant's first key, over two files", files: &[cut(OWN_KEY, 1, 7), cut(OWN_KEY, 8, 8)], through: Some(5) },
    Case { name: "a clear entry after the tenant's sealed ones", files: &[all(OWN_SEALED)], through: Some(5) },
    Case { name: "a clear entry after the tenant's sealed ones, in the third file", files: &[cut(OWN_SEALED, 1, 5), cut(OWN_SEALED, 6, 12), cut(OWN_SEALED, 13, 13)], through: Some(5) },
    // The import record at another seq.
    Case { name: "a second import record", files: &[all(AGAIN)], through: Some(5) },
    Case { name: "a second import record in a later file", files: &[cut(AGAIN, 1, 5), cut(AGAIN, 6, 12), cut(AGAIN, 13, 14)], through: Some(5) },
    Case { name: "a header that starts the tenant's section one entry late", files: &[Cut { file: SEALED, range: None, replace: &[(FORM, LATER_FORM)] }], through: Some(6) },
    Case { name: "a header that starts it at the second import record", files: &[Cut { file: AGAIN, range: None, replace: &[(FORM, TWICE_FORM)] }], through: Some(12) },
    Case { name: "the tenant's part with no import record between", files: &[cut(SEALED, 1, 5), cut(SEALED, 7, 12)], through: Some(5) },
    // Another record where the tenant's section starts.
    Case { name: "a clear record where the import record belongs", files: &[all("imported-other-record.jsonl")], through: Some(5) },
    Case { name: "the import record of another tenant", files: &[all("imported-of-another-tenant.jsonl")], through: Some(5) },
    Case { name: "an import record that is sealed", files: &[all("imported-sealed-import.jsonl")], through: Some(5) },
    // A chain that was not imported.
    Case { name: "an import record after a sealed entry of a native chain", files: &[all(NATIVE)], through: None },
    Case { name: "an import record after a sealed file of a native chain", files: &[cut(NATIVE, 1, 3), cut(NATIVE, 4, 5)], through: None },
    Case { name: "that chain after a sealed file of another", files: &[cut(NATIVE, 1, 3), all(FIRST)], through: None },
    Case { name: "an imported chain read in the native form", files: &[Cut { file: SEALED, range: None, replace: &[(FORM, NATIVE_FORM)] }], through: None },
];

/// A cut as `imported-verdicts.json` gives it: the texts replaced once and the lines left out.
fn edits(c: &Cut, files: &BTreeMap<&str, String>) -> (Vec<(String, String)>, Vec<usize>) {
    let owned = |(a, b): &(&str, &str)| ((*a).to_owned(), (*b).to_owned());
    let mut replace: Vec<_> = c.replace.iter().map(owned).collect();
    let Some((from, to)) = c.range else {
        return (replace, Vec::new());
    };
    let mut drop = Vec::new();
    for (i, line) in files[c.file].lines().enumerate() {
        let v: Value = serde_json::from_str(line).unwrap();
        if v["type"] == "header" {
            for (name, now) in [("from", from), ("to", to)] {
                if v[name] != now {
                    let is = format!("\"{name}\":{}", v[name]);
                    replace.push((is, format!("\"{name}\":{now}")));
                }
            }
        } else if !(from..=to).contains(&v["seq"].as_u64().unwrap()) {
            drop.push(i + 1);
        }
    }
    (replace, drop)
}

fn text(c: &Cut, files: &BTreeMap<&str, String>) -> String {
    let (replace, drop) = edits(c, files);
    let mut text = files[c.file].clone();
    for (from, to) in &replace {
        assert!(text.contains(from), "{from} is not in {}", c.file);
        text = text.replacen(from, to, 1);
    }
    let kept = text.lines().enumerate();
    kept.filter(|(i, _)| !drop.contains(&(i + 1)))
        .map(|(_, l)| format!("{l}\n"))
        .collect()
}

fn trust(through: Option<u64>) -> CheckpointKeys {
    let own = CheckpointKeys::from_jwks(&jwks_of(&own_issuer())).unwrap();
    match through {
        None => own,
        Some(through) => CheckpointTrust::of_keys(&own)
            .with_source_keys(&keys())
            .uncapped_keys()
            .with_imported_through(through),
    }
}

/// What this crate answers for a case: a report for each file or the error's text, and what does
/// not link.
type Answer = (Vec<Result<Value, String>>, Vec<LinkProblem>);

fn answer(c: &Case, files: &BTreeMap<&str, String>) -> Answer {
    let (keys, options) = (trust(c.through), VerifyOptions::default());
    let texts: Vec<String> = c.files.iter().map(|f| text(f, files)).collect();
    let exports: Vec<Export> = texts.iter().map(|t| parse_export(t).unwrap()).collect();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("export.jsonl");
    let report = |(text, export): (&String, &Export)| {
        let chain = chain_of_export(export, Some(&acme())).unwrap();
        let read = verify_export_in(&chain, export, &keys, options);
        // The reader that streams the file answers the same.
        std::fs::write(&path, text).unwrap();
        let streamed = verify_export_file_in(&chain, &path, &keys, options);
        match (read, streamed) {
            (Ok(read), Ok(streamed)) => {
                assert_eq!(streamed.report, read, "{}", c.name);
                let mut v = serde_json::to_value(read).unwrap();
                // The other suites do not report it.
                v.as_object_mut().unwrap().remove("widest_checkpoint_gap");
                Ok(v)
            }
            (Err(read), Err(streamed)) => {
                assert_eq!(streamed.to_string(), read.to_string(), "{}", c.name);
                Err(read.to_string())
            }
            (read, streamed) => panic!("{}: {read:?}, streamed {streamed:?}", c.name),
        }
    };
    let reports = texts.iter().zip(&exports).map(report).collect();
    (reports, link_exports(&exports.iter().collect::<Vec<_>>()))
}

fn verdicts(files: &BTreeMap<&str, String>) -> String {
    let case = |c: &Case| {
        let (reports, links) = answer(c, files);
        let cuts: Vec<Value> = c
            .files
            .iter()
            .map(|f| {
                let (replace, drop) = edits(f, files);
                json!({"file": f.file, "replace": replace, "drop_lines": drop})
            })
            .collect();
        let error = reports.iter().find_map(|r| r.clone().err());
        let reports: Vec<Value> = reports.into_iter().filter_map(Result::ok).collect();
        json!({
            "name": c.name,
            "files": cuts,
            "imported_through": c.through,
            "reports": if error.is_none() { json!(reports) } else { Value::Null },
            "error": error,
            "links": links,
        })
    };
    let cases: Vec<Value> = CASES.iter().map(case).collect();
    pretty(&json!({ "chain": "acme", "cases": cases }))
}

/// Every file of this module, the verdicts too, by name.
pub fn files() -> BTreeMap<&'static str, String> {
    let mut files = golden();
    let verdicts = verdicts(&files);
    files.insert("imported-verdicts.json", verdicts);
    files
}

/// The committed files are the ones this crate makes now, byte for byte.
#[test]
fn the_imported_files_are_current() {
    for (name, text) in files() {
        let read = std::fs::read_to_string(golden_dir().join(name)).unwrap();
        assert_eq!(read, text, "{name}");
    }
}

/// The cases that verify are the first fifteen. Each other one fails at the entry that may not be
/// there, in its file or where the files join, or is refused for what its header says.
#[test]
fn only_the_import_record_of_the_chain_starts_the_rule_again() {
    let files = golden();
    let mut found = Vec::new();
    for c in CASES {
        let (reports, links) = answer(c, &files);
        let ok = links.is_empty()
            && reports
                .iter()
                .all(|r| matches!(r, Ok(r) if r["ok"] == true));
        let bad: Vec<Option<u64>> = reports
            .iter()
            .map(|r| r.as_ref().ok().and_then(|r| r["first_bad_seq"].as_u64()))
            .collect();
        let refused = reports.iter().any(Result::is_err);
        let clear: Vec<&str> = links
            .iter()
            .filter_map(|l| l.reason.rsplit_once("at seq ")?.1.split_once(" is in the"))
            .map(|(seq, _)| seq)
            .collect();
        found.push((c.name, ok, refused, bad, clear.join(" ")));
    }
    let good = found.iter().take_while(|f| f.1).count();
    assert_eq!(good, 15, "{found:#?}");
    let none = |n| vec![None; n];
    let want: Vec<(bool, Vec<Option<u64>>, &str)> = vec![
        (false, vec![Some(6)], ""),
        (false, none(2), "6"),
        (false, vec![Some(8)], ""),
        (false, vec![Some(3)], ""),
        (false, none(2), "3"),
        (false, vec![Some(8)], ""),
        (false, none(2), "8"),
        (false, vec![Some(13)], ""),
        (false, none(3), "13"),
        (false, vec![Some(13)], ""),
        (false, none(3), "13"),
        (true, none(1), ""),
        (false, vec![Some(6)], ""),
        (false, none(2), "7"),
        (true, none(1), ""),
        (true, none(1), ""),
        (true, none(1), ""),
        (false, vec![Some(4)], ""),
        (false, none(2), "4"),
        (false, none(2), "1"),
        (false, vec![Some(1)], ""),
    ];
    let bad: Vec<_> = found[good..]
        .iter()
        .map(|(_, ok, refused, bad, clear)| {
            assert!(!ok);
            (*refused, bad.clone(), clear.as_str())
        })
        .collect();
    assert_eq!(bad, want, "{found:#?}");
}

/// The walk of a store's rows has no header to refuse, so it judges the entry at `v2_from_seq`
/// itself: any other than the tenant's own import record is a break after the source's sealed
/// ones, and so is that record at any other seq and in any other form of chain.
#[test]
fn a_walk_starts_the_rule_again_at_one_entry_only() {
    let walk = |chain: &ChainRef, log: &Imported| {
        let entries = log.0.entries.iter().cloned().map(Ok);
        verify_entries_in(chain, entries).unwrap().first_bad_seq
    };
    let chain = imported_chain(HEAD + 1);
    assert_eq!(walk(&chain, &imported_log()), None);
    // Every other member of the record that is looked at.
    let import = |log: &Imported| import_of(&acme(), (HEAD, log.0.hash(HEAD)));
    let changes: [fn(&mut DecisionRecord); 5] = [
        |_| {},
        |r| r.kind = RecordKind::Decision,
        |r| r.server = "github".into(),
        |r| r.tool = "tenant.imported".into(),
        |r| r.reason = "policy_allow".into(),
    ];
    for (i, change) in changes.into_iter().enumerate() {
        let mut log = source(HEAD + 1);
        let mut record = import(&log);
        change(&mut record);
        log.clear(record).clear(plain(7));
        let bad = (i > 0).then_some(HEAD + 1);
        assert_eq!(walk(&chain, &log), bad, "change {i}");
    }
    // A clear source: another record there is a matter of the header only, as before.
    let mut clear = Imported::new(imported_chain(2));
    clear.clear(plain(1)).clear(plain(2));
    assert_eq!(walk(&imported_chain(2), &clear), None);
    // A break of the hash or the link at the import record is a break there.
    let mut log = imported_log();
    log.0.entries[5].record.reason = "policy_allow".into();
    assert_eq!(walk(&chain, &log), Some(6));
    let mut log = imported_log();
    log.0.entries[5].prev_hash = "ab".repeat(32);
    assert_eq!(walk(&chain, &log), Some(6));
}

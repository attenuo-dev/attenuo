//! The golden exports of chains other than the default one (`testdata/tenant-chains/`), shared
//! with the Python and TypeScript verifiers: a tenant's chain, an imported chain, the platform
//! chain, and forged forms of them. `verdicts.json` holds what this crate answers for each
//! file and edit, and the other suites must answer the same.
//!
//! Every byte is fixed (keys from fixed seeds, fixed ids and times), so a test here makes the
//! files again and compares them with the committed ones.

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;

use attenuo_audit::enable::{enable_record, marker_digest};
use attenuo_audit::tenant_import::{import_record, ImportRecord, TenantImportMarker};
use attenuo_audit::{
    chain_of_export, checkpoint_line, entry_line, genesis_v2, header_line, parse_export,
    verify_export_file_in, verify_export_in, Anchor, AuditEntry, ChainMeta, ChainRef, Checkpoint,
    CheckpointKeys, CheckpointTrust, ExportHeader, TenancyMarker, VerifyOptions, PRUNE_TOOL,
};
use attenuo_core::{AccessInfo, DecisionRecord, TenancyInfo, TenancyStep, TenantId};
use attenuo_token::{Issuer, IssuerConfig};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use common::record;
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/tenant-chains")
}

/// A test key from a fixed seed, so the files keep the same `kid`s. It signs nothing outside
/// them.
fn issuer(seed: u8) -> Issuer {
    let mut der = hex::decode("302e020100300506032b657004220420").unwrap();
    der.extend([seed; 32]);
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(der)
    );
    Issuer::from_pem(
        IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: Duration::minutes(5),
        },
        &pem,
    )
    .unwrap()
}

/// The keys of the files: the tenant's, the source store's, the platform's and the default
/// chain's.
const KEYS: [(&str, u8); 4] = [
    ("tenant", 21),
    ("source", 22),
    ("platform", 23),
    ("default", 24),
];

fn key(name: &str) -> Issuer {
    issuer(KEYS.iter().find(|(n, _)| *n == name).unwrap().1)
}

fn jwks(name: &str) -> Value {
    let keys: Vec<Value> = key(name)
        .trusted_public_keys()
        .into_iter()
        .map(|(kid, pem)| {
            let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = STANDARD.decode(b64).unwrap();
            json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
                   "kid": kid, "x": URL_SAFE_NO_PAD.encode(&der[der.len() - 32..])})
        })
        .collect();
    json!({ "keys": keys })
}

fn at(seconds: i64) -> OffsetDateTime {
    time::macros::datetime!(2026-12-01 09:00 UTC) + Duration::seconds(seconds)
}

fn id(n: u128) -> Uuid {
    Uuid::from_u128(0x4000_8000_0000_0000_0000 + n)
}

/// The `i`th ordinary record, with a fixed id and time.
fn plain(i: u64) -> DecisionRecord {
    let mut r = record(i as usize);
    r.id = id(u128::from(i));
    r.at = at(i as i64);
    r
}

/// The record a prune of `anchor`'s values appends.
fn prune_record(
    n: u64,
    through: u64,
    hash: &str,
    previous: Option<u64>,
    archive: Option<&str>,
) -> DecisionRecord {
    let mut r = import_record(
        &import_marker(1, "0"),
        &acme(),
        ImportRecord::Tenant,
        at(n as i64),
    );
    r.id = id(u128::from(n));
    r.tool = PRUNE_TOOL.into();
    r.arguments_digest = attenuo_core::digest::sha256_json(&Anchor::prune_arguments(
        through, hash, previous, archive,
    ));
    r
}

fn acme() -> TenantId {
    TenantId::parse("acme").unwrap()
}

fn import_marker(head: u64, hash: &str) -> TenantImportMarker {
    TenantImportMarker {
        state: "done".into(),
        source_head_seq: head,
        source_head_hash: hash.into(),
        source_digest: "cd".repeat(32),
        source_kids: vec![key("source").key_id().to_string()],
        source_jwks: jwks("source"),
        operator: "ops".into(),
        at: at(100),
        tenant_record_id: id(501),
        platform_record_id: id(502),
    }
}

/// A chain as it is built: each record stamped as its seq needs and linked to the one before.
struct Log {
    chain: ChainRef,
    entries: Vec<AuditEntry>,
}

impl Log {
    fn new(chain: ChainRef) -> Self {
        Self {
            chain,
            entries: Vec::new(),
        }
    }

    fn push(&mut self, mut record: DecisionRecord) -> &mut Self {
        let seq = self.entries.len() as u64 + 1;
        record.tenant = self.chain.tenant_at(seq).map(|t| t.as_str().to_owned());
        let next = AuditEntry::next_in(&self.chain, self.entries.last(), record);
        self.entries.push(next);
        self
    }

    fn hash(&self, seq: u64) -> &str {
        &self.entries[seq as usize - 1].entry_hash
    }

    /// A checkpoint at `seq` as `chain` signs it (its version there), by the key `by`.
    fn cp(&self, by: &str, chain: &ChainRef, seq: u64) -> Checkpoint {
        let signer = key(by).detached_signer();
        Checkpoint::sign_in(&signer, chain, seq, self.hash(seq), at(200)).unwrap()
    }

    fn export(&self, from: u64, to: u64, anchor: Option<Anchor>, cps: &[Checkpoint]) -> String {
        let header = ExportHeader::new_in(&self.chain, from, to, "2026-12-02T00:00:00Z".into())
            .with_anchor(anchor);
        let mut text = header_line(&header);
        for e in &self.entries[from as usize - 1..to as usize] {
            text.push_str(&entry_line(e));
        }
        for c in cps {
            text.push_str(&checkpoint_line(c));
        }
        text
    }
}

fn sha(text: &str) -> String {
    attenuo_core::digest::sha256_bytes(text.as_bytes())
}

/// Every golden file but `verdicts.json`, by name.
fn files() -> BTreeMap<&'static str, String> {
    let mut out = BTreeMap::new();
    let v1 = ChainRef::default_chain();
    let native = ChainRef::of(&acme());
    let beta = ChainRef::of(&TenantId::parse("beta").unwrap());

    // A tenant's own chain: six records, then the record of a prune through 3.
    let mut log = Log::new(native.clone());
    for i in 1..=6 {
        log.push(plain(i));
    }
    let own = |seq| log.cp("tenant", &native, seq);
    out.insert("tenant.jsonl", log.export(1, 6, None, &[own(3), own(6)]));
    for (name, chain) in [
        ("tenant-checkpoint-of-another.jsonl", &beta),
        ("tenant-checkpoint-version-1.jsonl", &v1),
    ] {
        let cps = [own(3), log.cp("tenant", chain, 6)];
        out.insert(name, log.export(1, 6, None, &cps));
    }
    let archive = log.export(1, 3, None, &[own(3)]);
    let digest = sha(&archive);
    out.insert("tenant-archive.jsonl", archive);
    let through = log.hash(3).to_owned();
    log.push(prune_record(7, 3, &through, None, Some(&digest)));
    for (name, chain) in [
        ("tenant-pruned.jsonl", &native),
        ("tenant-anchor-of-another.jsonl", &beta),
        ("tenant-anchor-version-1.jsonl", &v1),
    ] {
        let anchor = Anchor::sign_in(
            &key("tenant").detached_signer(),
            chain,
            3,
            &through,
            7,
            log.hash(7),
            None,
            Some(digest.clone()),
            at(200),
        )
        .unwrap();
        let cps = [6, 7].map(|s| log.cp("tenant", &native, s));
        out.insert(name, log.export(4, 7, Some(anchor), &cps));
    }

    // An imported chain: six records of the source, the import record at 7, one of its own.
    let form = |base, v2_from| {
        ChainRef::with_meta(&acme(), ChainMeta::imported(base, v2_from).unwrap()).unwrap()
    };
    let mut log = Log::new(form(0, 7));
    for i in 1..=6 {
        log.push(plain(i));
    }
    let marker = import_marker(6, log.hash(6));
    log.push(import_record(
        &marker,
        &acme(),
        ImportRecord::Tenant,
        at(101),
    ));
    log.push(plain(8));
    let source = |seq| log.cp("source", &v1, seq);
    let own = |seq| log.cp("tenant", &native, seq);
    let good = [source(2), source(4), source(6), own(7), own(8)];
    out.insert("imported.jsonl", log.export(1, 8, None, &good));
    out.insert("imported-head.jsonl", log.export(1, 6, None, &good[..3]));
    out.insert("imported-tail.jsonl", log.export(7, 8, None, &good[3..]));
    let mut with = |name, at: usize, cp| {
        let mut cps = good.clone();
        cps[at] = cp;
        out.insert(name, log.export(1, 8, None, &cps));
    };
    with("imported-version-2-in-section.jsonl", 1, own(4));
    with(
        "imported-version-1-after-section.jsonl",
        4,
        log.cp("tenant", &v1, 8),
    );
    let mut cps = good.clone();
    for (i, seq) in [(3, 7), (4, 8)] {
        cps[i] = log.cp("source", &native, seq);
    }
    out.insert(
        "imported-signed-by-source.jsonl",
        log.export(1, 8, None, &cps),
    );

    // The tenant's own prune, through 8: `imported.jsonl` is its archive.
    let through = log.hash(8).to_owned();
    let digest = sha(&out["imported.jsonl"]);
    log.push(prune_record(9, 8, &through, None, Some(&digest)));
    log.push(plain(10));
    let anchor = Anchor::sign_in(
        &key("tenant").detached_signer(),
        &native,
        8,
        &through,
        9,
        log.hash(9),
        None,
        Some(digest),
        at(200),
    )
    .unwrap();
    let cps = [9, 10].map(|s| log.cp("tenant", &native, s));
    out.insert(
        "imported-own-prune.jsonl",
        log.export(9, 10, Some(anchor), &cps),
    );

    // The same from a source pruned through 4: its prune record at 7 is the imported head.
    let mut log = Log::new(form(4, 8));
    for i in 1..=6 {
        log.push(plain(i));
    }
    let through = log.hash(4).to_owned();
    log.push(prune_record(7, 4, &through, None, None));
    let anchor = Anchor::sign(
        &key("source").detached_signer(),
        4,
        &through,
        7,
        log.hash(7),
        None,
        None,
        at(200),
    )
    .unwrap();
    let marker = import_marker(7, log.hash(7));
    log.push(import_record(
        &marker,
        &acme(),
        ImportRecord::Tenant,
        at(101),
    ));
    log.push(plain(9));
    let cps = [
        log.cp("source", &v1, 6),
        log.cp("source", &v1, 7),
        log.cp("tenant", &native, 8),
        log.cp("tenant", &native, 9),
    ];
    out.insert(
        "imported-pruned.jsonl",
        log.export(5, 9, Some(anchor), &cps),
    );

    // The platform chain and the default chain of a store with tenancy turned on.
    let platform = ChainRef::of(&TenantId::platform());
    let mut default = Log::new(v1.clone());
    default.push(plain(1)).push(plain(2));
    let mut mark = TenancyMarker::new("ops", at(100)).unwrap();
    (mark.platform_record_id, mark.default_record_id) = (id(601), id(602));
    mark.default_head = 2;
    let info = |step| TenancyInfo {
        step,
        platform_genesis: genesis_v2("platform"),
        platform_kid: key("platform").key_id().to_string(),
        default_head_seq: None,
        default_head_hash: None,
        platform_first_hash: None,
        marker: marker_digest(&mark.to_text()),
    };
    let mut log = Log::new(platform.clone());
    let first = TenancyInfo {
        default_head_seq: Some(2),
        default_head_hash: Some(default.hash(2).to_owned()),
        ..info(TenancyStep::PlatformStart)
    };
    log.push(enable_record(&mark, id(601), first, at(102)));
    log.push(import_record(
        &marker,
        &acme(),
        ImportRecord::Platform,
        at(103),
    ));
    let mut access = plain(3);
    access.access = Some(AccessInfo {
        tenant: "acme".into(),
        reason: "support case".into(),
        expires_at: at(900),
        tenant_record_id: id(701),
        platform_record_id: access.id,
    });
    log.push(access);
    let cps = [1, 3].map(|s| log.cp("platform", &platform, s));
    out.insert("platform.jsonl", log.export(1, 3, None, &cps));
    let second = TenancyInfo {
        platform_first_hash: Some(log.hash(1).to_owned()),
        ..info(TenancyStep::DefaultMark)
    };
    default.push(enable_record(&mark, id(602), second, at(104)));
    let cps = [default.cp("default", &v1, 3)];
    out.insert("default.jsonl", default.export(1, 3, None, &cps));

    for (name, file) in [
        ("tenant", "jwks-tenant.json"),
        ("source", "jwks-source.json"),
        ("platform", "jwks-platform.json"),
        ("default", "jwks-default.json"),
    ] {
        let text = pretty(&jwks(name));
        out.insert(file, text);
    }
    out
}

/// One case of `verdicts.json`: a golden file with edits, and how it is read.
struct Case {
    name: &'static str,
    file: &'static str,
    /// Each text replaced once, its first occurrence.
    replace: &'static [(&'static str, &'static str)],
    /// Lines left out, by number from 1.
    drop: &'static [usize],
    /// The chain it is read as: `None` for the default chain.
    chain: Option<&'static str>,
    keys: &'static [&'static str],
    /// The source store's keys and the seq the import ended at.
    source: Option<(&'static str, u64)>,
    allow_unsigned_tail: bool,
    allow_empty: bool,
}

const fn case(
    name: &'static str,
    file: &'static str,
    chain: Option<&'static str>,
    key: &'static [&'static str],
) -> Case {
    Case {
        name,
        file,
        replace: &[],
        drop: &[],
        chain,
        keys: key,
        source: None,
        allow_unsigned_tail: false,
        allow_empty: false,
    }
}

const TENANT: Case = case(
    "a tenant's chain",
    "tenant.jsonl",
    Some("acme"),
    &["tenant"],
);
const PLATFORM: Case = case(
    "the platform chain",
    "platform.jsonl",
    Some("platform"),
    &["platform"],
);
const DEFAULT: Case = case("the default chain", "default.jsonl", None, &["default"]);
const IMPORTED: Case = Case {
    source: Some(("source", 6)),
    ..case(
        "an imported chain",
        "imported.jsonl",
        Some("acme"),
        &["tenant"],
    )
};
const PRUNED: Case = Case {
    source: Some(("source", 7)),
    ..case(
        "an imported chain of a pruned source",
        "imported-pruned.jsonl",
        Some("acme"),
        &["tenant"],
    )
};
const V3: &str = "attenuo-audit-export-v3";
const V2: &str = "attenuo-audit-export-v2";
/// The `chain` member of `tenant.jsonl`'s header.
const MEMBER: &str =
    r#""chain":{"base_seq":0,"genesis_version":2,"tenant":"acme","v2_from_seq":1},"#;

/// Every line of `tenant.jsonl` but its header.
const ALL: &[usize] = &[2, 3, 4, 5, 6, 7, 8, 9];
/// Makes that header one of a file with no entry.
const TO_ZERO: &[(&str, &str)] = &[(r#""to":6"#, r#""to":0"#)];

#[rustfmt::skip]
const CASES: &[Case] = &[
    TENANT,
    PLATFORM,
    DEFAULT,
    IMPORTED,
    PRUNED,
    Case { name: "a tenant's archive", file: "tenant-archive.jsonl", ..TENANT },
    Case { name: "a tenant's pruned chain", file: "tenant-pruned.jsonl", ..TENANT },
    Case { name: "the imported section alone", file: "imported-head.jsonl", ..IMPORTED },
    Case { name: "the tenant's own rows alone", file: "imported-tail.jsonl", ..IMPORTED },
    Case { name: "an imported chain after the tenant's own prune", file: "imported-own-prune.jsonl", ..IMPORTED },
    Case { name: "rows above the import alone, not signed", file: "imported-tail.jsonl", replace: &[(r#""from":7"#, r#""from":8"#)], drop: &[2, 4, 5], allow_unsigned_tail: true, ..IMPORTED },
    Case { name: "a window of an imported chain with a base_seq it does not contradict", replace: &[(r#""base_seq":0"#, r#""base_seq":2"#), (r#""from":1"#, r#""from":3"#)], drop: &[2, 3, 10], ..IMPORTED },
    Case { name: "the tenant's own rows with a base_seq they do not contradict", file: "imported-tail.jsonl", replace: &[(r#""base_seq":0"#, r#""base_seq":5"#)], source: None, ..IMPORTED },
    Case { name: "a tenant's chain with no checkpoint", drop: &[8, 9], allow_unsigned_tail: true, ..TENANT },
    // No entry.
    Case { name: "no entry, as the header says", replace: TO_ZERO, drop: ALL, ..TENANT },
    Case { name: "no entry, as the header says, accepted", replace: TO_ZERO, drop: ALL, allow_empty: true, ..TENANT },
    Case { name: "no entry, and an unsigned tail is accepted", replace: TO_ZERO, drop: ALL, allow_unsigned_tail: true, ..TENANT },
    Case { name: "no entry past the head, accepted", replace: &[(r#""from":1"#, r#""from":7"#)], drop: ALL, allow_empty: true, ..TENANT },
    Case { name: "no entry, but the checkpoints", replace: TO_ZERO, drop: &[2, 3, 4, 5, 6, 7], ..TENANT },
    Case { name: "no entry, but a checkpoint of another tenant, accepted", file: "tenant-checkpoint-of-another.jsonl", replace: TO_ZERO, drop: &[2, 3, 4, 5, 6, 7], allow_empty: true, ..TENANT },
    Case { name: "no entry though the header names six, accepted", drop: ALL, allow_empty: true, ..TENANT },
    Case { name: "no entry in the default chain", replace: &[(r#""to":3"#, r#""to":0"#)], drop: &[2, 3, 4, 5], ..DEFAULT },
    Case { name: "no entry in an imported chain", replace: &[(r#""to":8"#, r#""to":0"#)], drop: &[2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14], ..IMPORTED },
    // The header.
    Case { name: "tenant renamed", replace: &[(r#""tenant":"acme""#, r#""tenant":"beta""#)], ..TENANT },
    Case { name: "tenant renamed and read as that tenant", chain: Some("beta"), replace: &[(r#""tenant":"acme""#, r#""tenant":"beta""#)], ..TENANT },
    Case { name: "read as another tenant", chain: Some("beta"), ..TENANT },
    Case { name: "a tenant's chain read as the platform's", chain: Some("platform"), ..TENANT },
    Case { name: "a tenant's chain read as the default chain", chain: None, ..TENANT },
    Case { name: "the platform chain read as the default chain", chain: None, ..PLATFORM },
    Case { name: "the platform chain read as a tenant's", chain: Some("acme"), ..PLATFORM },
    Case { name: "native genesis_version 1", replace: &[(r#""genesis_version":2"#, r#""genesis_version":1"#)], ..TENANT },
    Case { name: "native genesis_version 3", replace: &[(r#""genesis_version":2"#, r#""genesis_version":3"#)], ..TENANT },
    Case { name: "native genesis_version as text", replace: &[(r#""genesis_version":2"#, r#""genesis_version":"2""#)], ..TENANT },
    Case { name: "native base_seq 1", replace: &[(r#""base_seq":0"#, r#""base_seq":1"#)], ..TENANT },
    Case { name: "native v2_from_seq 2", replace: &[(r#""v2_from_seq":1"#, r#""v2_from_seq":2"#)], ..TENANT },
    Case { name: "native relabelled as imported", replace: &[(r#""genesis_version":2"#, r#""genesis_version":1"#), (r#""v2_from_seq":1"#, r#""v2_from_seq":4"#)], ..TENANT },
    Case { name: "base_seq missing", replace: &[(r#""base_seq":0,"#, "")], ..TENANT },
    Case { name: "v2_from_seq missing", replace: &[(r#","v2_from_seq":1"#, "")], ..TENANT },
    Case { name: "an unknown member of chain", replace: &[(r#""base_seq":0,"#, r#""base_seq":0,"extra":1,"#)], ..TENANT },
    Case { name: "chain is null", replace: &[(MEMBER, r#""chain":null,"#)], ..TENANT },
    Case { name: "chain is a list", replace: &[(MEMBER, r#""chain":[],"#)], ..TENANT },
    Case { name: "tenant is default", replace: &[(r#""tenant":"acme""#, r#""tenant":"default""#)], chain: None, ..TENANT },
    Case { name: "tenant is no tenant name", replace: &[(r#""tenant":"acme""#, r#""tenant":"Acme""#)], ..TENANT },
    Case { name: "tenant is a reserved name", replace: &[(r#""tenant":"acme""#, r#""tenant":"attenuo-x""#)], ..TENANT },
    Case { name: "an unknown format", replace: &[(V3, "attenuo-audit-export-v5")], ..TENANT },
    Case { name: "a v2 header with a chain", replace: &[(V3, V2)], ..TENANT },
    Case { name: "a v3 header without a chain", replace: &[(MEMBER, "")], ..TENANT },
    Case { name: "no header", drop: &[1], ..TENANT },
    Case { name: "a v2 header read as the tenant's", replace: &[(V3, V2), (MEMBER, "")], ..TENANT },
    Case { name: "a v2 header read as the default chain", replace: &[(V3, V2), (MEMBER, "")], chain: None, ..TENANT },
    Case { name: "a v3 header on the default chain", replace: &[(V2, V3)], ..DEFAULT },
    Case { name: "a v3 header and a chain on the default chain", replace: &[(V2, V3), (r#""exported_at""#, r#""chain":{"base_seq":0,"genesis_version":2,"tenant":"acme","v2_from_seq":1},"exported_at""#)], chain: Some("acme"), ..DEFAULT },
    Case { name: "the default chain read as a tenant's", chain: Some("acme"), ..DEFAULT },
    Case { name: "imported genesis_version 2", replace: &[(r#""genesis_version":1"#, r#""genesis_version":2"#)], ..IMPORTED },
    Case { name: "imported base_seq 2", replace: &[(r#""base_seq":0"#, r#""base_seq":2"#)], ..IMPORTED },
    Case { name: "imported base_seq at the first row of a pruned source", replace: &[(r#""base_seq":4"#, r#""base_seq":5"#)], ..PRUNED },
    Case { name: "imported base_seq below the anchor", replace: &[(r#""base_seq":4"#, r#""base_seq":3"#)], ..PRUNED },
    Case { name: "imported base_seq 0 with an anchor of the section", replace: &[(r#""base_seq":4"#, r#""base_seq":0"#)], ..PRUNED },
    Case { name: "a filtered export", replace: &[(r#""from":1"#, r#""filter":{"tool":"x"},"from":1"#)], ..TENANT },
    Case { name: "imported base_seq past the section", replace: &[(r#""base_seq":0"#, r#""base_seq":6"#)], ..IMPORTED },
    Case { name: "imported v2_from_seq too early", replace: &[(r#""v2_from_seq":7"#, r#""v2_from_seq":6"#)], source: Some(("source", 5)), ..IMPORTED },
    Case { name: "imported v2_from_seq too late", replace: &[(r#""v2_from_seq":7"#, r#""v2_from_seq":8"#)], source: Some(("source", 7)), ..IMPORTED },
    Case { name: "imported v2_from_seq past the file", replace: &[(r#""v2_from_seq":7"#, r#""v2_from_seq":9"#)], source: Some(("source", 8)), ..IMPORTED },
    Case { name: "imported v2_from_seq at the bound", replace: &[(r#""v2_from_seq":7"#, r#""v2_from_seq":281474976710657"#)], source: Some(("source", 281_474_976_710_656)), ..IMPORTED },
    Case { name: "imported v2_from_seq past the bound", replace: &[(r#""v2_from_seq":7"#, r#""v2_from_seq":281474976710658"#)], source: Some(("source", 281_474_976_710_657)), ..IMPORTED },
    Case { name: "the platform chain as imported", replace: &[(r#""genesis_version":2"#, r#""genesis_version":1"#), (r#""v2_from_seq":1"#, r#""v2_from_seq":3"#)], ..PLATFORM },
    // Checkpoints and anchors.
    Case { name: "a checkpoint of another tenant", file: "tenant-checkpoint-of-another.jsonl", ..TENANT },
    Case { name: "a checkpoint of another tenant past the last entry", file: "tenant-checkpoint-of-another.jsonl", replace: &[(r#""to":6"#, r#""to":5"#)], drop: &[7], ..TENANT },
    Case { name: "a version 1 checkpoint in a tenant's chain", file: "tenant-checkpoint-version-1.jsonl", ..TENANT },
    Case { name: "a checkpoint relabelled as this tenant's", file: "tenant-checkpoint-of-another.jsonl", replace: &[(r#""tenant":"beta""#, r#""tenant":"acme""#)], ..TENANT },
    Case { name: "a version 2 checkpoint in the imported section", file: "imported-version-2-in-section.jsonl", ..IMPORTED },
    Case { name: "a version 1 checkpoint after the imported section", file: "imported-version-1-after-section.jsonl", ..IMPORTED },
    Case { name: "the tenant's own rows signed by the source", file: "imported-signed-by-source.jsonl", ..IMPORTED },
    Case { name: "an anchor of another tenant", file: "tenant-anchor-of-another.jsonl", ..TENANT },
    Case { name: "a version 1 anchor in a tenant's chain", file: "tenant-anchor-version-1.jsonl", ..TENANT },
    Case { name: "a tenant's checkpoint in the default chain", replace: &[(r#""signature":"#, r#""tenant":"acme","signature":"#)], ..DEFAULT },
    // Keys.
    Case { name: "an imported chain without the source's keys", source: None, ..IMPORTED },
    Case { name: "the source's key as an ordinary key", source: None, keys: &["tenant", "source"], ..IMPORTED },
    Case { name: "the source's key as an ordinary key, with an anchor", source: None, keys: &["tenant", "source"], ..PRUNED },
    // Records.
    Case { name: "an imported record altered", replace: &[(r#""session_id":"sess-1""#, r#""session_id":"sess-9""#)], ..IMPORTED },
    Case { name: "an imported record that names the tenant", replace: &[(r#""tool":"create_issue"}"#, r#""tool":"create_issue","tenant":"acme"}"#)], ..IMPORTED },
    Case { name: "a tenant's record without its tenant", replace: &[(r#","tenant":"acme","tool""#, r#","tool""#)], ..TENANT },
    Case { name: "a tenant's record of another tenant", replace: &[(r#","tenant":"acme","tool""#, r#","tenant":"beta","tool""#)], ..TENANT },
    Case { name: "the import record missing", drop: &[8], ..IMPORTED },
    Case { name: "the import record altered", replace: &[(r#""tool":"tenant.import""#, r#""tool":"tenant.other""#)], ..IMPORTED },
    Case { name: "the import record's subject altered", replace: &[("urn:attenuo:cli:ops", "urn:attenuo:cli:eve")], ..IMPORTED },
    Case { name: "no checkpoint of the tenant's own", drop: &[13, 14], allow_unsigned_tail: true, ..IMPORTED },
    Case { name: "the enable record altered", replace: &[(r#""step":"platform_start""#, r#""step":"default_mark""#)], ..PLATFORM },
];

fn edited(c: &Case, files: &BTreeMap<&str, String>) -> String {
    let mut text = files[c.file].clone();
    for (from, to) in c.replace {
        assert!(text.contains(from), "{}: {from} is not in the file", c.name);
        text = text.replacen(from, to, 1);
    }
    text.lines()
        .enumerate()
        .filter(|(i, _)| !c.drop.contains(&(i + 1)))
        .map(|(_, l)| format!("{l}\n"))
        .collect()
}

/// The keys a case is read with, the source store's marked as such.
fn trust(c: &Case) -> CheckpointKeys {
    let keys_of = |names: &[&str]| {
        let all: Vec<Value> = names
            .iter()
            .flat_map(|n| jwks(n)["keys"].as_array().unwrap().clone())
            .collect();
        CheckpointKeys::from_jwks(&json!({ "keys": all })).unwrap()
    };
    let own = keys_of(c.keys);
    match c.source {
        None => own,
        Some((name, through)) => CheckpointTrust::of_keys(&own)
            .with_source_keys(&keys_of(&[name]))
            .uncapped_keys()
            .with_imported_through(through),
    }
}

/// What this crate answers for a case: its report, or the error's text.
fn verdict(c: &Case, files: &BTreeMap<&str, String>) -> Result<Value, String> {
    let expected = c.chain.map(|n| match n {
        "platform" => TenantId::platform(),
        n => TenantId::parse(n).unwrap(),
    });
    let keys = trust(c);
    let run = || {
        let export = parse_export(&edited(c, files))?;
        let chain = chain_of_export(&export, expected.as_ref())?;
        let options = VerifyOptions {
            allow_unsigned_tail: c.allow_unsigned_tail,
            allow_empty: c.allow_empty,
        };
        verify_export_in(&chain, &export, &keys, options)
    };
    run()
        .map(|r| {
            let mut v = serde_json::to_value(r).unwrap();
            // The other suites do not report it.
            v.as_object_mut().unwrap().remove("widest_checkpoint_gap");
            v
        })
        .map_err(|e| e.to_string())
}

fn verdicts(files: &BTreeMap<&str, String>) -> String {
    let cases: Vec<Value> = CASES
        .iter()
        .map(|c| {
            let (report, error) = match verdict(c, files) {
                Ok(r) => (r, Value::Null),
                Err(e) => (Value::Null, json!(e)),
            };
            json!({
                "name": c.name,
                "file": c.file,
                "replace": c.replace,
                "drop_lines": c.drop,
                "chain": c.chain,
                "keys": c.keys,
                "source": c.source.map(|(k, _)| k),
                "imported_through": c.source.map(|(_, s)| s),
                "allow_unsigned_tail": c.allow_unsigned_tail,
                "allow_empty": c.allow_empty,
                "report": report,
                "error": error,
            })
        })
        .collect();
    pretty(&json!({ "cases": cases }))
}

/// The text of a JSON value with the members of every object in the order of their names.
/// `serde_json` keeps that order by itself in a build of this crate alone, and the order of
/// insertion in a build of the workspace, where another crate turns `preserve_order` on. The
/// committed files must be the same bytes in both.
fn pretty(value: &Value) -> String {
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Object(members) => {
                let mut names: Vec<&String> = members.keys().collect();
                names.sort();
                Value::Object(
                    names
                        .into_iter()
                        .map(|n| (n.clone(), sorted(&members[n])))
                        .collect(),
                )
            }
            Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string_pretty(&sorted(value)).unwrap() + "\n"
}

/// Writes `testdata/tenant-chains/`. Run it with `cargo test -p attenuo-audit --test
/// tenant_exports write_tenant_chain_files -- --ignored` after a change of the formats or of
/// the cases, then commit the files.
#[test]
#[ignore = "writes the golden files; run by hand"]
fn write_tenant_chain_files() {
    let dir = golden_dir();
    std::fs::create_dir_all(&dir).unwrap();
    let files = files();
    for (name, text) in &files {
        std::fs::write(dir.join(name), text).unwrap();
    }
    std::fs::write(dir.join("verdicts.json"), verdicts(&files)).unwrap();
}

/// The committed files and verdicts are the ones this crate makes now, byte for byte.
#[test]
fn the_tenant_chain_files_are_current() {
    let read = |n: &str| std::fs::read_to_string(golden_dir().join(n)).unwrap();
    let files = files();
    for (name, text) in &files {
        assert_eq!(read(name), *text, "{name}");
    }
    assert_eq!(read("verdicts.json"), verdicts(&files));
}

/// The cases that verify are these and no other: every edited or forged file fails or is
/// refused. A tenant's export under a v2 header, which names no chain, is read as the chain
/// the reader names, in the form a store starts it: its records and signatures name the
/// tenant all the same.
///
/// Two windows of an imported chain verify with another `base_seq` than the chain's: they hold
/// no row and no anchor that speaks against it, so it is only what the header states.
#[test]
fn only_the_honest_files_verify() {
    let files = files();
    let ok: Vec<&str> = CASES
        .iter()
        .filter(|c| verdict(c, &files).is_ok_and(|r| r["ok"] == true))
        .map(|c| c.name)
        .collect();
    assert_eq!(
        ok,
        [
            "a tenant's chain",
            "the platform chain",
            "the default chain",
            "an imported chain",
            "an imported chain of a pruned source",
            "a tenant's archive",
            "a tenant's pruned chain",
            "the imported section alone",
            "the tenant's own rows alone",
            "an imported chain after the tenant's own prune",
            "rows above the import alone, not signed",
            "a window of an imported chain with a base_seq it does not contradict",
            "the tenant's own rows with a base_seq they do not contradict",
            "a tenant's chain with no checkpoint",
            "no entry, as the header says, accepted",
            "no entry past the head, accepted",
            "a v2 header read as the tenant's",
        ]
    );
}

/// The reader that streams a file answers as the one that holds it, for the rules on `base_seq`
/// too.
#[test]
fn a_file_that_speaks_against_its_base_seq_is_refused_by_both_readers() {
    let files = files();
    let dir = tempfile::tempdir().unwrap();
    for (name, why) in [
        ("imported base_seq 2", "holds an entry at seq 1"),
        (
            "imported base_seq at the first row of a pruned source",
            "holds an entry at seq 5",
        ),
        (
            "imported base_seq below the anchor",
            "anchor is through seq 4",
        ),
        (
            "imported base_seq 0 with an anchor of the section",
            "anchor is through seq 4",
        ),
    ] {
        let c = CASES.iter().find(|c| c.name == name).unwrap();
        let error = verdict(c, &files).unwrap_err();
        assert!(error.contains(why), "{name}: {error}");
        let text = edited(c, &files);
        let path = dir.path().join("export.jsonl");
        std::fs::write(&path, &text).unwrap();
        let chain = chain_of_export(&parse_export(&text).unwrap(), Some(&acme())).unwrap();
        let streamed =
            verify_export_file_in(&chain, &path, &trust(c), VerifyOptions::default()).unwrap_err();
        assert_eq!(streamed.to_string(), error, "{name}");
    }
}

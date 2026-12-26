//! The golden exports of sealed logs (`testdata/sealed-logs/`), shared with the Python and
//! TypeScript verifiers (ADR-0040 section 2). They are checked here without any key: a log
//! sealed after a clear start, a tenant's sealed chain, an archive and the log pruned after it,
//! and edits of them. `verdicts.json` holds what this crate answers for each file and edit, and
//! `clear-after-sealed.json` the clear records that may follow a sealed entry and those that may
//! not, and which of them no other clear record may follow; the other suites must answer the same.
//! `made-up-logs.json` puts those records into logs in an order drawn from a fixed seed, and holds
//! what this crate answers for each.
//!
//! `sealed_logs/imported.rs` has the same for chains of the imported form: the files `imported-*`,
//! with `imported-verdicts.json`.
//!
//! Every byte is fixed (keys and nonces from fixed seeds, fixed ids and times), so a test here
//! makes the files again and compares them with the committed ones. The exception is
//! `just-enabled.jsonl`, the export of a store right after `attenuo store enable-encryption`: the
//! tests of that command (`crates/attenuo-cli/src/enable_encryption_cmd/tests.rs`) write it.

mod common;
/// The files of chains of the imported form.
#[path = "sealed_logs/imported.rs"]
mod imported;

use std::collections::BTreeMap;
use std::path::PathBuf;

use attenuo_audit::seal::{
    IndexKey, KeyMaterial, OpenOnlyDek, RecordEnvelope, SealingDek, ENTRY_HASH_SEALED_VERSION,
    KEY_LEN,
};
use attenuo_audit::sealed_log::{
    clear_after_sealed, header_only_denial, header_only_revocation, header_record, key_record,
    DEK_CREATED_TOOL, INDEX_KEY_CREATED_TOOL, KEY_RESTORED_TOOL, KEY_UNREACHABLE_TOOL,
    KEY_WITHDRAWN_TOOL, REWRAP_TOOL,
};
use attenuo_audit::{
    chain_of_export, checkpoint_line, enable_encryption_record, entry_line, header_line,
    link_exports, parse_export, verify_entries, verify_export, verify_export_file,
    verify_export_file_in, verify_export_in, verify_export_with, Anchor, AuditEntry, ChainRef,
    Checkpoint, CheckpointKeys, Export, ExportHeader, LinkProblem, OpenedEnd, OpenedHeader,
    RecordFilter, Unopened, VerifyOptions, ENTRY_HASH_VERSION, GENESIS_HASH, OPENED_FORMAT,
    PRUNE_TOOL,
};
use attenuo_core::{jcs, Decision, DecisionRecord, EncryptionInfo, LeaseId, RecordKind, TenantId};
use attenuo_token::{Issuer, IssuerConfig};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use common::record;
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/sealed-logs")
}

/// The key that signs the checkpoints of the files, from a fixed seed. It signs nothing outside
/// them.
fn issuer() -> Issuer {
    issuer_of(31)
}

/// The key of the seed `seed`.
fn issuer_of(seed: u8) -> Issuer {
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

fn jwks() -> Value {
    jwks_of(&issuer())
}

fn jwks_of(issuer: &Issuer) -> Value {
    let keys: Vec<Value> = issuer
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

fn keys() -> CheckpointKeys {
    CheckpointKeys::from_jwks(&jwks()).unwrap()
}

fn at(seconds: u64) -> OffsetDateTime {
    time::macros::datetime!(2026-12-10 09:00 UTC) + Duration::seconds(seconds as i64)
}

fn id(n: u64) -> Uuid {
    Uuid::from_u128(0x4000_8000_0000_0000_0000 + u128::from(n))
}

/// The `i`th ordinary record, with a fixed id and time.
fn plain(i: u64) -> DecisionRecord {
    let mut r = record(i as usize);
    r.id = id(i);
    r.at = at(i);
    r
}

fn sha256(text: &str) -> [u8; 32] {
    hex::decode(attenuo_core::digest::sha256_bytes(text.as_bytes()))
        .unwrap()
        .try_into()
        .unwrap()
}

/// Key bytes from a seed: SHA-256 of its text.
fn material(seed: &str) -> KeyMaterial {
    let bytes: [u8; KEY_LEN] = sha256(seed);
    KeyMaterial::from_bytes(Zeroizing::new(bytes))
}

fn acme() -> TenantId {
    TenantId::parse("acme").unwrap()
}

const NODE: &str = "node-a/00000000000000000000000000000001";

/// The keys of one tenant of the files: an index key `<tenant>-i1` and data keys `<tenant>-d<n>`,
/// their nonces from the seeds `<dek> nonce <i>`.
struct Keys {
    tenant: &'static str,
    index: IndexKey,
}

impl Keys {
    fn new(tenant: &'static str) -> Self {
        let ix = format!("{tenant}-i1");
        let index = IndexKey::fixed_for_tests(tenant, &ix, material(&ix)).unwrap();
        Self { tenant, index }
    }

    fn dek(&self, n: u64) -> SealingDek {
        let id = format!("{}-d{n}", self.tenant);
        let nonces = (0..8)
            .map(|i| sha256(&format!("{id} nonce {i}"))[..12].try_into().unwrap())
            .collect();
        SealingDek::with_fixed_nonces(self.tenant, &id, material(&id), nonces).unwrap()
    }
}

fn info(key_id: &str, commitment: String, made_at: OffsetDateTime) -> EncryptionInfo {
    EncryptionInfo {
        key_id: key_id.to_owned(),
        commitment,
        kek_backend: "file".into(),
        kek_ref: "keys/kek".into(),
        kek_version: 1,
        node: NODE.into(),
        epoch: 1,
        made_at,
    }
}

/// The record of `dek` taken into use, as entry `n`.
fn dek_record(dek: &SealingDek, n: u64) -> DecisionRecord {
    let info = info(dek.id(), dek.commitment().to_string(), at(n));
    key_record(
        DEK_CREATED_TOOL,
        info,
        "urn:attenuo:admin:key-ring",
        id(n),
        at(n),
    )
}

fn index_record(index: &IndexKey, n: u64) -> DecisionRecord {
    let info = info(index.id(), index.commitment().to_string(), at(n));
    key_record(
        INDEX_KEY_CREATED_TOOL,
        info,
        "urn:attenuo:admin:key-ring",
        id(n),
        at(n),
    )
}

/// A chain as it is built: each record stamped for it and linked to the one before.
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

    fn stamp(&self, record: DecisionRecord) -> DecisionRecord {
        DecisionRecord {
            tenant: self.chain.tenant().map(|t| t.as_str().to_owned()),
            ..record
        }
    }

    fn clear(&mut self, record: DecisionRecord) -> &mut Self {
        let record = self.stamp(record);
        let next = AuditEntry::next_in(&self.chain, self.entries.last(), record);
        self.entries.push(next);
        self
    }

    fn seal(&mut self, dek: &SealingDek, index: &IndexKey, record: DecisionRecord) -> &mut Self {
        let envelope = dek.seal_record(index, &self.stamp(record)).unwrap();
        let next = AuditEntry::next_sealed_in(&self.chain, self.entries.last(), envelope).unwrap();
        self.entries.push(next);
        self
    }

    fn hash(&self, seq: u64) -> &str {
        &self.entries[seq as usize - 1].entry_hash
    }

    fn cp(&self, seq: u64) -> Checkpoint {
        let signer = issuer().detached_signer();
        Checkpoint::sign_in(&signer, &self.chain, seq, self.hash(seq), at(200)).unwrap()
    }

    fn export(&self, from: u64, to: u64, anchor: Option<Anchor>, cps: &[u64]) -> String {
        let entries = &self.entries[from as usize - 1..to as usize];
        let header = ExportHeader::new_in(&self.chain, from, to, "2026-12-11T00:00:00Z".into())
            .with_sealed(entries.iter().any(AuditEntry::is_sealed))
            .with_anchor(anchor);
        let mut text = header_line(&header);
        for e in entries {
            text.push_str(&entry_line(e));
        }
        for seq in cps {
            text.push_str(&checkpoint_line(&self.cp(*seq)));
        }
        text
    }
}

fn sha(text: &str) -> String {
    attenuo_core::digest::sha256_bytes(text.as_bytes())
}

fn denial(n: u64) -> DecisionRecord {
    let leases = vec![LeaseId("lease-1".into()), LeaseId("lease-2".into())];
    header_only_denial(
        RecordKind::Decision,
        Some("lease-1".into()),
        leases,
        id(n),
        at(n),
    )
}

fn revocation(n: u64) -> DecisionRecord {
    let leases = vec![LeaseId("lease-1".into())];
    header_only_revocation("urn:attenuo:admin:alice", leases, id(n), at(n))
}

/// The record that encryption was turned on, as entry `n`.
fn enabled(n: u64) -> DecisionRecord {
    enable_encryption_record("ops", "file", "keys/kek", id(n), at(n)).unwrap()
}

/// The record `tool` about an outage, as entry `n`: it names the key of `dek_record(dek, made)`.
fn outage(tool: &str, dek: &SealingDek, made: u64, n: u64) -> DecisionRecord {
    let info = dek_record(dek, made).encryption.unwrap();
    key_record(tool, info, "urn:attenuo:admin:key-ring", id(n), at(n))
}

/// The record that the keys were wrapped again under version `version` of the KEK, as entry `n`. It
/// names the key of `dek_record(dek, made)`.
fn rewrapped(dek: &SealingDek, made: u64, version: u32, n: u64) -> DecisionRecord {
    let mut info = dek_record(dek, made).encryption.unwrap();
    info.kek_version = version;
    key_record(REWRAP_TOOL, info, "urn:attenuo:admin:ops", id(n), at(n))
}

/// The record of the prune of `log` through `through`, as entry `n`; its archive has the
/// checkpoints `cps`.
fn prune_record(log: &Log, n: u64, through: u64, cps: &[u64]) -> DecisionRecord {
    let digest = sha(&log.export(1, through, None, cps));
    let mut prune = revocation(n);
    prune.kind = RecordKind::Admin;
    prune.tool = PRUNE_TOOL.into();
    prune.leases.clear();
    prune.arguments_digest = attenuo_core::digest::sha256_json(&Anchor::prune_arguments(
        through,
        log.hash(through),
        None,
        Some(&digest),
    ));
    prune
}

/// The default chain of the files: two clear records, the keys, then sealed records under two
/// data keys, with the clear records that may stand between them. Its seq 11 is a sealed prune
/// record through 5.
fn default_log() -> Log {
    let keys = Keys::new("default");
    let (d1, d2) = (keys.dek(1), keys.dek(2));
    let mut log = Log::new(ChainRef::default_chain());
    log.clear(plain(1))
        .clear(plain(2))
        .clear(index_record(&keys.index, 3))
        .clear(dek_record(&d1, 4))
        .seal(&d1, &keys.index, plain(5))
        .seal(&d1, &keys.index, plain(6))
        .clear(denial(7))
        .clear(revocation(8))
        .clear(dek_record(&d2, 9))
        .seal(&d2, &keys.index, plain(10));
    let prune = prune_record(&log, 11, 5, &[2, 5]);
    log.seal(&d2, &keys.index, prune);
    log
}

fn tenant_log() -> Log {
    let keys = Keys::new("acme");
    let d1 = keys.dek(1);
    let mut log = Log::new(ChainRef::of(&acme()));
    log.clear(index_record(&keys.index, 1))
        .clear(dek_record(&d1, 2))
        .seal(&d1, &keys.index, plain(3))
        .seal(&d1, &keys.index, plain(4))
        .clear(denial(5));
    log
}

/// The anchor of the prune of `log` through `through`, its record at `prune_seq`; the archive has
/// the checkpoints `cps`.
fn anchor_through(log: &Log, through: u64, prune_seq: u64, cps: &[u64]) -> Anchor {
    Anchor::sign(
        &issuer().detached_signer(),
        through,
        log.hash(through),
        prune_seq,
        log.hash(prune_seq),
        None,
        Some(sha(&log.export(1, through, None, cps))),
        at(200),
    )
    .unwrap()
}

/// The anchor of the default chain's prune through 5, its record at `prune_seq`.
fn anchor(log: &Log, prune_seq: u64) -> Anchor {
    anchor_through(log, 5, prune_seq, &[2, 5])
}

/// A log whose encryption was turned on at seq 2, with each record about an outage and the
/// header-only ones between them.
fn enabled_log() -> Log {
    let keys = Keys::new("default");
    let d1 = keys.dek(1);
    let state = |tool, n| outage(tool, &d1, 4, n);
    let mut log = Log::new(ChainRef::default_chain());
    log.clear(plain(1))
        .clear(enabled(2))
        .clear(index_record(&keys.index, 3))
        .clear(dek_record(&d1, 4))
        .seal(&d1, &keys.index, plain(5))
        .clear(state(KEY_UNREACHABLE_TOOL, 6))
        .clear(denial(7))
        .clear(state(KEY_WITHDRAWN_TOOL, 8))
        .clear(revocation(9))
        .clear(state(KEY_RESTORED_TOOL, 10))
        .seal(&d1, &keys.index, plain(11));
    log
}

/// A log of clear records with fixed places, its first `plain(1)`.
fn clear_log(records: impl IntoIterator<Item = DecisionRecord>) -> Log {
    let mut log = Log::new(ChainRef::default_chain());
    log.clear(plain(1));
    for r in records {
        log.clear(r);
    }
    log
}

/// The files in which encryption was turned on, or a key taken into use, before any entry is
/// sealed.
fn enabled_files(out: &mut BTreeMap<&'static str, String>) {
    let keys = Keys::new("default");
    let d1 = keys.dek(1);
    let log = enabled_log();
    out.insert("enabled.jsonl", log.export(1, 11, None, &[2, 4, 11]));
    let mut put = |name, log: &Log, cps: &[u64]| {
        out.insert(name, log.export(1, log.entries.len() as u64, None, cps));
    };
    put(
        "clear-after-enable.jsonl",
        &clear_log([enabled(2), plain(3)]),
        &[2, 3],
    );
    put(
        "clear-after-data-key-record.jsonl",
        &clear_log([dek_record(&d1, 2), denial(3), plain(4)]),
        &[2, 4],
    );
    put(
        "clear-after-index-key-record.jsonl",
        &clear_log([index_record(&keys.index, 2), plain(3)]),
        &[2, 3],
    );
    // The records about an outage alone say nothing of the clear records after them.
    let outages = [KEY_UNREACHABLE_TOOL, KEY_WITHDRAWN_TOOL, KEY_RESTORED_TOOL];
    let outages = outages.into_iter().zip(2..);
    let outages = outages.map(|(tool, n)| outage(tool, &d1, 1, n));
    put(
        "clear-after-outage-records.jsonl",
        &clear_log(outages.chain([plain(5)])),
        &[4, 5],
    );
    // Nor does the record that the keys were wrapped again, which is good in a sealed log.
    put(
        "clear-after-rewrap-record.jsonl",
        &clear_log([rewrapped(&d1, 1, 2, 2), plain(3)]),
        &[2, 3],
    );
    let mut log = clear_log([enabled(2), index_record(&keys.index, 3), dek_record(&d1, 4)]);
    log.seal(&d1, &keys.index, plain(5))
        .clear(rewrapped(&d1, 4, 2, 6))
        .seal(&d1, &keys.index, plain(7))
        .clear(rewrapped(&d1, 4, 5, 8));
    put("rewrapped.jsonl", &log, &[4, 8]);
    log.clear(plain(9));
    put("rewrapped-then-clear.jsonl", &log, &[4, 9]);
    put(
        "enabled-twice.jsonl",
        &clear_log([enabled(2), enabled(3)]),
        &[2, 3],
    );
    let mut changed = enabled(2);
    changed.session_id = Some("s".into());
    put(
        "enable-record-changed.jsonl",
        &clear_log([changed, plain(3)]),
        &[2, 3],
    );
    let mut tenant = Log::new(ChainRef::of(&acme()));
    tenant
        .clear(index_record(&Keys::new("acme").index, 1))
        .clear(plain(2));
    put("tenant-clear-after-key-record.jsonl", &tenant, &[2]);
    // A prune through the record that encryption was turned on: the archive, and what is left,
    // whole and with a clear record in it, before a key's record and after one.
    let index = |n| index_record(&keys.index, n);
    let cps = &[1, 2];
    let mut pruned = |name, records: [DecisionRecord; 3]| {
        let [a, b, c] = records;
        let mut log = clear_log([enabled(2), a, b, c]);
        let prune = prune_record(&log, 6, 2, cps);
        log.seal(&d1, &keys.index, prune);
        let anchor = anchor_through(&log, 2, 6, cps);
        out.insert(name, log.export(3, 6, Some(anchor), &[6]));
        log.export(1, 2, None, cps)
    };
    let archive = pruned(
        "enabled-pruned.jsonl",
        [index(3), dek_record(&d1, 4), denial(5)],
    );
    for (name, records) in [
        (
            "enabled-pruned-then-clear.jsonl",
            [plain(3), index(4), dek_record(&d1, 5)],
        ),
        (
            "enabled-pruned-then-clear-after-a-key.jsonl",
            [index(3), plain(4), dek_record(&d1, 5)],
        ),
    ] {
        assert_eq!(pruned(name, records), archive);
    }
    out.insert("enabled-archive.jsonl", archive);
}

/// [`default_log`] with one entry more, its seq 12: a copy of the sealed record at seq 5, as
/// someone who can write rows would append it after a prune through 5.
fn copied_log() -> Log {
    let mut log = default_log();
    let envelope = log.entries[4].envelope().unwrap().clone();
    let next = AuditEntry::next_sealed_in(&log.chain, log.entries.last(), envelope).unwrap();
    log.entries.push(next);
    log
}

/// An opened copy of `log`, the default chain's: one of its sealed entries was not opened.
fn opened_copy(log: &Log) -> String {
    let keys = Keys::new("default");
    let (last, chain) = (log.entries.len() as u64, ChainRef::default_chain());
    let header = OpenedHeader::new(&chain, 1, last, EXPORTED.into(), RecordFilter::default());
    let mut out = header.line();
    let mut end = OpenedEnd::default();
    let last_sealed = log.entries.iter().rfind(|e| e.is_sealed()).unwrap().seq;
    for e in &log.entries {
        let opened = match e.envelope() {
            None => Ok(e.record.clone()),
            Some(_) if e.seq == last_sealed => Err(Unopened::KeyWithdrawn),
            Some(v) => {
                let dek = [1, 2].map(|n| keys.dek(n));
                let dek = dek.iter().find(|d| d.id() == v.header().dek).unwrap();
                Ok(dek.open_record(&keys.index, v).unwrap())
            }
        };
        out += &end.entry_line(e, opened.as_ref().map_err(|why| *why));
    }
    out + &end.line()
}

/// A log whose first, clear record has the id of its sealed one in capitals, with every hash and
/// the checkpoint made over that text: no store reads such a row, so no signer signs it, but a
/// holder of the signing key can make the file.
fn capitals_log() -> String {
    let id = Uuid::parse_str("abcdef00-0000-4000-8000-000000000001").unwrap();
    let keys = Keys::new("default");
    let d1 = keys.dek(1);
    let mut log = Log::new(ChainRef::default_chain());
    log.clear(DecisionRecord { id, ..plain(1) })
        .clear(index_record(&keys.index, 2))
        .clear(dek_record(&d1, 3))
        .seal(&d1, &keys.index, DecisionRecord { id, ..plain(4) });
    let mut text = log.export(1, 4, None, &[]);
    text = text.replacen(&id.to_string(), &id.to_string().to_uppercase(), 1);
    let mut prev = log.entries[0].prev_hash.clone();
    let mut out = String::new();
    for line in text.lines() {
        let mut v: Value = serde_json::from_str(line).unwrap();
        if v["type"] == "entry" {
            let seq = v["seq"].as_u64().unwrap();
            let version = if v["record"].get("sealed").is_some() {
                ENTRY_HASH_SEALED_VERSION
            } else {
                ENTRY_HASH_VERSION
            };
            let hash = spec_hash(version, seq, &prev, &v["record"]);
            v["prev_hash"] = json!(prev);
            v["entry_hash"] = json!(hash);
            prev = hash;
        }
        out.push_str(&jcs::to_string(&v).unwrap());
        out.push('\n');
    }
    let signer = issuer().detached_signer();
    let cp = Checkpoint::sign_in(&signer, &log.chain, 4, &prev, at(200)).unwrap();
    out + &checkpoint_line(&cp)
}

/// The export of a store that was just encrypted, as the tests of the command wrote it: three
/// clear records from before, `encryption.enable` at seq 4, and the records of the two keys.
const JUST_ENABLED: &str = "just-enabled.jsonl";

/// That log with a clear record where the first key's record was.
fn clear_after_just_enabled(just_enabled: &str) -> String {
    let mut log = Log::new(ChainRef::default_chain());
    log.entries = parse_export(just_enabled).unwrap().entries;
    log.entries.truncate(4);
    log.clear(plain(5));
    log.export(1, 5, None, &[5])
}

/// Every golden file but those of verdicts, by name.
fn files() -> BTreeMap<&'static str, String> {
    let mut out = BTreeMap::new();
    let log = default_log();
    out.insert("sealed.jsonl", log.export(1, 11, None, &[2, 6, 11]));
    out.insert("opened.jsonl", opened_copy(&log));
    out.insert("sealed-archive.jsonl", log.export(1, 5, None, &[2, 5]));
    out.insert(
        "sealed-pruned.jsonl",
        log.export(6, 11, Some(anchor(&log, 11)), &[6, 11]),
    );
    // An anchor that names a sealed denial as its prune record.
    let mut other = default_log();
    other.entries.truncate(10);
    out.insert(
        "sealed-pruned-by-a-decision.jsonl",
        other.export(6, 10, Some(anchor(&other, 10)), &[6, 10]),
    );
    // A clear record after the sealed ones, hashed and signed as if it belonged there.
    let mut clear = default_log();
    clear.clear(plain(12));
    out.insert(
        "clear-after-sealed.jsonl",
        clear.export(1, 12, None, &[6, 12]),
    );
    // A sealed record twice: in one file, and in the log after the prune whose archive is
    // `sealed-archive.jsonl`.
    let copied = copied_log();
    out.insert(
        "sealed-twice.jsonl",
        copied.export(1, 12, None, &[5, 11, 12]),
    );
    out.insert(
        "sealed-pruned-with-a-copy.jsonl",
        copied.export(6, 12, Some(anchor(&copied, 11)), &[11, 12]),
    );
    // The id of the sealed record at seq 5 on a clear entry, and the one of the clear record at
    // seq 1 on a sealed entry.
    let mut clear_twin = default_log();
    clear_twin.clear(DecisionRecord {
        id: id(5),
        ..denial(12)
    });
    out.insert(
        "sealed-id-on-a-clear-entry.jsonl",
        clear_twin.export(1, 12, None, &[5, 11, 12]),
    );
    let keys = Keys::new("default");
    let mut sealed_twin = default_log();
    sealed_twin.seal(&keys.dek(3), &keys.index, plain(1));
    out.insert(
        "clear-id-on-a-sealed-entry.jsonl",
        sealed_twin.export(1, 12, None, &[5, 11, 12]),
    );
    // Two clear entries with one id, which nothing looks at.
    let mut clear_twice = default_log();
    clear_twice.clear(denial(7));
    out.insert(
        "clear-id-twice.jsonl",
        clear_twice.export(1, 12, None, &[5, 11, 12]),
    );
    out.insert("clear-id-in-capitals.jsonl", capitals_log());
    let tenant = tenant_log();
    out.insert("tenant-sealed.jsonl", tenant.export(1, 5, None, &[5]));
    // The tenant's envelopes in the default chain: hashed for it, but they name the tenant.
    let mut foreign = Log::new(ChainRef::default_chain());
    let envelope = tenant.entries[2].envelope().unwrap().clone();
    let next = AuditEntry::next_sealed_in(&foreign.chain, None, envelope).unwrap();
    foreign.entries.push(next);
    out.insert("sealed-of-a-tenant.jsonl", foreign.export(1, 1, None, &[1]));
    enabled_files(&mut out);
    let just_enabled = std::fs::read_to_string(golden_dir().join(JUST_ENABLED)).unwrap();
    let clear = clear_after_just_enabled(&just_enabled);
    out.insert("clear-after-just-enabled.jsonl", clear);
    out.insert(JUST_ENABLED, just_enabled);
    out.insert("jwks.json", pretty(&jwks()));
    out
}

/// `$inner` inside 126 arrays.
macro_rules! nested {
    ($inner:literal) => {
        concat!(
            "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[",
            "[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[",
            $inner,
            "]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]",
            "]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]",
        )
    };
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
    allow_unsigned_tail: bool,
    /// An SDK may report the entry as a break where this crate refuses the file.
    or_break: bool,
}

const SEALED: Case = Case {
    name: "a log sealed after a clear start",
    file: "sealed.jsonl",
    replace: &[],
    drop: &[],
    chain: None,
    allow_unsigned_tail: false,
    or_break: false,
};
const TENANT: Case = Case {
    name: "a tenant's sealed chain",
    file: "tenant-sealed.jsonl",
    chain: Some("acme"),
    ..SEALED
};
/// The start of the first envelope of `sealed.jsonl`, up to its time.
const AT: &str = r#""at":"2026-12-10T09:00:05Z","chain_id":"#;
const ID: &str = r#""id":"00000000-0000-4000-8000-000000000005","ix""#;

#[rustfmt::skip]
const CASES: &[Case] = &[
    SEALED,
    TENANT,
    Case { name: "an archive that ends sealed", file: "sealed-archive.jsonl", ..SEALED },
    Case { name: "a sealed log after a prune", file: "sealed-pruned.jsonl", ..SEALED },
    Case { name: "a window that starts sealed", replace: &[(r#""from":1"#, r#""from":5"#)], drop: &[2, 3, 4, 5, 13], ..SEALED },
    Case { name: "a sealed log with no checkpoint", drop: &[13, 14, 15], allow_unsigned_tail: true, ..SEALED },
    // The format: a sealed entry is in a file of version 4 only, whose header names its chain
    // exactly when that is not the default.
    Case { name: "a sealed entry in a file of version 2", replace: &[(V4, "attenuo-audit-export-v2")], ..SEALED },
    Case { name: "a sealed entry in a file of version 3", replace: &[(V4, "attenuo-audit-export-v3")], ..TENANT },
    Case { name: "a file of version 4 with no sealed entry", replace: &[(r#""to":11"#, r#""to":2"#)], drop: &[4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15], ..SEALED },
    Case { name: "a tenant's file of version 4 with no chain", replace: &[(CHAIN, "")], ..TENANT },
    Case { name: "a tenant's file of version 4 with no chain, read as the default chain", replace: &[(CHAIN, "")], chain: None, ..TENANT },
    Case { name: "a file of version 4 that names a chain, read as the default chain", replace: &[(HEADER, NAMED)], ..SEALED },
    Case { name: "a file of version 4 that names the default chain", replace: &[(HEADER, r#"{"chain":{"base_seq":0,"genesis_version":2,"tenant":"default","v2_from_seq":1},"exported_at""#)], ..SEALED },
    Case { name: "a file of version 4 in a form no chain has", replace: &[(r#""v2_from_seq":1"#, r#""v2_from_seq":2"#)], ..TENANT },
    Case { name: "a filtered file of version 4", replace: &[(HEADER, r#"{"filter":{"kind":"admin"},"exported_at""#)], ..SEALED },
    // A record id once.
    Case { name: "a sealed record twice in one file", file: "sealed-twice.jsonl", ..SEALED },
    Case { name: "the log after a prune with a copy of an archived record", file: "sealed-pruned-with-a-copy.jsonl", ..SEALED },
    Case { name: "the id of a sealed record on a later clear one", file: "sealed-id-on-a-clear-entry.jsonl", ..SEALED },
    Case { name: "the id of a clear record on a later sealed one", file: "clear-id-on-a-sealed-entry.jsonl", ..SEALED },
    Case { name: "the id of a sealed record in capitals on an earlier clear one", file: "clear-id-in-capitals.jsonl", ..SEALED },
    Case { name: "an id on two clear records", file: "clear-id-twice.jsonl", ..SEALED },
    // The chain.
    Case { name: "a clear record after a sealed one", file: "clear-after-sealed.jsonl", ..SEALED },
    // Encryption turned on, or a key taken into use, before any entry is sealed.
    Case { name: "a log with its encryption turned on, and an outage", file: "enabled.jsonl", ..SEALED },
    Case { name: "a clear record after encryption was turned on", file: "clear-after-enable.jsonl", ..SEALED },
    Case { name: "a clear record after a data key's record", file: "clear-after-data-key-record.jsonl", ..SEALED },
    Case { name: "a clear record after an index key's record", file: "clear-after-index-key-record.jsonl", ..SEALED },
    Case { name: "a tenant's clear record after a key's record", file: "tenant-clear-after-key-record.jsonl", ..TENANT },
    Case { name: "a clear record after records about an outage alone", file: "clear-after-outage-records.jsonl", ..SEALED },
    Case { name: "a clear record after the record of a rewrap alone", file: "clear-after-rewrap-record.jsonl", ..SEALED },
    Case { name: "a sealed log whose keys were wrapped again twice", file: "rewrapped.jsonl", ..SEALED },
    Case { name: "a clear record after a sealed log's rewrap", file: "rewrapped-then-clear.jsonl", ..SEALED },
    Case { name: "encryption turned on twice", file: "enabled-twice.jsonl", ..SEALED },
    Case { name: "a clear record after an enabling record with a session", file: "enable-record-changed.jsonl", ..SEALED },
    Case { name: "an archive that ends as encryption was turned on", file: "enabled-archive.jsonl", ..SEALED },
    Case { name: "a log pruned through that record", file: "enabled-pruned.jsonl", ..SEALED },
    Case { name: "a log pruned through that record, with a clear record first", file: "enabled-pruned-then-clear.jsonl", ..SEALED },
    Case { name: "a log pruned through that record, with a clear record after a key's", file: "enabled-pruned-then-clear-after-a-key.jsonl", ..SEALED },
    Case { name: "a store that was just encrypted", file: JUST_ENABLED, ..SEALED },
    Case { name: "a store that was just encrypted, before its server signed", file: JUST_ENABLED, drop: &[8], allow_unsigned_tail: true, ..SEALED },
    Case { name: "a clear record after a store's own record of its encryption", file: "clear-after-just-enabled.jsonl", ..SEALED },
    Case { name: "a sealed entry missing", drop: &[7], ..SEALED },
    Case { name: "a sealed entry not signed", drop: &[15], ..SEALED },
    Case { name: "a sealed decision as the prune record", file: "sealed-pruned-by-a-decision.jsonl", ..SEALED },
    Case { name: "a tenant's envelope in the default chain", file: "sealed-of-a-tenant.jsonl", ..SEALED },
    Case { name: "a tenant's sealed chain read as the default chain", chain: None, ..TENANT },
    Case { name: "an envelope of another tenant", replace: &[(r#""tenant":"acme","tool":"t1:"#, r#""tenant":"beta","tool":"t1:"#)], ..TENANT },
    Case { name: "an envelope without its tenant", replace: &[(r#""tenant":"acme","tool":"t1:"#, r#""tool":"t1:"#)], ..TENANT },
    Case { name: "a data key's record altered", replace: &[(r#""kek_version":1"#, r#""kek_version":2"#)], ..SEALED },
    // The clear header, each member it has.
    Case { name: "the reason altered", replace: &[(r#""reason":"policy_deny","sealed""#, r#""reason":"policy_allow","sealed""#)], ..SEALED },
    Case { name: "the decision altered", replace: &[(r#""decision":"deny","dek""#, r#""decision":"allow","dek""#)], ..SEALED },
    Case { name: "the kind altered", replace: &[(r#""kind":"decision","leases":["l1","l2"],"nonce""#, r#""kind":"exchange","leases":["l1","l2"],"nonce""#)], ..SEALED },
    Case { name: "the time altered", replace: &[(AT, r#""at":"2026-12-10T09:00:06Z","chain_id":"#)], ..SEALED },
    Case { name: "the id altered", replace: &[(ID, r#""id":"00000000-0000-4000-8000-000000000099","ix""#)], ..SEALED },
    Case { name: "the data key altered", replace: &[(r#""dek":"default-d1""#, r#""dek":"default-d2""#)], ..SEALED },
    Case { name: "the index key altered", replace: &[(r#""ix":"default-i1""#, r#""ix":"default-i2""#)], ..SEALED },
    Case { name: "the leases altered", replace: &[(r#""leases":["l1","l2"],"nonce""#, r#""leases":["l1","l9"],"nonce""#)], ..SEALED },
    Case { name: "a tag altered", replace: &[(r#""server":"t1:9"#, r#""server":"t1:8"#)], ..SEALED },
    Case { name: "the nonce altered", replace: &[(r#""nonce":"ljc7"#, r#""nonce":"ljc8"#)], ..SEALED },
    Case { name: "the ciphertext altered", replace: &[(r#""ct":"3I6j"#, r#""ct":"3I6k"#)], ..SEALED },
    // The clear start of the log.
    Case { name: "a clear record with a member added", replace: &[(r#""record":{"#, r#""record":{"added":1,"#)], ..SEALED },
    Case { name: "a clear record's time in another spelling", replace: &[(r#""at":"2026-12-10T09:00:01Z""#, r#""at":"2026-12-10T09:00:01+00:00""#)], ..SEALED },
    // What is not an envelope.
    Case { name: "an unknown sealed form", replace: &[("attenuo-sealed-record-v1", "attenuo-sealed-record-v2")], ..SEALED },
    Case { name: "sealed is null", replace: &[(r#""sealed":"attenuo-sealed-record-v1""#, r#""sealed":null"#)], ..SEALED },
    Case { name: "an unknown member of the envelope", replace: &[(r#""dek":"default-d1""#, r#""dek":"default-d1","extra":1"#)], ..SEALED },
    Case { name: "an envelope with its session in the clear", replace: &[(r#""sealed":"attenuo-sealed-record-v1""#, r#""sealed":"attenuo-sealed-record-v1","session_id":"s""#)], ..SEALED },
    Case { name: "an envelope without its data key", replace: &[(r#""dek":"default-d1","#, "")], ..SEALED },
    Case { name: "an envelope without its reason", replace: &[(r#""reason":"policy_deny","sealed""#, r#""sealed""#)], ..SEALED },
    Case { name: "a tag in capitals", replace: &[(r#""subject":"t1:"#, r#""subject":"T1:"#)], ..SEALED },
    Case { name: "a subject in the clear", replace: &[(r#""subject":"t1:"#, r#""subject":"alice t1:"#)], ..SEALED },
    Case { name: "a data key id with a space", replace: &[(r#""dek":"default-d1""#, r#""dek":"default d1""#)], ..SEALED },
    Case { name: "a nonce with padding", replace: &[(r#"","reason":"policy_deny","sealed""#, r#"=","reason":"policy_deny","sealed""#)], ..SEALED },
    Case { name: "a short nonce", replace: &[(r#""nonce":"ljc7EkRbDf_vRpKE""#, r#""nonce":"ljc7EkRbDf_v""#)], ..SEALED },
    Case { name: "a tenant that is default", replace: &[(r#""tool":"t1:"#, r#""tenant":"default","tool":"t1:"#)], ..SEALED },
    Case { name: "a tenant that is null", replace: &[(r#""tool":"t1:"#, r#""tenant":null,"tool":"t1:"#)], ..SEALED },
    Case { name: "a time in another spelling", replace: &[(AT, r#""at":"2026-12-10T09:00:05+00:00","chain_id":"#)], ..SEALED },
    Case { name: "a time with a zero at the end of its fraction", replace: &[(AT, r#""at":"2026-12-10T09:00:05.10Z","chain_id":"#)], ..SEALED },
    Case { name: "a time on no day", replace: &[(AT, r#""at":"2026-02-29T09:00:05Z","chain_id":"#)], ..SEALED },
    Case { name: "a time that is none", replace: &[(AT, r#""at":"yesterday","chain_id":"#)], ..SEALED },
    Case { name: "an id in capitals", replace: &[(ID, r#""id":"ABCDEF00-0000-4000-8000-000000000005","ix""#)], ..SEALED },
    Case { name: "an id that is none", replace: &[(ID, r#""id":"5","ix""#)], ..SEALED },
    Case { name: "an unknown kind", replace: &[(r#""kind":"decision","leases":["l1","l2"],"nonce""#, r#""kind":"other","leases":["l1","l2"],"nonce""#)], ..SEALED },
    Case { name: "an unknown decision", replace: &[(r#""decision":"deny","dek""#, r#""decision":"maybe","dek""#)], ..SEALED },
    Case { name: "a member of the envelope twice", replace: &[(r#""decision":"deny","dek""#, r#""decision":"allow","decision":"deny","dek""#)], ..SEALED },
    // Other spellings with the same canonical JSON, so the hashes stay right.
    Case { name: "a key record's version with a fraction", replace: &[(r#""kek_version":1,"key_id":"default-d2""#, r#""kek_version":1.0,"key_id":"default-d2""#)], or_break: true, ..SEALED },
    Case { name: "a key record's epoch with an exponent", replace: &[(D2_EPOCH, r#"ff7e94e218dcdafd3f46e435604faa8","epoch":1e0"#)], or_break: true, ..SEALED },
    Case { name: "a denial's depth with a fraction", replace: &[(DENIED_DEPTH, r#""at":"2026-12-10T09:00:07Z","chain_depth":0.0"#)], or_break: true, ..SEALED },
    Case { name: "a denial's depth below zero", replace: &[(DENIED_DEPTH, r#""at":"2026-12-10T09:00:07Z","chain_depth":-0"#)], or_break: true, ..SEALED },
    Case { name: "a clear record's member twice", replace: &[(DENIED_DEPTH, r#""at":"2026-12-10T09:00:07Z","chain_depth":0,"chain_depth":0"#)], ..SEALED },
    Case { name: "a clear record as a text in a reserved member", replace: &[(r#""record":{"agents":[],"arguments_digest":"","at":"2026-12-10T09:00:07Z""#, r#""record":{"$serde_json::private::RawValue":"{}"},"was":{"agents":[],"arguments_digest":"","at":"2026-12-10T09:00:07Z""#)], or_break: true, ..SEALED },
    Case { name: "a list as a text in a reserved member", replace: &[(r#""leases":["lease-1","lease-2"]"#, r#""leases":{"$serde_json::private::RawValue":"[\"lease-1\",\"lease-2\"]"}"#)], or_break: true, ..SEALED },
    // Half of a surrogate pair, which has no canonical JSON.
    Case { name: "a denial's chain id that is no text", replace: &[(r#""chain_id":"lease-1","decision":"deny","id":"00000000-0000-4000-8000-000000000007""#, r#""chain_id":"\ud800","decision":"deny","id":"00000000-0000-4000-8000-000000000007""#)], or_break: true, ..SEALED },
    Case { name: "an envelope's reason that is no text", replace: &[(r#""reason":"policy_deny","sealed""#, r#""reason":"\ud800","sealed""#)], or_break: true, ..SEALED },
    // An unknown member of the header, inside it 127 levels with the header's own, and 128.
    Case { name: "a value nested as deep as may be", replace: &[(EXPORTED_AT, concat!(r#""note":"#, nested!(""), r#","exported_at":"2026-12-11"#))], ..SEALED },
    Case { name: "a value nested too deep", replace: &[(EXPORTED_AT, concat!(r#""note":"#, nested!("[]"), r#","exported_at":"2026-12-11"#))], ..SEALED },
    // An opened copy of the first file is no export, whatever is wrong with it besides, and
    // nothing in it verifies once it is named one.
    Case { name: "an opened copy", ..OPENED },
    Case { name: "an opened copy that was cut", drop: &[8, 9, 10, 11, 12, 13], ..OPENED },
    Case { name: "an export named an opened copy", replace: &[(V4, OPENED_FORMAT)], ..SEALED },
    Case { name: "an opened copy named an export", replace: &[(OPENED_FORMAT, V4)], drop: &[13], allow_unsigned_tail: true, ..OPENED },
    Case { name: "brackets in a text are no levels", replace: &[(EXPORTED_AT, concat!(r#""note":"\"\\"#, nested!("[["), r#"","exported_at":"2026-12-11"#))], ..SEALED },
];
const EXPORTED: &str = "2026-12-11T00:00:00Z";
const V4: &str = "attenuo-audit-export-v4";
const OPENED: Case = Case {
    file: "opened.jsonl",
    ..SEALED
};
/// The member `chain` of the header of `tenant-sealed.jsonl`, and the start of a header with
/// none.
const CHAIN: &str =
    r#""chain":{"base_seq":0,"genesis_version":2,"tenant":"acme","v2_from_seq":1},"#;
const HEADER: &str = r#"{"exported_at""#;
const NAMED: &str =
    r#"{"chain":{"base_seq":0,"genesis_version":2,"tenant":"acme","v2_from_seq":1},"exported_at""#;

/// One case of the sets of `verdicts.json`: files read as one log, oldest first, each a case
/// with its edits. The set is read as the default chain.
struct Set {
    name: &'static str,
    files: &'static [Case],
}

/// The pieces of a file of 12 entries with checkpoints at 5, 11 and 12: its entries 1 to 5, 6 to
/// 11, and 12.
const FIRST: Case = Case {
    replace: &[(r#""to":12"#, r#""to":5"#)],
    drop: &[7, 8, 9, 10, 11, 12, 13, 15, 16],
    ..SEALED
};
const MIDDLE: Case = Case {
    replace: &[(r#""from":1"#, r#""from":6"#), (r#""to":12"#, r#""to":11"#)],
    drop: &[2, 3, 4, 5, 6, 13, 14, 16],
    ..SEALED
};
const LAST: Case = Case {
    replace: &[(r#""from":1"#, r#""from":12"#)],
    drop: &[2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15],
    ..SEALED
};
const TWICE: &str = "sealed-twice.jsonl";
const ARCHIVE: Case = Case {
    file: "sealed-archive.jsonl",
    ..SEALED
};
const ENABLED: Case = Case {
    file: "enabled-archive.jsonl",
    ..SEALED
};

#[rustfmt::skip]
const SETS: &[Set] = &[
    Set { name: "an archive and the log after its prune", files: &[ARCHIVE, Case { file: "sealed-pruned.jsonl", ..SEALED }] },
    Set { name: "an archive and the log after its prune, with a copy of an archived record", files: &[ARCHIVE, Case { file: "sealed-pruned-with-a-copy.jsonl", ..SEALED }] },
    Set { name: "a copy two files after its record", files: &[Case { file: TWICE, ..FIRST }, Case { file: TWICE, ..MIDDLE }, Case { file: TWICE, ..LAST }] },
    Set { name: "the id of a sealed record on a clear one two files later", files: &[Case { file: "sealed-id-on-a-clear-entry.jsonl", ..FIRST }, Case { file: "sealed-id-on-a-clear-entry.jsonl", ..MIDDLE }, Case { file: "sealed-id-on-a-clear-entry.jsonl", ..LAST }] },
    Set { name: "the id of a clear record on a sealed one two files later", files: &[Case { file: "clear-id-on-a-sealed-entry.jsonl", ..FIRST }, Case { file: "clear-id-on-a-sealed-entry.jsonl", ..MIDDLE }, Case { file: "clear-id-on-a-sealed-entry.jsonl", ..LAST }] },
    Set { name: "an id on two clear records of two files", files: &[Case { file: "clear-id-twice.jsonl", ..FIRST }, Case { file: "clear-id-twice.jsonl", ..MIDDLE }, Case { file: "clear-id-twice.jsonl", ..LAST }] },
    Set { name: "encryption turned on in an earlier file, a clear record in a later one", files: &[Case { file: "clear-after-enable.jsonl", replace: &[(r#""to":3"#, r#""to":2"#)], drop: &[4, 6], ..SEALED }, Case { file: "clear-after-enable.jsonl", replace: &[(r#""from":1"#, r#""from":3"#)], drop: &[2, 3, 5], ..SEALED }] },
    Set { name: "a data key's record in an earlier file, a clear record in a later one", files: &[Case { file: "clear-after-data-key-record.jsonl", replace: &[(r#""to":4"#, r#""to":2"#)], drop: &[4, 5, 7], ..SEALED }, Case { file: "clear-after-data-key-record.jsonl", replace: &[(r#""from":1"#, r#""from":3"#)], drop: &[2, 3, 6], ..SEALED }] },
    Set { name: "an index key's record in an earlier file, a clear record in a later one", files: &[Case { file: "clear-after-index-key-record.jsonl", replace: &[(r#""to":3"#, r#""to":2"#)], drop: &[4, 6], ..SEALED }, Case { file: "clear-after-index-key-record.jsonl", replace: &[(r#""from":1"#, r#""from":3"#)], drop: &[2, 3, 5], ..SEALED }] },
    Set { name: "records about an outage in an earlier file, a clear record in a later one", files: &[Case { file: "clear-after-outage-records.jsonl", replace: &[(r#""to":5"#, r#""to":4"#)], drop: &[6, 8], ..SEALED }, Case { file: "clear-after-outage-records.jsonl", replace: &[(r#""from":1"#, r#""from":5"#)], drop: &[2, 3, 4, 5, 7], ..SEALED }] },
    Set { name: "an enabling record with a session in an earlier file, a clear record in a later one", files: &[Case { file: "enable-record-changed.jsonl", replace: &[(r#""to":3"#, r#""to":2"#)], drop: &[4, 6], ..SEALED }, Case { file: "enable-record-changed.jsonl", replace: &[(r#""from":1"#, r#""from":3"#)], drop: &[2, 3, 5], ..SEALED }] },
    Set { name: "encryption turned on in an earlier file, sealed entries in a later one", files: &[Case { file: "enabled.jsonl", replace: &[(r#""to":11"#, r#""to":2"#)], drop: &[4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15], ..SEALED }, Case { file: "enabled.jsonl", replace: &[(r#""from":1"#, r#""from":3"#)], drop: &[2, 3, 13], ..SEALED }] },
    Set { name: "an archive that ends as encryption was turned on, and the log after its prune", files: &[ENABLED, Case { file: "enabled-pruned.jsonl", ..SEALED }] },
    Set { name: "that archive, and a log after its prune that starts with a clear record", files: &[ENABLED, Case { file: "enabled-pruned-then-clear.jsonl", ..SEALED }] },
    Set { name: "one file with a sealed record twice", files: &[Case { file: TWICE, ..SEALED }] },
];
const EXPORTED_AT: &str = r#""exported_at":"2026-12-11"#;
/// The depth of the first denial with no key, and the end of the commitment and the epoch of the
/// second data key's record, in `sealed.jsonl`.
const DENIED_DEPTH: &str = r#""at":"2026-12-10T09:00:07Z","chain_depth":0"#;
const D2_EPOCH: &str = r#"ff7e94e218dcdafd3f46e435604faa8","epoch":1"#;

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

/// What this crate answers for a case: its report, or the error's text.
fn verdict(c: &Case, files: &BTreeMap<&str, String>) -> Result<Value, String> {
    let expected = c.chain.map(|n| TenantId::parse(n).unwrap());
    let text = edited(c, files);
    let options = VerifyOptions {
        allow_unsigned_tail: c.allow_unsigned_tail,
        ..Default::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("export.jsonl");
    std::fs::write(&path, &text).unwrap();
    // The reader that streams the file refuses what the other refuses, with the same words but
    // for the number of a line.
    let streamed = |chain: &ChainRef| verify_export_file_in(chain, &path, &keys(), options);
    if let Err(whole) = parse_export(&text) {
        let chain = expected
            .as_ref()
            .map_or_else(ChainRef::default_chain, ChainRef::of);
        let e = streamed(&chain).expect_err(c.name).to_string();
        if e.contains("is sealed, and a file of format") {
            assert_eq!(e, whole.to_string(), "{}", c.name);
        }
    }
    let run = || {
        let export = parse_export(&text)?;
        let chain = chain_of_export(&export, expected.as_ref())?;
        let report = verify_export_in(&chain, &export, &keys(), options)?;
        // The reader that streams the file answers the same.
        assert_eq!(streamed(&chain)?.report, report, "{}", c.name);
        Ok::<_, attenuo_audit::AuditError>(report)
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
                "allow_unsigned_tail": c.allow_unsigned_tail,
                "report": report,
                "error": error,
                "or_break": c.or_break,
            })
        })
        .collect();
    let sets: Vec<Value> = SETS
        .iter()
        .map(|s| {
            let (reports, links) = set_verdict(s, files);
            let files: Vec<Value> = s
                .files
                .iter()
                .map(|c| json!({"file": c.file, "replace": c.replace, "drop_lines": c.drop}))
                .collect();
            json!({"name": s.name, "files": files, "reports": reports, "links": links})
        })
        .collect();
    pretty(&json!({ "cases": cases, "sets": sets }))
}

/// What this crate answers for a set: the `ok` and the first bad seq of each file, and what does
/// not link.
fn set_verdict(s: &Set, files: &BTreeMap<&str, String>) -> (Vec<Value>, Vec<LinkProblem>) {
    let exports: Vec<Export> = s
        .files
        .iter()
        .map(|c| parse_export(&edited(c, files)).unwrap())
        .collect();
    let reports = s
        .files
        .iter()
        .zip(&exports)
        .map(|(c, e)| {
            let options = VerifyOptions {
                allow_unsigned_tail: c.allow_unsigned_tail,
                ..Default::default()
            };
            let r = verify_export_with(e, &keys(), options).unwrap().report;
            json!({"ok": r.ok, "first_bad_seq": r.first_bad_seq})
        })
        .collect();
    (reports, link_exports(&exports.iter().collect::<Vec<_>>()))
}

/// The entry hash of a stored record, straight from the ADR's text: SHA-256 of the canonical
/// JSON of `[version, seq, prev_hash, record]`.
fn spec_hash(version: &str, seq: u64, prev: &str, record: &Value) -> String {
    sha(&jcs::to_string(&json!([version, seq, prev, record])).unwrap())
}

/// `record` with each member of `edits` set, or, for `null`, taken out.
fn edit(record: &Value, edits: &[(&str, Value)]) -> Value {
    let mut r = record.clone();
    for (path, v) in edits {
        let (parent, name) = path.rsplit_once('/').unwrap();
        let members = r.pointer_mut(parent).unwrap().as_object_mut().unwrap();
        if v.is_null() {
            assert!(members.remove(name).is_some(), "{path}");
        } else {
            members.insert(name.into(), v.clone());
        }
    }
    r
}

/// The record that encryption was turned on, and edits of it: each with whether it still is that
/// record, after which no clear record may come but the ones of [`clear_records`]. None of them may
/// follow a sealed entry itself.
fn enable_records() -> Vec<(String, Value, bool)> {
    let enabled = serde_json::to_value(enabled(5)).unwrap();
    let keys = Keys::new("default");
    let info = serde_json::to_value(info("k", keys.dek(1).commitment().to_string(), at(1)));
    let by = |name: &str| json!(format!("urn:attenuo:admin:{name}"));
    let mut out = vec![(
        "the record that encryption was turned on".to_owned(),
        enabled.clone(),
        true,
    )];
    for (name, path, value, is) in [
        (
            "by another operator",
            "/originating_subject",
            by("a.b_c-9"),
            true,
        ),
        (
            "by a long name",
            "/originating_subject",
            by(&"o".repeat(64)),
            true,
        ),
        (
            "with another digest",
            "/arguments_digest",
            json!("a text"),
            true,
        ),
        (
            "of another time",
            "/at",
            json!("2026-12-10T09:00:00.5+05:30"),
            true,
        ),
        (
            "by the admin token",
            "/originating_subject",
            json!("urn:attenuo:admin"),
            false,
        ),
        ("by no name", "/originating_subject", by(""), false),
        (
            "by a name in capitals",
            "/originating_subject",
            by("Ops"),
            false,
        ),
        (
            "by a name with a colon",
            "/originating_subject",
            by("a:b"),
            false,
        ),
        (
            "by too long a name",
            "/originating_subject",
            by(&"o".repeat(65)),
            false,
        ),
        ("by a user", "/originating_subject", json!("ops"), false),
        (
            "of another tool",
            "/tool",
            json!("encryption.enabled"),
            false,
        ),
        ("of another server", "/server", json!("github"), false),
        ("of another kind", "/kind", json!("decision"), false),
        ("denied", "/decision", json!("deny"), false),
        ("of another reason", "/reason", json!("policy_allow"), false),
        (
            "with a chain digest of nothing",
            "/chain_digest",
            json!(""),
            false,
        ),
        ("with an agent", "/agents", json!(["planner"]), false),
        ("with a depth", "/chain_depth", json!(1), false),
        ("with a chain id", "/chain_id", json!("lease-1"), false),
        ("with a lease", "/leases", json!(["lease-1"]), false),
        ("with a session", "/session_id", json!("s"), false),
        ("with a policy", "/policy_ids", json!(["p"]), false),
        ("with a key", "/encryption", info.unwrap(), false),
        (
            "with a member no record has",
            "/note",
            json!("a text"),
            false,
        ),
    ] {
        let name = format!("the record that encryption was turned on, {name}");
        out.push((name, edit(&enabled, &[(path, value)]), is));
    }
    out
}

/// Every record of `clear-after-sealed.json`: its name, whether it may follow a sealed entry, and
/// whether a clear record of any other form may not follow it.
fn all_clear_records() -> Vec<(String, Value, bool, bool)> {
    let keys = [DEK_CREATED_TOOL, INDEX_KEY_CREATED_TOOL].map(Some);
    let clear = clear_records().into_iter().map(|(name, r, may)| {
        let key = may && keys.contains(&r["tool"].as_str());
        (name, r, may, key)
    });
    let enable = enable_records()
        .into_iter()
        .map(|(name, r, is)| (name, r, false, is));
    clear.chain(enable).collect()
}

/// The clear records that may follow a sealed entry, and edits of them that may not: each with
/// the members set (or, for `null`, taken out) that make it another record.
fn clear_records() -> Vec<(String, Value, bool)> {
    let keys = Keys::new("default");
    let dek = serde_json::to_value(dek_record(&keys.dek(1), 1)).unwrap();
    let index = serde_json::to_value(index_record(&keys.index, 2)).unwrap();
    let denied = serde_json::to_value(denial(3)).unwrap();
    let revoked = serde_json::to_value(revocation(4)).unwrap();
    let mut out: Vec<(String, Value, bool)> = Vec::new();
    // An edit of a key record's member `encryption`, its digest made again.
    let key = |edits: &[(&str, Value)]| {
        let r = edit(&dek, edits);
        let digest = sha(&jcs::to_string(&r["encryption"]).unwrap());
        edit(&r, &[("/arguments_digest", json!(digest))])
    };
    let mut push = |name: &str, r: Value, may: bool| out.push((name.to_owned(), r, may));
    push("a data key's record", dek.clone(), true);
    push("an index key's record", index.clone(), true);
    push("a denial with no key", denied.clone(), true);
    push("a revocation with no key", revoked.clone(), true);
    for (name, tool) in [
        ("the keys could not be reached", KEY_UNREACHABLE_TOOL),
        ("the keys were withdrawn", KEY_WITHDRAWN_TOOL),
        ("the keys can be used again", KEY_RESTORED_TOOL),
        ("the keys were wrapped again", REWRAP_TOOL),
    ] {
        let state = edit(&dek, &[("/tool", json!(tool))]);
        push(&format!("a record that {name}"), state.clone(), true);
        for (what, path, value) in [
            ("with no key named", "/encryption", Value::Null),
            (
                "with a digest of a text",
                "/arguments_digest",
                json!("00".repeat(32)),
            ),
            ("with a session", "/session_id", json!("s")),
            ("with a text", "/note", json!("a text")),
            ("of another reason", "/reason", json!("a text")),
            ("of a user", "/originating_subject", json!("alice")),
            ("denied", "/decision", json!("deny")),
        ] {
            push(
                &format!("a record that {name}, {what}"),
                edit(&state, &[(path, value)]),
                false,
            );
        }
    }
    for (name, path, value) in [
        (
            "by the admin token",
            "/originating_subject",
            json!("urn:attenuo:admin"),
        ),
        (
            "of another time",
            "/at",
            json!("2026-12-10T09:00:00.123456789+05:30"),
        ),
    ] {
        push(
            &format!("a data key's record {name}"),
            edit(&dek, &[(path, value)]),
            true,
        );
    }
    push(
        "a key record of another version and epoch",
        key(&[
            ("/encryption/kek_version", json!(4_294_967_295_u64)),
            ("/encryption/epoch", json!(9_007_199_254_740_991_u64)),
        ]),
        true,
    );
    push(
        "a key record with a long reference",
        key(&[("/encryption/kek_ref", json!("\u{1f511}".repeat(512)))]),
        true,
    );
    push(
        "a key record written again after its key went into use",
        key(&[("/encryption/made_at", json!("2026-11-01T09:00:00.25Z"))]),
        true,
    );
    push(
        "a denied exchange with no key",
        edit(&denied, &[("/kind", json!("exchange"))]),
        true,
    );
    push(
        "a denial with no lease and no chain",
        edit(
            &denied,
            &[("/leases", json!([])), ("/chain_id", Value::Null)],
        ),
        true,
    );

    push(
        "an ordinary record",
        serde_json::to_value(plain(9)).unwrap(),
        false,
    );
    let admin = edit(&dek, &[("/encryption", Value::Null)]);
    push("a key record without its key", admin.clone(), false);
    push(
        "another admin record",
        edit(&admin, &[("/tool", json!("admin.policies.reload"))]),
        false,
    );
    for (name, path, value) in [
        ("of another tool", "/tool", json!("encryption.other")),
        (
            "of a tool whose form is not fixed yet",
            "/tool",
            json!("encryption.forget"),
        ),
        ("of another server", "/server", json!("github")),
        ("denied", "/decision", json!("deny")),
        ("of another reason", "/reason", json!("policy_allow")),
        ("of another kind", "/kind", json!("decision")),
        ("of a user", "/originating_subject", json!("alice")),
        (
            "of a subject that only starts as the admin's",
            "/originating_subject",
            json!("urn:attenuo:administrator"),
        ),
        (
            "of an admin with no name",
            "/originating_subject",
            json!("urn:attenuo:admin:"),
        ),
        (
            "of an admin with a text for a name",
            "/originating_subject",
            json!("urn:attenuo:admin:a b"),
        ),
        ("with an agent", "/agents", json!(["planner"])),
        ("with a depth", "/chain_depth", json!(1)),
        (
            "with a chain digest",
            "/chain_digest",
            json!("00".repeat(32)),
        ),
        ("with a chain id", "/chain_id", json!("lease-1")),
        ("with a lease", "/leases", json!(["lease-1"])),
        ("with a session", "/session_id", json!("s")),
        ("with a policy", "/policy_ids", json!(["p"])),
        (
            "with an access",
            "/access",
            json!({"tenant": "acme", "reason": "a text", "expires_at": "2026-12-10T09:00:00Z", "tenant_record_id": id(1), "platform_record_id": id(2)}),
        ),
        ("with a member no record has", "/note", json!("a text")),
        (
            "with another digest",
            "/arguments_digest",
            json!("00".repeat(32)),
        ),
    ] {
        push(
            &format!("a key record {name}"),
            edit(&dek, &[(path, value)]),
            false,
        );
    }
    for (name, path, value) in [
        ("a member more", "/encryption/note", json!("a text")),
        ("no node", "/encryption/node", Value::Null),
        (
            "a node of another form",
            "/encryption/node",
            json!("node-a"),
        ),
        (
            "a text as its key id",
            "/encryption/key_id",
            json!("a text"),
        ),
        ("no key id", "/encryption/key_id", json!("")),
        ("a long key id", "/encryption/key_id", json!("k".repeat(65))),
        (
            "a commitment in capitals",
            "/encryption/commitment",
            json!("AB".repeat(32)),
        ),
        (
            "a short commitment",
            "/encryption/commitment",
            json!("ab".repeat(31)),
        ),
        (
            "a backend in capitals",
            "/encryption/kek_backend",
            json!("File"),
        ),
        ("an empty reference", "/encryption/kek_ref", json!("")),
        (
            "too long a reference",
            "/encryption/kek_ref",
            json!("k".repeat(513)),
        ),
        (
            "a reference with a NUL",
            "/encryption/kek_ref",
            json!("a\u{0}b"),
        ),
        ("version 0", "/encryption/kek_version", json!(0)),
        (
            "an epoch past what every reader holds",
            "/encryption/epoch",
            json!(9_007_199_254_740_992_u64),
        ),
        (
            "no time its key was made",
            "/encryption/made_at",
            Value::Null,
        ),
        (
            "a time its key was made in another spelling",
            "/encryption/made_at",
            json!("2026-11-01T09:00:00+00:00"),
        ),
        (
            "a day no month has as the time its key was made",
            "/encryption/made_at",
            json!("2026-11-31T09:00:00Z"),
        ),
        (
            "a number as the time its key was made",
            "/encryption/made_at",
            json!(1),
        ),
    ] {
        push(
            &format!("a key record with {name}"),
            key(&[(path, value)]),
            false,
        );
    }
    for (name, path, value) in [
        ("of another reason", "/reason", json!("policy_deny")),
        ("that allows", "/decision", json!("allow")),
        ("with a subject", "/originating_subject", json!("alice")),
        ("with an agent", "/agents", json!(["planner"])),
        ("with a depth", "/chain_depth", json!(2)),
        (
            "with a chain digest",
            "/chain_digest",
            json!("00".repeat(32)),
        ),
        ("with a server", "/server", json!("github")),
        ("with a tool", "/tool", json!("create_issue")),
        (
            "with a digest of its arguments",
            "/arguments_digest",
            json!("00".repeat(32)),
        ),
        ("with a session", "/session_id", json!("s")),
        ("with a policy", "/policy_ids", json!(["p"])),
        ("with the record it is about", "/decision_id", json!(id(1))),
        ("with a member no record has", "/note", json!("a text")),
    ] {
        push(
            &format!("a denial with no key {name}"),
            edit(&denied, &[(path, value)]),
            false,
        );
    }
    for (name, path, value) in [
        ("of another tool", "/tool", json!("admin.keys.reload")),
        ("of another server", "/server", json!("github")),
        ("of another reason", "/reason", json!("a text")),
        ("of another kind", "/kind", json!("admin")),
        ("by a user", "/originating_subject", json!("alice")),
        ("by no one", "/originating_subject", json!("")),
        ("with an agent", "/agents", json!(["planner"])),
        (
            "with a digest of its arguments",
            "/arguments_digest",
            json!("00".repeat(32)),
        ),
        ("with a chain id", "/chain_id", json!("lease-1")),
        ("with a policy", "/policy_ids", json!(["p"])),
    ] {
        push(
            &format!("a revocation with no key {name}"),
            edit(&revoked, &[(path, value)]),
            false,
        );
    }
    out
}

/// The entries every case of `clear-after-sealed.json` starts with: the keys, then a sealed one,
/// whose record id no case has.
fn before() -> Log {
    let keys = Keys::new("default");
    let sealed = DecisionRecord {
        id: id(103),
        ..plain(3)
    };
    let dek = keys.dek(1);
    let mut log = Log::new(ChainRef::default_chain());
    log.clear(index_record(&keys.index, 1))
        .clear(dek_record(&dek, 2))
        .seal(&dek, &keys.index, sealed);
    log
}

fn clear_after_sealed_file() -> String {
    let entries: Vec<Value> = before()
        .entries
        .iter()
        .map(|e| serde_json::to_value(e).unwrap())
        .collect();
    let cases: Vec<Value> = all_clear_records()
        .into_iter()
        .map(|(name, record, may, starts)| {
            json!({"name": name, "record": record, "may_follow": may, "starts_the_rule": starts})
        })
        .collect();
    pretty(&json!({"entries": entries, "cases": cases}))
}

/// How many logs `made-up-logs.json` has.
const MADE_UP: usize = 400;

/// Numbers from a fixed seed, the same in every build.
struct Draw {
    log: usize,
    n: u64,
}

impl Draw {
    /// A number below `below`.
    fn below(&mut self, below: usize) -> usize {
        self.n += 1;
        let hash = sha256(&format!("made-up log {} draw {}", self.log, self.n));
        let n = u64::from_be_bytes(hash[..8].try_into().unwrap());
        usize::try_from(n % below as u64).unwrap()
    }
}

/// What an entry of a made-up log holds.
#[derive(Clone, Copy, PartialEq)]
enum Made {
    /// The ordinary clear record of the file.
    Plain,
    /// The sealed one.
    Sealed,
    /// The record of a case of `clear-after-sealed.json`, by its place there.
    Case(usize),
}

/// A log in an order drawn for it, in one file or in two. Most entries are ones that may stand
/// where they are, so that a log does not break at its start each time.
fn made_up(log: usize, cases: &[(usize, bool, bool)]) -> Vec<Vec<Made>> {
    let mut draw = Draw { log, n: 0 };
    let len = 2 + draw.below(8);
    let cut = match draw.below(2) {
        0 => 1 + draw.below(len - 1),
        _ => len,
    };
    let mut sealed = false;
    let mut files = vec![Vec::new()];
    for i in 0..len {
        let any = draw.below(4) == 0;
        let case = |draw: &mut Draw, of: &dyn Fn(bool, bool) -> bool| {
            let some: Vec<_> = cases
                .iter()
                .filter(|(_, may, starts)| of(*may, *starts))
                .collect();
            Made::Case(some[draw.below(some.len())].0)
        };
        let made = match (any, sealed, draw.below(10)) {
            (true, _, 0..=5) => Made::Plain,
            (true, _, 6) => Made::Sealed,
            (true, ..) => case(&mut draw, &|_, _| true),
            (false, true, _) => case(&mut draw, &|may, _| may),
            (false, false, 0..=4) => Made::Plain,
            (false, false, 5) => Made::Sealed,
            (false, false, 6..=7) => case(&mut draw, &|_, starts| starts),
            (false, false, _) => case(&mut draw, &|_, starts| !starts),
        };
        sealed |= match made {
            Made::Plain => false,
            Made::Sealed => true,
            Made::Case(n) => cases.iter().any(|(at, _, starts)| *at == n && *starts),
        };
        if i == cut {
            files.push(Vec::new());
        }
        files.last_mut().unwrap().push(made);
    }
    files
}

/// `made-up-logs.json`. The records are those of `clear-after-sealed.json` that a store can hold
/// and that every verifier reads: of the others a verifier says that the file is none, or that
/// the record is not one, and the cases there hold that.
fn made_up_file() -> String {
    let records: Vec<_> = all_clear_records();
    let cases: Vec<(usize, bool, bool)> = records
        .iter()
        .enumerate()
        .filter(|(_, (_, record, ..))| {
            let whole = serde_json::from_value::<DecisionRecord>(record.clone())
                .is_ok_and(|r| serde_json::to_value(r).unwrap() == *record);
            let epoch = record.pointer("/encryption/epoch").and_then(Value::as_u64);
            whole && epoch.is_none_or(|e| e < 1 << 53)
        })
        .map(|(i, (_, _, may, starts))| (i, *may, *starts))
        .collect();
    let plain = plain(200);
    let envelope = before().entries[2].envelope().unwrap().clone();
    let logs: Vec<Value> = (0..MADE_UP)
        .map(|n| {
            let files = made_up(n, &cases);
            let mut log = Log::new(ChainRef::default_chain());
            let mut exports = Vec::new();
            for file in &files {
                let from = log.entries.len() as u64 + 1;
                for made in file {
                    match made {
                        Made::Plain => {
                            log.clear(plain.clone());
                        }
                        Made::Case(i) => {
                            let record = serde_json::from_value(records[*i].1.clone()).unwrap();
                            log.clear(record);
                        }
                        Made::Sealed => {
                            let last = log.entries.last();
                            let next =
                                AuditEntry::next_sealed_in(&log.chain, last, envelope.clone());
                            log.entries.push(next.unwrap());
                        }
                    }
                }
                let to = log.entries.len() as u64;
                exports.push(parse_export(&log.export(from, to, None, &[])).unwrap());
            }
            let options = VerifyOptions {
                allow_unsigned_tail: true,
                ..Default::default()
            };
            let reports: Vec<Value> = exports
                .iter()
                .map(|e| {
                    let r = verify_export_with(e, &keys(), options).unwrap().report;
                    json!({"ok": r.ok, "first_bad_seq": r.first_bad_seq,
                           "sealed_entries": r.sealed_entries})
                })
                .collect();
            let name = |made: &Made| match made {
                Made::Plain => "plain".to_owned(),
                Made::Sealed => "sealed".to_owned(),
                Made::Case(i) => i.to_string(),
            };
            let files: Vec<String> = files
                .iter()
                .map(|f| f.iter().map(name).collect::<Vec<_>>().join(" "))
                .collect();
            json!({"files": files, "reports": reports,
                   "links": link_exports(&exports.iter().collect::<Vec<_>>())})
        })
        .collect();
    let sealed = serde_json::to_value(&before().entries[2]).unwrap()["record"].take();
    pretty(&json!({"plain": plain, "sealed": sealed, "logs": logs}))
}

/// The text of a JSON value with the members of every object in the order of their names, the
/// same in a build of this crate alone and in one of the workspace (where another crate turns
/// `serde_json`'s `preserve_order` on).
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

/// Writes `testdata/sealed-logs/`. Run it with `cargo test -p attenuo-audit --test sealed_logs
/// write_sealed_log_files -- --ignored` after a change of the formats or of the cases, then
/// commit the files.
#[test]
#[ignore = "writes the golden files; run by hand"]
fn write_sealed_log_files() {
    let dir = golden_dir();
    std::fs::create_dir_all(&dir).unwrap();
    let files = files();
    for (name, text) in &files {
        std::fs::write(dir.join(name), text).unwrap();
    }
    std::fs::write(dir.join("verdicts.json"), verdicts(&files)).unwrap();
    std::fs::write(
        dir.join("clear-after-sealed.json"),
        clear_after_sealed_file(),
    )
    .unwrap();
    std::fs::write(dir.join("made-up-logs.json"), made_up_file()).unwrap();
    for (name, text) in imported::files() {
        std::fs::write(dir.join(name), text).unwrap();
    }
}

/// The committed files and verdicts are the ones this crate makes now, byte for byte.
#[test]
fn the_sealed_log_files_are_current() {
    let read = |n: &str| std::fs::read_to_string(golden_dir().join(n)).unwrap();
    let files = files();
    for (name, text) in &files {
        assert_eq!(read(name), *text, "{name}");
    }
    assert_eq!(read("verdicts.json"), verdicts(&files));
    assert_eq!(read("clear-after-sealed.json"), clear_after_sealed_file());
    assert_eq!(read("made-up-logs.json"), made_up_file());
}

/// The cases that verify are these and no other, and each says how many of its entries are
/// sealed.
#[test]
fn only_the_honest_files_verify() {
    let files = files();
    let ok: Vec<(&str, u64)> = CASES
        .iter()
        .filter_map(|c| Some((c.name, verdict(c, &files).ok()?)))
        .filter(|(_, r)| r["ok"] == true)
        .map(|(name, r)| (name, r["sealed_entries"].as_u64().unwrap_or(0)))
        .collect();
    assert_eq!(
        ok,
        [
            ("a log sealed after a clear start", 4),
            ("a tenant's sealed chain", 2),
            ("an archive that ends sealed", 1),
            ("a sealed log after a prune", 3),
            ("a window that starts sealed", 4),
            ("a sealed log with no checkpoint", 4),
            ("a file of version 4 with no sealed entry", 0),
            ("the log after a prune with a copy of an archived record", 4),
            ("an id on two clear records", 4),
            ("a log with its encryption turned on, and an outage", 2),
            ("a clear record after records about an outage alone", 0),
            ("a clear record after the record of a rewrap alone", 0),
            ("a sealed log whose keys were wrapped again twice", 2),
            ("a clear record after an enabling record with a session", 0),
            ("an archive that ends as encryption was turned on", 0),
            ("a log pruned through that record", 1),
            (
                "a log pruned through that record, with a clear record first",
                1
            ),
            ("a store that was just encrypted", 0),
            (
                "a store that was just encrypted, before its server signed",
                0
            ),
            ("a value nested as deep as may be", 4),
            ("brackets in a text are no levels", 4),
        ]
    );
}

/// The made-up logs are of every kind: whole ones, ones that break in their first or second file,
/// and ones whose second file has a clear entry that an entry of the first forbids. Each verdict
/// is the one of the rule as it is written: after a sealed entry, or a record that starts the
/// rule, only a sealed entry or a clear record that may follow one stands, and the id of a sealed
/// record is there once.
#[test]
fn a_made_up_log_is_judged_by_the_rule() {
    let read = |n: &str| -> Value {
        serde_json::from_str(&std::fs::read_to_string(golden_dir().join(n)).unwrap()).unwrap()
    };
    let (made_up, rule) = (read("made-up-logs.json"), read("clear-after-sealed.json"));
    let mut seen = [0; 4];
    let logs = made_up["logs"].as_array().unwrap();
    for log in logs {
        let (mut seq, mut sealed) = (0, 0);
        // Whether the rule has started, for a file read alone, is asked anew for each file.
        let mut began = false;
        let mut apart = false;
        let mut bad = Vec::new();
        for file in log["files"].as_array().unwrap() {
            let (mut first_bad, mut here, mut sealed_here) = (None, false, 0);
            for made in file.as_str().unwrap().split(' ') {
                seq += 1;
                let (may, starts) = match made {
                    "plain" => (false, false),
                    "sealed" => (true, true),
                    n => {
                        let case = &rule["cases"][n.parse::<usize>().unwrap()];
                        let is = |member: &str| case[member].as_bool().unwrap();
                        (is("may_follow"), is("starts_the_rule"))
                    }
                };
                sealed_here += u32::from(made == "sealed");
                if (here && !may) || (made == "sealed" && sealed_here > 1) {
                    first_bad = first_bad.or(Some(seq));
                }
                apart |= began && !may;
                here |= starts;
            }
            sealed += sealed_here;
            began |= here;
            bad.push(json!(first_bad));
        }
        let reports = log["reports"].as_array().unwrap();
        let got: Vec<&Value> = reports.iter().map(|r| &r["first_bad_seq"]).collect();
        assert_eq!(got, bad.iter().collect::<Vec<_>>(), "{log}");
        let links = log["links"].as_array().unwrap();
        let says = |text: &str| {
            let reasons = links.iter().map(|l| l["reason"].as_str().unwrap());
            reasons.filter(|r| r.contains(text)).count()
        };
        assert_eq!(says("is in the clear"), usize::from(apart), "{log}");
        assert_eq!(says("is on two entries") > 0, sealed > 1, "{log}");
        // No made-up file has a checkpoint.
        assert_eq!(says("does not end at a checkpoint"), bad.len() - 1, "{log}");
        let kind = match bad.iter().position(|b| !b.is_null()) {
            None if apart => 3,
            None => 0,
            Some(at) => 1 + at,
        };
        seen[kind] += 1;
    }
    assert_eq!(logs.len(), MADE_UP);
    assert!(seen.iter().all(|n| *n > 20), "{seen:?}");
    assert!(seen[0] > 100, "{seen:?}");
}

/// The lines of an opened copy: a sealed entry that was opened, one that was not, a clear one as
/// an export has it, and the counts last.
#[test]
fn an_opened_copy_says_what_was_opened() {
    let log = default_log();
    let text = opened_copy(&log);
    let export = log.export(1, 11, None, &[]);
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        lines[0],
        json!({"type": "header", "format": "attenuo-audit-opened-v1", "from": 1, "to": 11,
               "exported_at": EXPORTED})
    );
    let mut unopened = Vec::new();
    let mut opened = 0;
    for ((e, line), stored) in log
        .entries
        .iter()
        .zip(&lines[1..])
        .zip(export.lines().skip(1))
    {
        let mut want: Value = serde_json::from_str(stored).unwrap();
        if e.is_sealed() {
            want["sealed"] = json!(true);
            if line.get("unopened").is_some() {
                want["unopened"] = json!("key_withdrawn");
                unopened.push(e.seq);
            } else {
                opened += 1;
                // The record itself, not what its header says.
                assert_eq!(line["record"]["id"], e.record.id.to_string());
                let who = line["record"]["originating_subject"].as_str().unwrap();
                assert!(!who.starts_with("t1:"), "{who}");
                assert!(line["record"].get("ct").is_none());
                want["record"] = line["record"].clone();
            }
        }
        assert_eq!(*line, want);
    }
    assert_eq!((opened, unopened.len()), (3, 1));
    let last = text.lines().last().unwrap();
    assert_eq!(
        last,
        r#"{"entries":11,"opened":3,"type":"end","unopened":1}"#
    );
    let end = OpenedEnd::parse(last).unwrap();
    assert_eq!((end.entries, end.opened, end.unopened), (11, 3, 1));
    for other in ["", r#"{"entries":1}"#, export.lines().last().unwrap()] {
        assert_eq!(OpenedEnd::parse(other), None, "{other}");
    }
    // The members a filter and another chain add are those of an export's header.
    let chain = ChainRef::of(&acme());
    let filter = RecordFilter {
        tool: Some("t".into()),
        ..RecordFilter::default()
    };
    let header = OpenedHeader::new(&chain, 2, 3, EXPORTED.into(), filter.clone()).line();
    let export = ExportHeader::new_in(&chain, 2, 3, EXPORTED.into()).with_filter(filter);
    let as_export = header_line(&export).replace(&export.format, OPENED_FORMAT);
    assert_eq!(header, as_export);
}

/// Everything that reads an export refuses an opened copy, in each form a file has, and says
/// what it is.
#[test]
fn an_opened_copy_is_no_evidence() {
    let log = default_log();
    let text = opened_copy(&log);
    let says = |e: attenuo_audit::AuditError| {
        let e = e.to_string();
        assert!(e.contains("opened copy of an audit log"), "{e}");
    };
    says(parse_export(&text).unwrap_err());
    says(parse_export(text.lines().next().unwrap()).unwrap_err());
    let header: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    says(parse_export(&json!({"header": header, "entries": 3}).to_string()).unwrap_err());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("opened.jsonl");
    std::fs::write(&path, &text).unwrap();
    let options = VerifyOptions::default();
    says(verify_export_file(&path, &keys(), options).unwrap_err());

    // An `Export` that no file gives, with the header of one.
    let mut export = parse_export(&log.export(1, 5, None, &[5])).unwrap();
    export.header.as_mut().unwrap().format = OPENED_FORMAT.into();
    says(verify_export(&export, &keys()).unwrap_err());
    says(verify_export_with(&export, &keys(), options).unwrap_err());
    says(verify_export_in(&ChainRef::default_chain(), &export, &keys(), options).unwrap_err());
    says(chain_of_export(&export, None).unwrap_err());
    let after = parse_export(&log.export(6, 11, None, &[11])).unwrap();
    let links = link_exports(&[&export, &after]);
    let [link] = links.as_slice() else {
        panic!("{links:?}")
    };
    assert_eq!((link.earlier, link.later), (0, 0));
    assert!(link.reason.contains("opened copy"), "{}", link.reason);
}

/// An edit that leaves an envelope breaks the chain at its entry; one that does not leave an
/// envelope is refused as the file is read.
#[test]
fn an_edited_envelope_breaks_the_chain_or_is_refused() {
    let files = files();
    for (name, seq) in [
        ("a clear record after a sealed one", 12),
        ("a clear record after encryption was turned on", 3),
        ("a clear record after a data key's record", 4),
        ("a clear record after an index key's record", 3),
        ("a tenant's clear record after a key's record", 2),
        ("encryption turned on twice", 3),
        (
            "a clear record after a store's own record of its encryption",
            5,
        ),
        (
            "a log pruned through that record, with a clear record after a key's",
            4,
        ),
        ("a tenant's envelope in the default chain", 1),
        ("an envelope of another tenant", 3),
        ("the reason altered", 5),
        ("the decision altered", 5),
        ("the time altered", 5),
        ("the id altered", 5),
        ("the data key altered", 5),
        ("the index key altered", 5),
    ] {
        let c = CASES.iter().find(|c| c.name == name).unwrap();
        let r = verdict(c, &files).unwrap();
        assert_eq!(
            (&r["ok"], &r["first_bad_seq"]),
            (&json!(false), &json!(seq)),
            "{name}: {r}"
        );
    }
    for (name, why) in [
        ("an unknown sealed form", "unknown sealed format"),
        ("sealed is null", "unknown sealed format"),
        (
            "an unknown member of the envelope",
            "not a sealed envelope: members",
        ),
        ("a tag in capitals", "not a sealed envelope: tag"),
        ("a tenant that is null", "not in canonical form"),
        ("a time in another spelling", "not a sealed envelope: at"),
        ("an id in capitals", "not a sealed envelope: id"),
        ("an unknown kind", "not a sealed envelope: kind"),
        ("an unknown decision", "not a sealed envelope: decision"),
    ] {
        let c = CASES.iter().find(|c| c.name == name).unwrap();
        let e = verdict(c, &files).unwrap_err();
        assert!(e.contains(why), "{name}: {e}");
    }
}

/// After a sealed entry, a clear record passes only when it is one of the two kinds that may
/// follow, member for member. Each record here has the hash and the link its place needs, so
/// only the rule can refuse it. Before any sealed entry every one of them passes that a store
/// writes.
#[test]
fn a_clear_record_after_a_sealed_one_is_of_a_fixed_form() {
    let log = before();
    let run = |entries: &[Value]| {
        let last = entries.last().unwrap()["seq"].as_u64().unwrap();
        let header = ExportHeader::new_in(&log.chain, 1, last, "2026-12-11T00:00:00Z".into())
            .with_sealed(true);
        let whole = json!({"header": header, "entries": entries, "checkpoints": []});
        let options = VerifyOptions {
            allow_unsigned_tail: true,
            ..Default::default()
        };
        verify_export_with(&parse_export(&whole.to_string())?, &keys(), options)
    };
    let entry = |seq: u64, prev: &str, record: &Value| {
        let hash = spec_hash(ENTRY_HASH_VERSION, seq, prev, record);
        json!({"seq": seq, "prev_hash": prev, "record": record, "entry_hash": hash})
    };
    let sealed: Vec<Value> = log
        .entries
        .iter()
        .map(|e| serde_json::to_value(e).unwrap())
        .collect();
    let mut seen = (0, 0);
    let mut started = 0;
    let mut undecoded = Vec::new();
    for (name, record, may, starts) in all_clear_records() {
        let mut entries = sealed.clone();
        entries.push(entry(4, log.hash(3), &record));
        // A key record without a member, or with one that is no such value, does not decode
        // at all.
        let Ok(r) = run(&entries) else {
            undecoded.push(name);
            continue;
        };
        assert_eq!(r.report.ok, may, "{name}");
        assert_eq!(r.report.first_bad_seq, (!may).then_some(4), "{name}");
        // The rule alone, on what a store can hold: a record that decodes to these bytes.
        let decoded: DecisionRecord = serde_json::from_value(record.clone()).unwrap();
        let whole = serde_json::to_value(&decoded).unwrap() == record;
        assert_eq!(clear_after_sealed(&decoded) && whole, may, "{name}");
        // With a clear record after it: the first is a break when no store writes it, the second
        // when the first is one that nothing else in the clear may follow.
        let first = entry(1, GENESIS_HASH, &record);
        let hash = first["entry_hash"].as_str().unwrap().to_owned();
        let next = entry(2, &hash, &serde_json::to_value(plain(2)).unwrap());
        let bad = match (whole, starts) {
            (false, _) => Some(1),
            (true, true) => Some(2),
            (true, false) => None,
        };
        let r = run(&[first, next]).unwrap().report;
        assert_eq!(r.first_bad_seq, bad, "{name}");
        started += usize::from(starts);
        if may {
            seen.0 += 1;
        } else {
            seen.1 += 1;
        }
    }
    assert!(seen.0 >= 9 && seen.1 >= 50, "{seen:?}");
    assert_eq!(started, 12);
    assert_eq!(
        undecoded,
        [
            "a key record with no node",
            "a key record with no time its key was made",
            "a key record with a day no month has as the time its key was made",
            "a key record with a number as the time its key was made",
        ]
    );
}

/// The rule holds over a whole log, not for the entry right after a sealed one only.
#[test]
fn a_clear_record_is_refused_however_long_after_a_sealed_one() {
    let mut log = before();
    log.clear(denial(4)).clear(revocation(5)).clear(denial(6));
    let verify = |log: &Log| verify_entries(log.entries.iter().cloned().map(Ok)).unwrap();
    assert!(verify(&log).ok);
    log.clear(plain(7));
    assert_eq!(verify(&log).first_bad_seq, Some(7));
}

/// The record of a key starts the rule as a sealed entry does, in one file and across files: a
/// log may begin at it after a prune. The records of an outage and those with a header only do
/// not.
#[test]
fn a_clear_record_after_the_record_of_a_key_is_a_break() {
    let keys = Keys::new("default");
    let bad = |log: &Log| {
        verify_entries(log.entries.iter().cloned().map(Ok))
            .unwrap()
            .first_bad_seq
    };
    for key in [index_record(&keys.index, 1), dek_record(&keys.dek(1), 1)] {
        let mut log = Log::new(ChainRef::default_chain());
        log.clear(key).clear(denial(2)).clear(plain(3));
        assert_eq!(bad(&log), Some(3));
        let files = [(1, 2), (3, 3)]
            .map(|(from, to)| parse_export(&log.export(from, to, None, &[to])).unwrap());
        let problems = link_exports(&[&files[0], &files[1]]);
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0]
            .reason
            .contains("encrypted from an earlier file on"));
        assert!(problems[0].reason.contains("seq 3 is in the clear"));
    }
    let mut log = Log::new(ChainRef::default_chain());
    let mut state = dek_record(&keys.dek(1), 1);
    state.tool = KEY_UNREACHABLE_TOOL.into();
    log.clear(state)
        .clear(revocation(2))
        .clear(denial(3))
        .clear(plain(4));
    assert_eq!(bad(&log), None);
}

/// Each form of a record has its own hash: an envelope under the clear construction, or a
/// clear record under the sealed one, does not hold together.
#[test]
fn a_hash_of_the_other_construction_never_matches() {
    let log = before();
    for (i, own, other) in [
        (0, ENTRY_HASH_VERSION, ENTRY_HASH_SEALED_VERSION),
        (2, ENTRY_HASH_SEALED_VERSION, ENTRY_HASH_VERSION),
    ] {
        let e = &log.entries[i];
        assert!(e.hash_matches());
        let mut v = serde_json::to_value(e).unwrap();
        let hash = |version| spec_hash(version, e.seq, &e.prev_hash, &v["record"]);
        assert_eq!(hash(own), e.entry_hash);
        let swapped = hash(other);
        v["entry_hash"] = json!(swapped);
        let read: AuditEntry = serde_json::from_value(v).unwrap();
        assert!(!read.hash_matches());
    }
}

/// An entry reads back as it was written, and says what its header says: the record's clear
/// members, tags for the names, nothing of the rest. A change of that record without the
/// envelope is found.
#[test]
fn a_sealed_entry_says_what_its_header_says() {
    let log = default_log();
    let e = &log.entries[4];
    let text = serde_json::to_string(e).unwrap();
    let back: AuditEntry = serde_json::from_str(&text).unwrap();
    assert_eq!(back, *e);
    assert_eq!(serde_json::to_string(&back).unwrap(), text);
    let envelope = e.envelope().unwrap();
    assert_eq!(e.stored_json(), envelope.to_json());
    assert_eq!(RecordEnvelope::parse(&e.stored_json()).unwrap(), *envelope);
    let whole = plain(5);
    let keys = Keys::new("default");
    let dek = keys.dek(1);
    let opener =
        OpenOnlyDek::new("default", dek.id(), material(dek.id()), &dek.commitment()).unwrap();
    assert_eq!(opener.open_record(&keys.index, envelope).unwrap(), whole);

    let r = &e.record;
    assert_eq!(*r, header_record(envelope.header()).unwrap());
    assert_eq!(
        (
            r.id,
            r.at,
            r.kind,
            &r.decision,
            &r.reason,
            &r.chain_id,
            &r.leases,
            &r.tenant
        ),
        (
            whole.id,
            whole.at,
            whole.kind,
            &whole.decision,
            &whole.reason,
            &whole.chain_id,
            &whole.leases,
            &whole.tenant
        )
    );
    assert_eq!(r.decision, Decision::Deny);
    for name in [&r.originating_subject, &r.server, &r.tool, &r.agents[0].0] {
        assert!(name.starts_with("t1:"), "{name}");
    }
    assert_eq!(r.agents.len(), whole.agents.len());
    assert_eq!(
        (
            r.chain_depth,
            r.chain_digest.as_str(),
            r.arguments_digest.as_str(),
            &r.session_id,
            r.policy_ids.len()
        ),
        (0, "", "", &None, 0)
    );
    for hidden in ["alice", "github", "create_issue", "sess-"] {
        assert!(!text.contains(hidden), "{hidden}: {text}");
    }
    let mut changed = e.clone();
    assert!(changed.hash_matches());
    changed.record.reason = "policy_allow".into();
    assert!(!changed.hash_matches());
}

/// Two files of one log: a clear record in the later one is found when the earlier one holds
/// a sealed entry, though each file verifies alone. The sealed file need not be the one right
/// before it.
#[test]
fn a_clear_start_after_a_sealed_file_does_not_link() {
    let file = |log: &Log, from, to, cps: &[u64]| {
        let export = parse_export(&log.export(from, to, None, cps)).unwrap();
        let r = verify_export_in(&log.chain, &export, &keys(), VerifyOptions::default()).unwrap();
        assert!(r.report.ok, "{r:?}");
        export
    };
    let mut log = before();
    log.clear(denial(4)).clear(denial(5)).clear(plain(6));
    let files = [
        file(&log, 1, 3, &[3]),
        file(&log, 4, 5, &[5]),
        file(&log, 6, 6, &[6]),
    ];
    let problems = link_exports(&files.iter().collect::<Vec<_>>());
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert_eq!((problems[0].earlier, problems[0].later), (1, 2));
    assert!(
        problems[0].reason.contains("seq 6 is in the clear"),
        "{problems:?}"
    );
    // Records that may follow a sealed entry link, and so does a sealed file after a clear one.
    assert!(link_exports(&[&files[0], &files[1]]).is_empty());
    let log = default_log();
    let (a, b) = (file(&log, 1, 2, &[2]), file(&log, 3, 11, &[11]));
    assert!(link_exports(&[&a, &b]).is_empty());
}

/// The record id of a sealed entry is on no other entry, in any two files or in one, whatever is
/// between them; both seqs and the id are named. Of each file the first is reported. Files with
/// no sealed entry are not looked at.
#[test]
fn a_record_id_of_a_sealed_entry_is_on_one_entry_of_all_the_files() {
    let whole = |log: &Log, from, to| {
        let export = parse_export(&log.export(from, to, None, &[to])).unwrap();
        let options = VerifyOptions {
            allow_unsigned_tail: true,
            ..Default::default()
        };
        let r = verify_export_in(&log.chain, &export, &keys(), options).unwrap();
        (export, r.report.first_bad_seq)
    };
    let links = |files: &[Export]| {
        link_exports(&files.iter().collect::<Vec<_>>())
            .into_iter()
            .map(|p| (p.earlier, p.later, p.reason))
            .collect::<Vec<_>>()
    };
    let says = |n: u64, places: &str| {
        let id = id(n);
        format!("the record id {id} of a sealed entry is on two entries: {places}")
    };
    let mut log = copied_log();
    for seq in [6, 5] {
        let envelope = log.entries[seq - 1].envelope().unwrap().clone();
        let next = AuditEntry::next_sealed_in(&log.chain, log.entries.last(), envelope).unwrap();
        log.entries.push(next);
    }
    log.clear(denial(15));
    // Seq 12 and 14 are copies of 5, and 13 is one of 6.
    let files = [(1, 5), (6, 11), (12, 12), (13, 15)].map(|(from, to)| whole(&log, from, to));
    assert!(files.iter().all(|(_, bad)| bad.is_none()));
    let files = files.map(|(export, _)| export);
    assert!(links(&files[..2]).is_empty());
    assert_eq!(
        links(&files),
        [
            (
                0,
                2,
                says(5, "seq 5 of the earlier file and seq 12 of the later one")
            ),
            (
                1,
                3,
                says(6, "seq 6 of the earlier file and seq 13 of the later one")
            ),
        ]
    );
    // Both in one file, which is not the first: its own verify finds it too.
    let (a, b) = (whole(&log, 1, 4), whole(&log, 5, 15));
    assert_eq!((a.1, b.1), (None, Some(12)));
    assert_eq!(
        links(&[a.0, b.0]),
        [(1, 1, says(5, "seq 5 and seq 12 of the file"))]
    );
    // The same ids on clear entries only.
    let mut clear = Log::new(ChainRef::default_chain());
    for n in [1, 2, 1, 2, 2] {
        clear.clear(plain(n));
    }
    let files = [(1, 3), (4, 5)].map(|(from, to)| whole(&clear, from, to));
    assert!(files.iter().all(|(_, bad)| bad.is_none()));
    assert!(links(&files.map(|(export, _)| export)).is_empty());
}

/// The writers of a file ask the same question as its readers: only a header of version 4 takes
/// a sealed entry. A header for a range with none stays as it was, byte for byte.
#[test]
fn a_header_says_whether_a_sealed_entry_may_follow() {
    let at = || "2026-12-11T00:00:00Z".to_owned();
    for (log, format, sealed) in [(default_log(), "v2", 5), (tenant_log(), "v3", 3)] {
        let old = ExportHeader::new_in(&log.chain, 1, 5, at());
        assert_eq!(old.format, format!("attenuo-audit-export-{format}"));
        assert_eq!(old.clone().with_sealed(false), old);
        let clear = &log.entries[..sealed - 1];
        assert!(old.admits(clear).is_ok());
        let e = old.admits(&log.entries).unwrap_err().to_string();
        assert!(
            e.contains(&format!("the entry at seq {sealed} is sealed"))
                && e.contains(&old.format)
                && e.contains("attenuo-audit-export-v4"),
            "{e}"
        );
        let new = old.clone().with_sealed(true);
        assert!(new.admits(&log.entries).is_ok() && new.admits(clear).is_ok());
        assert_eq!(new.chain, old.chain);
        assert_eq!(
            ExportHeader {
                format: old.format.clone(),
                ..new
            },
            old
        );
    }
}

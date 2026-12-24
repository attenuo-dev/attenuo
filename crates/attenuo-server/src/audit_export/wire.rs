//! What a sink sends: one line per record, and the body of a batch in each format.
//!
//! A record's line is the line `attenuo audit export` writes for its entry (`seq`,
//! `prev_hash`, `entry_hash`, `record`, `"type": "entry"`) with one more member, `stream`
//! ([`STREAM_FORMAT`]): the sink's name, `prev_seq` (the seq of the record the sink sent before
//! this one, 0 for its first), `dropped` on the first record after records were pruned before
//! the sink delivered them, and `omitted` (the paths removed) when the sink leaves members
//! out. RFC 8785 canonical JSON, so the bytes depend only on the values.
//!
//! With `omit_arguments` the line has no `entry_hash` or `prev_hash`: an unsalted hash over
//! the whole record would let a reader test guesses at the omitted members (rebuild the
//! record with a guessed argument, hash it, compare). It has `blinded_entry_hash` and
//! `blinded_prev_hash` instead, HMAC-SHA256 of each hash's hex text under the sink's blind key
//! ([`Blind`]), and `stream.hashes` is [`BLINDED_HASHES`]. They still link line to line, and a
//! seq sent again with other contents still shows as a different value. The hashes a record
//! carries in its own members (a single-writer acknowledgement's head hashes, the hashes of
//! the records that turn tenancy on, a result's digest, the digest of the token chain) are
//! blinded the same way and listed in `stream.blinded` ([`omit_arguments`]).
//!
//! An entry sealed under a customer-held key (ADR-0040) is shown as [`SealedAs`] says: its
//! record opened, its envelope as it is stored, or both. `stream.content` says which, and is
//! on such a line only. The hashes of the line cover the envelope, so a receiver can check
//! them against the envelope and not against an opened record. A record that a sink with
//! `omit_arguments` wanted opened and could not have is shown as the envelope's header in the
//! clear alone, without the sealed text, which holds the omitted members
//! ([`SealedAs::Header`]).

use attenuo_audit::AuditEntry;
use attenuo_core::{
    AccessInfo, ApprovalInfo, CeilingInfo, DecisionRecord, EncryptionInfo, RecordLabels,
    ResultInfo, SearchInfo, SingleWriterInfo, TenancyInfo,
};
use serde_json::{json, Map, Value};

/// The `stream.format` of every line.
pub const STREAM_FORMAT: &str = "attenuo-audit-stream-v1";

/// `stream.hashes` of a line whose hashes are blinded (`omit_arguments`).
pub const BLINDED_HASHES: &str = "blinded-hmac-sha256";

/// A sink's blind key (32 bytes, from its cursor row): never printed, zeroed on drop.
pub struct Blind(zeroize::Zeroizing<[u8; 32]>);

impl Blind {
    /// The key `key`.
    pub fn new(key: [u8; 32]) -> Self {
        Self(zeroize::Zeroizing::new(key))
    }

    /// HMAC-SHA256 of the text of `hash` under the key, in lowercase hex.
    pub fn hash(&self, hash: &str) -> String {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &self.0[..]);
        hex::encode(ring::hmac::sign(&key, hash.as_bytes()).as_ref())
    }
}

impl std::fmt::Debug for Blind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Blind([redacted])")
    }
}

/// What a [`SealedAs::Header`] line leaves out of the envelope: the sealed text and its nonce.
const SEALED_TEXT: [&str; 2] = ["ct", "nonce"];

/// HEC `source` when `splunk_source` is unset.
pub const DEFAULT_SPLUNK_SOURCE: &str = "attenuo";
/// HEC `sourcetype` when `splunk_sourcetype` is unset.
pub const DEFAULT_SPLUNK_SOURCETYPE: &str = "attenuo:audit";

/// Why the line of a sealed entry does not hold the opened record that the sink sends
/// (`stream.unopened`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unopened {
    /// The key service refuses the tenant's keys: they were withdrawn, disabled or destroyed.
    KeyWithdrawn,
    /// The entry does not open under the keys of its chain, or the key service refuses its key
    /// alone and gives the tenant's others back: the stored wrapped key may be damaged.
    NotOpened,
}

impl Unopened {
    /// The value as the line, the metric and the log write it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeyWithdrawn => "key_withdrawn",
            Self::NotOpened => "not_opened",
        }
    }
}

/// What a line shows of a sealed entry. An entry in the clear is not looked at with it.
#[derive(Clone, Copy)]
pub enum SealedAs<'a> {
    /// The record the entry holds, as `record`.
    Opened(&'a DecisionRecord),
    /// The envelope as it is stored, as `record`.
    Envelope,
    /// The envelope as `record`, and the record it holds beside it as `opened`.
    Both(&'a DecisionRecord),
    /// The envelope as `record`, where the opened record was wanted and could not be had.
    Unopened(Unopened),
    /// The same for a sink that must send the omitted members in no form: the clear header of
    /// the envelope as `record`, without the sealed text.
    Header(Unopened),
}

impl std::fmt::Debug for SealedAs<'_> {
    /// Never the opened record.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Opened(_) => f.write_str("Opened(..)"),
            Self::Envelope => f.write_str("Envelope"),
            Self::Both(_) => f.write_str("Both(..)"),
            Self::Unopened(why) => f.debug_tuple("Unopened").field(why).finish(),
            Self::Header(why) => f.debug_tuple("Header").field(why).finish(),
        }
    }
}

/// What one line says about the stream.
#[derive(Debug, Clone, Copy)]
pub struct StreamInfo<'a> {
    /// The sink's name.
    pub sink: &'a str,
    /// The seq of the record the sink sent before this one; 0 for none.
    pub prev_seq: u64,
    /// Records pruned before the sink delivered them, since `prev_seq`; 0 for none.
    pub dropped: u64,
    /// The members computed from the call's arguments are left out, and the hashes are
    /// blinded with `blind` (both left out when it is `None`).
    pub omit_arguments: bool,
    /// The sink's blind key; used only with `omit_arguments`.
    pub blind: Option<&'a Blind>,
    /// What the line shows of the entry when it is sealed.
    pub sealed: SealedAs<'a>,
}

/// What [`omit_arguments`] did to one record: the paths it removed (`stream.omitted`) and the
/// paths whose value it replaced with HMAC-SHA256 under the blind key (`stream.blinded`).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Omitted {
    /// Removed, sorted.
    pub removed: Vec<&'static str>,
    /// Blinded, sorted.
    pub blinded: Vec<&'static str>,
}

impl Omitted {
    /// Blind the hash `value` at `path` under `blind`; with no key, remove it.
    fn seal(&mut self, path: &'static str, value: &mut String, blind: Option<&Blind>) {
        match blind {
            Some(b) => {
                *value = b.hash(value);
                self.blinded.push(path);
            }
            None => self.removed.push(path),
        }
    }

    /// [`seal`](Self::seal) for a member that may be absent.
    fn seal_some(&mut self, path: &'static str, value: &mut Option<String>, blind: Option<&Blind>) {
        if let Some(v) = value {
            self.seal(path, v, blind);
        }
    }
}

/// Take out of `v` the member at the dotted `path`, when it is there.
fn remove_path(v: &mut Value, path: &str) {
    let mut at = v;
    let mut parts = path.split('.').peekable();
    while let Some(part) = parts.next() {
        let Some(obj) = at.as_object_mut() else {
            return;
        };
        if parts.peek().is_none() {
            obj.remove(part);
            return;
        }
        match obj.get_mut(part) {
            Some(next) => at = next,
            None => return,
        }
    }
}

/// The record as a sink with `omit_arguments` sends it, as JSON, and what was done to it.
///
/// Removed, whole, every member that holds or is computed from the call's arguments:
///
/// - `arguments_digest` and `approval.call_hash`: digests of the arguments, which a guess at
///   them can be checked against;
/// - `budget` whole: the counters a call charged hold amounts and counts (`used_after`,
///   `requested`, `max`), from which an argument can be read, or worked out by difference;
/// - `usage` whole: the run usage the policy saw (amounts, destinations seen, distinct
///   counts), the same;
/// - `labels.untrusted_args` whole: which arguments carried untrusted content, and where.
///
/// Blinded (HMAC-SHA256 of the hex text under `blind`, as the line's own hashes; removed when
/// there is no key): every other member that holds a hash of the chain or a digest a guess
/// could be checked against. A plain entry hash in a record would let a reader test guesses
/// at the omitted members of the record it names, as the line's own `entry_hash` would:
///
/// - `single_writer.expected_hash`, `found_hash` and `head_hash` (entry hashes), and
///   `unreadable_marker_sha256`;
/// - `tenancy.platform_genesis`, `default_head_hash`, `platform_first_hash` (chain hashes) and
///   `marker`;
/// - `result.digest`: the digest of a tool's answer, which echoes its arguments for some tools;
/// - `id_jag_ceiling.claims_digest`: the digest of ID-JAG claim values;
/// - `chain_digest`: SHA-256 of the token chain as JSON. It is not signed and covers each
///   token's capabilities and constraints, so a reader who guesses a chain (an argument limit
///   in a constraint, say) can check the guess against a plain digest.
///
/// The blind key is per tenant and sink, so a blinded hash matches only within one chain. A
/// blinded entry hash of the record's own chain (the single-writer hashes, which name heads of
/// the chain the record is in) equals the `blinded_entry_hash` of that entry's line, so a
/// receiver still links those records. The tenancy members that name another chain do not
/// match that chain's lines: `tenancy.default_head_hash` (on the platform chain's first
/// record, the head of the default chain), and `tenancy.platform_first_hash` and
/// `tenancy.platform_genesis` on the default chain's record (both of the platform chain).
/// What stays tells what happened without the values: the decision and its `reason` (a
/// `budget_exhausted` deny still says a limit refused the call), the tool, the chain's
/// subjects and depth, and the other labels. `encryption.commitment` stays too: it commits to
/// random key bytes, which no guess reaches.
///
/// Every member of the record, and of each part with a member under these rules, is named
/// below with no `..`: a member added later does not compile until it is placed under one of
/// the rules, so a new hash cannot leave in clear by default.
pub fn omit_arguments(record: &DecisionRecord, blind: Option<&Blind>) -> (Value, Omitted) {
    let mut r = record.clone();
    let mut o = Omitted::default();
    let DecisionRecord {
        id: _,
        at: _,
        kind: _,
        chain_id: _,
        decision: _,
        reason: _,
        originating_subject: _,
        agents: _,
        chain_depth: _,
        chain_digest,
        leases: _,
        server: _,
        tool: _,
        arguments_digest: _,
        session_id: _,
        policy_ids: _,
        policy_source: _,
        dpop_bound: _,
        cert_bound: _,
        decision_id: _,
        result,
        labels,
        approval,
        budget,
        usage,
        search,
        id_jag_ceiling,
        upstream_credential: _,
        single_writer,
        tenant: _,
        tenancy,
        access,
        encryption,
    } = &mut r;
    o.removed.push("arguments_digest");
    o.seal("chain_digest", chain_digest, blind);
    if budget.take().is_some() {
        o.removed.push("budget");
    }
    if usage.take().is_some() {
        o.removed.push("usage");
    }
    if let Some(ApprovalInfo {
        id: _,
        by: _,
        call_hash,
        expires_at: _,
        approver: _,
        method: _,
        outcome: _,
        presented: _,
        blocked_until: _,
    }) = approval
    {
        if call_hash.take().is_some() {
            o.removed.push("approval.call_hash");
        }
    }
    if let Some(RecordLabels {
        tainted_by: _,
        untrusted_args,
    }) = labels
    {
        if !untrusted_args.is_empty() {
            untrusted_args.clear();
            o.removed.push("labels.untrusted_args");
        }
    }
    if let Some(ResultInfo {
        digest,
        size: _,
        error: _,
        label: _,
        fingerprints: _,
    }) = result
    {
        o.seal("result.digest", digest, blind);
    }
    if let Some(CeilingInfo {
        claims: _,
        claims_digest,
    }) = id_jag_ceiling
    {
        o.seal("id_jag_ceiling.claims_digest", claims_digest, blind);
    }
    if let Some(SingleWriterInfo {
        expected_seq: _,
        expected_hash,
        found_seq: _,
        found_hash,
        latched_at: _,
        unreadable_marker_sha256,
        head_seq: _,
        head_hash,
        acknowledged_at: _,
        chain: _,
    }) = single_writer
    {
        o.seal_some("single_writer.expected_hash", expected_hash, blind);
        o.seal_some("single_writer.found_hash", found_hash, blind);
        o.seal_some(
            "single_writer.unreadable_marker_sha256",
            unreadable_marker_sha256,
            blind,
        );
        o.seal("single_writer.head_hash", head_hash, blind);
    }
    if let Some(TenancyInfo {
        step: _,
        platform_genesis,
        platform_kid: _,
        default_head_seq: _,
        default_head_hash,
        platform_first_hash,
        marker,
    }) = tenancy
    {
        o.seal("tenancy.platform_genesis", platform_genesis, blind);
        o.seal_some("tenancy.default_head_hash", default_head_hash, blind);
        o.seal_some("tenancy.platform_first_hash", platform_first_hash, blind);
        o.seal("tenancy.marker", marker, blind);
    }
    if let Some(SearchInfo {
        evaluated: _,
        permitted: _,
    }) = search
    {}
    if let Some(AccessInfo {
        tenant: _,
        reason: _,
        expires_at: _,
        tenant_record_id: _,
        platform_record_id: _,
    }) = access
    {}
    if let Some(EncryptionInfo {
        key_id: _,
        commitment: _,
        kek_backend: _,
        kek_ref: _,
        kek_version: _,
        node: _,
        epoch: _,
        made_at: _,
    }) = encryption
    {}
    let mut v = serde_json::to_value(&r).unwrap_or(Value::Null);
    for path in &o.removed {
        remove_path(&mut v, path);
    }
    o.removed.sort_unstable();
    o.blinded.sort_unstable();
    (v, o)
}

/// The line object for `entry` (not yet serialized).
///
/// With `omit_arguments` a `both` line leaves the members out of `opened`, and `stream.omitted`
/// and `stream.blinded` name its members. The envelope beside it still holds them, sealed: a
/// receiver without the key reads none, but the length of the ciphertext tells how long the
/// omitted members are together. A [`SealedAs::Header`] line holds neither, and `stream.omitted`
/// names the members of the envelope it leaves out.
pub fn line_value(entry: &AuditEntry, info: &StreamInfo<'_>) -> Value {
    let shown = |record: &DecisionRecord| {
        if info.omit_arguments {
            omit_arguments(record, info.blind)
        } else {
            (
                serde_json::to_value(record).unwrap_or(Value::Null),
                Omitted::default(),
            )
        }
    };
    // The envelope as it is stored, which the hash covers. Its clear header is not the record.
    let envelope = || serde_json::from_str(&entry.stored_json()).unwrap_or(Value::Null);
    let mut opened = None;
    let mut unopened = None;
    let (record, omitted, content) = if entry.is_sealed() {
        match info.sealed {
            SealedAs::Opened(record) => {
                let (record, omitted) = shown(record);
                (record, omitted, Some("opened"))
            }
            SealedAs::Both(record) => {
                let (record, omitted) = shown(record);
                opened = Some(record);
                (envelope(), omitted, Some("both"))
            }
            SealedAs::Envelope => (envelope(), Omitted::default(), Some("sealed")),
            SealedAs::Unopened(why) => {
                unopened = Some(why.as_str());
                (envelope(), Omitted::default(), Some("sealed"))
            }
            SealedAs::Header(why) => {
                unopened = Some(why.as_str());
                let mut header = envelope();
                for member in SEALED_TEXT {
                    remove_path(&mut header, member);
                }
                let omitted = Omitted {
                    removed: SEALED_TEXT.to_vec(),
                    blinded: Vec::new(),
                };
                (header, omitted, Some("header"))
            }
        }
    } else {
        let (record, omitted) = shown(&entry.record);
        (record, omitted, None)
    };
    let mut stream = Map::new();
    stream.insert("format".into(), json!(STREAM_FORMAT));
    stream.insert("sink".into(), json!(info.sink));
    stream.insert("prev_seq".into(), json!(info.prev_seq));
    if info.dropped > 0 {
        stream.insert("dropped".into(), json!(info.dropped));
    }
    if !omitted.removed.is_empty() {
        stream.insert("omitted".into(), json!(omitted.removed));
    }
    if !omitted.blinded.is_empty() {
        stream.insert("blinded".into(), json!(omitted.blinded));
    }
    if let Some(content) = content {
        stream.insert("content".into(), json!(content));
    }
    if let Some(why) = unopened {
        stream.insert("unopened".into(), json!(why));
    }
    let mut line = Map::new();
    line.insert("type".into(), json!("entry"));
    line.insert("seq".into(), json!(entry.seq));
    if info.omit_arguments {
        // Never the plain hashes: they would let a reader check guesses at what was omitted.
        if let Some(b) = info.blind {
            line.insert("blinded_prev_hash".into(), json!(b.hash(&entry.prev_hash)));
            line.insert(
                "blinded_entry_hash".into(),
                json!(b.hash(&entry.entry_hash)),
            );
            stream.insert("hashes".into(), json!(BLINDED_HASHES));
        }
    } else {
        line.insert("prev_hash".into(), json!(entry.prev_hash));
        line.insert("entry_hash".into(), json!(entry.entry_hash));
    }
    line.insert("record".into(), record);
    if let Some(opened) = opened {
        line.insert("opened".into(), opened);
    }
    line.insert("stream".into(), Value::Object(stream));
    Value::Object(line)
}

/// RFC 8785 text of `v`.
pub fn canonical(v: &Value) -> String {
    attenuo_core::jcs::to_string(v).expect("JSON values have a canonical form")
}

/// The webhook line for `entry`, without the newline.
pub fn webhook_line(entry: &AuditEntry, info: &StreamInfo<'_>) -> String {
    canonical(&line_value(entry, info))
}

/// The Splunk HEC fields of a sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HecFields {
    /// `index`, when set.
    pub index: Option<String>,
    /// `source`.
    pub source: String,
    /// `sourcetype`.
    pub sourcetype: String,
    /// `host`, when set.
    pub host: Option<String>,
}

/// The record's time as HEC `time`: Unix seconds, to the millisecond.
pub fn hec_time(entry: &AuditEntry) -> Value {
    let millis = entry.record.at.unix_timestamp_nanos() / 1_000_000;
    let secs = millis.div_euclid(1000);
    let frac = millis.rem_euclid(1000);
    // Written as a decimal so the value is exact, then read back as a JSON number.
    serde_json::from_str(&format!("{secs}.{frac:03}")).unwrap_or(Value::Null)
}

/// One HEC event object for `entry`: `{"event": <line>, "time", "source", "sourcetype",
/// "host"?, "index"?}`.
pub fn hec_event(entry: &AuditEntry, info: &StreamInfo<'_>, f: &HecFields) -> String {
    let mut ev = Map::new();
    ev.insert("event".into(), line_value(entry, info));
    ev.insert("time".into(), hec_time(entry));
    ev.insert("source".into(), json!(f.source));
    ev.insert("sourcetype".into(), json!(f.sourcetype));
    if let Some(h) = &f.host {
        ev.insert("host".into(), json!(h));
    }
    if let Some(i) = &f.index {
        ev.insert("index".into(), json!(i));
    }
    canonical(&Value::Object(ev))
}

#[cfg(test)]
mod tests {
    use super::*;
    use attenuo_core::{DecisionRecord, ToolCall};

    fn entry() -> AuditEntry {
        let call = ToolCall::new("bank", "send", json!({"amount": 5, "to": "bob"}));
        let r: DecisionRecord = serde_json::from_value(json!({
            "id": "00000000-0000-4000-8000-000000000001",
            "at": "2026-11-29T10:00:00.1234Z",
            "kind": "decision",
            "chain_id": "l1",
            "decision": "allow",
            "reason": "policy_allow",
            "originating_subject": "alice",
            "agents": ["agent:planner"],
            "chain_depth": 1,
            "chain_digest": "0".repeat(64),
            "leases": ["l1"],
            "server": "bank",
            "tool": "send",
            "arguments_digest": call.arguments_digest(),
            "approval": {"id": "00000000-0000-4000-8000-000000000002",
                         "call_hash": call.call_hash()},
        }))
        .unwrap();
        AuditEntry::next(None, r)
    }

    #[test]
    fn a_line_is_the_export_entry_line_plus_stream() {
        let e = entry();
        let info = StreamInfo {
            sink: "siem",
            prev_seq: 0,
            dropped: 0,
            omit_arguments: false,
            blind: None,
            sealed: SealedAs::Envelope,
        };
        let line = webhook_line(&e, &info);
        let v: Value = serde_json::from_str(&line).unwrap();
        let mut expect: Value =
            serde_json::from_str(attenuo_audit::entry_line(&e).trim_end()).unwrap();
        expect["stream"] = json!({"format": STREAM_FORMAT, "sink": "siem", "prev_seq": 0});
        assert_eq!(v, expect);
        // The record is untouched, so its hash can be recomputed.
        let back: AuditEntry = serde_json::from_value(v).unwrap();
        assert!(back.hash_matches());
        assert!(!line.contains('\n'));
    }

    /// A sealed entry goes out as the envelope that is stored, with and without
    /// `omit_arguments`: never as the record its clear header gives, which its hash does not
    /// cover.
    #[test]
    fn a_sealed_entry_goes_out_as_its_envelope() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let file = dir.join("../../testdata/sealed-logs/sealed.jsonl");
        let export = attenuo_audit::parse_export(&std::fs::read_to_string(file).unwrap()).unwrap();
        let e = export.entries.iter().find(|e| e.is_sealed()).unwrap();
        for omit_arguments in [false, true] {
            let info = StreamInfo {
                sink: "siem",
                prev_seq: 4,
                dropped: 0,
                omit_arguments,
                blind: None,
                sealed: SealedAs::Envelope,
            };
            let v: Value = serde_json::from_str(&webhook_line(e, &info)).unwrap();
            assert_eq!(canonical(&v["record"]), e.stored_json());
            assert!(v["stream"].get("omitted").is_none(), "{v}");
        }
    }

    /// A `budget_exhausted` deny with `budget.refused`, `usage` (with a user window) and
    /// `labels.untrusted_args`, and an allowed call with `budget.charged`: with
    /// `omit_arguments` none of the amounts, counts, digests or argument names is left, the
    /// line lists each removed part, and the decision, reason and `tainted_by` stay.
    #[test]
    fn omit_arguments_removes_every_member_that_holds_or_is_computed_from_them() {
        let mut v = serde_json::to_value(&entry().record).unwrap();
        v["decision"] = json!("deny");
        v["reason"] = json!("budget_exhausted");
        v["budget"] = json!({
            "refused": {"hop": 0, "cap": 1, "kind": "sum", "arg": "amount",
                        "max": 10000, "used": 9001, "requested": 4321},
            "charged": [{"hop": 0, "cap": 0, "kind": "distinct", "arg": "to",
                         "used_after": 7, "max": 9}]
        });
        v["usage"] = json!({"calls": 3, "amount": 9001, "destination_seen": true,
                            "user_window": {"hour": {"start": 1, "calls": 2, "amount": 8765}}});
        v["labels"] = json!({"tainted_by": [12],
                             "untrusted_args": [{"arg": "to", "seq": 12, "kind": "leaf"}]});
        let r: DecisionRecord = serde_json::from_value(v).unwrap();
        let e = AuditEntry::next(None, r);
        let blind = Blind::new([7; 32]);
        let info = StreamInfo {
            sink: "siem",
            prev_seq: 41,
            dropped: 3,
            omit_arguments: true,
            blind: Some(&blind),
            sealed: SealedAs::Envelope,
        };
        let line = webhook_line(&e, &info);
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            v["stream"]["omitted"],
            json!([
                "approval.call_hash",
                "arguments_digest",
                "budget",
                "labels.untrusted_args",
                "usage"
            ])
        );
        let rec = &v["record"];
        for gone in ["arguments_digest", "budget", "usage"] {
            assert!(rec.get(gone).is_none(), "{gone}: {line}");
        }
        assert!(rec["approval"].get("call_hash").is_none(), "{line}");
        assert!(rec["labels"].get("untrusted_args").is_none(), "{line}");
        assert_eq!(rec["labels"]["tainted_by"], json!([12]));
        assert_eq!(
            (&rec["decision"], &rec["reason"]),
            (&json!("deny"), &json!("budget_exhausted"))
        );
        for value in [
            "4321",
            "9001",
            "8765",
            "10000",
            "\"amount\"",
            "\"to\"",
            "used_after",
        ] {
            assert!(!line.contains(value), "{value} is still in {line}");
        }
        assert!(!line.contains(&e.record.arguments_digest), "{line}");
        let call_hash = e
            .record
            .approval
            .as_ref()
            .unwrap()
            .call_hash
            .clone()
            .unwrap();
        assert!(!line.contains(&call_hash), "{line}");
        // Nor the plain hashes: the blinded ones, under their own names, and the marker.
        // (The first entry's `prev_hash` is all zeros, as is this record's `chain_digest`.)
        assert!(!line.contains(&e.entry_hash), "{line}");
        assert!(!line.contains(&e.record.chain_digest), "{line}");
        assert_eq!(rec["chain_digest"], blind.hash(&e.record.chain_digest));
        assert_eq!(v["stream"]["blinded"], json!(["chain_digest"]), "{line}");
        assert!(v.get("entry_hash").is_none() && v.get("prev_hash").is_none());
        assert_eq!(v["blinded_entry_hash"], blind.hash(&e.entry_hash));
        assert_eq!(v["blinded_prev_hash"], blind.hash(&e.prev_hash));
        assert_eq!(v["stream"]["hashes"], BLINDED_HASHES);
        assert_eq!(v["stream"]["dropped"], 3);
        assert_eq!(v["stream"]["prev_seq"], 41);

        // Without the option the record is whole and nothing is listed.
        let whole = webhook_line(
            &e,
            &StreamInfo {
                omit_arguments: false,
                ..info
            },
        );
        let w: Value = serde_json::from_str(&whole).unwrap();
        assert!(w["stream"].get("omitted").is_none());
        assert!(w["stream"].get("hashes").is_none());
        assert_eq!(w["entry_hash"], e.entry_hash);
        assert_eq!(w["record"]["budget"]["refused"]["requested"], 4321);
        assert!(w["stream"].get("blinded").is_none(), "{whole}");
        assert_eq!(w["record"]["chain_digest"], json!(e.record.chain_digest));
        // A record with none of those members lists only what it had.
        let mut bare = entry().record;
        bare.approval = None;
        let (_, o) = omit_arguments(&bare, Some(&blind));
        assert_eq!(
            o,
            Omitted {
                removed: vec!["arguments_digest"],
                blinded: vec!["chain_digest"]
            }
        );
    }

    /// A member that may be absent and is absent is neither blinded nor removed, so
    /// `stream.blinded` and `stream.omitted` name only what the record had: a single-writer
    /// acknowledgement of an unreadable marker has no expected or found head, and each tenancy
    /// record has only one of the two cross-chain hashes.
    #[test]
    fn an_absent_hash_member_is_not_listed() {
        let mut r = full_record(attenuo_core::RecordKind::Decision, &six_hashes());
        let sw = r.single_writer.as_mut().unwrap();
        sw.expected_hash = None;
        sw.found_hash = None;
        sw.unreadable_marker_sha256 = None;
        let t = r.tenancy.as_mut().unwrap();
        t.default_head_hash = None;
        t.platform_first_hash = None;
        let blind = Blind::new([5; 32]);
        let (_, o) = omit_arguments(&r, Some(&blind));
        assert_eq!(
            o.blinded,
            vec![
                "chain_digest",
                "id_jag_ceiling.claims_digest",
                "result.digest",
                "single_writer.head_hash",
                "tenancy.marker",
                "tenancy.platform_genesis",
            ]
        );
        let (_, keyless) = omit_arguments(&r, None);
        for absent in [
            "single_writer.expected_hash",
            "single_writer.found_hash",
            "single_writer.unreadable_marker_sha256",
            "tenancy.default_head_hash",
            "tenancy.platform_first_hash",
        ] {
            assert!(!keyless.removed.contains(&absent), "{absent}");
        }
        assert!(keyless.blinded.is_empty());
    }

    /// The attack on an unsalted hash: a reader of an `omit_arguments` line guesses the
    /// arguments, puts back the members they make, hashes the rebuilt record and compares.
    /// Even given the true `prev_hash` and `chain_digest` (which the line does not carry), no guess can be
    /// checked against the line without the blind key: the line has no value any guess hashes
    /// to. With the key (which a receiver does not have) the right guess does match, so the
    /// check is not vacuous.
    #[test]
    fn guessing_omitted_arguments_fails_without_the_blind_key() {
        let e = entry();
        let blind = Blind::new([42; 32]);
        let info = StreamInfo {
            sink: "siem",
            prev_seq: 0,
            dropped: 0,
            omit_arguments: true,
            blind: Some(&blind),
            sealed: SealedAs::Envelope,
        };
        let line: Value = serde_json::from_str(&webhook_line(&e, &info)).unwrap();
        let text = line.to_string();
        let mut guesses = Vec::new();
        for amount in [1, 2, 3, 4, 5, 10] {
            for to in ["alice", "bob", "carol", "dave", "erin"] {
                guesses.push(json!({"amount": amount, "to": to}));
            }
        }
        let mut matched_with_key = 0;
        for g in &guesses {
            let call = ToolCall::new("bank", "send", g.clone());
            let mut rebuilt = line["record"].clone();
            rebuilt["arguments_digest"] = json!(call.arguments_digest());
            rebuilt["approval"]["call_hash"] = json!(call.call_hash());
            // The attacker's best case: the real chain digest, which the line blinds too.
            rebuilt["chain_digest"] = json!(e.record.chain_digest);
            let r: DecisionRecord = serde_json::from_value(rebuilt).unwrap();
            // The attacker's best case: the real predecessor hash.
            let candidate = AuditEntry::next(None, r);
            assert_eq!(candidate.prev_hash, e.prev_hash);
            assert!(
                !text.contains(&candidate.entry_hash),
                "a guess is checkable without the key: {g}"
            );
            if line["blinded_entry_hash"] == blind.hash(&candidate.entry_hash) {
                matched_with_key += 1;
                assert_eq!(g, &json!({"amount": 5, "to": "bob"}));
            }
        }
        assert_eq!(guesses.len(), 30);
        assert_eq!(matched_with_key, 1, "with the key the right guess matches");
        // Another key gives other values: the receiver of one sink learns nothing for another.
        let other = Blind::new([43; 32]);
        assert_ne!(line["blinded_entry_hash"], other.hash(&e.entry_hash));
        assert_eq!(format!("{blind:?}"), "Blind([redacted])");
    }

    /// Every 64-hex run in `text`.
    fn hex64(text: &str) -> Vec<String> {
        let b = text.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            let start = i;
            while i < b.len() && b[i].is_ascii_hexdigit() {
                i += 1;
            }
            if i - start == 64 {
                out.push(text[start..i].to_owned());
            }
            i += 1;
        }
        out
    }

    /// Two entry hashes (of [`entry`] and the one after it), and digests of guessable values.
    fn six_hashes() -> Vec<String> {
        let first = entry();
        let second = AuditEntry::next(Some(&first), entry().record);
        vec![
            first.entry_hash,
            second.entry_hash,
            attenuo_core::digest::sha256_json(&json!({"echo": 5})),
            attenuo_core::digest::sha256_json(&json!({"scope": "read"})),
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b"marker")),
            "cd".repeat(32),
        ]
    }

    /// A record of `kind` with every optional member set, each digest member holding a hash of
    /// the chain (`hashes`: the entry hashes before it, and digests of guessable values).
    fn full_record(kind: attenuo_core::RecordKind, hashes: &[String]) -> DecisionRecord {
        let call = ToolCall::new("bank", "send", json!({"amount": 5, "to": "bob"}));
        serde_json::from_value(json!({
            "id": "00000000-0000-4000-8000-000000000003",
            "at": "2026-11-29T10:00:01Z",
            "kind": kind.as_str(),
            "chain_id": "l1",
            "decision": "allow",
            "reason": "admin_action",
            "originating_subject": "alice",
            "agents": ["agent:planner"],
            "chain_depth": 1,
            "chain_digest": "ab".repeat(32),
            "leases": ["l1"],
            "server": "bank",
            "tool": "admin.audit.single_writer.acknowledge",
            "arguments_digest": call.arguments_digest(),
            "session_id": "s1",
            "policy_ids": ["p1"],
            "policy_source": "platform",
            "dpop_bound": true,
            "cert_bound": true,
            "decision_id": "00000000-0000-4000-8000-000000000001",
            "result": {"digest": hashes[2], "size": 3, "error": true, "label": "untrusted",
                       "fingerprints": 1},
            "labels": {"tainted_by": [1],
                       "untrusted_args": [{"arg": "to", "seq": 1, "kind": "leaf"}]},
            "approval": {"id": "00000000-0000-4000-8000-000000000002",
                         "call_hash": call.call_hash()},
            "budget": {"refused": {"hop": 0, "cap": 1, "kind": "sum", "arg": "amount",
                                   "max": 10, "used": 9, "requested": 4}},
            "usage": {"calls": 3, "amount": 9, "destination_seen": true},
            "search": {"evaluated": 2, "permitted": 1},
            "id_jag_ceiling": {"claims": ["scope"], "claims_digest": hashes[3]},
            "upstream_credential": "bearer",
            "single_writer": {"expected_seq": 1, "expected_hash": hashes[0],
                              "found_seq": 2, "found_hash": hashes[1],
                              "latched_at": "2026-11-29T10:00:00Z",
                              "unreadable_marker_sha256": hashes[4],
                              "head_seq": 2, "head_hash": hashes[1],
                              "acknowledged_at": "2026-11-29T10:00:01Z", "chain": "acme"},
            "tenant": "acme",
            "tenancy": {"step": "default_mark", "platform_genesis": hashes[5],
                        "platform_kid": "kid-1", "default_head_seq": 2,
                        "default_head_hash": hashes[1], "platform_first_hash": hashes[0],
                        "marker": hashes[4]},
            "access": {"tenant": "acme", "reason": "ticket 7",
                       "expires_at": "2026-11-29T11:00:00Z",
                       "tenant_record_id": "00000000-0000-4000-8000-000000000004",
                       "platform_record_id": "00000000-0000-4000-8000-000000000005"},
        }))
        .unwrap()
    }

    /// With `omit_arguments` no plain hash of the chain, and no plain digest a guess could be
    /// checked against, leaves in any record kind: not the line's own hashes, and not the ones
    /// a record carries in its members (a single-writer acknowledgement's expected, found and
    /// head hashes, the hashes of the records that turn tenancy on, a result's digest, an
    /// ID-JAG ceiling's digest, the token chain's digest). Every 64-hex value left in the
    /// line is the HMAC of a hash under the sink's blind key. A blinded head hash of the same
    /// chain is the blinded entry hash of the head's own line, so a receiver still links an
    /// acknowledgement to the records it names.
    #[test]
    fn an_omitted_line_carries_no_plain_chain_hash_in_any_record_kind() {
        let blind = Blind::new([9; 32]);
        let first = entry();
        let second = AuditEntry::next(Some(&first), entry().record);
        let hashes = six_hashes();
        let info = StreamInfo {
            sink: "siem",
            prev_seq: 2,
            dropped: 0,
            omit_arguments: true,
            blind: Some(&blind),
            sealed: SealedAs::Envelope,
        };
        let head_line: Value = serde_json::from_str(&webhook_line(&second, &info)).unwrap();
        for kind in attenuo_core::RecordKind::ALL {
            let e = AuditEntry::next(Some(&second), full_record(kind, &hashes));
            let line = webhook_line(&e, &info);
            let mut plain = hashes.clone();
            plain.extend([e.entry_hash.clone(), e.prev_hash.clone()]);
            plain.push(e.record.arguments_digest.clone());
            plain.push(e.record.chain_digest.clone());
            for h in &plain {
                assert!(!line.contains(h.as_str()), "{kind}: plain {h} in {line}");
            }
            let blinded: Vec<String> = plain.iter().map(|h| blind.hash(h)).collect();
            for found in hex64(&line) {
                assert!(
                    blinded.contains(&found),
                    "{kind}: {found} is not blinded in {line}"
                );
            }
            let v: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(
                v["record"]["single_writer"]["head_hash"], head_line["blinded_entry_hash"],
                "{kind}: {line}"
            );
            assert_eq!(v["record"]["single_writer"]["head_seq"], 2);
            assert_eq!(v["record"]["tenancy"]["platform_kid"], "kid-1");
            let blinded = [
                "chain_digest",
                "id_jag_ceiling.claims_digest",
                "result.digest",
                "single_writer.expected_hash",
                "single_writer.found_hash",
                "single_writer.head_hash",
                "single_writer.unreadable_marker_sha256",
                "tenancy.default_head_hash",
                "tenancy.marker",
                "tenancy.platform_first_hash",
                "tenancy.platform_genesis",
            ];
            assert_eq!(v["stream"]["blinded"], json!(blinded), "{kind}");
            // With no key, each of them is removed instead, and listed as removed.
            let keyless = webhook_line(
                &e,
                &StreamInfo {
                    blind: None,
                    ..info
                },
            );
            for h in &plain {
                assert!(
                    !keyless.contains(h.as_str()),
                    "{kind}: plain {h} in {keyless}"
                );
            }
            let w: Value = serde_json::from_str(&keyless).unwrap();
            assert!(w["stream"].get("blinded").is_none(), "{keyless}");
            let removed = w["stream"]["omitted"].as_array().unwrap();
            for path in blinded {
                assert!(removed.contains(&json!(path)), "{kind}: {path}: {keyless}");
            }
        }
    }

    #[test]
    fn a_hec_event_carries_the_line_and_the_time_in_seconds() {
        let e = entry();
        let info = StreamInfo {
            sink: "splunk",
            prev_seq: 0,
            dropped: 0,
            omit_arguments: false,
            blind: None,
            sealed: SealedAs::Envelope,
        };
        let f = HecFields {
            index: Some("security".into()),
            source: DEFAULT_SPLUNK_SOURCE.into(),
            sourcetype: DEFAULT_SPLUNK_SOURCETYPE.into(),
            host: None,
        };
        let v: Value = serde_json::from_str(&hec_event(&e, &info, &f)).unwrap();
        assert_eq!(v["time"].as_f64(), Some(1_795_946_400.123));
        assert_eq!(v["source"], "attenuo");
        assert_eq!(v["sourcetype"], "attenuo:audit");
        assert_eq!(v["index"], "security");
        assert!(v.get("host").is_none());
        assert_eq!(v["event"]["seq"], 1);
        assert_eq!(v["event"]["stream"]["sink"], "splunk");
    }
}

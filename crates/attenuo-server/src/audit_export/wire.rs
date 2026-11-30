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
//! seq sent again with other contents still shows as a different value.

use attenuo_audit::AuditEntry;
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

/// HEC `source` when `splunk_source` is unset.
pub const DEFAULT_SPLUNK_SOURCE: &str = "attenuo";
/// HEC `sourcetype` when `splunk_sourcetype` is unset.
pub const DEFAULT_SPLUNK_SOURCETYPE: &str = "attenuo:audit";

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
}

/// Remove from a record (as JSON) every member that holds or is computed from the call's
/// arguments, and return the paths removed, for `stream.omitted`:
///
/// - `arguments_digest` and `approval.call_hash`: digests of the arguments, which a guess at
///   them can be checked against;
/// - `budget` whole: the counters a call charged hold amounts and counts (`used_after`,
///   `requested`, `max`), from which an argument can be read, or worked out by difference;
/// - `usage` whole: the run usage the policy saw (amounts, destinations seen, distinct
///   counts), the same;
/// - `labels.untrusted_args` whole: which arguments carried untrusted content, and where.
///
/// What stays tells what happened without the values: the decision and its `reason` (a
/// `budget_exhausted` deny still says a limit refused the call), the tool, the chain and
/// the other labels.
pub fn omit_arguments(record: &mut Value) -> Vec<&'static str> {
    let mut removed = Vec::new();
    let Some(obj) = record.as_object_mut() else {
        return removed;
    };
    for key in ["arguments_digest", "budget", "usage"] {
        if obj.remove(key).is_some() {
            removed.push(key);
        }
    }
    if let Some(Value::Object(a)) = obj.get_mut("approval") {
        if a.remove("call_hash").is_some() {
            removed.push("approval.call_hash");
        }
    }
    if let Some(Value::Object(l)) = obj.get_mut("labels") {
        if l.remove("untrusted_args").is_some() {
            removed.push("labels.untrusted_args");
        }
    }
    removed.sort_unstable();
    removed
}

/// The line object for `entry` (not yet serialized).
pub fn line_value(entry: &AuditEntry, info: &StreamInfo<'_>) -> Value {
    let mut record = serde_json::to_value(&entry.record).unwrap_or(Value::Null);
    let omitted = if info.omit_arguments {
        omit_arguments(&mut record)
    } else {
        Vec::new()
    };
    let mut stream = Map::new();
    stream.insert("format".into(), json!(STREAM_FORMAT));
    stream.insert("sink".into(), json!(info.sink));
    stream.insert("prev_seq".into(), json!(info.prev_seq));
    if info.dropped > 0 {
        stream.insert("dropped".into(), json!(info.dropped));
    }
    if !omitted.is_empty() {
        stream.insert("omitted".into(), json!(omitted));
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
        // A record with none of those members lists only what it had.
        let mut bare = json!({"arguments_digest": "x"});
        assert_eq!(omit_arguments(&mut bare), vec!["arguments_digest"]);
    }

    /// The attack on an unsalted hash: a reader of an `omit_arguments` line guesses the
    /// arguments, puts back the members they make, hashes the rebuilt record and compares.
    /// Even given the true `prev_hash` (which the line does not carry), no guess can be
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

    #[test]
    fn a_hec_event_carries_the_line_and_the_time_in_seconds() {
        let e = entry();
        let info = StreamInfo {
            sink: "splunk",
            prev_seq: 0,
            dropped: 0,
            omit_arguments: false,
            blind: None,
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

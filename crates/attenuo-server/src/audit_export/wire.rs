//! What a sink sends: one line per record, and the body of a batch in each format.
//!
//! A record's line is the line `attenuo audit export` writes for its entry (`seq`,
//! `prev_hash`, `entry_hash`, `record`, `"type": "entry"`) with one more member, `stream`
//! ([`STREAM_FORMAT`]): the sink's name, `prev_seq` (the seq of the record the sink sent before
//! this one, 0 for its first), `dropped` on the first record after records were pruned before
//! the sink delivered them, and `omitted` when the sink leaves members out. RFC 8785 canonical
//! JSON, so the bytes depend only on the values.

use attenuo_audit::AuditEntry;
use serde_json::{json, Map, Value};

/// The `stream.format` of every line.
pub const STREAM_FORMAT: &str = "attenuo-audit-stream-v1";

/// HEC `source` when `splunk_source` is unset.
pub const DEFAULT_SPLUNK_SOURCE: &str = "attenuo";
/// HEC `sourcetype` when `splunk_sourcetype` is unset.
pub const DEFAULT_SPLUNK_SOURCETYPE: &str = "attenuo:audit";

/// What one line says about the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamInfo<'a> {
    /// The sink's name.
    pub sink: &'a str,
    /// The seq of the record the sink sent before this one; 0 for none.
    pub prev_seq: u64,
    /// Records pruned before the sink delivered them, since `prev_seq`; 0 for none.
    pub dropped: u64,
    /// The members computed from the call's arguments are left out.
    pub omit_arguments: bool,
}

/// Remove every member of a record (as JSON) computed from the call's arguments:
/// `arguments_digest`, `approval.call_hash`, and the argument names in
/// `labels.untrusted_args` and `budget` (`charged[].arg`, `refused.arg`).
pub fn omit_arguments(record: &mut Value) {
    let Some(obj) = record.as_object_mut() else {
        return;
    };
    obj.remove("arguments_digest");
    if let Some(Value::Object(a)) = obj.get_mut("approval") {
        a.remove("call_hash");
    }
    if let Some(Value::Object(l)) = obj.get_mut("labels") {
        if let Some(Value::Array(args)) = l.get_mut("untrusted_args") {
            for a in args.iter_mut().filter_map(Value::as_object_mut) {
                a.remove("arg");
            }
        }
    }
    if let Some(Value::Object(b)) = obj.get_mut("budget") {
        if let Some(Value::Array(charged)) = b.get_mut("charged") {
            for c in charged.iter_mut().filter_map(Value::as_object_mut) {
                c.remove("arg");
            }
        }
        if let Some(Value::Object(r)) = b.get_mut("refused") {
            r.remove("arg");
        }
    }
}

/// The line object for `entry` (not yet serialized).
pub fn line_value(entry: &AuditEntry, info: &StreamInfo<'_>) -> Value {
    let mut record = serde_json::to_value(&entry.record).unwrap_or(Value::Null);
    if info.omit_arguments {
        omit_arguments(&mut record);
    }
    let mut stream = Map::new();
    stream.insert("format".into(), json!(STREAM_FORMAT));
    stream.insert("sink".into(), json!(info.sink));
    stream.insert("prev_seq".into(), json!(info.prev_seq));
    if info.dropped > 0 {
        stream.insert("dropped".into(), json!(info.dropped));
    }
    if info.omit_arguments {
        stream.insert("omitted".into(), json!(["arguments"]));
    }
    json!({
        "type": "entry",
        "seq": entry.seq,
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
        "record": record,
        "stream": Value::Object(stream),
    })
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

    #[test]
    fn omit_arguments_removes_every_member_computed_from_them() {
        let e = entry();
        let digest = e.record.arguments_digest.clone();
        let call_hash = e
            .record
            .approval
            .as_ref()
            .unwrap()
            .call_hash
            .clone()
            .unwrap();
        let info = StreamInfo {
            sink: "siem",
            prev_seq: 41,
            dropped: 3,
            omit_arguments: true,
        };
        let line = webhook_line(&e, &info);
        assert!(!line.contains(&digest), "{line}");
        assert!(!line.contains(&call_hash), "{line}");
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["stream"]["omitted"], json!(["arguments"]));
        assert_eq!(v["stream"]["dropped"], 3);
        assert_eq!(v["stream"]["prev_seq"], 41);

        let mut budget = json!({
            "budget": {"charged": [{"arg": "amount", "hop": 0}], "refused": {"arg": "to"}},
            "labels": {"untrusted_args": [{"arg": "to", "kind": "matched"}]}
        });
        omit_arguments(&mut budget);
        assert!(!budget.to_string().contains("\"arg\""), "{budget}");
    }

    #[test]
    fn a_hec_event_carries_the_line_and_the_time_in_seconds() {
        let e = entry();
        let info = StreamInfo {
            sink: "splunk",
            prev_seq: 0,
            dropped: 0,
            omit_arguments: false,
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

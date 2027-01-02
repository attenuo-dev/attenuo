//! Sinks of a chain whose records are stored sealed (ADR-0040): what `content` sends, and what
//! a sink does when a key cannot be had, was withdrawn, or opens nothing. The log is a real
//! store file sealed through the test keys of `attenuo_audit::record_seal::testing`, for the
//! default tenant and the tenant `acme`; no config reaches this yet. What a sink sends, waits for
//! and sends unopened is checked on a Postgres store too (`postgres_tests.rs`).

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc;

use attenuo_audit::record_seal::testing::{unavailable, TestRecordSealer, TestRecordSealing};
use attenuo_audit::record_seal::ChainKeyRecords;
use attenuo_audit::sealed_log::header_only_denial;
use attenuo_audit::{AuditStore, SqliteAudit, SqliteLeaseStore, TenantScoped};
use attenuo_core::ToolCall;
use attenuo_proxy::testing::{spawn_router, Spawned};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use serde_json::{json, Value};

use super::*;
use crate::encryption::record_sealer_tests::TwoKeys;
use crate::tenancy::egress::{Egress, EgressAllow};

#[cfg(feature = "postgres")]
mod postgres_tests;

const CONTENTS: [ExportContent; 3] = [
    ExportContent::Opened,
    ExportContent::Sealed,
    ExportContent::Both,
];

fn dt() -> TenantId {
    TenantId::default_tenant()
}

fn acme() -> TenantId {
    TenantId::parse("acme").unwrap()
}

/// A tenant whose chain is in the clear.
fn globex() -> TenantId {
    TenantId::parse("globex").unwrap()
}

/// Long enough not to be in a hash or a ciphertext by chance.
const AMOUNT: u64 = 7_000_000_000;

/// A decision with every kind of member `omit_arguments` looks at that a decision can have.
fn record(i: u64) -> DecisionRecord {
    let call = ToolCall::new("bank", "send", json!({"amount": AMOUNT + i, "to": "bob"}));
    let mut r: DecisionRecord = serde_json::from_value(json!({
        "id": uuid::Uuid::new_v4(),
        "at": "2026-12-20T10:00:00.1234Z",
        "kind": if i.is_multiple_of(2) { "tool_result" } else { "decision" },
        "chain_id": "l1",
        "decision": "allow",
        "reason": "policy_allow",
        "originating_subject": "user:mallory",
        "agents": ["agent:planner"],
        "chain_depth": 1,
        "chain_digest": attenuo_core::digest::sha256_json(&json!({"chain": i})),
        "leases": ["l1"],
        "server": "bank",
        "tool": "send",
        "arguments_digest": call.arguments_digest(),
        "approval": {"id": uuid::Uuid::new_v4(), "call_hash": call.call_hash()},
        "result": {"digest": attenuo_core::digest::sha256_json(&json!({"echo": i})), "size": 9, "error": false, "label": "untrusted", "fingerprints": 1},
        "usage": {"calls": 3, "amount": AMOUNT + i, "destination_seen": true},
        "labels": {"tainted_by": [1], "untrusted_args": [{"arg": "to", "seq": 1, "kind": "leaf"}], "untrusted_args_left_out": 2},
    }))
    .unwrap();
    // Of now, so that no sink lags by the age of a record.
    r.at = OffsetDateTime::now_utc();
    r
}

/// A denial that is stored in the clear after sealed entries.
fn denial() -> DecisionRecord {
    header_only_denial(
        RecordKind::Decision,
        Some("l1".into()),
        Vec::new(),
        uuid::Uuid::new_v4(),
        OffsetDateTime::now_utc(),
    )
}

/// Run `sinks` over `chain`, the chain of `t`, as a start of the server or of the tenant does.
fn start_over(
    chain: &Arc<dyn TenantAuditStore>,
    t: &TenantId,
    sinks: &[ExportSinkConfig],
    metrics: &Arc<Metrics>,
) -> AuditExport {
    let prepared = if t.is_default() {
        Prepared::from_config(sinks, |_| None)
    } else {
        let allow = EgressAllow::parse(&["127.0.0.0/8".to_owned()]).unwrap();
        Prepared::for_tenant(sinks, t.clone(), Egress::new(allow))
    };
    let clock = attenuo_core::clock::system_clock();
    let running = prepared
        .unwrap()
        .start(chain, metrics.clone(), clock, None, true);
    running.unwrap().expect("a sink runs")
}

/// A store, a file unless it says otherwise, with the keys of the default tenant and of `acme`.
struct Bed<S = SqliteAudit> {
    dir: tempfile::TempDir,
    log: Arc<S>,
    sealing: Arc<TestRecordSealing>,
    metrics: Arc<Metrics>,
    /// The handles its sinks run over, which hold them weakly.
    held: Mutex<Vec<Arc<dyn TenantAuditStore>>>,
    /// What removes the store when it goes, after the handles above.
    _schema: Option<Box<dyn std::any::Any>>,
}

impl Bed {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.sqlite");
        drop(SqliteAudit::open(&path).unwrap());
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'")
            .unwrap();
        attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
        let log = Arc::new(SqliteAudit::open(&path).unwrap());
        let rows = SqliteLeaseStore::open(&path).unwrap();
        let of: Arc<dyn ChainKeyRecords> = log.clone();
        let sealing = TestRecordSealing::new(&[dt(), acme()], &rows, Arc::downgrade(&of));
        log.set_record_sealing(sealing.clone()).unwrap();
        Self {
            dir,
            log,
            sealing,
            metrics: Metrics::new(),
            held: Mutex::default(),
            _schema: None,
        }
    }
}

impl<S: AuditStore + 'static> Bed<S> {
    /// The chain of `t`, as its sinks reach it.
    fn chain(&self, t: &TenantId) -> Arc<dyn TenantAuditStore> {
        Arc::new(TenantScoped::new(t.clone(), self.log.clone()))
    }

    fn sealer(&self, t: &TenantId) -> &Arc<TestRecordSealer> {
        self.sealing.sealer(t)
    }

    /// Append `records` to the chain of `t`; what the chain holds of them.
    fn append(&self, t: &TenantId, records: impl IntoIterator<Item = DecisionRecord>) {
        for r in records {
            self.chain(t).append(r).unwrap();
        }
    }

    fn entries(&self, t: &TenantId) -> Vec<AuditEntry> {
        self.chain(t).range(1, 1000).unwrap()
    }

    fn head(&self, t: &TenantId) -> u64 {
        self.chain(t).export_head().unwrap()
    }

    fn delivered(&self, t: &TenantId, sink: &str) -> u64 {
        let cursor = self.chain(t).export_cursor(sink).unwrap();
        cursor.map_or(0, |c| c.delivered_seq)
    }

    /// [`start_over`] the chain of `t`.
    fn start(&self, t: &TenantId, sinks: &[ExportSinkConfig]) -> AuditExport {
        let chain = self.chain(t);
        self.held.lock().unwrap().push(chain.clone());
        start_over(&chain, t, sinks, &self.metrics)
    }

    /// The samples of the count of records that went out unopened.
    fn unopened(&self) -> Vec<String> {
        let text = self.metrics.render();
        let of = |l: &&str| l.starts_with("attenuo_audit_export_unopened_records_total{");
        text.lines().filter(of).map(str::to_owned).collect()
    }
}

/// A receiver of both formats.
struct Hook {
    failing: AtomicBool,
    attempts: AtomicUsize,
    /// The bodies refused, and the ones accepted, with their path.
    refused: Mutex<Vec<(String, Bytes)>>,
    accepted: Mutex<Vec<(String, Bytes)>>,
}

impl Hook {
    async fn new() -> (Arc<Self>, Spawned) {
        let hook = Arc::new(Self {
            failing: AtomicBool::new(false),
            attempts: AtomicUsize::new(0),
            refused: Mutex::default(),
            accepted: Mutex::default(),
        });
        let app = axum::Router::new()
            .route("/{sink}", post(take))
            .with_state(hook.clone());
        (hook, spawn_router(app).await.unwrap())
    }

    /// The lines `sink` had accepted, in order, out of their HEC events.
    fn lines(&self, sink: &str) -> Vec<Value> {
        let got = self.accepted.lock().unwrap();
        let bodies = got.iter().filter(|(s, _)| s == sink);
        bodies
            .flat_map(|(_, b)| lines_of(b))
            .map(|mut l| match l.get_mut("event") {
                Some(line) => line.take(),
                None => l,
            })
            .collect()
    }
}

async fn take(
    State(hook): State<Arc<Hook>>,
    axum::extract::Path(sink): axum::extract::Path<String>,
    body: Bytes,
) -> (StatusCode, &'static str) {
    hook.attempts.fetch_add(1, Ordering::SeqCst);
    let failing = hook.failing.load(Ordering::SeqCst);
    let to = if failing {
        &hook.refused
    } else {
        &hook.accepted
    };
    to.lock().unwrap().push((sink, body));
    if failing {
        (StatusCode::SERVICE_UNAVAILABLE, "")
    } else {
        (StatusCode::OK, r#"{"text":"Success","code":0}"#)
    }
}

fn lines_of(body: &[u8]) -> Vec<Value> {
    let text = std::str::from_utf8(body).unwrap();
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn seqs(lines: &[Value]) -> Vec<u64> {
    lines.iter().map(|l| l["seq"].as_u64().unwrap()).collect()
}

/// Wait for `f`, polling, at most 20 seconds.
async fn until(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A sink `name` of `content`, quick to poll and to try again.
fn sink(rx: &Spawned, name: &str, content: ExportContent) -> ExportSinkConfig {
    let url = rx.url(&format!("/{name}"));
    let mut s = ExportSinkConfig::new(name, ExportFormat::Webhook, url);
    s.content = content;
    s.poll_interval_ms = 10;
    s.initial_backoff_ms = 5;
    s.max_backoff_seconds = 1;
    s
}

/// `line` without its hashes and `stream.content`.
fn without_hashes(line: &Value) -> Value {
    let mut line = line.clone();
    let o = line.as_object_mut().unwrap();
    for hash in [
        "entry_hash",
        "prev_hash",
        "blinded_entry_hash",
        "blinded_prev_hash",
    ] {
        o.remove(hash);
    }
    o["stream"].as_object_mut().unwrap().remove("content");
    line
}

/// Every `content`, in both formats, with and without `omit_arguments`, on the default chain
/// and a tenant's: a record in the clear goes out as ever, and a sealed one as the sink says.
#[tokio::test]
async fn each_content_shows_a_sealed_record_as_it_says() {
    each_content_is_shown(&Bed::new()).await;
}

async fn each_content_is_shown<S: AuditStore + 'static>(bed: &Bed<S>) {
    let (hook, rx) = Hook::new().await;
    let token = bed.dir.path().join("hec-token");
    std::fs::write(&token, "t".repeat(20)).unwrap();
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    for t in [dt(), acme()] {
        let mut records: Vec<_> = (0..4).map(record).collect();
        records.insert(2, denial());
        bed.append(&t, records.clone());
        for r in &mut records {
            r.tenant = (!t.is_default()).then(|| t.to_string());
        }
        // The records of the two keys come first.
        let entries = bed.entries(&t);
        let sealed: Vec<bool> = entries.iter().map(AuditEntry::is_sealed).collect();
        assert_eq!(sealed, [false, false, true, true, false, true, true]);

        let mut sinks = Vec::new();
        for content in CONTENTS {
            for hec in [false, true] {
                for omit in [false, true] {
                    let name = format!("{t}-{}-{hec}-{omit}", content.as_str());
                    let mut s = sink(&rx, &name, content);
                    if hec {
                        s.format = ExportFormat::SplunkHec;
                        s.token_path = Some(token.clone());
                    }
                    s.omit_arguments = omit;
                    sinks.push(s);
                }
            }
        }
        let _running = bed.start(&t, &sinks);
        for s in &sinks {
            let at = &s.name;
            until(at, || hook.lines(at).len() == entries.len()).await;
            let key = bed.chain(&t).export_blind_key(at).unwrap().unwrap();
            let blind = Blind::new(key);
            for (i, (e, line)) in entries.iter().zip(hook.lines(at)).enumerate() {
                let stream = &line["stream"];
                assert_eq!(line["seq"], e.seq, "{at}");
                assert_eq!(stream["prev_seq"], i, "{at}");
                assert!(stream.get("unopened").is_none(), "{at}: {line}");
                // The hashes are the entry's own, over the envelope of a sealed one.
                if s.omit_arguments {
                    assert_eq!(line["blinded_entry_hash"], blind.hash(&e.entry_hash));
                    assert!(!line.to_string().contains(&e.entry_hash), "{at}: {line}");
                    assert!(line.get("prev_hash").is_none(), "{at}: {line}");
                } else {
                    assert_eq!(line["entry_hash"], e.entry_hash, "{at}");
                    assert_eq!(line["prev_hash"], e.prev_hash, "{at}");
                }
                let own = if e.is_sealed() {
                    &records[i - 2]
                } else {
                    &e.record
                };
                let (shown, omitted) = if s.omit_arguments {
                    wire::omit_arguments(own, Some(&blind))
                } else {
                    (serde_json::to_value(own).unwrap(), Default::default())
                };
                let envelope: Value = serde_json::from_str(&e.stored_json()).unwrap();
                let list = |paths: &[&str]| match paths {
                    [] => Value::Null,
                    paths => json!(paths),
                };
                let lists = [list(&omitted.removed), list(&omitted.blinded)];
                let of_stream = [stream["omitted"].clone(), stream["blinded"].clone()];
                let content = e.is_sealed().then_some(s.content);
                assert_eq!(
                    stream.get("content"),
                    content.map(|c| json!(c.as_str())).as_ref(),
                    "{at}"
                );
                match content {
                    None | Some(ExportContent::Opened) => {
                        assert_eq!(line["record"], shown, "{at}");
                        assert_eq!(of_stream, lists, "{at}");
                        assert!(line.get("opened").is_none(), "{at}: {line}");
                    }
                    Some(ExportContent::Sealed) => {
                        assert_eq!(line["record"], envelope, "{at}");
                        assert_eq!(of_stream, [Value::Null, Value::Null], "{at}");
                        assert!(line.get("opened").is_none(), "{at}: {line}");
                        assert!(!line.to_string().contains("mallory"), "{at}: {line}");
                    }
                    Some(ExportContent::Both) => {
                        assert_eq!(line["record"], envelope, "{at}");
                        assert_eq!(line["opened"], shown, "{at}");
                        assert_eq!(of_stream, lists, "{at}");
                    }
                }
                if s.omit_arguments && e.is_sealed() {
                    for argument in [
                        &own.arguments_digest,
                        &own.chain_digest,
                        &own.result.as_ref().unwrap().digest,
                        &own.usage.as_ref().unwrap().amount.to_string(),
                    ] {
                        assert!(
                            !line.to_string().contains(argument.as_str()),
                            "{at}: {argument} in {line}"
                        );
                    }
                }
                // What holds the envelope can be checked against its hash by the receiver.
                if !s.omit_arguments {
                    let back = serde_json::from_value::<AuditEntry>(line.clone());
                    let checks = back.is_ok_and(|e| e.hash_matches());
                    let has_envelope = content != Some(ExportContent::Opened);
                    assert_eq!(checks, has_envelope, "{at}: {line}");
                }
            }
        }
    }
    assert!(bed.unopened().is_empty(), "{:?}", bed.unopened());
    assert!(!bed.metrics.render().contains("unopened"));
}

/// The line of a sealed record sent opened is, member for member, the line of the same record
/// in the clear at the same place, but for the hashes and `stream.content`.
#[test]
fn an_opened_line_is_the_line_of_the_record_in_the_clear() {
    let bed = Bed::new();
    let blind = Blind::new([7; 32]);
    let hec = HecFields {
        index: Some("security".into()),
        source: "attenuo".into(),
        sourcetype: "attenuo:audit".into(),
        host: None,
    };
    for t in [dt(), acme()] {
        bed.append(&t, [record(1)]);
        let entries = bed.entries(&t);
        let [.., before, sealed] = &entries[..] else {
            panic!("{entries:?}");
        };
        assert!(sealed.is_sealed());
        let opened = bed.chain(&t).open_entry(sealed).unwrap();
        let clear = AuditEntry::next(Some(before), opened.clone());
        assert!(!clear.is_sealed() && clear.seq == sealed.seq);
        for omit_arguments in [false, true] {
            let info = StreamInfo {
                sink: "siem",
                prev_seq: 2,
                dropped: 5,
                omit_arguments,
                blind: Some(&blind),
                sealed: SealedAs::Opened(&opened),
            };
            let line = |e| serde_json::from_str::<Value>(&wire::webhook_line(e, &info)).unwrap();
            let (sealed_line, clear_line) = (line(sealed), line(&clear));
            assert_eq!(sealed_line["stream"]["content"], "opened");
            assert!(clear_line["stream"].get("content").is_none());
            assert_eq!(without_hashes(&sealed_line), without_hashes(&clear_line));
            let members = |l: &Value| {
                let names = l.as_object().unwrap().keys().cloned();
                names.collect::<BTreeSet<_>>()
            };
            assert_eq!(members(&sealed_line), members(&clear_line));
            // The HEC event around it is the same too.
            let event = |e| -> Value {
                let mut v: Value = serde_json::from_str(&wire::hec_event(e, &info, &hec)).unwrap();
                v["event"] = without_hashes(&v["event"]);
                v
            };
            assert_eq!(event(sealed), event(&clear));
        }
    }
}

/// The line of a record in the clear is, byte for byte, what it was before `content` came,
/// whatever is said of sealed ones. The file was written by the code before it.
#[test]
fn the_line_of_a_clear_record_is_as_it_was() {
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
        "approval": {"id": "00000000-0000-4000-8000-000000000002", "call_hash": call.call_hash()},
    }))
    .unwrap();
    let other = record(1);
    let e = AuditEntry::next(None, r);
    let blind = Blind::new([7; 32]);
    let hec = HecFields {
        index: None,
        source: wire::DEFAULT_SPLUNK_SOURCE.into(),
        sourcetype: wire::DEFAULT_SPLUNK_SOURCETYPE.into(),
        host: None,
    };
    for sealed in [
        SealedAs::Envelope,
        SealedAs::Opened(&other),
        SealedAs::Both(&other),
        SealedAs::Unopened(Unopened::KeyWithdrawn),
        SealedAs::Header(Unopened::KeyWithdrawn),
    ] {
        let mut lines = String::new();
        for omit_arguments in [false, true] {
            let info = StreamInfo {
                sink: "siem",
                prev_seq: 41,
                dropped: 3,
                omit_arguments,
                blind: Some(&blind),
                sealed,
            };
            lines += &format!("{}\n", wire::webhook_line(&e, &info));
            lines += &format!("{}\n", wire::hec_event(&e, &info, &hec));
        }
        assert_eq!(lines, include_str!("golden_clear_lines.jsonl"));
    }
}

/// The sinks of a chain in the clear send the same bytes whatever their `content`, and no key
/// is asked for.
#[tokio::test]
async fn a_chain_in_the_clear_is_sent_the_same_by_every_content() {
    let (hook, rx) = Hook::new().await;
    let bed = Bed::new();
    bed.append(&globex(), (0..5).map(record));
    let mut bodies = Vec::new();
    for content in CONTENTS {
        // Each reads the whole chain, from a cursor of its own: the names are of one length and
        // are taken out below.
        let name = format!("s{}", &content.as_str()[..4]);
        let running = bed.start(&globex(), &[sink(&rx, &name, content)]);
        until(&name, || hook.lines(&name).len() == 5).await;
        running.stop_now();
        let got = hook.accepted.lock().unwrap();
        let body: Vec<u8> = got
            .iter()
            .filter(|(s, _)| *s == name)
            .flat_map(|(_, b)| b.to_vec())
            .collect();
        bodies.push(String::from_utf8(body).unwrap().replace(&name, "siem"));
    }
    assert_eq!(bodies[0], bodies[1]);
    assert_eq!(bodies[0], bodies[2]);
    assert!(!bodies[0].contains("\"content\""), "{}", bodies[0]);
}

/// A key that cannot be had: the clear records before the sealed one go out, then the sink
/// waits. It sends no envelope, keeps its cursor, says why in words of its own, and is degraded
/// after repeated tries. A sink that needs no key, the sinks of another chain and the log's
/// writers go on. With the key back, every record arrives once, in order.
#[tokio::test]
async fn a_sink_waits_for_a_key_that_cannot_be_had() {
    a_sink_waits(Bed::new).await;
}

async fn a_sink_waits<S: AuditStore + 'static>(new: impl Fn() -> Bed<S>) {
    let (hook, rx) = Hook::new().await;
    for t in [dt(), acme()] {
        for content in [ExportContent::Opened, ExportContent::Both] {
            hook.accepted.lock().unwrap().clear();
            let bed = new();
            bed.append(&t, (0..3).map(record));
            let sealer = bed.sealer(&t);
            for _ in 0..10_000 {
                sealer.fail_open(unavailable());
            }
            let needs = bed.start(
                &t,
                &[
                    sink(&rx, "needs", content),
                    sink(&rx, "stored", ExportContent::Sealed),
                ],
            );
            let status = || needs.status().remove(0);
            until("the sink is degraded", || status().degraded).await;
            let st = status();
            assert_eq!(st.state, SinkState::Retrying);
            assert!(st.consecutive_failures >= DEGRADED_AFTER_FAILURES, "{st:?}");
            assert_eq!(
                st.last_error.as_deref(),
                Some("the record at seq 3 cannot be opened: the keys are not available")
            );
            assert_eq!(seqs(&hook.lines("needs")), [1, 2]);
            assert_eq!(bed.delivered(&t, "needs"), 2);
            // The other sinks and the writers go on, and the lag shows what waits.
            bed.append(&t, [denial(), record(3)]);
            let head = bed.head(&t);
            until("the other sink", || {
                hook.lines("stored").len() as u64 == head
            })
            .await;
            assert_eq!(
                needs.status()[1].consecutive_failures,
                0,
                "{:?}",
                needs.status()
            );
            until("the lag", || status().lag_records == head - 2).await;
            assert_eq!(seqs(&hook.lines("needs")), [1, 2]);
            assert_eq!(bed.delivered(&t, "needs"), 2);

            sealer.open_faults_end();
            until("the rest", || bed.delivered(&t, "needs") == head).await;
            let lines = hook.lines("needs");
            assert_eq!(seqs(&lines), (1..=head).collect::<Vec<_>>());
            for l in &lines {
                assert!(l["stream"].get("unopened").is_none(), "{l}");
            }
            assert_eq!(lines[2]["stream"]["content"], content.as_str());
            until("no failure left", || {
                let s = status();
                !s.degraded && s.last_error.is_none() && s.consecutive_failures == 0
            })
            .await;
            assert!(bed.unopened().is_empty(), "{:?}", bed.unopened());
        }
    }
}

/// A log that has no keys refuses every sealed entry. A sink does not take that for the answer
/// about the entry: the record waits, and goes out opened once the log has its keys. Nor does a
/// record in the clear that comes later go out before it.
#[tokio::test]
async fn a_record_waits_while_the_log_has_no_keys() {
    let (hook, rx) = Hook::new().await;
    for t in [dt(), acme()] {
        hook.accepted.lock().unwrap().clear();
        let mut bed = Bed::new();
        bed.append(&t, [record(0), denial(), record(1)]);
        // The same file, opened by a process that has not given the log its keys. The first
        // log stays: the test keys read their records through it.
        let without = SqliteAudit::open(bed.dir.path().join("audit.sqlite")).unwrap();
        let _first = std::mem::replace(&mut bed.log, Arc::new(without));
        let running = bed.start(&t, &[sink(&rx, "siem", ExportContent::Opened)]);
        until("the sink is degraded", || running.status()[0].degraded).await;
        assert_eq!(
            running.status()[0].last_error.as_deref(),
            Some("the record at seq 3 cannot be opened: the keys are not available")
        );
        assert_eq!(seqs(&hook.lines("siem")), [1, 2]);
        assert_eq!(bed.delivered(&t, "siem"), 2);

        bed.log.set_record_sealing(bed.sealing.clone()).unwrap();
        until("the rest", || bed.delivered(&t, "siem") == 5).await;
        let lines = hook.lines("siem");
        assert_eq!(seqs(&lines), [1, 2, 3, 4, 5]);
        assert_eq!(lines[2]["stream"]["content"], "opened");
        assert!(bed.unopened().is_empty(), "{:?}", bed.unopened());
    }
}

/// An error that names no kind of its own, such as a failed read of a key's row, is the
/// store's: the record waits too.
#[tokio::test]
async fn a_record_waits_when_the_store_fails_its_key() {
    let (hook, rx) = Hook::new().await;
    let bed = Bed::new();
    bed.append(&dt(), [record(0)]);
    for _ in 0..10_000 {
        let e = AuditError::Storage("the disk is gone".into());
        bed.sealer(&dt()).fail_open(e);
    }
    let running = bed.start(&dt(), &[sink(&rx, "siem", ExportContent::Opened)]);
    until("the sink is degraded", || running.status()[0].degraded).await;
    let why = running.status()[0].last_error.clone().unwrap();
    assert!(why.starts_with("the audit store failed: "), "{why}");
    assert_eq!(seqs(&hook.lines("siem")), [1, 2]);
    bed.sealer(&dt()).open_faults_end();
    until("the rest", || bed.delivered(&dt(), "siem") == 3).await;
    assert_eq!(seqs(&hook.lines("siem")), [1, 2, 3]);
}

/// The members of the envelope that are its header in the clear. A new one belongs here only if it
/// tells nothing of what `omit_arguments` leaves out.
const CLEAR_HEADER: [&str; 14] = [
    "agents", "at", "chain_id", "decision", "dek", "id", "ix", "kind", "leases", "reason",
    "sealed", "server", "subject", "tool",
];

/// A record whose key was withdrawn, or that does not open, does not hold the sink: its line
/// has the envelope and says why, and is counted. The records after it that open are opened. A
/// sink that omits members and sends no envelope of any record sends none of this one either:
/// the omitted members are in it, sealed.
#[tokio::test]
async fn a_record_that_never_opens_goes_out_unopened() {
    goes_out_unopened(Bed::new).await;
}

async fn goes_out_unopened<S: AuditStore + 'static>(new: impl Fn() -> Bed<S>) {
    let (hook, rx) = Hook::new().await;
    // A refused key answers for the records after it under the same key; a record that does not
    // open says nothing of the next.
    for (kind, why, unopened) in [
        (SealingFault::Withdrawn, "key_withdrawn", 4),
        (SealingFault::KeyRefused, "not_opened", 4),
        (SealingFault::Refused, "not_opened", 2),
    ] {
        for (t, content, omit) in [
            (dt(), ExportContent::Opened, false),
            (dt(), ExportContent::Both, true),
            (acme(), ExportContent::Both, false),
            (acme(), ExportContent::Opened, true),
        ] {
            hook.accepted.lock().unwrap().clear();
            let bed = new();
            bed.append(&t, (0..4).map(record));
            for _ in 0..2 {
                bed.sealer(&t).fail_open(AuditError::Sealing {
                    kind,
                    detail: "a test".into(),
                });
            }
            let mut s = sink(&rx, "siem", content);
            s.omit_arguments = omit;
            let running = bed.start(&t, &[s]);
            until("every record", || bed.delivered(&t, "siem") == 6).await;
            let (entries, lines) = (bed.entries(&t), hook.lines("siem"));
            assert_eq!(seqs(&lines), [1, 2, 3, 4, 5, 6]);
            let header_alone = omit && content == ExportContent::Opened;
            for (e, l) in entries.iter().zip(&lines).skip(2).take(unopened) {
                assert_eq!(l["stream"]["unopened"], why, "{l}");
                assert!(l.get("opened").is_none(), "{l}");
                assert!(l["stream"].get("blinded").is_none(), "{l}");
                assert_eq!(l.get("entry_hash").is_none(), omit, "{l}");
                if !header_alone {
                    assert_eq!(l["stream"]["content"], "sealed", "{l}");
                    assert_eq!(wire::canonical(&l["record"]), e.stored_json());
                    assert!(l["stream"].get("omitted").is_none(), "{l}");
                    continue;
                }
                assert_eq!(l["stream"]["content"], "header", "{l}");
                assert_eq!(l["stream"]["omitted"], json!(["ct", "nonce"]), "{l}");
                let mut envelope: Value = serde_json::from_str(&e.stored_json()).unwrap();
                let sealed_text = envelope["ct"].as_str().unwrap().to_owned();
                assert!(!l.to_string().contains(&sealed_text), "{l}");
                let shown = l["record"].as_object().unwrap();
                let of_a_tenant = (!t.is_default()).then_some("tenant");
                let want: BTreeSet<_> = CLEAR_HEADER.into_iter().chain(of_a_tenant).collect();
                assert_eq!(
                    shown.keys().map(String::as_str).collect::<BTreeSet<_>>(),
                    want
                );
                let envelope = envelope.as_object_mut().unwrap();
                envelope.retain(|member, _| want.contains(member.as_str()));
                assert_eq!(shown, envelope, "{l}");
            }
            for l in &lines[2 + unopened..] {
                assert_eq!(l["stream"]["content"], content.as_str(), "{l}");
                assert!(l["stream"].get("unopened").is_none(), "{l}");
            }
            let tenant = match t.is_default() {
                true => String::new(),
                false => format!(",tenant=\"{t}\""),
            };
            let sample = format!(
                "attenuo_audit_export_unopened_records_total\
                 {{sink=\"siem\",reason=\"{why}\"{tenant}}} {unopened}"
            );
            until("the count", || !bed.unopened().is_empty()).await;
            assert_eq!(bed.unopened(), [sample]);
            let st = running.status().remove(0);
            assert_eq!((st.state, st.degraded), (SinkState::Ok, false), "{st:?}");
        }
    }
}

/// A batch the receiver refuses is sent again with the same bytes: its records are not opened
/// again, whatever became of the key meanwhile.
#[tokio::test]
async fn a_batch_sent_again_is_not_opened_again() {
    let (hook, rx) = Hook::new().await;
    hook.failing.store(true, Ordering::SeqCst);
    let bed = Bed::new();
    bed.append(&dt(), (0..3).map(record));
    let running = bed.start(&dt(), &[sink(&rx, "siem", ExportContent::Opened)]);
    until("a try", || hook.attempts.load(Ordering::SeqCst) >= 1).await;
    for _ in 0..100 {
        bed.sealer(&dt()).fail_open(AuditError::Sealing {
            kind: SealingFault::Withdrawn,
            detail: "a test".into(),
        });
    }
    until("more tries", || hook.attempts.load(Ordering::SeqCst) >= 4).await;
    assert_eq!(bed.sealer(&dt()).opened(), 3, "each record once");
    hook.failing.store(false, Ordering::SeqCst);
    until("the batch", || bed.delivered(&dt(), "siem") == 5).await;
    let refused = hook.refused.lock().unwrap().clone();
    let accepted = hook.accepted.lock().unwrap().clone();
    assert!(refused.len() >= 3 && accepted.len() == 1);
    for (_, body) in &refused {
        assert_eq!(body, &accepted[0].1);
    }
    assert_eq!(hook.lines("siem")[2]["stream"]["content"], "opened");
    assert_eq!(bed.sealer(&dt()).opened(), 3);
    running.stop_now();
}

/// While a sink waits for a slow key service, the log takes records, the other sink of the
/// chain and the sinks of another chain deliver, and a stop does not wait for it. A sink that
/// was stopped meanwhile sends nothing and asks for no other key.
#[tokio::test]
async fn a_slow_key_service_holds_up_its_own_sink_only() {
    let (hook, rx) = Hook::new().await;
    let bed = Bed::new();
    bed.append(&dt(), (0..3).map(record));
    bed.append(&acme(), (0..3).map(record));
    let (asked, was_asked) = mpsc::channel();
    let (answer, answered) = mpsc::channel::<()>();
    bed.sealer(&dt()).after_open(move || {
        asked.send(()).unwrap();
        let _ = answered.recv();
    });
    let platform = bed.start(
        &dt(),
        &[
            sink(&rx, "slow", ExportContent::Opened),
            sink(&rx, "stored", ExportContent::Sealed),
        ],
    );
    let wait = Duration::from_secs(20);
    tokio::task::spawn_blocking(move || was_asked.recv_timeout(wait).unwrap())
        .await
        .unwrap();
    let _acme = bed.start(&acme(), &[sink(&rx, "acme", ExportContent::Opened)]);
    bed.append(&dt(), (3..6).map(record));
    until("the other sink", || hook.lines("stored").len() == 8).await;
    until("the other chain", || hook.lines("acme").len() == 5).await;
    assert!(hook.lines("slow").is_empty());

    let began = Instant::now();
    platform.shutdown(Duration::ZERO);
    assert!(began.elapsed() < Duration::from_secs(5));
    answer.send(()).unwrap();
    until("the sink's end", || {
        platform.status()[0].state == SinkState::Stopped
    })
    .await;
    assert!(hook.lines("slow").is_empty());
    assert_eq!(bed.delivered(&dt(), "slow"), 0);
    assert_eq!(bed.sealer(&dt()).opened(), 1);
}

/// A sink that is stopped while it asks for the last key of its batch leaves its cursor as it is:
/// after a reload another sink of its name may already run from it. Nor does it move the cursor
/// past records that `kinds` leaves out when that key could not be had.
#[tokio::test]
async fn a_sink_stopped_during_its_last_key_call_leaves_its_cursor() {
    let (hook, rx) = Hook::new().await;
    for t in [dt(), acme()] {
        for key_is_had in [true, false] {
            let bed = Bed::new();
            bed.append(&t, [record(1)]);
            let mut s = sink(&rx, "siem", ExportContent::Opened);
            if !key_is_had {
                // The records of the keys, which come before, are of another kind.
                s.kinds = Some(vec![RecordKind::Decision]);
                bed.sealer(&t).fail_open(unavailable());
            }
            let (asked, was_asked) = mpsc::channel();
            let (answer, answered) = mpsc::channel::<()>();
            bed.sealer(&t).after_open(move || {
                asked.send(()).unwrap();
                let _ = answered.recv();
            });
            let running = bed.start(&t, &[s]);
            let wait = Duration::from_secs(20);
            tokio::task::spawn_blocking(move || was_asked.recv_timeout(wait).unwrap())
                .await
                .unwrap();
            let before = bed.chain(&t).export_cursor("siem").unwrap().unwrap();
            assert_eq!((before.delivered_seq, before.inflight_through), (0, None));
            running.stop_now();
            answer.send(()).unwrap();
            until("the sink's end", || {
                running.status()[0].state == SinkState::Stopped
            })
            .await;
            let after = bed.chain(&t).export_cursor("siem").unwrap().unwrap();
            assert_eq!(after, before, "{t}, had: {key_is_had}");
            assert_eq!(bed.sealer(&t).opened(), 1);
        }
    }
    assert_eq!(hook.attempts.load(Ordering::SeqCst), 0);
}

/// One old data key that is refused while the current one works: the key service is asked for it
/// once, not for each of its records, over the batches of a long backlog. The records under the
/// current key go out opened, and the log seals under it as before.
#[tokio::test]
async fn a_refused_key_is_asked_for_once_for_all_its_records() {
    const OLD: usize = 50;
    let (hook, rx) = Hook::new().await;
    for t in [dt(), acme()] {
        hook.accepted.lock().unwrap().clear();
        let keys = TwoKeys::new(OLD, 3);
        keys.refuse_the_old_key(&t);
        let chain: Arc<dyn TenantAuditStore> =
            Arc::new(TenantScoped::new(t.clone(), keys.log().clone()));
        let mut s = sink(&rx, "siem", ExportContent::Opened);
        s.max_batch_records = 10;
        let before = keys.unwraps(&t);
        let _running = start_over(&chain, &t, &[s], &Metrics::new());
        // The records of two data keys and one index key are in the clear.
        let sent = |n: usize| {
            let head = chain.export_head().unwrap();
            assert_eq!(head, n as u64);
            let cursor = chain.export_cursor("siem").unwrap().unwrap();
            cursor.delivered_seq == head
        };
        until("the backlog", || sent(OLD + 6)).await;
        // The refused key, and after its refusal the two that the process seals with.
        assert_eq!(keys.unwraps(&t) - before, 3, "{t}");
        keys.append(&t);
        until("one more", || sent(OLD + 7)).await;
        assert_eq!(keys.unwraps(&t) - before, 3, "{t}");

        let lines = hook.lines("siem");
        assert_eq!(seqs(&lines), (1..=OLD as u64 + 7).collect::<Vec<_>>());
        let of = |member: &str, value: &str| {
            let has = |l: &&Value| l["stream"][member] == value;
            lines.iter().filter(has).count()
        };
        // The process's own keys are given back, so nobody withdrew the tenant's.
        assert_eq!(of("unopened", "not_opened"), OLD);
        assert_eq!(of("content", "sealed"), OLD);
        assert_eq!(of("content", "opened"), 4);
    }
}

/// A batch of sealed records ends before the one whose key cannot be had, asks for no key for
/// a record that `kinds` leaves out or for a sink that sends the envelopes, and keeps to
/// `max_batch_bytes` as its opened lines count.
#[test]
fn a_batch_of_sealed_records_keeps_the_rules_of_a_batch() {
    let bed = Bed::new();
    bed.append(&dt(), (0..6).map(record));
    let chain = bed.chain(&dt());
    let entries = bed.entries(&dt());
    assert_eq!(entries.len(), 8);
    let cursor = |delivered: u64| {
        let start = ExportSinkSpec {
            name: format!("at-{delivered}"),
            max_lag_records: None,
            start: ExportStart::Beginning,
        };
        let rows = chain.export_register(&[start], OffsetDateTime::now_utc());
        let mut c = rows.unwrap().remove(0);
        c.delivered_seq = delivered;
        c
    };
    let hec = HecFields {
        index: None,
        source: String::new(),
        sourcetype: String::new(),
        host: None,
    };
    let made = |cfg: &ExportSinkConfig, from: u64, fails_at: Option<u64>| {
        let kinds = cfg.kinds.as_ref().map(|k| k.iter().copied().collect());
        let mut asked = Vec::new();
        let rest = &entries[usize::try_from(from).unwrap()..];
        let built = build(cfg, kinds.as_ref(), &hec, None, &cursor(from), rest, |e| {
            asked.push(e.seq);
            if fails_at == Some(e.seq) {
                return Err(Wait::Keys(e.seq, "a test".into()));
            }
            open(&*chain, &mut RefusedKeys::default(), e)
        });
        (built, asked)
    };
    let mut cfg = ExportSinkConfig::new("s", ExportFormat::Webhook, "https://s.example/");

    // The key of seq 5 cannot be had: 3 and 4 go out, and the cursor stops at 4.
    let (built, asked) = made(&cfg, 0, Some(5));
    let batch = built.batch.unwrap();
    assert_eq!((batch.first_seq, batch.last_seq, batch.records), (1, 4, 4));
    assert_eq!(built.progress.through, 4);
    assert_eq!(built.progress.through_hash, entries[3].entry_hash);
    assert_eq!(built.progress.last_sent, Some(4));
    assert!(matches!(built.wait, Some(Wait::Keys(5, _))));
    assert_eq!(asked, [3, 4, 5]);
    // It is the first one: nothing to send, and nowhere to move the cursor.
    let (built, _) = made(&cfg, 4, Some(5));
    assert!(built.batch.is_none() && built.wait.is_some());
    assert_eq!(built.progress.through, 4);

    // `kinds` goes by the clear header: no key for a record it leaves out, whose key may be
    // gone, and the cursor moves past it.
    cfg.kinds = Some(vec![RecordKind::ToolResult]);
    let (built, asked) = made(&cfg, 0, Some(4));
    assert_eq!(asked, [3, 5, 7]);
    assert!(built.wait.is_none());
    assert_eq!(seqs(&lines_of(&built.batch.unwrap().body)), [3, 5, 7]);
    assert_eq!(built.progress.through, 8);
    // A record that waits after ones the filter leaves out: the cursor moves up to it.
    let (built, _) = made(&cfg, 3, Some(5));
    assert!(built.batch.is_none() && built.wait.is_some());
    assert_eq!(built.progress.through, 4);
    cfg.kinds = None;

    // A sink that sends the envelopes asks for no key.
    cfg.content = ExportContent::Sealed;
    let (built, asked) = made(&cfg, 0, None);
    assert!(asked.is_empty() && built.opened.is_empty());
    assert_eq!(built.progress.through, 8);

    // The size of a batch is that of the lines it sends.
    for content in CONTENTS {
        cfg.content = content;
        cfg.max_batch_bytes = 1 << 20;
        let whole = made(&cfg, 2, None).0.batch.unwrap();
        let first_three: usize = String::from_utf8(whole.body)
            .unwrap()
            .lines()
            .take(3)
            .map(|l| l.len() + 1)
            .sum();
        for (bound, records) in [(first_three, 3), (first_three - 1, 2), (1, 1)] {
            cfg.max_batch_bytes = bound;
            let (built, _) = made(&cfg, 2, None);
            let batch = built.batch.unwrap();
            assert_eq!(batch.records, records, "{content:?}: {bound}");
            assert_eq!(built.progress.through, 2 + records as u64);
            assert!(records == 1 || batch.body.len() <= bound);
            let opened = if content == ExportContent::Sealed {
                0
            } else {
                records
            };
            assert_eq!(built.opened.len(), opened, "only the records it holds");
        }
    }
}

/// A sink put back with another `content` goes on from its cursor: the setting is no part of
/// what names it, and what it delivered is not sent again.
#[tokio::test]
async fn a_changed_content_keeps_the_cursor() {
    let (hook, rx) = Hook::new().await;
    let bed = Bed::new();
    let mut seen = 0;
    for content in CONTENTS {
        bed.append(&dt(), (0..2).map(record));
        let running = bed.start(&dt(), &[sink(&rx, "siem", content)]);
        let head = bed.head(&dt());
        until("the head", || bed.delivered(&dt(), "siem") == head).await;
        running.shutdown(Duration::ZERO);
        let lines = hook.lines("siem");
        assert_eq!(seqs(&lines), (1..=head).collect::<Vec<_>>());
        for l in &lines[seen..] {
            assert_eq!(l["stream"]["prev_seq"], l["seq"].as_u64().unwrap() - 1);
        }
        assert_eq!(lines.last().unwrap()["stream"]["content"], content.as_str());
        seen = lines.len();
    }
    let rows = bed.chain(&dt()).export_cursors().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
}

/// Run `f` and answer what it logged on this thread.
fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let out = tracing::subscriber::with_default(subscriber, f);
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// A start says of each sink that gets the records of an encrypted chain opened that its copy
/// is in the clear, and says nothing of any other sink.
#[test]
fn a_start_warns_of_each_copy_in_the_clear() {
    let bed = Bed::new();
    let sinks = CONTENTS.map(|content| {
        let mut s = ExportSinkConfig::new(
            format!("to-{}", content.as_str()),
            ExportFormat::Webhook,
            "https://127.0.0.1:1/",
        );
        s.content = content;
        s
    });
    for (t, encrypted) in [(dt(), true), (acme(), true), (globex(), false)] {
        let (running, text) = logged(|| bed.start(&t, &sinks));
        running.stop_now();
        let warned: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("the receiver's copy is in the clear"))
            .collect();
        if !encrypted {
            assert!(warned.is_empty(), "{t}: {warned:?}");
            continue;
        }
        assert_eq!(warned.len(), 2, "{t}: {text}");
        for (line, content) in warned.iter().zip(["opened", "both"]) {
            assert!(line.contains(" WARN "), "{line}");
            assert!(line.contains(&format!("sink=to-{content} ")), "{line}");
            assert!(line.contains(&format!("tenant=\"{t}\"")), "{line}");
        }
    }
}

/// Records that go out unopened are logged once for a run of them, by why; so is the end of
/// the run.
#[test]
fn a_run_of_unopened_records_is_logged_once() {
    let gone = for_good(SealingFault::Withdrawn);
    let refused = for_good(SealingFault::KeyRefused);
    let broken = for_good(SealingFault::Refused);
    let mut run = None;
    let mut warnings = |opened: &[(u64, Option<Closed>)]| {
        let ((), text) = logged(|| note_unopened("siem", &mut run, opened));
        let of = |level: &str| text.matches(level).count();
        (of(" WARN "), of(" INFO "))
    };
    assert_eq!(warnings(&[(3, None), (4, None)]), (0, 0));
    assert_eq!(warnings(&[(5, gone), (6, gone)]), (1, 0));
    // The next batch goes on with the same run.
    assert_eq!(warnings(&[(7, gone), (8, gone)]), (0, 0));
    assert_eq!(warnings(&[]), (0, 0));
    assert_eq!(warnings(&[(9, gone), (10, broken), (11, broken)]), (1, 0));
    assert_eq!(warnings(&[(12, None), (13, None)]), (0, 1));
    assert_eq!(warnings(&[(14, broken)]), (1, 0));
    // The line and the metric say the same of both, the log tells them apart.
    assert_eq!(warnings(&[(15, refused), (16, refused)]), (1, 0));
    let ((), text) = logged(|| note_unopened("siem", &mut None, &[(1, refused)]));
    assert!(text.contains("why=\"not_opened\""), "{text}");
    assert!(
        text.contains("cause=the key service refuses the key"),
        "{text}"
    );
}

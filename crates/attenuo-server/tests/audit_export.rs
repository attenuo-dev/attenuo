//! `[[audit.export]]` end to end (ADR-0036): audit records streamed to a fake collector, in
//! order and at least once, from a durable cursor per sink. Outages, a stop with a batch in
//! flight, restarts, the HMAC signature, redirects, long answers, the URL rules, secrets kept
//! out of every output, the prune guard, `max_lag_records` drops, the Splunk HEC shape, the
//! `kinds` filter and `omit_arguments`, and `/readyz`.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use attenuo_audit::{AuditEntry, AuditSink};
use attenuo_core::{Decision, DecisionRecord, RecordKind, ToolCall};
use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::audit_export::config::{ExportFormat, ExportSinkConfig, StartAt};
use attenuo_server::config::{PruneMode, SinkKind, SinkSection};
use attenuo_server::{AppState, Config};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use serde_json::{json, Value};
use time::OffsetDateTime;

use common::{wait_for, Running};

const ADMIN: &str = "admin";

// ---------------------------------------------------------------------------------------------
// The fake collector
// ---------------------------------------------------------------------------------------------

/// How the collector answers the next request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// 200, and the batch is kept.
    Accept,
    /// 503.
    Fail,
    /// The batch is kept in `held`, and no answer ever comes.
    Hold,
    /// 307 to `/elsewhere`, which would accept.
    Redirect,
    /// 200 with a 100 KiB body and its `Content-Length`.
    Huge,
    /// 200 with a 100 KiB body in 1 KiB chunks and no `Content-Length`.
    HugeChunked,
    /// 200 with the Splunk HEC body of a refused event (`code` 6).
    HecError,
    /// 200 with a body that is not a Splunk HEC answer.
    HecPlain,
}

struct Collector {
    mode: Mutex<Mode>,
    attempts: AtomicUsize,
    redirected: AtomicUsize,
    /// The HMAC key the collector checks every request against, when set.
    hmac_key: Option<Vec<u8>>,
    bad_signatures: AtomicUsize,
    got: Mutex<Vec<(HeaderMap, Bytes)>>,
    held: Mutex<Vec<(HeaderMap, Bytes)>>,
}

/// An independent check of `X-Attenuo-Signature: t=<unix>,v1=<hex>`: HMAC-SHA256 of
/// `"<t>.<body>"`, worked out here with `aws-lc-rs` directly, and a time within 300 s.
fn signature_ok(key: &[u8], headers: &HeaderMap, body: &[u8]) -> bool {
    let Some(h) = headers
        .get("x-attenuo-signature")
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let mut t = None;
    let mut v1 = None;
    for part in h.split(',') {
        if let Some(x) = part.strip_prefix("t=") {
            t = x.parse::<u64>().ok();
        } else if let Some(x) = part.strip_prefix("v1=") {
            v1 = hex::decode(x).ok();
        }
    }
    let (Some(t), Some(v1)) = (t, v1) else {
        return false;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    if now.abs_diff(t) > 300 {
        return false;
    }
    let mut signed = format!("{t}.").into_bytes();
    signed.extend_from_slice(body);
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key);
    aws_lc_rs::hmac::verify(&key, &signed, &v1).is_ok()
}

async fn ingest(State(c): State<Arc<Collector>>, headers: HeaderMap, body: Bytes) -> Response {
    c.attempts.fetch_add(1, Ordering::SeqCst);
    if let Some(k) = &c.hmac_key {
        if !signature_ok(k, &headers, &body) {
            c.bad_signatures.fetch_add(1, Ordering::SeqCst);
            return StatusCode::UNAUTHORIZED.into_response();
        }
    }
    let mode = *c.mode.lock().unwrap();
    match mode {
        Mode::Accept => {
            c.got.lock().unwrap().push((headers, body));
            (StatusCode::OK, r#"{"text":"Success","code":0}"#).into_response()
        }
        Mode::Fail => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Mode::Hold => {
            c.held.lock().unwrap().push((headers, body));
            std::future::pending::<()>().await;
            StatusCode::OK.into_response()
        }
        Mode::Redirect => {
            (StatusCode::TEMPORARY_REDIRECT, [("location", "/elsewhere")]).into_response()
        }
        Mode::Huge => (StatusCode::OK, "x".repeat(100 * 1024)).into_response(),
        Mode::HugeChunked => {
            let chunks = (0..100).map(|_| Ok::<_, std::io::Error>(Bytes::from(vec![b'x'; 1024])));
            let body = axum::body::Body::from_stream(futures_util::stream::iter(chunks));
            (StatusCode::OK, body).into_response()
        }
        Mode::HecPlain => (StatusCode::OK, "OK").into_response(),
        Mode::HecError => {
            (StatusCode::OK, r#"{"text":"Invalid data format","code":6}"#).into_response()
        }
    }
}

async fn elsewhere(State(c): State<Arc<Collector>>) -> StatusCode {
    c.redirected.fetch_add(1, Ordering::SeqCst);
    StatusCode::OK
}

async fn collector(mode: Mode, hmac_key: Option<Vec<u8>>) -> (Arc<Collector>, Spawned) {
    let c = Arc::new(Collector {
        mode: Mutex::new(mode),
        attempts: AtomicUsize::new(0),
        redirected: AtomicUsize::new(0),
        hmac_key,
        bad_signatures: AtomicUsize::new(0),
        got: Mutex::new(Vec::new()),
        held: Mutex::new(Vec::new()),
    });
    let app = Router::new()
        .route("/ingest", post(ingest))
        .route("/elsewhere", post(elsewhere))
        .with_state(c.clone());
    (c, spawn_router(app).await.unwrap())
}

impl Collector {
    fn set(&self, m: Mode) {
        *self.mode.lock().unwrap() = m;
    }

    fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }

    /// Every line accepted, in the order received.
    fn lines(&self) -> Vec<Value> {
        parse_lines(&self.got.lock().unwrap())
    }

    fn held_lines(&self) -> Vec<Value> {
        parse_lines(&self.held.lock().unwrap())
    }
}

fn parse_lines(batches: &[(HeaderMap, Bytes)]) -> Vec<Value> {
    batches
        .iter()
        .flat_map(|(_, b)| {
            std::str::from_utf8(b)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str::<Value>(l).unwrap())
                .collect::<Vec<_>>()
        })
        .collect()
}

fn seqs(lines: &[Value]) -> Vec<u64> {
    lines.iter().map(|l| l["seq"].as_u64().unwrap()).collect()
}

// ---------------------------------------------------------------------------------------------
// The server
// ---------------------------------------------------------------------------------------------

/// A secret made at run time, so no secret-shaped literal sits in the source.
fn secret(tag: &str) -> String {
    format!(
        "{tag}-{}-{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Write `text` to a file only its owner may read.
fn secret_file(dir: &tempfile::TempDir, name: &str, text: &str) -> std::path::PathBuf {
    let p = dir.path().join(name);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p
}

/// A webhook sink named `siem` posting to `url`, polling and retrying fast.
fn sink(url: &str) -> ExportSinkConfig {
    let mut s = ExportSinkConfig::new("siem", ExportFormat::Webhook, url);
    s.poll_interval_ms = 10;
    s.initial_backoff_ms = 5;
    s.max_backoff_seconds = 1;
    s.timeout_seconds = 5;
    s
}

fn config(dir: &tempfile::TempDir, sinks: Vec<ExportSinkConfig>) -> Config {
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = dir
        .path()
        .join("audit.sqlite")
        .to_string_lossy()
        .into_owned();
    cfg.audit.export = sinks;
    cfg.admin.token = Some(ADMIN.into());
    cfg.dev.allow_root_mint = true;
    cfg.issuer.private_key_pem_path = Some(dir.path().join("issuer.pem"));
    cfg
}

/// With `[audit.retention] prune = "manual"`, which needs a checkpoint sink.
fn prunable(dir: &tempfile::TempDir, sinks: Vec<ExportSinkConfig>) -> Config {
    let mut cfg = config(dir, sinks);
    cfg.audit.checkpoint_every = 10;
    let mut cs = SinkSection::new(SinkKind::File);
    cs.path = Some(dir.path().join("shipped.jsonl"));
    cs.initial_backoff_ms = 5;
    cs.max_backoff_seconds = 1;
    cfg.audit.sink = Some(cs);
    cfg.audit.retention.prune = PruneMode::Manual;
    cfg
}

struct Server {
    running: Running,
    state: Arc<AppState>,
}

async fn up(cfg: &Config) -> Server {
    let (router, state) = attenuo_server::build(cfg).unwrap();
    Server {
        running: Running::start(cfg.clone(), state.clone(), router).await,
        state,
    }
}

impl Server {
    async fn down(self) {
        self.running.stop(self.state).await;
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        let r = reqwest::Client::new()
            .get(self.running.url(path))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap();
        (r.status(), r.json().await.unwrap_or(Value::Null))
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let r = reqwest::Client::new()
            .post(self.running.url(path))
            .bearer_auth(ADMIN)
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status(), r.json().await.unwrap_or(Value::Null))
    }

    async fn readyz(&self) -> (StatusCode, Value) {
        let r = reqwest::get(self.running.url("/readyz")).await.unwrap();
        (r.status(), r.json().await.unwrap())
    }

    async fn sinks(&self) -> Value {
        let (status, v) = self.get("/admin/audit/export/sinks").await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v
    }

    fn append(&self, n: usize, kind: RecordKind, at: OffsetDateTime) {
        for i in 0..n {
            self.state
                .unscoped_audit()
                .append(record(i, kind, at))
                .unwrap();
        }
    }

    fn head(&self) -> u64 {
        self.state.unscoped_audit().export_head().unwrap()
    }

    fn status(&self) -> attenuo_server::audit_export::SinkStatus {
        self.state
            .tenants()
            .default_tenant()
            .audit_export
            .as_ref()
            .unwrap()
            .status()[0]
            .clone()
    }

    fn metrics(&self) -> String {
        self.state.metrics.render()
    }
}

/// A record of no chain, of `kind`, written at `at`.
fn record(i: usize, kind: RecordKind, at: OffsetDateTime) -> DecisionRecord {
    let call = ToolCall::new("attenuo", "admin.test", json!({ "i": i }));
    DecisionRecord {
        id: uuid::Uuid::new_v4(),
        at,
        kind,
        chain_id: None,
        decision: Decision::Allow,
        reason: "admin_action".into(),
        originating_subject: "urn:attenuo:admin".into(),
        agents: Vec::new(),
        chain_depth: 0,
        chain_digest: attenuo_core::digest::sha256_json(&Value::Null),
        leases: Vec::new(),
        server: "attenuo".into(),
        tool: call.tool.clone(),
        arguments_digest: call.arguments_digest(),
        session_id: None,
        policy_ids: Vec::new(),
        policy_source: None,
        dpop_bound: false,
        cert_bound: false,
        decision_id: None,
        result: None,
        labels: None,
        approval: None,
        budget: None,
        usage: None,
        search: None,
        id_jag_ceiling: None,
        upstream_credential: None,
        single_writer: None,
        tenant: None,
        tenancy: None,
        access: None,
        encryption: None,
    }
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// Long ago enough for the 90-day prune floor.
fn old() -> OffsetDateTime {
    now() - time::Duration::days(200)
}

/// Each line is the export's entry line plus `stream`: its record hashes to `entry_hash`,
/// it links to the line before (seq, `prev_hash`, `stream.prev_seq`), and the first follows
/// `prev_seq`.
fn assert_chain(lines: &[Value], first_prev_seq: u64) {
    let mut prev: Option<&Value> = None;
    for l in lines {
        assert_eq!(l["type"], "entry");
        assert_eq!(l["stream"]["format"], "attenuo-audit-stream-v1");
        let e: AuditEntry = serde_json::from_value(l.clone()).unwrap();
        assert!(e.hash_matches(), "seq {}", e.seq);
        match prev {
            None => assert_eq!(l["stream"]["prev_seq"], first_prev_seq, "{l}"),
            Some(p) => {
                assert_eq!(l["stream"]["prev_seq"], p["seq"], "{l}");
                if l["seq"].as_u64() == p["seq"].as_u64().map(|s| s + 1) {
                    assert_eq!(l["prev_hash"], p["entry_hash"], "{l}");
                }
            }
        }
        prev = Some(l);
    }
}

fn metric(text: &str, name: &str, sink: &str) -> Option<u64> {
    let want = format!("attenuo_{name}{{sink=\"{sink}\"}} ");
    text.lines()
        .find_map(|l| l.strip_prefix(&want))
        .and_then(|v| v.parse().ok())
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

/// Every record arrives once and in order, in batches of at most `max_batch_records`, each
/// batch signed (checked by the collector with its own HMAC code) and carrying the bearer
/// token and the seq headers. The admin route, the metrics and `/readyz` agree.
#[tokio::test]
async fn records_arrive_in_order_once_signed_and_with_their_headers() {
    let key = secret("hmac");
    let token = secret("tok");
    let (c, rx) = collector(Mode::Accept, Some(key.clone().into_bytes())).await;
    let dir = tempfile::tempdir().unwrap();
    let mut s = sink(&rx.url("/ingest"));
    s.token_path = Some(secret_file(&dir, "token", &format!("{token}\n")));
    s.hmac_secret_path = Some(secret_file(&dir, "hmac", &key));
    s.max_batch_records = 7;
    let cfg = config(&dir, vec![s]);
    let srv = up(&cfg).await;
    srv.append(30, RecordKind::Admin, now());
    let head = srv.head();
    wait_for(|| c.lines().len() as u64 >= head).await;

    let lines = c.lines();
    assert_eq!(seqs(&lines), (1..=head).collect::<Vec<_>>());
    assert_chain(&lines, 0);
    assert_eq!(c.bad_signatures.load(Ordering::SeqCst), 0);
    for (h, body) in c.got.lock().unwrap().iter() {
        let n = std::str::from_utf8(body).unwrap().lines().count();
        assert!(n <= 7, "{n}");
        assert_eq!(h["content-type"], "application/x-ndjson");
        assert_eq!(h["authorization"], format!("Bearer {token}").as_str());
        assert_eq!(h["x-attenuo-export-sink"], "siem");
        assert_eq!(h["x-attenuo-export-records"], n.to_string().as_str());
        let batch = parse_lines(&[(h.clone(), body.clone())]);
        assert_eq!(
            h["x-attenuo-export-first-seq"],
            batch[0]["seq"].to_string().as_str()
        );
        assert_eq!(
            h["x-attenuo-export-last-seq"],
            batch[n - 1]["seq"].to_string().as_str()
        );
    }

    let v = srv.sinks().await;
    assert_eq!(v["head_seq"], head, "{v}");
    let s = &v["sinks"][0];
    assert_eq!(
        (&s["name"], &s["format"], &s["state"]),
        (&json!("siem"), &json!("webhook"), &json!("ok")),
        "{v}"
    );
    assert_eq!(s["host"], "127.0.0.1");
    assert_eq!(s["cursor"]["delivered_seq"], head, "{v}");
    assert_eq!(s["delivered_since_start"], head);
    assert_eq!(v["inactive"], json!([]));
    let m = srv.metrics();
    assert_eq!(
        metric(&m, "audit_export_records_delivered_total", "siem"),
        Some(head),
        "{m}"
    );
    assert_eq!(
        metric(&m, "audit_export_delivered_seq", "siem"),
        Some(head),
        "{m}"
    );
    assert_eq!(
        metric(&m, "audit_export_failures_total", "siem"),
        Some(0),
        "{m}"
    );
    let (code, r) = srv.readyz().await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(r["checks"]["audit_export"], "ok", "{r}");
    // The probe is not authenticated: no sink names or lag there.
    assert!(r.get("audit_export").is_none(), "{r}");
    srv.down().await;
}

/// The collector is down: the sink retries the same batch with a backoff, `/readyz` stays
/// 200 but says degraded, and the server stops and starts again meanwhile. Once the
/// collector is back, every record arrives in order with no gap. A sink renamed after that
/// starts a new cursor (at `now`), and the old row is listed as inactive.
#[tokio::test]
async fn an_outage_across_a_restart_ends_with_every_record_and_no_gap() {
    let (c, rx) = collector(Mode::Fail, None).await;
    let dir = tempfile::tempdir().unwrap();
    let mut s = sink(&rx.url("/ingest"));
    s.degraded_lag_seconds = 1;
    let cfg = config(&dir, vec![s.clone()]);
    let srv = up(&cfg).await;
    srv.append(10, RecordKind::Admin, old());
    wait_for(|| c.attempts() >= 3).await;
    let st = srv.status();
    assert_eq!(st.state, attenuo_server::audit_export::SinkState::Retrying);
    assert!(st.consecutive_failures >= 2, "{st:?}");
    assert_eq!(st.last_error.as_deref(), Some("the receiver answered 503"));
    let srv_ref = &srv;
    wait_for(|| srv_ref.status().degraded).await;
    let (code, r) = srv.readyz().await;
    assert_eq!(
        code,
        StatusCode::OK,
        "a SIEM outage never fails readiness: {r}"
    );
    assert_eq!(r["ready"], true);
    assert_eq!(r["degraded"], true, "{r}");
    assert_eq!(r["checks"]["audit_export"], "degraded", "{r}");
    assert!(r.get("audit_export").is_none(), "{r}");
    let v = srv.sinks().await;
    assert_eq!(v["sinks"][0]["degraded"], true, "{v}");
    assert!(
        v["sinks"][0]["lag_seconds"].as_u64().unwrap() > 86_400,
        "{v}"
    );
    let m = srv.metrics();
    assert!(
        metric(&m, "audit_export_failures_total", "siem").unwrap() >= 2,
        "{m}"
    );
    assert!(
        metric(&m, "audit_export_lag_records", "siem").unwrap() >= 10,
        "{m}"
    );
    srv.down().await;
    assert!(c.lines().is_empty());

    let srv = up(&cfg).await;
    srv.append(10, RecordKind::Admin, now());
    c.set(Mode::Accept);
    let head = srv.head();
    wait_for(|| c.lines().len() as u64 >= head).await;
    let lines = c.lines();
    assert_eq!(seqs(&lines), (1..=head).collect::<Vec<_>>());
    assert_chain(&lines, 0);
    let srv_ref = &srv;
    wait_for(|| !srv_ref.status().degraded).await;
    srv.down().await;

    // Renamed: a new cursor at the head; the old one is kept, inactive.
    let mut renamed = s;
    renamed.name = "siem2".into();
    renamed.start = StartAt::Now;
    let srv = up(&config(&dir, vec![renamed])).await;
    let v = srv.sinks().await;
    assert_eq!(v["sinks"][0]["name"], "siem2", "{v}");
    assert_eq!(
        v["sinks"][0]["cursor"]["delivered_seq"], v["head_seq"],
        "{v}"
    );
    assert_eq!(v["inactive"][0]["name"], "siem", "{v}");
    assert_eq!(v["inactive"][0]["active"], false, "{v}");
    let before = c.lines().len();
    srv.append(1, RecordKind::Admin, now());
    let head = srv.head();
    wait_for(|| c.lines().len() > before).await;
    let last = c.lines().pop().unwrap();
    assert_eq!(
        (&last["seq"], &last["stream"]["sink"]),
        (&json!(head), &json!("siem2"))
    );
    assert_eq!(
        last["stream"]["prev_seq"], 0,
        "the new cursor's first record"
    );
    srv.down().await;
}

/// A dead collector and FRESH records: the sink is reported degraded after
/// `DEGRADED_AFTER_FAILURES` failed attempts in a row, long before its lag reaches
/// `degraded_lag_seconds`, and the lag it shows keeps growing while it retries the same
/// batch (records appended meanwhile count, and so does the age of the oldest).
#[tokio::test]
async fn a_dead_collector_with_fresh_records_is_degraded_after_repeated_failures() {
    let (c, rx) = collector(Mode::Fail, None).await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(&dir, vec![sink(&rx.url("/ingest"))]);
    let srv = up(&cfg).await;
    srv.append(3, RecordKind::Admin, now());
    wait_for(|| c.attempts() >= 1).await;
    srv.append(7, RecordKind::Admin, now());
    let head = srv.head();
    let srv_ref = &srv;
    wait_for(|| srv_ref.status().lag_records >= head).await;
    wait_for(|| srv_ref.status().degraded).await;
    let st = srv.status();
    assert!(
        st.consecutive_failures >= attenuo_server::audit_export::DEGRADED_AFTER_FAILURES,
        "{st:?}"
    );
    assert!(
        st.lag_seconds < 300,
        "degraded by the failures, not by the lag: {st:?}"
    );
    let (code, r) = srv.readyz().await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        (&r["degraded"], &r["checks"]["audit_export"]),
        (&json!(true), &json!("degraded")),
        "{r}"
    );
    let m = srv.metrics();
    assert_eq!(
        metric(&m, "audit_export_lag_records", "siem"),
        Some(head),
        "{m}"
    );
    c.set(Mode::Accept);
    wait_for(|| c.lines().len() as u64 >= head).await;
    wait_for(|| !srv_ref.status().degraded).await;
    srv.down().await;
}

/// The other way to degrade: a slow backoff keeps the failures below the count, and the age
/// of the oldest record not delivered passes `degraded_lag_seconds` while the batch waits.
#[tokio::test]
async fn a_batch_that_waits_past_degraded_lag_seconds_is_degraded_by_its_age() {
    let (c, rx) = collector(Mode::Fail, None).await;
    let dir = tempfile::tempdir().unwrap();
    let mut s = sink(&rx.url("/ingest"));
    s.degraded_lag_seconds = 1;
    s.initial_backoff_ms = 1500;
    s.max_backoff_seconds = 2;
    let cfg = config(&dir, vec![s]);
    let srv = up(&cfg).await;
    srv.append(2, RecordKind::Admin, now());
    let srv_ref = &srv;
    wait_for(|| srv_ref.status().lag_seconds >= 2).await;
    let st = srv.status();
    assert!(st.degraded, "{st:?}");
    assert!(
        st.consecutive_failures < attenuo_server::audit_export::DEGRADED_AFTER_FAILURES,
        "{st:?}"
    );
    assert!(c.lines().is_empty());
    srv.down().await;
}

/// A sink catching up from `start = "beginning"` over a long log, in small batches (each one
/// a cursor write and a WAL sync), while records are appended: the appends do not wait for
/// the syncs, which are made with no lock held. The times are printed (`--nocapture`); the
/// bound asserted is loose, for a shared test machine: no append waits a second.
#[tokio::test]
async fn appends_do_not_wait_for_a_sink_catching_up() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.sqlite");
    {
        let log = attenuo_audit::SqliteAudit::open(&path).unwrap();
        for i in 0..2000 {
            log.append(record(i, RecordKind::Admin, now())).unwrap();
        }
    }
    let (c, rx) = collector(Mode::Accept, None).await;
    let mut s = sink(&rx.url("/ingest"));
    s.max_batch_records = 5;
    s.start = StartAt::Beginning;
    let cfg = config(&dir, vec![s]);
    let srv = up(&cfg).await;
    let state = srv.state.clone();
    let times = tokio::task::spawn_blocking(move || {
        let mut t = Vec::new();
        for i in 0..300 {
            let started = Instant::now();
            state
                .unscoped_audit()
                .append(record(i, RecordKind::Admin, now()))
                .unwrap();
            t.push(started.elapsed());
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        t
    })
    .await
    .unwrap();
    let caught_up_during = c.lines().len();
    let mut sorted = times.clone();
    sorted.sort();
    let p50 = sorted[sorted.len() / 2];
    let p99 = sorted[sorted.len() * 99 / 100];
    let max = *sorted.last().unwrap();
    eprintln!(
        "appends during catch-up: p50 {p50:?}, p99 {p99:?}, max {max:?}; the sink delivered \
         {caught_up_during} records meanwhile"
    );
    assert!(caught_up_during > 0, "the sink was catching up meanwhile");
    assert!(max < std::time::Duration::from_secs(1), "{max:?}");
    // The rest of the catch-up: about 2,300 records in batches of 5, each with a WAL sync,
    // which on a loaded machine takes longer than a fixed deadline allows. So the wait fails
    // only when the sink stops making progress for 20 s, not when it is merely slow.
    let head = srv.head();
    let mut delivered = c.lines().len() as u64;
    let mut moved = Instant::now();
    while delivered < head {
        assert!(
            moved.elapsed() < std::time::Duration::from_secs(20),
            "the sink stopped at {delivered} of {head} records"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        let now_delivered = c.lines().len() as u64;
        if now_delivered > delivered {
            delivered = now_delivered;
            moved = Instant::now();
        }
    }
    srv.down().await;
}

/// The server stops while the collector holds a batch it has received but not answered (as
/// if it crashed between send and commit). After the next start the same lines are sent
/// again, byte for byte, then the rest: the collector sees duplicates (which it drops by
/// seq) and no gap.
#[tokio::test]
async fn a_stop_with_a_batch_in_flight_sends_it_again_and_leaves_no_gap() {
    let (c, rx) = collector(Mode::Hold, None).await;
    let dir = tempfile::tempdir().unwrap();
    let mut s = sink(&rx.url("/ingest"));
    // Longer than the shutdown's grace: the stop, not the timeout, cuts the request.
    s.timeout_seconds = 60;
    let cfg = config(&dir, vec![s]);
    let srv = up(&cfg).await;
    srv.append(5, RecordKind::Admin, now());
    let head_before = srv.head();
    wait_for(|| c.held.lock().unwrap().len() == 1).await;
    let stopped = Instant::now();
    srv.down().await;
    // The grace (5 s) runs out and the request is cut; the stop does not hang on it.
    assert!(stopped.elapsed() < std::time::Duration::from_secs(15));
    let held = c.held_lines();
    assert_eq!(c.held.lock().unwrap().len(), 1, "sent once before the stop");
    assert!(!held.is_empty());

    c.set(Mode::Accept);
    let srv = up(&cfg).await;
    srv.append(3, RecordKind::Admin, now());
    let head = srv.head();
    assert!(head > head_before);
    wait_for(|| c.lines().len() as u64 >= head).await;
    let lines = c.lines();
    assert_eq!(seqs(&lines), (1..=head).collect::<Vec<_>>());
    assert_chain(&lines, 0);
    // The batch that was in flight came again, with the same lines.
    assert_eq!(&lines[..held.len()], &held[..]);
    // The collector has the lines before the sink commits its cursor: wait for the commit.
    let srv_ref = &srv;
    wait_for(|| srv_ref.status().lag_records == 0).await;
    let st = srv.status();
    assert_eq!(
        st.possible_duplicates_through, None,
        "cleared once delivered: {st:?}"
    );
    srv.down().await;
}

/// A collector that never answers does not slow the request path: root tokens are minted
/// at once while the sink waits.
#[tokio::test]
async fn a_slow_sink_does_not_delay_mints() {
    let (c, rx) = collector(Mode::Hold, None).await;
    let dir = tempfile::tempdir().unwrap();
    let mut s = sink(&rx.url("/ingest"));
    s.timeout_seconds = 300;
    let cfg = config(&dir, vec![s]);
    let srv = up(&cfg).await;
    srv.append(1, RecordKind::Admin, now());
    wait_for(|| c.held.lock().unwrap().len() == 1).await;
    let started = Instant::now();
    for _ in 0..5 {
        let (status, v) = srv
            .post(
                "/admin/root-token",
                json!({"subject": "alice", "issuer": "https://idp.example",
                       "agent": "planner", "capabilities": ["github:*"]}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{v}");
    }
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    let (code, _) = srv.readyz().await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        c.held.lock().unwrap().len(),
        1,
        "one batch in flight at a time"
    );
    srv.down().await;
}

/// A redirect is not followed and a long answer is not read past 64 KiB: both are failures,
/// and the same batch is sent again until the collector accepts it.
#[tokio::test]
async fn redirects_and_long_answers_are_failures_and_the_batch_is_sent_again() {
    let (c, rx) = collector(Mode::Redirect, None).await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(&dir, vec![sink(&rx.url("/ingest"))]);
    let srv = up(&cfg).await;
    srv.append(4, RecordKind::Admin, now());
    wait_for(|| c.attempts() >= 2).await;
    assert_eq!(
        c.redirected.load(Ordering::SeqCst),
        0,
        "a redirect is never followed"
    );
    let err = srv.status().last_error.unwrap();
    assert!(
        err.contains("307, a redirect, which is not followed"),
        "{err}"
    );

    // With its length stated, and streamed without one: both stop at 64 KiB.
    let srv_ref = &srv;
    for mode in [Mode::Huge, Mode::HugeChunked] {
        c.set(mode);
        let n = c.attempts();
        wait_for(|| c.attempts() >= n + 2).await;
        let n = c.attempts();
        wait_for(|| c.attempts() > n).await;
        let st = srv_ref.status();
        assert!(
            st.last_error
                .as_deref()
                .is_some_and(|e| e.contains("longer than 64 KiB")),
            "{mode:?}: {st:?}"
        );
        assert!(c.lines().is_empty(), "{mode:?}: nothing delivered");
        assert_eq!(st.delivered_since_start, 0, "{mode:?}");
    }

    c.set(Mode::Accept);
    let head = srv.head();
    wait_for(|| c.lines().len() as u64 >= head).await;
    assert_eq!(seqs(&c.lines()), (1..=head).collect::<Vec<_>>());
    assert_eq!(c.redirected.load(Ordering::SeqCst), 0);
    srv.down().await;
}

/// The URL rules and the secret sources refuse at start, and no message holds the URL's
/// query or a secret.
#[tokio::test]
async fn start_up_refuses_cleartext_off_loopback_user_info_and_open_secret_files() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = secret("q");
    let refuse = |url: String, needle: &str| {
        let mut cfg = config(&dir, vec![sink(&url)]);
        cfg.audit.sqlite_path = ":memory:".into();
        let e = attenuo_server::build(&cfg).err().expect("must refuse");
        let text = format!("{e:#}");
        assert!(text.contains(needle), "{needle}: {text}");
        assert!(!text.contains(&hidden), "{text}");
    };
    refuse(
        format!("http://10.0.0.7/ingest?k={hidden}"),
        "not a literal loopback",
    );
    refuse(
        format!("http://localhost:9/ingest?k={hidden}"),
        "localhost is a name",
    );
    refuse(
        format!("http://siem.example/ingest?k={hidden}"),
        "use https://",
    );
    refuse(
        format!("https://user:{hidden}@siem.example/ingest"),
        "carries user info",
    );
    refuse(
        format!("ftp://siem.example/?k={hidden}"),
        "the scheme `ftp`",
    );

    // A secret file open to others, an HMAC key that is too short, a missing variable.
    let token = secret("tok");
    let open = dir.path().join("open-token");
    std::fs::write(&open, &token).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
    let with = |f: &dyn Fn(&mut ExportSinkConfig)| {
        let mut s = sink("https://siem.example/ingest");
        f(&mut s);
        let mut cfg = config(&dir, vec![s]);
        cfg.audit.sqlite_path = ":memory:".into();
        format!(
            "{:#}",
            attenuo_server::build(&cfg).err().expect("must refuse")
        )
    };
    let e = with(&|s| s.token_path = Some(open.clone()));
    assert!(!e.contains(&token), "{e}");
    assert!(e.contains("token"), "{e}");
    let short = secret_file(&dir, "short", "too-short");
    let e = with(&|s| s.hmac_secret_path = Some(short.clone()));
    assert!(e.contains("at least 32 bytes"), "{e}");
    let var = format!("ATTENUO_TEST_UNSET_{}", uuid::Uuid::new_v4().simple());
    let e = with(&|s| s.token_env = Some(var.clone()));
    assert!(e.contains("token"), "{e}");
    let e = with(&|s| s.format = ExportFormat::SplunkHec);
    assert!(e.contains("needs the HEC token"), "{e}");

    // A key that would hold the secret itself does not exist.
    let text = format!(
        "[[audit.export]]\nname = \"siem\"\nformat = \"webhook\"\nurl = \
         \"https://siem.example/ingest\"\ntoken = \"{token}\"\n"
    );
    let e = format!("{:#}", Config::from_toml(&text).expect_err("must refuse"));
    assert!(e.contains("unknown field"), "{e}");
    // Two sinks of one name.
    let mut cfg = config(
        &dir,
        vec![sink("https://a.example/"), sink("https://b.example/")],
    );
    cfg.audit.sqlite_path = ":memory:".into();
    let e = format!("{:#}", attenuo_server::build(&cfg).err().unwrap());
    assert!(e.contains("used by another"), "{e}");
    // A full table parses.
    let cfg = Config::from_toml(
        "[[audit.export]]\nname = \"splunk\"\nformat = \"splunk_hec\"\nurl = \
         \"https://hec.example:8088/services/collector/event\"\ntoken_env = \"HEC_TOKEN\"\n\
         kinds = [\"decision\", \"admin\"]\nomit_arguments = true\nstart = \"now\"\n\
         max_lag_records = 100000\nsplunk_index = \"security\"\n",
    )
    .unwrap();
    let s = &cfg.audit.export[0];
    assert_eq!(
        (s.format, s.start, s.max_lag_records),
        (ExportFormat::SplunkHec, StartAt::Now, Some(100_000))
    );
    assert_eq!(s.kinds, Some(vec![RecordKind::Decision, RecordKind::Admin]));
}

// The global subscriber of this binary, installed once by the first test that asks.
static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct LogWriter;

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LOGS.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_logs() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_writer(|| LogWriter)
            .with_env_filter(tracing_subscriber::EnvFilter::new("trace"))
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .expect("no other test in this binary installs a subscriber");
    });
}

/// The token, the HMAC key and the URL's query appear in no log line (at any level, of any
/// crate), no status, no `/readyz` body, no metric and no `Debug` of the config, while the
/// sink fails and then delivers.
#[tokio::test]
async fn secrets_and_the_url_query_never_reach_logs_status_or_metrics() {
    capture_logs();
    let token = secret("tok");
    let key = secret("hmac");
    let query = secret("q");
    let (c, rx) = collector(Mode::Fail, Some(key.clone().into_bytes())).await;
    let dir = tempfile::tempdir().unwrap();
    let mut s = sink(&rx.url(&format!("/ingest?sig={query}")));
    s.token_path = Some(secret_file(&dir, "token", &token));
    s.hmac_secret_path = Some(secret_file(&dir, "hmac", &key));
    let cfg = config(&dir, vec![s]);
    let srv = up(&cfg).await;
    srv.append(3, RecordKind::Admin, now());
    wait_for(|| c.attempts() >= 2).await;
    let failing = (srv.sinks().await, srv.readyz().await.1, srv.metrics());
    c.set(Mode::Accept);
    let head = srv.head();
    wait_for(|| c.lines().len() as u64 >= head).await;
    let ok = (srv.sinks().await, srv.readyz().await.1, srv.metrics());
    let debug = format!(
        "{:?} {:?}",
        cfg.audit.export,
        srv.state.tenants().default_tenant().audit_export
    );
    let serialized = toml::to_string(&cfg.audit).unwrap();
    assert!(serialized.contains("[redacted]"), "{serialized}");
    srv.down().await;

    let logs = String::from_utf8_lossy(&LOGS.lock().unwrap()).into_owned();
    assert!(logs.contains("delivery failed"), "the capture works");
    for text in [
        serialized,
        logs,
        failing.0.to_string(),
        failing.1.to_string(),
        failing.2,
        ok.0.to_string(),
        ok.1.to_string(),
        ok.2,
        debug,
    ] {
        for s in [&token, &key, &query] {
            assert!(!text.contains(s.as_str()), "a secret leaked into: {text}");
        }
    }
}

/// With no `max_lag_records`, a prune never passes a sink's cursor: the plan stops before
/// it (`limited_by: export_behind`) and the prune answers 409 `export_behind` until the sink
/// has delivered.
#[tokio::test]
async fn a_prune_waits_for_a_sink_that_has_not_delivered() {
    let (c, rx) = collector(Mode::Fail, None).await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = prunable(&dir, vec![sink(&rx.url("/ingest"))]);
    let srv = up(&cfg).await;
    srv.append(25, RecordKind::Admin, old());
    let cs = srv.state.checkpoint_sink.as_ref().unwrap();
    wait_for(|| cs.delivered_through() >= Some(20)).await;

    let (status, plan) = srv.get("/admin/audit/prune/plan?through=20").await;
    assert_eq!(status, StatusCode::OK, "{plan}");
    assert_eq!(plan["guards"]["limited_by"], "export_behind", "{plan}");
    let (status, v) = srv.post("/admin/audit/prune", json!({"through": 20})).await;
    assert_eq!(
        (status, v["code"].as_str()),
        (StatusCode::CONFLICT, Some("export_behind")),
        "{v}"
    );
    assert!(v["detail"].as_str().unwrap().contains("siem"), "{v}");
    assert_eq!(srv.state.unscoped_audit().len().unwrap(), 25);
    // Which sink holds retention back is visible.
    let m = srv.metrics();
    assert_eq!(
        metric(&m, "audit_export_prune_holds_total", "siem"),
        Some(1),
        "{m}"
    );
    let v = srv.sinks().await;
    assert!(v["sinks"][0]["prune_held_at"].is_string(), "{v}");
    assert_eq!(v["sinks"][0]["prune_allowed_through"], 0, "{v}");

    c.set(Mode::Accept);
    let srv_ref = &srv;
    wait_for(|| metric(&srv_ref.metrics(), "audit_export_delivered_seq", "siem") >= Some(25)).await;
    let (status, v) = srv.post("/admin/audit/prune", json!({"through": 20})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(seqs(&c.lines())[..25], (1..=25).collect::<Vec<_>>()[..]);
    srv.down().await;
}

/// With `max_lag_records`, a prune may pass a sink that has fallen that far behind. The
/// records it drops are counted (status, metric, cursor row), logged, and the next record
/// the sink sends carries `stream.dropped`; the batch it was retrying is given up.
#[tokio::test]
async fn max_lag_lets_a_prune_drop_records_and_the_drop_is_counted_and_marked() {
    capture_logs();
    let (c, rx) = collector(Mode::Fail, None).await;
    let dir = tempfile::tempdir().unwrap();
    let mut s = sink(&rx.url("/ingest"));
    s.max_lag_records = Some(5);
    let cfg = prunable(&dir, vec![s]);
    let srv = up(&cfg).await;
    srv.append(25, RecordKind::Admin, old());
    let cs = srv.state.checkpoint_sink.as_ref().unwrap();
    wait_for(|| cs.delivered_through() >= Some(20)).await;
    wait_for(|| c.attempts() >= 1).await;

    let (status, v) = srv.post("/admin/audit/prune", json!({"through": 20})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    c.set(Mode::Accept);
    let head = srv.head();
    wait_for(|| c.lines().last().and_then(|l| l["seq"].as_u64()) >= Some(head)).await;
    // The collector has the lines before the sink commits its cursor: wait for the commit.
    let srv_ref = &srv;
    wait_for(|| srv_ref.status().lag_records == 0).await;

    let lines = c.lines();
    assert_eq!(lines[0]["seq"], 21, "nothing pruned is sent: {}", lines[0]);
    assert_eq!(lines[0]["stream"]["dropped"], 20, "{}", lines[0]);
    assert_eq!(lines[0]["stream"]["prev_seq"], 0);
    assert!(lines[1..]
        .iter()
        .all(|l| l["stream"].get("dropped").is_none()));
    assert_eq!(seqs(&lines), (21..=head).collect::<Vec<_>>());
    assert_chain(&lines, 0);

    let v = srv.sinks().await;
    let cursor = &v["sinks"][0]["cursor"];
    assert_eq!(cursor["dropped_total"], 20, "{v}");
    assert_eq!(
        (
            &cursor["last_drop"]["from"],
            &cursor["last_drop"]["through"]
        ),
        (&json!(1), &json!(20)),
        "{v}"
    );
    assert_eq!(cursor["pending_dropped"], 0, "{v}");
    let m = srv.metrics();
    assert_eq!(
        metric(&m, "audit_export_dropped_records_total", "siem"),
        Some(20),
        "{m}"
    );
    srv.down().await;
    let logs = String::from_utf8_lossy(&LOGS.lock().unwrap()).into_owned();
    assert!(
        logs.lines()
            .any(|l| l.contains("pruned before this sink delivered them")
                && l.contains("dropped=20")),
        "the drop is logged"
    );
}

/// Splunk HEC: `Authorization: Splunk <token>`, one event object per record with the line
/// as `event`, `time` in seconds, the configured `index`, `source`, `sourcetype` and
/// `host`; an answer with a `code` other than 0 is a failure.
#[tokio::test]
async fn splunk_hec_events_have_the_hec_shape_and_a_nonzero_code_is_a_failure() {
    let token = secret("hec");
    let (c, rx) = collector(Mode::HecError, None).await;
    let dir = tempfile::tempdir().unwrap();
    let mut s = sink(&rx.url("/ingest"));
    s.name = "splunk".into();
    s.format = ExportFormat::SplunkHec;
    s.token_path = Some(secret_file(&dir, "hec", &token));
    s.splunk_index = Some("security".into());
    s.splunk_host = Some("attenuo-1".into());
    let cfg = config(&dir, vec![s]);
    let srv = up(&cfg).await;
    srv.append(3, RecordKind::Admin, now());
    let srv_ref = &srv;
    wait_for(|| srv_ref.status().last_error.as_deref() == Some("Splunk HEC answered with code 6"))
        .await;
    // A 2xx that is not a HEC answer (a proxy's page, say) is not taken as delivered either.
    c.set(Mode::HecPlain);
    wait_for(|| {
        srv_ref
            .status()
            .last_error
            .is_some_and(|e| e.contains("not a Splunk HEC answer"))
    })
    .await;
    assert!(c.lines().is_empty());
    assert_eq!(srv.status().delivered_since_start, 0);
    c.set(Mode::Accept);
    let head = srv.head();
    wait_for(|| c.lines().len() as u64 >= head).await;
    for (h, _) in c.got.lock().unwrap().iter() {
        assert_eq!(h["authorization"], format!("Splunk {token}").as_str());
        assert_eq!(h["content-type"], "application/json");
    }
    let events = c.lines();
    let mut inner = Vec::new();
    for ev in &events {
        let keys: Vec<&str> = ev.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            ["event", "host", "index", "source", "sourcetype", "time"],
            "{ev}"
        );
        assert_eq!(ev["source"], "attenuo");
        assert_eq!(ev["sourcetype"], "attenuo:audit");
        assert_eq!(ev["index"], "security");
        assert_eq!(ev["host"], "attenuo-1");
        let at = OffsetDateTime::parse(
            ev["event"]["record"]["at"].as_str().unwrap(),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let t = ev["time"].as_f64().unwrap();
        assert!((t - at.unix_timestamp() as f64).abs() < 1.0, "{ev}");
        assert_eq!(ev["event"]["stream"]["sink"], "splunk");
        inner.push(ev["event"].clone());
    }
    assert_eq!(seqs(&inner), (1..=head).collect::<Vec<_>>());
    assert_chain(&inner, 0);
    srv.down().await;
}

/// `kinds` keeps only the records of those kinds (`stream.prev_seq` then names the record
/// sent before, not the seq before), the cursor still moves past the rest, and
/// `omit_arguments` leaves out `arguments_digest` and says so in `stream.omitted`.
#[tokio::test]
async fn kinds_filters_records_and_omit_arguments_leaves_out_the_digest() {
    let (c, rx) = collector(Mode::Accept, None).await;
    let dir = tempfile::tempdir().unwrap();
    let mut s = sink(&rx.url("/ingest"));
    s.kinds = Some(vec![RecordKind::Decision]);
    s.omit_arguments = true;
    let cfg = config(&dir, vec![s]);
    let srv = up(&cfg).await;
    for i in 0..12 {
        let kind = if i % 3 == 0 {
            RecordKind::Decision
        } else {
            RecordKind::Admin
        };
        srv.state
            .unscoped_audit()
            .append(record(i, kind, now()))
            .unwrap();
    }
    // The last record is one the filter leaves out: the cursor still reaches the head.
    srv.append(1, RecordKind::Admin, now());
    let head = srv.head();
    let srv_ref = &srv;
    wait_for(|| metric(&srv_ref.metrics(), "audit_export_delivered_seq", "siem") == Some(head))
        .await;
    let v = srv.sinks().await;
    assert_eq!(v["sinks"][0]["cursor"]["delivered_seq"], head, "{v}");

    let lines = c.lines();
    let want: Vec<u64> = (1..=head)
        .filter(|s| {
            srv.state
                .unscoped_audit()
                .entry_at(*s)
                .unwrap()
                .unwrap()
                .record
                .kind
                == RecordKind::Decision
        })
        .collect();
    assert_eq!(seqs(&lines), want);
    assert_eq!(want.len(), 4);
    let mut prev = 0;
    for l in &lines {
        assert_eq!(l["record"]["kind"], "decision");
        assert_eq!(l["stream"]["prev_seq"], prev, "{l}");
        assert_eq!(l["stream"]["omitted"], json!(["arguments_digest"]), "{l}");
        assert!(l["record"].get("arguments_digest").is_none(), "{l}");
        assert!(
            l.get("entry_hash").is_none() && l.get("prev_hash").is_none(),
            "{l}"
        );
        assert_eq!(l["stream"]["hashes"], "blinded-hmac-sha256", "{l}");
        prev = l["seq"].as_u64().unwrap();
    }
    srv.down().await;
}

/// The lines of sink `name`, in the order received.
fn lines_of(c: &Collector, name: &str) -> Vec<Value> {
    c.lines()
        .into_iter()
        .filter(|l| l["stream"]["sink"] == name)
        .collect()
}

/// `blinded_prev_hash` of each line is `blinded_entry_hash` of the line before (the seqs
/// follow each other: no filter).
fn assert_blinded_chain(lines: &[Value]) {
    for w in lines.windows(2) {
        assert_eq!(w[1]["seq"].as_u64(), w[0]["seq"].as_u64().map(|s| s + 1));
        assert_eq!(
            w[1]["blinded_prev_hash"], w[0]["blinded_entry_hash"],
            "{}",
            w[1]
        );
    }
    for l in lines {
        assert!(
            l.get("entry_hash").is_none() && l.get("prev_hash").is_none(),
            "{l}"
        );
        assert_eq!(l["stream"]["hashes"], "blinded-hmac-sha256", "{l}");
    }
}

/// With `omit_arguments` the plain hashes never leave: the blinded ones chain line to line,
/// across batches and across a restart (the key is kept in the cursor row), are not the
/// same for two sinks, and the key is in no status, route or log line.
#[tokio::test]
async fn omitted_arguments_blind_the_hashes_with_a_key_kept_per_sink() {
    capture_logs();
    let (c, rx) = collector(Mode::Accept, None).await;
    let dir = tempfile::tempdir().unwrap();
    let mut a = sink(&rx.url("/ingest"));
    a.name = "a".into();
    a.omit_arguments = true;
    a.max_batch_records = 3;
    let mut b = sink(&rx.url("/ingest"));
    b.name = "b".into();
    b.omit_arguments = true;
    let cfg = config(&dir, vec![a, b]);
    let srv = up(&cfg).await;
    srv.append(10, RecordKind::Admin, now());
    let head = srv.head();
    wait_for(|| lines_of(&c, "a").len() as u64 >= head && lines_of(&c, "b").len() as u64 >= head)
        .await;
    let key = srv
        .state
        .unscoped_audit()
        .export_blind_key("a")
        .unwrap()
        .unwrap();
    let shown = srv.sinks().await.to_string();
    srv.down().await;
    let la = lines_of(&c, "a");
    let lb = lines_of(&c, "b");
    assert_eq!(seqs(&la), (1..=head).collect::<Vec<_>>());
    assert_blinded_chain(&la);
    assert_blinded_chain(&lb);
    assert!(c.got.lock().unwrap().len() >= 4, "several batches");
    for (x, y) in la.iter().zip(&lb) {
        assert_ne!(x["blinded_entry_hash"], y["blinded_entry_hash"]);
    }

    // After a restart the same key: the next line links to the last one before.
    let srv = up(&cfg).await;
    srv.append(4, RecordKind::Admin, now());
    let head = srv.head();
    wait_for(|| lines_of(&c, "a").len() as u64 >= head).await;
    srv.down().await;
    let la = lines_of(&c, "a");
    assert_eq!(seqs(&la), (1..=head).collect::<Vec<_>>());
    assert_blinded_chain(&la);

    let logs = String::from_utf8_lossy(&LOGS.lock().unwrap()).into_owned();
    for text in [&shown, &logs] {
        assert!(!text.contains(&hex::encode(key)), "the blind key is shown");
        assert!(!text.contains("blind_key"));
    }
}

/// A WAL sync that fails before a batch fails closed: no request leaves the process, the
/// error is shown, counted and backed off like a failed delivery, and the sink is degraded;
/// once syncs work again the records arrive.
#[tokio::test]
async fn a_failed_sync_sends_nothing_and_degrades_the_sink() {
    let (c, rx) = collector(Mode::Accept, None).await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(&dir, vec![sink(&rx.url("/ingest"))]);
    let srv = up(&cfg).await;
    srv.state.unscoped_audit().fail_export_syncs(true);
    srv.append(3, RecordKind::Admin, now());
    let srv_ref = &srv;
    wait_for(|| srv_ref.status().consecutive_failures >= 5).await;
    let st = srv.status();
    assert!(st.degraded, "{st:?}");
    assert!(
        st.last_error
            .as_deref()
            .is_some_and(|e| e.contains("cannot sync the WAL")),
        "{st:?}"
    );
    assert_eq!(c.attempts(), 0, "nothing was sent");
    srv.state.unscoped_audit().fail_export_syncs(false);
    let head = srv.head();
    wait_for(|| c.lines().len() as u64 >= head).await;
    wait_for(|| !srv_ref.status().degraded).await;
    let st = srv.status();
    assert_eq!((st.consecutive_failures, st.last_error), (0, None));
    srv.down().await;
}

/// A batch given up after a prune moved the cursor past it leaves a sink with five or more
/// failures and, here, nothing more to send (the filter leaves out what follows): once it is
/// caught up, it is no longer degraded and its last error is cleared.
#[tokio::test]
async fn a_sink_caught_up_after_a_drop_is_no_longer_degraded() {
    let (c, rx) = collector(Mode::Fail, None).await;
    let dir = tempfile::tempdir().unwrap();
    let mut s = sink(&rx.url("/ingest"));
    s.kinds = Some(vec![RecordKind::Decision]);
    s.max_lag_records = Some(0);
    let cfg = prunable(&dir, vec![s]);
    let srv = up(&cfg).await;
    srv.append(20, RecordKind::Decision, old());
    let cs = srv.state.checkpoint_sink.as_ref().unwrap();
    wait_for(|| cs.delivered_through() >= Some(20)).await;
    let srv_ref = &srv;
    wait_for(|| srv_ref.status().consecutive_failures >= 5).await;
    assert!(srv.status().degraded);
    let (status, v) = srv.post("/admin/audit/prune", json!({"through": 20})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    wait_for(|| srv_ref.status().lag_records == 0 && !srv_ref.status().degraded).await;
    let st = srv.status();
    assert_eq!(
        (st.consecutive_failures, &st.last_error),
        (0, &None),
        "{st:?}"
    );
    assert!(c.lines().is_empty());
    srv.down().await;
}

/// A sink taken out of the file while a prune passes its cursor, then put back: before it
/// sends anything it counts the records it lost and carries the count to the receiver
/// (`export_skip_pruned`), instead of halting on the gap.
#[tokio::test]
async fn a_sink_put_back_after_a_prune_counts_its_gap_and_goes_on() {
    let (c, rx) = collector(Mode::Fail, None).await;
    let dir = tempfile::tempdir().unwrap();
    let with = prunable(&dir, vec![sink(&rx.url("/ingest"))]);
    let srv = up(&with).await;
    srv.append(25, RecordKind::Admin, old());
    let srv_ref = &srv;
    wait_for(|| srv_ref.status().consecutive_failures >= 1).await;
    srv.down().await;

    let without = prunable(&dir, Vec::new());
    let srv = up(&without).await;
    // A checkpoint shipped by this process, so `[audit.sink]` is known to be caught up.
    srv.append(10, RecordKind::Admin, old());
    let cs = srv.state.checkpoint_sink.as_ref().unwrap();
    wait_for(|| cs.delivered_through() >= Some(30)).await;
    let (status, v) = srv.post("/admin/audit/prune", json!({"through": 20})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    srv.down().await;

    c.set(Mode::Accept);
    let srv = up(&with).await;
    let head = srv.head();
    wait_for(|| c.lines().last().and_then(|l| l["seq"].as_u64()) >= Some(head)).await;
    let lines = c.lines();
    assert_eq!(lines[0]["seq"], 21, "{}", lines[0]);
    assert_eq!(lines[0]["stream"]["dropped"], 20, "{}", lines[0]);
    // The receiver holds the last line before its reply reaches the sink, and the sink marks
    // itself Ok only once it commits that reply, so wait for the commit.
    let srv_ref = &srv;
    wait_for(|| srv_ref.status().state == attenuo_server::audit_export::SinkState::Ok).await;
    srv.down().await;
}

/// The automatic prune notes a hold too, at both places it can meet one: when its plan is
/// limited by a sink (skipped before it starts), and when the prune itself is refused
/// because a sink fell behind between the plan and the prune (here a sink registered at that
/// moment, through the test hook that runs before the prune's lock).
#[tokio::test]
async fn the_automatic_prune_notes_the_sink_that_holds_it_back() {
    use attenuo_server::auto_prune::OUTCOME_SKIPPED;
    let (c, rx) = collector(Mode::Fail, None).await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = prunable(&dir, vec![sink(&rx.url("/ingest"))]);
    cfg.audit.retention.prune = PruneMode::Auto;
    cfg.audit.retention.keep_seconds = Some(7_776_000);
    cfg.audit.retention.interval_seconds = Some(86_400);
    let srv = up(&cfg).await;
    srv.append(25, RecordKind::Admin, old());
    srv.append(1, RecordKind::Admin, now() - time::Duration::days(10));
    let cs = srv.state.checkpoint_sink.as_ref().unwrap();
    wait_for(|| cs.delivered_through() >= Some(20)).await;

    let run = attenuo_server::auto_prune_once(&srv.state).await;
    assert_eq!(
        (run.outcome, run.reason),
        (OUTCOME_SKIPPED, "export_behind")
    );
    assert_eq!(
        metric(&srv.metrics(), "audit_export_prune_holds_total", "siem"),
        Some(1)
    );
    assert!(srv.status().prune_held_at.is_some());

    c.set(Mode::Accept);
    let head = srv.head();
    wait_for(|| c.lines().len() as u64 >= head).await;
    let srv_ref = &srv;
    wait_for(|| srv_ref.status().lag_records == 0).await;
    let audit = srv.state.unscoped_audit().clone();
    srv.state.unscoped_audit().on_next_prune(move || {
        audit
            .export_register(
                &[
                    attenuo_audit::ExportSinkSpec {
                        name: "siem".into(),
                        max_lag_records: None,
                        start: attenuo_audit::ExportStart::Beginning,
                    },
                    attenuo_audit::ExportSinkSpec {
                        name: "late".into(),
                        max_lag_records: None,
                        start: attenuo_audit::ExportStart::Beginning,
                    },
                ],
                OffsetDateTime::now_utc(),
            )
            .unwrap();
    });
    let run = attenuo_server::auto_prune_once(&srv.state).await;
    assert_eq!(
        (run.outcome, run.reason),
        (OUTCOME_SKIPPED, "export_behind"),
        "{run:?}"
    );
    assert_eq!(
        metric(&srv.metrics(), "audit_export_prune_holds_total", "late"),
        Some(1)
    );
    srv.down().await;
}

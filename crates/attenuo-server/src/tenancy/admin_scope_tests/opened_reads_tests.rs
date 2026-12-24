//! The admin reads that open sealed records (ADR-0040 section 8), on a SQLite store: the default
//! tenant's chain, the chain of the tenant `alpha` and the platform's, each sealed under keys of
//! its own. Each chain starts with one entry in the clear. The Postgres side is in
//! `tests/cluster_postgres.rs`.

use attenuo_audit::record_seal::testing::{unavailable, TestRecordSealer, TestRecordSealing};
use attenuo_audit::{
    AuditEntry, AuditError, LeaseRegistry as _, OpenedEnd, RunLimits as _, SealingFault,
    OPENED_FORMAT,
};
use attenuo_core::{DecisionRecord, TenantId};

use super::*;

/// The three chains, sealed.
struct Sealed {
    app: axum::Router,
    state: Arc<AppState>,
    sealing: Arc<TestRecordSealing>,
    _f: Fixture,
}

/// One chain, as its reader reaches it.
#[derive(Clone)]
struct Chain {
    tenant: TenantId,
    /// What comes before `/audit` in the paths of its reads.
    path: &'static str,
    /// A viewer's token.
    token: String,
}

fn chains() -> [Chain; 3] {
    [
        Chain {
            tenant: TenantId::default_tenant(),
            path: "/admin",
            token: legacy(),
        },
        Chain {
            tenant: TenantId::parse("alpha").unwrap(),
            path: "/t/alpha/admin",
            token: tenant_op("alpha", "viewer"),
        },
        Chain {
            tenant: TenantId::platform(),
            path: "/admin/platform",
            token: platform_op("viewer"),
        },
    ]
}

/// A decision of `who`, whose names only an opened record has.
fn decision(who: &str) -> DecisionRecord {
    serde_json::from_value(json!({
        "id": uuid::Uuid::new_v4(),
        "at": "2026-12-20T10:00:00Z",
        "kind": "decision",
        "chain_id": "l1",
        "decision": "allow",
        "reason": "policy_allow",
        "originating_subject": format!("user:{who}"),
        "agents": ["agent:planner"],
        "chain_depth": 1,
        "chain_digest": "",
        "leases": ["l1"],
        "server": "bank",
        "tool": "send",
        "arguments_digest": "",
    }))
    .unwrap()
}

impl Sealed {
    async fn new() -> Self {
        let f = Fixture::new();
        let (app, state) = enabled_server(&f, &f.config, None);
        tenant(&state, "alpha").await;
        let tenants = chains().map(|c| c.tenant);
        for t in &tenants {
            let _ = append(&state, t, decision("clear"));
        }
        let sealing = seal_records(&f, &state, &tenants);
        Self {
            app,
            state,
            sealing,
            _f: f,
        }
    }

    fn append(&self, t: &TenantId, record: DecisionRecord) -> AuditEntry {
        let e = append(&self.state, t, record);
        assert!(e.is_sealed());
        e
    }

    fn sealer(&self, t: &TenantId) -> &Arc<TestRecordSealer> {
        self.sealing.sealer(t)
    }

    async fn get(&self, c: &Chain, path: &str) -> (StatusCode, String) {
        get_text(&self.app, &format!("{}{path}", c.path), &c.token).await
    }

    /// The answer to a read of `path`, whose body is not read yet.
    async fn start(&self, c: &Chain, path: &str) -> axum::response::Response {
        let req = Request::builder()
            .uri(format!("{}{path}", c.path))
            .header("authorization", format!("Bearer {}", c.token))
            .body(Body::empty())
            .unwrap();
        self.app.clone().oneshot(req).await.unwrap()
    }
}

fn append(state: &AppState, t: &TenantId, record: DecisionRecord) -> AuditEntry {
    let options = attenuo_audit::ChainOptions {
        synced: false,
        slack: false,
    };
    let log = state.unscoped_audit();
    match t.is_default() {
        true => log.append(record),
        false => log.chain_append(t, record, options),
    }
    .unwrap()
}

fn withdrawn() -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Withdrawn,
        detail: "the key was disabled".into(),
    }
}

fn refused() -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Refused,
        detail: "the record does not open".into(),
    }
}

fn values(text: &str) -> Vec<Value> {
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// The lines of a body up to where it ended, and the error it ended with.
async fn read_to_the_end(res: axum::response::Response) -> (String, Option<String>) {
    use futures_util::StreamExt as _;
    assert_eq!(res.status(), StatusCode::OK);
    let mut body = res.into_body().into_data_stream();
    let mut text = String::new();
    while let Some(chunk) = body.next().await {
        match chunk {
            Ok(b) => text.push_str(std::str::from_utf8(&b).unwrap()),
            Err(e) => {
                assert!(body.next().await.is_none(), "nothing follows the error");
                return (text, Some(e.to_string()));
            }
        }
    }
    (text, None)
}

// ----- `GET /admin/audit/export?open=true` -----

/// The opened copy of a chain, for a viewer: every record of it in the clear, the ones that were
/// sealed marked, a last line that counts them, and neither an anchor nor a checkpoint. A chain
/// is opened with its own keys only, and the export without `open` keeps its envelopes.
#[tokio::test]
async fn an_opened_export_opens_the_records_of_its_own_chain() {
    let s = Sealed::new().await;
    for c in chains() {
        let t = &c.tenant;
        let first = s.state.stores_of(t.clone()).audit.range(1, 1000).unwrap();
        let seq = first.last().unwrap().seq + 1;
        let sealed = ["mallory", "trent"].map(|who| {
            let r = decision(who);
            (s.append(t, r.clone()), r)
        });
        let of_others = |s: &Sealed| -> usize {
            let others = chains().into_iter().filter(|o| o.tenant != *t);
            others.map(|o| s.sealer(&o.tenant).opened()).sum()
        };
        let asked = of_others(&s);

        let (status, text) = s.get(&c, "/audit/export?open=true").await;
        assert_eq!(status, StatusCode::OK, "{text}");
        let lines = values(&text);
        let (_, stored) = s.get(&c, "/audit/export").await;
        let stored = values(&stored);
        let mut header = stored[0].clone();
        header["format"] = json!(OPENED_FORMAT);
        header["exported_at"] = lines[0]["exported_at"].clone();
        assert_eq!(lines[0], header);
        assert_eq!(lines[0].get("chain").is_some(), !t.is_default());
        let last = lines.len() - 1;
        assert_eq!(last as u64, seq + 2, "a header, the entries and the end");
        for (line, stored) in lines[1..last].iter().zip(&stored[1..]) {
            let mut want = stored.clone();
            if let Some((_, r)) = sealed.iter().find(|(e, _)| stored["seq"] == e.seq) {
                assert!(stored["record"].get("ct").is_some());
                want["sealed"] = json!(true);
                let mut r = r.clone();
                r.tenant = (!t.is_default()).then(|| t.to_string());
                want["record"] = serde_json::to_value(r).unwrap();
            }
            assert_eq!(*line, want, "{t}");
        }
        assert_eq!(
            lines[last],
            json!({"type": "end", "entries": seq + 1, "opened": 2, "unopened": 0})
        );
        assert_eq!(of_others(&s), asked, "{t}: the keys of its own chain only");
        assert!(attenuo_audit::parse_export(&text).is_err());

        // The filters and the range are those of the clear export.
        let query = format!("/audit/export?open=true&from={seq}&tool=send&decision=allow");
        let (_, text) = s.get(&c, &query).await;
        let lines = values(&text);
        assert_eq!(lines.len(), 4, "{text}");
        assert_eq!(
            lines[0]["filter"],
            json!({"tool": "send", "decision": "allow"})
        );
        assert_eq!(lines[1]["record"]["originating_subject"], "user:mallory");
        let (_, text) = s.get(&c, "/audit/export?open=true&chain_id=nobody").await;
        assert_eq!(
            values(&text)[1],
            json!({"type": "end", "entries": 0, "opened": 0, "unopened": 0})
        );
    }
}

/// An entry whose key was withdrawn and one that does not open keep their envelopes, say why,
/// and are counted; the entries after them are opened.
#[tokio::test]
async fn an_opened_export_marks_what_it_could_not_open() {
    let s = Sealed::new().await;
    for c in chains() {
        let entries = ["a", "b", "c"].map(|who| s.append(&c.tenant, decision(who)));
        s.sealer(&c.tenant).fail_open(withdrawn());
        s.sealer(&c.tenant).fail_open(refused());
        let path = format!("/audit/export?open=true&from={}", entries[0].seq);
        let (text, error) = read_to_the_end(s.start(&c, &path).await).await;
        assert_eq!(error, None);
        let lines = values(&text);
        for ((line, e), why) in
            lines[1..]
                .iter()
                .zip(&entries)
                .zip([Some("key_withdrawn"), Some("not_opened"), None])
        {
            assert_eq!(line["sealed"], true);
            assert_eq!(line.get("unopened").map(|w| w.as_str().unwrap()), why);
            let envelope: Value = serde_json::from_str(&e.stored_json()).unwrap();
            assert_eq!(line["record"] == envelope, why.is_some(), "{line}");
        }
        assert_eq!(
            lines[4],
            json!({"type": "end", "entries": 3, "opened": 1, "unopened": 2})
        );
    }
}

/// A copy that cannot be finished ends with an error, and has no last line: a key that cannot be
/// had for now, a fault of the store, and a prune that takes entries still to come. Once a key
/// could not be had, none is asked for again.
#[tokio::test]
async fn an_opened_export_that_cannot_be_finished_ends_with_an_error() {
    let s = Sealed::new().await;
    for c in chains() {
        let t = &c.tenant;
        let first = s.append(t, decision("a")).seq;
        let _ = ["b", "c", "d"].map(|who| s.append(t, decision(who)));
        let sealer = Arc::clone(s.sealer(t));
        let asked = sealer.opened();
        let faults = Arc::clone(&sealer);
        sealer.after_open(move || faults.fail_open(unavailable()));
        let path = format!("/audit/export?open=true&from={first}");
        let (text, error) = read_to_the_end(s.start(&c, &path).await).await;
        let error = error.unwrap_or_else(|| panic!("{t}: no error after {text}"));
        assert!(error.contains(&format!("seq {}", first + 1)), "{error}");
        assert_eq!(sealer.opened() - asked, 2, "{t}");
        assert_eq!(OpenedEnd::parse(text.lines().last().unwrap()), None);

        // The whole of it once the key can be had again.
        let (text, error) = read_to_the_end(s.start(&c, &path).await).await;
        assert_eq!(error, None);
        let end = OpenedEnd::parse(text.lines().last().unwrap()).unwrap();
        assert_eq!((end.entries, end.opened, end.unopened), (4, 4, 0));
    }

    let c = &chains()[0];
    let started = s.start(c, "/audit/export?open=true").await;
    let sql = |text: &str| {
        let log = s.state.unscoped_audit();
        log.with_connection(|c| Ok(c.execute_batch(text)?)).unwrap();
    };
    sql("ALTER TABLE audit RENAME TO audit_away");
    let (text, error) = read_to_the_end(started).await;
    assert!(error.is_some(), "{text}");
    assert_eq!(text.lines().count(), 1, "{text}");
    sql("ALTER TABLE audit_away RENAME TO audit");
}

/// When the client goes away, the record at work is the last one a key is asked for.
#[tokio::test]
async fn an_opened_export_stops_when_its_client_goes_away() {
    let s = Sealed::new().await;
    let c = chains()[0].clone();
    let first = s.append(&c.tenant, decision("a")).seq;
    (0..20).for_each(|_| drop(s.append(&c.tenant, decision("b"))));
    let sealer = Arc::clone(s.sealer(&c.tenant));
    let asked = sealer.opened();
    let (opening, opened) = tokio::sync::oneshot::channel();
    let (go_on, wait) = std::sync::mpsc::channel::<()>();
    let (ended, end) = tokio::sync::oneshot::channel::<()>();
    sealer.after_open(move || {
        opening.send(()).unwrap();
        wait.recv().unwrap();
        // Dropped when the closure is, which is once the first record was opened.
        drop(ended);
    });
    let res = s
        .start(&c, &format!("/audit/export?open=true&from={first}"))
        .await;
    let reading = tokio::spawn(read_to_the_end(res));
    opened.await.unwrap();
    reading.abort();
    assert!(reading.await.unwrap_err().is_cancelled());
    go_on.send(()).unwrap();
    let _ = end.await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(sealer.opened() - asked, 1);
}

/// `open` is refused before a line is sent on a chain that has no keys, and when it is no
/// boolean. `open=false` is the export without it.
#[tokio::test]
async fn open_needs_a_chain_with_keys_and_a_boolean() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    tenant(&state, "alpha").await;
    let default = TenantId::default_tenant();
    append(&state, &default, decision("clear"));
    // The default tenant's records are sealed; those of the others are not.
    seal_records(&f, &state, std::slice::from_ref(&default));
    append(&state, &default, decision("sealed"));
    for c in chains() {
        let path = |q: &str| format!("{}/audit/export{q}", c.path);
        let (status, text) = get_text(&app, &path("?open=true"), &c.token).await;
        if c.tenant.is_default() {
            assert_eq!(status, StatusCode::OK, "{text}");
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
            assert!(text.contains("this chain has no keys here"), "{text}");
        }
        for bad in ["1", "yes", "True", ""] {
            let (status, text) = get_text(&app, &path(&format!("?open={bad}")), &c.token).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {text}");
            assert!(text.contains("the query parameter `open`"), "{text}");
        }
        let (status, plain) = get_text(&app, &path(""), &c.token).await;
        assert_eq!(status, StatusCode::OK, "{plain}");
        let (_, closed) = get_text(&app, &path("?open=false"), &c.token).await;
        let without_time = |text: &str| {
            let mut lines = values(text);
            let at = lines[0].as_object_mut().unwrap().remove("exported_at");
            assert!(at.is_some());
            lines
        };
        assert_eq!(without_time(&closed), without_time(&plain));
        assert!(plain.contains("attenuo-audit-export-v"), "{plain}");
    }
}

// ----- `GET /admin/audit/entries/{seq}` and `/admin/audit/records/{id}` -----

impl Sealed {
    /// The view of `e`, asked for by its seq or by its id.
    async fn entry(&self, c: &Chain, e: &AuditEntry, by_id: bool) -> (StatusCode, Value) {
        let path = match by_id {
            true => format!("/audit/records/{}", e.record.id),
            false => format!("/audit/entries/{}", e.seq),
        };
        get(&self.app, &format!("{}{path}", c.path), &c.token).await
    }
}

/// A successful policy reload.
fn policy_reload() -> DecisionRecord {
    let mut r = decision("operator");
    r.kind = attenuo_core::RecordKind::Admin;
    r.tool = "admin.policies.reload".into();
    r.chain_id = None;
    r.leases = Vec::new();
    r
}

/// A sealed entry is shown opened, and says so; a clear one is shown as it is stored, with no
/// member added.
#[tokio::test]
async fn an_entry_is_shown_opened() {
    let s = Sealed::new().await;
    for c in chains() {
        let t = &c.tenant;
        let mut record = decision("mallory");
        let sealed = s.append(t, record.clone());
        record.tenant = (!t.is_default()).then(|| t.to_string());
        let reload = s.append(t, policy_reload()).seq;
        let clear = s.state.stores_of(t.clone()).audit.range(1, 1).unwrap();
        for by_id in [false, true] {
            let (status, view) = s.entry(&c, &sealed, by_id).await;
            assert_eq!(status, StatusCode::OK, "{view}");
            assert_eq!(
                view["entry"],
                json!({
                    "seq": sealed.seq,
                    "prev_hash": sealed.prev_hash,
                    "entry_hash": sealed.entry_hash,
                    "record": serde_json::to_value(&record).unwrap(),
                    "content": "opened",
                })
            );
            assert_eq!(view["policy_reloaded_after"], reload, "{view}");
            let leases = view["lease_states"].as_array().unwrap();
            assert_eq!(leases.len(), usize::from(!t.is_platform()), "{view}");

            let asked = s.sealer(t).opened();
            let (status, view) = s.entry(&c, &clear[0], by_id).await;
            assert_eq!(status, StatusCode::OK, "{view}");
            assert_eq!(view["entry"], serde_json::to_value(&clear[0]).unwrap());
            assert_eq!(s.sealer(t).opened(), asked, "a clear entry needs no key");
        }
        let (_, view) = s.entry(&c, &s.append(t, decision("last")), false).await;
        assert_eq!(view["policy_reloaded_after"], Value::Null);
        assert!(view.get("policy_reloaded_after").is_some(), "{view}");
    }
}

/// An entry that is not opened shows its clear header and why, and never a record that looks
/// whole. The leases are in the header, so their states are shown. Whether the policy was
/// reloaded is left out when no key can be had to look for it.
#[tokio::test]
async fn an_entry_that_is_not_opened_shows_its_header() {
    let s = Sealed::new().await;
    for c in chains() {
        let t = &c.tenant;
        let e = s.append(t, decision("mallory"));
        let reload = s.append(t, policy_reload()).seq;
        for (fault, content) in [
            (unavailable(), "key_unavailable"),
            (withdrawn(), "key_withdrawn"),
            (refused(), "not_opened"),
        ] {
            s.sealer(t).fail_open(fault);
            let (status, view) = s.entry(&c, &e, false).await;
            assert_eq!(status, StatusCode::OK, "{view}");
            let entry = &view["entry"];
            assert_eq!(entry["content"], content);
            let mut header: Value = serde_json::from_str(&e.stored_json()).unwrap();
            for hidden in ["ct", "nonce"] {
                assert!(header.as_object_mut().unwrap().remove(hidden).is_some());
            }
            assert_eq!(entry["record"], header, "{content}");
            assert!(entry["record"]["sealed"].is_string());
            assert!(serde_json::from_value::<DecisionRecord>(header).is_err());
            assert_eq!(entry["entry_hash"], e.entry_hash);
            let leases = view["lease_states"].as_array().unwrap();
            assert_eq!(leases.len(), usize::from(!t.is_platform()), "{view}");
            let want = (content != "key_unavailable").then(|| json!(reload));
            assert_eq!(view.get("policy_reloaded_after"), want.as_ref(), "{view}");
        }
        // The entry opens, and the search needs the index key.
        for fault in [unavailable(), withdrawn()] {
            s.sealer(t).fail_tags(fault);
            let (status, view) = s.entry(&c, &e, false).await;
            assert_eq!(status, StatusCode::OK, "{view}");
            assert_eq!(view["entry"]["content"], "opened");
            assert_eq!(view.get("policy_reloaded_after"), None, "{view}");
        }
    }
}

/// A log that was not given the keys of its sealed entries says so of each, and cannot say
/// whether the policy was reloaded after. The export says that it has no keys.
#[tokio::test]
async fn an_entry_of_a_log_without_its_keys_is_not_opened() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let c = &chains()[0];
    let off = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let tenants = std::slice::from_ref(&c.tenant);
    seal_records_with(&f, &state, tenants, |keys| Arc::new(Off(keys, off.clone())));
    let e = append(&state, &c.tenant, decision("mallory"));
    append(&state, &c.tenant, policy_reload());
    let path = format!("/admin/audit/entries/{}", e.seq);
    let (_, view) = get(&app, &path, &c.token).await;
    assert_eq!(view["entry"]["content"], "opened", "{view}");
    assert_eq!(view["policy_reloaded_after"], e.seq + 1, "{view}");

    off.store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, view) = get(&app, &path, &c.token).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["entry"]["content"], "key_unavailable");
    assert_eq!(view.get("policy_reloaded_after"), None, "{view}");
    // A clear entry before it is shown whole, and what it asks of the sealed ones is not known.
    let (_, view) = get(&app, "/admin/audit/entries/1", &c.token).await;
    assert_eq!(view["entry"].get("content"), None, "{view}");
    assert_eq!(view.get("policy_reloaded_after"), None, "{view}");
    let (status, body) = get(&app, "/admin/audit/export?open=true", &c.token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

/// Keys that can be taken from the log.
struct Off(Arc<TestRecordSealing>, Arc<std::sync::atomic::AtomicBool>);

impl attenuo_audit::record_seal::RecordSealing for Off {
    fn tenant(&self, t: &TenantId) -> Option<Arc<dyn attenuo_audit::record_seal::RecordSealer>> {
        let off = self.1.load(std::sync::atomic::Ordering::SeqCst);
        (!off).then(|| self.0.tenant(t)).flatten()
    }
}

/// A fault of the store is the answer, not a member of the entry.
#[tokio::test]
async fn a_store_fault_is_the_answer_of_a_view() {
    let s = Sealed::new().await;
    let c = &chains()[0];
    let e = s.append(&c.tenant, decision("mallory"));
    s.sealer(&c.tenant)
        .fail_open(AuditError::Storage("the disk went away".into()));
    let (status, body) = s.entry(c, &e, false).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
}

/// After the first key that cannot be had, no other is asked for in a page, and each entry after
/// it says the same. A key that was withdrawn stops nothing.
#[tokio::test]
async fn a_page_asks_for_no_key_after_one_that_cannot_be_had() {
    use crate::routes::shown_entry::shown_entries;

    let s = Sealed::new().await;
    for c in chains() {
        let t = &c.tenant;
        let audit = s.state.stores_of(t.clone()).audit;
        let first = audit.range(1, 1000).unwrap().last().unwrap().seq;
        for who in ["a", "b", "c", "d"] {
            s.append(t, decision(who));
        }
        let entries = audit.range(first, 5).unwrap();
        let contents = |faults: Vec<AuditError>| {
            faults.into_iter().for_each(|e| s.sealer(t).fail_open(e));
            let asked = s.sealer(t).opened();
            let shown = shown_entries(&*audit, &entries).unwrap();
            let contents: Vec<_> = shown
                .entries
                .iter()
                .map(|e| e.get("content").map(|c| c.as_str().unwrap().to_owned()))
                .collect();
            (
                contents,
                shown.keys_unavailable,
                s.sealer(t).opened() - asked,
            )
        };
        let of = |names: [&str; 4]| -> Vec<Option<String>> {
            let sealed = names.iter().map(|n| Some((*n).to_owned()));
            std::iter::once(None).chain(sealed).collect()
        };
        assert_eq!(
            contents(vec![withdrawn(), unavailable()]),
            (
                of([
                    "key_withdrawn",
                    "key_unavailable",
                    "key_unavailable",
                    "key_unavailable"
                ]),
                true,
                2
            )
        );
        assert_eq!(contents(Vec::new()), (of(["opened"; 4]), false, 4));
    }
}

// ----- `POST /admin/budgets/refund` and `GET /admin/leases/{lease_id}/tree` -----

/// The chains of tenants, with a token that may refund there. The platform has neither route.
fn tenants() -> [Chain; 2] {
    let [default, alpha, _] = chains();
    let token = tenant_op("alpha", "admin");
    [default, Chain { token, ..alpha }]
}

impl Sealed {
    async fn refund(&self, c: &Chain, id: uuid::Uuid) -> (StatusCode, Value) {
        let path = format!("{}/budgets/refund", c.path);
        let body = json!({"decision_id": id, "reason": "timed out"});
        post(&self.app, &path, &c.token, body).await
    }

    /// Append `record`, of a decision whose charge is `charged` in the store.
    fn charged(&self, t: &TenantId, record: DecisionRecord) -> uuid::Uuid {
        let charge = attenuo_core::limits::Charge {
            amount: 1,
            ..attenuo_core::limits::Charge::probe(
                attenuo_core::LeaseId::new(format!("{t}-charged")),
                0,
                attenuo_core::limits::LimitKind::Calls,
                None,
                10,
            )
        };
        let id = self.append(t, record).record.id;
        let stores = self.state.stores_of(t.clone());
        let now = self.state.now();
        let done = stores.leases.charge(&id.to_string(), &[charge], now);
        assert!(done.is_ok(), "{done:?}");
        id
    }
}

/// What an allowed call charged, as its record says it.
fn charges(member: &str, value: Value) -> DecisionRecord {
    let mut r = serde_json::to_value(decision("mallory")).unwrap();
    r[member] = value;
    serde_json::from_value(r).unwrap()
}

/// The follow-up of `allow`: the call was stopped after its allow was recorded.
fn stopped(allow: uuid::Uuid) -> DecisionRecord {
    let mut r = decision("mallory");
    r.decision = attenuo_core::Decision::Deny;
    r.reason = "lease_revoked".into();
    r.decision_id = Some(allow);
    r
}

/// A refund with nothing in the charge log says what the opened record of the decision says. When
/// that does not open, the answer is that, and never that the decision charged nothing.
#[tokio::test]
async fn a_refund_reads_the_opened_record_of_the_decision() {
    let s = Sealed::new().await;
    let usage = json!({"calls": 1, "amount": 0, "destination_seen": false});
    let mut windowed = usage.clone();
    windowed["user_window"] = json!({"day": {"start": 0, "calls": 1, "amount": 0}});
    let charge = json!({"hop": 0, "cap": 0, "kind": "calls", "used_after": 1, "max": 9});
    for c in tenants() {
        let t = &c.tenant;
        let pruned = charges("budget", json!({"charged": [charge]}));
        let follow_up = stopped(pruned.id);
        for (record, status, code, says) in [
            (pruned, StatusCode::GONE, "charge_pruned", "was pruned"),
            (
                charges("usage", windowed.clone()),
                StatusCode::GONE,
                "charge_pruned",
                "per-user window",
            ),
            (
                charges("usage", usage.clone()),
                StatusCode::NOT_FOUND,
                "not_found",
                "only run usage",
            ),
            (
                decision("mallory"),
                StatusCode::NOT_FOUND,
                "not_found",
                "charged nothing",
            ),
            // Refunds the allow it names, whose charge was pruned.
            (follow_up, StatusCode::GONE, "charge_pruned", "was pruned"),
        ] {
            let id = s.append(t, record).record.id;
            let records = s.state.stores_of(t.clone()).audit.head().unwrap();
            let (got, v) = s.refund(&c, id).await;
            assert_eq!((got, v["error"].as_str()), (status, Some(code)), "{v}");
            assert!(v["detail"].as_str().unwrap().contains(says), "{v}");

            for (fault, status, code) in [
                (
                    unavailable(),
                    StatusCode::SERVICE_UNAVAILABLE,
                    "encryption_key_unavailable",
                ),
                (
                    withdrawn(),
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                ),
                (refused(), StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
            ] {
                s.sealer(t).fail_open(fault);
                let (got, v) = s.refund(&c, id).await;
                assert_eq!((got, v["code"].as_str()), (status, Some(code)), "{v}");
                assert!(!v.to_string().contains("nothing"), "{v}");
            }
            let after = s.state.stores_of(t.clone()).audit.head().unwrap();
            assert_eq!(after, records, "a refused refund has no record");
        }

        // The kind is in the clear header, and only a decision charges: no key is asked for.
        let mut result = decision("mallory");
        result.kind = attenuo_core::RecordKind::ToolResult;
        let id = s.append(t, result).record.id;
        let asked = s.sealer(t).opened();
        let (got, v) = s.refund(&c, id).await;
        assert_eq!((got, s.sealer(t).opened()), (StatusCode::NOT_FOUND, asked));
        assert!(v["detail"].as_str().unwrap().contains("charged nothing"));
    }
}

/// The id of the denial that stopped an allowed call refunds the allow, which only the opened
/// record of the denial names. Without the key nothing is refunded, and the refund works once
/// the key can be had.
#[tokio::test]
async fn a_refund_by_the_id_of_a_sealed_follow_up_refunds_the_allow() {
    let s = Sealed::new().await;
    for c in tenants() {
        let t = &c.tenant;
        let allow = s.charged(t, decision("mallory"));
        let stop = s.append(t, stopped(allow)).record.id;
        s.sealer(t).fail_open(unavailable());
        let (status, v) = s.refund(&c, stop).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
        let (status, v) = s.refund(&c, stop).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["decision_id"], json!(allow), "{v}");
        assert_eq!(v["refunded"], 1, "{v}");
        let (status, v) = s.refund(&c, stop).await;
        assert_eq!(
            (status, v["error"].as_str()),
            (StatusCode::CONFLICT, Some("already_refunded")),
            "{v}"
        );
    }
}

/// The agent of each lease in a tree is that of the opened record that issued it. Without the
/// key it is null, never a tag, `keys_unavailable` says why, and no other key is asked for. When
/// and where the lease was issued is in the clear. A record that is not what its key sealed is
/// an error.
#[tokio::test]
async fn a_lease_tree_names_the_agents_of_sealed_issuance_records() {
    let s = Sealed::new().await;
    for c in tenants() {
        let t = &c.tenant;
        let stores = s.state.stores_of(t.clone());
        let (now, hour) = (s.state.now(), time::Duration::hours(1));
        let [root, child] =
            ["root", "child"].map(|l| attenuo_core::LeaseId::new(format!("{t}-{l}")));
        stores.leases.register(&root, None, now + hour).unwrap();
        stores
            .leases
            .register(&child, Some(&root), now + hour)
            .unwrap();
        let issued = |leases: &[&attenuo_core::LeaseId], agents: &[&str]| {
            let mut r = decision("mallory");
            r.kind = attenuo_core::RecordKind::Exchange;
            r.chain_id = Some(root.0.clone());
            r.leases = leases.iter().map(|l| (*l).clone()).collect();
            r.agents = agents
                .iter()
                .copied()
                .map(attenuo_core::AgentId::new)
                .collect();
            s.append(t, r).seq
        };
        let seqs = [
            issued(&[&root], &["planner"]),
            issued(&[&root, &child], &["planner", "coder"]),
        ];
        let tree = async || {
            let path = format!("{}/leases/{}/tree", c.path, child.0);
            get(&s.app, &path, &c.token).await
        };
        let (status, v) = tree().await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["ancestors"][0]["agent"], "planner", "{v}");
        assert_eq!(v["nodes"][0]["agent"], "coder", "{v}");
        assert!(v.get("keys_unavailable").is_none(), "{v}");

        for fault in [unavailable(), withdrawn()] {
            let asked = s.sealer(t).opened();
            s.sealer(t).fail_open(fault);
            let (status, v) = tree().await;
            assert_eq!(status, StatusCode::OK, "{v}");
            assert_eq!(v["keys_unavailable"], true, "{v}");
            for (node, seq) in [&v["ancestors"][0], &v["nodes"][0]].into_iter().zip(seqs) {
                assert_eq!(node["agent"], Value::Null, "{v}");
                assert_eq!(node["issued_seq"], seq, "{v}");
                assert_eq!(node["issued_at"], "2026-12-20T10:00:00Z", "{v}");
            }
            assert_eq!(v["would_revoke"], 1, "{v}");
            assert_eq!(s.sealer(t).opened() - asked, 1, "{t}");
        }
        s.sealer(t).fail_open(refused());
        let (status, v) = tree().await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    }
}

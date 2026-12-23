//! The admin reads that open sealed records (ADR-0040 section 8), on a SQLite store: the default
//! tenant's chain, the chain of the tenant `alpha` and the platform's, each sealed under keys of
//! its own. Each chain starts with one entry in the clear. The Postgres side is in
//! `tests/cluster_postgres.rs`.

use attenuo_audit::record_seal::testing::{unavailable, TestRecordSealer, TestRecordSealing};
use attenuo_audit::{AuditEntry, AuditError, OpenedEnd, SealingFault, OPENED_FORMAT};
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

//! The admin reads that open sealed records (ADR-0040 section 8) on Postgres, each with a pool of
//! one connection: a key service may take seconds, so no connection is held while a key is asked
//! for. The answers themselves, on each chain, are checked on SQLite
//! (`tenancy/admin_scope_tests/opened_reads_tests.rs`).

use std::sync::Mutex;

use attenuo_audit::{AuditEntry, LeaseRegistry as _, RunLimits as _};
use attenuo_core::DecisionRecord;

use super::*;
use common::sealed;

/// A node on a store with one connection, whose records are sealed from here on.
struct Bed {
    node: Node,
    state: Arc<AppState>,
    keys: sealed::Keys,
    db: Db,
}

const SERVING: attenuo_audit::FenceScope = attenuo_audit::FenceScope::Serving;

impl Bed {
    async fn new(test: &str) -> Option<Self> {
        Self::with(test, "").await
    }

    /// With the tables `extra` in its configuration.
    async fn with(test: &str, extra: &str) -> Option<Self> {
        let mut db = Db::new(test).await?;
        db.write_config(&Files {
            extra,
            ..Files::default()
        });
        db.config.pool_size = 1;
        db.config.checkout_timeout = Duration::from_secs(2);
        db.admin.execute_batch(sealed::RAISE_GATE).unwrap();
        attenuo_audit::read_as_sealed_build_for_tests(&db.config.schema);
        let node = db.node("a").await;
        node.tick().await;
        assert!(node.ready().await.is_some());
        let state = node.state.clone().unwrap();
        let keys = SERVING.run(|| sealed::seal(&state));
        Some(Self {
            node,
            state,
            keys,
            db,
        })
    }

    fn append(&self, mut record: DecisionRecord) -> AuditEntry {
        record.at = self.state.now();
        let e = SERVING.run(|| self.state.unscoped_audit().append(record).unwrap());
        assert!(e.is_sealed());
        e
    }

    fn sealer(&self) -> &Arc<attenuo_audit::record_seal::testing::TestRecordSealer> {
        let default = attenuo_core::TenantId::default_tenant();
        self.keys.sealing.sealer(&default)
    }

    /// When the next record was opened, the one connection is asked for. What came of it.
    fn when_opened(&self) -> Arc<Mutex<Option<Result<(), String>>>> {
        let got = Arc::new(Mutex::new(None));
        let (tell, log) = (got.clone(), self.state.unscoped_audit().clone());
        self.sealer().after_open(move || {
            let head = SERVING.run(|| log.head());
            *tell.lock().unwrap() = Some(head.map(drop).map_err(|e| e.to_string()));
        });
        got
    }
}

/// An opened copy over more than one page: each page is read and the connection given back
/// before its records are opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_opened_export_holds_no_connection_while_it_opens() {
    let Some(b) = Bed::new("an_opened_export_holds_no_connection_while_it_opens").await else {
        return;
    };
    let first = b.append(a_tenant_record()).seq;
    (0..600).for_each(|_| drop(b.append(a_tenant_record())));
    let while_open = b.when_opened();
    let path = format!(
        "/admin/audit/export?open=true&from={first}&to={}",
        first + 600
    );
    let request = b.node.client.get(b.node.main.url(&path)).bearer_auth(ADMIN);
    let r = request.send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let text = r.text().await.unwrap();
    assert_eq!(while_open.lock().unwrap().take(), Some(Ok(())));
    let last = text.lines().last().unwrap();
    let end = attenuo_audit::OpenedEnd::parse(last).unwrap_or_else(|| panic!("{last}"));
    assert_eq!((end.entries, end.opened, end.unopened), (601, 601, 0));
    for (line, seq) in text.lines().skip(1).zip(first..=first + 600) {
        let line: Value = serde_json::from_str(line).unwrap();
        assert_eq!(line["seq"], seq);
        assert_eq!(line["record"]["originating_subject"], "alice");
    }
    drop(b.db);
}

/// The view of one entry: what it reads of the store it reads before and after, not around, the
/// question for the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entry_view_holds_no_connection_while_it_opens() {
    let Some(b) = Bed::new("an_entry_view_holds_no_connection_while_it_opens").await else {
        return;
    };
    let e = b.append(a_tenant_record());
    for path in [
        format!("/admin/audit/entries/{}", e.seq),
        format!("/admin/audit/records/{}", e.record.id),
    ] {
        let while_open = b.when_opened();
        let request = b.node.client.get(b.node.main.url(&path)).bearer_auth(ADMIN);
        let r = request.send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let view: Value = r.json().await.unwrap();
        assert_eq!(while_open.lock().unwrap().take(), Some(Ok(())));
        assert_eq!(view["entry"]["content"], "opened");
        assert_eq!(view["entry"]["record"]["originating_subject"], "alice");
        assert_eq!(view["policy_reloaded_after"], Value::Null);
    }
    drop(b.db);
}

/// A run of the automatic prune opens an admin record to tell whether it is a prune's: with the
/// connection given back, as the reads before it do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_automatic_prune_holds_no_connection_while_it_opens() {
    let (hook, _receiver, url) = Hook::start().await;
    hook.accept();
    let retention = format!(
        "[audit.sink]\nkind = \"webhook\"\nurl = {url:?}\nreference_url = {url:?}\n\n\
         [audit.retention]\nprune = \"auto\"\nkeep_seconds = 7776000\n"
    );
    let test = "the_automatic_prune_holds_no_connection_while_it_opens";
    let Some(b) = Bed::with(test, &retention).await else {
        return;
    };
    let mut record = a_tenant_record();
    record.kind = attenuo_core::RecordKind::Admin;
    b.append(record);
    let while_open = b.when_opened();
    let (term, epoch) = b.state.leadership.serving().unwrap();
    let served = attenuo_server::cluster::Scope::Term { term, epoch };
    let run = attenuo_server::auto_prune_once(&b.state);
    let run = attenuo_server::cluster::scoped(Some(served), run).await;
    assert_eq!(while_open.lock().unwrap().take(), Some(Ok(())), "{run:?}");
    drop(b.db);
}

/// A refund reads the record of a decision that charged nothing, and the tree of a lease the
/// record that issued it: the transaction of the refund, and every read, ended before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refund_and_a_lease_tree_hold_no_connection_while_they_open() {
    let test = "a_refund_and_a_lease_tree_hold_no_connection_while_they_open";
    let Some(b) = Bed::new(test).await else {
        return;
    };
    // An allow that charged, and the denial that stopped its call.
    let allow = b.append(a_tenant_record()).record.id;
    let mut stop = a_tenant_record();
    stop.decision = attenuo_core::Decision::Deny;
    stop.decision_id = Some(allow);
    let stop = b.append(stop).record.id;
    let nothing = b.append(a_tenant_record()).record.id;
    let charge = attenuo_core::limits::Charge {
        amount: 1,
        ..attenuo_core::limits::Charge::probe(
            attenuo_core::LeaseId::new("l1"),
            0,
            attenuo_core::limits::LimitKind::Calls,
            None,
            10,
        )
    };
    let (leases, now) = (
        &b.state.tenants().default_tenant().stores.leases,
        b.state.now(),
    );
    SERVING.run(|| leases.charge(&allow.to_string(), &[charge], now).unwrap());
    let refund = async |id: uuid::Uuid| {
        let while_open = b.when_opened();
        let body = json!({"decision_id": id, "reason": "timed out"});
        let request = b.node.client.post(b.node.main.url("/admin/budgets/refund"));
        let r = request.bearer_auth(ADMIN).json(&body).send().await.unwrap();
        let (status, v) = (r.status(), r.json::<Value>().await.unwrap());
        assert_eq!(while_open.lock().unwrap().take(), Some(Ok(())), "{v}");
        (status, v)
    };
    let (status, v) = refund(nothing).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{v}");
    assert!(v["detail"].as_str().unwrap().contains("charged nothing"));
    b.sealer()
        .fail_open(attenuo_audit::record_seal::testing::unavailable());
    let (status, v) = refund(stop).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["code"], "encryption_key_unavailable", "{v}");
    // The refund of the allow and its record commit in a unit of their own.
    let (status, v) = refund(stop).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        (&v["decision_id"], &v["refunded"]),
        (&json!(allow), &json!(1))
    );
    let id = v["audit_id"].as_str().unwrap();
    let log = b.state.unscoped_audit();
    let entry = SERVING.run(|| log.entry_by_record_id(id).unwrap().unwrap());
    let record = SERVING.run(|| log.open_entry(&entry).unwrap());
    assert_eq!(record.tool, "admin.budget.refund");

    let root = attenuo_core::LeaseId::new("l1");
    let end = now + time::Duration::hours(1);
    SERVING.run(|| leases.register(&root, None, end).unwrap());
    let mut issued = a_tenant_record();
    issued.kind = attenuo_core::RecordKind::RootToken;
    b.append(issued);
    let while_open = b.when_opened();
    let request = b.node.client.get(b.node.main.url("/admin/leases/l1/tree"));
    let r = request.bearer_auth(ADMIN).send().await.unwrap();
    let v: Value = r.json().await.unwrap();
    assert_eq!(while_open.lock().unwrap().take(), Some(Ok(())), "{v}");
    assert_eq!(v["nodes"][0]["agent"], "planner", "{v}");
    drop(b.db);
}

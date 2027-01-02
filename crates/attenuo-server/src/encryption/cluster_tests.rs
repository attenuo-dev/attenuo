//! The server's keys on Postgres: two nodes, a takeover, and a key service that is out at one.

#![cfg(feature = "postgres")]

use std::sync::Arc;
use std::time::Duration;

use attenuo_audit::postgres::{import_sqlite, ImportOptions, PostgresEncryptionStep};
use attenuo_audit::seal::{Cell, KeyPart};
use attenuo_audit::value_seal::ValueSealing as _;
use attenuo_audit::{
    enable_encryption_record, AuditError, LeaderConfig, PostgresAudit, PostgresLeaseStore,
    SessionPut,
};
use attenuo_core::TenantId;
use attenuo_kms::testing::FakeWrapper;
use attenuo_kms::{Clock as _, WrapErrorKind};
use attenuo_policy::{ArgType, OutputLabel, ToolAttrs};
use serde_json::{json, Value};

use super::import_tests::verify_keys;
use super::of_server::TestKeys;
use super::offline::{Command, OfflineRing};
use super::outage::{KeyFault, KeyState, SETTLED};
use super::rewrap::{Bounds, End, RewrapRun, Stop};
use super::ring::{RingError, MAKE_BACKOFF};
use super::store_tests::reader_tests::{readers_take_no_key_from_the_calls, OldRows};
use super::store_tests::server_tests::{
    console_session, enabled_store, limited_and_not, limits, with_repo, KeyFile, Switched, DAMAGE,
};
use super::store_tests::vault_tests::{Mode, Vault, KEY};
use super::store_tests::{Deployment, Server};
use crate::cluster::{scoped, Role, Scope};
use crate::config::Config;
use crate::tenancy::cluster_tests::{Db, Node};
use crate::AppState;
use attenuo_encryption::build_wrapper;
use attenuo_encryption::key_check;

pub(crate) fn leader(name: &str) -> LeaderConfig {
    let mut leader = LeaderConfig::new(name);
    // As the nodes of `tenancy::cluster_tests`: longer than a busy machine stops a test for.
    leader.ttl = Duration::from_secs(30);
    leader.renew_every = Duration::from_secs(1);
    leader.margin = Duration::from_secs(1);
    leader
}

/// [`enable_at`] epoch 1: no node led before.
pub(crate) async fn enable(db: &Db, d: &Deployment) {
    enable_at(db, d, 1).await;
}

/// Turn encryption on for the schema, as `attenuo store enable-encryption` does, which leads at
/// `epoch`.
async fn enable_at(db: &Db, d: &Deployment, epoch: u64) {
    attenuo_audit::read_as_sealed_build_for_tests(&db.config.schema);
    let (config, d) = (db.config.clone(), d.clone());
    let run = move || {
        let step = PostgresEncryptionStep::begin(&config).unwrap();
        step.passed().unwrap();
        let section = d.section.as_ref().unwrap();
        let of_section = || build_wrapper(section).unwrap();
        let kek = d.service.clone().unwrap_or_else(of_section);
        let (id, now) = (uuid::Uuid::new_v4(), time::OffsetDateTime::now_utc());
        let record = enable_encryption_record("ops", kek.backend(), kek.key_ref(), id, now);
        assert!(step.record(record.unwrap()).unwrap());
        let fence = step.fence().unwrap();
        assert_eq!(fence.held_epoch(), Some(epoch));
        let log = Arc::new(PostgresAudit::open(&config, &fence).unwrap());
        let rows = Arc::new(PostgresLeaseStore::open_for_key_rows(&config, &fence).unwrap());
        let command = Command::EnableEncryption;
        let may_write = Arc::new(|| Ok(()));
        let ring = OfflineRing::new(command, section, kek, log, rows, epoch, may_write).unwrap();
        assert!(step.seal_hmac_keys(&**ring.sealer()).unwrap());
    };
    tokio::task::spawn_blocking(run).await.unwrap();
}

fn config(db: &Db, d: &Deployment) -> Config {
    let mut cfg = Config::load(&db.dir.path().join("attenuo.toml")).unwrap();
    cfg.encryption = d.section.clone();
    cfg.dev.allow_root_mint = true;
    cfg
}

async fn node(db: &Db, d: &Deployment, name: &str) -> Node {
    let (cfg, clock, wrapper) = (config(db, d), d.clock.clone(), d.service.clone());
    let storage = crate::state::Storage::Postgres {
        config: Box::new(db.config.clone()),
        leader: leader(name),
        checks: None,
    };
    let state = tokio::task::spawn_blocking(move || {
        let keys = TestKeys {
            clock: Some(clock),
            wrapper,
        };
        let system = attenuo_core::clock::system_clock();
        AppState::from_config_accepting_encryption_for_tests(&cfg, system, storage, keys, None)
            .map(Arc::new)
    })
    .await
    .unwrap()
    .expect("a node with [encryption]");
    crate::takeover::install(&state);
    state.leadership.pause_ticks(true);
    Node { state: Some(state) }
}

async fn ask(db: &Db, d: &Deployment, node: &Node, path: &str, body: Option<Value>) -> Value {
    use tower::ServiceExt as _;
    let cfg = config(db, d);
    let app = crate::router(Arc::clone(node.state()), Vec::new(), &cfg);
    let req = axum::http::Request::builder()
        .uri(path)
        .method(if body.is_some() { "POST" } else { "GET" })
        .header("content-type", "application/json")
        .header(
            "authorization",
            format!("Bearer {}", cfg.admin.token.unwrap()),
        );
    let body = body.map_or_else(String::new, |b| b.to_string());
    let res = app
        .oneshot(req.body(axum::body::Body::from(body)).unwrap())
        .await
        .unwrap();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

async fn mint(db: &Db, d: &Deployment, node: &Node, subject: &str) -> String {
    let body = serde_json::json!({
        "subject": subject,
        "issuer": "https://idp.example",
        "agent": "planner",
        "capabilities": ["github:*"],
    });
    let v = ask(db, d, node, "/admin/root-token", Some(body)).await;
    v["lease"]
        .as_str()
        .unwrap_or_else(|| panic!("{v}"))
        .to_owned()
}

async fn subject(db: &Db, d: &Deployment, node: &Node, lease: &str) -> Value {
    let tree = ask(db, d, node, &format!("/admin/leases/{lease}/tree"), None).await;
    tree["nodes"][0]["subject"].clone()
}

/// Run `f` as a request of the term `state` serves now would.
async fn in_term<R: Send + 'static>(
    state: &Arc<AppState>,
    f: impl FnOnce(&AppState) -> R + Send + 'static,
) -> R {
    let serving = state.leadership.serving();
    let scope = serving.map(|(term, epoch)| Scope::Term { term, epoch });
    scoped(scope, state.blocking(f)).await
}

/// One run of the timer of `node`'s keys, in the term it leads in.
async fn timer(node: &Node) {
    let run = |s: &AppState| s.encryption().keys().unwrap().run();
    in_term(node.state(), run).await;
}

impl Db {
    /// The records about outages in the default chain, in order.
    fn key_states(&self) -> String {
        let sql = "SELECT coalesce(string_agg(tool, ',' ORDER BY seq), '') FROM audit \
                   WHERE tool LIKE 'encryption.key\\_%'";
        self.admin.with_raw_tx(|tx| tx.value_text(sql)).unwrap()
    }

    /// Every row of every table of the schema, as text.
    fn everything(&self) -> String {
        let schema = &self.config.schema;
        let tables = format!(
            "SELECT string_agg(tablename, ',') FROM pg_tables WHERE schemaname = '{schema}'"
        );
        let text = |sql: &str| self.admin.with_raw_tx(|tx| tx.value_text(sql)).unwrap();
        let tables = text(&tables);
        assert!(tables.split(',').count() > 20, "{tables}");
        let rows = |t: &str| {
            text(&format!(
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM {t} t"
            ))
        };
        tables.split(',').map(rows).collect()
    }

    fn key_rows(&self) -> i64 {
        let sql = "SELECT count(*) FROM encryption_keys";
        self.admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap()
    }

    fn keys_of_epoch(&self, epoch: u64) -> i64 {
        let sql = format!("SELECT count(*) FROM encryption_keys WHERE claimed_epoch = {epoch}");
        self.admin.with_raw_tx(|tx| tx.value_i64(&sql)).unwrap()
    }
}

/// A leader seals what it writes, its promotion record first. The node that takes over makes
/// keys that carry its own epoch, reads what was sealed before under the keys of the first
/// term, and is read by the first node in turn. A node that does not lead makes no key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_has_keys_of_its_own_epoch_and_reads_those_before() {
    let Some(db) = Db::new("a_takeover_has_keys_of_its_own_epoch_and_reads_those_before").await
    else {
        return;
    };
    let key = KeyFile::new();
    let d = key.deployment();
    enable(&db, &d).await;
    let a = node(&db, &d, "a").await;
    let b = node(&db, &d, "b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(a.ready().await, Some(2));
    assert_eq!(b.tick().await, Role::Standby);
    let first = mint(&db, &d, &a, "alice-0001").await;
    assert!(db.keys_of_epoch(2) >= 1);
    let clear = "SELECT count(*) FROM audit WHERE record_json NOT LIKE '%\"sealed\"%' \
                 AND record_json NOT LIKE '%\"encryption.%'";
    let clear = || db.admin.with_raw_tx(|tx| tx.value_i64(clear)).unwrap();
    assert_eq!(clear(), 0);
    // The standby's timer runs, and makes no key.
    let keys = b.state().encryption().keys().unwrap().clone();
    timer(&b).await;
    assert_eq!(keys.cached_keys(), 0);

    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 3 });
    assert_eq!(b.ready().await, Some(3));
    let second = mint(&db, &d, &b, "bob-0002").await;
    assert!(db.keys_of_epoch(3) >= 1);
    assert_eq!(subject(&db, &d, &b, &first).await, "alice-0001");
    assert_eq!(keys.state(), KeyState::Up);
    assert_eq!(clear(), 0);

    // Back to the first: a third ring, on the keys of both.
    db.run_out();
    assert_eq!(a.tick().await, Role::Leader { epoch: 4 });
    assert_eq!(a.ready().await, Some(4));
    for (lease, name) in [(&first, "alice-0001"), (&second, "bob-0002")] {
        assert_eq!(subject(&db, &d, &a, lease).await, name);
    }
    mint(&db, &d, &a, "carol-0003").await;
    assert!(db.keys_of_epoch(4) >= 1);
    // The command's record, then those of every term, each sealed or one of a key.
    let verify = |s: &AppState| s.unscoped_audit().verify_chain().unwrap();
    let chain = in_term(a.state(), verify).await;
    assert!(chain.ok, "{chain:?}");
}

/// An outage that one node recorded, and that ends as another leads: that node writes the end,
/// and no second record of the beginning.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_goes_on_with_an_outage_the_node_before_recorded() {
    let test = "a_takeover_goes_on_with_an_outage_the_node_before_recorded";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let key = KeyFile::new();
    let good = key.deployment();
    enable(&db, &good).await;
    let mut d = key.deployment();
    let service = Switched::of(&d);
    d.service = Some(service.clone());
    let a = node(&db, &d, "a").await;
    let b = node(&db, &good, "b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(a.ready().await, Some(2));
    mint(&db, &d, &a, "alice-0001").await;
    service.turn(Some(WrapErrorKind::Unavailable));
    d.clock.advance(Duration::from_secs(3600));
    timer(&a).await;
    assert_eq!(db.key_states(), "encryption.key_unreachable");

    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 3 });
    assert_eq!(b.ready().await, Some(3));
    timer(&b).await;
    assert_eq!(db.key_states(), "encryption.key_unreachable");
    good.clock.advance(Duration::from_secs(60));
    timer(&b).await;
    let both = "encryption.key_unreachable,encryption.key_restored";
    assert_eq!(db.key_states(), both);

    // The first node knew of an outage that is over by now.
    service.turn(None);
    d.clock.advance(MAKE_BACKOFF);
    db.run_out();
    assert_eq!(a.tick().await, Role::Leader { epoch: 4 });
    assert_eq!(a.ready().await, Some(4));
    d.clock.advance(Duration::from_secs(60));
    timer(&a).await;
    assert_eq!(db.key_states(), both);
}

/// Calls, a lease, an approval, a run limit on the values of an argument and a console session
/// on a server that runs with its keys: nothing that was said is in any table of the schema.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_on_postgres_keeps_nothing_in_the_clear() {
    let Some(db) = Db::new("a_server_on_postgres_keeps_nothing_in_the_clear").await else {
        return;
    };
    let key = KeyFile::new();
    let mut d = key.deployment();
    enable(&db, &d).await;
    d.schema = Some((db.config.clone(), leader("a")));
    let s = Server::start_with(&d, tempfile::tempdir().unwrap(), None, |cfg| {
        let tools = cfg.policy.catalog.get_mut("github").unwrap();
        let with_repo = ToolAttrs::new().with_input("repo", ArgType::String);
        tools.insert("read_web".into(), with_repo);
    })
    .await;
    let state = Arc::clone(&s.state);
    tokio::task::spawn_blocking(move || state.leadership.tick_now())
        .await
        .unwrap()
        .unwrap();
    s.state.leadership.ensure_ready().await;
    assert_eq!(s.state.leadership.serving_epoch(), Some(2));

    let body = json!({
        "subject": "alice-0001",
        "issuer": "https://idp.example",
        "agent": "planner",
        "capabilities": [
            {"server": "github", "tool": "read_web",
             "limits": {"calls": 9, "distinct": {"arg": "repo", "max": 3}}},
            {"server": "github", "tool": "delete_repo"},
        ],
    });
    let (status, v) = s.admin("/admin/root-token", Some(body)).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{v}");
    let token = v["access_token"].as_str().unwrap();
    let lease = v["lease"].as_str().unwrap();
    let v = s.read_web(token, "harbour-7/quay").await;
    assert!(v.get("result").is_some(), "{v}");
    let approval = s.gated(token, "harbour-7/quay").await;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let put = move |s: &AppState| {
        let store = s.unscoped_leases();
        store.console_create_session(&console_session(now), &limits(), now)
    };
    let put = in_term(&s.state, put).await.unwrap();
    assert!(matches!(put, SessionPut::Created { .. }), "{put:?}");

    let all = db.everything();
    // What is there to be found is: the rows were read, and those of each part are there.
    assert!(all.contains(lease) && all.contains(&approval));
    for table in [
        "audit",
        "leases",
        "approvals",
        "budget_counters",
        "console_sessions",
    ] {
        let sql = format!("SELECT count(*) FROM {table}");
        let rows = db.admin.with_raw_tx(|tx| tx.value_i64(&sql)).unwrap();
        assert!(rows > 0, "{table}");
    }
    for text in [
        "alice-0001",
        "harbour-7",
        "carol-0003",
        "Carol Example",
        "harbour-admins",
    ] {
        assert!(!all.contains(text), "{text}");
        let hex: String = text.bytes().map(|b| format!("{b:02x}")).collect();
        assert!(!all.contains(&hex), "{text} as bytes");
    }
    // And the server reads it back.
    let (_, tree) = s.admin(&format!("/admin/leases/{lease}/tree"), None).await;
    assert_eq!(tree["nodes"][0]["subject"], "alice-0001", "{tree}");
    let state = Arc::clone(&s.state);
    tokio::task::spawn_blocking(move || state.leadership.shutdown())
        .await
        .unwrap();
    s.stop().await;
}

/// A server's own encrypted file goes to Postgres as `attenuo store import` copies it, and a node
/// goes on there with the same key: with the lease, the use of its run limit, the approval that
/// waited and the records of before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_that_was_encrypted_on_sqlite_goes_on_on_postgres() {
    let test = "a_store_that_was_encrypted_on_sqlite_goes_on_on_postgres";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let key = KeyFile::new();
    let mut d = key.deployment();
    let limit = |cfg: &mut Config| with_repo(cfg, OutputLabel::Trusted);
    let s = Server::start_with(&d, enabled_store(&d), None, limit).await;
    let [limited, _] = limited_and_not(&s).await;
    let (free, lease) = s.root("bob-0002").await;
    for repo in ["harbour-1", "harbour-2"] {
        let v = s.read_web(&limited, repo).await;
        assert!(v.get("result").is_some(), "{v}");
    }
    let approval = s.gated(&free, "harbour-7").await;
    let before = s.state.unscoped_audit().verify_chain().unwrap();
    assert!(before.ok, "{before:?}");
    let keys = verify_keys(&s.state.tenants().default_tenant().keys().issuer);
    let dir = s.stop().await;

    let (config, section) = (db.config.clone(), d.section.clone());
    let path = dir.path().join("attenuo.sqlite");
    let report = tokio::task::spawn_blocking(move || {
        let check = key_check(section.as_ref()).unwrap().unwrap();
        let options = ImportOptions::default()
            .reading_for_tests(attenuo_audit::SEALED_READER_VERSION)
            .key_check(check);
        import_sqlite(&path, &config, &keys, options)
    });
    let report = report.await.unwrap().expect("the import");
    assert!(
        !format!("{report:?}").contains("in the clear"),
        "{report:?}"
    );

    attenuo_audit::read_as_sealed_build_for_tests(&db.config.schema);
    d.schema = Some((db.config.clone(), leader("a")));
    let s = Server::start_with(&d, dir, None, limit).await;
    let state = Arc::clone(&s.state);
    tokio::task::spawn_blocking(move || state.leadership.tick_now())
        .await
        .unwrap()
        .unwrap();
    s.state.leadership.ensure_ready().await;
    assert_eq!(s.state.leadership.serving_epoch(), Some(1));

    // The limit is on three repos: one of the two of before, a third, and no fourth.
    for repo in ["harbour-1", "harbour-3"] {
        let v = s.read_web(&limited, repo).await;
        assert!(v.get("result").is_some(), "{repo}: {v}");
    }
    let v = s.read_web(&limited, "harbour-4").await;
    assert!(v.get("result").is_none(), "{v}");
    let (_, tree) = s.admin(&format!("/admin/leases/{lease}/tree"), None).await;
    assert_eq!(tree["nodes"][0]["subject"], "bob-0002", "{tree}");
    let (_, waits) = s.admin("/admin/approvals", None).await;
    let waits = waits.to_string();
    assert!(
        waits.contains(&approval) && waits.contains("harbour-7"),
        "{waits}"
    );
    let (_, page) = s.admin("/admin/audit?limit=200", None).await;
    let page = page.to_string();
    // Bob asked for nothing here, so the name is from an opened record of before.
    assert!(page.contains("bob-0002"), "{page}");
    let verify = |s: &AppState| s.unscoped_audit().verify_chain().unwrap();
    let after = in_term(&s.state, verify).await;
    assert!(after.ok && after.entries > before.entries, "{after:?}");
    assert!(!db.everything().contains("harbour-"));
    let state = Arc::clone(&s.state);
    tokio::task::spawn_blocking(move || state.leadership.shutdown())
        .await
        .unwrap();
    s.stop().await;
}

/// Readers of entries whose keys are refused, beside calls whose units hold keys that were got
/// ready before: no call is denied for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readers_of_refused_rows_take_no_key_from_the_calls_on_postgres() {
    let Some(db) = Db::new("readers_of_refused_rows_on_postgres").await else {
        return;
    };
    let key = KeyFile::new();
    let mut d = key.deployment();
    enable(&db, &d).await;
    d.schema = Some((db.config.clone(), leader("a")));
    let rows = OldRows::of(&d);
    d.service = Some(rows.clone());
    let s = Server::start(&d, tempfile::tempdir().unwrap(), None).await;
    let state = Arc::clone(&s.state);
    tokio::task::spawn_blocking(move || state.leadership.tick_now())
        .await
        .unwrap()
        .unwrap();
    s.state.leadership.ensure_ready().await;
    readers_take_no_key_from_the_calls(&s, &d, &rows).await;
    assert_eq!(db.key_states(), "");
    let state = Arc::clone(&s.state);
    tokio::task::spawn_blocking(move || state.leadership.shutdown())
        .await
        .unwrap();
    s.stop().await;
}

/// The rules about the store are asked again at a takeover: a node with no `[encryption]` that
/// started before encryption was turned on does not lead over the sealed store.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_started_before_encryption_was_turned_on_does_not_take_over() {
    let test = "a_node_started_before_encryption_was_turned_on_does_not_take_over";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let clear = node(&db, &Deployment::default(), "a").await;
    let key = KeyFile::new();
    let d = key.deployment();
    // It has the lease since its start, and lost it: the command would refuse to run otherwise.
    db.run_out();
    enable_at(&db, &d, 2).await;
    let entries = || {
        let sql = "SELECT count(*) FROM audit";
        db.admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap()
    };
    let before = entries();
    assert_eq!(clear.tick().await, Role::Leader { epoch: 3 });
    assert_eq!(clear.ready().await, None);
    clear.refused_to_lead_for("encryption was turned on for the store");
    assert_eq!(entries(), before);
    db.run_out();
    let with_keys = node(&db, &d, "b").await;
    assert_eq!(with_keys.tick().await, Role::Leader { epoch: 4 });
    assert_eq!(with_keys.ready().await, Some(4));
}

/// So it is while the command has only begun, with the run limit keys clear still.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_without_keys_does_not_take_over_a_store_half_encrypted() {
    let test = "a_node_without_keys_does_not_take_over_a_store_half_encrypted";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let clear = node(&db, &Deployment::default(), "a").await;
    db.run_out();
    attenuo_audit::read_as_sealed_build_for_tests(&db.config.schema);
    let config = db.config.clone();
    let begin = move || {
        let step = PostgresEncryptionStep::begin(&config).unwrap();
        step.passed().unwrap();
        let (id, now) = (uuid::Uuid::new_v4(), time::OffsetDateTime::now_utc());
        let record = enable_encryption_record("ops", "file", "/k", id, now);
        assert!(step.record(record.unwrap()).unwrap());
    };
    tokio::task::spawn_blocking(begin).await.unwrap();
    assert_eq!(clear.tick().await, Role::Leader { epoch: 3 });
    assert_eq!(clear.ready().await, None);
    clear.refused_to_lead_for("turning encryption on for this store began");
}

/// A node that lost its lease drops its keys at the timer's next period, with nobody to ask
/// for them. Its metrics show no key in use from the moment it stands by.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_timer_of_a_node_that_lost_its_lease_drops_its_keys() {
    let test = "the_timer_of_a_node_that_lost_its_lease_drops_its_keys";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let key = KeyFile::new();
    let d = key.deployment();
    enable(&db, &d).await;
    let a = node(&db, &d, "a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(a.ready().await, Some(2));
    mint(&db, &d, &a, "alice-0001").await;
    let keys = a.state().encryption().keys().unwrap().clone();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    // Longer than the takeover below: a wait of the timer begins while the node leads and ends
    // after it lost its lease.
    let period = Duration::from_secs(5);
    let ticks = tokio::spawn(crate::key_ticks(
        Arc::clone(a.state()),
        Some(period),
        async move {
            let _ = stopped.await;
        },
    ));
    // The timer waits by now, as the timer of a node that leads.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(keys.cached_keys() > 0);
    assert!(keys.in_use().is_some_and(|used| used.dek.is_some()));
    let b = node(&db, &d, "b").await;
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 3 });
    assert_eq!(b.ready().await, Some(3));
    assert_eq!(a.tick().await, Role::Standby);
    assert_eq!(keys.in_use(), None);
    let deadline = std::time::Instant::now() + Duration::from_secs(40);
    while keys.cached_keys() > 0 {
        assert!(std::time::Instant::now() < deadline, "the keys are kept");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.send(()).unwrap();
    ticks.await.unwrap();
}

/// Wait until `node` serves as the leader, and give its epoch: after a refusal it steps down
/// and stands back for a while first.
async fn serves(node: &Node) -> u64 {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        if let Role::Leader { .. } = node.tick().await {
            if let Some(epoch) = node.ready().await {
                return epoch;
            }
        }
        let failures = node.state().leadership.takeover_failures();
        assert!(std::time::Instant::now() < deadline, "{failures:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The key service has another key than the store's while a node leads without its keys: nothing
/// is made with it. It goes on once the right one is there.
async fn keeps_off_another_key(
    db: &Db,
    d: &Deployment,
    epoch: u64,
    lose: impl FnOnce(),
    wrong: impl FnOnce(),
    right: impl FnOnce(),
) {
    let a = node(db, d, "a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch });
    assert_eq!(a.ready().await, Some(epoch));
    mint(db, d, &a, "alice-0001").await;
    let state = || a.state().encryption().keys().unwrap().state();
    lose();
    d.clock.advance(Duration::from_secs(7 * 24 * 3600));
    timer(&a).await;
    assert!(matches!(state(), KeyState::Down(_)), "{:?}", state());
    wrong();
    let (rows, states) = (db.key_rows(), db.key_states());
    for _ in 0..3 {
        d.clock.advance(MAKE_BACKOFF + SETTLED);
        timer(&a).await;
        assert_eq!(state(), KeyState::Down(KeyFault::WrongKey));
    }
    assert_eq!((db.key_rows(), db.key_states()), (rows, states));
    right();
    d.clock.advance(MAKE_BACKOFF);
    timer(&a).await;
    assert_eq!(state(), KeyState::Up);
    d.clock.advance(SETTLED);
    timer(&a).await;
    assert!(db.key_states().ends_with(",encryption.key_restored"));
    mint(db, d, &a, "bob-0002").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leader_does_not_use_another_key_file_put_in_place() {
    let Some(db) = Db::new("a_leader_does_not_use_another_key_file_put_in_place").await else {
        return;
    };
    let key = KeyFile::new();
    let d = key.deployment();
    enable(&db, &d).await;
    let text = key.read();
    let lose = || std::fs::remove_file(key.path()).unwrap();
    let wrong = || key.write(&KeyFile::fresh());
    keeps_off_another_key(&db, &d, 2, lose, wrong, || key.write(&text)).await;
}

/// The Vault of a leader: its key made again under its name, and the right one again; then down
/// at a takeover, with a key that is not one to use when it answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leader_does_not_use_a_vault_key_that_is_not_the_stores_or_not_one_to_use() {
    let Some(db) = Db::new("a_leader_does_not_use_a_vault_key_that_is_not_the_stores").await else {
        return;
    };
    let v = Vault::new();
    enable(&db, &v.d).await;
    let kept = std::cell::RefCell::new(None);
    let lose = || *kept.borrow_mut() = Some(v.fake.take_wrap_key(KEY));
    let wrong = || v.fake.make_wrap_key(KEY);
    let right = || v.fake.put_wrap_key(KEY, kept.take().unwrap());
    keeps_off_another_key(&db, &v.d, 2, lose, wrong, right).await;

    v.fake.set_mode(Mode::Down);
    db.run_out();
    let b = node(&db, &v.d, "b").await;
    assert_eq!(b.tick().await, Role::Leader { epoch: 3 });
    assert_eq!(b.ready().await, None);
    let rows = db.key_rows();
    v.fake.set_wrap_key_exportable(KEY);
    v.fake.set_mode(Mode::Normal);
    v.d.clock.advance(MAKE_BACKOFF);
    // Tried again, as the leader it is or after the step down that follows a refusal.
    for _ in 0..3 {
        b.tick().await;
        assert_eq!(b.ready().await, None);
        v.d.clock.advance(MAKE_BACKOFF);
    }
    b.refused_to_lead_for("keys");
    assert_eq!(db.key_rows(), rows);
    v.fake.set_wrap_key_kept(KEY);
    serves(&b).await;
    assert_eq!(b.state().encryption().keys().unwrap().state(), KeyState::Up);
}

/// A node whose key file holds another key does not take over: it would seal under keys that
/// nobody else can open, and could read nothing. It writes nothing, and leads once the file is
/// right.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_with_the_wrong_key_does_not_take_over() {
    let Some(db) = Db::new("a_node_with_the_wrong_key_does_not_take_over").await else {
        return;
    };
    let (key, other) = (KeyFile::new(), KeyFile::new());
    let d = key.deployment();
    enable(&db, &d).await;
    let wrong = node(&db, &other.deployment(), "a").await;
    let entries = || {
        let sql = "SELECT count(*) FROM audit";
        db.admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap()
    };
    let before = entries();
    assert_eq!(wrong.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(wrong.ready().await, None);
    assert_eq!((entries(), db.keys_of_epoch(2)), (before, 0));
    wrong.refused_to_lead_for("is not the one this store's keys were wrapped with");
    // The same node leads once its file is right.
    other.write(&key.read());
    db.run_out();
    let epoch = serves(&wrong).await;
    drop(wrong);
    db.run_out();
    let right = node(&db, &d, "b").await;
    assert_eq!(serves(&right).await, epoch + 1);
}

/// The data key that the run limits' keys are sealed under is damaged as another node takes over:
/// the node leads, seals and serves, says so in its state, and has them once the row is right, for
/// the lease store and for the log's change units. A term that is over says nothing of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_tells_of_run_limit_keys_that_do_not_open() {
    let test = "a_takeover_tells_of_run_limit_keys_that_do_not_open";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let key = KeyFile::new();
    let mut d = key.deployment();
    let service = Switched::of(&d);
    d.service = Some(service.clone());
    enable(&db, &d).await;
    let oldest = "FROM encryption_keys WHERE purpose = 'dek' ORDER BY created_at LIMIT 1";
    let text = |sql: &str| db.admin.with_raw_tx(|tx| tx.value_text(sql)).unwrap();
    let id = text(&format!("SELECT dek_id {oldest}"));
    let right = text(&format!("SELECT encode(wrapped, 'hex') {oldest}"));

    let a = node(&db, &d, "a").await;
    let keys = |n: &Node| n.state().encryption().keys().unwrap().clone();
    let open = |n: &Node| keys(n).0.run_limits.open_copies();
    assert_eq!(open(&a), 0, "not before it leads");
    serves(&a).await;
    assert_eq!(open(&a), 2, "of the lease store and of the log");
    assert_eq!(keys(&a).state(), KeyState::Up);
    drop(a);

    db.admin.execute_batch(&format!("{DAMAGE}'{id}'")).unwrap();
    db.run_out();
    let b = node(&db, &d, "b").await;
    serves(&b).await;
    assert_eq!(keys(&b).state(), KeyState::RunLimitKeys);
    mint(&db, &d, &b, "alice-0001").await;
    let v = ask(&db, &d, &b, "/readyz", None).await;
    assert_eq!(v["checks"]["encryption"], "run_limit_keys", "{v}");
    assert_eq!(
        (&v["ready"], &v["degraded"]),
        (&json!(true), &json!(true)),
        "{v}"
    );
    timer(&b).await;
    assert_eq!(keys(&b).state(), KeyState::RunLimitKeys);
    // It loses its lease: nothing is said of a node that asks for no key.
    db.run_out();
    let c = node(&db, &d, "c").await;
    serves(&c).await;
    b.tick().await;
    timer(&b).await;
    assert_eq!(keys(&b).state(), KeyState::Up);
    assert_eq!(keys(&c).state(), KeyState::RunLimitKeys);

    let back = format!(
        "UPDATE encryption_keys SET wrapped = decode('{right}', 'hex') WHERE dek_id = '{id}'"
    );
    db.admin.execute_batch(&back).unwrap();
    timer(&c).await;
    assert_eq!(open(&c), 2);
    assert_eq!(keys(&c).state(), KeyState::Up);
    assert_eq!(db.key_states(), "", "no outage");
}

/// Seal the three keys of the run limits again with the keys of `node`, which leads: the same
/// ones, or `others` in their place, as an import puts them there.
async fn seal_run_limit_keys(db: &Db, node: &Node, others: Option<u8>) {
    let names = ["value_key", "span_key", "user_key"];
    let stored = names.map(|name| {
        let sql = format!("SELECT value FROM budget_meta WHERE key = '{name}'");
        db.admin.with_raw_tx(|tx| tx.value_text(&sql)).unwrap()
    });
    let seal = move |s: &AppState| {
        let keys = s.encryption().keys().unwrap();
        let sealer = keys.tenant(&TenantId::default_tenant()).unwrap();
        let ready = sealer.prepare().unwrap();
        let mut now = stored;
        for (name, text) in names.into_iter().zip(&mut now) {
            let row_key = [KeyPart::Text(name)];
            let cell = Cell {
                tenant: "default",
                table: "budget_meta",
                column: "value",
                row_key: &row_key,
            };
            let key = match others {
                Some(byte) => hex::encode([byte; 32]).into_bytes(),
                None => sealer.open(&cell, text).unwrap().to_vec(),
            };
            *text = ready.seal(&cell, &key).unwrap();
        }
        now
    };
    let now = in_term(node.state(), seal).await;
    for (name, text) in names.into_iter().zip(now) {
        let sql = format!("UPDATE budget_meta SET value = '{text}' WHERE key = '{name}'");
        db.admin.execute_batch(&sql).unwrap();
    }
}

/// The keys of the run limits sealed again under a newer data key are the same ones: the node
/// that opened them before leads on, and so does one that never did.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_goes_on_with_run_limit_keys_that_were_sealed_again() {
    let test = "a_takeover_goes_on_with_run_limit_keys_that_were_sealed_again";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let key = KeyFile::new();
    let d = key.deployment();
    enable(&db, &d).await;
    let watched = |n: &Node| n.state().encryption().keys().unwrap().clone();
    let a = node(&db, &d, "a").await;
    let b = node(&db, &d, "b").await;
    serves(&a).await;
    assert_eq!(watched(&a).0.run_limits.open_copies(), 2);
    mint(&db, &d, &a, "alice-0001").await;
    let under = "SELECT value::json->>'dek' FROM budget_meta WHERE key = 'span_key'";
    let under = || db.admin.with_raw_tx(|tx| tx.value_text(under)).unwrap();
    let before = under();
    seal_run_limit_keys(&db, &a, None).await;
    assert_ne!(under(), before);
    for n in [&b, &a, &b] {
        db.run_out();
        serves(n).await;
        assert_eq!(watched(n).0.run_limits.open_copies(), 2);
        assert_eq!(watched(n).state(), KeyState::Up);
    }
}

/// `node` takes the lease three times and never serves, for `why`.
async fn refuses(node: &Node, why: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let mut tries = 0;
    while tries < 3 {
        if let Role::Leader { .. } = node.tick().await {
            assert_eq!(node.ready().await, None);
            node.refused_to_lead_for(why);
            tries += 1;
        }
        assert!(std::time::Instant::now() < deadline, "{tries} tries");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A node that opened the keys of the run limits and finds others in the store never leads: its
/// takeover fails, and when they could not be opened then, it gives up the lead as soon as they
/// can. A node that opened none before leads with the ones that stand there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_with_other_run_limit_keys_never_leads() {
    let test = "a_node_with_other_run_limit_keys_never_leads";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let key = KeyFile::new();
    let d = key.deployment();
    enable(&db, &d).await;
    let a = node(&db, &d, "a").await;
    let b = node(&db, &d, "b").await;
    let c = node(&db, &d, "c").await;
    serves(&a).await;
    db.run_out();
    serves(&b).await;
    db.run_out();
    serves(&a).await;
    seal_run_limit_keys(&db, &a, Some(7)).await;

    let others = "are not the ones this node read";
    db.run_out();
    serves(&c).await;
    let copies = |n: &Node| {
        n.state()
            .encryption()
            .keys()
            .unwrap()
            .0
            .run_limits
            .open_copies()
    };
    assert_eq!(copies(&c), 2);
    db.run_out();
    refuses(&a, others).await;

    // The data key they are sealed under is damaged as the other one takes over: it leads, and
    // cannot tell yet.
    let text = |sql: &str| db.admin.with_raw_tx(|tx| tx.value_text(sql)).unwrap();
    let id = text("SELECT value::json->>'dek' FROM budget_meta WHERE key = 'span_key'");
    let right = format!("SELECT encode(wrapped, 'hex') FROM encryption_keys WHERE dek_id = '{id}'");
    let right = text(&right);
    db.admin.execute_batch(&format!("{DAMAGE}'{id}'")).unwrap();
    db.run_out();
    serves(&b).await;
    let keys = b.state().encryption().keys().unwrap().clone();
    assert_eq!(keys.state(), KeyState::RunLimitKeys);
    assert!(!keys.has_other_run_limit_keys());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let period = Some(Duration::from_millis(200));
    let stopped = async move { drop(stopped.await) };
    let ticks = tokio::spawn(crate::key_ticks(Arc::clone(b.state()), period, stopped));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(b.state().leadership.is_serving(), "it goes on without them");
    let back = format!(
        "UPDATE encryption_keys SET wrapped = decode('{right}', 'hex') WHERE dek_id = '{id}'"
    );
    db.admin.execute_batch(&back).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while b.state().leadership.state().role != Role::Standby {
        assert!(std::time::Instant::now() < deadline, "it still leads");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(keys.has_other_run_limit_keys());
    stop.send(()).unwrap();
    ticks.await.unwrap();
    // The lease is free at once, and the node does not lead when it takes it again. With the other
    // one that is every node but the third: none of them leads, however often each tries.
    for n in [&b, &a, &b] {
        db.run_out();
        refuses(n, others).await;
    }

    db.run_out();
    serves(&c).await;
    drop(b);
    db.run_out();
    let again = node(&db, &d, "b").await;
    serves(&again).await;
}

/// One run of a rewrap by `node`, in the term it leads in.
async fn rewrap(node: &Node) -> RewrapRun {
    let run = |s: &AppState| {
        let keys = s.encryption().keys().unwrap();
        let by = "urn:attenuo:admin:ops";
        keys.rewrap(&**s.unscoped_leases(), by, &Bounds::default())
    };
    in_term(node.state(), run).await.unwrap()
}

/// The leader wraps every key again, and the old version is disabled: the node that is not told
/// takes over with the keys it had opened before, and so does the first one after it, also without
/// the row of the store's first data key. A node that lost the lead replaces no row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_goes_on_after_a_rewrap_by_the_node_before() {
    let test = "a_takeover_goes_on_after_a_rewrap_by_the_node_before";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let mut d = KeyFile::new().deployment();
    let kek = Arc::new(FakeWrapper::default());
    d.service = Some(kek.clone());
    enable(&db, &d).await;
    // The command dates its keys by the clock of the machine, and the nodes' come after them.
    let ahead = std::time::SystemTime::now().duration_since(d.clock.now().wall);
    d.clock
        .advance(ahead.unwrap_or_default() + Duration::from_secs(60));
    let a = node(&db, &d, "a").await;
    let b = node(&db, &d, "b").await;
    let int = |sql: &str| db.admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap();
    let text = |sql: &str| db.admin.with_raw_tx(|tx| tx.value_text(sql)).unwrap();
    let mut leases = Vec::new();
    for (n, name) in [(&a, "alice-0001"), (&b, "bob-0002"), (&a, "carol-0003")] {
        // Each key is newer than the one before.
        d.clock.advance(Duration::from_secs(1));
        db.run_out();
        serves(n).await;
        leases.push((mint(&db, &d, n, name).await, name));
    }
    let limits_under =
        || text("SELECT value::json->>'dek' FROM budget_meta WHERE key = 'span_key'");
    let first = limits_under();
    let rows = db.key_rows();

    kek.wrap_with(2);
    let run = rewrap(&a).await;
    assert!(matches!(run.end, End::Finished), "{run:?}");
    assert_eq!(i64::try_from(run.rewrapped), Ok(rows));
    assert_eq!(
        int("SELECT count(*) FROM encryption_keys WHERE kek_version < 2"),
        0
    );
    assert_ne!(limits_under(), first);
    // What stood there before is kept: each wrapped key and the three keys of the run limits.
    assert_eq!(int("SELECT count(*) FROM encryption_replaced"), rows + 3);
    assert_eq!(
        int("SELECT count(*) FROM audit WHERE tool = 'encryption.rewrap'"),
        1
    );

    kek.allow_from(2);
    d.clock.advance(Duration::from_secs(301));
    let gone = format!("DELETE FROM encryption_keys WHERE dek_id = '{first}'");
    db.admin.execute_batch(&gone).unwrap();
    timer(&a).await;
    for n in [&b, &a] {
        db.run_out();
        serves(n).await;
        let keys = n.state().encryption().keys().unwrap().clone();
        assert_eq!(keys.0.run_limits.open_copies(), 2);
        assert_eq!(keys.state(), KeyState::Up);
        for (lease, name) in &leases {
            assert_eq!(subject(&db, &d, n, lease).await, *name);
        }
    }
    assert_eq!(db.key_states(), "", "no outage");

    // The other one leads by now. This one finds out at its first write, or by its lease before.
    kek.wrap_with(3);
    db.run_out();
    serves(&b).await;
    // Taking over can make a key, which is wrapped with the newest version at once.
    let newest = || int("SELECT count(*) FROM encryption_keys WHERE kek_version > 2");
    let made = newest();
    let run = rewrap(&a).await;
    let fenced = matches!(
        run.end,
        End::Stopped(
            Stop::Store(AuditError::LeaderFenced { .. } | AuditError::NotLeader { .. })
                | Stop::Keys(RingError::Store(
                    AuditError::LeaderFenced { .. } | AuditError::NotLeader { .. }
                ))
        )
    );
    assert!(fenced, "{run:?}");
    assert_eq!(run.rewrapped, 0);
    assert_eq!(newest(), made, "nothing was done");
    let run = rewrap(&b).await;
    assert!(matches!(run.end, End::Finished), "{run:?}");
    let verify = |s: &AppState| s.unscoped_audit().verify_chain().unwrap();
    let chain = in_term(b.state(), verify).await;
    assert!(chain.ok, "{chain:?}");
}

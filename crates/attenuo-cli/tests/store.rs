//! `attenuo store migrate`, `store import` and `store activate-format` (plan PR 9) on a store
//! a real server wrote: root tokens minted and exchanged, a lease revoked and a prune through
//! the CLI, audit entries, and a row in every other table through the server's stores. The
//! import is refused while the server runs; a dry run changes nothing; the import copies
//! every table, with the same digests as the file's; a second import is refused; the file is
//! not changed by a byte. On a cluster made for the tests (`ATTENUO_TEST_POSTGRES_THROWAWAY=1`)
//! the exit statuses 3 (the copy cut off after the mark) and 4 (a commit not confirmed) are
//! pinned too. Needs `ATTENUO_TEST_POSTGRES_URL` (and `PGPASSWORD`), as the audit
//! crate's Postgres tests; without it the test says why and passes, unless
//! `ATTENUO_REQUIRE_POSTGRES=1`.
#![cfg(feature = "postgres")]
// Configs are built field by field from `Config::default()`, as in the server tests.
#![allow(clippy::field_reassign_with_default)]

#[path = "../../attenuo-audit/tests/common/mod.rs"]
mod audit_common;
mod common;

use attenuo_audit::{ApprovalStore, LeaseRegistry, NoticeOutbox, RunLimits, RunState};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use attenuo_audit::{
    Approval, ApprovalState, ExportSinkSpec, ExportStart, Fence, HopLimit, NewNotice,
    PasswordSource, PostgresConfig, PostgresLeaseStore, RunLabel,
};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::windows::window_charges;
use attenuo_core::{Charge, LeaseId, LimitKind, Limits, ToolCall, WindowKind};
use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_server::config::{AgentConfig, PruneMode, SinkKind, SinkSection};
use attenuo_server::{AppState, Config};
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};

use common::attenuo;

const ADMIN: &str = "store-test-admin";
const URL_ENV: &str = "ATTENUO_TEST_POSTGRES_URL";

fn config(dir: &Path) -> Config {
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = dir.join("audit.sqlite").to_string_lossy().into_owned();
    cfg.audit.checkpoint_every = 10;
    let mut sink = SinkSection::new(SinkKind::File);
    sink.path = Some(dir.join("shipped.jsonl"));
    sink.initial_backoff_ms = 5;
    sink.max_backoff_seconds = 1;
    cfg.audit.sink = Some(sink);
    cfg.audit.retention.prune = PruneMode::Manual;
    cfg.admin.token = Some(ADMIN.into());
    cfg.dev.allow_root_mint = true;
    cfg.agents = vec![AgentConfig::with_secret_sha256("coder", {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(b"coder-secret"))
    })];
    cfg.issuer.private_key_pem_path = Some(dir.join("issuer.pem"));
    cfg
}

async fn run(mut cmd: Command) -> Output {
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap()
}

fn assert_exit(out: &Output, code: i32) -> String {
    let t = format!(
        "status {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(code), "{t}");
    t
}

async fn wait_for(mut f: impl FnMut() -> bool) {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !f() {
        assert!(std::time::Instant::now() < end, "timed out");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

async fn stop(server: Spawned, state: Arc<AppState>) {
    drop(server);
    let released = state.released();
    drop(state);
    tokio::time::timeout(std::time::Duration::from_secs(10), released)
        .await
        .expect("the server let go of its state");
}

fn bytes(db: &Path) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut wal = db.as_os_str().to_owned();
    wal.push("-wal");
    (
        std::fs::read(db).unwrap(),
        std::fs::read(PathBuf::from(wal)).ok(),
    )
}

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

/// Two delegated token keys, one of them withdrawn, in the file of a stopped server: no server
/// writes such rows yet.
fn fill_delegated_keys(db: &Path) {
    use attenuo_audit::{DelegatedKeysIn, SqliteLeaseStore};
    let issuer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    });
    let store = SqliteLeaseStore::open(db).unwrap();
    let tenant = attenuo_core::TenantId::default_tenant();
    let now = OffsetDateTime::now_utc();
    for withdrawn in [1, 0] {
        let row = audit_common::delegated::row(&issuer, &tenant, now);
        assert!(store.insert_delegated_key(&tenant, &row).unwrap());
        if withdrawn == 1 {
            let kids = store.withdraw_delegated_keys(&tenant, now).unwrap();
            assert_eq!(kids, [row.kid]);
        }
    }
}

/// Two rows of the key history in the file of a stopped server: no server writes them yet.
fn fill_key_history(db: &Path) {
    use attenuo_audit::KeyHistoryIn as _;
    let log = attenuo_audit::SqliteAudit::open(db).unwrap();
    let rows = [
        audit_common::history::row(1, 1),
        audit_common::history::tokens_row(2, 2),
    ];
    log.add_key_history(&attenuo_core::TenantId::default_tenant(), &rows)
        .unwrap();
}

/// A console operator in a group, and blocked, in the file of a stopped server: no server
/// writes accounts yet.
fn fill_accounts(db: &Path) {
    use attenuo_audit::{
        AccountBounds, AccountCreate, ConsoleAccountStore, ConsoleLimits, ConsoleSession,
        ConsoleSessionStore, ConsoleSignIn, GroupCreate, NewAccount, NewGroup, SessionPut,
        SqliteLeaseStore,
    };
    let bounds = AccountBounds {
        sessions: ConsoleLimits {
            idle_seconds: 900,
            touch_every_seconds: 60,
            clock_step_seconds: 60,
            max_sessions: 4,
            max_sessions_per_subject: 2,
        },
        max_accounts: 4,
        max_groups: 4,
        max_members: 4,
    };
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let s = SqliteLeaseStore::open(db).unwrap();
    let blocked = NewAccount {
        external_id: "e-1".into(),
        user_name: Some("carol".into()),
        active: false,
        refused: false,
        seen_last_change: None,
    };
    let made = s
        .console_create_account("https://idp.example", &blocked, &bounds, now)
        .unwrap();
    let AccountCreate::Created { account, .. } = made else {
        panic!("{made:?}");
    };
    let group = NewGroup {
        display_name: "operators".into(),
        external_id: None,
        members: vec![account.id],
        refused: false,
        unread_members: false,
    };
    let made = s
        .console_create_group("https://idp.example", &group, &bounds, now)
        .unwrap();
    assert!(matches!(made, GroupCreate::Created { .. }), "{made:?}");

    // A finished sign-in leaves its mark, which is copied, and a session, which is not.
    let sign_in = ConsoleSignIn {
        state_sha256: [7; 32],
        started_at: now,
        counters: s.console_sign_in_counters().unwrap(),
    };
    let session = ConsoleSession {
        id_sha256: [8; 32],
        issuer: "https://idp.example".into(),
        subject: "u-1".into(),
        display: "alice".into(),
        claims: serde_json::Map::new(),
        role: "viewer".into(),
        csrf_sha256: [9; 32],
        auth_time: None,
        acr: None,
        created_at: now,
        last_seen: now,
        expires_at: now + 3600,
        external_id: None,
        client_id: None,
    };
    let put = s
        .console_finish_sign_in(&sign_in, &session, None, &bounds.sessions, now)
        .unwrap();
    assert_eq!(put, SessionPut::Created { ended: 0 });
}

/// Rows in the tables no CLI command writes, through the running server's stores.
fn fill(state: &AppState, root: &str, child: &str) {
    let s = &state.tenants().default_tenant().stores.leases;
    let now = OffsetDateTime::now_utc();
    s.record_resources(&id(root), &["https://api.example/".to_string()])
        .unwrap();
    s.record_session(
        "5e55101100000000000000000000000000000000000000000000000000000001",
        "github",
        &id(root),
        now,
    )
    .unwrap();
    s.add_label(
        &id(root),
        &RunLabel {
            source: "github/read_file".into(),
            decision_id: "d-label".into(),
            seq: 5,
            at: now,
            left_out: false,
        },
    )
    .unwrap();
    s.add_spans(
        &id(root),
        6,
        &[Fingerprint::of(FingerprintKind::Leaf, "pay xx00evil")],
    )
    .unwrap();
    s.record_hop_limits(
        &id(child),
        &[HopLimit {
            cap: 0,
            server: "banking".into(),
            tool: "send_money".into(),
            limits: Limits::default().with_calls(30),
        }],
    )
    .unwrap();
    let charge = Charge {
        hop: 0,
        cap: 0,
        lease: id(child),
        kind: LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max: 30,
        usage: false,
    };
    for n in 0..3 {
        s.charge(&format!("d-{n}"), std::slice::from_ref(&charge), now)
            .unwrap();
    }
    let call = ToolCall::new("bank", "send_money", json!({"amount": 5}));
    let windows = window_charges(
        &audit_common::user("alice"),
        &call,
        Some("amount"),
        &WindowKind::ALL,
        now,
    );
    s.charge_windowed("d-w", &[], &windows, now, false).unwrap();
    let approval = Approval {
        id: "00000000-0000-4000-8000-000000000001".into(),
        chain_id: id(root),
        lease: id(child),
        call_hash: "h1".into(),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({"repo": "alice/site"}),
        labels: Vec::new(),
        untrusted_args: Vec::new(),
        untrusted_args_left_out: 0,
        index_incomplete: false,
        decision_id: "d-gated-1".into(),
        chain: audit_common::chain("alice", (root, child)),
        created_at: now,
        expires_at: now + Duration::hours(1),
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    };
    s.create_approval(&approval).unwrap();
    s.outbox_insert(
        NewNotice {
            event_id: "evt-1",
            kind: "approval.pending",
            approval_id: &approval.id,
            body: b"{}",
        },
        now,
    )
    .unwrap();
    let raw = state.unscoped_leases();
    raw.use_all_once(&[("iss\njti-1", 4_000_000_000)], 1_000, 100)
        .unwrap();
    raw.extend_dpop_max_iat(4_000_000_000).unwrap();
}

/// An export cursor (registered after the prune, which it would hold back).
fn export_cursor(state: &AppState) {
    let now = OffsetDateTime::now_utc();
    state
        .unscoped_audit()
        .export_register(
            &[ExportSinkSpec {
                name: "siem".into(),
                max_lag_records: None,
                start: ExportStart::Beginning,
            }],
            now,
        )
        .unwrap();
}

/// One Postgres test at a time: the exit 4 test changes a setting of the whole cluster.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The test database's config for a fresh schema name, or `None` after saying why not.
fn postgres(test: &str) -> Option<PostgresConfig> {
    let Ok(url) = std::env::var(URL_ENV) else {
        let required = std::env::var("ATTENUO_REQUIRE_POSTGRES").is_ok_and(|v| v == "1");
        assert!(
            !required,
            "ATTENUO_REQUIRE_POSTGRES=1 but {URL_ENV} is not set"
        );
        eprintln!("{test}: skipped, {URL_ENV} is not set");
        return None;
    };
    let mut c = PostgresConfig::new(url);
    c.schema = format!("pgcli_{}", uuid_like());
    if std::env::var_os("PGPASSWORD").is_some() {
        c.password = PasswordSource::Env("PGPASSWORD".into());
    }
    Some(c)
}

fn uuid_like() -> String {
    use aws_lc_rs::rand::SecureRandom;
    let mut b = [0u8; 16];
    aws_lc_rs::rand::SystemRandom::new().fill(&mut b).unwrap();
    hex::encode(b)
}

/// `attenuo [--json] store <sub> --url .. --schema .. [--password-env PGPASSWORD] [extra]`.
async fn store(pg: &PostgresConfig, json: bool, sub: &str, extra: &[&str]) -> Output {
    let mut c = attenuo();
    if json {
        c.arg("--json");
    }
    c.args(["store", sub, "--url", &pg.url, "--schema", &pg.schema]);
    if matches!(pg.password, PasswordSource::Env(_)) {
        c.args(["--password-env", "PGPASSWORD"]);
    }
    c.args(extra);
    run(c).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_real_servers_store_is_imported() {
    let Some(pg) = postgres("a_real_servers_store_is_imported") else {
        return;
    };
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("audit.sqlite");
    let (router, state) = attenuo_server::build(&config(dir.path())).unwrap();
    let server = spawn_router(router).await.unwrap();
    let url = server.url("").trim_end_matches('/').to_string();
    let admin = || {
        let mut c = attenuo();
        c.env("ATTENUO_ADMIN_TOKEN", ADMIN).args(["--server", &url]);
        c
    };

    // Old entries (for the prune), then tokens minted and exchanged through the CLI.
    for i in 0..120 {
        let mut r = audit_common::record(i);
        r.at = OffsetDateTime::now_utc() - Duration::days(200);
        state.unscoped_audit().append(r).unwrap();
    }
    let mut leases = Vec::new();
    for subject in ["alice", "bob"] {
        let mut c = admin();
        c.args(["--json", "token", "root", "--subject", subject])
            .args(["--agent", "planner", "--cap", "github:*"]);
        let root: Value = serde_json::from_slice(&run(c).await.stdout).unwrap();
        let mut c = attenuo();
        c.env("ATTENUO_TOKEN", root["access_token"].as_str().unwrap())
            .env("ATTENUO_CLIENT_SECRET", "coder-secret")
            .args(["--server", &url, "--json", "token", "exchange"])
            .args(["--actor", "coder", "--cap", "github:*"]);
        let child: Value = serde_json::from_slice(&run(c).await.stdout).unwrap();
        leases.push((
            root["lease"].as_str().unwrap().to_string(),
            child["lease"].as_str().unwrap().to_string(),
        ));
    }
    let mut c = admin();
    c.args(["lease", "revoke", &leases[1].0, "--reason", "test"]);
    assert_exit(&run(c).await, 0);
    fill(&state, &leases[0].0, &leases[0].1);
    // A prune through the CLI, its deletes done, the anchor shipped.
    let sink = state.checkpoint_sink.as_ref().unwrap();
    let head = state.unscoped_audit().head().unwrap().unwrap().seq;
    state
        .unscoped_audit()
        .checkpoint_signed(OffsetDateTime::now_utc())
        .unwrap();
    wait_for(|| sink.delivered_through() >= Some(head)).await;
    let mut c = admin();
    c.args(["audit", "prune", "--through", "100", "--archive"])
        .arg(dir.path().join("archive.jsonl"));
    assert_exit(&run(c).await, 0);
    assert_eq!(attenuo_server::prune_audit_log(&state).await, 100);
    let s = state.clone();
    wait_for(move || {
        s.unscoped_audit()
            .unshipped_anchors()
            .is_ok_and(|u| u.is_empty())
    })
    .await;
    export_cursor(&state);
    let jwks = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .build()
        .unwrap()
        .get(format!("{url}/.well-known/jwks.json"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let jwks_file = dir.path().join("jwks.json");
    std::fs::write(&jwks_file, jwks).unwrap();
    let jwks_arg = jwks_file.to_str().unwrap().to_string();
    let db_arg = db.to_str().unwrap().to_string();
    let args = ["--from", db_arg.as_str(), "--jwks", jwks_arg.as_str()];

    // The schema, made by the CLI; a dropper handle for the end.
    let t = assert_exit(&store(&pg, false, "migrate", &[]).await, 0);
    assert!(t.contains("migrated from version 0"), "{t}");
    let t = assert_exit(&store(&pg, false, "migrate", &[]).await, 0);
    assert!(t.contains("is current"), "{t}");
    let pg2 = pg.clone();
    let dropper =
        tokio::task::spawn_blocking(move || PostgresLeaseStore::open(&pg2, &Fence::new()).unwrap())
            .await
            .unwrap();

    // Refused while the server runs.
    let out = store(&pg, true, "import", &args).await;
    assert_exit(&out, 2);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["refused"]["code"], "in_use", "{v}");
    stop(server, state).await;
    fill_delegated_keys(&db);
    fill_key_history(&db);
    fill_accounts(&db);
    // A connection of a user is sealed under keys that the import does not carry: the source is
    // refused until it holds none.
    let change = |sql: &str| {
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(sql).unwrap();
    };
    change(&audit_common::connections::insert_sql(&[(
        "tenant",
        "'default'",
    )]));
    for dry_run in [&["--dry-run"][..], &[]] {
        let out = store(&pg, true, "import", &[&args[..], dry_run].concat()).await;
        assert_exit(&out, 2);
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["refused"]["code"], "encryption", "{v}");
        assert!(v.to_string().contains("user_connections"), "{v}");
    }
    change("DELETE FROM user_connections");
    let was = bytes(&db);

    // A backup is for a rehearsal: a dry run takes it and says so, a real import refuses it.
    let copy = dir.path().join("rehearsal.sqlite");
    attenuo_audit::backup(&db, &copy).unwrap();
    let mut rehearsal = args;
    rehearsal[1] = copy.to_str().unwrap();
    let dry = [&rehearsal[..], &["--dry-run"]].concat();
    let warning = "warning: a real import refuses this file (`restored`)";
    let t = assert_exit(&store(&pg, false, "import", &dry).await, 0);
    assert!(t.contains(warning), "{t}");
    let t = assert_exit(&store(&pg, false, "import", &rehearsal).await, 2);
    assert!(t.contains("import refused: restored: "), "{t}");

    // A dry run, then the import.
    let t = assert_exit(
        &store(&pg, false, "import", &[&args[..], &["--dry-run"]].concat()).await,
        0,
    );
    assert!(t.contains("dry run: every step and check passed"), "{t}");
    assert!(!t.contains(warning), "{t}");
    let out = store(&pg, true, "import", &args).await;
    assert_exit(&out, 0);
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["verify"]["ok"], true, "{report}");
    assert_eq!(report["pruned_through"], 100);
    let tables = report["tables"].as_array().unwrap();
    assert_eq!(tables.len(), 30);
    for t in tables {
        // No server signs a user in at a tool yet, and the row would be sealed.
        let empty = t["table"] == "user_connections";
        assert_eq!(t["rows"].as_u64().unwrap() == 0, empty, "rows of {t}");
    }
    assert_eq!(report["leases"]["revoked"].as_u64(), Some(2), "{report}");
    // Not a byte changed. A read-only SQLite connection makes an empty `-wal` (and `-shm`)
    // when there is none; it holds nothing.
    let now = bytes(&db);
    assert!(now.0 == was.0, "the file is not changed");
    assert_eq!(now.1.unwrap_or_default(), was.1.unwrap_or_default());
    // Every table's digest, read back from Postgres, is the file's (the import checks it;
    // the marker keeps their digest).
    let marker = tokio::task::spawn_blocking(move || {
        let m = dropper
            .with_raw_tx(|tx| {
                tx.value_text("SELECT value FROM audit_meta WHERE key = 'import_from_sqlite'")
            })
            .unwrap();
        (m, dropper)
    })
    .await
    .unwrap();
    let (marker, dropper) = marker;
    let marker: Value = serde_json::from_str(&marker).unwrap();
    assert_eq!(marker["state"], "done");
    assert_eq!(marker["source_head_seq"], report["head"][0]);

    // Again: refused, the schema holds an import.
    let out = store(&pg, false, "import", &args).await;
    let t = assert_exit(&out, 2);
    assert!(t.contains("import refused: not_empty"), "{t}");

    // activate-format: the same version is no change. The one tenancy needs is refused for a
    // schema tenancy was not turned on for, and so is one this build does not read.
    let t = assert_exit(
        &store(&pg, false, "activate-format", &["--reader-version", "1"]).await,
        0,
    );
    assert!(t.contains("nothing changed"), "{t}");
    let t = assert_exit(
        &store(&pg, false, "activate-format", &["--reader-version", "2"]).await,
        1,
    );
    assert!(t.contains("run `attenuo store enable-tenancy`"), "{t}");
    let t = assert_exit(
        &store(&pg, false, "activate-format", &["--reader-version", "3"]).await,
        1,
    );
    assert!(t.contains("activates a format"), "{t}");

    let sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", pg.schema);
    tokio::task::spawn_blocking(move || dropper.execute_batch(&sql).unwrap())
        .await
        .unwrap();
}

/// A small signed SQLite log, and the JWKS file that verifies it, for the exit status tests.
fn signed_file(dir: &Path) -> (PathBuf, PathBuf) {
    use attenuo_audit::{AuditLog as _, AuditSink as _};
    use base64::Engine as _;
    let issuer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    });
    let db = dir.join("audit.sqlite");
    let log = attenuo_audit::SqliteAudit::open_with(&db, attenuo_audit::Durability::Normal)
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 10);
    for i in 0..30 {
        log.append(audit_common::record(i)).unwrap();
    }
    log.checkpoint_signed(OffsetDateTime::now_utc()).unwrap();
    log.settle_checkpoints().unwrap();
    drop(log);
    let keys: Vec<Value> = issuer
        .trusted_public_keys()
        .into_iter()
        .map(|(kid, pem)| {
            let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap();
            json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": kid,
                   "x": base64::engine::general_purpose::URL_SAFE_NO_PAD
                       .encode(&der[der.len() - 32..])})
        })
        .collect();
    let jwks = dir.join("jwks.json");
    std::fs::write(&jwks, json!({ "keys": keys }).to_string()).unwrap();
    (db, jwks)
}

/// A handle on the schema for the test's own statements, with room to hold a lock.
async fn handle(pg: &PostgresConfig) -> Arc<PostgresLeaseStore> {
    let mut c = pg.clone();
    c.io_timeout = std::time::Duration::from_secs(60);
    c.idle_in_transaction_timeout = std::time::Duration::from_secs(60);
    tokio::task::spawn_blocking(move || {
        Arc::new(PostgresLeaseStore::open(&c, &Fence::new()).unwrap())
    })
    .await
    .unwrap()
}

/// The one text value of `sql` (empty for none), on a pooled connection of `h`.
async fn text(h: &Arc<PostgresLeaseStore>, sql: &str) -> String {
    let h = h.clone();
    let sql = format!("SELECT COALESCE(({sql}), '')");
    tokio::task::spawn_blocking(move || h.with_raw_tx(|tx| tx.value_text(&sql)).unwrap())
        .await
        .unwrap()
}

/// Hold `LOCK TABLE budget_meta IN SHARE MODE` in a transaction of its own until the answer
/// comes back: the copy's first write, its delete of the budget keys, waits for it.
async fn hold_budget_keys(h: &Arc<PostgresLeaseStore>) -> std::sync::mpsc::Sender<()> {
    let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let h = h.clone();
    std::thread::spawn(move || {
        h.with_raw_tx(|tx| {
            tx.batch("LOCK TABLE budget_meta IN SHARE MODE")?;
            let _ = locked_tx.send(());
            let _ = wait.recv();
            Ok(())
        })
        .unwrap();
    });
    locked_rx.await.unwrap();
    release
}

/// The pid of the backend that waits on `wait`, once there is one (30 s at most).
async fn waiting(h: &Arc<PostgresLeaseStore>, wait: &str) -> String {
    let sql = format!(
        "SELECT pid::text FROM pg_stat_activity WHERE datname = current_database() \
         AND {wait} AND pid <> pg_backend_pid() LIMIT 1"
    );
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let pid = text(h, &sql).await;
        if !pid.is_empty() {
            return pid;
        }
        assert!(std::time::Instant::now() < end, "nothing waited on {wait}");
        tokio::task::yield_now().await;
    }
}

/// Wait until a commit waits for the standby that `synchronous_standby_names` names.
///
/// The setting of a session does not tell this. A commit waits once the checkpointer has read the
/// setting too, and that can be later, when it is busy with a checkpoint. So this commits until
/// one waits, and cancels that one. It has 4 s: the import that waits for the test's lock
/// meanwhile gives up after 5.
async fn commits_wait(h: &Arc<PostgresLeaseStore>) {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(4);
    loop {
        let own = h.clone();
        let (pid_tx, pid_rx) = tokio::sync::oneshot::channel();
        let commit = tokio::task::spawn_blocking(move || {
            own.with_raw_tx(|tx| {
                tx.value_text("SELECT pg_logical_emit_message(true, 'attenuo test', '')::text")?;
                let _ = pid_tx.send(tx.value_text("SELECT pg_backend_pid()::text")?);
                Ok(())
            })
        });
        let Ok(pid) = pid_rx.await else {
            panic!("no commit to wait for: {:?}", commit.await);
        };
        let waits = format!(
            "SELECT pg_cancel_backend(pid)::text FROM pg_stat_activity \
             WHERE pid = {pid} AND wait_event = 'SyncRep'"
        );
        let mut waited = false;
        while !commit.is_finished() {
            waited |= !text(h, &waits).await.is_empty();
            assert!(std::time::Instant::now() < end, "a commit does not end");
        }
        // Its result says only that the cancelled one was not replicated.
        let _ = commit.await.unwrap();
        if waited {
            return;
        }
        assert!(std::time::Instant::now() < end, "no commit waits");
    }
}

fn throwaway(test: &str) -> Option<PostgresConfig> {
    let pg = postgres(test)?;
    if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() != Ok("1") {
        eprintln!(
            "{test}: skipped, it ends backends and changes synchronous_standby_names; set \
             ATTENUO_TEST_POSTGRES_THROWAWAY=1 on a cluster made for the tests"
        );
        return None;
    }
    Some(pg)
}

/// Exit 3: the import's connection ends during the copy, after it marked the schema. The
/// schema holds the marker `pending`, and the same import run again finishes it.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_cut_off_during_the_copy_exits_3() {
    let Some(pg) = throwaway("an_import_cut_off_during_the_copy_exits_3") else {
        return;
    };
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let (db, jwks) = signed_file(dir.path());
    let args: Vec<String> = vec![
        "--from".into(),
        db.to_str().unwrap().into(),
        "--jwks".into(),
        jwks.to_str().unwrap().into(),
    ];
    assert_exit(&store(&pg, false, "migrate", &[]).await, 0);
    let h = handle(&pg).await;
    let release = hold_budget_keys(&h).await;
    let (pg2, a2) = (pg.clone(), args.clone());
    let import = tokio::spawn(async move {
        let a: Vec<&str> = a2.iter().map(String::as_str).collect();
        store(&pg2, true, "import", &a).await
    });
    let pid = waiting(
        &h,
        "wait_event_type = 'Lock' AND query LIKE 'DELETE FROM budget_meta%'",
    )
    .await;
    text(&h, &format!("SELECT pg_terminate_backend({pid})::text")).await;
    let out = import.await.unwrap();
    release.send(()).unwrap();
    let t = assert_exit(&out, 3);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], false, "{t}");
    assert!(v["unfinished"].is_string(), "{t}");
    assert!(v["code"].is_null(), "a fault, not a refusal: {t}");
    let marker = text(
        &h,
        "SELECT value FROM audit_meta WHERE key = 'import_from_sqlite'",
    )
    .await;
    assert!(marker.contains("pending"), "{marker}");
    // Run again, it finishes.
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    assert_exit(&store(&pg, false, "import", &a).await, 0);
    let sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", pg.schema);
    tokio::task::spawn_blocking(move || h.execute_batch(&sql).unwrap())
        .await
        .unwrap();
}

/// Puts `synchronous_standby_names` back to empty, whatever happened.
struct ResetStandbyNames(Arc<PostgresLeaseStore>);

impl Drop for ResetStandbyNames {
    fn drop(&mut self) {
        let _ = self
            .0
            .execute_batch("ALTER SYSTEM RESET synchronous_standby_names");
        let _ = self.0.execute_batch("SELECT pg_reload_conf()");
    }
}

/// Exit 4: the copy's `COMMIT` waits for a synchronous standby no server is, and an
/// operator's cancel ends the wait with Postgres's "not replicated" warning. The import
/// reads the marker `done` on a new connection: the copy is in, its commit not confirmed.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_whose_commit_was_not_confirmed_exits_4() {
    let Some(pg) = throwaway("an_import_whose_commit_was_not_confirmed_exits_4") else {
        return;
    };
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let (db, jwks) = signed_file(dir.path());
    let args: Vec<String> = vec![
        "--from".into(),
        db.to_str().unwrap().into(),
        "--jwks".into(),
        jwks.to_str().unwrap().into(),
    ];
    assert_exit(&store(&pg, false, "migrate", &[]).await, 0);
    let h = handle(&pg).await;
    // A checkpoint now, so that the timed one does not begin during the test. It only helps, so
    // one that is not done in time is no fault.
    let checkpoint = h.clone();
    let _ = tokio::task::spawn_blocking(move || checkpoint.execute_batch("CHECKPOINT"))
        .await
        .unwrap();
    // The copy waits on the lock, after the marker committed; then every commit waits for
    // a standby named so, and the lock goes.
    let release = hold_budget_keys(&h).await;
    let (pg2, a2) = (pg.clone(), args.clone());
    let import = tokio::spawn(async move {
        let a: Vec<&str> = a2.iter().map(String::as_str).collect();
        store(&pg2, true, "import", &a).await
    });
    waiting(
        &h,
        "wait_event_type = 'Lock' AND query LIKE 'DELETE FROM budget_meta%'",
    )
    .await;
    let reset = ResetStandbyNames(h.clone());
    let set = h.clone();
    tokio::task::spawn_blocking(move || {
        set.execute_batch("ALTER SYSTEM SET synchronous_standby_names = 'nobody_has_this_name'")
            .unwrap();
        set.execute_batch("SELECT pg_reload_conf()").unwrap();
    })
    .await
    .unwrap();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while text(&h, "SELECT current_setting('synchronous_standby_names')").await
        != "nobody_has_this_name"
    {
        assert!(std::time::Instant::now() < end, "the reload did not take");
        tokio::task::yield_now().await;
    }
    commits_wait(&h).await;
    release.send(()).unwrap();
    let pid = waiting(&h, "wait_event = 'SyncRep'").await;
    text(&h, &format!("SELECT pg_cancel_backend({pid})::text")).await;
    let out = import.await.unwrap();
    drop(reset);
    let t = assert_exit(&out, 4);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["committed"], true, "{t}");
    assert!(v["not_confirmed"].is_string(), "{t}");
    let marker = text(
        &h,
        "SELECT value FROM audit_meta WHERE key = 'import_from_sqlite'",
    )
    .await;
    assert!(marker.contains("done"), "{marker}");
    let sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", pg.schema);
    tokio::task::spawn_blocking(move || h.execute_batch(&sql).unwrap())
        .await
        .unwrap();
}

/// No password reaches the output: a URL with one is refused without it.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_in_the_url_is_never_shown() {
    let secret = format!("pw{}", uuid_like());
    let mut c = attenuo();
    c.args([
        "store",
        "migrate",
        "--url",
        &format!("postgres://attenuo:{secret}@127.0.0.1:1/attenuo"),
    ]);
    let out = run(c).await;
    let t = assert_exit(&out, 1);
    assert!(!t.contains(&secret), "{t}");
}

/// `--jwks-dir`: a keys file that holds a private key is a refusal (exit 2, its code with
/// `--json`), before the file or the schema is read; the keys of the chains of a store
/// without tenancy are not needed, and a directory of them changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_keys_directory_with_a_private_key_is_refused() {
    let Some(pg) = postgres("a_keys_directory_with_a_private_key_is_refused") else {
        return;
    };
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let (db, jwks) = signed_file(dir.path());
    let keys_dir = dir.path().join("chain-keys");
    std::fs::create_dir(&keys_dir).unwrap();
    let mut private: Value = serde_json::from_slice(&std::fs::read(&jwks).unwrap()).unwrap();
    // The private part is built at run time; any member `d` is refused.
    private["keys"][0]["d"] = Value::String("x".repeat(43));
    std::fs::write(keys_dir.join("acme.json"), private.to_string()).unwrap();
    let (db_arg, jwks_arg, dir_arg) = (
        db.to_str().unwrap().to_string(),
        jwks.to_str().unwrap().to_string(),
        keys_dir.to_str().unwrap().to_string(),
    );
    let args = [
        "--from",
        db_arg.as_str(),
        "--jwks",
        jwks_arg.as_str(),
        "--jwks-dir",
        dir_arg.as_str(),
    ];
    // The keys twice in the `--jwks` file: a reader that takes the last ones finds nothing wrong.
    let twice = std::fs::read_to_string(&jwks).unwrap();
    let twice = twice.replacen('{', r#"{"keys":[],"#, 1);
    let twice_path = dir.path().join("twice.json");
    std::fs::write(&twice_path, twice).unwrap();
    let mut twice_args = args;
    twice_args[3] = twice_path.to_str().unwrap();
    let out = store(&pg, false, "import", &twice_args).await;
    let t = assert_exit(&out, 1);
    assert!(t.contains("duplicate member"), "{t}");
    let out = store(&pg, true, "import", &args).await;
    let t = assert_exit(&out, 2);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["refused"]["code"], "jwks_private", "{t}");
    assert!(!t.contains(&"x".repeat(43)), "{t}");
    // The keys twice, a private one first: a reader that takes the last ones finds nothing wrong.
    let first = format!(r#"{{"keys":{},"#, private["keys"]);
    let public = std::fs::read_to_string(&jwks).unwrap();
    let twice = public.replacen('{', &first, 1);
    std::fs::write(keys_dir.join("acme.json"), twice).unwrap();
    let out = store(&pg, true, "import", &args).await;
    let t = assert_exit(&out, 2);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["refused"]["code"], "jwks_invalid", "{t}");
    assert!(t.contains("a member twice"), "{t}");
    // A key file's name is printed in the refusal escaped, in text and with `--json`: an
    // escape sequence and a bidirectional override reach no terminal.
    std::fs::remove_file(keys_dir.join("acme.json")).unwrap();
    let hostile = "a\u{1b}]52;c;aGk=\u{7}\u{1b}[2Kb\u{202e}c.json";
    std::fs::copy(&jwks, keys_dir.join(hostile)).unwrap();
    for json_out in [false, true] {
        let out = store(&pg, json_out, "import", &args).await;
        let t = assert_exit(&out, 2);
        assert!(
            !t.contains(['\u{1b}', '\u{7}', '\u{202e}']),
            "a control character was printed raw: {t:?}"
        );
        assert!(t.contains("jwks_invalid"), "{t}");
        assert!(t.contains("u{1b}") && t.contains("u{202e}"), "{t}");
    }
    std::fs::remove_file(keys_dir.join(hostile)).unwrap();
    // A directory of public keys only: the store without tenancy imports (dry run).
    std::fs::copy(&jwks, keys_dir.join("acme.json")).unwrap();
    assert_exit(&store(&pg, false, "migrate", &[]).await, 0);
    let mut dry = args.to_vec();
    dry.push("--dry-run");
    let out = store(&pg, true, "import", &dry).await;
    let t = assert_exit(&out, 0);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["chains"], json!([]), "{t}");
    assert!(v["tenancy"].is_null(), "{t}");
    let h = handle(&pg).await;
    let sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", pg.schema);
    tokio::task::spawn_blocking(move || h.execute_batch(&sql).unwrap())
        .await
        .unwrap();
}

/// A file with customer-held encryption keys is refused by the shipped command (exit 2, the
/// code `encryption`), a dry run too, and the schema is still as the migration made it: the
/// same file without the row goes in.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_with_encryption_keys_is_refused() {
    let Some(pg) = postgres("a_file_with_encryption_keys_is_refused") else {
        return;
    };
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let (db, jwks) = signed_file(dir.path());
    let hack = |sql: &str| {
        let c = rusqlite::Connection::open(&db).unwrap();
        c.execute_batch(sql).unwrap();
    };
    hack(
        "INSERT INTO encryption_keys (tenant, dek_id, purpose, kek_backend, kek_ref, \
         kek_version, wrapped, commitment, state, created_at) VALUES ('default', 'd1', 'dek', \
         'file', 'r', 1, x'00', printf('%064d', 0), 'active', '2026-01-01T00:00:00Z')",
    );
    assert_exit(&store(&pg, false, "migrate", &[]).await, 0);
    let (db_arg, jwks_arg) = (db.to_str().unwrap(), jwks.to_str().unwrap());
    let args = ["--from", db_arg, "--jwks", jwks_arg];
    for more in [&["--dry-run"][..], &[]] {
        let out = store(&pg, true, "import", &[&args[..], more].concat()).await;
        let t = assert_exit(&out, 2);
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["refused"]["code"], "encryption", "{t}");
        assert!(t.contains("this version does not import"), "{t}");
    }
    hack("DELETE FROM encryption_keys");
    assert_exit(&store(&pg, true, "import", &args).await, 0);
    let h = handle(&pg).await;
    let sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", pg.schema);
    tokio::task::spawn_blocking(move || h.execute_batch(&sql).unwrap())
        .await
        .unwrap();
}

/// `store import --config` with an `[encryption]` section is refused by the shipped command, as
/// a server refuses to start with it: exit 2, before the key, the file or the schema is opened.
/// No Postgres is needed.
#[test]
fn an_import_with_an_encryption_section_is_not_available() {
    let dir = tempfile::tempdir().unwrap();
    let (config, jwks) = (
        dir.path().join("attenuo.toml"),
        dir.path().join("jwks.json"),
    );
    std::fs::write(
        &config,
        "[store]\nbackend = \"postgres\"\nurl = \"postgres://a@127.0.0.1/a\"\n\
         [encryption]\nbackend = \"file\"\nkey_path = \"/nowhere/kek\"\n",
    )
    .unwrap();
    std::fs::write(&jwks, "{\"keys\": []}").unwrap();
    let out = attenuo()
        .args([
            "--json",
            "store",
            "import",
            "--from",
            "/nowhere/audit.sqlite",
        ])
        .args(["--url", "postgres://nobody@127.0.0.1:9/nowhere"])
        .arg("--jwks")
        .arg(&jwks)
        .arg("--config")
        .arg(&config)
        .output()
        .unwrap();
    let t = assert_exit(&out, 2);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["refused"]["code"], "not_available", "{t}");
    assert!(t.contains("[encryption] is not accepted yet"), "{t}");
}

/// The shipped command reads `--config` with the variables of its own environment and prints
/// the warnings. No Postgres is needed: the file is missing.
#[test]
fn an_import_tells_that_its_config_is_another_schemas() {
    let dir = tempfile::tempdir().unwrap();
    let (config, jwks) = (
        dir.path().join("attenuo.toml"),
        dir.path().join("jwks.json"),
    );
    let url = "postgres://a@127.0.0.1:9/a";
    std::fs::write(
        &config,
        format!("[store]\nbackend = \"postgres\"\nurl = \"{url}\"\n"),
    )
    .unwrap();
    std::fs::write(&jwks, "{\"keys\": []}").unwrap();
    let out = attenuo()
        .args(["store", "import", "--url", url])
        .args(["--from", "/nowhere/audit.sqlite"])
        .arg("--jwks")
        .arg(&jwks)
        .arg("--config")
        .arg(&config)
        .env("ATTENUO__STORE__SCHEMA", "other")
        .output()
        .unwrap();
    let t = assert_exit(&out, 1);
    assert!(
        t.contains("warning: the config's [store] schema is other"),
        "{t}"
    );
    assert!(t.contains("cannot read /nowhere/audit.sqlite"), "{t}");
}

//! `[admin_ui.scim]` across a cluster on Postgres (ADR-0045 sections 6 and 9): when a takeover
//! tells the store the settings that decide which account a console sign-in belongs to, and
//! the provider's tokens as a part of the cluster's digests.
//!
//! The database comes from `ATTENUO_TEST_POSTGRES_URL`, as for `tests/cluster_postgres.rs`;
//! without it a test says why and passes, unless `ATTENUO_REQUIRE_POSTGRES=1`. These tests live in
//! the library because they look at a node from inside. Each node has a config file of its own, as
//! on two machines.
#![cfg(feature = "postgres")]

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::{
    AccountBounds, AccountCreate, ConsoleLogin, ConsoleSession, Fence, GroupCreate, LeaderConfig,
    NewAccount, NewGroup, PasswordSource, PostgresConfig, PostgresLeaseStore,
};
use serde_json::{json, Value};

use crate::cluster::Role;
use crate::config::Config;
use crate::console_scim::TokenCheck;
use crate::AppState;

const URL_ENV: &str = "ATTENUO_TEST_POSTGRES_URL";
const REQUIRE_ENV: &str = "ATTENUO_REQUIRE_POSTGRES";
const ISSUER: &str = "https://idp.example";
const ALICE: &str = "ext-alice";
/// The settings of the nodes unless a test says otherwise.
const SETTINGS: &str = "join_claim = \"oid\"\nunknown_accounts = \"refuse\"\n";

pub(crate) struct Db {
    config: PostgresConfig,
    admin: PostgresLeaseStore,
    reader: Arc<attenuo_audit::ClusterStore>,
    dir: tempfile::TempDir,
}

impl Db {
    pub(crate) async fn new(test: &str) -> Option<Self> {
        let Ok(url) = std::env::var(URL_ENV) else {
            let required = std::env::var(REQUIRE_ENV).is_ok_and(|v| v == "1");
            assert!(!required, "{REQUIRE_ENV}=1 but {URL_ENV} is not set");
            eprintln!("{test}: skipped, {URL_ENV} is not set");
            return None;
        };
        let mut config = PostgresConfig::new(url);
        if std::env::var_os("PGPASSWORD").is_some() {
            config.password = PasswordSource::Env("PGPASSWORD".into());
        }
        config.schema = format!("pgscim_{}", uuid::Uuid::new_v4().simple());
        config.replication = Some(attenuo_audit::ReplicationMode::Storage);
        config.rollback_reference = attenuo_audit::RollbackReference::NoneAttested;
        let (admin, reader) = tokio::task::spawn_blocking({
            let config = config.clone();
            move || {
                PostgresLeaseStore::migrate(&config).expect("migrate a fresh schema");
                (
                    PostgresLeaseStore::open(&config, &Fence::new()).expect("open it"),
                    attenuo_audit::ClusterStore::open(&config, &Fence::new(), "test-reader")
                        .expect("open the cluster tables"),
                )
            }
        })
        .await
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let key = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        });
        std::fs::write(dir.path().join("k1.pem"), key.private_key_pem()).unwrap();
        let secret = dir.path().join("console-secret");
        std::fs::write(&secret, "not used here").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        Some(Self {
            config,
            admin,
            reader: Arc::new(reader),
            dir,
        })
    }

    /// Write the config file of `node`: `scim` is the text of `[admin_ui.scim]` after its
    /// address and name, `None` for a file without the section.
    fn write(&self, node: &str, scim: Option<(&str, &[&str])>) {
        let admin = format!("scim-cluster-admin-{}", "0123456789".repeat(3));
        let mut text = format!(
            "[issuer]\nissuer = \"https://attenuo.example\"\naudience = \"attenuo-test\"\n\
             private_key_pem_path = {key:?}\n\n\
             [audit]\nsqlite_path = {sqlite:?}\n\n\
             [token]\ndpop = \"off\"\n\n\
             [admin]\ntoken = \"{admin}\"\n\n\
             [admin_ui]\nenabled = true\nlisten = \"127.0.0.1:9101\"\n\n\
             [admin_ui.oidc]\nissuer = \"{ISSUER}\"\nclient_id = \"console\"\n\
             client_secret_file = {secret:?}\n\
             redirect_uri = \"http://localhost:9101/admin/ui/callback\"\n\n\
             [[admin_ui.oidc.roles]]\nclaim = \"groups\"\nvalue = \"admins\"\n\
             scope = \"platform\"\nrole = \"admin\"\n\n",
            key = self.dir.path().join("k1.pem").display().to_string(),
            secret = self.dir.path().join("console-secret").display().to_string(),
            sqlite = self.dir.path().join("unused.sqlite").display().to_string(),
        );
        if let Some((settings, tokens)) = scim {
            text.push_str(&format!(
                "[admin_ui.scim]\nlisten = \"127.0.0.1:9104\"\nname = \"idp\"\n{settings}\n"
            ));
            for t in tokens {
                text.push_str(&format!(
                    "[[admin_ui.scim.tokens]]\ntoken_sha256 = \"{}\"\n",
                    crate::operators::token_sha256_hex(t)
                ));
            }
        }
        std::fs::write(self.path(node), text).unwrap();
    }

    fn path(&self, node: &str) -> std::path::PathBuf {
        self.dir.path().join(format!("{node}.toml"))
    }

    /// Start `node` with its file.
    async fn start(&self, node: &str) -> Node {
        let cfg = Config::load(&self.path(node)).unwrap();
        self.start_with(node, cfg, attenuo_core::clock::system_clock())
            .await
    }

    /// Start `node` with `cfg` and `clock`.
    pub(crate) async fn start_with(
        &self,
        node: &str,
        cfg: Config,
        clock: Arc<dyn attenuo_core::Clock>,
    ) -> Node {
        let mut leader = LeaderConfig::new(node);
        // Far longer than a busy machine stops a test for. A node that renews nothing for `ttl`
        // less `margin` stops leading, as it must, and its test then fails with `not_leader`. No
        // test waits for this time: a lease runs out by `run_out`, and a node that is dropped
        // gives it up.
        leader.ttl = Duration::from_secs(30);
        leader.renew_every = Duration::from_millis(200);
        leader.margin = Duration::from_secs(1);
        let pg = self.config.clone();
        let state = tokio::task::spawn_blocking(move || {
            let mut cfg = cfg;
            if cfg.tenancy.is_none() {
                return AppState::from_config_on_postgres(&cfg, clock, &pg, leader).map(Arc::new);
            }
            cfg.server.public_url = Some("https://attenuo.example".into());
            let storage = crate::state::Storage::Postgres {
                config: Box::new(pg),
                leader,
                checks: None,
            };
            AppState::on_enabled_store_for_tests(&cfg, clock, storage, None).map(Arc::new)
        })
        .await
        .unwrap()
        .expect("a node on Postgres");
        crate::takeover::install(&state);
        Node { state: Some(state) }
    }

    /// The lease of the node that leads runs out.
    pub(crate) fn run_out(&self) {
        self.run("UPDATE cluster_lease SET lease_until = '-infinity'");
    }

    /// Run `sql` beside the nodes.
    pub(crate) fn run(&self, sql: &str) {
        self.admin.execute_batch(sql).unwrap();
    }

    /// The Postgres settings of the nodes that start from now on.
    pub(crate) fn settings(&mut self) -> &mut PostgresConfig {
        &mut self.config
    }

    /// Take the lock that every write of the console's tables takes, beside the nodes.
    pub(crate) fn hold_console_lock(&self) -> ConsoleLock {
        let mut one = self.config.clone();
        one.pool_size = 1;
        let store = PostgresLeaseStore::open(&one, &Fence::new()).expect("open it");
        let key = PostgresLeaseStore::lock_key(&self.config.schema, "console_sessions", &[]);
        store
            .execute_batch(&format!("SELECT pg_advisory_lock({key})"))
            .unwrap();
        ConsoleLock { store, key }
    }

    /// Fails unless the condition `sql` holds in the database, whichever node leads.
    pub(crate) fn assert(&self, sql: &str) {
        self.admin
            .execute_batch(&format!(
                "DO $$ BEGIN IF NOT ({sql}) THEN RAISE EXCEPTION 'it does not hold'; END IF; \
                 END $$"
            ))
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    /// There are `sessions` console sessions and `sign_ins` sign-ins in progress, whether a
    /// group is marked incomplete is `incomplete`, and there are `resets` records of a server
    /// that ended the sessions.
    fn assert_kept(&self, sessions: u32, sign_ins: u32, incomplete: bool, resets: u32) {
        self.assert(&format!(
            "(SELECT count(*) FROM console_sessions) = {sessions}"
        ));
        self.assert(&format!(
            "(SELECT count(*) FROM console_logins) = {sign_ins}"
        ));
        self.assert(&format!(
            "(SELECT bool_or(incomplete) FROM console_groups) = {incomplete}"
        ));
        self.assert(&format!(
            "(SELECT count(*) FROM audit WHERE tool = '{}' AND decision = 'allow') = {resets}",
            super::SESSIONS_RESET_TOOL
        ));
    }

    /// The `console_roles` digest in force.
    async fn in_force(&self) -> Value {
        let store = Arc::clone(&self.reader);
        let row = tokio::task::spawn_blocking(move || store.newest_in_force().unwrap())
            .await
            .unwrap()
            .expect("the digests in force");
        serde_json::from_str::<Value>(&row.digests).unwrap()["console_roles"].clone()
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", self.config.schema);
        if let Err(e) = self.admin.execute_batch(&sql) {
            eprintln!("could not drop the test schema {}: {e}", self.config.schema);
        }
    }
}

/// The lock of [`Db::hold_console_lock`], until this is dropped.
pub(crate) struct ConsoleLock {
    /// Its one connection holds the lock.
    store: PostgresLeaseStore,
    key: i64,
}

impl ConsoleLock {
    /// How many writes wait for the lock. Each has a connection of a node.
    pub(crate) fn waiting(&self) -> i64 {
        self.store.lock_waiters(self.key).unwrap()
    }
}

impl Drop for ConsoleLock {
    fn drop(&mut self) {
        let unlock = format!(
            "DO $$ BEGIN IF NOT pg_advisory_unlock({}) THEN RAISE EXCEPTION 'not held'; END IF; \
             END $$",
            self.key
        );
        let done = self.store.execute_batch(&unlock);
        assert!(done.is_ok() || std::thread::panicking(), "{done:?}");
    }
}

pub(crate) struct Node {
    state: Option<Arc<AppState>>,
}

impl Node {
    pub(crate) fn state(&self) -> &Arc<AppState> {
        self.state.as_ref().unwrap()
    }

    async fn tick(&self) -> Role {
        let state = Arc::clone(self.state());
        tokio::task::spawn_blocking(move || state.leadership.tick_now())
            .await
            .unwrap()
            .unwrap()
    }

    async fn ready(&self) -> Option<u64> {
        self.state().leadership.ensure_ready().await;
        self.state().leadership.serving_epoch()
    }

    pub(crate) async fn eventually_serving(&self) -> Option<u64> {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if let Some(epoch) = self.ready().await {
                return Some(epoch);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        None
    }

    /// The takeovers of this node that were refused for the digest of the console's settings.
    fn refused(&self) -> u64 {
        let set = crate::cluster_status::drift_set("console_roles").unwrap();
        let counters = self.state().leadership.counters();
        counters.takeover_digest_mismatches[set].load(Ordering::SeqCst)
    }

    /// `f` on the leader, as a request of the term it serves.
    pub(crate) async fn as_leader<T>(&self, f: impl std::future::Future<Output = T>) -> T {
        let (term, epoch) = self.state().leadership.serving().expect("the node serves");
        crate::cluster::scoped(Some(crate::cluster::Scope::Term { term, epoch }), f).await
    }

    /// Store on this leader an account, a group with it, a session of it, and a sign-in in
    /// progress.
    async fn sign_in(&self) {
        let sessions = self.state().console_oidc().unwrap().sessions().clone();
        let limits = *sessions.limits();
        let now = self.state().now().unix_timestamp();
        self.as_leader(async {
            self.state()
                .blocking(move |s| {
                    let store = s.unscoped_leases();
                    let bounds = AccountBounds {
                        sessions: limits,
                        max_accounts: 10,
                        max_groups: 10,
                        max_members: 10,
                    };
                    let account = NewAccount {
                        external_id: ALICE.into(),
                        user_name: Some("alice".into()),
                        active: true,
                        refused: false,
                        seen_last_change: None,
                    };
                    let account = match store.console_create_account(ISSUER, &account, &bounds, now)
                    {
                        Ok(AccountCreate::Created { account, .. }) => account,
                        other => panic!("{other:?}"),
                    };
                    let group = NewGroup {
                        display_name: "admins".into(),
                        external_id: None,
                        members: vec![account.id],
                        refused: false,
                        unread_members: false,
                    };
                    let made = store
                        .console_create_group(ISSUER, &group, &bounds, now)
                        .unwrap();
                    assert!(matches!(made, GroupCreate::Created { .. }), "{made:?}");
                })
                .await;
            let login = |n: u8| ConsoleLogin {
                state_sha256: [n; 32],
                binding_sha256: [n; 32],
                client: format!("192.0.2.{n}"),
                created_at: now,
                expires_at: now + 600,
            };
            for n in [1, 2] {
                sessions.put_login(login(n), now).await.unwrap();
            }
            sessions
                .take_login([1; 32], [1; 32], now)
                .await
                .unwrap()
                .unwrap();
            let session = ConsoleSession {
                id_sha256: [7; 32],
                issuer: ISSUER.into(),
                subject: "alice-0001".into(),
                display: "alice".into(),
                claims: serde_json::Map::new(),
                role: "admin".into(),
                csrf_sha256: [8; 32],
                auth_time: Some(now),
                acr: None,
                created_at: now,
                last_seen: now,
                expires_at: now + 3_600,
                external_id: Some(ALICE.into()),
                client_id: Some("console".into()),
            };
            sessions.finish([1; 32], session, now, false).await.unwrap();
        })
        .await;
    }

    /// `POST /admin/operators/reload`.
    async fn reload_operators(&self) -> Value {
        self.as_leader(async {
            crate::routes::admin::reload_operators_with(
                Arc::clone(self.state()),
                crate::tenant::TenantCtx::of(self.state().tenants().default_tenant().clone()),
                crate::operators::AdminIdentity::legacy(),
                crate::routes::admin::TenantClash::Refuse,
            )
            .await
            .unwrap()
            .0
        })
        .await
    }

    fn check(&self, token: &str) -> TokenCheck {
        let state = self.state();
        state
            .console_scim()
            .unwrap()
            .tokens()
            .check(token, state.now())
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            let _ = std::thread::spawn(move || {
                state.leadership.shutdown();
                drop(state);
            })
            .join();
        }
    }
}

/// `a` leads with a session, a group and a sign-in in progress; `b` stands by, and then `a`
/// stops and its lease runs out.
async fn a_led_and_stopped(db: &Db) -> Node {
    let a = db.start("a").await;
    let b = db.start("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    a.sign_in().await;
    db.assert_kept(1, 1, false, 1);
    drop(a);
    db.run_out();
    b
}

/// A standby whose file has other settings for the account of a sign-in is refused for its
/// digest, and ends no session, however often it tries: the settings are told to the store
/// only after the digests were compared. When an operator accepts its files on purpose, its
/// takeover ends every session and sign-in in progress, marks the groups incomplete, and one
/// record of the takeover says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_with_other_settings_ends_no_session_until_accepted() {
    let Some(db) = Db::new("a_standby_with_other_settings_ends_no_session_until_accepted").await
    else {
        return;
    };
    db.write("a", Some((SETTINGS, &["one"])));
    let other = SETTINGS.replace("refuse", "allow");
    db.write("b", Some((&other, &["one"])));
    let b = a_led_and_stopped(&db).await;
    let deadline = Instant::now() + Duration::from_secs(60);
    while b.refused() < 3 {
        assert_eq!(b.ready().await, None, "served with other settings");
        db.assert_kept(1, 1, false, 1);
        assert!(Instant::now() < deadline, "{} tries", b.refused());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    db.assert_kept(1, 1, false, 1);

    let accept = b
        .state()
        .leadership
        .refused_override()
        .expect("a digest refusal leaves the value that accepts these files");
    b.state()
        .leadership
        .accept_cluster_digests(&accept.value())
        .unwrap();
    assert!(b.eventually_serving().await.is_some());
    db.assert_kept(0, 0, true, 2);
    db.assert(&format!(
        "(SELECT originating_subject FROM audit WHERE tool = '{}' ORDER BY seq DESC LIMIT 1) = \
         'urn:attenuo:admin:{}'",
        super::SESSIONS_RESET_TOOL,
        crate::takeover::TAKEOVER_OPERATOR
    ));
}

/// A takeover by a standby with the same settings ends no session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_with_the_same_settings_ends_no_session() {
    let Some(db) = Db::new("a_takeover_with_the_same_settings_ends_no_session").await else {
        return;
    };
    for node in ["a", "b"] {
        db.write(node, Some((SETTINGS, &["one"])));
    }
    let b = a_led_and_stopped(&db).await;
    assert!(b.eventually_serving().await.is_some());
    db.assert_kept(1, 1, false, 1);
    let sessions = b.state().console_oidc().unwrap().sessions().clone();
    let now = b.state().now().unix_timestamp();
    let kept = b
        .as_leader(async { sessions.peek([7; 32], now).await })
        .await
        .unwrap();
    assert_eq!(kept.unwrap().external_id.as_deref(), Some(ALICE));
}

/// A takeover that cannot apply the settings fails, so that the node does not serve the
/// sessions of other settings; the next try, with the fault gone, ends them and serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_that_cannot_apply_the_settings_does_not_serve() {
    let Some(db) = Db::new("a_takeover_that_cannot_apply_the_settings_does_not_serve").await else {
        return;
    };
    db.write("a", Some((SETTINGS, &["one"])));
    db.write(
        "b",
        Some((&SETTINGS.replace("oid", "employee_id"), &["one"])),
    );
    let b = a_led_and_stopped(&db).await;
    db.admin
        .execute_batch(
            "CREATE FUNCTION fault() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'a test fault'; END $$; \
             CREATE TRIGGER fault BEFORE DELETE ON console_sessions \
             FOR EACH ROW EXECUTE FUNCTION fault();",
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while b.refused() < 1 {
        assert_eq!(b.ready().await, None);
        assert!(Instant::now() < deadline);
    }
    let accept = b.state().leadership.refused_override().unwrap();
    b.state()
        .leadership
        .accept_cluster_digests(&accept.value())
        .unwrap();
    let failed = || {
        let counters = b.state().leadership.counters();
        counters.takeover_reloads[1].load(Ordering::SeqCst)
    };
    let before = failed();
    while failed() == before {
        assert_eq!(b.ready().await, None, "served though the settings failed");
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    db.assert_kept(1, 1, false, 1);
    db.admin
        .execute_batch("DROP TRIGGER fault ON console_sessions")
        .unwrap();
    assert!(b.eventually_serving().await.is_some());
    db.assert_kept(0, 0, true, 2);
}

/// The provider's tokens are a part of the digest of the console's settings: the leader's
/// reload takes one away, and a standby whose file still lists it does not take over and
/// accept it again. The refused takeover puts back the tokens the standby had in memory, not
/// those of its file. With the leader's tokens in its file it takes over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_with_a_token_that_was_taken_away_does_not_take_over() {
    let Some(db) = Db::new("a_standby_with_a_token_that_was_taken_away_does_not_take_over").await
    else {
        return;
    };
    for node in ["a", "b"] {
        db.write(node, Some((SETTINGS, &["one"])));
    }
    let a = db.start("a").await;
    let b = db.start("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let first = db.in_force().await;
    assert!(first.is_string(), "{first}");
    assert_eq!(drift_of(&db, &b).await, json!([]));

    db.write("a", Some((SETTINGS, &["two"])));
    let v = a.reload_operators().await;
    assert_eq!(v["console_scim_tokens"], "changed", "{v}");
    let second = db.in_force().await;
    assert_ne!(second, first);
    assert_eq!(drift_of(&db, &b).await, json!(["console_roles"]));

    // The standby's file changes too, but still lists the token that was taken away.
    db.write("b", Some((SETTINGS, &["one", "two"])));
    assert_eq!(drift_of(&db, &b).await, json!(["console_roles"]));
    let held = b.state().console_scim().unwrap().tokens();
    drop(a);
    db.run_out();
    let deadline = Instant::now() + Duration::from_secs(60);
    while b.refused() < 1 {
        assert_eq!(b.ready().await, None, "served with a token taken away");
        assert!(Instant::now() < deadline);
    }
    assert!(
        Arc::ptr_eq(&b.state().console_scim().unwrap().tokens(), &held),
        "the tokens were not put back"
    );
    assert_eq!(b.check("two"), TokenCheck::Unknown);

    db.write("b", Some((SETTINGS, &["two"])));
    assert!(b.eventually_serving().await.is_some());
    assert_eq!(b.check("one"), TokenCheck::Unknown);
    assert_eq!(b.check("two"), TokenCheck::Live);
    assert_eq!(db.in_force().await, second);
}

/// A refused takeover puts the certificate of every listener back: the main one, the console's and
/// that of the identity provider's listener. The TLS reload has put the new ones in force before
/// the digests are compared.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_takeover_puts_every_certificate_back() {
    let Some(db) = Db::new("a_refused_takeover_puts_every_certificate_back").await else {
        return;
    };
    let dir = db.dir.path();
    let ca = crate::read_limits_tests::new_ca();
    let renew = || {
        for name in ["main", "console", "scim"] {
            crate::read_limits_tests::write_certificate(dir, &ca, name);
        }
    };
    renew();
    let write = |node: &str, tokens: &[&str]| {
        db.write(node, Some((SETTINGS, tokens)));
        let text = std::fs::read_to_string(db.path(node)).unwrap();
        // The console speaks TLS here.
        let mut text = text.replace("http://localhost", "https://localhost");
        text.push_str("[server]\npublic_url = \"https://localhost\"\n");
        for (section, name) in [
            ("server.tls", "main"),
            ("admin_ui.tls", "console"),
            ("admin_ui.scim.tls", "scim"),
        ] {
            text.push_str(&format!(
                "[{section}]\ncert_pem_path = {:?}\nkey_pem_path = {:?}\n",
                dir.join(format!("{name}.crt")).display().to_string(),
                dir.join(format!("{name}.key")).display().to_string(),
            ));
        }
        std::fs::write(db.path(node), text).unwrap();
    };
    write("a", &["one"]);
    write("b", &["one"]);
    let a = db.start("a").await;
    let b = db.start("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let in_force = || {
        let s = b.state();
        [&s.main_tls, &s.console_tls, &s.scim_tls]
            .map(|tls| tls.as_ref().unwrap().current().leaf_sha256_hex())
    };
    let on_disk = || {
        let s = b.state();
        [&s.main_tls, &s.console_tls, &s.scim_tls].map(|tls| {
            let read = tls.as_ref().unwrap().read_new(s.now());
            read.unwrap().leaf_sha256_hex()
        })
    };
    let old = in_force();

    // New certificates, and a token that the leader does not accept.
    renew();
    write("b", &["one", "two"]);
    drop(a);
    db.run_out();
    let deadline = Instant::now() + Duration::from_secs(60);
    while b.refused() < 1 {
        assert_eq!(b.ready().await, None, "served with files that differ");
        assert!(Instant::now() < deadline);
    }
    assert_eq!(in_force(), old, "a certificate was not put back");

    // With the files of the leader it takes over, and all three are new.
    write("b", &["one"]);
    assert!(b.eventually_serving().await.is_some());
    let new = in_force();
    assert_eq!(new, on_disk());
    assert!(new.iter().zip(&old).all(|(new, old)| new != old));
}

/// The sets of `node`'s files that differ from those in force, as it reports them.
async fn drift_of(db: &Db, node: &Node) -> Value {
    crate::cluster_status::report_now(node.state())
        .await
        .unwrap();
    let id = node.state().leadership.node_id().unwrap().to_owned();
    let store = Arc::clone(&db.reader);
    let nodes = tokio::task::spawn_blocking(move || store.nodes().unwrap())
        .await
        .unwrap();
    let row = nodes.into_iter().find(|n| n.node_id == id).expect("a row");
    row.report["drift"].clone()
}

/// Off and on again across takeovers: a leader without the section, or without sign-in, tells
/// the store that no account is looked up, so the next one that has the old settings ends the
/// sessions of before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leader_without_the_section_in_between_ends_the_sessions() {
    let Some(db) = Db::new("a_leader_without_the_section_in_between_ends_the_sessions").await
    else {
        return;
    };
    db.write("a", Some((SETTINGS, &["one"])));
    db.write("b", None);
    let text = std::fs::read_to_string(db.path("b")).unwrap();
    let at = text.find("[admin_ui]").unwrap();
    std::fs::write(db.path("b"), &text[..at]).unwrap();
    let b = a_led_and_stopped(&db).await;
    assert!(b.state().console_oidc().is_none());
    let deadline = Instant::now() + Duration::from_secs(60);
    while b.refused() < 1 {
        assert_eq!(b.ready().await, None);
        assert!(Instant::now() < deadline, "no takeover was refused");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let accept = b.state().leadership.refused_override().unwrap();
    b.state()
        .leadership
        .accept_cluster_digests(&accept.value())
        .unwrap();
    assert!(b.eventually_serving().await.is_some());
    db.assert_kept(0, 0, true, 2);
}

/// The `[[operators]]` entry of an admin of a tenant.
fn operator(name: &str, token: &str) -> String {
    format!(
        "[[operators]]\nname = \"{name}\"\nrole = \"admin\"\ntoken_sha256 = \"{}\"\n",
        crate::operators::token_sha256_hex(token)
    )
}

/// The nodes `a`, which leads, and `b`, a standby, with the provider's token `one` and the tenant
/// `acme`, whose operator `ann` has the token `acme-ops-token`; and the tenant's file.
async fn two_nodes_with_a_tenant(db: &Db) -> (Node, Node, std::path::PathBuf) {
    let tenants = db.dir.path().join("tenants");
    std::fs::create_dir_all(tenants.join("acme")).unwrap();
    let tenants = std::fs::canonicalize(tenants).unwrap();
    let keys = db.dir.path().join("tenant-keys");
    std::fs::create_dir(&keys).unwrap();
    let file = tenants.join("acme").join(crate::tenancy::spec::TENANT_FILE);
    std::fs::write(&file, operator("ann", "acme-ops-token")).unwrap();
    let mut nodes = Vec::new();
    for node in ["a", "b"] {
        db.write(node, Some((SETTINGS, &["one"])));
        let mut cfg = Config::load(&db.path(node)).unwrap();
        cfg.tenancy = Some(crate::config::TenancySection {
            enabled: true,
            directory: Some(tenants.clone()),
            egress_allow: vec!["10.0.0.0/8".into()],
            keys_directory: Some(keys.clone()),
            ..crate::config::TenancySection::default()
        });
        let clock = attenuo_core::clock::system_clock();
        nodes.push(db.start_with(node, cfg, clock).await);
    }
    let (b, a) = (nodes.pop().unwrap(), nodes.pop().unwrap());
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    (a, b, file)
}

/// The tenants reload of a takeover refuses a tenant whose operator has the provider's token, on
/// the files of the node that takes over: the tenant keeps what it had, and the node serves. So the
/// token gives no role in the tenant, whichever node leads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_refuses_a_tenant_operator_with_the_providers_token() {
    let Some(db) = Db::new("a_takeover_refuses_a_tenant_operator_with_the_providers_token").await
    else {
        return;
    };
    let (a, b, file) = two_nodes_with_a_tenant(&db).await;

    // While `a` leads, the tenant's file gets an operator with the provider's token.
    let text = operator("ann", "acme-ops-token") + &operator("thief", "one");
    std::fs::write(file, text).unwrap();
    drop(a);
    db.run_out();
    assert!(b.eventually_serving().await.is_some());
    let others = b.state().tenants().others();
    let acme = &others.entries["acme"];
    let kept: Vec<_> = acme
        .spec
        .as_ref()
        .unwrap()
        .operators
        .named_digests()
        .collect();
    assert_eq!(kept.len(), 1, "what the tenant had");
    assert_eq!(kept[0].0, "ann");
    let why = acme.last_error.as_deref().unwrap();
    assert!(
        why.contains("[[operators]] `thief` has the token of the identity provider"),
        "{why}"
    );
    assert!(
        !why.contains(&crate::operators::token_sha256_hex("one")),
        "{why}"
    );
    assert_eq!(b.check("one"), TokenCheck::Live);
}

/// A takeover, accepted by an operator, that brings the provider the token of an operator the tenant
/// already had: its tenants reload refuses the tenant, which keeps that operator. The token is
/// nobody's in the tenant all the same, and the provider's listener takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_takeover_the_providers_token_is_no_tenant_operators_token() {
    const TOKEN: &str = "acme-ops-token";
    let Some(db) =
        Db::new("after_a_takeover_the_providers_token_is_no_tenant_operators_token").await
    else {
        return;
    };
    let (a, b, _) = two_nodes_with_a_tenant(&db).await;
    let get = |router: axum::Router, path: &'static str, token: &'static str| async move {
        let req = axum::http::Request::get(path)
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let r = tower::ServiceExt::oneshot(router, req).await.unwrap();
        let status = r.status().as_u16();
        let body = axum::body::to_bytes(r.into_body(), 100_000).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    };
    let whoami = |node: &Node, token| {
        let router = crate::admin_router(Arc::clone(node.state()));
        get(router, "/t/acme/admin/whoami", token)
    };
    let (status, body) = whoami(&a, TOKEN).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"ann\""), "{body}");

    db.write("b", Some((SETTINGS, &["one", TOKEN])));
    drop(a);
    db.run_out();
    let deadline = Instant::now() + Duration::from_secs(60);
    while b.refused() < 1 {
        assert_eq!(b.ready().await, None);
        assert!(Instant::now() < deadline, "no takeover was refused");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let accept = b.state().leadership.refused_override().unwrap();
    b.state()
        .leadership
        .accept_cluster_digests(&accept.value())
        .unwrap();
    assert!(b.eventually_serving().await.is_some());

    // What the tenant had is in force, with the operator, and so is the provider's token.
    let others = b.state().tenants().others();
    let acme = &others.entries["acme"];
    let why = acme.last_error.as_deref().unwrap();
    assert!(
        why.contains("[[operators]] `ann` has the token of the identity provider"),
        "{why}"
    );
    let kept = &acme.spec.as_ref().unwrap().operators;
    let digest = crate::operators::token_sha256(TOKEN);
    assert!(kept.named_digests().any(|(n, d)| n == "ann" && d == digest));
    assert_eq!(b.check(TOKEN), TokenCheck::Live);

    let refused = whoami(&b, TOKEN).await;
    assert_eq!(refused.0, 404, "{}", refused.1);
    assert_eq!(refused, whoami(&b, "nobodys-token").await);
    let scim = crate::scim::router(Arc::clone(b.state()));
    let (status, body) = get(scim, "/scim/v2/Users", TOKEN).await;
    assert_eq!(status, 200, "{body}");
}

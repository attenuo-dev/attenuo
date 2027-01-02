//! Tenancy across a cluster on Postgres. The tenants' digests (plan PR 6): a standby
//! publishes one digest per tenant in `cluster_nodes`, and a takeover whose tenant files
//! differ from the ones the last leader enforced is refused, with the same override as any
//! other set. The tenants' keys at a takeover (plan PR 7), and a start with tenants and the
//! full rollback check (plan PR 13).
//!
//! The database comes from `ATTENUO_TEST_POSTGRES_URL`, as for `tests/cluster_postgres.rs`;
//! without it the test says why and passes, unless `ATTENUO_REQUIRE_POSTGRES=1`. Each schema is
//! enabled for tenancy by the command's library function. The tests of a real start run
//! `AppState::from_config` on a config with `[store] backend = "postgres"`, so the checks of the
//! runtime login, of the prune login, of a pooler and of the clock run in each.
//! Each schema is therefore made as `roles.sql` makes it, with two logins of its own, and the
//! tests run only on a cluster made for them (`ATTENUO_TEST_POSTGRES_THROWAWAY=1`).
#![cfg(feature = "postgres")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::{
    Fence, LeaderConfig, NoticeOutbox as _, PasswordSource, PostgresConfig, PostgresLeaseStore,
};
use serde_json::{json, Value};

use crate::cluster::Role;
use crate::config::{Config, TenancySection};
use crate::read_limits_tests::{ends, hold};
use crate::tenancy::meeting_for_tests::Meeting;
use crate::AppState;

mod last_checkpoint_tests;
mod sink_owed_tests;

const URL_ENV: &str = "ATTENUO_TEST_POSTGRES_URL";
const REQUIRE_ENV: &str = "ATTENUO_REQUIRE_POSTGRES";
const THROWAWAY_ENV: &str = "ATTENUO_TEST_POSTGRES_THROWAWAY";

/// `sql`, which changes the cluster's roles, under a lock of the database: every test run
/// shares the roles, and two changes at once can meet in the role catalog ("tuple
/// concurrently updated"). The statements of one batch are one transaction, which holds it.
fn on_roles(sql: &str) -> String {
    format!("SELECT pg_advisory_xact_lock(424210); {sql}")
}

/// A login role made for one test, with its password in a private file.
struct Login {
    role: String,
    url: String,
    password_file: std::path::PathBuf,
}

impl Login {
    /// A login in `group` alone, as `roles.sql` says to make the server's.
    fn create(superuser: &PostgresConfig, group: &str, dir: &std::path::Path) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let role = format!("tenancytest_{}", uuid::Uuid::new_v4().simple());
        let password = uuid::Uuid::new_v4().simple().to_string();
        attenuo_audit::postgres::run_sql_for_tests(
            superuser,
            &on_roles(&format!(
                "CREATE ROLE {role} LOGIN PASSWORD '{password}' IN ROLE {group}"
            )),
        )
        .expect("a login role");
        let password_file = dir.join(&role);
        std::fs::write(&password_file, password).unwrap();
        std::fs::set_permissions(&password_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let rest = superuser
            .url
            .strip_prefix("postgres://")
            .expect("a postgres:// URL");
        let host = rest.split_once('@').map_or(rest, |(_, h)| h);
        Self {
            url: format!("postgres://{role}@{host}"),
            role,
            password_file,
        }
    }
}

pub(crate) struct Db {
    /// The schema as the test cluster's superuser, for what its owner does.
    pub(crate) config: PostgresConfig,
    /// The server's logins of a start from the config.
    runtime: Login,
    prune: Login,
    pub(crate) admin: PostgresLeaseStore,
    reader: Arc<attenuo_audit::ClusterStore>,
    pub(crate) dir: tempfile::TempDir,
    /// Whether the schema was enabled for tenancy, which a start with tenancy on needs.
    enabled: std::sync::atomic::AtomicBool,
    /// `[tenancy] reuse_names` of the next [`Db::start`].
    reuse: std::sync::Mutex<Vec<crate::config::ReuseName>>,
    /// `[tenancy.imports]` of the next [`Db::start`], beside the markers the store holds, which
    /// it pins as it finds them unless [`pins_as_stored`](Self::pins_as_stored) is off.
    imports: std::sync::Mutex<std::collections::BTreeMap<String, crate::config::PinnedImport>>,
    /// See [`imports`](Self::imports).
    pins_as_stored: std::sync::atomic::AtomicBool,
}

impl Db {
    pub(crate) async fn new(test: &str) -> Option<Self> {
        let Ok(url) = std::env::var(URL_ENV) else {
            let required = std::env::var(REQUIRE_ENV).is_ok_and(|v| v == "1");
            assert!(!required, "{REQUIRE_ENV}=1 but {URL_ENV} is not set");
            eprintln!("{test}: skipped, {URL_ENV} is not set");
            return None;
        };
        if std::env::var(THROWAWAY_ENV).as_deref() != Ok("1") {
            let required = std::env::var(REQUIRE_ENV).is_ok_and(|v| v == "1");
            assert!(!required, "{REQUIRE_ENV}=1 but {THROWAWAY_ENV} is not 1");
            eprintln!(
                "{test}: skipped, it makes login roles; set {THROWAWAY_ENV}=1 on a cluster made \
                 for the tests"
            );
            return None;
        }
        let mut config = PostgresConfig::new(url);
        if std::env::var_os("PGPASSWORD").is_some() {
            config.password = PasswordSource::Env("PGPASSWORD".into());
        }
        config.schema = format!("pgtenancy_{}", uuid::Uuid::new_v4().simple());
        config.replication = Some(attenuo_audit::ReplicationMode::Storage);
        config.rollback_reference = attenuo_audit::RollbackReference::NoneAttested;
        let dir = tempfile::tempdir().unwrap();
        let (admin, reader, runtime, prune) = tokio::task::spawn_blocking({
            let config = config.clone();
            let secrets = dir.path().to_owned();
            move || {
                // The roles before the migration, which grants them the tables.
                let (runtime, prune) = {
                    attenuo_audit::postgres::run_sql_for_tests(
                        &config,
                        &on_roles(&attenuo_audit::postgres::roles_sql(&config.schema).unwrap()),
                    )
                    .expect("the role script");
                    (
                        Login::create(&config, "attenuo_runtime", &secrets),
                        Login::create(&config, "attenuo_prune", &secrets),
                    )
                };
                PostgresLeaseStore::migrate(&config).expect("migrate a fresh schema");
                (
                    PostgresLeaseStore::open(&config, &Fence::new()).expect("open it"),
                    attenuo_audit::ClusterStore::open(&config, &Fence::new(), "test-reader")
                        .expect("open the cluster tables"),
                    runtime,
                    prune,
                )
            }
        })
        .await
        .unwrap();
        let key = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        });
        std::fs::write(dir.path().join("k1.pem"), key.private_key_pem()).unwrap();
        let admin_token = format!("tenancy-cluster-admin-{}", "0123456789".repeat(3));
        let text = format!(
            "[issuer]\nissuer = \"https://attenuo.example\"\naudience = \"attenuo-test\"\n\
             private_key_pem_path = {key:?}\n\n\
             [token]\ndpop = \"off\"\n\n\
             [admin]\nserve_on_main_listener = true\ntoken = \"{admin}\"\n",
            key = dir.path().join("k1.pem").display().to_string(),
            admin = admin_token,
        );
        std::fs::write(dir.path().join("attenuo.toml"), text).unwrap();
        std::fs::create_dir(dir.path().join("tenants")).unwrap();
        Some(Self {
            config,
            runtime,
            prune,
            admin,
            reader: Arc::new(reader),
            dir,
            enabled: std::sync::atomic::AtomicBool::new(false),
            reuse: std::sync::Mutex::new(Vec::new()),
            imports: std::sync::Mutex::default(),
            pins_as_stored: std::sync::atomic::AtomicBool::new(true),
        })
    }

    /// The bearer of `[admin] token`, the platform's admin with tenancy on.
    fn admin_token(&self) -> String {
        Config::load(&self.dir.path().join("attenuo.toml"))
            .unwrap()
            .admin
            .token
            .unwrap()
    }

    fn tenants(&self) -> std::path::PathBuf {
        std::fs::canonicalize(self.dir.path().join("tenants")).unwrap()
    }

    fn write_tenant(&self, name: &str, toml: &str) {
        let root = self.tenants().join(name);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(super::spec::TENANT_FILE), toml).unwrap();
    }

    /// The tenants' keys directory beside the tenants directory (made on first use).
    fn keys(&self) -> std::path::PathBuf {
        let keys = self.dir.path().join("keys");
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::canonicalize(keys).unwrap()
    }

    /// A node named `name` from the shared files, with tenancy on over the tenants directory
    /// and the tenants' keys in files under [`keys`](Self::keys) (the config file itself has
    /// no `[tenancy]`).
    pub(crate) async fn node_with_key_files(&self, name: &str) -> Node {
        self.node_in(
            name,
            TenancySection {
                keys_directory: Some(self.keys()),
                ..TenancySection::default()
            },
        )
        .await
    }

    async fn node_in(&self, name: &str, keys: TenancySection) -> Node {
        self.node_of(name, keys, None).await
    }

    /// Make the shared config file name the `[issuer]` key in `vault`, as the file of a node of
    /// [`node_with_vault`](Self::node_with_vault) would: what a takeover reads again.
    fn issuer_in_vault(&self, vault: &crate::vault_for_tests::TestVault) {
        let path = self.dir.path().join("attenuo.toml");
        let mut file: toml::Table = std::fs::read_to_string(&path).unwrap().parse().unwrap();
        let issuer = file["issuer"].as_table_mut().unwrap();
        issuer.remove("private_key_pem_path");
        let section = toml::Value::try_from(vault.issuer()).unwrap();
        issuer.insert("vault".into(), section);
        std::fs::write(&path, toml::to_string(&file).unwrap()).unwrap();
    }

    /// Set `[section] key = value` in the shared config file.
    fn set_in_config(&self, section: &str, key: &str, value: i64) {
        let path = self.dir.path().join("attenuo.toml");
        let mut file: toml::Table = std::fs::read_to_string(&path).unwrap().parse().unwrap();
        let empty = || toml::Value::Table(toml::Table::new());
        let section = file.entry(section).or_insert_with(empty);
        let section = section.as_table_mut().unwrap();
        section.insert(key.into(), toml::Value::Integer(value));
        std::fs::write(&path, toml::to_string(&file).unwrap()).unwrap();
    }

    /// A node with every key in `vault`, those of `tenants` pinned.
    async fn node_with_vault(
        &self,
        name: &str,
        vault: &crate::vault_for_tests::TestVault,
        tenants: &[&str],
    ) -> Node {
        let keys = TenancySection {
            vault: Some(vault.tenancy(tenants)),
            ..TenancySection::default()
        };
        self.node_of(name, keys, Some(vault.issuer())).await
    }

    async fn node_of(
        &self,
        name: &str,
        keys: TenancySection,
        vault: Option<crate::config::VaultSignerSection>,
    ) -> Node {
        let cfg = Config::load(&self.dir.path().join("attenuo.toml")).unwrap();
        let mut with = cfg.clone();
        if vault.is_some() {
            with.issuer.private_key_pem_path = None;
            with.issuer.vault = vault;
        }
        with.server.public_url = Some("https://attenuo.example".into());
        with.admin.serve_on_main_listener = true;
        with.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(keys.directory.clone().unwrap_or_else(|| self.tenants())),
            egress_allow: [vec!["10.0.0.0/8".into()], keys.egress_allow.clone()].concat(),
            max_live_leases: Some(1000),
            ..keys
        });
        let mut leader = LeaderConfig::new(name);
        // Far longer than a busy machine stops a test for: see `join_settings::cluster_tests`.
        leader.ttl = Duration::from_secs(30);
        leader.renew_every = Duration::from_millis(200);
        leader.margin = Duration::from_secs(1);
        let pg = self.config.clone();
        let state = tokio::task::spawn_blocking(move || {
            AppState::on_enabled_store_for_tests(
                &with,
                attenuo_core::clock::system_clock(),
                crate::state::Storage::Postgres {
                    config: Box::new(pg),
                    leader,
                    checks: None,
                },
                None,
            )
            .map(Arc::new)
        })
        .await
        .unwrap()
        .expect("a node on Postgres with tenancy");
        crate::takeover::install(&state);
        Node { state: Some(state) }
    }

    /// The schema through the server's own login, whom row-level security holds.
    pub(crate) fn runtime_config(&self) -> PostgresConfig {
        let mut config = self.config.clone();
        config.url = self.runtime.url.clone();
        config.password = PasswordSource::File(self.runtime.password_file.clone());
        config
    }

    pub(crate) fn run_out(&self) {
        self.admin
            .execute_batch("UPDATE cluster_lease SET lease_until = '-infinity'")
            .unwrap();
    }

    async fn report_of(&self, node: &Node) -> Value {
        forget_the_last_pass(node);
        crate::cluster_status::report_now(node.state())
            .await
            .unwrap();
        let id = node.state().leadership.node_id().unwrap().to_owned();
        let store = Arc::clone(&self.reader);
        let nodes = tokio::task::spawn_blocking(move || store.nodes().unwrap())
            .await
            .unwrap();
        nodes
            .into_iter()
            .find(|n| n.node_id == id)
            .map(|n| n.report)
            .unwrap_or_else(|| panic!("no row of {id}"))
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", self.config.schema);
        if let Err(e) = self.admin.execute_batch(&sql) {
            eprintln!("could not drop the test schema {}: {e}", self.config.schema);
        }
        for role in [&self.runtime.role, &self.prune.role] {
            if let Err(e) = self
                .admin
                .execute_batch(&on_roles(&format!("DROP ROLE {role}")))
            {
                eprintln!("could not drop the test role {role}: {e}");
            }
        }
    }
}

pub(crate) struct Node {
    pub(crate) state: Option<Arc<AppState>>,
}

impl Node {
    pub(crate) fn state(&self) -> &Arc<AppState> {
        self.state.as_ref().unwrap()
    }

    pub(crate) async fn tick(&self) -> Role {
        self.try_tick().await.unwrap()
    }

    async fn try_tick(&self) -> Result<Role, String> {
        let state = Arc::clone(self.state());
        tokio::task::spawn_blocking(move || state.leadership.tick_now())
            .await
            .unwrap()
            .map_err(|e| e.to_string())
    }

    pub(crate) async fn ready(&self) -> Option<u64> {
        self.state().leadership.ensure_ready().await;
        self.state().leadership.serving_epoch()
    }

    /// The lease's connection is opened again at the next tick, which runs the full rollback
    /// check.
    async fn reopen_lease(&self) {
        let state = Arc::clone(self.state());
        tokio::task::spawn_blocking(move || {
            state
                .leadership
                .with_lease_for_tests(|l| l.reconnect_from_timeline_for_tests(None))
        })
        .await
        .unwrap()
        .expect("the lease runs");
    }

    /// The takeover just tried failed, and only for a reason that names `why`.
    #[track_caller]
    pub(crate) fn refused_to_lead_for(&self, why: &str) {
        let failed = self.state().leadership.takeover_failures();
        assert!(
            !failed.is_empty() && failed.iter().all(|e| e.contains(why)),
            "{why}: {failed:?}"
        );
    }

    async fn eventually_serving(&self) -> Option<u64> {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Some(epoch) = self.ready().await {
                return Some(epoch);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        None
    }
}

/// The node steps down as it stops, so the lease is free at once, whatever its length: a
/// standby whose timer runs may lead before the test's next statement. A test that does
/// something between the two which needs the epoch to stay pauses the standby's ticks first.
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

/// The leader records each tenant's digest in force; a standby whose tenant file differs
/// shows the drift in its `cluster_nodes` row (by tenant), and its takeover is refused
/// (`cluster_digest_mismatch`), with the tenants it reloaded put back. An operator's
/// acceptance of exactly these files lets the next try through, as for any set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_with_other_tenant_files_is_refused() {
    let Some(db) = Db::new("a_takeover_with_other_tenant_files_is_refused").await else {
        return;
    };
    db.write_tenant("acme", "display_name = \"Acme\"\n");
    db.write_tenant("beta", "");
    let a = db.node_with_key_files("a").await;
    let b = db.node_with_key_files("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let store = Arc::clone(&db.reader);
    let row = tokio::task::spawn_blocking(move || store.newest_in_force().unwrap())
        .await
        .unwrap()
        .expect("the digests in force");
    let in_force = digests_of(row);
    let acme = a.state().tenants().others().entries["acme"]
        .spec
        .as_ref()
        .unwrap()
        .shown(a.state().tenant_file_key().unwrap())
        .digest();
    assert_eq!(in_force["tenant:acme"], json!(acme), "{in_force}");
    assert!(in_force.get("tenant:beta").is_some(), "{in_force}");

    // The standby, same files: its row has the one digest of the tenants that the record signs,
    // `GET /admin/cluster` each tenant's, and there is no drift.
    let report = db.report_of(&b).await;
    let signed: Value = serde_json::from_str(&newest_in_force(&db).await.digests).unwrap();
    assert!(signed["tenants"].is_string(), "{signed}");
    assert_eq!(report["files"]["digests"], signed, "{report}");
    for of in ["files", "in_memory"] {
        assert_eq!(
            report[of]["digests"]["tenants"], signed["tenants"],
            "{of}: {report}"
        );
        assert_eq!(report[of]["tenant_entries"], json!(4), "{of}: {report}");
        assert_eq!(digest_on(&b, of, "tenant:acme").await, json!(acme), "{of}");
    }
    assert_eq!(report["drift"], json!([]), "{report}");

    // acme's file changes on the standby's disk only (the leader never reloaded it).
    db.write_tenant("acme", "display_name = \"Acme Corp\"\n");
    let report = db.report_of(&b).await;
    assert_eq!(report["drift"], json!(["tenant:acme"]), "{report}");
    assert_ne!(
        report["files"]["digests"]["tenants"], signed["tenants"],
        "{report}"
    );
    assert_eq!(
        report["in_memory"]["digests"]["tenants"], signed["tenants"],
        "{report}"
    );
    assert_ne!(digest_on(&b, "files", "tenant:acme").await, json!(acme));

    let before = b.state().tenants().others();
    // The leader stops (its lease thread steps down), and its lease runs out.
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(
        b.ready().await,
        None,
        "a node with other tenant files served"
    );
    let refused = b
        .state()
        .leadership
        .refused_override()
        .expect("a digest refusal leaves the value that accepts these files");
    // What the takeover's tenants reload put in force was put back.
    assert!(
        Arc::ptr_eq(&b.state().tenants().others(), &before),
        "the tenants the takeover reloaded were not put back"
    );

    // The operator accepts exactly these files: the next try serves, with the new digest.
    b.state()
        .leadership
        .accept_cluster_digests(&refused.value())
        .unwrap();
    assert!(b.eventually_serving().await.is_some());
    let others = b.state().tenants().others();
    let shown = others.entries["acme"]
        .spec
        .as_ref()
        .unwrap()
        .shown(b.state().tenant_file_key().unwrap());
    assert_ne!(shown.digest(), acme);
    assert_eq!(
        others.entries["acme"]
            .spec
            .as_ref()
            .unwrap()
            .file
            .display_name
            .as_deref(),
        Some("Acme Corp")
    );
}

/// The secret file of [`Db::write_tenant_with_secret`], in the tenant's directory.
const SECRET_FILE: &str = "secrets/approvals";

impl Db {
    /// `acme` with one file that holds a secret, `secret`.
    fn write_tenant_with_secret(&self, secret: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        self.write_tenant(
            "acme",
            &format!(
                "[approvals.notify]\nurl = \"https://127.0.0.1:9/approvals\"\n\
                 secret_path = \"{SECRET_FILE}\"\n"
            ),
        );
        let path = self.tenants().join("acme").join(SECRET_FILE);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, secret).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// A node whose tenants may name this host, where nothing answers.
    async fn node_with_loopback(&self, name: &str) -> Node {
        let section = TenancySection {
            keys_directory: Some(self.keys()),
            egress_allow: vec!["127.0.0.1/32".into()],
            ..TenancySection::default()
        };
        self.node_in(name, section).await
    }

    /// Every row of every table of the schema, as text, by table.
    fn rows(&self) -> Vec<(String, String)> {
        let read = |sql: &str| self.admin.with_raw_tx(|tx| tx.value_text(sql)).unwrap();
        let schema = &self.config.schema;
        let tables = read(&format!(
            "SELECT string_agg(tablename, ',' ORDER BY tablename) FROM pg_tables \
             WHERE schemaname = '{schema}'"
        ));
        let rows = |table: &str| {
            read(&format!(
                "SELECT coalesce(string_agg(t::text, chr(10)), '') FROM {schema}.{table} t"
            ))
        };
        tables.split(',').map(|t| (t.to_owned(), rows(t))).collect()
    }
}

/// The digest of `acme` in `node`'s memory, as the answers of the admin API show it.
fn acme_shown_by(node: &Node) -> super::digests::Shown {
    let others = node.state().tenants().others();
    let spec = others.entries["acme"].spec.as_ref().unwrap();
    spec.shown(node.state().tenant_file_key().unwrap())
}

/// Two nodes on one store show the same values of a tenant's secret file, so the same files make
/// no drift, and no table of the store holds the SHA-256 of that file, nor the tenant's digest
/// over it. A standby whose secret file differs shows the drift by the tenant's name and is
/// refused the takeover, with the same acceptance as for any file. Another store shows the same
/// file otherwise.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_with_another_secret_file_is_refused_and_the_store_holds_no_sha256_of_one() {
    use base64::Engine as _;
    use sha2::{Digest as _, Sha256};
    let test =
        "a_takeover_with_another_secret_file_is_refused_and_the_store_holds_no_sha256_of_one";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let secrets = ["approvals-secret-".repeat(3), "another-secret-".repeat(3)];
    db.write_tenant_with_secret(&secrets[0]);
    let a = db.node_with_loopback("a").await;
    let b = db.node_with_loopback("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let acme = acme_shown_by(&a);
    assert_eq!(acme.files_json()[1]["name"], SECRET_FILE);
    assert_eq!(acme, acme_shown_by(&b));
    assert_eq!(in_force_on(&db).await["tenant:acme"], json!(acme.digest()));
    let report = db.report_of(&b).await;
    assert_eq!(report["drift"], json!([]), "{report}");

    let toml = std::fs::read(db.tenants().join("acme").join(super::spec::TENANT_FILE)).unwrap();
    let toml = hex::encode(Sha256::digest(toml));
    let mut plain: Vec<[u8; 32]> = Vec::new();
    for secret in &secrets {
        let sha = Sha256::digest(secret);
        plain.push(sha.into());
        for (label, kind) in [("attenuo-tenant-v1", ""), ("attenuo-tenant-v2", "sha256 ")] {
            let text = format!(
                "{label}\n11:tenant.toml {kind}{toml}\n{}:{SECRET_FILE} {kind}{}\n",
                SECRET_FILE.len(),
                hex::encode(sha)
            );
            plain.push(Sha256::digest(text).into());
        }
    }
    let assert_none_stored = |acme: &str| {
        let rows = db.rows();
        for table in ["cluster_in_force_entries", "cluster_nodes"] {
            assert!(
                rows.iter().any(|(t, r)| t == table && !r.is_empty()),
                "{table}"
            );
        }
        assert!(rows.iter().any(|(_, r)| r.contains(acme)), "{acme}");
        for (table, rows) in rows {
            for sha in &plain {
                use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
                let forms = [
                    hex::encode(sha),
                    STANDARD_NO_PAD.encode(sha),
                    URL_SAFE_NO_PAD.encode(sha),
                ];
                assert!(!forms.iter().any(|f| rows.contains(f)), "{table}");
            }
        }
    };
    assert_none_stored(&acme.digest());

    // A tenants reload records what the leader then has in memory.
    db.write_tenant_with_secret(&"a-third-secret-".repeat(3));
    let body = reload_tenants_on(&a).await.unwrap();
    assert_eq!(body["changes"]["changed"], json!(["acme"]), "{body}");
    let reloaded = acme_shown_by(&a);
    assert_ne!(reloaded, acme);
    assert_eq!(
        in_force_on(&db).await["tenant:acme"],
        json!(reloaded.digest())
    );
    let report = db.report_of(&b).await;
    assert_eq!(report["drift"], json!([]), "{report}");

    // Only the secret file changes, and on the standby's disk only.
    db.write_tenant_with_secret(&secrets[1]);
    let report = db.report_of(&b).await;
    assert_eq!(report["drift"], json!(["tenant:acme"]), "{report}");
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "a node with another secret served");
    let refused = b.state().leadership.refused_override().unwrap();
    b.state()
        .leadership
        .accept_cluster_digests(&refused.value())
        .unwrap();
    assert!(b.eventually_serving().await.is_some());
    let changed = acme_shown_by(&b);
    assert_ne!(changed, acme);
    assert_eq!(
        in_force_on(&db).await["tenant:acme"],
        json!(changed.digest())
    );
    db.report_of(&b).await;
    assert_none_stored(&changed.digest());

    // The same files on another store.
    let other = Db::new(test).await.unwrap();
    other.write_tenant_with_secret(&secrets[1]);
    let c = other.node_with_loopback("c").await;
    let shown = acme_shown_by(&c);
    assert_eq!(shown.files_json()[0], changed.files_json()[0]);
    assert_ne!(shown.files_json()[1], changed.files_json()[1]);
    assert_ne!(shown.digest(), changed.digest());
}

/// Two nodes, each with its tenants' files in a mounted volume of its own whose directory has
/// another name, show no drift, and one takes over from the other with nothing accepted. A
/// secret that differs is a drift.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nodes_with_the_same_files_in_volumes_of_their_own_take_over() {
    use std::os::unix::fs::symlink;
    let test = "nodes_with_the_same_files_in_volumes_of_their_own_take_over";
    let Some(db) = Db::new(test).await else {
        return;
    };
    db.write_tenant_with_secret(&"approvals-secret-".repeat(3));
    let mut nodes = Vec::new();
    for (pod, stamp) in [("a", "..2026_12_24.1"), ("b", "..2026_12_25.2")] {
        let directory = db.dir.path().join(pod);
        let secrets = directory.join("acme/secrets");
        std::fs::create_dir_all(secrets.join(stamp)).unwrap();
        let toml = std::path::Path::new("acme").join(super::spec::TENANT_FILE);
        std::fs::copy(db.tenants().join(&toml), directory.join(&toml)).unwrap();
        let secret = db.tenants().join("acme").join(SECRET_FILE);
        std::fs::copy(secret, secrets.join(stamp).join("approvals")).unwrap();
        symlink(stamp, secrets.join("..data")).unwrap();
        symlink("..data/approvals", secrets.join("approvals")).unwrap();
        let section = TenancySection {
            directory: Some(std::fs::canonicalize(&directory).unwrap()),
            keys_directory: Some(db.keys()),
            egress_allow: vec!["127.0.0.1/32".into()],
            ..TenancySection::default()
        };
        nodes.push((db.node_in(pod, section).await, secrets));
    }
    let [(a, _), (b, secrets)] = <[_; 2]>::try_from(nodes).ok().unwrap();
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    assert_eq!(acme_shown_by(&a), acme_shown_by(&b));
    assert_eq!(db.report_of(&b).await["drift"], json!([]));
    let own = secrets.join("approvals");
    let same = std::fs::read(&own).unwrap();
    std::fs::write(&own, "another-secret-".repeat(3)).unwrap();
    assert_eq!(db.report_of(&b).await["drift"], json!(["tenant:acme"]));
    std::fs::write(&own, same).unwrap();
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, Some(2), "nothing has to be accepted");
}

/// The platform guard is a digest of its own (`guard`, plan PR 9): the leader records the
/// SHA-256 of the guard file it enforces; a standby whose guard file differs shows the drift
/// and its takeover is refused (`cluster_digest_mismatch`), with the guard put back. With the
/// same file again the standby takes over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_with_another_guard_file_is_refused() {
    use sha2::Digest as _;
    let Some(db) = Db::new("a_takeover_with_another_guard_file_is_refused").await else {
        return;
    };
    db.write_tenant("acme", "display_name = \"Acme\"\n");
    let guard_path = db.dir.path().join("guard.cedar");
    let a_text = "@id(\"no-push\")\nforbid (principal, action, resource) when { resource.name == \"push\" };\n";
    let b_text = "@id(\"no-read\")\nforbid (principal, action, resource) when { resource.name == \"read_file\" };\n";
    std::fs::write(&guard_path, a_text).unwrap();
    let with_guard = || TenancySection {
        keys_directory: Some(db.keys()),
        guard_policies: Some(guard_path.clone()),
        ..TenancySection::default()
    };
    let a = db.node_in("a", with_guard()).await;
    let b = db.node_in("b", with_guard()).await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let store = Arc::clone(&db.reader);
    let row = tokio::task::spawn_blocking(move || store.newest_in_force().unwrap())
        .await
        .unwrap()
        .expect("the digests in force");
    let in_force = digests_of(row);
    let a_sha = hex::encode(sha2::Sha256::digest(a_text.as_bytes()));
    assert_eq!(in_force["guard"], json!(a_sha), "{in_force}");

    // The same file on the standby: no drift.
    let report = db.report_of(&b).await;
    assert_eq!(
        report["files"]["digests"]["guard"],
        json!(a_sha),
        "{report}"
    );
    assert_eq!(report["drift"], json!([]), "{report}");

    // The guard file changes on the standby's disk only (the leader never reloaded it).
    std::fs::write(&guard_path, b_text).unwrap();
    let report = db.report_of(&b).await;
    assert_eq!(report["drift"], json!(["guard"]), "{report}");

    let before = b.state().tenants().guard_in_force();
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(
        b.ready().await,
        None,
        "a node with another guard file served"
    );
    assert!(
        b.state().leadership.refused_override().is_some(),
        "a digest refusal leaves the value that accepts these files"
    );
    assert!(
        Arc::ptr_eq(&b.state().tenants().guard_in_force(), &before),
        "the guard the takeover reloaded was not put back"
    );

    // The leader's file again: the standby takes over, with it.
    std::fs::write(&guard_path, a_text).unwrap();
    assert!(b.eventually_serving().await.is_some());
    assert_eq!(
        b.state().tenants().guard_in_force().sha256.as_deref(),
        Some(a_sha.as_str())
    );
}

pub(crate) fn refuse(db: &Db, table: &str, when: &str) {
    refuse_as(db, "test_refuse", table, when);
}

pub(crate) fn unrefuse(db: &Db, table: &str) {
    unrefuse_as(db, "test_refuse", table);
}

/// [`refuse`], under the trigger name `name`, so two refusals can stand at once.
fn refuse_as(db: &Db, name: &str, table: &str, when: &str) {
    db.admin
        .execute_batch(&format!(
            "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN RAISE EXCEPTION 'test: refused'; END $$; \
             CREATE TRIGGER {name} BEFORE INSERT ON {table} FOR EACH ROW \
             WHEN ({when}) EXECUTE FUNCTION {name}();"
        ))
        .unwrap();
}

fn unrefuse_as(db: &Db, name: &str, table: &str) {
    db.admin
        .execute_batch(&format!(
            "DROP TRIGGER {name} ON {table}; DROP FUNCTION {name}();"
        ))
        .unwrap();
}

/// A tenant's keys reload on the leader, as a request of the term it serves.
async fn reload_in_term(
    node: &Node,
    tenant: &'static str,
    opts: crate::tenancy::key_reload::TenantKeysReloadBody,
) -> Result<Value, crate::error::ApiError> {
    let state = Arc::clone(node.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move {
            crate::tenancy::key_reload::reload_tenant_keys(
                &state,
                tenant,
                crate::operators::AdminIdentity::legacy(),
                opts,
            )
            .await
        },
    )
    .await
}

fn signing_kid(node: &Node, tenant: &str) -> String {
    node.state()
        .tenants()
        .tenant_keys(tenant)
        .unwrap()
        .keys()
        .unwrap()
        .issuer
        .key_id()
}

fn new_key() -> attenuo_token::Issuer {
    attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.example/t/acme".into(),
        audience: "https://attenuo.example/t/acme".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    })
}

/// On a leader on Postgres, a tenant's keys reload that drops a key is applied only with its
/// record, as the default tenant's is: when the record cannot be written it is refused and
/// nothing changes. One that drops no key, sent without a flag, is applied without its
/// record; one sent with a drop flag needs its record whatever it drops. A key the store's
/// chain trusts is refused to a tenant (`tenant_key_shared`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_keys_reload_that_drops_a_key_needs_its_record_on_postgres() {
    let Some(db) =
        Db::new("a_tenant_keys_reload_that_drops_a_key_needs_its_record_on_postgres").await
    else {
        return;
    };
    db.write_tenant("acme", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let k0 = signing_kid(&a, "acme");
    let dir = db.keys().join("acme");
    let signing = dir.join(super::keys::SIGNING_FILE);
    let prev = dir.join(super::keys::PREVIOUS_DIR);

    // A new signing key, the old one dropped; its record refused: nothing changes.
    let k1 = new_key();
    let old_pem = std::fs::read(&signing).unwrap();
    std::fs::write(&signing, k1.private_key_pem()).unwrap();
    refuse(&db, "tenant_audit", "NEW.tool = 'admin.keys.reload'");
    let e = reload_in_term(&a, "acme", every_flag()).await.unwrap_err();
    assert_eq!(e.stable_code(), "admin_action_not_audited", "{e:?}");
    assert_eq!(signing_kid(&a, "acme"), k0);

    // Adding a key drops none: sent with a drop flag, it needs its record all the same;
    // sent without one, it is applied, unrecorded.
    std::fs::write(&signing, &old_pem).unwrap();
    std::fs::create_dir_all(&prev).unwrap();
    std::fs::write(prev.join("1.pem"), k1.private_key_pem()).unwrap();
    let e = reload_in_term(&a, "acme", every_flag()).await.unwrap_err();
    assert_eq!(e.stable_code(), "admin_action_not_audited", "{e:?}");
    let answer = reload_in_term(&a, "acme", Default::default())
        .await
        .unwrap();
    assert_eq!(answer["audit_id"], Value::Null, "{answer}");
    assert_eq!(answer["added"], json!([k1.key_id()]), "{answer}");
    unrefuse(&db, "tenant_audit");

    // Recorded, the drop goes in.
    std::fs::remove_file(prev.join("1.pem")).unwrap();
    let answer = reload_in_term(&a, "acme", every_flag()).await.unwrap();
    assert!(answer["audit_id"].is_string(), "{answer}");
    assert_eq!(answer["removed"], json!([k1.key_id()]), "{answer}");

    // A key the store's chain trusts (a retired platform key, say) is the platform's.
    let k2 = new_key();
    let state = Arc::clone(a.state());
    let copy =
        attenuo_token::Issuer::from_pem(new_key().config().clone(), &k2.private_key_pem()).unwrap();
    let keys = crate::issuer_keys::IssuerKeys::new(copy)
        .unwrap()
        .checkpoint_keys
        .clone();
    let (term, epoch) = state.leadership.serving().unwrap();
    crate::cluster::scoped(Some(crate::cluster::Scope::Term { term, epoch }), async {
        let state = Arc::clone(&state);
        state
            .blocking(move |s| s.unscoped_audit().trust_checkpoint_keys(&keys))
            .await
    })
    .await
    .unwrap();
    std::fs::write(&signing, k2.private_key_pem()).unwrap();
    let e = reload_in_term(&a, "acme", every_flag()).await.unwrap_err();
    assert_eq!(e.stable_code(), "tenant_key_shared", "{e:?}");
    assert_eq!(signing_kid(&a, "acme"), k0);
}

/// A takeover reads every tenant's keys again after its tenants reload, and fails closed: a
/// tenant whose key files changed on this node's disk since it started serves with the new
/// ones, and a tenant whose key cannot be read has no keys (its chain no signer), not the keys
/// it had. Keys that differ from the ones the last leader enforced are refused first, as any
/// set's files are (`tenant-keys:<name>`), and taken once an operator accepts these files; the
/// key that cannot be read is not compared, and the digests in force keep the one the last
/// leader enforced for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_reads_every_tenants_keys_again() {
    let Some(db) = Db::new("a_takeover_reads_every_tenants_keys_again").await else {
        return;
    };
    db.write_tenant("acme", "");
    db.write_tenant("beta", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    let b = db.node_with_key_files("b").await;
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let k0 = signing_kid(&b, "acme");
    assert_eq!(k0, signing_kid(&a, "acme"), "one key file, read by both");
    let beta_in_force = in_force_on(&db).await["tenant-keys:beta"].clone();

    // acme's key rotates on disk; beta's cannot be read any more.
    let k1 = new_key();
    let acme = db.keys().join("acme");
    std::fs::write(acme.join(super::keys::SIGNING_FILE), k1.private_key_pem()).unwrap();
    let beta = db.keys().join("beta");
    std::fs::remove_dir_all(&beta).unwrap();
    std::fs::write(&beta, b"not a directory").unwrap();
    assert_eq!(signing_kid(&b, "acme"), k0, "a standby reads nothing yet");

    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(
        b.ready().await,
        None,
        "keys the last leader did not enforce were taken"
    );
    assert_eq!(
        signing_kid(&b, "acme"),
        k0,
        "the keys read were not put back"
    );
    let refused = b
        .state()
        .leadership
        .refused_override()
        .expect("a digest refusal leaves the value that accepts these files");
    b.state()
        .leadership
        .accept_cluster_digests(&refused.value())
        .unwrap();
    assert!(b.eventually_serving().await.is_some());
    assert_eq!(signing_kid(&b, "acme"), k1.key_id());
    let entry = b.state().tenants().tenant_keys("beta").unwrap();
    assert_eq!(entry.keys().unwrap_err().code(), "key_file_unreadable");
    assert_eq!(in_force_on(&db).await["tenant-keys:beta"], beta_in_force);
    let tb = attenuo_core::TenantId::parse("beta").unwrap();
    assert_eq!(b.state().unscoped_audit().chain_signer_kid(&tb), None);
    let ta = attenuo_core::TenantId::parse("acme").unwrap();
    assert_eq!(
        b.state().unscoped_audit().chain_signer_kid(&ta),
        Some(k1.key_id())
    );
}

/// The default tenant's keys reload on `node`, as a request of the term it serves, with the
/// checks that guard against a lowered trust waived.
async fn platform_reload_in_term(node: &Node) -> Result<Value, crate::error::ApiError> {
    let state = Arc::clone(node.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move {
            crate::routes::keys::reload_keys(
                axum::extract::State(Arc::clone(&state)),
                crate::tenant::TenantCtx::of(Arc::clone(state.tenants().default_tenant())),
                axum::Extension(crate::operators::AdminIdentity::legacy()),
                crate::routes::extract::Body(axum::body::Bytes::from_static(
                    br#"{"allow_drop_current": true, "allow_drop_audit_key": true}"#,
                )),
            )
            .await
            .map(|j| j.0)
        },
    )
    .await
}

/// At a takeover the platform's keys win: a key a tenant gave up on the old leader, which the
/// platform then took, is still the tenant's in the standby's memory; the takeover's platform
/// keys step does not refuse it (which would fail every takeover until a restart), it fails
/// the tenant closed, and the tenant's re-read then gives it the key its files name now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_gives_the_platform_a_key_a_tenant_still_holds_on_the_standby() {
    let Some(db) =
        Db::new("a_takeover_gives_the_platform_a_key_a_tenant_still_holds_on_the_standby").await
    else {
        return;
    };
    db.write_tenant("acme", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    let b = db.node_with_key_files("b").await;
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let k0 = signing_kid(&a, "acme");
    let signing = db.keys().join("acme").join(super::keys::SIGNING_FILE);
    let old_pem = std::fs::read(&signing).unwrap();

    // On the leader, acme moves to a new key and drops the old one; then the platform takes
    // the old one as its own.
    let k1 = new_key();
    std::fs::write(&signing, k1.private_key_pem()).unwrap();
    reload_in_term(&a, "acme", every_flag()).await.unwrap();
    std::fs::write(db.dir.path().join("k1.pem"), &old_pem).unwrap();
    platform_reload_in_term(&a).await.unwrap();
    assert_eq!(
        a.state().tenants().default_tenant().keys().issuer.key_id(),
        k0
    );
    assert_eq!(signing_kid(&b, "acme"), k0, "the standby read nothing yet");

    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert!(
        b.eventually_serving().await.is_some(),
        "the takeover was refused for a tenant's stale key"
    );
    assert_eq!(
        b.state().tenants().default_tenant().keys().issuer.key_id(),
        k0
    );
    assert_eq!(signing_kid(&b, "acme"), k1.key_id());
    let ta = attenuo_core::TenantId::parse("acme").unwrap();
    assert_eq!(
        b.state().unscoped_audit().chain_signer_kid(&ta),
        Some(k1.key_id())
    );
}

/// A tenant's keys reload made as a request of a term the node no longer serves answers
/// `503 not_leader` and writes nothing, before its record: not `admin_action_not_audited`
/// from a record the store refused in that term.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_keys_reload_of_a_term_no_longer_served_answers_not_leader() {
    let Some(db) =
        Db::new("a_tenant_keys_reload_of_a_term_no_longer_served_answers_not_leader").await
    else {
        return;
    };
    db.write_tenant("acme", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let k0 = signing_kid(&a, "acme");
    let ta = attenuo_core::TenantId::parse("acme").unwrap();
    let head = |node: &Node| {
        let state = Arc::clone(node.state());
        let (term, epoch) = state.leadership.serving().unwrap();
        let ta = ta.clone();
        crate::cluster::scoped(
            Some(crate::cluster::Scope::Term { term, epoch }),
            async move {
                state
                    .blocking(move |s| s.unscoped_audit().chain_head(&ta).unwrap().map(|e| e.seq))
                    .await
            },
        )
    };
    let before = head(&a).await;
    // A reload that drops a key: on a leader on Postgres it needs its record.
    std::fs::write(
        db.keys().join("acme").join(super::keys::SIGNING_FILE),
        new_key().private_key_pem(),
    )
    .unwrap();
    let state = Arc::clone(a.state());
    let (term, epoch) = state.leadership.serving().unwrap();
    let e = crate::cluster::scoped(
        Some(crate::cluster::Scope::Term {
            term: term + 1,
            epoch,
        }),
        async move {
            crate::tenancy::key_reload::reload_tenant_keys(
                &state,
                "acme",
                crate::operators::AdminIdentity::legacy(),
                every_flag(),
            )
            .await
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e.stable_code(), "not_leader", "{e:?}");
    assert_eq!(signing_kid(&a, "acme"), k0);
    assert_eq!(head(&a).await, before, "a record was written");
}

/// A tenant keys reload whose node stops serving its term after the reload's first checks, and
/// before its record, answers `not_leader` and writes nothing: no record (none was appended as
/// unaudited either) and no change of keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tenant_keys_reload_whose_term_ends_before_its_record_writes_nothing() {
    let Some(db) =
        Db::new("a_tenant_keys_reload_whose_term_ends_before_its_record_writes_nothing").await
    else {
        return;
    };
    db.write_tenant("acme", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let b = db.node_with_key_files("b").await;
    let k0 = signing_kid(&a, "acme");
    let ta = attenuo_core::TenantId::parse("acme").unwrap();
    let head = |node: &Node| {
        let state = Arc::clone(node.state());
        let (term, epoch) = state.leadership.serving().unwrap();
        let ta = ta.clone();
        crate::cluster::scoped(
            Some(crate::cluster::Scope::Term { term, epoch }),
            async move {
                state
                    .blocking(move |s| s.unscoped_audit().chain_head(&ta).unwrap().map(|e| e.seq))
                    .await
            },
        )
    };
    let before = head(&a).await;
    let signing = db.keys().join("acme").join(super::keys::SIGNING_FILE);
    let old_pem = std::fs::read(&signing).unwrap();
    std::fs::write(&signing, new_key().private_key_pem()).unwrap();
    // Hold the reload after its first checks, inside its blocking task.
    let (reached_tx, reached) = tokio::sync::oneshot::channel::<()>();
    let (go, go_rx) = std::sync::mpsc::channel::<()>();
    let reached_tx = std::sync::Mutex::new(Some(reached_tx));
    let go_rx = std::sync::Mutex::new(go_rx);
    let hook: crate::tenancy::TestHook = Arc::new(move |_: &str| {
        if let Some(tx) = reached_tx.lock().unwrap().take() {
            let _ = tx.send(());
            let _ = go_rx.lock().unwrap().recv();
        }
    });
    *a.state()
        .tenancy()
        .unwrap()
        .before_keyring_lock
        .lock()
        .unwrap() = Some(hook);
    let state = Arc::clone(a.state());
    let (term, epoch) = state.leadership.serving().unwrap();
    let reload = tokio::spawn(crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move {
            crate::tenancy::key_reload::reload_tenant_keys(
                &state,
                "acme",
                crate::operators::AdminIdentity::legacy(),
                every_flag(),
            )
            .await
        },
    ));
    reached.await.unwrap();
    // The term ends: the lease runs out, the other node takes it, and this node steps down.
    // This node stays up, so its own ticks are stopped first: one between the run-out and the
    // other node's tick would renew the lease that still names it. An explicit tick still runs.
    a.state().leadership.pause_ticks(true);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    let _ = a.tick().await;
    assert_ne!(
        a.state().leadership.serving(),
        Some((term, epoch)),
        "the term still served"
    );
    go.send(()).unwrap();
    let e = reload.await.unwrap().unwrap_err();
    assert_eq!(e.stable_code(), "not_leader", "{e:?}");
    assert_eq!(signing_kid(&a, "acme"), k0);
    let text = a.state().metrics.render();
    assert!(
        text.contains("admin_actions_unaudited_total{tool=\"admin.keys.reload\"} 0"),
        "the record was tried as unaudited: {text}"
    );
    // The key files the last leader enforced, back on disk: a takeover refuses keys the
    // cluster's digests in force do not name.
    std::fs::write(&signing, &old_pem).unwrap();
    assert!(b.eventually_serving().await.is_some());
    assert_eq!(head(&b).await, before, "a record was written");
}

/// A takeover counts each tenant's replay markers again from the store: the markers the old
/// leader recorded for `acme`, which the standby never saw, count against `acme`'s share on the
/// new leader once it serves, and none against `beta`'s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_counts_each_tenants_replay_markers_again() {
    let Some(db) = Db::new("a_takeover_counts_each_tenants_replay_markers_again").await else {
        return;
    };
    db.write_tenant("acme", "");
    db.write_tenant("beta", "");
    let a = db.node_with_key_files("a").await;
    let b = db.node_with_key_files("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let state = Arc::clone(a.state());
    let now = state.now();
    let exp = now.unix_timestamp() + 600;
    let marker = |n: u32| format!("takeover-marker-{n}");
    // Recorded as a request of the leader's term records them.
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move {
            state
                .blocking(move |s| {
                    s.replay
                        .use_all_once(&acme, &[(&marker(1), exp), (&marker(2), exp)], now)
                })
                .await
        },
    )
    .await
    .unwrap();
    assert_eq!(a.state().replay.share_held("acme", now), Some(2));
    assert_eq!(
        b.state().replay.share_held("acme", now),
        Some(0),
        "the standby saw none of them"
    );
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert!(b.eventually_serving().await.is_some());
    let now = b.state().now();
    assert_eq!(b.state().replay.share_held("acme", now), Some(2));
    assert_eq!(b.state().replay.share_held("beta", now), Some(0));
}

/// The markers of an ID token on Postgres, as `single_use_tests` has them on SQLite: taken at
/// `acme`, the token is a replay at `beta` and at the default tenant, and leaves no marker there,
/// so another token with its `jti` is still taken at each, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_that_two_tenants_accept_is_used_once_on_postgres() {
    use crate::replay::{as_keys, Credential, KeyDigest, ReplayRefusal};
    let Some(db) = Db::new("a_token_that_two_tenants_accept_is_used_once_on_postgres").await else {
        return;
    };
    db.write_tenant("acme", "");
    db.write_tenant("beta", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let state = Arc::clone(a.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    let present_by = |signer: u8, name: &'static str, jti: &'static str, jws: &'static str| {
        let state = Arc::clone(&state);
        crate::cluster::scoped(
            Some(crate::cluster::Scope::Term { term, epoch }),
            async move {
                state
                    .blocking(move |s| {
                        // `default` is no name a tenant can take, so it does not parse.
                        let tenant = attenuo_core::TenantId::parse(name)
                            .unwrap_or_else(|_| attenuo_core::TenantId::default_tenant());
                        let now = s.now();
                        let token = Credential {
                            kind: "idp",
                            issuer: "https://idp.example",
                            jti: Some(jti),
                            jws,
                            key: KeyDigest::of(&jsonwebtoken::DecodingKey::from_ed_der(
                                &[signer; 32],
                            )),
                            expires_at: now.unix_timestamp() + 600,
                            clock_skew_seconds: 60,
                        };
                        let markers = token.markers_at(s.used_at(&tenant));
                        assert_eq!(markers.len(), 2);
                        s.replay.use_all_once(&tenant, &as_keys(&markers), now)
                    })
                    .await
            },
        )
    };
    let present = |name, jws| present_by(1, name, "j1", jws);
    let held = |name: &str| state.replay.share_held(name, state.now());
    let replayed = Err(ReplayRefusal::Replayed);
    assert_eq!(present("acme", "h.p.s").await, Ok(()));
    for name in ["beta", "default"] {
        assert_eq!(present(name, "h.p.again").await, replayed, "{name}");
    }
    assert_eq!((held("acme"), held("beta")), (Some(2), Some(0)));
    assert_eq!(present("beta", "h.of-beta.s").await, Ok(()));
    assert_eq!(present("default", "h.of-default.s").await, Ok(()));
    assert_eq!(present("beta", "h.of-beta-too.s").await, replayed);
    assert_eq!((held("acme"), held("beta")), (Some(2), Some(2)));
    // One text that two keys signed is two tokens: the one that acme's own key verified does not
    // use up the other.
    assert_eq!(present_by(2, "acme", "j2", "h.next.s").await, Ok(()));
    assert_eq!(present_by(1, "beta", "j2", "h.next.s").await, Ok(()));
    assert_eq!(present_by(1, "default", "j2", "h.next.s").await, replayed);
}

/// On Postgres the units of an issuance write with a lease store of the audit log's own: the
/// server gives it the tenant's quotas too, so a unit past `max_live_leases` is refused as the
/// lease store's own write is, and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_unit_on_postgres_keeps_the_tenants_lease_quota() {
    let Some(db) = Db::new("a_unit_on_postgres_keeps_the_tenants_lease_quota").await else {
        return;
    };
    db.write_tenant("acme", "[limits]\nmax_live_leases = 1\n");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let state = Arc::clone(a.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    let issue = |lease: &'static str| {
        let state = Arc::clone(&state);
        crate::cluster::scoped(
            Some(crate::cluster::Scope::Term { term, epoch }),
            async move {
                state
                    .blocking(move |s| {
                        let acme = attenuo_core::TenantId::parse("acme").unwrap();
                        let now = s.now();
                        let issued = attenuo_audit::IssuedLease::new(
                            attenuo_core::LeaseId::new(lease),
                            None,
                            now + time::Duration::hours(1),
                            format!("binding-{lease}"),
                            "https://idp.example",
                            "alice",
                        )
                        .with_issued_at(now);
                        let unit = s.unscoped_recorded().begin_change(&acme);
                        unit.register_issued(&issued)?;
                        if unit
                            .commit_with(Vec::new(), attenuo_audit::ChainOptions::default())
                            .is_err()
                        {
                            panic!("the unit did not commit");
                        }
                        Ok::<(), attenuo_audit::AuditError>(())
                    })
                    .await
            },
        )
    };
    issue("quota-unit-1").await.unwrap();
    let refused = issue("quota-unit-2").await.unwrap_err();
    assert!(
        matches!(
            refused,
            attenuo_audit::AuditError::TenantQuotaExceeded { max: 1, .. }
        ),
        "{refused:?}"
    );
}

/// A tenant's call with a granted approval waits for its turn with no transaction open: on
/// Postgres it waits longer than a transaction may stand idle, and is allowed by its approval.
/// So also when it waits again, since another approval was there when it came to take its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_waits_for_its_turn_with_no_transaction_open_on_postgres() {
    let Some(db) = Db::new("a_call_waits_for_its_turn_with_no_transaction_open_on_postgres").await
    else {
        return;
    };
    let page = "[approvals]\nclient_id = \"approval-page\"\n";
    db.write_tenant(
        "acme",
        &format!("{page}{WITH_POLICIES}unknown_tools = \"allow\"\n"),
    );
    let asks = "permit (principal, action, resource);\n@obligation(\"approval\")\n\
                forbid (principal, action, resource) when { !context.approval.present };\n";
    std::fs::write(db.tenants().join("acme/policies.cedar"), asks).unwrap();
    db.set_in_config("limits", "max_decisions_at_once", 1);
    db.set_in_config("limits", "decision_wait_seconds", 60);
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let state = Arc::clone(a.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    let scope = crate::cluster::Scope::Term { term, epoch };
    crate::cluster::scoped(Some(scope), async move {
        let id = attenuo_core::TenantId::parse("acme").unwrap();
        let acme = super::routes::resolve(&state, &id).await;
        let acme = acme.unwrap_or_else(|| {
            let others = state.tenants().others();
            let why = others.entries.get("acme").map(|e| e.last_error.clone());
            panic!("no routes: {why:?} {:?}", others.refused)
        });
        state.blocking(move |s| waits_idle(s, &acme)).await;
    })
    .await;
}

/// The part of [`a_call_waits_for_its_turn_with_no_transaction_open_on_postgres`] that blocks.
fn waits_idle(s: &AppState, acme: &Arc<crate::tenant::TenantState>) {
    use crate::authz::decision_turn_tests::grant_anew;
    use crate::authz::turns::Asker;
    use attenuo_audit::{Approval, ApprovalMethod, ApprovalStore as _, LeaseRegistry as _};
    use attenuo_core::{AgentId, Capability, CapabilitySet, DelegationChain, ToolCall};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Longer than `idle_in_transaction_session_timeout`, as the store sets it.
    let idle = PostgresConfig::new("").idle_in_transaction_timeout + Duration::from_secs(1);
    let (now, hour) = (s.now(), time::Duration::hours(1));
    let lease = attenuo_core::LeaseId::new("waits-idle");
    let leases = &acme.stores.leases;
    leases.register(&lease, None, now + hour).unwrap();
    leases.record_cnf(&lease, None).unwrap();
    let user = attenuo_core::OriginatingUser {
        subject: "alice".into(),
        issuer: "https://idp.example".into(),
        authenticated_at: now,
        attributes: Default::default(),
    };
    let caps = CapabilitySet::from_iter([Capability::new("mail", "send")]);
    let chain = DelegationChain::root(user, AgentId::new("a"), caps, now, hour, lease).unwrap();
    let chain = crate::authz::bind_hops(&**leases, chain);
    let call = ToolCall::new("mail", "send", json!({"to": "bob"}));
    let ctx = attenuo_proxy::CallContext {
        token_presented: true,
        ..Default::default()
    };
    let p = &acme.pipeline;
    let asked = p.decide_with(&chain, &call, &ctx, now);
    let why = format!("an approval is opened: {asked:?}");
    let asked = asked.approval.expect(&why).approval_id;
    let like = leases.approval(&asked.to_string()).unwrap().unwrap();
    // Declined, so that no new one joins it.
    let by = attenuo_audit::Approver {
        subject: "operator".into(),
        method: ApprovalMethod::AdminToken,
    };
    leases.decide_approval(&like.id, false, &by, now).unwrap();
    let with = |id: uuid::Uuid| Approval {
        id: id.to_string(),
        ..like.clone()
    };

    // The evaluation that waits is the first one, and then the second one: before it another
    // call takes the approval, and a user grants a new one.
    for waits_at in [0, 1] {
        let (first, second) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        grant_anew(&**leases, &with(first), ApprovalMethod::AdminToken, now);
        let (acme, new) = (Arc::clone(acme), with(second));
        let asked = AtomicUsize::new(0);
        *p.mid_decision_hook.lock().unwrap() = Some(Box::new(move || {
            let n = asked.fetch_add(1, Ordering::Relaxed);
            if n < waits_at {
                let (run, hop, call) = (&new.chain_id, &new.lease, &new.call_hash);
                let none = attenuo_audit::Holder::default();
                let leases = &acme.stores.leases;
                let took = leases.take_approval(run, hop, call, none, "another", now);
                took.unwrap();
                grant_anew(&**leases, &new, ApprovalMethod::IdToken, now);
            } else if n == waits_at {
                let of = attenuo_core::TenantId::parse("acme").unwrap();
                let turns = acme.pipeline.turns().expect("tenancy is on");
                let busy = turns.take(&of, None, &Asker::default()).unwrap();
                std::thread::spawn(move || {
                    std::thread::sleep(idle);
                    drop(busy);
                });
            }
        }));
        let started = Instant::now();
        let d = p.decide_with(&chain, &call, &ctx, now);
        assert!(started.elapsed() >= idle, "it waited");
        assert!(d.is_allow(), "{waits_at}: {d:?}");
        let used = [first, second][waits_at];
        assert_eq!(d.consumed_approval.map(|(id, _)| id), Some(used));
    }
}

/// On Postgres, the node that takes over delivers the notices left open, each by its own
/// tenant's notifier and to its receiver only (`acme`'s never at `beta`'s, the default tenant's
/// at neither), through the connections of the notify work.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_on_postgres_delivers_each_tenants_open_notices_to_its_own_receiver() {
    use std::sync::Mutex;
    let Some(db) =
        Db::new("a_takeover_on_postgres_delivers_each_tenants_open_notices_to_its_own_receiver")
            .await
    else {
        return;
    };
    // One receiver per tenant, keeping the event ids it takes.
    let mut hooks = std::collections::BTreeMap::new();
    for name in ["acme", "beta"] {
        let got: Arc<Mutex<Vec<String>>> = Arc::default();
        let keep = Arc::clone(&got);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let app = axum::Router::new().fallback(move |h: axum::http::HeaderMap| {
            let keep = Arc::clone(&keep);
            async move {
                let id = h
                    .get(crate::notify::EVENT_ID_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                keep.lock().unwrap().push(id);
                axum::http::StatusCode::OK
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await });
        let dir = db.tenants().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let secret = dir.join("approvals.secret");
        std::fs::write(
            &secret,
            format!("{name}-approvals-signing-{}", "q".repeat(24)),
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        db.write_tenant(
            name,
            &format!(
                "[approvals.notify]\nurl = \"{url}\"\nsecret_path = \"approvals.secret\"\n\
                 initial_backoff_ms = 20\nmax_backoff_seconds = 1\n"
            ),
        );
        hooks.insert(name, got);
    }
    // Each tenant has keys: a tenant held with no keys runs no notifier.
    let loopback = || TenancySection {
        egress_allow: vec!["127.0.0.1/32".into()],
        keys_directory: Some(db.keys()),
        ..TenancySection::default()
    };
    let a = db.node_in("a", loopback()).await;
    let b = db.node_in("b", loopback()).await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    // Rows left open by the leader (stored, never queued), `acme`'s first.
    let state = Arc::clone(a.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    // The leader's notifiers begin its term on their own threads, after it is ready. Rows
    // stored before their first read is through could be delivered by them, and the mark of
    // such a delivery is then refused once the node steps down, so the new leader delivers
    // the notice again. Store the rows only after that read, so that they are left open.
    let deadline = Instant::now() + Duration::from_secs(30);
    for name in ["acme", "beta"] {
        while !state
            .tenants()
            .workers_of(name)
            .and_then(|w| w.approval_notifier())
            .is_some_and(|n| n.drained_in_term((term, epoch)))
        {
            assert!(
                Instant::now() < deadline,
                "timed out: `{name}`'s notifier did not begin the term"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move {
            state
                .blocking(|s| {
                    for (tenant, event) in [
                        ("acme", "acme-open-1"),
                        ("beta", "beta-open-1"),
                        ("default", "default-open-1"),
                        ("acme", "acme-open-2"),
                    ] {
                        let id = attenuo_core::TenantId::parse(tenant)
                            .unwrap_or_else(|_| attenuo_core::TenantId::default_tenant());
                        let store = s.stores_of(id).leases;
                        store
                            .outbox_insert(
                                attenuo_audit::NewNotice {
                                    event_id: event,
                                    kind: "approval.pending",
                                    approval_id: event,
                                    body: b"{}",
                                },
                                s.now(),
                            )
                            .unwrap()
                            .unwrap();
                    }
                })
                .await;
        },
    )
    .await;
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert!(b.eventually_serving().await.is_some());
    let deadline = Instant::now() + Duration::from_secs(30);
    while hooks["acme"].lock().unwrap().len() < 2 || hooks["beta"].lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline, "timed out: {hooks:?}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        *hooks["acme"].lock().unwrap(),
        ["acme-open-1", "acme-open-2"]
    );
    assert_eq!(*hooks["beta"].lock().unwrap(), ["beta-open-1"]);
    // The default tenant's row is the platform's, which has no notifier here: still open.
    let state = Arc::clone(b.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    let open = crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move {
            state
                .blocking(|s| {
                    s.tenants()
                        .default_tenant()
                        .stores
                        .leases
                        .outbox_open_count_of("approval.")
                        .unwrap()
                })
                .await
        },
    )
    .await;
    assert_eq!(open, 1);
}

/// A rollback reference for the tests below: a webhook `[audit.sink]` with `reference_url`
/// that accepts every delivery and answers `GET` (with `tenant=<t>`, for that tenant's chain)
/// with what was planted for the chain, else the newest checkpoint of the chain it was sent,
/// else 404. While `refuse` is set it refuses every delivery (503); while `down` is set it
/// answers nothing but 503.
#[derive(Default)]
struct Reference {
    planted: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
    /// The one answer given for a tenant's chain before those of `planted`.
    first: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
    got: std::sync::Mutex<Vec<axum::body::Bytes>>,
    refuse: std::sync::atomic::AtomicBool,
    down: std::sync::atomic::AtomicBool,
    /// The tenant whose chain's deliveries alone are refused, and how many were.
    refuse_of: std::sync::Mutex<Option<String>>,
    refused: std::sync::atomic::AtomicUsize,
    /// While set, `GET` answers the default chain's newest checkpoint, whatever it was asked.
    ignores_tenant: std::sync::atomic::AtomicBool,
    /// Each chain a reference was asked for: `None` is the default one.
    asked: std::sync::Mutex<std::collections::BTreeSet<Option<String>>>,
}

impl Reference {
    async fn start() -> (Arc<Self>, attenuo_proxy::testing::Spawned, String) {
        async fn newest(
            axum::extract::State(r): axum::extract::State<Arc<Reference>>,
            axum::extract::Query(q): axum::extract::Query<
                std::collections::HashMap<String, String>,
            >,
        ) -> axum::response::Response {
            use axum::response::IntoResponse;
            if r.down.load(std::sync::atomic::Ordering::SeqCst) {
                return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            let tenant = q.get("tenant").cloned();
            r.asked.lock().unwrap().insert(tenant.clone());
            let ignored = r.ignores_tenant.load(std::sync::atomic::Ordering::SeqCst);
            let tenant = tenant.filter(|_| !ignored);
            if let Some(body) = tenant
                .as_ref()
                .and_then(|t| r.first.lock().unwrap().remove(t))
            {
                return body.into_response();
            }
            if let Some(body) = tenant
                .as_ref()
                .and_then(|t| r.planted.lock().unwrap().get(t).cloned())
            {
                return body.into_response();
            }
            match r.newest_of(tenant.as_deref()) {
                Some((_, line)) => line.into_response(),
                None => axum::http::StatusCode::NOT_FOUND.into_response(),
            }
        }
        async fn receive(
            axum::extract::State(r): axum::extract::State<Arc<Reference>>,
            body: axum::body::Bytes,
        ) -> axum::http::StatusCode {
            if r.refuse.load(std::sync::atomic::Ordering::SeqCst)
                || r.down.load(std::sync::atomic::Ordering::SeqCst)
            {
                return axum::http::StatusCode::SERVICE_UNAVAILABLE;
            }
            let of: Option<Value> = serde_json::from_slice(&body).ok();
            let of = of.and_then(|v| v["checkpoint"]["tenant"].as_str().map(str::to_owned));
            if of.is_some() && of == *r.refuse_of.lock().unwrap() {
                r.refused.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return axum::http::StatusCode::SERVICE_UNAVAILABLE;
            }
            r.got.lock().unwrap().push(body);
            axum::http::StatusCode::OK
        }
        let reference = Arc::new(Self::default());
        let app = axum::Router::new()
            .route("/sink", axum::routing::post(receive).get(newest))
            .with_state(Arc::clone(&reference));
        let spawned = attenuo_proxy::testing::spawn_router(app).await.unwrap();
        let url = spawned.url("/sink");
        (reference, spawned, url)
    }

    /// The newest checkpoint of `tenant`'s chain (`None` or `default`: the default one) the
    /// sink was sent: its seq and the delivery's line.
    fn newest_of(&self, tenant: Option<&str>) -> Option<(u64, String)> {
        let tenant = tenant.filter(|t| *t != "default");
        let got = self.got.lock().unwrap();
        got.iter()
            .flat_map(|b| std::str::from_utf8(b).unwrap_or_default().lines())
            .filter_map(|l| {
                let v: Value = serde_json::from_str(l).ok()?;
                (v["checkpoint"]["tenant"].as_str() == tenant).then_some(())?;
                Some((v["checkpoint"]["seq"].as_u64()?, l.to_owned()))
            })
            .max_by_key(|(seq, _)| *seq)
    }

    /// The sink was sent the checkpoint of `tenant`'s chain at `seq`.
    async fn took(&self, tenant: &str, seq: u64) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while self.newest_of(Some(tenant)).is_none_or(|(s, _)| s < seq) {
            assert!(
                Instant::now() < deadline,
                "{tenant} at {seq} was not shipped"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The sink holds a checkpoint of `tenant`'s chain at `seq`, signed with `key`, over a
    /// hash no row has: what it holds when the database lost that chain's entries.
    fn plant(&self, tenant: &str, key: &attenuo_token::Issuer, seq: u64) {
        self.plant_at(tenant, key, seq, &"ab".repeat(32));
    }

    /// The sink holds a checkpoint of `tenant`'s chain at `seq` over `head_hash`, signed with
    /// `key`.
    fn plant_at(&self, tenant: &str, key: &attenuo_token::Issuer, seq: u64, head_hash: &str) {
        let id = if tenant == attenuo_core::tenant::PLATFORM {
            attenuo_core::TenantId::platform()
        } else {
            attenuo_core::TenantId::parse(tenant).unwrap()
        };
        self.plant_as(
            tenant,
            &attenuo_audit::ChainRef::of(&id),
            key,
            seq,
            head_hash,
        );
    }

    /// The sink holds a checkpoint of `tenant`'s chain that no key of it verifies, answers with
    /// it once, and from then on with nothing that can be read.
    fn plant_then_no_answer(&self, tenant: &str) {
        self.plant(tenant, &new_key(), 1);
        let mut planted = self.planted.lock().unwrap();
        let foreign = planted.insert(tenant.to_owned(), b"not a checkpoint".to_vec());
        let mut first = self.first.lock().unwrap();
        first.insert(tenant.to_owned(), foreign.expect("just planted"));
    }

    /// The sink holds, at `tenant`'s place, a checkpoint of `chain` at `seq` over `head_hash`,
    /// signed with `key`.
    fn plant_as(
        &self,
        tenant: &str,
        chain: &attenuo_audit::ChainRef,
        key: &attenuo_token::Issuer,
        seq: u64,
        head_hash: &str,
    ) {
        let c = attenuo_audit::Checkpoint::sign_in(
            &key.detached_signer(),
            chain,
            seq,
            head_hash,
            time::OffsetDateTime::now_utc(),
        )
        .unwrap();
        self.planted.lock().unwrap().insert(
            tenant.to_owned(),
            attenuo_audit::ShippedCheckpoint::new(&c, None).to_canonical_json(),
        );
    }
}

impl Db {
    /// `tenant`'s key file under [`keys`](Self::keys), holding `key`.
    fn write_key(&self, tenant: &str, key: &attenuo_token::Issuer) {
        let dir = self.keys().join(tenant);
        if dir.is_file() {
            std::fs::remove_file(&dir).unwrap();
        }
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(super::keys::SIGNING_FILE), key.private_key_pem()).unwrap();
    }

    /// `tenant`'s key cannot be read: its place in the keys directory is a file.
    fn spoil_key(&self, tenant: &str) {
        let place = self.keys().join(tenant);
        let _ = std::fs::remove_dir_all(&place);
        std::fs::write(&place, b"not a directory").unwrap();
    }

    /// A node named `name` started from a config with `[tenancy] enabled = true`, with the
    /// tenants' keys in files, and a rollback reference required: a webhook sink at `sink`.
    async fn start(&self, name: &str, sink: &str) -> anyhow::Result<Node> {
        self.start_with(name, sink, true).await
    }

    /// [`start`](Self::start), the reference required or not; no sink at all when `sink` is
    /// empty.
    async fn start_with(&self, name: &str, sink: &str, required: bool) -> anyhow::Result<Node> {
        self.start_as(name, sink, required, true).await
    }

    /// `[store]` of the node `name`: the schema through the runtime login and the prune login,
    /// with the timeouts of [`Db::config`].
    fn store_section(&self, name: &str, required: bool) -> crate::config::StoreSection {
        use crate::config::{
            StoreBackend, StoreReplication, StoreRollbackReference, StoreSection, StoreTls,
        };
        let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap();
        StoreSection {
            backend: StoreBackend::Postgres,
            url: Some(self.runtime.url.clone()),
            password_file: Some(self.runtime.password_file.clone()),
            prune_url: Some(self.prune.url.clone()),
            prune_password_file: Some(self.prune.password_file.clone()),
            schema: self.config.schema.clone(),
            tls: StoreTls::Disable,
            checkout_timeout_ms: ms(self.config.checkout_timeout),
            io_timeout_ms: ms(self.config.io_timeout),
            lock_timeout_ms: ms(self.config.lock_timeout),
            statement_timeout_ms: ms(self.config.statement_timeout),
            idle_in_transaction_timeout_ms: ms(self.config.idle_in_transaction_timeout),
            transaction_timeout_ms: ms(self.config.transaction_timeout),
            replication: Some(StoreReplication::Storage),
            rollback_reference: if required {
                StoreRollbackReference::Required
            } else {
                StoreRollbackReference::NoneAttested
            },
            node_name: Some(name.to_owned()),
            // As in `node_of`.
            leader_ttl_seconds: 30,
            leader_renew_ms: 200,
            leader_margin_ms: 1_000,
            ..StoreSection::default()
        }
    }

    /// The config of the node `name` on this schema, tenancy on, read from a file of its own.
    fn config_of(&self, name: &str, sink: &str, required: bool) -> Config {
        let text = std::fs::read_to_string(self.dir.path().join("attenuo.toml")).unwrap();
        let path = self.dir.path().join(format!("attenuo-{name}.toml"));
        let sink = if sink.is_empty() {
            String::new()
        } else {
            format!("[audit.sink]\nkind = \"webhook\"\nurl = {sink:?}\nreference_url = {sink:?}\n")
        };
        std::fs::write(&path, format!("{text}\n{sink}")).unwrap();
        let mut cfg = Config::load(&path).unwrap();
        cfg.server.public_url = Some("https://attenuo.example".into());
        cfg.admin.serve_on_main_listener = true;
        cfg.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(self.tenants()),
            keys_directory: Some(self.keys()),
            egress_allow: vec!["10.0.0.0/8".into()],
            max_live_leases: Some(1000),
            reuse_names: self.reuse.lock().unwrap().clone(),
            imports: self.imports.lock().unwrap().clone(),
            ..TenancySection::default()
        });
        if self
            .pins_as_stored
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            crate::tenancy::platform::platform_tests::pin_as_stored(&mut cfg, self.markers());
        }
        cfg.store = self.store_section(name, required);
        cfg
    }

    /// A server without tenancy, started with none of the store's rules, on a required
    /// reference.
    async fn start_without_rules(&self, name: &str, sink: &str) -> anyhow::Result<Node> {
        let mut cfg = self.config_of(name, sink, true);
        cfg.tenancy = None;
        let state = tokio::task::spawn_blocking(move || {
            AppState::from_config_without_store_rules_for_tests(&cfg).map(Arc::new)
        })
        .await
        .unwrap()?;
        crate::takeover::install(&state);
        Ok(Node { state: Some(state) })
    }

    /// [`start_with`](Self::start_with), with tenancy on or off (off: [`AppState::from_config`],
    /// the start of a server). With tenancy on, the schema is enabled for it first, once.
    async fn start_as(
        &self,
        name: &str,
        sink: &str,
        required: bool,
        tenancy_on: bool,
    ) -> anyhow::Result<Node> {
        let mut cfg = self.config_of(name, sink, required);
        if !tenancy_on {
            cfg.tenancy = None;
        } else if !self.enabled.swap(true, std::sync::atomic::Ordering::SeqCst) {
            // A start with tenancy on refuses a store not enabled for it: the command first,
            // with no node running, as the owner of the schema.
            let owner = self.config.clone();
            tokio::task::spawn_blocking(move || {
                let ask = attenuo_audit::EnableCommand {
                    operator: "test-operator".into(),
                    dry_run: false,
                    at: time::OffsetDateTime::now_utc(),
                };
                attenuo_audit::postgres::enable_tenancy(&owner, &ask).expect("enabled");
            })
            .await
            .unwrap();
        }
        let state = tokio::task::spawn_blocking(move || AppState::from_config(&cfg).map(Arc::new))
            .await
            .unwrap()?;
        crate::takeover::install(&state);
        Ok(Node { state: Some(state) })
    }
}

/// `POST /admin/tenants/reload` on the leader `node`, as a request of the term it serves, by
/// the operator of the tests.
async fn reload_tenants_on(node: &Node) -> Result<Value, crate::error::ApiError> {
    let state = Arc::clone(node.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move {
            super::admin::reload_tenants(
                axum::extract::State(state),
                axum::Extension(crate::operators::AdminIdentity::legacy()),
            )
            .await
            .map(|j| j.0)
        },
    )
    .await
}

fn chain_signer(node: &Node, tenant: &str) -> Option<String> {
    node.state()
        .unscoped_audit()
        .chain_signer_kid(&attenuo_core::TenantId::parse(tenant).unwrap())
}

/// Whether the chain of `tenant` trusts no key on `node`'s store.
fn chain_trust_is_empty(node: &Node, tenant: &str) -> bool {
    attenuo_audit::AuditChainsIn::chain_trust(
        &**node.state().unscoped_audit(),
        &attenuo_core::TenantId::parse(tenant).unwrap(),
    )
    .uncapped_keys()
    .is_empty()
}

/// A real start with tenants on Postgres gives each tenant's chain its own keys before the
/// full rollback check, and the check judges every registered tenant under them: a database
/// that lost a tenant's whole chain (the sink holds its checkpoint, the database no row of
/// it) is a rollback, and the node does not start. Two tenants with the same files; a
/// checkpoint at acme's place signed with beta's key is no reference for acme's chain, so
/// acme is held with no keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_real_start_judges_each_tenants_chain_under_its_own_keys() {
    let Some(db) = Db::new("a_real_start_judges_each_tenants_chain_under_its_own_keys").await
    else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    for t in ["acme", "beta"] {
        db.write_tenant(t, "display_name = \"Same\"\n");
    }
    let (ka, kb) = (new_key(), new_key());
    db.write_key("acme", &ka);
    db.write_key("beta", &kb);

    // Nothing in the sink for either: the node starts, each chain signed by its own key.
    let a = db.start("a", &url).await.expect("a starts");
    assert_eq!(chain_signer(&a, "acme"), Some(ka.key_id()));
    assert_eq!(chain_signer(&a, "beta"), Some(kb.key_id()));
    drop(a);

    // acme's checkpoint is in the sink and its chain is not in the database: a rollback.
    reference.plant("acme", &ka, 13);
    let err = format!("{:#}", db.start("b", &url).await.err().expect("refused"));
    assert!(err.contains(crate::rollback::ROLLBACK_DETECTED), "{err}");
    assert!(err.contains("tenant `acme`"), "{err}");
    assert!(!err.contains("beta"), "{err}");

    // At acme's place, a checkpoint signed with beta's key, which acme's keys do not verify:
    // whether acme's chain was lost cannot be told, so acme is held with no keys (its chain
    // signed by nothing), and beta is served.
    reference.plant("acme", &kb, 13);
    let c = db.start("c", &url).await.expect("c starts");
    let entry = c.state().tenants().tenant_keys("acme").unwrap();
    let err = entry.keys().unwrap_err();
    assert_eq!(err.code(), "tenant_chain_unjudged", "{err}");
    assert!(err.to_string().contains("does not verify"), "{err}");
    assert_eq!(chain_signer(&c, "acme"), None);
    assert_eq!(chain_signer(&c, "beta"), Some(kb.key_id()));
}

/// Wait for a pass of the checkpoint signer of `node`, the leader, that starts after this call.
async fn a_pass_of_the_signer(node: &Node) {
    let state = Arc::clone(node.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move {
            state
                .blocking(|s| s.unscoped_audit().settle_checkpoints())
                .await
                .unwrap();
        },
    )
    .await;
}

/// Three records in the chain of each of `tenants` (`default` too, which has no record of its
/// own at a start with tenancy) on the leader `node`, and a checkpoint of each head: what each
/// checkpoint's signing gave.
async fn three_records_in(
    node: &Node,
    tenants: &[&str],
) -> Vec<Result<attenuo_audit::Checkpoint, attenuo_audit::AuditError>> {
    let tenants: Vec<String> = tenants.iter().map(|t| (*t).to_owned()).collect();
    let state = Arc::clone(node.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move {
            state
                .blocking(move |s| {
                    let opts = attenuo_audit::ChainOptions {
                        slack: false,
                        synced: false,
                    };
                    let log = s.unscoped_audit();
                    let record = || {
                        crate::routes::admin_record(
                            &crate::operators::AdminIdentity::legacy(),
                            "admin.policies.reload",
                            attenuo_core::Decision::Allow,
                            crate::routes::REASON_ADMIN_ACTION,
                            Vec::new(),
                            json!({}),
                            s.now(),
                        )
                    };
                    tenants
                        .iter()
                        .map(|t| {
                            if *t == "default" {
                                for _ in 0..3 {
                                    log.append(record()).unwrap();
                                }
                                return log.checkpoint_signed(s.now());
                            }
                            let t = attenuo_core::TenantId::parse(t).unwrap();
                            for _ in 0..3 {
                                log.chain_append(&t, record(), opts).unwrap();
                            }
                            log.chain_checkpoint_signed(&t, s.now())
                        })
                        .collect()
                })
                .await
        },
    )
    .await
}

/// A node on Postgres signs a tenant's chain with that tenant's key only. A chain with no key
/// (here of a name no tenant directory has) is signed by nothing, never by the node's own key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_never_signs_a_tenant_chain_with_its_own_key() {
    let Some(db) = Db::new("a_node_never_signs_a_tenant_chain_with_its_own_key").await else {
        return;
    };
    db.write_tenant("acme", "");
    let key = new_key();
    db.write_key("acme", &key);
    let a = db.start_with("a", "", false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let node = a.state().tenants().default_tenant().keys().issuer.key_id();
    let platform = a.state().platform_chain().signer().expect("its key").kid();
    let signed = three_records_in(&a, &["acme", "gamma"]).await;
    let acme = signed[0]
        .as_ref()
        .expect("acme's chain is signed by its key");
    assert_eq!(acme.kid, key.key_id());
    assert!(acme.kid != node && acme.kid != platform);
    assert_eq!(chain_signer(&a, "gamma"), None);
    assert!(
        matches!(
            signed[1],
            Err(attenuo_audit::AuditError::NoCheckpointSigner)
        ),
        "{:?}",
        signed[1]
    );
}

/// One tenant's chain rolled back while the default chain, the platform chain and another
/// tenant's chain stay is found at a takeover and at start: each chain's checkpoints are
/// shipped under its own name, and each chain's reference is read from its own place in the
/// sink (`reference_url` with `tenant=<t>`) and compared with that chain's rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_tenant_chain_behind_the_sink_refuses_the_takeover_and_the_start() {
    let Some(db) =
        Db::new("one_tenant_chain_behind_the_sink_refuses_the_takeover_and_the_start").await
    else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    let (ka, kb) = (new_key(), new_key());
    for (t, key) in [("acme", &ka), ("beta", &kb)] {
        db.write_tenant(t, "");
        db.write_key(t, key);
    }
    let a = db.start("a", &url).await.expect("a starts");
    let b = db.start("b", &url).await.expect("b starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let chains = &["acme", "beta", "default"];
    for (t, signed) in chains.iter().zip(three_records_in(&a, chains).await) {
        let signed = signed.unwrap();
        // The enable wrote a record in the default chain too.
        assert_eq!(signed.seq, if *t == "default" { 4 } else { 3 });
        reference.took(t, signed.seq).await;
    }
    // The sink holds a checkpoint of acme's chain that its database does not: acme's chain
    // lost entries. Every other chain is whole.
    reference.plant("acme", &ka, 13);
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "b serves");
    let why = b
        .state()
        .leadership
        .rollback_detected()
        .expect("the takeover's check found nothing");
    assert!(why.contains("tenant `acme`"), "{why}");
    assert!(why.contains("below the checkpoint"), "{why}");
    assert!(!why.contains("beta") && !why.contains("platform"), "{why}");
    let body = route_of(&b).await;
    let check = &body["replication"]["last_full_check"];
    assert_eq!(check["when"], "takeover", "{body}");
    assert_eq!(check["result"], "rollback", "{body}");
    // A node started now does not start.
    let err = format!("{:#}", db.start("c", &url).await.err().expect("refused"));
    assert!(err.contains(crate::rollback::ROLLBACK_DETECTED), "{err}");
    assert!(err.contains("tenant `acme`"), "{err}");
}

/// A webhook receiver whose `reference_url` ignores `tenant=<t>` answers the default chain's
/// newest checkpoint in a chain's place. That is no reference for that chain: a version 1
/// checkpoint does not verify as a checkpoint of a tenant or of the platform, so the check at
/// start never compares the default chain's checkpoint with their rows. At acme's place only,
/// acme is held with no keys; at the platform chain's too, the node does not start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reference_url_that_ignores_the_tenant_is_no_reference_for_a_tenant_chain() {
    let Some(db) =
        Db::new("a_reference_url_that_ignores_the_tenant_is_no_reference_for_a_tenant_chain").await
    else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "");
    let ka = new_key();
    db.write_key("acme", &ka);
    let a = db.start("a", &url).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let mut signed = three_records_in(&a, &["acme", "default"]).await;
    reference
        .took("default", signed.remove(1).unwrap().seq)
        .await;
    let signed = signed.remove(0).unwrap();
    reference.took("acme", signed.seq).await;
    // Each chain's place holds its own: a node starts, and acme has its key.
    let c = db.start("c", &url).await.expect("c starts");
    assert_eq!(chain_signer(&c, "acme"), Some(ka.key_id()));
    drop(c);
    let (_, of_default) = reference.newest_of(None).expect("the default chain's");
    let at_acme = ("acme".to_owned(), of_default.into_bytes());
    reference.planted.lock().unwrap().extend([at_acme]);
    let d = db.start("d", &url).await.expect("d starts");
    let entry = d.state().tenants().tenant_keys("acme").unwrap();
    let err = entry.keys().unwrap_err();
    assert_eq!(err.code(), "tenant_chain_unjudged", "{err}");
    assert!(err.to_string().contains("does not verify"), "{err}");
    drop(d);
    reference
        .ignores_tenant
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let err = format!("{:#}", db.start("e", &url).await.err().expect("refused"));
    assert!(err.contains("could not be made at start"), "{err}");
    assert!(err.contains("tenant `platform`"), "{err}");
    assert!(err.contains("does not verify"), "{err}");
    assert!(!err.contains(crate::rollback::ROLLBACK_DETECTED), "{err}");
}

/// A tenant chain whose checkpoint in the sink cannot be judged under its keys is still
/// checked within the database: a recorded delivery of its checkpoints above its head is a
/// rollback, whatever the sink holds at its place, as for a chain with no key. Here the sink
/// holds the default chain's checkpoint at acme's place (no reference for acme), and the
/// database lost acme's newest entries after their checkpoint was shipped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chain_the_sink_cannot_judge_is_still_checked_within_the_database() {
    let Some(db) =
        Db::new("a_chain_the_sink_cannot_judge_is_still_checked_within_the_database").await
    else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "");
    db.write_key("acme", &new_key());
    let a = db.start("a", &url).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let mut signed = three_records_in(&a, &["acme", "default"]).await;
    reference
        .took("default", signed.remove(1).unwrap().seq)
        .await;
    let signed = signed.remove(0).unwrap();
    assert_eq!(signed.seq, 3);
    reference.took("acme", signed.seq).await;
    let delivered = "SELECT count(*) FROM checkpoint_deliveries WHERE chain = 'acme' AND seq = 3";
    let deadline = Instant::now() + Duration::from_secs(30);
    while db.count(delivered) == 0 {
        assert!(Instant::now() < deadline, "the delivery was not recorded");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(a);
    db.admin
        .execute_batch(
            "SET session_replication_role = replica; \
             DELETE FROM tenant_checkpoints WHERE tenant = 'acme' AND seq > 1; \
             DELETE FROM tenant_audit WHERE tenant = 'acme' AND seq > 1; \
             UPDATE tenant_audit_heads SET seq = 1, entry_hash = (SELECT entry_hash FROM \
             tenant_audit WHERE tenant = 'acme' AND seq = 1) WHERE tenant = 'acme'; \
             SET session_replication_role = origin",
        )
        .unwrap();
    let (_, of_default) = reference.newest_of(None).expect("the default chain's");
    let at_acme = ("acme".to_owned(), of_default.into_bytes());
    reference.planted.lock().unwrap().extend([at_acme]);
    let err = format!("{:#}", db.start("d", &url).await.err().expect("refused"));
    assert!(err.contains(crate::rollback::ROLLBACK_DETECTED), "{err}");
    assert!(err.contains("tenant `acme`"), "{err}");
}

/// A tenant whose key cannot be read at start has no keys: the full check cannot judge its
/// chain, so it passes it (logged, with a reference required too) and the tenant
/// is held with no keys, failing closed. Its chain is judged under its keys before they go in
/// force: by its keys reload (gamma: nothing in the sink, its keys go in) and by a tenants
/// reload (acme). A chain that cannot be judged leaves the tenant with no keys
/// (`tenant_chain_unjudged`); a chain the database lost is a rollback the node keeps.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_with_no_keys_is_held_until_its_chain_is_judged_under_them() {
    for required in [true, false] {
        tenant_with_no_keys_is_held(required).await;
    }
}

async fn tenant_with_no_keys_is_held(required: bool) {
    let Some(db) =
        Db::new("a_tenant_with_no_keys_is_held_until_its_chain_is_judged_under_them").await
    else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    for t in ["acme", "delta", "gamma"] {
        db.write_tenant(t, "display_name = \"Same\"\n");
        db.spoil_key(t);
    }
    let (ka, kd, kg) = (new_key(), new_key(), new_key());
    reference.plant("acme", &ka, 13);
    let a = db.start_with("a", &url, required).await.expect("a starts");
    for t in ["acme", "delta", "gamma"] {
        assert!(a.state().tenants().tenant_keys(t).unwrap().keys().is_err());
        assert_eq!(chain_signer(&a, t), None);
    }
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    let b = db.start_with("b", &url, required).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));

    // gamma's key is back, and the sink holds nothing for it: its keys reload judges its
    // chain and puts them in force.
    db.write_key("gamma", &kg);
    let answer = reload_in_term(&a, "gamma", Default::default())
        .await
        .unwrap();
    assert_eq!(answer["signing_kid"], json!(kg.key_id()), "{answer}");
    assert_eq!(chain_signer(&a, "gamma"), Some(kg.key_id()));
    assert!(a.state().leadership.rollback_detected().is_none());

    // acme's key is back, but at acme's place the sink holds a checkpoint signed with another
    // key, which acme's keys do not verify: whether acme's chain was lost cannot be told,
    // reference required or not, so neither a tenants reload nor acme's keys reload puts its
    // keys in force. delta's key is back too, and its chain is judged beside acme's: the same
    // tenants reload puts delta's keys in force.
    db.write_key("acme", &ka);
    db.write_key("delta", &kd);
    reference.plant("acme", &kg, 13);
    reload_tenants_on(&a).await.unwrap();
    let entry = a.state().tenants().tenant_keys("acme").unwrap();
    let err = entry.keys().unwrap_err();
    assert_eq!(err.code(), "tenant_chain_unjudged", "{err}");
    assert!(err.to_string().contains("does not verify"), "{err}");
    assert_eq!(chain_signer(&a, "acme"), None);
    assert_eq!(chain_signer(&a, "delta"), Some(kd.key_id()));
    let e = reload_in_term(&a, "acme", Default::default())
        .await
        .unwrap_err();
    assert_eq!(e.stable_code(), "tenant_chain_unjudged", "{e:?}");
    // The cause is in the server log only: it may be the store's or the sink's own text.
    assert!(!e.detail.contains("does not verify"), "{e:?}");
    assert!(!e.detail.contains(&kg.key_id()), "{e:?}");
    assert_eq!(chain_signer(&a, "acme"), None);
    assert!(a.state().leadership.rollback_detected().is_none());

    // The sink holds a checkpoint of acme's chain signed with acme's key, which the database
    // does not hold: judged at the tenants reload, or at acme's keys reload, a rollback. The node
    // keeps it, steps down and gives the lease up, so the reload writes nothing, no `deny` into
    // acme's chain either, and ends as `audit_rollback_detected`; acme still has no keys, and the
    // standby takes the lead. The other reload, admitted in the term the node served, says the
    // same before it reads anything.
    let (term, epoch) = a.state().leadership.serving().expect("a serves");
    reference.plant("acme", &ka, 13);
    let admitted = crate::cluster::Scope::Term { term, epoch };
    for of_tenants in [required, !required] {
        let state = Arc::clone(a.state());
        let who = crate::operators::AdminIdentity::legacy();
        let e = crate::cluster::scoped(Some(admitted), async move {
            if of_tenants {
                let all =
                    super::admin::reload_tenants(axum::extract::State(state), axum::Extension(who));
                return all.await.map(|_| ()).unwrap_err();
            }
            let one = crate::tenancy::key_reload::reload_tenant_keys(
                &state,
                "acme",
                who,
                Default::default(),
            );
            one.await.map(|_| ()).unwrap_err()
        })
        .await;
        assert_eq!(
            e.stable_code(),
            "audit_rollback_detected",
            "{of_tenants} {e:?}"
        );
        let leadership = &a.state().leadership;
        let why = leadership.rollback_detected().expect("it is kept");
        assert!(why.contains("tenant `acme`"), "{why}");
        let acme = a.state().tenants().tenant_keys("acme");
        assert!(acme.is_some_and(|k| k.keys().is_err()));
        assert_eq!(chain_signer(&a, "acme"), None);
        assert_eq!(chain_signer(&a, "gamma"), Some(kg.key_id()));
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Role::Leader { .. } = b.tick().await {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the node that found the rollback still holds the lease"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A tenant whose key file is missing at start gets a key made for it; when the sink already
/// holds a checkpoint at its place, the new key does not verify it, so the chain cannot be
/// judged and the tenant is held with no keys, reference required or not: a chain the
/// database lost is never served under a key made after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_made_at_start_does_not_serve_a_chain_the_sink_already_holds() {
    for required in [true, false] {
        let Some(db) =
            Db::new("a_key_made_at_start_does_not_serve_a_chain_the_sink_already_holds").await
        else {
            return;
        };
        let (reference, _sink, url) = Reference::start().await;
        db.write_tenant("acme", "display_name = \"Same\"\n");
        db.write_tenant("beta", "display_name = \"Same\"\n");
        db.write_key("beta", &new_key());
        // The key acme's chain was signed with is gone; a checkpoint of it is in the sink.
        reference.plant("acme", &new_key(), 13);
        let a = db.start_with("a", &url, required).await.expect("a starts");
        assert!(db
            .keys()
            .join("acme")
            .join(super::keys::SIGNING_FILE)
            .exists());
        let entry = a.state().tenants().tenant_keys("acme").unwrap();
        let err = entry.keys().unwrap_err();
        assert_eq!(
            err.code(),
            "tenant_chain_unjudged",
            "required {required}: {err}"
        );
        assert_eq!(chain_signer(&a, "acme"), None);
        assert!(chain_signer(&a, "beta").is_some());
        let metrics = a.state().metrics.render();
        assert!(
            metrics.contains("attenuo_cluster_rollback_unjudged_total"),
            "{metrics}"
        );
    }
}

/// A takeover judges a tenant's chain under the keys it reads before they go in force, when
/// they differ from the keys the chain was judged under at the takeover's check: a key rotated
/// on the old leader, whose checkpoints only the new key verifies. The standby's check holds
/// the tenant (its keys from its start do not verify), and the re-read judges it under the new
/// keys: a chain the database lost is a rollback; a chain that is whole is served with the
/// new key. Reference required or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_judges_a_chain_under_keys_rotated_on_the_old_leader() {
    for required in [true, false] {
        for lost in [false, true] {
            let Some(db) =
                Db::new("a_takeover_judges_a_chain_under_keys_rotated_on_the_old_leader").await
            else {
                return;
            };
            let (reference, _sink, url) = Reference::start().await;
            db.write_tenant("acme", "display_name = \"Same\"\n");
            let ka = new_key();
            db.write_key("acme", &ka);
            let a = db.start_with("a", &url, required).await.expect("a starts");
            assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
            let b = db.start_with("b", &url, required).await.expect("b starts");
            assert_eq!(b.tick().await, Role::Standby);
            assert_eq!(a.ready().await, Some(1));
            // acme's key rotates on the old leader: k2 signs, ka is retired.
            let k2 = new_key();
            let dir = db.keys().join("acme");
            std::fs::create_dir_all(dir.join(super::keys::PREVIOUS_DIR)).unwrap();
            std::fs::write(
                dir.join(super::keys::PREVIOUS_DIR).join("1.pem"),
                ka.private_key_pem(),
            )
            .unwrap();
            std::fs::write(dir.join(super::keys::SIGNING_FILE), k2.private_key_pem()).unwrap();
            reload_in_term(&a, "acme", Default::default())
                .await
                .unwrap();
            assert_eq!(signing_kid(&a, "acme"), k2.key_id());
            assert_eq!(
                signing_kid(&b, "acme"),
                ka.key_id(),
                "the standby read nothing"
            );
            // A checkpoint of acme's chain signed with k2 that the database does not hold.
            if lost {
                reference.plant("acme", &k2, 13);
            }
            drop(a);
            db.run_out();
            assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
            if lost {
                let deadline = Instant::now() + Duration::from_secs(30);
                while b.state().leadership.rollback_detected().is_none()
                    && Instant::now() < deadline
                {
                    let _ = b.ready().await;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let why = b
                    .state()
                    .leadership
                    .rollback_detected()
                    .expect("the takeover served a chain judged under other keys");
                assert!(why.contains("tenant `acme`"), "required {required}: {why}");
                assert_eq!(b.ready().await, None, "b serves");
            } else {
                assert!(
                    b.eventually_serving().await.is_some(),
                    "required {required}"
                );
                assert_eq!(signing_kid(&b, "acme"), k2.key_id());
                assert_eq!(chain_signer(&b, "acme"), Some(k2.key_id()));
            }
        }
    }
}

/// A tenant's key is rotated on the leader, and the leader signs the tenant's chain under the
/// new key and ships that checkpoint before it stops. The standby holds the old key from its
/// start: it judges the chain, and the checkpoint row the database holds, under the key it
/// reads at its takeover. The chain is whole, so it is no rollback, and the tenant is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_finds_no_rollback_after_a_tenants_new_key_signed_its_chain() {
    let test = "a_takeover_finds_no_rollback_after_a_tenants_new_key_signed_its_chain";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "display_name = \"Same\"\n");
    let old = new_key();
    db.write_key("acme", &old);
    let a = db.start("a", &url).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    let b = db.start("b", &url).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let new = new_key();
    let dir = db.keys().join("acme");
    std::fs::create_dir_all(dir.join(super::keys::PREVIOUS_DIR)).unwrap();
    std::fs::rename(
        dir.join(super::keys::SIGNING_FILE),
        dir.join(super::keys::PREVIOUS_DIR).join("1.pem"),
    )
    .unwrap();
    std::fs::write(dir.join(super::keys::SIGNING_FILE), new.private_key_pem()).unwrap();
    reload_in_term(&a, "acme", Default::default())
        .await
        .unwrap();
    timer_run(&a).await;
    let head = chain_head_on(&a, "acme").await;
    delivered_on(&a, "acme", head.seq).await;
    let sent = reference.got.lock().unwrap().iter().any(|b| {
        let text = String::from_utf8_lossy(b);
        text.contains("\"acme\"") && text.contains(&new.key_id())
    });
    assert!(sent, "the sink holds no checkpoint of acme by the new key");
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    let served = b.eventually_serving().await;
    let found = b.state().leadership.rollback_detected();
    assert!(found.is_none(), "{found:?}");
    assert!(served.is_some(), "b did not take over");
    assert_eq!(chain_signer(&b, "acme"), Some(new.key_id()));
}

/// A takeover holds a tenant whose chain it cannot judge under the keys it reads again, before
/// they go in force, though its own full check passed under the keys the node started with:
/// the old leader rotated acme to a key that drops the one the sink's checkpoint is signed
/// with (`dropped`), so the new keys cannot verify it. And it holds a tenant its full check
/// held, though its keys did not change: the sink's checkpoint at acme's place is signed by a
/// key acme never had (`foreign`). In both the node serves, and acme has no keys and runs no
/// notifier.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_holds_a_chain_it_cannot_judge_under_the_keys_it_reads_again() {
    for required in [true, false] {
        for dropped in [true, false] {
            let Some(db) =
                Db::new("a_takeover_holds_a_chain_it_cannot_judge_under_the_keys_it_reads_again")
                    .await
            else {
                return;
            };
            let (reference, _sink, url) = Reference::start().await;
            // acme names a notifier: a held tenant runs none.
            let dir = db.tenants().join("acme");
            std::fs::create_dir_all(&dir).unwrap();
            let secret = dir.join("approvals.secret");
            std::fs::write(
                &secret,
                format!("acme-approvals-signing-{}", "q".repeat(24)),
            )
            .unwrap();
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            db.write_tenant(
                "acme",
                "[approvals.notify]\nurl = \"https://10.0.0.1/hook\"\n\
                 secret_path = \"approvals.secret\"\n",
            );
            let ka = new_key();
            db.write_key("acme", &ka);
            let a = db.start_with("a", &url, required).await.expect("a starts");
            assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
            let b = db.start_with("b", &url, required).await.expect("b starts");
            assert_eq!(b.tick().await, Role::Standby);
            assert_eq!(a.ready().await, Some(1));
            let k2 = new_key();
            if dropped {
                // k2 alone signs: ka is dropped, its record written in acme's chain.
                db.write_key("acme", &k2);
                reload_in_term(&a, "acme", every_flag()).await.unwrap();
                assert_eq!(signing_kid(&a, "acme"), k2.key_id());
                // The sink's checkpoint of that head, signed with ka: the full check judges it
                // under ka, which b started with, and finds nothing wrong.
                let head = chain_head_on(&a, "acme").await;
                reference.plant_at("acme", &ka, head.seq, &head.entry_hash);
            } else {
                reference.plant("acme", &new_key(), 1);
            }
            drop(a);
            db.run_out();
            assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
            assert!(
                b.eventually_serving().await.is_some(),
                "required {required}, dropped {dropped}"
            );
            assert!(
                b.state().leadership.rollback_detected().is_none(),
                "required {required}, dropped {dropped}"
            );
            let entry = b.state().tenants().tenant_keys("acme").unwrap();
            assert!(
                matches!(entry.keys(), Err(super::keys::KeyLoadError::Unjudged(_))),
                "required {required}, dropped {dropped}: {:?}",
                entry.keys().map(|k| k.issuer.key_id())
            );
            assert_eq!(chain_signer(&b, "acme"), None);
            assert!(
                b.state().tenants().workers_of("acme").is_none(),
                "required {required}, dropped {dropped}: a held tenant runs its notifier"
            );
            // Held, acme keeps the digest of the keys it read, which its files give: the
            // digests b recorded at its promotion say so.
            let read = digest_of(if dropped { &k2 } else { &ka });
            let Err(super::keys::KeyLoadError::Unjudged(held)) = entry.keys() else {
                unreachable!("held, as checked above");
            };
            assert_eq!(held.read_digest(), Some(read.as_str()));
            assert_eq!(
                in_force_on(&db).await["tenant-keys:acme"],
                json!(read),
                "required {required}, dropped {dropped}"
            );
        }
    }
}

/// A tenant that is held for what the sink showed of its chain is not given its keys by a
/// sink that gives no answer afterwards, also where no reference is required: not at the same
/// takeover's re-read of the keys, not at the first takeover after a start that held it, and
/// not at a tenants reload. A reload in which the sink answers gives them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_sink_gives_no_held_tenant_its_keys() {
    for at_start in [false, true] {
        let Some(db) = Db::new("a_silent_sink_gives_no_held_tenant_its_keys").await else {
            return;
        };
        let (reference, _sink, url) = Reference::start().await;
        db.write_tenant("acme", "");
        db.write_key("acme", &new_key());
        let a = db.start_with("a", &url, false).await.expect("a starts");
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(a.ready().await, Some(1));
        if at_start {
            reference.plant_then_no_answer("acme");
        }
        let b = db.start_with("b", &url, false).await.expect("b starts");
        assert_eq!(b.tick().await, Role::Standby);
        if !at_start {
            reference.plant_then_no_answer("acme");
        }
        drop(a);
        db.run_out();
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
        assert!(b.eventually_serving().await.is_some(), "{at_start}");
        let held = |b: &Node| {
            let entry = b.state().tenants().tenant_keys("acme").unwrap();
            let held = matches!(entry.keys(), Err(super::keys::KeyLoadError::Unjudged(_)));
            assert!(held || entry.keys().is_ok(), "{at_start}");
            held
        };
        assert!(reference.first.lock().unwrap().is_empty(), "{at_start}");
        assert!(held(&b), "{at_start}: after the takeover");
        reload_tenants_on(&b).await.unwrap();
        assert!(held(&b), "{at_start}: after a reload");
        reference.planted.lock().unwrap().clear();
        reload_tenants_on(&b).await.unwrap();
        assert!(!held(&b), "{at_start}: the sink answered");
    }
}

/// One tenant's chain that a silent sink gives no answer for does not keep the node from
/// renewing for good. acme's keys changed since the sink showed a checkpoint of its chain that
/// did not verify: `SILENT_RUNS` ticks of the reconnected leader fail and hold nothing, the
/// next one holds acme and says why, and the one after that renews. acme gets its keys back
/// only from a reload in which the sink answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_sink_holds_one_tenant_and_not_the_node() {
    let Some(db) = Db::new("a_silent_sink_holds_one_tenant_and_not_the_node").await else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    for name in ["acme", "beta"] {
        db.write_tenant(name, "");
        db.write_key(name, &new_key());
    }
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    a.state().leadership.pause_ticks(true);
    let check = Arc::clone(a.state().leadership.full_check().unwrap());
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let old = crate::issuer_keys::IssuerKeys::new(new_key()).unwrap();
    check.await_answer(
        &acme,
        &old.checkpoint_keys,
        "its checkpoint did not verify".into(),
    );
    reference
        .planted
        .lock()
        .unwrap()
        .insert("acme".into(), b"not a checkpoint".to_vec());
    let held = || {
        let entry = a.state().tenants().tenant_keys("acme").unwrap();
        matches!(entry.keys(), Err(super::keys::KeyLoadError::Unjudged(_)))
            && chain_signer(&a, "acme").is_none()
            && chain_trust_is_empty(&a, "acme")
    };
    a.reopen_lease().await;
    for run in 0..=crate::rollback::SILENT_RUNS {
        assert!(!held(), "{run}");
        let why = a.try_tick().await.unwrap_err();
        assert!(why.contains("tenant `acme`"), "{run}: {why}");
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    while !held() {
        assert!(Instant::now() < deadline, "acme is not held");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // The hold shows its reason, and the readiness that `GET /admin/tenants` lists says held.
    let why = match a.state().tenants().tenant_keys("acme").unwrap().keys() {
        Err(e) => e.to_string(),
        Ok(_) => panic!("acme is held"),
    };
    assert!(why.contains("gives no answer for it now"), "{why}");
    let ready = super::readiness::of(a.state(), "acme", super::readiness::HeadRead::Answered);
    assert_eq!(ready.json()["checks"]["keys"], "held");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(chain_signer(&a, "beta").is_some());

    reload_tenants_on(&a).await.unwrap();
    assert!(held(), "a silent sink gives no keys back");
    reference.planted.lock().unwrap().clear();
    reload_tenants_on(&a).await.unwrap();
    assert!(!held() && chain_signer(&a, "acme").is_some());
}

/// On `node`, once: the full check runs as at a reconnect in the next step named `at`
/// ([`crate::tenancy::Tenancy::before_keyring_lock`]), after it judged the chains, and passes
/// `acme` with no key. In a tenants reload it runs as late as it can, right before the chains
/// get their keys.
fn reconnect_before_the_keys_go_in(node: &Node, at: &'static str) {
    let check = Arc::clone(node.state().leadership.full_check().unwrap());
    let weak = Arc::downgrade(node.state());
    let once = std::sync::atomic::AtomicBool::new(true);
    let run = Arc::new(move || {
        let state = weak.upgrade().unwrap();
        let acme = attenuo_core::TenantId::parse("acme").unwrap();
        assert!(state
            .unscoped_audit()
            .chain_trust(&acme)
            .kids()
            .next()
            .is_none());
        let run = check.run(crate::rollback::When::Reconnect);
        assert!(run.is_ok(), "{run:?}");
    });
    let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
        if name != at || !once.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let run = Arc::clone(&run);
        if at == super::admin::RELOAD_TOOL {
            super::before_keys_in_force(Box::new(move |_| run()));
        } else {
            run();
        }
    });
    let tenancy = node.state().tenancy().unwrap();
    *tenancy.before_keyring_lock.lock().unwrap() = Some(hook);
}

/// Keys go in force only when no run of the full check began after their chain was judged: a
/// run at a reconnect, where the database may be another one, passes a chain that has no key
/// at that moment. A tenants reload and the tenant's own keys reload hold the tenant, and the
/// next reload judges its chain again and gives it its keys. A takeover is refused, and the
/// next attempt passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keys_judged_before_a_reconnects_run_do_not_go_in_force() {
    let Some(db) = Db::new("keys_judged_before_a_reconnects_run_do_not_go_in_force").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    for name in ["acme", "beta"] {
        db.write_tenant(name, "");
    }
    let (ka, kb) = (new_key(), new_key());
    db.write_key("acme", &ka);
    db.write_key("beta", &kb);
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    let hold_acme = || {
        let acme = attenuo_core::TenantId::parse("acme").unwrap();
        let held = std::collections::BTreeMap::from([(acme, "a test".to_owned())]);
        super::hold_tenants(b.state(), held);
        assert_eq!(chain_signer(&b, "acme"), None);
    };

    // b holds acme when it takes over. The first attempt fails, the next one gives acme its
    // keys.
    hold_acme();
    reconnect_before_the_keys_go_in(&b, super::admin::RELOAD_TOOL);
    drop(a);
    db.run_out();
    assert!(matches!(b.tick().await, Role::Leader { .. }));
    assert_eq!(b.ready().await, None);
    b.refused_to_lead_for("must be judged once more");
    assert_eq!(chain_signer(&b, "acme"), None);
    let deadline = Instant::now() + Duration::from_secs(30);
    while b.eventually_serving().await.is_none() {
        assert!(Instant::now() < deadline, "b does not serve");
        b.tick().await;
    }
    assert_eq!(chain_signer(&b, "acme"), Some(ka.key_id()));

    for reload in ["tenants", "keys"] {
        hold_acme();
        let at = if reload == "tenants" {
            super::admin::RELOAD_TOOL
        } else {
            "acme"
        };
        reconnect_before_the_keys_go_in(&b, at);
        if reload == "tenants" {
            let answer = reload_tenants_on(&b).await.unwrap();
            assert_eq!(
                answer["held"],
                json!([{ "name": "acme", "code": "tenant_chain_unjudged" }]),
                "{answer}"
            );
        } else {
            let e = reload_in_term(&b, "acme", Default::default())
                .await
                .unwrap_err();
            assert_eq!(e.stable_code(), "tenant_chain_unjudged", "{e:?}");
        }
        let why = match b.state().tenants().tenant_keys("acme").unwrap().keys() {
            Err(e) => e.to_string(),
            Ok(_) => panic!("{reload}: acme is held"),
        };
        assert!(
            why.contains("after its audit chain was judged"),
            "{reload}: {why}"
        );
        assert_eq!(chain_signer(&b, "acme"), None, "{reload}");
        assert!(chain_trust_is_empty(&b, "acme"), "{reload}");
        assert_eq!(chain_signer(&b, "beta"), Some(kb.key_id()), "{reload}");

        if reload == "tenants" {
            reload_tenants_on(&b).await.unwrap();
        } else {
            reload_in_term(&b, "acme", Default::default())
                .await
                .unwrap();
        }
        assert_eq!(chain_signer(&b, "acme"), Some(ka.key_id()), "{reload}");
    }
}

/// The keys digest of key files that hold `key` alone.
fn digest_of(key: &attenuo_token::Issuer) -> String {
    let copy =
        attenuo_token::Issuer::from_pem(key.config().clone(), &key.private_key_pem()).unwrap();
    crate::cluster_status::keys_digest(&crate::issuer_keys::IssuerKeys::new(copy).unwrap())
}

/// The head of `tenant`'s chain on `node`, read in the term it serves.
async fn chain_head_on(node: &Node, tenant: &str) -> attenuo_audit::AuditEntry {
    let state = Arc::clone(node.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    let tenant = attenuo_core::TenantId::parse(tenant).unwrap();
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move { state.unscoped_audit().chain_head(&tenant) },
    )
    .await
    .unwrap()
    .expect("the chain has entries")
}

/// A reconnect of the lease's database connection that cannot judge a tenant's chain under
/// the keys the node holds holds that tenant, not the node. The leader rotates acme (k2
/// signs, ka retired) and the sink's newest checkpoint of acme's chain is signed with k2; the
/// standby b still holds ka. b's lease reconnects: the tick that runs the check starts the
/// hold and fails (b renews nothing), b holds acme (no keys, no chain signer), the next tick
/// passes, b can take over, and its takeover judges acme's chain under k2 and serves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_holds_a_tenant_it_cannot_judge_not_the_node() {
    for required in [true, false] {
        let Some(db) = Db::new("a_reconnect_holds_a_tenant_it_cannot_judge_not_the_node").await
        else {
            return;
        };
        let (reference, _sink, url) = Reference::start().await;
        db.write_tenant("acme", "display_name = \"Same\"\n");
        let ka = new_key();
        db.write_key("acme", &ka);
        let a = db.start_with("a", &url, required).await.expect("a starts");
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        let b = db.start_with("b", &url, required).await.expect("b starts");
        assert_eq!(b.tick().await, Role::Standby);
        assert_eq!(a.ready().await, Some(1));
        let k2 = new_key();
        let dir = db.keys().join("acme");
        std::fs::create_dir_all(dir.join(super::keys::PREVIOUS_DIR)).unwrap();
        std::fs::write(
            dir.join(super::keys::PREVIOUS_DIR).join("1.pem"),
            ka.private_key_pem(),
        )
        .unwrap();
        std::fs::write(dir.join(super::keys::SIGNING_FILE), k2.private_key_pem()).unwrap();
        reload_in_term(&a, "acme", Default::default())
            .await
            .unwrap();
        let head = chain_head_on(&a, "acme").await;
        reference.plant_at("acme", &k2, head.seq, &head.entry_hash);

        // b's own lease thread ticks on its timer too: paused, so that the tick after the
        // reconnect is this test's, not one that ran first (under load it may).
        b.state().leadership.pause_ticks(true);
        let state = Arc::clone(b.state());
        tokio::task::spawn_blocking(move || {
            state
                .leadership
                .with_lease_for_tests(|l| l.reconnect_from_timeline_for_tests(None))
        })
        .await
        .unwrap()
        .expect("b's lease runs");
        let out = b.try_tick().await;
        b.state().leadership.pause_ticks(false);
        let Err(why) = &out else {
            panic!("required {required}: {out:?}");
        };
        assert!(why.contains("renews nothing"), "{why}");
        assert!(why.contains("held with no keys"), "{why}");
        // The hold runs on a task of its own: its keys go first, then its chain's signer,
        // then its chain's trust. The check's next run reads the trust, so the wait is for
        // all three: a tick between the signer and the trust would still find keys.
        let deadline = Instant::now() + Duration::from_secs(30);
        while b
            .state()
            .tenants()
            .tenant_keys("acme")
            .is_some_and(|k| k.keys().is_ok())
            || chain_signer(&b, "acme").is_some()
            || !chain_trust_is_empty(&b, "acme")
        {
            assert!(
                Instant::now() < deadline,
                "required {required}: acme not held"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let err = b.state().tenants().tenant_keys("acme").unwrap();
        assert_eq!(
            err.keys().unwrap_err().code(),
            "tenant_chain_unjudged",
            "required {required}"
        );
        assert_eq!(chain_signer(&b, "acme"), None, "required {required}");
        assert!(b.state().leadership.rollback_detected().is_none());
        assert_eq!(b.tick().await, Role::Standby, "required {required}");

        drop(a);
        db.run_out();
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
        assert!(
            b.eventually_serving().await.is_some(),
            "required {required}"
        );
        assert_eq!(signing_kid(&b, "acme"), k2.key_id(), "required {required}");
        assert_eq!(
            chain_signer(&b, "acme"),
            Some(k2.key_id()),
            "required {required}"
        );
    }
}

/// On Postgres a tenant's keys reload never drops a key while the newest checkpoint of the
/// tenant's chain in the sink does not verify under the new keys, `allow_drop_audit_key` or
/// not: the chain could not be judged at the next takeover, restart or reconnect, and the
/// tenant, held with no keys, could never ship a checkpoint under its new key. Once a
/// checkpoint signed with a key that stays is in the sink, the drop goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_reload_keeps_the_key_the_sinks_checkpoint_is_signed_with() {
    let Some(db) = Db::new("a_keys_reload_keeps_the_key_the_sinks_checkpoint_is_signed_with").await
    else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "display_name = \"Same\"\n");
    let ka = new_key();
    db.write_key("acme", &ka);
    let a = db.start_with("a", &url, true).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    // k2 signs, ka retired: nothing dropped.
    let k2 = new_key();
    let dir = db.keys().join("acme");
    let prev = dir.join(super::keys::PREVIOUS_DIR);
    std::fs::create_dir_all(&prev).unwrap();
    std::fs::write(prev.join("1.pem"), ka.private_key_pem()).unwrap();
    std::fs::write(dir.join(super::keys::SIGNING_FILE), k2.private_key_pem()).unwrap();
    reload_in_term(&a, "acme", Default::default())
        .await
        .unwrap();
    let head = chain_head_on(&a, "acme").await;
    reference.plant_at("acme", &ka, head.seq, &head.entry_hash);
    // ka dropped while the sink's checkpoint is signed with it: refused, flags or not.
    std::fs::remove_dir_all(&prev).unwrap();
    for opts in [Default::default(), drop_both()] {
        let e = reload_in_term(&a, "acme", opts).await.unwrap_err();
        assert_eq!(e.stable_code(), "keys_reload_drops_reference_key", "{e:?}");
    }
    let kids = super::keys::kids_of(
        &a.state()
            .tenants()
            .tenant_keys("acme")
            .unwrap()
            .keys()
            .unwrap(),
    );
    assert!(kids.contains(&ka.key_id()), "{kids:?}");
    // A checkpoint signed with k2 reached the sink: the drop goes through, once every
    // checkpoint signed with ka is delivered (until then the sink's queue may still ship one).
    reference.plant_at("acme", &k2, head.seq, &head.entry_hash);
    let deadline = Instant::now() + Duration::from_secs(30);
    // Where ka signed a checkpoint the store still holds, the drop then needs the flag of a key
    // that must go at once too.
    loop {
        let e = match reload_in_term(&a, "acme", drop_both()).await {
            Ok(_) => break,
            Err(e) => e,
        };
        if e.stable_code() == "keys_reload_drops_audit_key" {
            let out = reload_in_term(&a, "acme", every_flag()).await.unwrap();
            assert_eq!(out["held"], json!(false), "{out}");
            break;
        }
        assert_eq!(e.stable_code(), "keys_reload_drops_reference_key", "{e:?}");
        assert!(Instant::now() < deadline, "{e:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let kids = super::keys::kids_of(
        &a.state()
            .tenants()
            .tenant_keys("acme")
            .unwrap()
            .keys()
            .unwrap(),
    );
    assert!(!kids.contains(&ka.key_id()), "{kids:?}");
}

/// A checkpoint of the chain signed with the key a reload would drop, and not yet delivered,
/// would still be shipped as it was signed: the drop is refused, with `allow_drop_audit_key`,
/// though the sink's newest checkpoint verifies under the keys that stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_reload_keeps_a_key_that_signed_a_checkpoint_not_yet_delivered() {
    let Some(db) =
        Db::new("a_keys_reload_keeps_a_key_that_signed_a_checkpoint_not_yet_delivered").await
    else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "display_name = \"Same\"\n");
    let ka = new_key();
    db.write_key("acme", &ka);
    let a = db.start_with("a", &url, true).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    // The sink takes nothing from now on; a reload with the same keys moves the head, and ka
    // signs a checkpoint of it that is not delivered.
    reference
        .refuse
        .store(true, std::sync::atomic::Ordering::SeqCst);
    reload_in_term(&a, "acme", Default::default())
        .await
        .unwrap();
    let state = Arc::clone(a.state());
    let (term, epoch) = state.leadership.serving().expect("a serves");
    let signed = crate::cluster::scoped(Some(crate::cluster::Scope::Term { term, epoch }), {
        let state = Arc::clone(&state);
        async move {
            state
                .blocking(|s| {
                    s.unscoped_audit().chain_checkpoint_signed(
                        &attenuo_core::TenantId::parse("acme").unwrap(),
                        time::OffsetDateTime::now_utc(),
                    )
                })
                .await
        }
    })
    .await
    .unwrap();
    assert_eq!(signed.kid, ka.key_id());
    // k2 signs, ka retired, and the sink's newest checkpoint is signed with k2.
    let k2 = new_key();
    let dir = db.keys().join("acme");
    let prev = dir.join(super::keys::PREVIOUS_DIR);
    std::fs::create_dir_all(&prev).unwrap();
    std::fs::write(prev.join("1.pem"), ka.private_key_pem()).unwrap();
    std::fs::write(dir.join(super::keys::SIGNING_FILE), k2.private_key_pem()).unwrap();
    reload_in_term(&a, "acme", Default::default())
        .await
        .unwrap();
    let head = chain_head_on(&a, "acme").await;
    reference.plant_at("acme", &k2, head.seq, &head.entry_hash);
    // ka dropped: refused with `allow_drop_audit_key`, naming the checkpoint not yet
    // delivered.
    std::fs::remove_dir_all(&prev).unwrap();
    for current in [false, true] {
        let opts = crate::tenancy::key_reload::TenantKeysReloadBody {
            allow_drop_current: current,
            allow_drop_audit_key: true,
            ..Default::default()
        };
        let e = reload_in_term(&a, "acme", opts).await.unwrap_err();
        assert_eq!(e.stable_code(), "keys_reload_drops_reference_key", "{e:?}");
        let body = format!("{e:?}");
        assert!(body.contains("not yet delivered"), "{body}");
    }
    let kids = super::keys::kids_of(
        &a.state()
            .tenants()
            .tenant_keys("acme")
            .unwrap()
            .keys()
            .unwrap(),
    );
    assert!(kids.contains(&ka.key_id()), "{kids:?}");
}

/// The checkpoint of a tenant's chain that the sink holds is the database's own, and the
/// tenant's chain has no key, or an older one, on the node that judges it: a tenant turned off
/// and on again, and a standby whose key files changed since it started. The chain is judged
/// under the keys it is about to be given, the rows of the database too, so it is no rollback:
/// the tenant is served again, and the node goes on leading.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chain_with_no_key_yet_is_not_taken_for_a_rolled_back_one() {
    let Some(db) = Db::new("a_chain_with_no_key_yet_is_not_taken_for_a_rolled_back_one").await
    else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "");
    let ka = new_key();
    db.write_key("acme", &ka);
    let a = db.start_with("a", &url, true).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let b = db.start_with("b", &url, true).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    // A checkpoint of acme's chain, made by `node` and signed with `key`, reaches the sink.
    let ship = async |node: &Node, key: &attenuo_token::Issuer| {
        reload_in_term(node, "acme", Default::default())
            .await
            .unwrap();
        let state = Arc::clone(node.state());
        let (term, epoch) = state.leadership.serving().expect("the node serves");
        let signed = crate::cluster::scoped(
            Some(crate::cluster::Scope::Term { term, epoch }),
            async move {
                state
                    .blocking(|s| {
                        s.unscoped_audit().chain_checkpoint_signed(
                            &attenuo_core::TenantId::parse("acme").unwrap(),
                            time::OffsetDateTime::now_utc(),
                        )
                    })
                    .await
            },
        )
        .await
        .unwrap();
        assert_eq!(signed.kid, key.key_id());
        let shipped = attenuo_audit::ShippedCheckpoint::new(&signed, None);
        reference
            .planted
            .lock()
            .unwrap()
            .insert("acme".into(), shipped.to_canonical_json());
    };
    ship(&a, &ka).await;
    db.write_tenant("acme", "enabled = false\n");
    reload_tenants_on(&a).await.unwrap();
    assert_eq!(chain_signer(&a, "acme"), None);
    db.write_tenant("acme", "");
    let answer = reload_tenants_on(&a).await.unwrap();
    assert_eq!(answer["held"], json!([]), "{answer}");
    assert_eq!(chain_signer(&a, "acme"), Some(ka.key_id()));
    assert_eq!(a.state().leadership.rollback_detected(), None);

    // a rotates acme to k2, and b still holds ka's chain when it takes over.
    let k2 = new_key();
    let dir = db.keys().join("acme");
    let prev = dir.join(super::keys::PREVIOUS_DIR);
    std::fs::create_dir_all(&prev).unwrap();
    std::fs::write(prev.join("1.pem"), ka.private_key_pem()).unwrap();
    std::fs::write(dir.join(super::keys::SIGNING_FILE), k2.private_key_pem()).unwrap();
    ship(&a, &k2).await;
    assert_eq!(chain_signer(&b, "acme"), Some(ka.key_id()));
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert!(b.eventually_serving().await.is_some());
    assert_eq!(b.state().leadership.rollback_detected(), None);
    assert_eq!(chain_signer(&b, "acme"), Some(k2.key_id()));
}

/// A key that must go at once (a stolen one) while the sink is down: without
/// `allow_hold_unjudged` the drop is refused (`keys_reload_drops_reference_key`, whose answer
/// says the sink could not be read and names no host); with it the key goes, trusted no more,
/// and the tenant is held with no keys and no chain key. It gets keys back only through a
/// tenants reload that judges its chain, once the sink can be read again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_reload_can_drop_a_key_and_hold_the_tenant_while_the_sink_is_down() {
    for required in [true, false] {
        drop_a_key_while_the_sink_is_down(required).await;
    }
}

async fn drop_a_key_while_the_sink_is_down(required: bool) {
    let Some(db) =
        Db::new("a_keys_reload_can_drop_a_key_and_hold_the_tenant_while_the_sink_is_down").await
    else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "display_name = \"Same\"\n");
    let ka = new_key();
    db.write_key("acme", &ka);
    let a = db.start_with("a", &url, required).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    // k2 signs, ka retired.
    let k2 = new_key();
    let dir = db.keys().join("acme");
    let prev = dir.join(super::keys::PREVIOUS_DIR);
    std::fs::create_dir_all(&prev).unwrap();
    std::fs::write(prev.join("1.pem"), ka.private_key_pem()).unwrap();
    std::fs::write(dir.join(super::keys::SIGNING_FILE), k2.private_key_pem()).unwrap();
    reload_in_term(&a, "acme", Default::default())
        .await
        .unwrap();
    // The sink goes down and ka must go.
    reference
        .down
        .store(true, std::sync::atomic::Ordering::SeqCst);
    std::fs::remove_dir_all(&prev).unwrap();
    let opts = |hold| crate::tenancy::key_reload::TenantKeysReloadBody {
        allow_drop_audit_key: true,
        allow_hold_unjudged: hold,
        ..Default::default()
    };
    let e = reload_in_term(&a, "acme", opts(false)).await.unwrap_err();
    assert_eq!(e.stable_code(), "keys_reload_drops_reference_key", "{e:?}");
    let body = format!("{e:?}");
    // Fixed text, with nothing of the sink's own error after it.
    assert!(
        body.contains("tenant `acme`: the sink could not be read. Keep"),
        "{body}"
    );
    assert!(body.contains("allow_hold_unjudged"), "{body}");
    let host = url.split('/').nth(2).unwrap();
    assert!(!body.contains(host), "{body}");
    assert_eq!(signing_kid(&a, "acme"), k2.key_id());

    let out = reload_in_term(&a, "acme", opts(true)).await.unwrap();
    assert_eq!(out["held"], true, "{out}");
    assert_eq!(out["removed"], json!([ka.key_id()]), "{out}");
    let entry = a.state().tenants().tenant_keys("acme").unwrap();
    assert_eq!(entry.keys().unwrap_err().code(), "tenant_chain_unjudged");
    // Held with the keys it read (k2 alone), in memory and in the digests in force.
    let Err(super::keys::KeyLoadError::Unjudged(held)) = entry.keys() else {
        unreachable!("held, as checked above");
    };
    assert_eq!(held.read_digest(), Some(digest_of(&k2).as_str()));
    assert_eq!(
        in_force_on(&db).await["tenant-keys:acme"],
        json!(digest_of(&k2))
    );
    assert_eq!(chain_signer(&a, "acme"), None);
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let trust = a.state().unscoped_audit().chain_trust(&acme);
    assert_eq!(trust.kids().count(), 0);

    // A tenants reload while the sink is still down judges nothing: acme stays held, also where
    // no reference is required.
    reload_tenants_on(&a).await.unwrap();
    let entry = a.state().tenants().tenant_keys("acme").unwrap();
    assert_eq!(entry.keys().unwrap_err().code(), "tenant_chain_unjudged");
    assert_eq!(chain_signer(&a, "acme"), None);

    // The sink is back with a checkpoint k2 signed: a tenants reload judges the chain under k2
    // and gives acme its keys, ka not among them.
    reference
        .down
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let head = chain_head_on(&a, "acme").await;
    reference.plant_at("acme", &k2, head.seq, &head.entry_hash);
    reload_tenants_on(&a).await.unwrap();
    let kids = super::keys::kids_of(
        &a.state()
            .tenants()
            .tenant_keys("acme")
            .unwrap()
            .keys()
            .unwrap(),
    );
    assert_eq!(kids, [k2.key_id()].into_iter().collect());
    assert_eq!(chain_signer(&a, "acme"), Some(k2.key_id()));
}

/// A takeover's full check judges the tenants registered now, not only those registered when
/// the node started: a tenant added by a tenants reload while the node led, whose chain the
/// database lost by the node's next takeover, is a rollback at that takeover, and the node
/// does not serve.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_judges_a_tenant_registered_after_the_start() {
    let Some(db) = Db::new("a_takeover_judges_a_tenant_registered_after_the_start").await else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "display_name = \"Same\"\n");
    db.write_key("acme", &new_key());
    let b = db.start("b", &url).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Leader { epoch: 1 });
    let a = db.start("a", &url).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Standby);
    assert_eq!(b.ready().await, Some(1));

    // gamma is added while b leads, and loaded there.
    let kg = new_key();
    db.write_tenant("gamma", "display_name = \"Same\"\n");
    db.write_key("gamma", &kg);
    reload_tenants_on(&b).await.unwrap();
    assert_eq!(chain_signer(&b, "gamma"), Some(kg.key_id()));

    // a takes over and serves.
    b.state().leadership.pause_ticks(true);
    db.run_out();
    assert_eq!(a.tick().await, Role::Leader { epoch: 2 });
    assert!(a.eventually_serving().await.is_some());

    // Then gamma's checkpoint is found in the sink and its chain is not in the database; b
    // takes over again.
    reference.plant("gamma", &kg, 13);
    a.state().leadership.pause_ticks(true);
    drop(a);
    db.run_out();
    b.state().leadership.pause_ticks(false);
    assert_eq!(b.tick().await, Role::Leader { epoch: 3 });
    let deadline = Instant::now() + Duration::from_secs(30);
    while b.state().leadership.rollback_detected().is_none() && Instant::now() < deadline {
        let _ = b.ready().await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let why = b
        .state()
        .leadership
        .rollback_detected()
        .expect("the takeover's check found nothing");
    assert!(why.contains("tenant `gamma`"), "{why}");
    assert_eq!(b.ready().await, None, "b serves");
}

impl Db {
    /// `sql`'s one count, read by the superuser of the tests (no row-level security).
    /// The import markers the store holds, by key.
    fn markers(&self) -> Vec<(String, String)> {
        let text = self
            .admin
            .with_raw_tx(|tx| {
                tx.value_text(
                    "SELECT coalesce(json_object_agg(key, value), '{}')::text FROM audit_meta \
                     WHERE left(key, 14) = 'tenant_import:'",
                )
            })
            .unwrap();
        let found: std::collections::BTreeMap<String, String> =
            serde_json::from_str(&text).unwrap();
        found.into_iter().collect()
    }

    fn count(&self, sql: &str) -> i64 {
        self.admin
            .with_raw_tx(|tx| tx.value_text(&format!("SELECT ({sql})::text")))
            .unwrap()
            .parse()
            .unwrap()
    }

    /// The platform chain's key file, which the takeover makes.
    fn platform_key(&self) -> std::path::PathBuf {
        self.keys().join("platform").join(super::keys::SIGNING_FILE)
    }

    /// `attenuo store enable-tenancy` on the schema, as its owner, with no node leading.
    async fn enable_now(&self) {
        self.enabled
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let owner = self.config.clone();
        tokio::task::spawn_blocking(move || {
            let ask = attenuo_audit::EnableCommand {
                operator: "test-operator".into(),
                dry_run: false,
                at: time::OffsetDateTime::now_utc(),
            };
            attenuo_audit::postgres::enable_tenancy(&owner, &ask).expect("enabled");
        })
        .await
        .unwrap();
    }
}

/// The store's tenancy state as `node` reads it.
fn tenancy_of(node: &Node) -> &'static str {
    node.state()
        .unscoped_audit()
        .tenancy_state()
        .unwrap()
        .as_str()
}

/// On Postgres the step that finishes turning tenancy on runs at the takeover, after the
/// rollback check and before the promotion: the first leader makes the platform key, puts it
/// on the platform chain and writes both records; the next leader writes nothing. A standby
/// whose platform key is gone steps down at its takeover, and a node whose platform chain is
/// behind its reference in the sink does not start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_finishes_turning_tenancy_on_before_its_promotion() {
    let Some(db) = Db::new("a_takeover_finishes_turning_tenancy_on_before_its_promotion").await
    else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    let a = db.start("a", &url).await.expect("a starts");
    assert_eq!(tenancy_of(&a), "pending");
    assert!(!db.platform_key().exists(), "made at the takeover only");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    assert_eq!(tenancy_of(&a), "enabled");
    let pem = std::fs::read_to_string(db.platform_key()).unwrap();
    let key = attenuo_token::Issuer::from_pem(
        crate::state::issuer_config(a.state().tenancy().unwrap().platform()).unwrap(),
        &pem,
    )
    .unwrap();
    let platform = attenuo_core::TenantId::platform();
    let audit = Arc::clone(a.state().unscoped_audit());
    assert_eq!(audit.chain_signer_kid(&platform), Some(key.key_id()));
    let p = audit.tenancy_state().unwrap().progress().unwrap().clone();
    assert_eq!(p.platform_kid(), Some(key.key_id().as_str()));
    // The step's records come before the promotion, which is the platform's: on the platform
    // chain right after its first record, and not on the default chain.
    let promotion = format!(
        "SELECT count(*) FROM tenant_audit WHERE tenant = 'platform' AND seq = 2 AND tool = '{}'",
        attenuo_audit::PROMOTE_TOOL
    );
    assert_eq!(
        db.count(&promotion),
        1,
        "the promotion is recorded after the step"
    );
    assert_eq!(
        db.count(&format!(
            "SELECT count(*) FROM audit WHERE tool = '{}'",
            attenuo_audit::PROMOTE_TOOL
        )),
        0
    );
    let platform_rows = format!(
        "SELECT count(*) FROM tenant_audit WHERE tenant = 'platform' AND tool = '{}'",
        attenuo_audit::enable::ENABLE_TOOL
    );
    assert_eq!(db.count(&platform_rows), 1);

    // The next leader writes nothing and signs the platform chain with the same key.
    let b = db.start("b", &url).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert!(b.eventually_serving().await.is_some());
    let audit = Arc::clone(b.state().unscoped_audit());
    assert_eq!(audit.chain_signer_kid(&platform), Some(key.key_id()));
    assert_eq!(db.count(&platform_rows), 1);
    assert_eq!(
        db.count("SELECT count(*) FROM audit WHERE record_json LIKE '%tenancy.enable%'"),
        1
    );

    // A standby whose platform key went after its start steps down at its takeover.
    let c = db.start("c", &url).await.expect("c starts");
    assert_eq!(c.tick().await, Role::Standby);
    std::fs::remove_file(db.platform_key()).unwrap();
    drop(b);
    db.run_out();
    assert_eq!(c.tick().await, Role::Leader { epoch: 3 });
    assert_eq!(
        c.ready().await,
        None,
        "a node without the platform key served"
    );
    assert!(!db.platform_key().exists(), "never made again");
    drop(c);
    std::fs::write(db.platform_key(), &pem).unwrap();

    // The sink comes to hold a checkpoint of the platform chain past its head while a
    // standby waits: its takeover judges the platform chain and finds a rollback.
    let d = db.start("d", &url).await.expect("d starts");
    db.run_out();
    assert_eq!(d.tick().await, Role::Leader { epoch: 4 });
    assert!(d.eventually_serving().await.is_some());
    // Started once `d` leads: its timer would else take the lease that ran out.
    let e = db.start("e", &url).await.expect("e starts");
    assert_eq!(e.tick().await, Role::Standby);
    reference.plant(attenuo_core::tenant::PLATFORM, &key, 13);
    drop(d);
    db.run_out();
    assert_eq!(e.tick().await, Role::Leader { epoch: 5 });
    assert_eq!(
        e.ready().await,
        None,
        "a node took over a rolled back chain"
    );
    drop(e);

    // And a start refuses it.
    db.run_out();
    let err = format!("{:#}", db.start("f", &url).await.err().expect("refused"));
    assert!(err.contains(crate::rollback::ROLLBACK_DETECTED), "{err}");
}

/// A takeover finishes turning tenancy on when the default chain is past its bound of unsigned
/// entries: the last server stopped before its signer had covered its records, and the new
/// leader's keys are not in force yet, so no checkpoint can shorten the tail. The node leads,
/// and its signer then covers them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_finishes_the_step_past_the_bound_of_unsigned_entries() {
    let Some(db) = Db::new("a_takeover_finishes_the_step_past_the_bound_of_unsigned_entries").await
    else {
        return;
    };
    let older = db.start_as("older", "", false, false).await.unwrap();
    assert_eq!(older.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(older.ready().await, Some(1));
    drop(older);
    db.run_out();
    db.set_in_config("audit", "checkpoint_every", 1);
    let head = db.count("SELECT max(seq) FROM audit");
    assert!(head >= 1);
    assert_eq!(db.count("SELECT count(*) FROM checkpoints"), 0);
    db.enable_now().await;
    let a = db.start_with("a", "", false).await.expect("a starts");
    assert_eq!(tenancy_of(&a), "pending");
    first_lead_with_tenancy(&a, 2).await;
    let step = format!(
        "SELECT seq FROM audit WHERE tool = '{}'",
        attenuo_audit::enable::ENABLE_TOOL
    );
    assert_eq!(
        db.count(&step),
        head + 1,
        "the first record of the takeover"
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while db.count("SELECT coalesce(max(seq), 0) FROM checkpoints") <= head {
        assert!(Instant::now() < deadline, "the signer covers the step");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// One run of the checkpoint timer on `node`, in the term it serves; then the platform chain's
/// head and its checkpoints, newest first.
async fn timer_run(node: &Node) -> (attenuo_audit::AuditEntry, Vec<attenuo_audit::Checkpoint>) {
    let state = Arc::clone(node.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        state.blocking(|s| {
            let (default, chains) = crate::checkpoint_tick(s);
            default.unwrap();
            chains.unwrap();
            let platform = attenuo_core::TenantId::platform();
            let log = s.unscoped_audit();
            let head = log.chain_head(&platform).unwrap().unwrap();
            let signed = log.chain_checkpoints_before(&platform, u64::MAX, 10);
            (head, signed.unwrap())
        }),
    )
    .await
}

/// Wait until the database records the delivery of the checkpoint at `seq` of `tenant`'s chain
/// (or the platform's, or the default one).
async fn delivered_on(node: &Node, tenant: &str, seq: u64) {
    let chain = match tenant {
        "default" => attenuo_audit::ChainRef::default_chain(),
        _ => attenuo_audit::ChainRef::of(&attenuo_audit::stored_chain_tenant(tenant).unwrap()),
    };
    let audit = Arc::clone(
        node.state()
            .leadership
            .cluster_store()
            .unwrap()
            .audit()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (audit, chain) = (Arc::clone(&audit), chain.clone());
        let through = tokio::task::spawn_blocking(move || audit.delivered_through_in(&chain))
            .await
            .unwrap()
            .unwrap();
        if through == Some(seq) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the delivery at {seq} is not on the chain of {tenant}: {through:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The checkpoint timer signs the platform chain's head when it moved, the sink gets that
/// checkpoint, and its delivery is recorded on the platform chain, where the next leader reads
/// it. When nothing moved nothing more is signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_timer_signs_and_ships_the_platform_chain_on_postgres() {
    let Some(db) = Db::new("the_timer_signs_and_ships_the_platform_chain_on_postgres").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start("a", &url).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    let (head, signed) = timer_run(&a).await;
    assert!(head.seq >= 2, "the promotion follows the step's record");
    assert_eq!(
        (signed[0].seq, &signed[0].head_hash),
        (head.seq, &head.entry_hash)
    );
    let (again, still) = timer_run(&a).await;
    assert_eq!((again.seq, still.len()), (head.seq, signed.len()));
    delivered_on(&a, attenuo_core::tenant::PLATFORM, head.seq).await;
}

/// The platform key is rotated on the leader while a standby waits, with the files in place on
/// both. The leader's timer signs and ships the platform chain under the new key, which the
/// standby did not read at its start. The standby's check at a reconnect and at its takeover
/// reads the key again and judges the chain under it, and the takeover puts it in force: no
/// restart is needed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_takes_over_after_a_platform_key_rotation_on_the_leader() {
    let Some(db) =
        Db::new("a_standby_takes_over_after_a_platform_key_rotation_on_the_leader").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start("a", &url).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    let b = db.start("b", &url).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    b.state().leadership.pause_ticks(true);
    let platform = attenuo_core::TenantId::platform();
    let first = b.state().unscoped_audit().chain_signer_kid(&platform);

    let second = rotate_platform_key(&db, &a, 1);
    let body = reload_platform_keys_on(&a).await.expect("reloaded");
    assert_eq!(body["signing_kid"], second.as_str(), "{body}");
    let (head, signed) = timer_run(&a).await;
    assert_eq!(
        (signed[0].seq, signed[0].kid.as_str()),
        (head.seq, second.as_str())
    );
    delivered_on(&a, attenuo_core::tenant::PLATFORM, head.seq).await;

    b.reopen_lease().await;
    // The check at the reconnect judges the platform chain: the node goes on as a standby.
    assert_eq!(b.try_tick().await, Ok(Role::Standby));
    assert_eq!(
        b.state().unscoped_audit().chain_signer_kid(&platform),
        first,
        "the check installs nothing"
    );

    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    b.state().leadership.pause_ticks(false);
    assert!(
        b.eventually_serving().await.is_some(),
        "b did not take over"
    );
    assert_eq!(
        b.state().unscoped_audit().chain_signer_kid(&platform),
        Some(second)
    );
    assert!(b.state().leadership.rollback_detected().is_none());
}

/// The rules run again at a takeover (a standby may have waited while the store changed): a
/// standby with tenancy off, started on a store not enabled, refuses to lead once the command
/// enabled the store, and writes nothing. Both nodes are real starts
/// ([`AppState::from_config`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenancy_off_standby_refuses_to_take_over_a_pending_store() {
    let Some(db) = Db::new("a_tenancy_off_standby_refuses_to_take_over_a_pending_store").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start_as("a", &url, true, false).await.expect("a starts");
    let b = db.start_as("b", &url, true, false).await.expect("b starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    assert_eq!(b.tick().await, Role::Standby);
    // b takes over only when the test ticks it, after the command: the command refuses a
    // live lease, and a takeover during it (`in_use`).
    b.state().leadership.pause_ticks(true);
    drop(a);
    db.run_out();
    db.enable_now().await;
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(
        b.ready().await,
        None,
        "a node with tenancy off served an enabled store"
    );
    b.refused_to_lead_for(super::platform::TENANCY_REQUIRED_BY_STORE);
    let facts = b.state().unscoped_audit().tenancy_facts().unwrap();
    assert!(facts.marker.is_some());
    assert!(
        !facts.platform_rows && facts.default_record.is_none(),
        "nothing written"
    );
    assert!(!db.platform_key().exists());
}

/// The bearer of a test operator named `name`, made at run time.
fn operator_token(name: &str) -> String {
    format!("{name}-op-{}", "pass".repeat(4))
}

/// `GET path` with `token` from the node's real server at `base`: status and body.
async fn get_from(base: &str, path: &str, token: &str) -> (u16, Value) {
    let client = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .no_proxy()
        .build()
        .unwrap();
    let res = client
        .get(format!("{base}{path}"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    let status = res.status().as_u16();
    (status, res.json().await.unwrap_or(Value::Null))
}

/// On Postgres, where a read of the chain with no term is refused by the fence, a tenant's
/// readiness reads its chain's head under the term of the request that asked: through the
/// node's real server, `GET /t/{tenant}/admin/readyz` and the `ready` of each tenant in
/// `GET /admin/tenants` show the chain `ok`. Read with no term, the head read is refused by
/// the fence and fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_readiness_reads_its_chain_under_the_requests_term_on_postgres() {
    let Some(db) =
        Db::new("a_tenants_readiness_reads_its_chain_under_the_requests_term_on_postgres").await
    else {
        return;
    };
    for t in ["acme", "beta"] {
        db.write_tenant(
            t,
            &format!(
                "[[operators]]\nname = \"{t}-admin\"\ntoken_sha256 = \"{}\"\nrole = \"admin\"\n",
                crate::operators::token_sha256_hex(&operator_token(&format!("{t}-admin")))
            ),
        );
    }
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let state = Arc::clone(a.state());
    let mut plain = Config::load(&db.dir.path().join("attenuo.toml")).unwrap();
    plain.tenancy = None;
    let app = crate::router(Arc::clone(&state), plain.upstreams.clone(), &plain);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(crate::listen::serve(
        listener,
        app,
        crate::listen::Transport::Plain,
        Duration::from_secs(10),
        async move {
            let _ = stopped.await;
        },
    ));

    for t in ["acme", "beta"] {
        let (status, body) = get_from(
            &base,
            &format!("/t/{t}/admin/readyz"),
            &operator_token(&format!("{t}-admin")),
        )
        .await;
        assert_eq!(body["checks"]["chain"], "ok", "{t}: {status} {body}");
        assert_eq!(status, 200, "{t}: {body}");
    }
    let (status, list) = get_from(&base, "/admin/tenants", &db.admin_token()).await;
    assert_eq!(status, 200, "{list}");
    for t in ["acme", "beta"] {
        let ready = list["tenants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == t)
            .unwrap_or_else(|| panic!("{t} listed: {list}"))["ready"]
            .clone();
        assert_eq!(ready["checks"]["chain"], "ok", "{t}: {ready}");
    }

    // The same read with no term: the fence refuses it, so the chain is not `ok`. Once the
    // reads above have left the reads in flight, so this one is not their shared answer.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !state
        .tenancy()
        .unwrap()
        .head_reads
        .lock()
        .unwrap()
        .is_empty()
    {
        assert!(Instant::now() < deadline, "the reads above did not end");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let audit = state
        .stores_of(attenuo_core::TenantId::parse("acme").unwrap())
        .audit;
    let unscoped = crate::cluster::scoped(
        None,
        crate::tenancy::readiness::read_head(&state, "acme", audit),
    )
    .await;
    assert_eq!(unscoped, crate::tenancy::readiness::HeadRead::Failed);

    stop.send(()).unwrap();
    server.await.unwrap();
}

/// A standby started while the store is pending holds no platform key: the leader makes the
/// key in the shared keys directory and starts the platform chain after the standby started.
/// The standby's takeover, or its reconnect before that, reads the key, holds it to the rules,
/// installs it, judges the platform chain under it, and the standby leads with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_started_before_the_enable_finished_takes_over() {
    for reconnect in [false, true] {
        let Some(db) = Db::new("a_standby_started_before_the_enable_finished_takes_over").await
        else {
            return;
        };
        let (_reference, _sink, url) = Reference::start().await;
        let a = db.start("a", &url).await.expect("a starts");
        let b = db.start("b", &url).await.expect("b starts");
        b.state().leadership.pause_ticks(true);
        let platform = attenuo_core::TenantId::platform();
        assert_eq!(tenancy_of(&b), "pending");
        assert_eq!(b.state().unscoped_audit().chain_signer_kid(&platform), None);
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(a.ready().await, Some(1));
        assert_eq!(tenancy_of(&a), "enabled");
        let kid = a
            .state()
            .unscoped_audit()
            .chain_signer_kid(&platform)
            .expect("a signs the platform chain");
        assert_eq!(b.tick().await, Role::Standby);
        if reconnect {
            let state = Arc::clone(b.state());
            tokio::task::spawn_blocking(move || {
                state
                    .leadership
                    .with_lease_for_tests(|l| l.reconnect_from_timeline_for_tests(None))
            })
            .await
            .unwrap()
            .expect("b's lease runs");
            assert_eq!(
                b.try_tick().await,
                Ok(Role::Standby),
                "reconnect {reconnect}"
            );
            assert_eq!(
                b.state().unscoped_audit().chain_signer_kid(&platform),
                Some(kid.clone()),
                "the reconnect installed the key"
            );
        }
        drop(a);
        db.run_out();
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
        assert!(
            b.eventually_serving().await.is_some(),
            "reconnect {reconnect}: a standby started while the store was pending did not lead"
        );
        assert!(b.state().leadership.rollback_detected().is_none());
        assert_eq!(
            b.state().unscoped_audit().chain_signer_kid(&platform),
            Some(kid),
            "reconnect {reconnect}"
        );
        assert_eq!(tenancy_of(&b), "enabled");
    }
}

/// A standby holds the platform key it read at its start, and the key was rotated after that
/// (the old key moved to `previous/`). The sink's newest checkpoint of the platform chain does
/// not verify under the key it holds, so its takeover reads the key again. A checkpoint the
/// new key signed at a seq the database does not hold is a rollback. One that no key of the
/// files signed cannot be judged: the node refuses to serve, even with the reference not
/// required, and finds no rollback.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_with_the_old_platform_key_does_not_take_over_unjudged() {
    for in_the_files in [true, false] {
        let test = "a_standby_with_the_old_platform_key_does_not_take_over_unjudged";
        let Some(db) = Db::new(test).await else {
            return;
        };
        let (reference, _sink, url) = Reference::start().await;
        let a = db.start_with("a", &url, false).await.expect("a starts");
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(a.ready().await, Some(1));
        let b = db.start_with("b", &url, false).await.expect("b starts");
        assert_eq!(b.tick().await, Role::Standby);
        b.state().leadership.pause_ticks(true);
        let first = std::fs::read_to_string(db.platform_key()).unwrap();
        let previous = db
            .platform_key()
            .parent()
            .unwrap()
            .join(super::keys::PREVIOUS_DIR);
        std::fs::create_dir(&previous).unwrap();
        std::fs::write(previous.join("1.pem"), first).unwrap();
        let rotated = new_key();
        std::fs::write(db.platform_key(), rotated.private_key_pem()).unwrap();
        let signed_by = if in_the_files { &rotated } else { &new_key() };
        reference.plant(attenuo_core::tenant::PLATFORM, signed_by, 13);
        drop(a);
        db.run_out();
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
        assert_eq!(
            b.ready().await,
            None,
            "a node served a chain it could not judge"
        );
        assert_eq!(
            b.state().leadership.rollback_detected().is_some(),
            in_the_files
        );
        let platform = attenuo_core::TenantId::platform();
        assert_ne!(
            b.state().unscoped_audit().chain_signer_kid(&platform),
            Some(rotated.key_id()),
            "the rotated key is not put in force by a refused takeover"
        );
    }
}

/// The full check judges the platform chain under the keys the node installed at its start;
/// the takeover then judges it again under the key it reads now, before it puts that key in
/// force. A standby that started with the platform key `K2` (and `K1`, which the first record
/// names, retired) passes the full check against a newest checkpoint `K2` signed over the
/// platform chain's head, which the database holds: no rollback. With the key files as they
/// were, it takes over and serves, once an operator accepts its platform key files (they are
/// not the key the old leader put on the platform chain). When the key files now hold `K3`,
/// with `K1` retired and `K2` gone, the takeover's own judgement refuses: a checkpoint no key
/// read could verify is never put behind keys that cannot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_judges_the_platform_chain_under_the_key_it_reads() {
    for rotated_again in [false, true] {
        let Some(db) = Db::new("a_takeover_judges_the_platform_chain_under_the_key_it_reads").await
        else {
            return;
        };
        let (reference, _sink, url) = Reference::start().await;
        let a = db.start_with("a", &url, false).await.expect("a starts");
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(a.ready().await, Some(1));
        let platform = attenuo_core::TenantId::platform();
        let first = std::fs::read_to_string(db.platform_key()).unwrap();
        let previous = db
            .platform_key()
            .parent()
            .unwrap()
            .join(super::keys::PREVIOUS_DIR);
        std::fs::create_dir(&previous).unwrap();
        std::fs::write(previous.join("1.pem"), &first).unwrap();
        let second = new_key();
        std::fs::write(db.platform_key(), second.private_key_pem()).unwrap();
        let b = db.start_with("b", &url, false).await.expect("b starts");
        assert_eq!(b.tick().await, Role::Standby);
        b.state().leadership.pause_ticks(true);
        assert_eq!(
            b.state().unscoped_audit().chain_signer_kid(&platform),
            Some(second.key_id()),
            "b installed the key it read at its start"
        );
        // The newest checkpoint of the platform chain, over its real head, signed with `K2`.
        let head = {
            let state = Arc::clone(a.state());
            let (term, epoch) = state.leadership.serving().expect("a serves");
            let platform = platform.clone();
            crate::cluster::scoped(
                Some(crate::cluster::Scope::Term { term, epoch }),
                async move { state.unscoped_audit().chain_head(&platform) },
            )
            .await
            .unwrap()
            .expect("the platform chain has its first record")
        };
        reference.plant_at(
            attenuo_core::tenant::PLATFORM,
            &second,
            head.seq,
            &head.entry_hash,
        );
        let third = new_key();
        if rotated_again {
            std::fs::write(db.platform_key(), third.private_key_pem()).unwrap();
        }
        drop(a);
        db.run_out();
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
        let found = b.state().leadership.rollback_detected();
        assert!(found.is_none(), "rotated again {rotated_again}: {found:?}");
        if rotated_again {
            // Refused first for its digest (`K3` is not the key in force), before the key is
            // judged or put on the chain.
            assert_eq!(b.ready().await, None, "another platform key was taken");
            assert_eq!(counter(&b, "mismatches", "platform_keys"), 1);
            let refused = b
                .state()
                .leadership
                .refused_override()
                .expect("a digest refusal leaves the value that accepts these files");
            b.state()
                .leadership
                .accept_cluster_digests(&refused.value())
                .unwrap();
            // Accepted, the key is judged, and its judgement refuses it. The node leads again
            // once its wait after the failed takeover is over.
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                db.run_out();
                if matches!(b.try_tick().await, Ok(Role::Leader { .. })) {
                    break;
                }
                assert!(Instant::now() < deadline, "b did not lead again");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(
                b.ready().await,
                None,
                "a node put a key in force that cannot verify the platform chain's newest \
                 checkpoint"
            );
            assert_eq!(
                counter(&b, "mismatches", "platform_keys"),
                1,
                "refused by its judgement, not by its digest"
            );
            let found = b.state().leadership.rollback_detected();
            assert!(found.is_none(), "{found:?}");
            assert_ne!(
                b.state().unscoped_audit().chain_signer_kid(&platform),
                Some(third.key_id()),
                "the key read is not put in force by a refused takeover"
            );
        } else {
            // The platform key files are not those the old leader enforced: refused for its
            // digest, then accepted.
            assert_eq!(b.ready().await, None, "another platform key was taken");
            let refused = b
                .state()
                .leadership
                .refused_override()
                .expect("a digest refusal leaves the value that accepts these files");
            b.state()
                .leadership
                .accept_cluster_digests(&refused.value())
                .unwrap();
            b.state().leadership.pause_ticks(false);
            assert!(
                b.eventually_serving().await.is_some(),
                "a takeover whose platform chain the sink attests did not serve"
            );
            assert_eq!(
                b.state().unscoped_audit().chain_signer_kid(&platform),
                Some(second.key_id())
            );
        }
    }
}

/// What a node that started while the store was pending does when the full check finds no
/// platform key: it reads the key and holds it to the rules of a start before it installs it.
/// A key that is not the one the platform chain's first record names is refused and not
/// installed; the right key is installed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_platform_key_read_for_a_node_started_while_pending_is_checked() {
    let Some(db) = Db::new("a_platform_key_read_for_a_node_started_while_pending_is_checked").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start("a", &url).await.expect("a starts");
    let b = db.start("b", &url).await.expect("b starts");
    b.state().leadership.pause_ticks(true);
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let platform = attenuo_core::TenantId::platform();
    let kid = a
        .state()
        .unscoped_audit()
        .chain_signer_kid(&platform)
        .unwrap();
    let pem = std::fs::read_to_string(db.platform_key()).unwrap();
    std::fs::write(db.platform_key(), new_key().private_key_pem()).unwrap();
    let load = |node: &Node| {
        let state = Arc::clone(node.state());
        tokio::task::spawn_blocking(move || crate::tenancy::platform::load_missing_key(&state))
    };
    let e = load(&b).await.unwrap().unwrap_err();
    assert!(e.contains(super::platform::PLATFORM_KEY_MISMATCH), "{e}");
    assert_eq!(
        b.state().unscoped_audit().chain_signer_kid(&platform),
        None,
        "a refused key is not installed"
    );
    std::fs::write(db.platform_key(), &pem).unwrap();
    load(&b).await.unwrap().unwrap();
    assert_eq!(
        b.state().unscoped_audit().chain_signer_kid(&platform),
        Some(kid)
    );
}

/// The key a node that started while the store was pending reads for the platform chain is
/// held against the keys its tenants sign with, not only the default tenant's: a standby whose
/// tenant still signs with the key the platform chain now uses does not install it. The
/// leader, whose tenant moved to another key before it started, took that key for the
/// platform chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_platform_key_read_for_a_node_started_while_pending_is_not_a_tenants_key() {
    let Some(db) =
        Db::new("a_platform_key_read_for_a_node_started_while_pending_is_not_a_tenants_key").await
    else {
        return;
    };
    db.write_tenant("acme", "");
    let acme = db.keys().join("acme");
    std::fs::create_dir_all(&acme).unwrap();
    let shared = new_key();
    std::fs::write(
        acme.join(super::keys::SIGNING_FILE),
        shared.private_key_pem(),
    )
    .unwrap();
    let (_reference, _sink, url) = Reference::start().await;
    let b = db.start("b", &url).await.expect("b starts");
    b.state().leadership.pause_ticks(true);
    assert_eq!(signing_kid(&b, "acme"), shared.key_id());
    // acme moves to another key; the key it gave up is found where the platform key goes.
    std::fs::write(
        acme.join(super::keys::SIGNING_FILE),
        new_key().private_key_pem(),
    )
    .unwrap();
    std::fs::create_dir_all(db.platform_key().parent().unwrap()).unwrap();
    std::fs::write(db.platform_key(), shared.private_key_pem()).unwrap();
    // b, started first, took the lease; with its ticks paused it lets the lease run out.
    db.run_out();
    let a = db.start("a", &url).await.expect("a starts");
    let Role::Leader { epoch } = a.tick().await else {
        panic!("a does not lead");
    };
    assert_eq!(a.ready().await, Some(epoch));
    let platform = attenuo_core::TenantId::platform();
    assert_eq!(
        a.state().unscoped_audit().chain_signer_kid(&platform),
        Some(shared.key_id())
    );
    let state = Arc::clone(b.state());
    let e = tokio::task::spawn_blocking(move || crate::tenancy::platform::load_missing_key(&state))
        .await
        .unwrap()
        .unwrap_err();
    assert!(e.contains(super::platform::PLATFORM_KEY_SHARED), "{e}");
    assert!(e.contains("of a tenant"), "{e}");
    assert_eq!(
        b.state().unscoped_audit().chain_signer_kid(&platform),
        None,
        "a key a tenant signs with is not installed"
    );
}

/// A standby that started while the store was pending reads whether the database holds the
/// platform chain, and only then does its full check read the key another node made since. When
/// the leader wrote the chain's first record and its checkpoint reached the sink in between, the
/// chain is not taken for one the database lost: whether the database holds it is read again,
/// after the sink, before a rollback is called.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_platform_chain_born_during_a_standbys_check_is_no_rollback() {
    let Some(db) = Db::new("a_platform_chain_born_during_a_standbys_check_is_no_rollback").await
    else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    let key = new_key();
    let a = db.start("a", &url).await.expect("a starts");
    let b = db.start("b", &url).await.expect("b starts");
    b.state().leadership.pause_ticks(true);
    let platform = attenuo_core::TenantId::platform();
    assert_eq!(b.state().unscoped_audit().chain_signer_kid(&platform), None);
    // b's next run stops right after it read whether the database holds the platform chain.
    let (go, went) = std::sync::mpsc::channel::<()>();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let go = std::sync::Mutex::new(go);
    let released = std::sync::Mutex::new(released);
    let armed = std::sync::atomic::AtomicBool::new(true);
    let check = b
        .state()
        .leadership
        .full_check()
        .expect("b has the full check");
    assert!(check
        .after_platform_read
        .set(Box::new(move || {
            if armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
                go.lock().unwrap().send(()).unwrap();
                released.lock().unwrap().recv().unwrap();
            }
        }))
        .is_ok());
    let state = Arc::clone(b.state());
    tokio::task::spawn_blocking(move || {
        state
            .leadership
            .with_lease_for_tests(|l| l.reconnect_from_timeline_for_tests(None))
    })
    .await
    .unwrap()
    .expect("b's lease runs");
    let reconnect = {
        let state = Arc::clone(b.state());
        tokio::task::spawn_blocking(move || state.leadership.tick_now().map_err(|e| e.to_string()))
    };
    tokio::task::spawn_blocking(move || went.recv().unwrap())
        .await
        .unwrap();
    // Meanwhile the leader makes the platform chain under the key found in place, and its
    // checkpoint over the chain's head reaches the sink.
    std::fs::create_dir_all(db.platform_key().parent().unwrap()).unwrap();
    std::fs::write(db.platform_key(), key.private_key_pem()).unwrap();
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let head = {
        let state = Arc::clone(a.state());
        let (term, epoch) = state.leadership.serving().expect("a serves");
        let platform = platform.clone();
        crate::cluster::scoped(
            Some(crate::cluster::Scope::Term { term, epoch }),
            async move { state.unscoped_audit().chain_head(&platform) },
        )
        .await
        .unwrap()
        .expect("the platform chain has its first record")
    };
    reference.plant_at(
        attenuo_core::tenant::PLATFORM,
        &key,
        head.seq,
        &head.entry_hash,
    );
    release.send(()).unwrap();
    let _ = reconnect.await.unwrap();
    let found = b.state().leadership.rollback_detected();
    assert!(found.is_none(), "{found:?}");
    assert_eq!(
        b.state().unscoped_audit().chain_signer_kid(&platform),
        Some(key.key_id()),
        "the run installed the key the leader made"
    );
}

/// The rows of the tenants' digests in force are not signed one by one: a holder of the runtime
/// credential may change them, and the digest that the record signs over all of them finds it.
/// For every kind of change, and for rows that an earlier record had: the reports of both nodes
/// and `GET /admin/cluster` say that the record does not verify, also on a standby that cannot
/// check a signature because it does not read its keys between takeovers. The next record of
/// the leader puts the rows right. A standby with the leader's own files is refused while they
/// are wrong, and gives no tenant other keys for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changed_rows_of_the_digests_in_force_refuse_the_takeover() {
    let Some(db) = Db::new("changed_rows_of_the_digests_in_force_refuse_the_takeover").await else {
        return;
    };
    let vault = crate::vault_for_tests::TestVault::start();
    db.issuer_in_vault(&vault);
    let tenants = ["acme", "beta", "off"];
    for t in tenants {
        db.write_tenant(t, "");
    }
    let a = db.node_with_vault("a", &vault, &tenants).await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let sql = |sql: &str| {
        let done = db.admin.execute_batch(sql);
        done.unwrap_or_else(|e| panic!("{sql}: {e}"));
    };
    sql("CREATE TABLE rows_before AS SELECT name, digest FROM cluster_in_force_entries");
    // One that is off has the digest of its last keys in a row.
    db.write_tenant("off", "enabled = false\n");
    reload_tenants_on(&a).await.unwrap();
    let b = db.node_with_vault("b", &vault, &tenants).await;
    assert_eq!(b.tick().await, Role::Standby);
    let verified = async |node: &Node| {
        let report = db.report_of(node).await["in_force_verified"].clone();
        let route = ends(route_of(node)).await["in_force"]["verified"].clone();
        assert_eq!(report, route);
        report
    };
    assert_eq!(verified(&a).await, json!(true));
    // Its keys in Vault are not read: whether the record verifies is not known.
    let unknown = verified(&b).await;
    assert_ne!(unknown, json!(false));

    for change in [
        "UPDATE cluster_in_force_entries SET digest = 'x' WHERE name = 'tenant-keys:acme'",
        "UPDATE cluster_in_force_entries SET digest = 'x' WHERE name = 'tenant-keys-kept:off'",
        "INSERT INTO cluster_in_force_entries VALUES ('tenant:new', 'x', 1, 1)",
        "INSERT INTO cluster_in_force_entries VALUES ('other', 'x', 1, 1)",
        "DELETE FROM cluster_in_force_entries WHERE name = 'tenant-keys-kept:off'",
        "UPDATE cluster_in_force_entries SET name = 'tenant:acmf' WHERE name = 'tenant:acme'",
        "DELETE FROM cluster_in_force_entries; \
         INSERT INTO cluster_in_force_entries SELECT name, digest, 1, 1 FROM rows_before",
        "DELETE FROM cluster_in_force_entries",
    ] {
        sql(change);
        for node in [&a, &b] {
            assert_eq!(verified(node).await, json!(false), "{change}");
        }
        reload_tenants_on(&a).await.unwrap();
        assert_eq!(verified(&a).await, json!(true), "{change}");
        assert_eq!(verified(&b).await, unknown, "{change}");
    }

    let kept = in_force_on(&db).await["tenant-keys-kept:off"].clone();
    assert!(kept.is_string());
    // b leads only once the test ticks it: a's stop lets the lease go, and b's own timer could
    // take the next epoch before the row is written, which is then refused.
    b.state().leadership.pause_ticks(true);
    drop(a);
    sql("UPDATE cluster_in_force_entries SET digest = 'x' WHERE name = 'tenant-keys-kept:off'");
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    b.state().leadership.pause_ticks(false);
    assert_eq!(b.ready().await, None, "served on rows nobody signed");
    let why = b.state().leadership.takeover_failures();
    assert!(why[0].starts_with("cluster_digest_mismatch"), "{why:?}");
    assert_eq!(newest_in_force(&db).await.epoch, 1, "nothing was recorded");
    // The rows as the record signs them: the same node leads, and the tenant that is off is
    // still held to its last keys.
    sql(&format!(
        "UPDATE cluster_in_force_entries SET digest = '{}', epoch = 2 \
         WHERE name = 'tenant-keys-kept:off'",
        kept.as_str().unwrap()
    ));
    assert!(b.eventually_serving().await.is_some());
    assert_eq!(in_force_on(&db).await["tenant-keys-kept:off"], kept);
}

/// The last keys of a tenant that is off come from a record that verifies, and from no other: a
/// takeover that an operator accepts over a record nobody signed holds the tenant to none of
/// the keys that record names, although its rows are the ones its text has the digest of.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_nobody_signed_gives_no_last_keys() {
    let Some(db) = Db::new("a_record_nobody_signed_gives_no_last_keys").await else {
        return;
    };
    db.write_tenant("acme", "");
    db.write_tenant("off", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    db.write_tenant("off", "enabled = false\n");
    reload_tenants_on(&a).await.unwrap();
    assert!(in_force_on(&db).await["tenant-keys-kept:off"].is_string());
    let b = db.node_with_key_files("b").await;
    assert_eq!(b.tick().await, Role::Standby);
    // As the runtime role may add it: the newest record again, with another signature.
    db.admin
        .execute_batch(
            "INSERT INTO cluster_in_force \
             (epoch, seq, node_id, digests, kid, signature, recorded_at) \
             SELECT epoch, seq + 1, node_id, digests, kid, 'AAAA', now() FROM cluster_in_force \
             ORDER BY epoch DESC, seq DESC LIMIT 1",
        )
        .unwrap();
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "served on a record nobody signed");
    let refused = b.state().leadership.refused_override().unwrap();
    b.state()
        .leadership
        .accept_cluster_digests(&refused.value())
        .unwrap();
    assert!(b.eventually_serving().await.is_some());
    assert!(kept_on(&b).is_empty(), "{:?}", kept_on(&b));
    assert_eq!(in_force_on(&db).await["tenant-keys-kept:off"], Value::Null);
}

/// A cluster with a hundred tenants, and the last keys of two thousand that are gone, leads and
/// hands over: no record, report or refusal grows with their number. A change of one tenant
/// writes the row of that tenant alone. A standby on which one tenant of all differs says
/// which one, and is refused for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cluster_with_many_tenants_leads_and_hands_over() {
    let Some(db) = Db::new("a_cluster_with_many_tenants_leads_and_hands_over").await else {
        return;
    };
    let name = |n: usize| format!("tenant-{n:03}");
    for n in 0..100 {
        db.write_tenant(&name(n), "");
    }
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let gone = (0..2_000).map(|n| (format!("gone-{n:04}"), "a digest".to_owned()));
    let kept = &a.state().leadership.kept_keys;
    kept.lock().unwrap().last.extend(gone);
    reload_tenants_on(&a).await.unwrap();
    let b = db.node_with_key_files("b").await;
    assert_eq!(b.tick().await, Role::Standby);

    db.write_tenant(&name(7), "display_name = \"Seven\"\n");
    reload_tenants_on(&a).await.unwrap();
    let row = newest_in_force(&db).await;
    assert_eq!(row.entries.as_ref().map(|e| e.len()), Some(2_200));
    assert!(row.digests.len() < 1_000, "{}", row.digests);
    let written = format!(
        "SELECT string_agg(name, ',') FROM cluster_in_force_entries WHERE epoch = {} AND seq = {}",
        row.epoch, row.seq
    );
    assert_eq!(
        db.admin.with_raw_tx(|tx| tx.value_text(&written)).unwrap(),
        format!("tenant:{}", name(7)),
        "one tenant changed"
    );

    let report = db.report_of(&b).await;
    assert_eq!(report["drift"], json!([]), "{report}");
    assert_eq!(report["files"]["tenant_entries"], json!(200), "{report}");
    db.write_tenant(&name(42), "display_name = \"Other\"\n");
    let differs = format!("tenant:{}", name(42));
    let report = db.report_of(&b).await;
    assert_eq!(report["drift"], json!([differs]), "{report}");
    assert_eq!(report.get("drift_left_out"), None, "{report}");
    // With more of them the row has the first names and the number of the others, and the
    // route all of them.
    for n in 50..70 {
        db.write_tenant(&name(n), "display_name = \"Other\"\n");
    }
    let report = db.report_of(&b).await;
    let shown = report["drift"].as_array().unwrap().len();
    assert_eq!((shown, &report["drift_left_out"]), (16, &json!(5)));
    let body = ends(route_of(&b)).await;
    assert_eq!(body["drift"].as_array().unwrap().len(), 21, "{body}");
    // The gauges take all the names too, those the row leaves out among them.
    assert_eq!(drift_gauges(&b), ["tenants"]);
    let key = db.keys().join(name(99)).join(super::keys::SIGNING_FILE);
    let old = std::fs::read(&key).unwrap();
    db.write_key(&name(99), &new_key());
    let report = db.report_of(&b).await;
    assert_eq!(report["drift_left_out"], json!(6), "{report}");
    let shown = report["drift"].to_string();
    assert!(!shown.contains(&name(99)), "{shown}");
    let mut gauges = drift_gauges(&b);
    gauges.sort_unstable();
    assert_eq!(gauges, ["tenant_keys", "tenants"]);
    std::fs::write(&key, old).unwrap();
    for n in 50..70 {
        db.write_tenant(&name(n), "");
    }

    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "served with files that differ");
    let why = b.state().leadership.takeover_failures();
    assert!(why[0].starts_with("cluster_digest_mismatch"), "{why:?}");
    db.write_tenant(&name(42), "");
    assert!(b.eventually_serving().await.is_some());
    assert_eq!(
        newest_in_force(&db).await.entries.map(|e| e.len()),
        Some(2_200),
        "the last keys of the tenants that are gone go to the next leader"
    );
}

/// A takeover that is refused, for a cause that trying again does not change, asks the key
/// service at each try for the two test signatures of the `[issuer]` key and of the platform's,
/// and for none of a tenant's key, however many tenants there are. A tenant this node loads for
/// the first time has its key tested once, at the first try. The takeover that goes through asks
/// for one more, that of its record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_takeover_tried_again_tests_no_tenants_key() {
    let Some(db) = Db::new("a_refused_takeover_tried_again_tests_no_tenants_key").await else {
        return;
    };
    let vault = crate::vault_for_tests::TestVault::start();
    db.issuer_in_vault(&vault);
    let tenants = ["t0", "t1", "t2", "late"];
    for t in &tenants[..3] {
        db.write_tenant(t, "");
    }
    let a = db.node_with_vault("a", &vault, &tenants).await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let b = db.node_with_vault("b", &vault, &tenants).await;
    assert_eq!(b.tick().await, Role::Standby);
    // On the disk, and never reloaded on the leader: a tenant more, and one that changed.
    db.write_tenant("late", "");
    db.write_tenant("t0", "display_name = \"Other\"\n");
    drop(a);
    db.run_out();
    let failed = |b: &Node| {
        b.state().leadership.counters().takeover_reloads[1]
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    let mut asked = Vec::new();
    for tries in 1..=3 {
        let before = vault.signs();
        let deadline = Instant::now() + Duration::from_secs(60);
        // Each wait is longer than the one before (`Backoff`).
        while failed(&b) < tries {
            assert!(Instant::now() < deadline, "no try {tries}");
            b.tick().await;
            assert_eq!(b.ready().await, None, "served with files that differ");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(failed(&b), tries);
        asked.push(vault.signs() - before);
    }
    let why = b.state().leadership.takeover_failures();
    assert!(why[0].starts_with("cluster_digest_mismatch"), "{why:?}");
    assert_eq!(asked, [6, 4, 4]);

    let refused = b.state().leadership.refused_override().unwrap();
    b.state()
        .leadership
        .accept_cluster_digests(&refused.value())
        .unwrap();
    let before = vault.signs();
    while b.ready().await.is_none() {
        b.tick().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        vault.signs() - before,
        5,
        "the two keys and the record of the digests in force"
    );
}

/// The digests `row` records, the tenants' entries among them, as JSON.
fn digests_of(row: attenuo_audit::InForceRecord) -> Value {
    json!(crate::cluster_status::Recorded::of(row).digests.unwrap().0)
}

/// `row`, as a change of the digests in force takes it.
fn again(row: attenuo_audit::InForceRecord) -> attenuo_audit::InForceDigests {
    attenuo_audit::InForceDigests {
        signed: row.digests,
        entries: row.entries.expect("its entries"),
    }
}

/// The digest of `set` in the files of `node`, or in its memory (`of`), as `GET /admin/cluster`
/// shows them: the node's own row has one digest for all tenants.
async fn digest_on(node: &Node, of: &str, set: &str) -> Value {
    ends(route_of(node)).await[of]["digests"][set].clone()
}

/// The newest record of the digests in force, as JSON.
async fn in_force_on(db: &Db) -> Value {
    let store = Arc::clone(&db.reader);
    let row = tokio::task::spawn_blocking(move || store.newest_in_force().unwrap())
        .await
        .unwrap()
        .expect("the digests in force");
    digests_of(row)
}

/// Whether the newest record of the digests in force, verified with its entries, has `name`.
async fn has_in_force(db: &Db, name: &str) -> bool {
    in_force_on(db).await.get(name).is_some()
}

/// The keys digest of `tenant`'s keys in force on `node`.
fn keys_digest_on(node: &Node, tenant: &str) -> String {
    crate::cluster_status::keys_digest(
        &node
            .state()
            .tenants()
            .tenant_keys(tenant)
            .unwrap()
            .keys()
            .unwrap(),
    )
}

fn counter(node: &Node, which: &str, set: &str) -> u64 {
    let i = crate::cluster_status::DRIFT_SETS
        .iter()
        .position(|s| *s == set)
        .unwrap();
    let c = node.state().leadership.counters();
    let a = match which {
        "drift" => &c.digest_drift,
        _ => &c.takeover_digest_mismatches,
    };
    a[i].load(std::sync::atomic::Ordering::SeqCst)
}

/// On Postgres the digests in force find a signing key that was replaced while no node ran: a node
/// that starts again with it does not serve, for the issuer's key as for a tenant's. With the old
/// file back it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_started_again_with_a_replaced_signing_key_does_not_serve() {
    let Some(db) = Db::new("a_node_started_again_with_a_replaced_signing_key").await else {
        return;
    };
    db.write_tenant("acme", "");
    let config = std::fs::read_to_string(db.dir.path().join("attenuo.toml")).unwrap();
    let config: toml::Table = config.parse().unwrap();
    let issuer = config["issuer"]["private_key_pem_path"].as_str().unwrap();
    let files = [
        (std::path::PathBuf::from(issuer), "keys"),
        (
            db.keys().join("acme").join(super::keys::SIGNING_FILE),
            "tenant_keys",
        ),
    ];
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    drop(a);
    for (file, set) in &files {
        let old = std::fs::read(file).unwrap();
        std::fs::write(file, new_key().private_key_pem()).unwrap();
        db.run_out();
        let a = db.node_with_key_files("a").await;
        a.tick().await;
        assert_eq!(a.ready().await, None, "{set}: served with another key");
        assert_eq!(counter(&a, "mismatches", set), 1);
        drop(a);
        std::fs::write(file, old).unwrap();
        db.run_out();
        let a = db.node_with_key_files("a").await;
        a.tick().await;
        assert!(a.ready().await.is_some(), "{set}: the old key is back");
    }
}

/// Each tenant's keys are a digest of their own (`tenant-keys:<name>`): the leader records the
/// digest of the keys it enforces; a standby whose key files differ shows the drift (counted as
/// `tenant_keys`, the platform chain's key as `platform-keys`), and its takeover is refused
/// (`cluster_digest_mismatch`) with the keys it read put back. An operator's acceptance of
/// exactly these files lets the next try through, with the new key. No digest, no report and
/// no in-force record holds a key or a `kid` (a report's key errors are codes only:
/// `a_reports_key_errors_are_codes_only`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_with_another_tenant_key_refuses_the_takeover() {
    let Some(db) = Db::new("a_standby_with_another_tenant_key_refuses_the_takeover").await else {
        return;
    };
    db.write_tenant("acme", "");
    // beta is disabled, with key files from when it was served: it has no keys.
    db.write_tenant("beta", "enabled = false\n");
    db.write_key("beta", &new_key());
    let a = db.node_with_key_files("a").await;
    let b = db.node_with_key_files("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let k0 = signing_kid(&a, "acme");
    let in_force = in_force_on(&db).await;
    assert_eq!(
        in_force["tenant-keys:acme"],
        json!(keys_digest_on(&a, "acme")),
        "{in_force}"
    );
    assert_eq!(in_force["tenant-keys:beta"], json!("nokey"), "{in_force}");
    // The platform chain's own key is there too, and is not the tenant's.
    assert_ne!(in_force["platform-keys"], json!("nokey"), "{in_force}");
    assert_ne!(
        in_force["platform-keys"], in_force["tenant-keys:acme"],
        "{in_force}"
    );

    // The standby, same files: the same digests, no drift.
    let report = db.report_of(&b).await;
    assert_eq!(
        digest_on(&b, "files", "tenant-keys:acme").await,
        in_force["tenant-keys:acme"]
    );
    assert_eq!(report["drift"], json!([]), "{report}");

    // acme's key changes on disk (the leader never reloads it).
    let k1 = new_key();
    std::fs::write(
        db.keys().join("acme").join(super::keys::SIGNING_FILE),
        k1.private_key_pem(),
    )
    .unwrap();
    let report = db.report_of(&b).await;
    assert_eq!(report["drift"], json!(["tenant-keys:acme"]), "{report}");
    assert_eq!(counter(&b, "drift", "tenant_keys"), 1);
    assert_eq!(counter(&b, "drift", "tenants"), 0);
    // Nothing of a key in what the node reports or records: no `kid`, no PEM.
    let shown = format!("{report}{in_force}");
    for kid in [&k0, &k1.key_id()] {
        assert!(!shown.contains(kid.as_str()), "{shown}");
    }
    assert!(!shown.contains("PRIVATE KEY"), "{shown}");

    let before = b.state().tenants().keyring();
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(
        b.ready().await,
        None,
        "a node with another tenant key served"
    );
    assert_eq!(counter(&b, "mismatches", "tenant_keys"), 1);
    assert_eq!(counter(&b, "mismatches", "keys"), 0);
    assert!(
        Arc::ptr_eq(&b.state().tenants().keyring(), &before),
        "the keys the takeover read were not put back"
    );
    assert_eq!(signing_kid(&b, "acme"), k0);
    let refused = b
        .state()
        .leadership
        .refused_override()
        .expect("a digest refusal leaves the value that accepts these files");

    // The operator accepts exactly these files: the next try serves, with the new key.
    b.state()
        .leadership
        .accept_cluster_digests(&refused.value())
        .unwrap();
    assert!(b.eventually_serving().await.is_some());
    assert_eq!(signing_kid(&b, "acme"), k1.key_id());
    let in_force = in_force_on(&db).await;
    assert_eq!(
        in_force["tenant-keys:acme"],
        json!(keys_digest_on(&b, "acme")),
        "{in_force}"
    );
    assert_eq!(counter(&b, "drift", "tenant_keys"), 0);
}

/// A leader's keys changes record the keys in force: a tenant's keys reload (its record in the
/// tenant's chain) and a tenants reload that adds a tenant. A standby with the same files then
/// takes over without an operator.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_keys_reloads_record_the_tenant_keys_in_force() {
    let Some(db) = Db::new("the_keys_reloads_record_the_tenant_keys_in_force").await else {
        return;
    };
    db.write_tenant("acme", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));

    // acme rotates on the leader: k1 signs, its first key retired.
    let dir = db.keys().join("acme");
    std::fs::create_dir_all(dir.join(super::keys::PREVIOUS_DIR)).unwrap();
    std::fs::copy(
        dir.join(super::keys::SIGNING_FILE),
        dir.join(super::keys::PREVIOUS_DIR).join("1.pem"),
    )
    .unwrap();
    let k1 = new_key();
    std::fs::write(dir.join(super::keys::SIGNING_FILE), k1.private_key_pem()).unwrap();
    reload_in_term(&a, "acme", Default::default())
        .await
        .unwrap();
    assert_eq!(signing_kid(&a, "acme"), k1.key_id());
    let in_force = in_force_on(&db).await;
    assert_eq!(
        in_force["tenant-keys:acme"],
        json!(keys_digest_on(&a, "acme")),
        "{in_force}"
    );

    // A tenant added by a tenants reload: its first key, made at the reload, is recorded.
    db.write_tenant("gamma", "");
    reload_tenants_on(&a).await.unwrap();
    let in_force = in_force_on(&db).await;
    assert_eq!(
        in_force["tenant-keys:gamma"],
        json!(keys_digest_on(&a, "gamma")),
        "{in_force}"
    );

    // A standby started now, with the same files, takes over with no acceptance.
    let b = db.node_with_key_files("b").await;
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(db.report_of(&b).await["drift"], json!([]));
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert!(b.eventually_serving().await.is_some());
    assert_eq!(signing_kid(&b, "acme"), k1.key_id());
}

/// The drift of the platform guard and of the tenants' files is counted, by set (`guard`,
/// `tenants`), in the gauge a report sets and in the takeover's refusals, and shown in the
/// metrics; the same files again clear the gauge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_guard_and_tenants_drift_are_counted() {
    let Some(db) = Db::new("the_guard_and_tenants_drift_are_counted").await else {
        return;
    };
    db.write_tenant("acme", "display_name = \"Acme\"\n");
    let guard_path = db.dir.path().join("guard.cedar");
    let a_text = "@id(\"no-push\")\nforbid (principal, action, resource) when { resource.name == \"push\" };\n";
    let b_text = "@id(\"no-read\")\nforbid (principal, action, resource) when { resource.name == \"read_file\" };\n";
    std::fs::write(&guard_path, a_text).unwrap();
    let with_guard = || TenancySection {
        keys_directory: Some(db.keys()),
        guard_policies: Some(guard_path.clone()),
        ..TenancySection::default()
    };
    let a = db.node_in("a", with_guard()).await;
    let b = db.node_in("b", with_guard()).await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    assert_eq!(db.report_of(&b).await["drift"], json!([]));

    std::fs::write(&guard_path, b_text).unwrap();
    db.write_tenant("acme", "display_name = \"Acme Corp\"\n");
    let report = db.report_of(&b).await;
    assert_eq!(report["drift"], json!(["guard", "tenant:acme"]), "{report}");
    assert_eq!(counter(&b, "drift", "guard"), 1);
    assert_eq!(counter(&b, "drift", "tenants"), 1);
    assert_eq!(counter(&b, "drift", "policies"), 0);
    let metrics = b.state().metrics.render();
    for set in ["guard", "tenants"] {
        let line = format!("attenuo_cluster_digest_drift{{set=\"{set}\"}} 1");
        assert!(metrics.contains(&line), "{line}");
    }
    for set in ["tenant_keys", "platform_keys"] {
        let line = format!("attenuo_cluster_digest_drift{{set=\"{set}\"}} 0");
        assert!(metrics.contains(&line), "{line}");
    }

    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "a node with other files served");
    assert_eq!(counter(&b, "mismatches", "guard"), 1);
    assert_eq!(counter(&b, "mismatches", "tenants"), 1);
    assert_eq!(counter(&b, "mismatches", "tenant_keys"), 0);
    let metrics = b.state().metrics.render();
    let line = "attenuo_cluster_takeover_digest_mismatches_total{set=\"guard\"} 1";
    assert!(metrics.contains(line), "{line}");

    // The leader's files again: the report clears the gauge.
    std::fs::write(&guard_path, a_text).unwrap();
    db.write_tenant("acme", "display_name = \"Acme\"\n");
    assert_eq!(db.report_of(&b).await["drift"], json!([]));
    assert_eq!(counter(&b, "drift", "guard"), 0);
    assert_eq!(counter(&b, "drift", "tenants"), 0);
}

/// The platform chain's key is a digest of its own (`platform-keys`): a standby whose platform
/// key files differ from the key the leader put on the platform chain (rotated, the first key
/// kept as a retired one, so the store's rules still take it) shows the drift and is refused at
/// its takeover until an operator accepts the files.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_with_another_platform_key_refuses_the_takeover() {
    let Some(db) = Db::new("a_standby_with_another_platform_key_refuses_the_takeover").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    let first = std::fs::read_to_string(db.platform_key()).unwrap();
    let in_force = in_force_on(&db).await;
    let platform = in_force["platform-keys"].as_str().unwrap().to_owned();
    assert_ne!(platform, "nokey", "{in_force}");
    let report = db.report_of(&b).await;
    assert_eq!(report["files"]["digests"]["platform-keys"], json!(platform));
    assert_eq!(
        report["in_memory"]["digests"]["platform-keys"],
        json!(platform)
    );
    assert_eq!(report["drift"], json!([]), "{report}");

    let previous = db
        .platform_key()
        .parent()
        .unwrap()
        .join(super::keys::PREVIOUS_DIR);
    std::fs::create_dir(&previous).unwrap();
    std::fs::write(previous.join("1.pem"), &first).unwrap();
    let rotated = new_key();
    std::fs::write(db.platform_key(), rotated.private_key_pem()).unwrap();
    let report = db.report_of(&b).await;
    assert_eq!(report["drift"], json!(["platform-keys"]), "{report}");
    assert_eq!(counter(&b, "drift", "platform_keys"), 1);
    assert!(!report.to_string().contains(&rotated.key_id()), "{report}");

    let platform_id = attenuo_core::TenantId::platform();
    let installed = b.state().unscoped_audit().chain_signer_kid(&platform_id);
    assert!(
        installed.is_some(),
        "b put the first key on the chain at its start"
    );
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(
        b.ready().await,
        None,
        "a node with another platform key served"
    );
    assert_eq!(counter(&b, "mismatches", "platform_keys"), 1);
    assert_eq!(
        b.state().unscoped_audit().chain_signer_kid(&platform_id),
        installed,
        "a refused takeover put the key it read on the platform chain"
    );
    let refused = b
        .state()
        .leadership
        .refused_override()
        .expect("a digest refusal leaves the value that accepts these files");
    b.state()
        .leadership
        .accept_cluster_digests(&refused.value())
        .unwrap();
    assert!(b.eventually_serving().await.is_some());
    assert_eq!(
        b.state()
            .unscoped_audit()
            .chain_signer_kid(&attenuo_core::TenantId::platform()),
        Some(rotated.key_id())
    );
}

/// The flags of a tenant's keys reload that drops the signing key (a bound reload: applied
/// only with its record).
fn drop_both() -> crate::tenancy::key_reload::TenantKeysReloadBody {
    crate::tenancy::key_reload::TenantKeysReloadBody {
        allow_drop_current: true,
        allow_drop_audit_key: true,
        ..Default::default()
    }
}

/// [`drop_both`] with the hold of a tenant whose dropped key the sink cannot rule out.
fn every_flag() -> crate::tenancy::key_reload::TenantKeysReloadBody {
    crate::tenancy::key_reload::TenantKeysReloadBody {
        allow_hold_unjudged: true,
        ..drop_both()
    }
}

/// A tenant's keys reload on a leader on Postgres records its new keys in the digests in force
/// before its record and its swap: one whose digests in force cannot be written is refused
/// (`cluster_in_force_unrecorded`) and changes nothing, neither the keys, nor the tenant's
/// chain, nor the digests in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_keys_reload_is_refused_when_its_keys_cannot_be_recorded_in_force() {
    let Some(db) =
        Db::new("a_tenant_keys_reload_is_refused_when_its_keys_cannot_be_recorded_in_force").await
    else {
        return;
    };
    db.write_tenant("acme", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let k0 = signing_kid(&a, "acme");
    let before = in_force_on(&db).await;
    let records = "SELECT count(*) FROM tenant_audit WHERE tool = 'admin.keys.reload'";
    let written = db.count(records);

    let k1 = new_key();
    let signing = db.keys().join("acme").join(super::keys::SIGNING_FILE);
    std::fs::write(&signing, k1.private_key_pem()).unwrap();
    refuse(
        &db,
        "cluster_in_force_entries",
        &format!("NEW.digest = '{}'", digest_of(&k1)),
    );
    let e = reload_in_term(&a, "acme", every_flag()).await.unwrap_err();
    assert_eq!(e.stable_code(), "cluster_in_force_unrecorded", "{e:?}");
    assert_eq!(signing_kid(&a, "acme"), k0);
    assert_eq!(db.count(records), written, "a record was written");
    assert_eq!(in_force_on(&db).await, before);
    unrefuse(&db, "cluster_in_force_entries");

    // Recorded, the reload goes in.
    reload_in_term(&a, "acme", every_flag()).await.unwrap();
    assert_eq!(signing_kid(&a, "acme"), k1.key_id());
    assert_eq!(
        in_force_on(&db).await["tenant-keys:acme"],
        json!(digest_of(&k1))
    );
}

/// What a leader that stops after a tenant's keys reload recorded its keys in force leaves:
/// the new keys in force, whatever came after. Here the reload's record in the tenant's chain
/// is refused (the reload is given up), and so is the record of the old keys in force that
/// would undo it, as when the leader stops in between. A standby with the old key files is
/// then refused at its takeover; with the new ones it takes over with no operator.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leader_lost_after_a_keys_reload_recorded_in_force_leaves_the_new_keys_in_force() {
    let Some(db) =
        Db::new("a_leader_lost_after_a_keys_reload_recorded_in_force_leaves_the_new_keys_in_force")
            .await
    else {
        return;
    };
    db.write_tenant("acme", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    let b = db.node_with_key_files("b").await;
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let k0 = signing_kid(&a, "acme");
    let old = in_force_on(&db).await["tenant-keys:acme"]
        .as_str()
        .unwrap()
        .to_owned();
    let signing = db.keys().join("acme").join(super::keys::SIGNING_FILE);
    let old_pem = std::fs::read(&signing).unwrap();
    let k1 = new_key();
    std::fs::write(&signing, k1.private_key_pem()).unwrap();
    refuse_as(
        &db,
        "test_refuse_record",
        "tenant_audit",
        "NEW.tool = 'admin.keys.reload'",
    );
    refuse_as(
        &db,
        "test_refuse_old",
        "cluster_in_force_entries",
        &format!("NEW.digest = '{old}'"),
    );
    let e = reload_in_term(&a, "acme", every_flag()).await.unwrap_err();
    assert_eq!(e.stable_code(), "admin_action_not_audited", "{e:?}");
    assert_eq!(signing_kid(&a, "acme"), k0, "the reload was given up");
    assert_eq!(
        in_force_on(&db).await["tenant-keys:acme"],
        json!(digest_of(&k1)),
        "the digests in force name the new keys"
    );
    drop(a);
    unrefuse_as(&db, "test_refuse_record", "tenant_audit");
    unrefuse_as(&db, "test_refuse_old", "cluster_in_force_entries");

    // A standby with the old key files.
    std::fs::write(&signing, &old_pem).unwrap();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(
        b.ready().await,
        None,
        "a standby with the old keys took over"
    );
    assert_eq!(counter(&b, "mismatches", "tenant_keys"), 1);

    // With the new ones.
    std::fs::write(&signing, k1.private_key_pem()).unwrap();
    assert!(b.eventually_serving().await.is_some());
    assert_eq!(signing_kid(&b, "acme"), k1.key_id());
    assert_eq!(counter(&b, "mismatches", "tenant_keys"), 1);
}

/// A tenant that lists among its retired keys the key another tenant's keys reload signs with
/// loses its keys at that reload, and the digests in force say so (`nokey`): a standby whose
/// files still give it that key is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_that_loses_its_keys_to_a_keys_reload_is_recorded_without_keys() {
    let Some(db) =
        Db::new("a_tenant_that_loses_its_keys_to_a_keys_reload_is_recorded_without_keys").await
    else {
        return;
    };
    db.write_tenant("acme", "");
    db.write_tenant("beta", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    // beta lists k among its retired keys.
    let k = new_key();
    let previous = db.keys().join("beta").join(super::keys::PREVIOUS_DIR);
    std::fs::create_dir_all(&previous).unwrap();
    std::fs::write(previous.join("1.pem"), k.private_key_pem()).unwrap();
    reload_in_term(&a, "beta", Default::default())
        .await
        .unwrap();
    assert_eq!(
        in_force_on(&db).await["tenant-keys:beta"],
        json!(keys_digest_on(&a, "beta"))
    );

    // acme signs with k: beta loses its keys.
    std::fs::write(
        db.keys().join("acme").join(super::keys::SIGNING_FILE),
        k.private_key_pem(),
    )
    .unwrap();
    reload_in_term(&a, "acme", every_flag()).await.unwrap();
    assert_eq!(signing_kid(&a, "acme"), k.key_id());
    let beta = a.state().tenants().tenant_keys("beta").unwrap();
    assert_eq!(beta.keys().unwrap_err().code(), "tenant_key_shared");
    let in_force = in_force_on(&db).await;
    assert_eq!(in_force["tenant-keys:beta"], json!("nokey"), "{in_force}");
    assert_eq!(
        in_force["tenant-keys:acme"],
        json!(digest_of(&k)),
        "{in_force}"
    );
}

/// What a report says of key files it cannot read: the error code only. A key file that
/// repeats another names the key's `kid` in its error, which the report does not show; nor
/// does it show a path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reports_key_errors_are_codes_only() {
    let Some(db) = Db::new("a_reports_key_errors_are_codes_only").await else {
        return;
    };
    db.write_tenant("acme", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let kid = signing_kid(&a, "acme");
    let dir = db.keys().join("acme");
    let previous = dir.join(super::keys::PREVIOUS_DIR);
    std::fs::create_dir_all(&previous).unwrap();
    std::fs::copy(
        dir.join(super::keys::SIGNING_FILE),
        previous.join("again.pem"),
    )
    .unwrap();
    let report = db.report_of(&a).await;
    assert_eq!(
        report["files"]["key_errors"]["acme"]["error"],
        json!("key_duplicate"),
        "{report}"
    );
    assert_eq!(
        digest_on(&a, "files", "tenant-keys:acme").await,
        json!("unreadable")
    );
    let shown = report.to_string();
    assert!(!shown.contains(&kid), "{shown}");
    assert!(!shown.contains("again.pem"), "{shown}");
    assert!(!shown.contains("<keys>"), "{shown}");
    assert!(
        !shown.contains(db.keys().to_string_lossy().as_ref()),
        "{shown}"
    );
    // A key directory its group may write: the rule of the key directory, here too.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::remove_dir_all(&previous).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        let report = db.report_of(&a).await;
        assert_eq!(
            report["files"]["key_errors"]["acme"]["error"],
            json!("key_file_unreadable"),
            "{report}"
        );
        assert_eq!(
            digest_on(&a, "files", "tenant-keys:acme").await,
            json!("unreadable")
        );
    }
}

/// A tenant whose key the standby cannot read at its takeover, or not in time, is held with
/// no keys, and the takeover goes on without an operator (part one's rule). The digests in
/// force keep the keys the last leader enforced for it, so the next takeover compares the
/// keys the tenant's files give with those.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_goes_on_without_a_tenants_unreadable_or_late_key() {
    for late in [false, true] {
        let Some(db) = Db::new("a_takeover_goes_on_without_a_tenants_unreadable_or_late_key").await
        else {
            return;
        };
        db.write_tenant("acme", "");
        db.write_tenant("beta", "");
        let a = db.node_with_key_files("a").await;
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        let b = db.node_with_key_files("b").await;
        assert_eq!(b.tick().await, Role::Standby);
        assert_eq!(a.ready().await, Some(1));
        let k0 = signing_kid(&a, "acme");
        let beta = in_force_on(&db).await["tenant-keys:beta"].clone();
        assert_ne!(beta, json!("nokey"));
        let (release, released) = std::sync::mpsc::channel::<()>();
        if late {
            // beta's read at the takeover waits past its deadline.
            let tenancy = b.state().tenancy().unwrap();
            *tenancy.key_read_deadline.lock().unwrap() = Some(Duration::from_millis(200));
            let released = std::sync::Mutex::new(released);
            let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
                if name == "beta" {
                    let _ = released.lock().unwrap().recv();
                }
            });
            *tenancy.before_key_read.lock().unwrap() = Some(hook);
        } else {
            db.spoil_key("beta");
        }

        drop(a);
        db.run_out();
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
        assert_eq!(
            b.ready().await,
            Some(2),
            "late {late}: refused for beta's keys"
        );
        let _ = release.send(());
        assert_eq!(counter(&b, "mismatches", "tenant_keys"), 0);
        let entry = b.state().tenants().tenant_keys("beta").unwrap();
        let code = if late {
            "keys_signer_failed"
        } else {
            "key_file_unreadable"
        };
        assert_eq!(entry.keys().unwrap_err().code(), code, "late {late}");
        assert_eq!(chain_signer(&b, "beta"), None);
        assert_eq!(signing_kid(&b, "acme"), k0);
        assert_eq!(
            in_force_on(&db).await["tenant-keys:beta"],
            beta,
            "late {late}: the digests in force keep beta's keys"
        );
    }
}

/// A report reads key files within a bound (it runs every few seconds and at each
/// `GET /admin/cluster`): a read not ended by then is `unchecked`, which is no drift, and goes
/// on on its thread; while it runs, the next report does not read that tenant's files again.
/// Once it ends, the next report reads them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reports_reads_of_key_files_are_bounded() {
    let Some(db) = Db::new("a_reports_reads_of_key_files_are_bounded").await else {
        return;
    };
    db.write_tenant("acme", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let tenancy = Arc::clone(a.state().tenancy().unwrap());
    *tenancy.report_key_reads_deadline.lock().unwrap() = Some(Duration::from_millis(200));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    let counted = Arc::clone(&calls);
    let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
        if name == "acme" {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = released.lock().unwrap().recv();
        }
    });
    *tenancy.before_report_key_read.lock().unwrap() = Some(hook);

    for _ in 0..2 {
        let report = db.report_of(&a).await;
        assert_eq!(
            report["files"]["digests"]["tenants"],
            json!("unchecked"),
            "{report}"
        );
        assert_eq!(
            digest_on(&a, "files", "tenant-keys:acme").await,
            json!("unchecked")
        );
        assert_eq!(report["drift"], json!([]), "{report}");
    }
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "a report read files a late read still reads"
    );

    // The read ends; the next report reads the files.
    drop(release);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !tenancy.report_key_reads.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline, "the late read did not end");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let report = db.report_of(&a).await;
    assert_ne!(
        report["files"]["digests"]["tenants"],
        json!("unchecked"),
        "{report}"
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(
        digest_on(&a, "files", "tenant-keys:acme").await,
        json!(keys_digest_on(&a, "acme"))
    );
}

/// A report with files that were not read in time: their sets are `unchecked`, `unread` names
/// them, and they show no drift, a tenant that this node has not loaded (another node added
/// it) included; the record of the digests in force still verifies, and there is no value to
/// accept files that were not all read. The node's own row is written each time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_whose_files_are_late_shows_no_drift() {
    let Some(db) = Db::new("a_report_whose_files_are_late_shows_no_drift").await else {
        return;
    };
    db.write_tenant("acme", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let b = db.node_with_key_files("b").await;
    assert_eq!(b.tick().await, Role::Standby);
    // Beta is in the digests in force and in the files, not in b's memory.
    db.write_tenant("beta", "");
    reload_tenants_on(&a).await.unwrap();
    let whole = db.report_of(&b).await;
    assert_eq!(whole["drift"], json!([]), "{whole}");
    assert_eq!(whole["in_force_verified"], json!(true), "{whole}");
    assert!(whole["files"].get("unread").is_none(), "{whole}");
    assert!(digest_on(&b, "files", "tenant:beta").await.is_string());

    let short = Duration::from_millis(100);
    for (read, unread, unchecked) in [
        (
            "config",
            &["agents", "keys", "operators"][..],
            &["agents", "keys", "operators"][..],
        ),
        ("keys", &["keys"], &["keys"]),
        ("guard", &["guard"], &["guard"]),
        ("tenants", &["tenants"], &["tenants"]),
        ("retired names", &["tenants"], &["tenants"]),
    ] {
        let name = format!("cluster report: {read}");
        b.state().reload_reads.set_limit(&name, short);
        let held = hold(b.state(), &name);
        for _ in 0..2 {
            let report = ends(db.report_of(&b)).await;
            assert_eq!(report["drift"], json!([]), "{read}: {report}");
            assert_eq!(report["in_force_verified"], json!(true), "{read}");
            let files = &report["files"];
            let names: Vec<&String> = files["unread"].as_object().unwrap().keys().collect();
            assert_eq!(names, unread, "{read}: {report}");
            let digests = files["digests"].as_object().unwrap();
            let not_read: Vec<&String> = digests
                .iter()
                .filter(|(_, d)| **d == json!("unchecked"))
                .map(|(set, _)| set)
                .collect();
            assert_eq!(not_read, unchecked, "{read}: {report}");
            // The rest is read, the platform chain's key files too.
            assert_eq!(
                digests["platform-keys"], whole["files"]["digests"]["platform-keys"],
                "{read}: {report}"
            );
        }
        let state = axum::extract::State(Arc::clone(b.state()));
        let axum::Json(status) = ends(crate::cluster_status::cluster_status(state))
            .await
            .unwrap();
        assert_eq!(status["drift"], json!([]), "{read}: {status}");
        for set in ["tenant:acme", "tenant-keys:acme"] {
            let late = status["files"]["digests"][set] == json!("unchecked");
            let tenants = ["tenants", "retired names"].contains(&read);
            assert_eq!(late, tenants, "{read}, {set}: {status}");
        }
        let in_force = &status["in_force"];
        assert_eq!(in_force["verified"], json!(true), "{read}: {status}");
        assert_eq!(in_force["accept_value"], Value::Null, "{read}: {status}");
        drop(held);
        b.state()
            .reload_reads
            .set_limit("no such read", Duration::ZERO);
    }
}

/// A new `[issuer]` key in `k2.pem`, the first one retired, in each file of `configs`; the
/// key, and what the files held.
fn rotate_issuer_key(db: &Db, configs: &[&str]) -> (attenuo_token::Issuer, Vec<String>) {
    let (first, second) = (db.dir.path().join("k1.pem"), db.dir.path().join("k2.pem"));
    let key = new_key();
    std::fs::write(&second, key.private_key_pem()).unwrap();
    let old = format!("private_key_pem_path = {:?}", first.display().to_string());
    let new = format!(
        "private_key_pem_path = {:?}\nprevious_key_paths = [{:?}]",
        second.display().to_string(),
        first.display().to_string()
    );
    let before = configs
        .iter()
        .map(|name| {
            let config = db.dir.path().join(name);
            let text = std::fs::read_to_string(&config).unwrap();
            assert!(text.contains(&old));
            std::fs::write(&config, text.replace(&old, &new)).unwrap();
            text
        })
        .collect();
    (key, before)
}

/// The leader `node` records its digests in force, as after a reload.
async fn record_in_force_on(node: &Node) {
    let state = Arc::clone(node.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move {
            state
                .blocking(crate::cluster_status::record_in_force_now)
                .await;
        },
    )
    .await;
}

/// The `[issuer]` key is rotated on the leader of a cluster without tenancy, and the leader
/// ships a checkpoint of the log signed with the new key. When its lease's connection is opened
/// again, its check judges that checkpoint under the keys in force and it goes on. A standby
/// that started before the rotation reads the key files again, at a reconnect and at its
/// takeover, and judges the log under them: no restart is needed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cluster_goes_on_after_an_issuer_key_rotation_with_a_reference() {
    for required in [true, false] {
        let test = "a_cluster_goes_on_after_an_issuer_key_rotation_with_a_reference";
        let Some(db) = Db::new(test).await else {
            return;
        };
        let (_reference, _sink, url) = Reference::start().await;
        let a = db.start_as("a", &url, required, false).await.unwrap();
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert!(a.eventually_serving().await.is_some());
        let b = db.start_as("b", &url, required, false).await.unwrap();
        assert_eq!(b.tick().await, Role::Standby);
        b.state().leadership.pause_ticks(true);

        let (key, _) = rotate_issuer_key(&db, &["attenuo-a.toml", "attenuo-b.toml"]);
        platform_reload_in_term(&a).await.unwrap();
        let state = Arc::clone(a.state());
        let (term, epoch) = state.leadership.serving().expect("a serves");
        let newest = crate::cluster::scoped(
            Some(crate::cluster::Scope::Term { term, epoch }),
            state.blocking(|s| {
                crate::checkpoint_tick(s).0.unwrap();
                s.unscoped_audit()
                    .checkpoints_before(u64::MAX, 1)
                    .unwrap()
                    .remove(0)
            }),
        )
        .await;
        assert_eq!(newest.kid, key.key_id());
        delivered_on(&a, "default", newest.seq).await;

        a.reopen_lease().await;
        assert_eq!(a.try_tick().await, Ok(Role::Leader { epoch: 1 }));
        b.reopen_lease().await;
        assert_eq!(b.try_tick().await, Ok(Role::Standby));
        let kid = |node: &Node| node.state().unscoped_audit().checkpoint_trust();
        assert!(
            !kid(&b).kids().any(|k| k == key.key_id()),
            "the check puts nothing in force"
        );

        drop(a);
        db.run_out();
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
        b.state().leadership.pause_ticks(false);
        assert!(b.eventually_serving().await.is_some(), "b does not serve");
        assert!(kid(&b).kids().any(|k| k == key.key_id()));
        assert!(b.state().leadership.rollback_detected().is_none());
    }
}

/// What the rollback check reads again of the `[issuer]` keys follows the rules of a keys
/// reload: another server's file, a key in two files, a file that is not read in time, and a
/// config with no key are refused with why, and an external signer is asked nothing at a
/// reconnect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_issuer_keys_are_read_again_by_the_rules_of_a_reload() {
    use crate::rollback::When;
    use attenuo_audit::DelegatedKeys as _;
    let test = "the_issuer_keys_are_read_again_by_the_rules_of_a_reload";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let node = db.start_as("a", &url, true, false).await.unwrap();
    let state = node.state();
    let config = state.config_path.clone().unwrap();
    let started_with = std::fs::read_to_string(&config).unwrap();
    let again = async |when| crate::issuer_keys::read_again(state, when).await;
    let kids = |keys: attenuo_audit::CheckpointKeys| {
        let mut kids: Vec<String> = keys.kids().map(str::to_owned).collect();
        kids.sort();
        kids
    };
    let held = kids(state.unscoped_audit().checkpoint_trust().uncapped_keys());
    assert_eq!(kids(again(When::Reconnect).await.unwrap()), held);

    let (key, _) = rotate_issuer_key(&db, &["attenuo-a.toml"]);
    let rotated = std::fs::read_to_string(&config).unwrap();
    let mut both = held.clone();
    both.push(key.key_id());
    both.sort();
    for when in [When::Reconnect, When::Takeover] {
        assert_eq!(kids(again(when).await.unwrap()), both);
    }
    let trusted = kids(state.unscoped_audit().checkpoint_trust().uncapped_keys());
    assert_eq!(trusted, held, "nothing is put in force");

    let refused = async |text: &str, why: &str| {
        std::fs::write(&config, text).unwrap();
        let e = again(When::Reconnect).await.err().unwrap();
        assert!(e.contains(why), "{why}: {e}");
        std::fs::write(&config, &rotated).unwrap();
    };
    let line = |text: &str, start: &str| {
        let line = text.lines().find(|l| l.starts_with(start));
        line.unwrap_or_else(|| panic!("no {start}")).to_owned()
    };
    let issuer = line(&rotated, "issuer = ");
    refused(
        &rotated.replace(&issuer, "issuer = \"https://another.example\""),
        "another server's file",
    )
    .await;
    let signing = line(&rotated, "private_key_pem_path");
    let first = line(&started_with, "private_key_pem_path");
    refused(&rotated.replace(&signing, &first), "same key").await;
    refused(&rotated.replace(&signing, ""), "sets no [issuer]").await;
    refused("[issuer", "TOML").await;
    let vault = "\n[issuer.vault]\naddress = \"https://127.0.0.1:1\"\nkey = \"k\"\n\
                 token_path = \"/nowhere\"\nkey_version = 1\nexpected_kids = []\n";
    refused(&started_with.replace(&first, vault), "restart this node").await;
    let delegated = format!("{vault}token_signing = \"delegated\"\n");
    refused(&started_with.replace(&first, &delegated), "token_signing").await;

    #[cfg(unix)]
    {
        let second = db.dir.path().join("k2.pem");
        let held = std::fs::read(&second).unwrap();
        std::fs::remove_file(&second).unwrap();
        crate::test_mkfifo(&second);
        state
            .reload_reads
            .set_limit("k2.pem", Duration::from_millis(100));
        refused(&rotated, "k2.pem").await;
        // The read waits for a writer: one that says nothing ends it.
        drop(
            std::fs::OpenOptions::new()
                .write(true)
                .open(&second)
                .unwrap(),
        );
        crate::test_end_fifo_reads(&second);
        std::fs::remove_file(&second).unwrap();
        std::fs::write(&second, held).unwrap();
        assert_eq!(kids(again(When::Reconnect).await.unwrap()), both);
    }

    // A retired key that was a delegated token key would vouch for the audit log: no.
    assert_eq!(node.tick().await, Role::Leader { epoch: 1 });
    assert!(node.ready().await.is_some());
    let time = |minutes| time::OffsetDateTime::now_utc() + time::Duration::minutes(minutes);
    let delegated = attenuo_token::DelegatedKey::generate().unwrap();
    let certificate = key
        .certify(
            &delegated,
            "default",
            "leader-1",
            time(0),
            time(60),
            time(90),
        )
        .unwrap();
    let retired = held[0].clone();
    let row = attenuo_audit::DelegatedKeyRow::new(
        &attenuo_core::TenantId::default_tenant(),
        &attenuo_token::KeyCertificate {
            kid: retired.clone(),
            ..certificate
        },
        Some(1),
        time(0),
    );
    let (term, epoch) = state.leadership.serving().unwrap();
    let scope = crate::cluster::Scope::Term { term, epoch };
    crate::cluster::scoped(
        Some(scope),
        state.blocking(move |s| {
            let stores = &s.tenants().default_tenant().stores;
            assert!(stores.leases.insert_delegated_key(&row.unwrap()).unwrap());
        }),
    )
    .await;
    for when in [When::Reconnect, When::Takeover] {
        let e = again(when).await.err().unwrap();
        assert!(
            e.contains(&retired) && e.contains("delegated token key"),
            "{e}"
        );
    }
}

/// With tenancy on, a file that moved the key to a source that does not work with it yet is
/// refused as a reload refuses it, at a takeover too, and the source is asked nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_issuer_keys_are_not_read_again_from_a_source_that_tenancy_refuses() {
    use crate::rollback::When;
    let test = "the_issuer_keys_are_not_read_again_from_a_source_that_tenancy_refuses";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let node = db.start_as("a", &url, true, true).await.unwrap();
    let state = node.state();
    let config = state.config_path.clone().unwrap();
    let text = std::fs::read_to_string(&config).unwrap();
    let file = text
        .lines()
        .find(|l| l.starts_with("private_key_pem_path"))
        .unwrap();
    let google = "\n[issuer.gcp_kms]\nkey = \"projects/p/locations/l/keyRings/r/cryptoKeys/k\"\n\
                  key_version = 1\nexpected_kids = [\"k\"]\ntoken_signing = \"direct\"\n\
                  max_signatures_per_second = 10\ncredentials = \"metadata\"\n";
    let hsm = "\n[issuer.pkcs11]\nmodule_path = \"/nowhere.so\"\nmodule_sha256 = \"00\"\n\
               slot_label = \"t\"\nkey_label = \"k\"\nmechanism = \"eddsa\"\n\
               token_signing = \"direct\"\npin_path = \"/nowhere\"\nexpected_kids = [\"k\"]\n";
    for (name, section) in [("gcp_kms", google), ("pkcs11", hsm)] {
        std::fs::write(&config, text.replace(file, section)).unwrap();
        for when in [When::Reconnect, When::Takeover] {
            let e = crate::issuer_keys::read_again(state, when).await;
            let e = e.err().unwrap();
            let why = format!("[issuer.{name}] is not supported with [tenancy] enabled");
            assert!(e.contains(&why), "{name}, {when:?}: {e}");
        }
    }
}

/// On a cluster without tenancy, where the `[issuer]` key signs the record of the digests in
/// force: a standby whose key files, or whose config file, are not read in time after the
/// leader rotated that key does not have the record's key in memory, so whether the record
/// verifies is not known. That is no drift; a set that was read and differs is still named.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_with_late_key_files_after_a_rotation_without_tenancy_does_not_show_every_set_as_drift(
) {
    let test = "a_report_with_late_key_files_after_a_rotation_without_tenancy";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let policies = db.dir.path().join("policies.cedar");
    let (one, other) = (
        "permit(principal, action, resource);\n",
        "forbid(principal, action, resource);\n",
    );
    std::fs::write(&policies, one).unwrap();
    let shared = db.dir.path().join("attenuo.toml");
    let text = std::fs::read_to_string(&shared).unwrap();
    let section = format!(
        "\n[policy]\npolicies_path = {:?}\n",
        policies.display().to_string()
    );
    std::fs::write(&shared, text + &section).unwrap();
    let a = db.start_as("a", "", false, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let b = db.start_as("b", "", false, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    // The rotation, in the config file of both nodes, then the leader's reload and a record of
    // the digests in force under the new key.
    let (key, before) = rotate_issuer_key(&db, &["attenuo-a.toml", "attenuo-b.toml"]);
    platform_reload_in_term(&a).await.unwrap();
    record_in_force_on(&a).await;
    assert_eq!(newest_in_force(&db).await.kid, key.key_id());
    let report = db.report_of(&b).await;
    assert_eq!(report["in_force_verified"], json!(true), "{report}");
    assert_eq!(report["drift"], json!([]), "{report}");

    let reads = &b.state().reload_reads;
    for read in ["keys", "config"] {
        let name = format!("cluster report: {read}");
        reads.set_limit(&name, Duration::from_millis(100));
        let held = hold(b.state(), &name);
        for (text, drift) in [(one, json!([])), (other, json!(["policies"]))] {
            std::fs::write(&policies, text).unwrap();
            let report = ends(db.report_of(&b)).await;
            assert_eq!(report["in_force_verified"], Value::Null, "{read}: {report}");
            assert_eq!(report["drift"], drift, "{read}: {report}");
            let body = ends(route_of(&b)).await;
            assert_eq!(body["in_force"]["verified"], Value::Null, "{read}: {body}");
            assert_eq!(body["drift"], drift, "{read}: {body}");
        }
        std::fs::write(&policies, one).unwrap();
        drop(held);
        reads.set_limit("no such read", Duration::ZERO);
    }
    // Key files that were read and do not give the record's key: it does not verify.
    std::fs::write(db.dir.path().join("attenuo-b.toml"), &before[1]).unwrap();
    let report = db.report_of(&b).await;
    assert_eq!(report["in_force_verified"], json!(false), "{report}");
    assert!(report["drift"].as_array().unwrap().len() >= 5, "{report}");
}

/// The same on a store enabled for tenancy, where the platform key signs the record: with the
/// `[issuer]` key rotated on the leader and its files (or the config file) late on the standby,
/// the record is known to verify, and a tenant whose file differs is the only drift.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_with_late_issuer_key_files_still_verifies_a_record_of_the_platform_key() {
    let test = "a_report_with_late_issuer_key_files_still_verifies_a_record_of_the_platform_key";
    let Some(db) = Db::new(test).await else {
        return;
    };
    db.write_tenant("acme", "display_name = \"Acme\"\n");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let b = db.node_with_key_files("b").await;
    assert_eq!(b.tick().await, Role::Standby);
    rotate_issuer_key(&db, &["attenuo.toml"]);
    platform_reload_in_term(&a).await.unwrap();
    reload_tenants_on(&a).await.unwrap();
    let platform = a.state().platform_chain().signer().expect("a platform key");
    assert_eq!(newest_in_force(&db).await.kid, platform.kid());
    let reads = &b.state().reload_reads;
    for read in ["keys", "config"] {
        let name = format!("cluster report: {read}");
        reads.set_limit(&name, Duration::from_millis(100));
        let held = hold(b.state(), &name);
        for (acme, drift) in [("Acme", json!([])), ("Other", json!(["tenant:acme"]))] {
            db.write_tenant("acme", &format!("display_name = \"{acme}\"\n"));
            let report = ends(db.report_of(&b)).await;
            assert_eq!(report["files"]["digests"]["keys"], "unchecked", "{report}");
            assert_eq!(report["in_force_verified"], true, "{read}: {report}");
            assert_eq!(report["drift"], drift, "{read}: {report}");
            let body = ends(route_of(&b)).await;
            assert_eq!(body["in_force"]["verified"], true, "{read}: {body}");
            assert_eq!(body["drift"], drift, "{read}: {body}");
        }
        db.write_tenant("acme", "display_name = \"Acme\"\n");
        drop(held);
        reads.set_limit("no such read", Duration::ZERO);
    }
}

/// On a cluster without tenancy, where the `[issuer]` key signs the record: the leader's keys
/// in memory are the keys in force, so while its key files are late a record that none of them
/// signed does not verify there: every set is drift, not null as on a standby. A keys reload
/// that has written its record and not yet swapped its keys is no such case: the report waits
/// for its swap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leader_without_tenancy_with_late_key_files_says_that_a_record_does_not_verify() {
    let Some(db) =
        Db::new("a_leader_without_tenancy_with_late_key_files_says_that_a_record_does_not_verify")
            .await
    else {
        return;
    };
    let a = db.start_as("a", "", false, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let reads = &a.state().reload_reads;
    reads.set_limit("cluster report: keys", Duration::from_millis(100));
    let held = hold(a.state(), "cluster report: keys");
    let plant = |row: &attenuo_audit::InForceRecord| {
        db.admin
            .execute_batch(&format!(
                "INSERT INTO cluster_in_force (epoch, seq, node_id, digests, kid, signature, \
                 recorded_at) VALUES (1, {}, '{}', '{}', '{}', 'AAAA', now())",
                row.seq + 1,
                row.node_id,
                row.digests,
                row.kid
            ))
            .unwrap();
    };

    // A keys reload between its record and its swap, under the lock it holds for both.
    let (state, key) = (Arc::clone(a.state()), new_key());
    let (term, epoch) = state.leadership.serving().expect("a serves");
    let (recorded, record) = tokio::sync::oneshot::channel();
    let reload = tokio::task::spawn_blocking(move || {
        crate::cluster::Scope::run(Some(crate::cluster::Scope::Term { term, epoch }), || {
            let _lock = state.leadership.in_force_lock.lock().unwrap();
            let store = state.leadership.cluster_store().unwrap();
            let digests = again(store.newest_in_force().unwrap().unwrap());
            let signer = key.detached_signer();
            store.record_in_force(epoch, &digests, &signer).unwrap();
            recorded.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(600));
            let new = crate::issuer_keys::IssuerKeys::new(key).unwrap();
            let tenant = Arc::clone(state.tenants().default_tenant());
            let swapped = state.leadership.change_memory(|c| tenant.keys.swap(new, c));
            swapped.unwrap();
        });
    });
    record.await.unwrap();
    let report = ends(db.report_of(&a)).await;
    assert_eq!(report["files"]["digests"]["keys"], "unchecked", "{report}");
    assert_eq!(report["in_force_verified"], true, "{report}");
    reload.await.unwrap();

    let b = db.start_as("b", "", false, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    b.state()
        .reload_reads
        .set_limit("cluster report: keys", Duration::from_millis(100));
    let held_b = hold(b.state(), "cluster report: keys");
    plant(&newest_in_force(&db).await);
    for (node, verified) in [(&a, json!(false)), (&b, Value::Null)] {
        let report = ends(db.report_of(node)).await;
        assert_eq!(report["files"]["digests"]["keys"], "unchecked", "{report}");
        assert_eq!(report["in_force_verified"], verified, "{report}");
        let body = ends(route_of(node)).await;
        assert_eq!(body["in_force"]["verified"], verified, "{body}");
        assert_eq!(body["drift"], report["drift"], "{body}");
        let drift = report["drift"].as_array().unwrap();
        let named = |set: &str| drift.iter().any(|d| d == set);
        for set in crate::cluster_status::SETS {
            assert_eq!(named(set), verified == json!(false), "{set}: {report}");
        }
    }
    drop((held, held_b));
}

/// What a report could not read is never taken as equal by a takeover: a standby whose tenant
/// file differs shows no drift while its reports do not get the files, and its takeover, which
/// reads them itself, is refused for that tenant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_compares_what_the_reports_could_not_read() {
    let Some(db) = Db::new("a_takeover_compares_what_the_reports_could_not_read").await else {
        return;
    };
    db.write_tenant("acme", "display_name = \"Acme\"\n");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let b = db.node_with_key_files("b").await;
    assert_eq!(b.tick().await, Role::Standby);
    db.write_tenant("acme", "display_name = \"Other\"\n");
    let reads = &b.state().reload_reads;
    reads.set_limit("cluster report: ", Duration::from_millis(100));
    let held = hold(b.state(), "cluster report: ");
    let report = ends(db.report_of(&b)).await;
    assert_eq!(report["drift"], json!([]), "{report}");
    assert_eq!(
        digest_on(&b, "files", "tenant:acme").await,
        json!("unchecked")
    );
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "served with files that differ");
    assert_eq!(counter(&b, "mismatches", "tenants"), 1);
    drop(held);
    // Read again, the report names it.
    reads.set_limit("no such read", Duration::ZERO);
    let report = db.report_of(&b).await;
    assert_eq!(report["drift"], json!(["tenant:acme"]), "{report}");
}

/// The last keys digests kept on `node`, by tenant name.
fn kept_on(node: &Node) -> std::collections::BTreeMap<String, String> {
    node.state()
        .leadership
        .kept_keys
        .lock()
        .unwrap()
        .last
        .clone()
}

/// A tenant whose key a takeover could not read keeps the keys digest in force, and a reload
/// on the new leader gives it only keys of that digest: a tenants reload makes no key for it
/// when its key file is missing, and leaves it with no keys when its files give other keys
/// (`tenant_keys_not_in_force`), as does a keys reload of the tenant; the digests in force do
/// not change. Disabled or removed, the tenant keeps its kept digest, so enabled or added
/// again it is held to it the same way. Its own key put back, a tenants reload puts it in force and the kept digest
/// goes. A report reads the kept digests and changes none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_kept_at_a_takeover_gets_only_the_keys_in_force() {
    for how in ["enabled", "disabled", "removed"] {
        let Some(db) = Db::new("a_tenant_kept_at_a_takeover_gets_only_the_keys_in_force").await
        else {
            return;
        };
        db.write_tenant("acme", "");
        db.write_tenant("beta", "");
        let a = db.node_with_key_files("a").await;
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        let b = db.node_with_key_files("b").await;
        assert_eq!(b.tick().await, Role::Standby);
        assert_eq!(a.ready().await, Some(1));
        let dir = db.keys().join("beta");
        let signing = dir.join(super::keys::SIGNING_FILE);
        let own = std::fs::read(&signing).unwrap();
        let kept = in_force_on(&db).await["tenant-keys:beta"].clone();
        db.spoil_key("beta");
        drop(a);
        db.run_out();
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
        assert_eq!(b.ready().await, Some(2));
        assert_eq!(
            kept_on(&b).get("beta").map(|d| json!(d)),
            Some(kept.clone())
        );
        assert_eq!(kept_on(&b).len(), 1, "only beta's digest is kept");

        // Its key file missing: no key is made.
        std::fs::remove_file(&dir).unwrap();
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        reload_tenants_on(&b).await.unwrap();
        assert!(!signing.exists(), "{how}: a key was made");
        assert!(b
            .state()
            .tenants()
            .tenant_keys("beta")
            .unwrap()
            .keys()
            .is_err());
        assert_eq!(in_force_on(&db).await["tenant-keys:beta"], kept);

        // Another key in its files: not put in force, by either reload.
        let other = new_key();
        std::fs::write(&signing, other.private_key_pem()).unwrap();
        reload_tenants_on(&b).await.unwrap();
        let entry = b.state().tenants().tenant_keys("beta").unwrap();
        assert_eq!(entry.keys().unwrap_err().code(), "tenant_keys_not_in_force");
        assert_eq!(chain_signer(&b, "beta"), None);
        assert_eq!(in_force_on(&db).await["tenant-keys:beta"], kept);
        let e = reload_in_term(&b, "beta", Default::default())
            .await
            .unwrap_err();
        assert_eq!(e.stable_code(), "tenant_keys_not_in_force", "{e:?}");
        assert_eq!(chain_signer(&b, "beta"), None);
        assert_eq!(in_force_on(&db).await["tenant-keys:beta"], kept);

        // A report, and the digests in memory, read the kept digests only: one kept for a
        // tenant with keys (as for a moment between a swap and its prune) stands for nothing,
        // and stays.
        let acme = keys_digest_on(&b, "acme");
        b.state()
            .leadership
            .kept_keys
            .lock()
            .unwrap()
            .last
            .insert("acme".into(), "for the test".into());
        db.report_of(&b).await;
        assert_eq!(
            digest_on(&b, "in_memory", "tenant-keys:acme").await,
            json!(acme)
        );
        let _ = crate::cluster_status::in_memory(b.state());
        assert_eq!(kept_on(&b).len(), 2, "a read changed the kept digests");
        b.state()
            .leadership
            .kept_keys
            .lock()
            .unwrap()
            .last
            .remove("acme");
        assert_eq!(keys_digest_on(&b, "acme"), acme);

        if how != "enabled" {
            // Disabled or removed: the digest stays kept. Enabled or added again, a first
            // load: another key is refused as before, and a missing key file makes none.
            let away = |db: &Db| {
                if how == "disabled" {
                    db.write_tenant("beta", "enabled = false\n");
                } else {
                    std::fs::remove_dir_all(db.tenants().join("beta")).unwrap();
                }
            };
            away(&db);
            reload_tenants_on(&b).await.unwrap();
            assert_eq!(
                kept_on(&b).get("beta").map(|d| json!(d)),
                Some(kept.clone()),
                "{how}"
            );
            let away_digest = if how == "disabled" {
                json!("nokey")
            } else {
                Value::Null
            };
            assert_eq!(in_force_on(&db).await["tenant-keys:beta"], away_digest);
            db.write_tenant("beta", "");
            reload_tenants_on(&b).await.unwrap();
            let entry = b.state().tenants().tenant_keys("beta").unwrap();
            assert_eq!(
                entry.keys().unwrap_err().code(),
                "tenant_keys_not_in_force",
                "{how}"
            );
            assert_eq!(chain_signer(&b, "beta"), None);
            assert_eq!(in_force_on(&db).await["tenant-keys:beta"], kept);
            away(&db);
            reload_tenants_on(&b).await.unwrap();
            std::fs::remove_file(&signing).unwrap();
            db.write_tenant("beta", "");
            reload_tenants_on(&b).await.unwrap();
            assert!(
                !signing.exists(),
                "{how}: a key was made for a tenant back again"
            );
            assert_eq!(chain_signer(&b, "beta"), None);
            assert_eq!(in_force_on(&db).await["tenant-keys:beta"], kept);
        }
        // Its own key back: in force, and the kept digest goes.
        std::fs::write(&signing, &own).unwrap();
        reload_tenants_on(&b).await.unwrap();
        assert_eq!(json!(keys_digest_on(&b, "beta")), kept);
        assert!(chain_signer(&b, "beta").is_some());
        assert!(kept_on(&b).is_empty(), "{:?}", kept_on(&b));
        assert_eq!(in_force_on(&db).await["tenant-keys:beta"], kept);
    }
}

/// The value of the last keys digest of `tenant` in the record of the digests in force.
async fn last_keys_of(db: &Db, tenant: &str) -> Value {
    in_force_on(db).await[format!("tenant-keys-kept:{tenant}")].clone()
}

/// How `beta` is turned off: its file says so, or its directory is gone.
fn turn_off(db: &Db, how: &str) {
    if how == "disabled" {
        db.write_tenant("beta", "enabled = false\n");
    } else {
        std::fs::remove_dir_all(db.tenants().join("beta")).unwrap();
    }
}

/// A new node takes over from `last` with no operator, at `epoch`, after every other node is
/// gone.
async fn succeed(db: &Db, last: Node, name: &str, epoch: u64) -> Node {
    drop(last);
    db.run_out();
    let next = db.node_with_key_files(name).await;
    assert_eq!(next.tick().await, Role::Leader { epoch });
    assert_eq!(next.ready().await, Some(epoch), "{name} was refused");
    next
}

/// A tenant that is disabled or removed keeps the last keys digest in force for it in the
/// record of the digests in force, whether its keys were served until then or could not be read
/// by the leader: over two takeovers, each by a node started anew with none left running, and
/// each with no operator, since no node is compared by that entry. Turned on again it gets only
/// keys of that digest: other keys are refused (`tenant_keys_not_in_force`), a missing key file
/// makes none, and its own keys are served, after which the entry is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_that_is_off_is_held_to_its_last_keys_in_later_terms() {
    for (how, unreadable) in [
        ("disabled", false),
        ("removed", false),
        ("disabled", true),
        ("removed", true),
    ] {
        let what = format!("{how}, unreadable before: {unreadable}");
        let Some(db) = Db::new("a_tenant_that_is_off_is_held_to_its_last_keys").await else {
            return;
        };
        db.write_tenant("acme", "");
        db.write_tenant("beta", "");
        let mut leader = db.node_with_key_files("a").await;
        let mut epoch = 1;
        assert_eq!(leader.tick().await, Role::Leader { epoch });
        assert_eq!(leader.ready().await, Some(epoch));
        let dir = db.keys().join("beta");
        let signing = dir.join(super::keys::SIGNING_FILE);
        let own = std::fs::read(&signing).unwrap();
        let last = in_force_on(&db).await["tenant-keys:beta"].clone();
        assert_eq!(last, json!(keys_digest_on(&leader, "beta")));
        assert_eq!(last_keys_of(&db, "beta").await, Value::Null, "{what}");
        if unreadable {
            db.spoil_key("beta");
            epoch += 1;
            leader = succeed(&db, leader, "b", epoch).await;
            assert_eq!(in_force_on(&db).await["tenant-keys:beta"], last);
            assert_eq!(last_keys_of(&db, "beta").await, Value::Null, "{what}");
            std::fs::remove_file(&dir).unwrap();
            std::fs::create_dir(&dir).unwrap();
        }
        // Off, by a tenants reload.
        turn_off(&db, how);
        reload_tenants_on(&leader).await.unwrap();
        let off_digest = if how == "disabled" {
            json!("nokey")
        } else {
            Value::Null
        };
        assert_eq!(last_keys_of(&db, "beta").await, last, "{what}");
        assert_eq!(in_force_on(&db).await["tenant-keys:beta"], off_digest);
        // Another reload writes it again.
        reload_tenants_on(&leader).await.unwrap();
        assert_eq!(last_keys_of(&db, "beta").await, last, "{what}");
        // Two takeovers.
        for name in ["c", "d"] {
            epoch += 1;
            leader = succeed(&db, leader, name, epoch).await;
            assert_eq!(last_keys_of(&db, "beta").await, last, "{what}, {name}");
            assert_eq!(in_force_on(&db).await["tenant-keys:beta"], off_digest);
        }
        // On again with no key file: none is made.
        let _ = std::fs::remove_file(&signing);
        db.write_tenant("beta", "");
        reload_tenants_on(&leader).await.unwrap();
        assert!(!signing.exists(), "{what}: a key was made");
        // The tenant is enabled now, so its keys digest itself names the keys it must have.
        assert_eq!(in_force_on(&db).await["tenant-keys:beta"], last, "{what}");
        assert_eq!(last_keys_of(&db, "beta").await, Value::Null, "{what}");
        turn_off(&db, how);
        reload_tenants_on(&leader).await.unwrap();
        assert_eq!(last_keys_of(&db, "beta").await, last, "{what}");
        // With other keys: refused, by either reload.
        std::fs::write(&signing, new_key().private_key_pem()).unwrap();
        db.write_tenant("beta", "");
        reload_tenants_on(&leader).await.unwrap();
        let entry = leader.state().tenants().tenant_keys("beta").unwrap();
        assert_eq!(
            entry.keys().unwrap_err().code(),
            "tenant_keys_not_in_force",
            "{what}"
        );
        assert_eq!(chain_signer(&leader, "beta"), None);
        let e = reload_in_term(&leader, "beta", Default::default())
            .await
            .unwrap_err();
        assert_eq!(e.stable_code(), "tenant_keys_not_in_force", "{e:?}");
        assert_eq!(in_force_on(&db).await["tenant-keys:beta"], last, "{what}");
        // With its own: served, and no entry is left.
        std::fs::write(&signing, &own).unwrap();
        reload_tenants_on(&leader).await.unwrap();
        assert_eq!(json!(keys_digest_on(&leader, "beta")), last, "{what}");
        assert_eq!(in_force_on(&db).await["tenant-keys:beta"], last, "{what}");
        assert_eq!(last_keys_of(&db, "beta").await, Value::Null, "{what}");
        assert!(kept_on(&leader).is_empty(), "{what}");
    }
}

/// A retired name holds nobody to its last keys, also when the retire's commit gave no answer
/// and so left them in the record of the digests in force: the next tenants reload, with the
/// tenant's directory there or not, or the next takeover finds the name retired and takes the
/// entry out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_keys_of_a_name_retired_with_no_answer_go_later() {
    for (how, takeover) in [("disabled", false), ("removed", false), ("removed", true)] {
        let what = format!("{how}, by a takeover: {takeover}");
        let Some(db) = Db::new("the_last_keys_of_a_name_retired_with_no_answer_go_later").await
        else {
            return;
        };
        db.write_tenant("acme", "");
        db.write_tenant("beta", "");
        let a = db.node_with_key_files("a").await;
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(a.ready().await, Some(1));
        turn_off(&db, how);
        reload_tenants_on(&a).await.unwrap();
        let last = kept_on(&a)["beta"].clone();
        retire_unsigned_on(&a, "beta").await.unwrap();
        // As a retire of unknown outcome leaves it: the name retired, the digest kept in
        // memory and in the record that the next change writes.
        a.state()
            .leadership
            .kept_keys
            .lock()
            .unwrap()
            .last
            .insert("beta".into(), last.clone());
        let dir = db.keys().join("acme");
        let (signing, prev) = (
            dir.join(super::keys::SIGNING_FILE),
            dir.join(super::keys::PREVIOUS_DIR),
        );
        std::fs::create_dir_all(&prev).unwrap();
        std::fs::rename(&signing, prev.join("1.pem")).unwrap();
        db.write_key("acme", &new_key());
        reload_in_term(&a, "acme", Default::default())
            .await
            .unwrap();
        assert_eq!(last_keys_of(&db, "beta").await, json!(last), "{what}");

        let leader = if takeover {
            succeed(&db, a, "b", 2).await
        } else {
            reload_tenants_on(&a).await.unwrap();
            a
        };
        assert_eq!(last_keys_of(&db, "beta").await, Value::Null, "{what}");
        assert!(kept_on(&leader).is_empty(), "{what}");
    }
}

/// A tenant held since its first load never had keys in force, so turning it off keeps no
/// digest: turned on again with other keys it is served. One that was served before it was
/// held keeps its digest, and so does one held at a takeover, where the node cannot tell.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_that_never_had_keys_in_force_is_held_to_none() {
    for how in ["disabled", "removed"] {
        let Some(db) = Db::new("a_tenant_that_never_had_keys_in_force_is_held_to_none").await
        else {
            return;
        };
        let (reference, _sink, url) = Reference::start().await;
        db.write_tenant("acme", "");
        let a = db.start_with("a", &url, false).await.expect("a starts");
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(a.ready().await, Some(1));
        let held = |node: &Node| {
            let entry = node.state().tenants().tenant_keys("beta").unwrap();
            entry.keys().err().map(|e| e.code())
        };

        // The sink holds a checkpoint of its chain under a key its files do not list.
        reference.plant("beta", &new_key(), 3);
        db.write_tenant("beta", "");
        db.write_key("beta", &new_key());
        // A second reload finds it held and in the digests in force.
        for _ in 0..2 {
            reload_tenants_on(&a).await.unwrap();
            assert_eq!(held(&a), Some("tenant_chain_unjudged"), "{how}");
        }
        let read = in_force_on(&db).await["tenant-keys:beta"].clone();
        assert_eq!(read.as_str().map(str::len), Some(64), "{how}: {read}");
        turn_off(&db, how);
        reload_tenants_on(&a).await.unwrap();
        assert!(kept_on(&a).is_empty(), "{how}");
        assert_eq!(last_keys_of(&db, "beta").await, Value::Null, "{how}");

        // Put right with other keys: served.
        reference.planted.lock().unwrap().remove("beta");
        let own = new_key();
        db.write_key("beta", &own);
        db.write_tenant("beta", "");
        reload_tenants_on(&a).await.unwrap();
        assert_eq!(held(&a), None, "{how}");
        assert_eq!(chain_signer(&a, "beta"), Some(own.key_id()), "{how}");

        // Those were in force: turned off, it is held to them.
        turn_off(&db, how);
        reload_tenants_on(&a).await.unwrap();
        let last = json!(digest_of(&own));
        assert_eq!(last_keys_of(&db, "beta").await, last, "{how}");
        db.write_tenant("beta", "");
        reload_tenants_on(&a).await.unwrap();
        assert_eq!(held(&a), None, "{how}");

        // Served, then held by an operator's keys reload: turned off, it keeps its digest.
        reference.plant("beta", &own, 1);
        db.write_key("beta", &new_key());
        reload_in_term(&a, "beta", every_flag()).await.unwrap();
        assert_eq!(held(&a), Some("tenant_chain_unjudged"), "{how}");
        let last = in_force_on(&db).await["tenant-keys:beta"].clone();
        turn_off(&db, how);
        reload_tenants_on(&a).await.unwrap();
        assert_eq!(last_keys_of(&db, "beta").await, last, "{how}");
    }
}

/// A tenant that had keys in force keeps their digest when it is turned off, whatever became of
/// it in the same term: held, with keys that cannot be read since, held again, or with a key
/// that is another tenant's now. The digests in force name that digest while its keys cannot
/// be read, so the next leader compares its files with it. Other keys are refused afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_that_had_keys_in_force_keeps_them_through_every_hold() {
    for how in ["unreadable", "held again", "shared"] {
        let Some(db) =
            Db::new("a_tenant_that_had_keys_in_force_keeps_them_through_every_hold").await
        else {
            return;
        };
        let (reference, _sink, url) = Reference::start().await;
        db.write_tenant("acme", "");
        db.write_tenant("beta", "");
        let first = new_key();
        db.write_key("beta", &first);
        let a = db.start_with("a", &url, false).await.expect("a starts");
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(a.ready().await, Some(1));
        let code = |node: &Node| {
            let entry = node.state().tenants().tenant_keys("beta").unwrap();
            entry.keys().err().map(|e| e.code())
        };

        let last = if how == "shared" {
            // acme signs with beta's retired key.
            let k = new_key();
            let previous = db.keys().join("beta").join(super::keys::PREVIOUS_DIR);
            std::fs::create_dir_all(&previous).unwrap();
            std::fs::write(previous.join("1.pem"), k.private_key_pem()).unwrap();
            reload_in_term(&a, "beta", Default::default())
                .await
                .unwrap();
            let last = in_force_on(&db).await["tenant-keys:beta"].clone();
            db.write_key("acme", &k);
            reload_in_term(&a, "acme", every_flag()).await.unwrap();
            assert_eq!(code(&a), Some("tenant_key_shared"));
            reload_tenants_on(&a).await.unwrap();
            last
        } else {
            // Held by an operator's keys reload, then its key cannot be read.
            reference.plant("beta", &first, 1);
            let second = new_key();
            db.write_key("beta", &second);
            reload_in_term(&a, "beta", every_flag()).await.unwrap();
            assert_eq!(code(&a), Some("tenant_chain_unjudged"));
            let last = in_force_on(&db).await["tenant-keys:beta"].clone();
            assert_eq!(last, json!(digest_of(&second)));
            db.spoil_key("beta");
            for _ in 0..2 {
                reload_tenants_on(&a).await.unwrap();
                assert_eq!(code(&a), Some("key_file_unreadable"), "{how}");
                assert_eq!(in_force_on(&db).await["tenant-keys:beta"], last, "{how}");
            }
            if how == "held again" {
                db.write_key("beta", &second);
                reload_tenants_on(&a).await.unwrap();
                assert_eq!(code(&a), Some("tenant_chain_unjudged"));
            }
            last
        };
        assert_eq!(last.as_str().map(str::len), Some(64), "{how}: {last}");
        turn_off(&db, "disabled");
        reload_tenants_on(&a).await.unwrap();
        assert_eq!(last_keys_of(&db, "beta").await, last, "{how}");

        reference.planted.lock().unwrap().remove("beta");
        let _ = std::fs::remove_dir_all(db.keys().join("beta"));
        db.write_key("beta", &new_key());
        db.write_tenant("beta", "");
        reload_tenants_on(&a).await.unwrap();
        assert_eq!(code(&a), Some("tenant_keys_not_in_force"), "{how}");
    }
}

/// A tenants reload that turns a tenant off while the tenant's own keys reload waits, its new
/// keys named in the digests in force already, keeps the digest of the keys in force, and no
/// record names the new ones from then on: the keys reload is refused, and the tenant turned on
/// again is served with the keys it had. So it is when the leader is lost before the keys
/// reload ends, with the tenant off or on again by then: a node with the same files takes over
/// with no operator.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tenant_turned_off_during_its_keys_reload_keeps_the_keys_in_force() {
    for (how, lost, on_again) in [
        ("disabled", false, false),
        ("removed", false, false),
        ("disabled", false, true),
        ("disabled", true, false),
        ("disabled", true, true),
        ("removed", true, true),
    ] {
        let Some(db) =
            Db::new("a_tenant_turned_off_during_its_keys_reload_keeps_the_keys_in_force").await
        else {
            return;
        };
        db.write_tenant("acme", "");
        db.write_tenant("beta", "");
        let (own, other) = (new_key(), new_key());
        db.write_key("beta", &own);
        let a = db.node_with_key_files("a").await;
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(a.ready().await, Some(1));
        let last = in_force_on(&db).await["tenant-keys:beta"].clone();
        assert_eq!(last, json!(digest_of(&own)));

        let (reached, at_record) = tokio::sync::oneshot::channel();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let once = std::sync::Mutex::new(Some((reached, wait)));
        let hook: super::TestHook = Arc::new(move |_: &str| {
            if let Some((reached, wait)) = once.lock().unwrap().take() {
                reached.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(60)).unwrap();
            }
        });
        let tenancy = Arc::clone(a.state().tenancy().unwrap());
        *tenancy.before_tenant_record.lock().unwrap() = Some(hook);
        db.write_key("beta", &other);
        let (refused, b) = tokio::join!(reload_in_term(&a, "beta", every_flag()), async {
            at_record.await.unwrap();
            assert_eq!(
                in_force_on(&db).await["tenant-keys:beta"],
                json!(digest_of(&other)),
                "{how}: named ahead"
            );
            turn_off(&db, how);
            // The record of the reload, then one made after its swap.
            for _ in 0..2 {
                reload_tenants_on(&a).await.unwrap();
                let recorded = in_force_on(&db).await;
                let off = ["nokey", ""][usize::from(how == "removed")];
                assert_eq!(recorded["tenant-keys:beta"].as_str().unwrap_or(""), off);
                assert_eq!(recorded["tenant-keys-kept:beta"], last, "{how}: {recorded}");
            }
            if on_again {
                db.write_key("beta", &own);
                db.write_tenant("beta", "");
                reload_tenants_on(&a).await.unwrap();
                assert_eq!(chain_signer(&a, "beta"), Some(own.key_id()), "{how}");
                assert_eq!(in_force_on(&db).await["tenant-keys:beta"], last, "{how}");
            }
            let next = if lost {
                a.state().leadership.pause_ticks(true);
                db.run_out();
                let b = db.node_with_key_files("b").await;
                assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
                assert_eq!(b.ready().await, Some(2), "refused with the same files");
                Some(b)
            } else {
                None
            };
            go.send(()).unwrap();
            next
        });
        let refused = refused.unwrap_err();
        assert!(
            lost || refused.stable_code() == "tenant_unknown",
            "{refused:?}"
        );
        let of = ["tenant-keys-kept:beta", "tenant-keys:beta"][usize::from(on_again)];
        assert_eq!(in_force_on(&db).await[of], last, "{how}");

        let a = b.unwrap_or(a);
        db.write_key("beta", &own);
        db.write_tenant("beta", "");
        reload_tenants_on(&a).await.unwrap();
        assert_eq!(chain_signer(&a, "beta"), Some(own.key_id()), "{how}");
        assert_eq!(in_force_on(&db).await["tenant-keys:beta"], last, "{how}");
    }
}

/// Two changes that name the same digest ahead: the end of the first, and a third that cannot
/// be recorded, leave the second named in the digests in force until it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_named_ahead_stays_named_when_another_of_the_same_name_ends() {
    let Some(db) =
        Db::new("a_change_named_ahead_stays_named_when_another_of_the_same_name_ends").await
    else {
        return;
    };
    db.write_tenant("beta", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let own = in_force_on(&db).await["tenant-keys:beta"].clone();
    let state = Arc::clone(a.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    let scope = crate::cluster::Scope::Term { term, epoch };
    let named = crate::cluster::scoped(Some(scope), async {
        let entry = state.tenants().tenant_keys("beta").unwrap();
        let ahead =
            |digest: String| crate::cluster_status::record_ahead(&state, "beta", &entry, digest);
        let first = ahead("1".repeat(64)).unwrap();
        let second = ahead("2".repeat(64)).unwrap();
        drop(first);
        let after_first = in_force_on(&db).await["tenant-keys:beta"].clone();
        let long = "3".repeat(attenuo_audit::IN_FORCE_DIGESTS_MAX);
        assert!(ahead(long).is_err(), "too long to be recorded");
        assert!(!unrecorded(&a), "nothing was sent");
        let now = crate::cluster_status::in_memory(&state).0["tenant-keys:beta"].clone();
        drop(second);
        (after_first, now)
    })
    .await;
    assert_eq!(named, (json!("2".repeat(64)), "2".repeat(64)));
    assert_eq!(in_force_on(&db).await["tenant-keys:beta"], own);
}

/// Which hook of a tenant's keys reload a test stops it at ([`stopped_at`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StopAt {
    /// Its tenant was found on; its new keys are not named yet.
    Naming,
    /// Its new keys are named in the digests in force; its record is not written yet.
    Record,
}

/// A keys reload of `tenant` with every flag, stopped `at` while `meanwhile` runs.
async fn stopped_at<T>(
    node: &Node,
    tenant: &'static str,
    at: StopAt,
    meanwhile: impl std::future::Future<Output = T>,
) -> (Result<Value, crate::error::ApiError>, T) {
    let (reached, stopped) = tokio::sync::oneshot::channel();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let once = std::sync::Mutex::new(Some((reached, wait)));
    let hook: super::TestHook = Arc::new(move |name: &str| {
        if name != tenant {
            return;
        }
        let stop = once.lock().unwrap().take();
        if let Some((reached, wait)) = stop {
            reached.send(()).unwrap();
            wait.recv_timeout(Duration::from_secs(60)).unwrap();
        }
    });
    let tenancy = Arc::clone(node.state().tenancy().unwrap());
    let slot = match at {
        StopAt::Naming => &tenancy.before_keys_named,
        StopAt::Record => &tenancy.before_tenant_record,
    };
    *slot.lock().unwrap() = Some(hook);
    let out = tokio::join!(reload_in_term(node, tenant, every_flag()), async {
        stopped.await.unwrap();
        let out = meanwhile.await;
        go.send(()).unwrap();
        out
    });
    *slot.lock().unwrap() = None;
    out
}

/// The mark of a leader whose digests in force wait to be recorded again.
fn unrecorded(node: &Node) -> bool {
    node.state()
        .leadership
        .counters()
        .in_force_unrecorded
        .load(std::sync::atomic::Ordering::SeqCst)
        != 0
}

/// A keys reload that a tenants reload ends right before it names its new keys, its tenant off
/// or on again with the keys it had, is refused and names nothing: no record of the digests in
/// force has its keys, and a node with the same files takes over with no operator.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keys_reload_ended_before_it_names_its_keys_names_nothing() {
    for on_again in [false, true] {
        let Some(db) = Db::new("a_keys_reload_ended_before_it_names_its_keys_names_nothing").await
        else {
            return;
        };
        db.write_tenant("acme", "");
        db.write_tenant("beta", "");
        let (own, other) = (new_key(), new_key());
        db.write_key("beta", &own);
        let a = db.node_with_key_files("a").await;
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(a.ready().await, Some(1));
        let last = json!(digest_of(&own));
        refuse_as(
            &db,
            "test_refuse_ended",
            "cluster_in_force_entries",
            &format!("NEW.digest = '{}'", digest_of(&other)),
        );
        db.write_key("beta", &other);
        let (refused, ()) = stopped_at(&a, "beta", StopAt::Naming, async {
            turn_off(&db, "disabled");
            reload_tenants_on(&a).await.unwrap();
            db.write_key("beta", &own);
            if on_again {
                db.write_tenant("beta", "");
                reload_tenants_on(&a).await.unwrap();
            }
        })
        .await;
        assert_eq!(refused.unwrap_err().stable_code(), "tenant_unknown");
        let of = ["tenant-keys-kept:beta", "tenant-keys:beta"][usize::from(on_again)];
        assert_eq!(in_force_on(&db).await[of], last);
        assert!(!unrecorded(&a));
        unrefuse_as(&db, "test_refuse_ended", "cluster_in_force_entries");
        let _b = succeed(&db, a, "b", 2).await;
        assert_eq!(in_force_on(&db).await[of], last);
    }
}

/// A keys reload that ended stays out of the digests in force when a second one of the tenant,
/// turned on again, is named: the end of the first leaves the second named until it is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ended_keys_reload_does_not_take_the_place_of_a_later_one() {
    let Some(db) = Db::new("an_ended_keys_reload_does_not_take_the_place_of_a_later_one").await
    else {
        return;
    };
    db.write_tenant("beta", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let state = Arc::clone(a.state());
    let ended = state.tenants().tenant_keys("beta").unwrap();
    turn_off(&db, "disabled");
    reload_tenants_on(&a).await.unwrap();
    db.write_tenant("beta", "");
    reload_tenants_on(&a).await.unwrap();
    let entry = state.tenants().tenant_keys("beta").unwrap();
    assert!(!Arc::ptr_eq(&ended, &entry));
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    let scope = crate::cluster::Scope::Term { term, epoch };
    crate::cluster::scoped(Some(scope), async {
        let name = |entry, digit: &str| {
            crate::cluster_status::record_ahead(&state, "beta", entry, digit.repeat(64))
        };
        let second = name(&entry, "2").unwrap();
        let first = name(&ended, "1");
        assert!(
            matches!(first, Err(crate::cluster_status::NotAhead::Ended)),
            "{:?}",
            first.err()
        );
        crate::cluster_status::record_in_force_now(&state);
        let named = in_force_on(&db).await["tenant-keys:beta"].clone();
        assert_eq!(named, json!("2".repeat(64)));
        drop(second);
    })
    .await;
}

/// A tenant with no readable key gets one by a tenants reload while its own keys reload waits,
/// other keys named already: that reload ends the keys reload, and its own record names the
/// keys it gives. So a node with the same files takes over with no operator, also when the
/// leader is lost before the keys reload answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tenants_reload_that_gives_keys_ends_the_keys_reload_of_that_tenant() {
    for lost in [false, true] {
        let Some(db) =
            Db::new("a_tenants_reload_that_gives_keys_ends_the_keys_reload_of_that_tenant").await
        else {
            return;
        };
        db.write_tenant("acme", "");
        db.write_tenant("beta", "");
        db.spoil_key("beta");
        let a = db.node_with_key_files("a").await;
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(a.ready().await, Some(1));
        assert!(a
            .state()
            .tenants()
            .tenant_keys("beta")
            .unwrap()
            .keys()
            .is_err());
        let dir = db.keys().join("beta");
        std::fs::remove_file(&dir).unwrap();
        std::fs::create_dir(&dir).unwrap();
        let (given, other) = (new_key(), new_key());
        db.write_key("beta", &other);
        let (refused, b) = stopped_at(&a, "beta", StopAt::Record, async {
            let named = in_force_on(&db).await["tenant-keys:beta"].clone();
            assert_eq!(named, json!(digest_of(&other)), "named ahead");
            db.write_key("beta", &given);
            reload_tenants_on(&a).await.unwrap();
            assert_eq!(chain_signer(&a, "beta"), Some(given.key_id()));
            let recorded = in_force_on(&db).await["tenant-keys:beta"].clone();
            assert_eq!(recorded, json!(digest_of(&given)));
            if !lost {
                return None;
            }
            a.state().leadership.pause_ticks(true);
            db.run_out();
            let b = db.node_with_key_files("b").await;
            assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
            assert_eq!(b.ready().await, Some(2), "refused with the same files");
            Some(b)
        })
        .await;
        let refused = refused.unwrap_err();
        assert!(
            lost || refused.stable_code() == "tenant_unknown",
            "{refused:?}"
        );
        let now = b.as_ref().unwrap_or(&a);
        assert_eq!(chain_signer(now, "beta"), Some(given.key_id()));
        let recorded = in_force_on(&db).await["tenant-keys:beta"].clone();
        assert_eq!(recorded, json!(digest_of(&given)));
    }
}

/// A tenant held while its keys reload waits, its new keys named already, ends that reload: the
/// leader's next report records the digests in force again, with the keys the tenant had.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hold_during_a_keys_reload_has_the_digests_in_force_recorded_again() {
    // At a new database connection, and for an import or a chain.
    for refused_keys in [false, true] {
        let Some(db) =
            Db::new("a_hold_during_a_keys_reload_has_the_digests_in_force_recorded_again").await
        else {
            return;
        };
        db.write_tenant("acme", "");
        db.write_tenant("beta", "");
        let (own, other) = (new_key(), new_key());
        db.write_key("beta", &own);
        let a = db.node_with_key_files("a").await;
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(a.ready().await, Some(1));
        db.write_key("beta", &other);
        let hold = |tenant: &'static str| {
            let state = Arc::clone(a.state());
            tokio::task::spawn_blocking(move || {
                if !refused_keys {
                    let id = attenuo_core::TenantId::parse(tenant).unwrap();
                    super::hold_tenants(&state, super::BTreeMap::from([(id, "test".to_owned())]));
                    return;
                }
                let _keyring = state.tenants().lock_keyring();
                let keys = state.tenants().tenant_keys(tenant).unwrap().keys().unwrap();
                let held = super::keys::Unjudged::of("test".to_owned(), Some(&keys));
                let why = super::keys::KeyLoadError::Unjudged(held);
                let refused = super::imports::Refused { keys, why };
                let held = super::hold_refused(
                    &state,
                    super::BTreeMap::from([(tenant.to_owned(), refused)]),
                );
                assert_eq!(held, [tenant]);
            })
        };
        let (refused, ()) = stopped_at(&a, "beta", StopAt::Record, async {
            // Another tenant's hold ends nothing.
            hold("acme").await.unwrap();
            assert!(!unrecorded(&a));
            let named = json!(digest_of(&other));
            assert_eq!(in_force_on(&db).await["tenant-keys:beta"], named);
            hold("beta").await.unwrap();
            assert!(unrecorded(&a));
            db.report_of(&a).await;
            assert!(!unrecorded(&a));
            let recorded = in_force_on(&db).await["tenant-keys:beta"].clone();
            assert_eq!(recorded, json!(digest_of(&own)));
        })
        .await;
        assert_eq!(refused.unwrap_err().stable_code(), "tenant_unknown");
        let recorded = in_force_on(&db).await["tenant-keys:beta"].clone();
        assert_eq!(recorded, json!(digest_of(&own)));
    }
}

/// A tenant held while its keys reload waits, and given the keys it had by a tenants reload
/// before that one goes on: every record names those, and the keys reload is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tenant_held_and_given_its_keys_again_ends_its_keys_reload() {
    let Some(db) = Db::new("a_tenant_held_and_given_its_keys_again_ends_its_keys_reload").await
    else {
        return;
    };
    db.write_tenant("beta", "");
    let (own, other) = (new_key(), new_key());
    db.write_key("beta", &own);
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let last = json!(digest_of(&own));
    db.write_key("beta", &other);
    let (refused, ()) = stopped_at(&a, "beta", StopAt::Record, async {
        let state = Arc::clone(a.state());
        tokio::task::spawn_blocking(move || {
            let id = attenuo_core::TenantId::parse("beta").unwrap();
            super::hold_tenants(&state, super::BTreeMap::from([(id, "test".to_owned())]));
        })
        .await
        .unwrap();
        db.write_key("beta", &own);
        // The record of the reload, one made after its swap, then the report's.
        for _ in 0..2 {
            reload_tenants_on(&a).await.unwrap();
            assert_eq!(chain_signer(&a, "beta"), Some(own.key_id()));
            assert_eq!(in_force_on(&db).await["tenant-keys:beta"], last);
        }
        db.report_of(&a).await;
        assert!(!unrecorded(&a));
        assert_eq!(in_force_on(&db).await["tenant-keys:beta"], last);
    })
    .await;
    assert_eq!(refused.unwrap_err().stable_code(), "tenant_unknown");
    assert_eq!(in_force_on(&db).await["tenant-keys:beta"], last);
    assert_eq!(chain_signer(&a, "beta"), Some(own.key_id()));
}

/// A tenant whose keys reload waits, its new keys named, loses its keys to another tenant that
/// signs with one of its retired keys: that ends the keys reload, and the digests in force name
/// its new keys no more. The keys it had stay its last ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tenant_that_loses_a_key_to_another_ends_its_own_keys_reload() {
    let Some(db) = Db::new("a_tenant_that_loses_a_key_to_another_ends_its_own_keys_reload").await
    else {
        return;
    };
    db.write_tenant("acme", "");
    db.write_tenant("beta", "");
    let retired = new_key();
    let previous = db.keys().join("beta").join(super::keys::PREVIOUS_DIR);
    std::fs::create_dir_all(&previous).unwrap();
    std::fs::write(previous.join("1.pem"), retired.private_key_pem()).unwrap();
    db.write_key("beta", &new_key());
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let last = in_force_on(&db).await["tenant-keys:beta"].clone();
    db.write_key("beta", &new_key());
    let (refused, ()) = stopped_at(&a, "beta", StopAt::Record, async {
        assert_ne!(in_force_on(&db).await["tenant-keys:beta"], last);
        db.write_key("acme", &retired);
        reload_in_term(&a, "acme", every_flag()).await.unwrap();
        let recorded = in_force_on(&db).await;
        assert_eq!(recorded["tenant-keys:beta"], json!("nokey"), "{recorded}");
    })
    .await;
    assert_eq!(refused.unwrap_err().stable_code(), "tenant_unknown");
    let recorded = in_force_on(&db).await;
    assert_eq!(recorded["tenant-keys:beta"], json!("nokey"), "{recorded}");
    turn_off(&db, "disabled");
    reload_tenants_on(&a).await.unwrap();
    assert_eq!(last_keys_of(&db, "beta").await, last);
}

/// A keys reload asked for in a term that ended names nothing while the same node serves a
/// later one, at the same epoch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keys_reload_of_an_older_term_names_nothing_while_a_later_one_is_served() {
    let Some(db) =
        Db::new("a_keys_reload_of_an_older_term_names_nothing_while_a_later_one_is_served").await
    else {
        return;
    };
    db.write_tenant("beta", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let state = Arc::clone(a.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    let l = Arc::clone(&state);
    tokio::task::spawn_blocking(move || {
        l.leadership
            .with_lease_for_tests(|lease| lease.step_down().unwrap());
    })
    .await
    .unwrap();
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    assert_eq!(state.leadership.serving(), Some((term + 1, epoch)));
    let newest = || {
        let row = tokio::task::block_in_place(|| db.reader.newest_in_force().unwrap().unwrap());
        (row.epoch, row.seq, digests_of(row))
    };
    let then = newest();
    let entry = state.tenants().tenant_keys("beta").unwrap();
    let scope = crate::cluster::Scope::Term { term, epoch };
    crate::cluster::scoped(Some(scope), async {
        let late = crate::cluster_status::record_ahead(&state, "beta", &entry, "1".repeat(64));
        assert!(matches!(
            late,
            Err(crate::cluster_status::NotAhead::Refused(e)) if e.stable_code() == "not_leader"
        ));
    })
    .await;
    assert_eq!(newest(), then, "a record was made");
    assert!(!unrecorded(&a));
}

/// A tenants reload that turns one tenant off leaves the keys that another tenant's keys reload
/// named in the digests in force: that reload can still be made, and it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tenant_turned_off_leaves_the_named_keys_of_another() {
    let Some(db) = Db::new("a_tenant_turned_off_leaves_the_named_keys_of_another").await else {
        return;
    };
    db.write_tenant("acme", "");
    db.write_tenant("beta", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let new = new_key();
    db.write_key("acme", &new);
    let named = json!(digest_of(&new));
    let (made, ()) = stopped_at(&a, "acme", StopAt::Record, async {
        turn_off(&db, "disabled");
        // The record of the reload, then one made after its swap.
        for _ in 0..2 {
            reload_tenants_on(&a).await.unwrap();
            assert_eq!(in_force_on(&db).await["tenant-keys:acme"], named);
        }
    })
    .await;
    made.unwrap();
    assert_eq!(in_force_on(&db).await["tenant-keys:acme"], named);
    assert_eq!(chain_signer(&a, "acme"), Some(new.key_id()));
}

/// The digests in force that name a keys reload's new keys are written, and the answer of their
/// commit is lost: the reload is refused, and the leader's next report records the keys that
/// stay in force. So it is after a write surely not made: the leader cannot tell the two apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_answer_of_the_named_keys_has_the_keys_in_force_recorded_again() {
    use attenuo_audit::postgres::CommitFault;
    let Some(db) =
        Db::new("a_lost_answer_of_the_named_keys_has_the_keys_in_force_recorded_again").await
    else {
        return;
    };
    db.write_tenant("beta", "");
    let own = new_key();
    db.write_key("beta", &own);
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let last = json!(digest_of(&own));
    for (fault, written) in [
        (CommitFault::ErrorAfterCommit, true),
        (CommitFault::LostBeforeCommit, false),
    ] {
        let other = new_key();
        db.write_key("beta", &other);
        let store = a.state().leadership.cluster_store().unwrap();
        store.store_for_tests().fail_next_write_commit(fault);
        let e = reload_in_term(&a, "beta", every_flag()).await.unwrap_err();
        assert_eq!(e.stable_code(), "cluster_in_force_unrecorded", "{e:?}");
        assert_eq!(chain_signer(&a, "beta"), Some(own.key_id()));
        let now = in_force_on(&db).await["tenant-keys:beta"].clone();
        let named = json!(digest_of(&other));
        assert_eq!(now, if written { named } else { last.clone() }, "{fault:?}");
        assert!(unrecorded(&a), "{fault:?}");
        db.report_of(&a).await;
        assert!(!unrecorded(&a), "{fault:?}");
        let now = in_force_on(&db).await["tenant-keys:beta"].clone();
        assert_eq!(now, last, "{fault:?}");
    }
}

/// A hold found while the digests in force are being recorded is not cleared by that record,
/// whose digests may be from before it: the next report records them again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_does_not_clear_a_mark_set_since_it_began() {
    let Some(db) = Db::new("a_record_does_not_clear_a_mark_set_since_it_began").await else {
        return;
    };
    db.write_tenant("beta", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    db.write_key("beta", &new_key());
    let own = in_force_on(&db).await["tenant-keys:beta"].clone();
    let (refused, ()) = stopped_at(&a, "beta", StopAt::Record, async {
        let state = Arc::clone(a.state());
        let (term, epoch) = state.leadership.serving().expect("the node serves");
        let held = Arc::clone(&state);
        let store = state.leadership.cluster_store().unwrap();
        store.store_for_tests().before_next_write_commit(move || {
            let id = attenuo_core::TenantId::parse("beta").unwrap();
            super::hold_tenants(&held, super::BTreeMap::from([(id, "test".to_owned())]));
        });
        crate::cluster::scoped(
            Some(crate::cluster::Scope::Term { term, epoch }),
            state.blocking(|s| {
                crate::cluster_status::record_in_force_now(s);
                Ok::<_, crate::error::ApiError>(())
            }),
        )
        .await
        .unwrap();
        assert_ne!(in_force_on(&db).await["tenant-keys:beta"], own);
        assert!(unrecorded(&a));
        db.report_of(&a).await;
        assert_eq!(in_force_on(&db).await["tenant-keys:beta"], own);
        assert!(!unrecorded(&a));
    })
    .await;
    assert_eq!(refused.unwrap_err().stable_code(), "tenant_unknown");
}

/// A keys reload refused after it named its keys: the digests in force name the keys that stay
/// before the refusal is written, which may wait on the tenant's chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_keys_reload_leaves_the_digests_in_force_before_its_refusal() {
    let Some(db) =
        Db::new("a_refused_keys_reload_leaves_the_digests_in_force_before_its_refusal").await
    else {
        return;
    };
    db.write_tenant("beta", "");
    let (own, other) = (new_key(), new_key());
    db.write_key("beta", &own);
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    // At each record of the reload, what the digests in force name: its `allow`, its `deny`.
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hook: super::TestHook = {
        let (seen, reader) = (Arc::clone(&seen), Arc::clone(&db.reader));
        let state = Arc::clone(a.state());
        Arc::new(move |_: &str| {
            let row = reader.newest_in_force().unwrap().unwrap();
            let digests = digests_of(row);
            let first = {
                let mut seen = seen.lock().unwrap();
                seen.push(digests["tenant-keys:beta"].clone());
                seen.len() == 1
            };
            if first {
                let id = attenuo_core::TenantId::parse("beta").unwrap();
                super::hold_tenants(&state, super::BTreeMap::from([(id, "test".to_owned())]));
            }
        })
    };
    let tenancy = Arc::clone(a.state().tenancy().unwrap());
    *tenancy.before_tenant_record.lock().unwrap() = Some(hook);
    db.write_key("beta", &other);
    let e = reload_in_term(&a, "beta", every_flag()).await.unwrap_err();
    assert_eq!(e.stable_code(), "tenant_unknown", "{e:?}");
    assert_eq!(
        *seen.lock().unwrap(),
        [json!(digest_of(&other)), json!(digest_of(&own))]
    );
}

/// A keys reload asked for in a term that ended names its keys in no later term of the same
/// node, while it still waits: the takeover compares the keys the node read, and is refused when
/// they are not the ones the digests in force name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keys_reload_of_an_older_term_is_not_named_in_the_next_one() {
    let Some(db) = Db::new("a_keys_reload_of_an_older_term_is_not_named_in_the_next_one").await
    else {
        return;
    };
    db.write_tenant("beta", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let own = in_force_on(&db).await["tenant-keys:beta"].clone();
    let state = Arc::clone(a.state());
    let entry = state.tenants().tenant_keys("beta").unwrap();
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    let scope = crate::cluster::Scope::Term { term, epoch };
    let other = "1".repeat(64);
    crate::cluster::scoped(Some(scope), async {
        let name = || crate::cluster_status::record_ahead(&state, "beta", &entry, other.clone());
        let ahead = name().unwrap();
        let now = || json!(crate::cluster_status::in_memory(&state).0["tenant-keys:beta"]);
        assert_eq!(now(), json!(other));

        let l = Arc::clone(&state);
        tokio::task::spawn_blocking(move || {
            l.leadership
                .with_lease_for_tests(|lease| lease.step_down().unwrap());
        })
        .await
        .unwrap();
        assert_eq!(now(), own, "named in no term");
        // Its own released lease: taken again at the same epoch, in a new term.
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(state.leadership.state().term, term + 1);
        assert_eq!(a.ready().await, None, "served over other digests");
        assert!(Arc::ptr_eq(
            &entry,
            &state.tenants().tenant_keys("beta").unwrap()
        ));
        assert_eq!(now(), own, "named in a later term");
        // And it is not named again.
        let late = name();
        assert!(matches!(
            late,
            Err(crate::cluster_status::NotAhead::Refused(e)) if e.stable_code() == "not_leader"
        ));
        assert_eq!(now(), own);
        drop(ahead);
    })
    .await;
}

/// Keys that a tenant's keys reload put in force and its chain then did not take are the last
/// ones in force, as the digests in force say: turned off and on again, the tenant gets those
/// and not the ones the reload replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keys_a_chain_did_not_take_are_the_last_ones_of_a_tenant_that_is_off() {
    let Some(db) =
        Db::new("keys_a_chain_did_not_take_are_the_last_ones_of_a_tenant_that_is_off").await
    else {
        return;
    };
    db.write_tenant("acme", "");
    db.write_tenant("beta", "");
    let (old, new) = (new_key(), new_key());
    db.write_key("beta", &old);
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    db.write_key("beta", &new);
    a.state()
        .unscoped_audit()
        .postgres()
        .fail_next_chain_signers(1);
    let refused = reload_in_term(&a, "beta", every_flag()).await.unwrap_err();
    assert_eq!(refused.stable_code(), super::keys::TENANT_CHAIN_UNKEYED);
    let last = in_force_on(&db).await["tenant-keys:beta"].clone();
    assert_eq!(last, json!(digest_of(&new)));

    turn_off(&db, "disabled");
    reload_tenants_on(&a).await.unwrap();
    assert_eq!(last_keys_of(&db, "beta").await, last);
    db.write_tenant("beta", "");
    db.write_key("beta", &old);
    reload_tenants_on(&a).await.unwrap();
    let entry = a.state().tenants().tenant_keys("beta").unwrap();
    let code = entry.keys().map(drop).unwrap_err().code();
    assert_eq!(code, "tenant_keys_not_in_force");
    db.write_key("beta", &new);
    reload_tenants_on(&a).await.unwrap();
    assert_eq!(chain_signer(&a, "beta"), Some(new.key_id()));
}

/// A tenant that had keys in force and is held, still enabled, gets no key made for it when its
/// key file is missing: it has no keys until the file is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_key_is_made_for_a_held_tenant_that_had_keys() {
    let Some(db) = Db::new("no_key_is_made_for_a_held_tenant_that_had_keys").await else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "");
    db.write_tenant("beta", "");
    let first = new_key();
    db.write_key("beta", &first);
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    reference.plant("beta", &first, 1);
    let second = new_key();
    db.write_key("beta", &second);
    reload_in_term(&a, "beta", every_flag()).await.unwrap();
    reference.planted.lock().unwrap().remove("beta");

    let file = db.keys().join("beta").join(super::keys::SIGNING_FILE);
    std::fs::remove_file(&file).unwrap();
    reload_tenants_on(&a).await.unwrap();
    assert!(!file.exists(), "a key was made");
    let entry = a.state().tenants().tenant_keys("beta").unwrap();
    let code = entry.keys().map(drop).unwrap_err().code();
    assert_eq!(code, "key_file_unreadable");
    db.write_key("beta", &second);
    reload_tenants_on(&a).await.unwrap();
    assert_eq!(chain_signer(&a, "beta"), Some(second.key_id()));
}

/// A takeover that an operator accepts with the tenant on again and other keys puts those keys
/// in force, and the last keys digest goes. One accepted while the tenant is off keeps it: it
/// puts no other keys in force. The value the operator accepts does not depend on the entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accepted_takeover_puts_other_keys_in_force_for_a_tenant_that_was_off() {
    let Some(db) =
        Db::new("an_accepted_takeover_puts_other_keys_in_force_for_a_tenant_that_was_off").await
    else {
        return;
    };
    db.write_tenant("acme", "");
    db.write_tenant("beta", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let last = in_force_on(&db).await["tenant-keys:beta"].clone();
    // Accepted with the tenant off: b starts with beta disabled, which a never loaded.
    turn_off(&db, "disabled");
    drop(a);
    db.run_out();
    let b = db.node_with_key_files("b").await;
    b.state().leadership.pause_ticks(true);
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "other files were taken over");
    let wanted = b.state().leadership.refused_override().expect("refused");
    let mut memory = crate::cluster_status::in_memory(b.state());
    assert_eq!(memory.combined(), wanted.combined);
    memory
        .0
        .retain(|k, _| !k.starts_with(crate::cluster_status::TENANT_KEYS_KEPT_PREFIX));
    assert_eq!(memory.combined(), wanted.combined);
    b.state()
        .leadership
        .accept_cluster_digests(&wanted.value())
        .unwrap();
    lead_again(&db, &b).await;
    assert_eq!(last_keys_of(&db, "beta").await, last);
    assert_eq!(kept_on(&b).get("beta").map(|d| json!(d)), Some(last));
    // Accepted with the tenant on and other keys.
    let other = new_key();
    db.write_key("beta", &other);
    db.write_tenant("beta", "");
    drop(b);
    db.run_out();
    let c = db.node_with_key_files("c").await;
    c.state().leadership.pause_ticks(true);
    assert!(matches!(c.tick().await, Role::Leader { .. }));
    assert_eq!(c.ready().await, None, "other keys were taken over");
    let wanted = c.state().leadership.refused_override().expect("refused");
    c.state()
        .leadership
        .accept_cluster_digests(&wanted.value())
        .unwrap();
    lead_again(&db, &c).await;
    assert_eq!(chain_signer(&c, "beta"), Some(other.key_id()));
    assert_eq!(
        in_force_on(&db).await["tenant-keys:beta"],
        json!(keys_digest_on(&c, "beta"))
    );
    assert_eq!(last_keys_of(&db, "beta").await, Value::Null);
    assert!(kept_on(&c).is_empty());
}

/// `node`, refused at a takeover and given an acceptance since, leads and serves.
async fn lead_again(db: &Db, node: &Node) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        db.run_out();
        if matches!(node.try_tick().await, Ok(Role::Leader { .. })) {
            break;
        }
        assert!(Instant::now() < deadline, "the node did not lead again");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    node.state().leadership.pause_ticks(false);
    assert!(node.eventually_serving().await.is_some());
}

/// What a takeover keeps of the digests in force, tenant by tenant: the last keys digest of one
/// whose keys it could not read, of one disabled and of one with no directory, from its keys
/// digest or from the entry an earlier leader kept; nothing for a tenant with keys, whatever
/// the entry says, nor of a digest that names no keys. An enabled tenant refused its keys as
/// another's keeps only what was kept before. Without a record that verifies, nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_keeps_the_last_keys_of_each_tenant_with_none() {
    let Some(db) = Db::new("a_takeover_keeps_the_last_keys_of_each_tenant_with_none").await else {
        return;
    };
    for t in ["acme", "late", "shared"] {
        db.write_tenant(t, "");
    }
    db.write_tenant("beta", "enabled = false\n");
    // `shared` lists the key acme signs with among its retired keys: it gets none.
    let (ka, ks) = (new_key(), new_key());
    db.write_key("acme", &ka);
    db.write_key("shared", &ks);
    let previous = db.keys().join("shared").join(super::keys::PREVIOUS_DIR);
    std::fs::create_dir(&previous).unwrap();
    std::fs::write(previous.join("acme.pem"), ka.private_key_pem()).unwrap();
    db.spoil_key("late");
    let node = db.node_with_key_files("a").await;
    assert_eq!(
        node.state()
            .tenants()
            .tenant_keys("shared")
            .unwrap()
            .keys()
            .unwrap_err()
            .code(),
        "tenant_key_shared"
    );
    let kept = |in_force: &[(&str, &str)]| {
        let d = crate::cluster_status::Digests(
            in_force
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        );
        crate::cluster_status::keep_in_force_keys(node.state(), Some(&d), &Default::default());
        kept_on(&node)
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
    };
    let none: [&str; 0] = [];
    // The keys in force until now.
    assert_eq!(
        kept(&[
            ("tenant-keys:acme", "k1"),
            ("tenant-keys:beta", "k2"),
            ("tenant-keys:gone", "k3"),
            ("tenant-keys:late", "k4"),
            ("tenant-keys:shared", "k5"),
        ]),
        ["beta=k2", "gone=k3", "late=k4"]
    );
    // What an earlier leader kept.
    assert_eq!(
        kept(&[
            ("tenant-keys-kept:acme", "k1"),
            ("tenant-keys-kept:beta", "k2"),
            ("tenant-keys:beta", "nokey"),
            ("tenant-keys-kept:gone", "k3"),
            ("tenant-keys-kept:late", "k4"),
            ("tenant-keys:late", "unreadable"),
            ("tenant-keys-kept:shared", "k5"),
            ("tenant-keys:shared", "nokey"),
        ]),
        ["beta=k2", "gone=k3", "late=k4", "shared=k5"]
    );
    // The keys in force stand before an entry that names others.
    assert_eq!(
        kept(&[("tenant-keys-kept:beta", "k0"), ("tenant-keys:beta", "k2")]),
        ["beta=k2"]
    );
    // No keys named.
    assert_eq!(
        kept(&[
            ("tenant-keys:beta", "nokey"),
            ("tenant-keys:gone", "unreadable"),
            ("tenant-keys:late", "unreadable"),
            ("tenant-keys-kept:late", "unchecked"),
        ]),
        none
    );
    kept(&[("tenant-keys:beta", "k2")]);
    crate::cluster_status::keep_in_force_keys(node.state(), None, &Default::default());
    assert!(kept_on(&node).is_empty());
}

/// The record of the digests in force of a cluster with tenancy off is what it was before
/// tenancy was built, byte for byte, but for `config`: the five sets and it in name order, and
/// nothing else. The combined digest, which an operator accepts, is that of the five sets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_digests_in_force_with_tenancy_off_name_the_five_sets_and_config() {
    let Some(db) =
        Db::new("the_digests_in_force_with_tenancy_off_name_the_five_sets_and_config").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let node = db.start_as("a", &url, true, false).await.expect("a starts");
    assert_eq!(node.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(node.ready().await, Some(1));
    let store = Arc::clone(&db.reader);
    let row = tokio::task::spawn_blocking(move || store.newest_in_force().unwrap())
        .await
        .unwrap()
        .unwrap();
    let state = node.state();
    let tenant = state.tenants().default_tenant();
    let policies = tenant.loaded_policies.snapshot().sha256.clone();
    let config = format!(r#""config":"{}","#, state.config_digest);
    assert_eq!(row.digests.matches(&config).count(), 1, "{}", row.digests);
    let sets = row.digests.replace(&config, "");
    assert_eq!(
        sets,
        format!(
            r#"{{"agents":"{}","keys":"{}","operators":"{}","policies":"{}","tls":"none"}}"#,
            crate::cluster_status::agents_digest(&tenant.clients.snapshot()),
            crate::cluster_status::keys_digest(&tenant.keys()),
            state.admin_credentials.snapshot().fingerprint(),
            policies.unwrap_or_else(|| "none".into()),
        )
    );
    assert_eq!(
        crate::cluster_status::in_memory(state).combined(),
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(sets.as_bytes()))
    );
}

/// A retire that did not commit keeps the kept digest, as it keeps the tenant and its digests
/// in force: the name is still held to the keys the last leader enforced for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_that_did_not_commit_keeps_the_kept_keys_digest_of_the_name() {
    let test = "a_retire_that_did_not_commit_keeps_the_kept_keys_digest_of_the_name";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "");
    db.write_tenant("beta", "");
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let kept = in_force_on(&db).await["tenant-keys:beta"].clone();
    db.spoil_key("beta");
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, Some(2));
    db.write_tenant("beta", "enabled = false\n");
    reload_tenants_on(&b).await.unwrap();
    let kept_now = || kept_on(&b).get("beta").map(|d| json!(d));
    assert_eq!(kept_now(), Some(kept.clone()));
    let in_force = in_force_on(&db).await;

    use attenuo_audit::postgres::CommitFault::LostBeforeCommit;
    unit_log(&b).fail_next_commit(LostBeforeCommit, true);
    let e = retire_unsigned_on(&b, "beta")
        .await
        .expect_err("not committed");
    assert_eq!(e.stable_code(), "admin_action_not_audited");
    assert_eq!(kept_now(), Some(kept));
    assert_eq!(in_force_on(&db).await, in_force);
    retire_unsigned_on(&b, "beta")
        .await
        .expect("the next one is made");
    assert_eq!(kept_now(), None);
}

/// A retire drops the digest kept for the tenant, as it drops the tenant from the digests in
/// force: the name stands for no keys any more. A tenant served again under the name (the
/// schema owner's step on Postgres, with an operator's confirmation and keys that verify the
/// old chain) is not held to the retired tenant's kept digest; until that step the name stays
/// refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_drops_the_kept_keys_digest_of_the_name() {
    let Some(db) = Db::new("a_retire_drops_the_kept_keys_digest_of_the_name").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "");
    db.write_tenant("beta", "");
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let dir = db.keys().join("beta");
    let signing = dir.join(super::keys::SIGNING_FILE);
    let kept = in_force_on(&db).await["tenant-keys:beta"].clone();
    db.spoil_key("beta");
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, Some(2));
    assert_eq!(tenancy_of(&b), "enabled");
    assert_eq!(
        kept_on(&b).get("beta").map(|d| json!(d)),
        Some(kept.clone())
    );

    // Disabled: the digest stays kept, and keys of another digest are refused for the name.
    db.write_tenant("beta", "enabled = false\n");
    reload_tenants_on(&b).await.unwrap();
    assert!(kept_on(&b).contains_key("beta"));
    assert_eq!(in_force_on(&db).await["tenant-keys-kept:beta"], kept);
    let other = b
        .state()
        .tenants()
        .tenant_keys("acme")
        .unwrap()
        .keys()
        .unwrap();
    let refusal = crate::cluster_status::kept_refusal(b.state(), "beta", &other);
    assert_eq!(refusal.map(|e| e.code()), Some("tenant_keys_not_in_force"));
    // Retired: the kept digest goes, with the tenant's digests in force.
    retire_unsigned_on(&b, "beta").await.unwrap();
    assert!(kept_on(&b).is_empty(), "{:?}", kept_on(&b));
    let in_force = in_force_on(&db).await;
    assert_eq!(in_force["tenant-keys:beta"], Value::Null, "{in_force}");
    assert_eq!(in_force["tenant:beta"], Value::Null, "{in_force}");
    assert_eq!(in_force["tenant-keys-kept:beta"], Value::Null, "{in_force}");
    // What a tenant served again under the name meets at its load: no kept digest (a key may
    // be made, other keys are not refused as not in force). Serving it again is the schema
    // owner's step, with the records of the reuse; without it the name stays refused.
    assert!(!crate::cluster_status::tenants_with_last_keys(b.state()).contains("beta"));
    assert!(crate::cluster_status::kept_refusal(b.state(), "beta", &other).is_none());
    std::fs::remove_file(&dir).unwrap();
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    std::fs::write(&signing, new_key().private_key_pem()).unwrap();
    db.write_tenant("beta", "");
    reload_tenants_on(&b).await.unwrap();
    let why = last_error_on(&b, "beta").expect("refused");
    assert!(why.contains("tenant_name_retired"), "{why}");
    assert_eq!(chain_signer(&b, "beta"), None);
    assert!(kept_on(&b).is_empty());
    assert_eq!(in_force_on(&db).await["tenant-keys:beta"], Value::Null);
}

/// A takeover compares every digest, the platform chain's key read among them, before it puts
/// that key on the platform chain or finishes turning tenancy on: on a pending store, one
/// refused for its digests writes no record of the step, makes no first record of the platform
/// chain and puts no key on it; its refusal is logged and counted, and no record of it is
/// written, since a platform record has no chain before the step. Accepted, the next try
/// does all of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_refused_for_its_digests_writes_nothing_of_the_platform_chain() {
    let Some(db) =
        Db::new("a_takeover_refused_for_its_digests_writes_nothing_of_the_platform_chain").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    // A leader with tenancy off records digests that name no tenancy set.
    let x = db.start_as("x", &url, true, false).await.expect("x starts");
    assert_eq!(x.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(x.ready().await, Some(1));
    drop(x);
    db.run_out();
    let a = db.start("a", &url).await.expect("a starts");
    assert_eq!(tenancy_of(&a), "pending");
    a.state().leadership.pause_ticks(true);
    assert_eq!(a.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(a.ready().await, None, "served over other digests");
    let platform = attenuo_core::TenantId::platform();
    let platform_rows = "SELECT count(*) FROM tenant_audit WHERE tenant = 'platform'";
    assert_eq!(db.count(platform_rows), 0, "the platform chain was started");
    assert_eq!(tenancy_of(&a), "pending");
    assert_eq!(a.state().unscoped_audit().chain_signer_kid(&platform), None);
    assert_eq!(
        db.count("SELECT count(*) FROM audit WHERE record_json LIKE '%tenancy.enable%'"),
        0
    );
    // Its refusal is logged and counted: a platform record, it has no chain to go to before
    // the step, and none other takes it.
    assert_eq!(
        db.count("SELECT count(*) FROM audit WHERE tool = 'cluster.promote' AND decision = 'deny'"),
        0
    );
    assert_eq!(counter(&a, "mismatches", "platform_keys"), 1);

    let refused = a.state().leadership.refused_override().expect("a value");
    a.state()
        .leadership
        .accept_cluster_digests(&refused.value())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        db.run_out();
        if matches!(a.try_tick().await, Ok(Role::Leader { .. })) {
            break;
        }
        assert!(Instant::now() < deadline, "a did not lead again");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    a.state().leadership.pause_ticks(false);
    assert!(a.eventually_serving().await.is_some());
    assert_eq!(tenancy_of(&a), "enabled");
    // The step's first record of the platform chain, then the promotion.
    assert_eq!(db.count(platform_rows), 2);
    assert_eq!(
        promotions_in(&db, "platform", crate::routes::REASON_ADMIN_ACTION),
        1
    );
    assert!(a
        .state()
        .unscoped_audit()
        .chain_signer_kid(&platform)
        .is_some());
}

/// A takeover over a newest record of the digests in force that does not verify compares
/// every set as differing: it is refused before the platform key it read goes on the platform
/// chain, and only an acceptance of exactly these files over that record lets it through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_over_a_record_that_does_not_verify_puts_no_platform_key_on_the_chain() {
    let Some(db) =
        Db::new("a_takeover_over_a_record_that_does_not_verify_puts_no_platform_key_on_the_chain")
            .await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    b.state().leadership.pause_ticks(true);
    let platform = attenuo_core::TenantId::platform();
    let installed = b.state().unscoped_audit().chain_signer_kid(&platform);
    assert!(installed.is_some());
    // b reads another platform key, and the newest record does not verify.
    let first = std::fs::read_to_string(db.platform_key()).unwrap();
    let previous = db
        .platform_key()
        .parent()
        .unwrap()
        .join(super::keys::PREVIOUS_DIR);
    std::fs::create_dir(&previous).unwrap();
    std::fs::write(previous.join("1.pem"), &first).unwrap();
    let rotated = new_key();
    std::fs::write(db.platform_key(), rotated.private_key_pem()).unwrap();
    let row = {
        let store = Arc::clone(&db.reader);
        tokio::task::spawn_blocking(move || store.newest_in_force().unwrap().unwrap())
            .await
            .unwrap()
    };
    db.admin
        .execute_batch(&format!(
            "INSERT INTO cluster_in_force (epoch, seq, node_id, digests, kid, signature, \
             recorded_at) VALUES ({}, {}, '{}', '{}', '{}', 'AAAA', now())",
            row.epoch,
            row.seq + 1,
            row.node_id,
            row.digests,
            row.kid
        ))
        .unwrap();
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(
        b.ready().await,
        None,
        "served over a record that does not verify"
    );
    assert_eq!(
        b.state().unscoped_audit().chain_signer_kid(&platform),
        installed,
        "a refused takeover put the key it read on the platform chain"
    );
    // Every set counts as differing, the ones b holds as the leader did among them.
    for set in ["platform_keys", "keys", "policies", "guard"] {
        assert_eq!(counter(&b, "mismatches", set), 1, "{set}");
    }
    let refused = b.state().leadership.refused_override().expect("a value");
    assert_eq!((refused.epoch, refused.seq), (row.epoch, row.seq + 1));
    b.state()
        .leadership
        .accept_cluster_digests(&refused.value())
        .unwrap();
    b.state().leadership.pause_ticks(false);
    assert!(b.eventually_serving().await.is_some());
    assert_eq!(
        b.state().unscoped_audit().chain_signer_kid(&platform),
        Some(rotated.key_id())
    );
}

/// After a tenant's keys reload given up once it recorded its keys ahead, the digests of what
/// is in force are recorded again; when that fails, the leader says so (the gauge
/// `cluster_in_force_unrecorded` and its report's `in_force_unrecorded`) and its report tick
/// records them again, until one is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leader_records_the_digests_in_force_again_after_a_failed_record() {
    let Some(db) =
        Db::new("a_leader_records_the_digests_in_force_again_after_a_failed_record").await
    else {
        return;
    };
    db.write_tenant("acme", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let old = in_force_on(&db).await["tenant-keys:acme"]
        .as_str()
        .unwrap()
        .to_owned();
    let unrecorded = || {
        a.state()
            .leadership
            .counters()
            .in_force_unrecorded
            .load(std::sync::atomic::Ordering::SeqCst)
    };
    assert_eq!(unrecorded(), 0);
    let signing = db.keys().join("acme").join(super::keys::SIGNING_FILE);
    let k1 = new_key();
    std::fs::write(&signing, k1.private_key_pem()).unwrap();
    refuse_as(
        &db,
        "test_refuse_record",
        "tenant_audit",
        "NEW.tool = 'admin.keys.reload'",
    );
    refuse_as(
        &db,
        "test_refuse_old",
        "cluster_in_force_entries",
        &format!("NEW.digest = '{old}'"),
    );
    let e = reload_in_term(&a, "acme", every_flag()).await.unwrap_err();
    assert_eq!(e.stable_code(), "admin_action_not_audited", "{e:?}");
    assert_eq!(
        in_force_on(&db).await["tenant-keys:acme"],
        json!(digest_of(&k1))
    );
    assert_ne!(unrecorded(), 0);
    let gauge = |want: &str| {
        a.state()
            .metrics
            .render()
            .lines()
            .any(|l| l == format!("attenuo_cluster_in_force_unrecorded {want}"))
    };
    assert!(gauge("1"), "{}", a.state().metrics.render());
    // The report tries again, and fails again.
    let report = db.report_of(&a).await;
    assert_eq!(report["in_force_unrecorded"], json!(true), "{report}");
    assert_eq!(
        in_force_on(&db).await["tenant-keys:acme"],
        json!(digest_of(&k1))
    );
    unrefuse_as(&db, "test_refuse_record", "tenant_audit");
    unrefuse_as(&db, "test_refuse_old", "cluster_in_force_entries");

    // Now it is written: the keys in force again.
    let report = db.report_of(&a).await;
    assert_eq!(report["in_force_unrecorded"], json!(false), "{report}");
    assert_eq!(unrecorded(), 0);
    assert!(gauge("0"));
    assert_eq!(in_force_on(&db).await["tenant-keys:acme"], json!(old));
}

/// The newest record of the digests in force, as the tests' reader reads it.
async fn newest_in_force(db: &Db) -> attenuo_audit::InForceRecord {
    let store = Arc::clone(&db.reader);
    tokio::task::spawn_blocking(move || store.newest_in_force().unwrap())
        .await
        .unwrap()
        .expect("a record of the digests in force")
}

/// The promotion records of `chain`'s rows in the tenant tables with `reason`.
fn promotions_in(db: &Db, chain: &str, reason: &str) -> i64 {
    db.count(&format!(
        "SELECT count(*) FROM tenant_audit WHERE tenant = '{chain}' AND tool = '{}' \
         AND reason = '{reason}'",
        attenuo_audit::PROMOTE_TOOL
    ))
}

/// The leader `node` records the digests in force again, signed with the `[issuer]` key.
async fn record_with_the_issuer_key(db: &Db, node: &Node) {
    let state = Arc::clone(node.state());
    let digests = again(newest_in_force(db).await);
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move {
            state
                .blocking(move |s| {
                    let issuer = s.tenants().default_tenant().keys().issuer.detached_signer();
                    s.leadership
                        .cluster_store()
                        .unwrap()
                        .record_in_force(epoch, &digests, &issuer)
                })
                .await
        },
    )
    .await
    .unwrap();
}

/// On a store enabled for tenancy the promotion is the platform's (D16 of the tenancy design):
/// its record is on the platform chain, never the default chain, and the record of the
/// digests in force is signed with the platform key, which the next leader checks it with. A
/// record of the digests in force signed with the `[issuer]` key, the default tenant's, is
/// refused at the next takeover once the store is enabled (`cluster_in_force_signer`): the
/// standby does not serve, and its refusal is the platform's record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_promotion_on_an_enabled_store_is_the_platforms_and_signed_with_its_key() {
    let Some(db) =
        Db::new("a_promotion_on_an_enabled_store_is_the_platforms_and_signed_with_its_key").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start("a", &url).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let allowed = crate::routes::REASON_ADMIN_ACTION;
    let no_drift = attenuo_audit::PROMOTE_NO_DRIFT;
    let in_default = format!(
        "SELECT count(*) FROM audit WHERE tool = '{}'",
        attenuo_audit::PROMOTE_TOOL
    );
    assert_eq!(promotions_in(&db, "platform", allowed), 1);
    assert_eq!(db.count(&in_default), 0);
    let platform_kid = a
        .state()
        .platform_chain()
        .signer()
        .expect("the platform key")
        .kid();
    let row = newest_in_force(&db).await;
    assert_eq!(row.kid, platform_kid);
    assert_ne!(
        row.kid,
        a.state().tenants().default_tenant().keys().issuer.key_id()
    );

    // The next leader checks it under the platform key: no drift, and its promotion is the
    // platform's too.
    let b = db.start("b", &url).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert!(b.eventually_serving().await.is_some());
    assert_eq!(promotions_in(&db, "platform", no_drift), 1);
    assert_eq!(db.count(&in_default), 0);
    assert_eq!(newest_in_force(&db).await.kid, platform_kid);

    let c = db.start("c", &url).await.expect("c starts");
    assert_eq!(c.tick().await, Role::Standby);
    record_with_the_issuer_key(&db, &b).await;
    drop(b);
    db.run_out();
    assert_eq!(c.tick().await, Role::Leader { epoch: 3 });
    assert_eq!(
        c.ready().await,
        None,
        "a node served on an issuer-signed record of the digests in force"
    );
    assert_eq!(promotions_in(&db, "platform", "cluster_digest_mismatch"), 1);
    assert_eq!(db.count(&in_default), 0);
}

/// A takeover that changes one of the default tenant's sets says so in the default chain
/// (D17 of the tenancy design), since its promotion record is the platform's: a standby whose
/// default agents differ is refused, and once the operator accepts its files its takeover
/// writes `cluster.takeover.default_sets` in the default chain. When its promotion then fails,
/// a `deny` of the same tool naming the same promotion follows. A takeover with no such change
/// writes none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_that_changes_the_default_agents_says_so_in_the_default_chain() {
    let Some(db) =
        Db::new("a_takeover_that_changes_the_default_agents_says_so_in_the_default_chain").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start("a", &url).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let tool = crate::cluster_status::DEFAULT_SETS_TOOL;
    let in_default = format!("SELECT count(*) FROM audit WHERE tool = '{tool}'");
    let in_chains = format!("SELECT count(*) FROM tenant_audit WHERE tool = '{tool}'");
    assert_eq!(db.count(&in_default), 0, "the first leader changes no set");
    // b's files give the default tenant an agent.
    let file = db.dir.path().join("attenuo.toml");
    let text = std::fs::read_to_string(&file).unwrap();
    let agent = crate::operators::token_sha256_hex(&format!("coder-{}", "ab".repeat(16)));
    std::fs::write(
        &file,
        format!("{text}\n[[agents]]\nid = \"coder\"\nsecret_sha256 = \"{agent}\"\n"),
    )
    .unwrap();
    let b = db.start("b", &url).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "a node with other agents served");
    assert_eq!(
        db.count(&in_default),
        0,
        "a refused takeover changes nothing"
    );
    let refused = b
        .state()
        .leadership
        .refused_override()
        .expect("a digest refusal leaves the value that accepts these files");
    b.state()
        .leadership
        .accept_cluster_digests(&refused.value())
        .unwrap();
    // The promotion fails after the record of the change: a `deny` of the same tool, with the
    // same arguments (the same promotion id), follows it in the default chain.
    refuse(
        &db,
        "tenant_audit",
        &format!(
            "NEW.tenant = 'platform' AND NEW.tool = '{}'",
            attenuo_audit::PROMOTE_TOOL
        ),
    );
    let of = |decision: &str| {
        format!(
            "SELECT count(*) FROM audit WHERE tool = '{tool}' AND decision = '{decision}' \
             AND reason = '{}'",
            if decision == "allow" {
                crate::routes::REASON_ADMIN_ACTION
            } else {
                crate::cluster_status::DEFAULT_SETS_NOT_PROMOTED
            }
        )
    };
    // The node tries again after its wait: until one attempt got as far as the promotion.
    let deadline = Instant::now() + Duration::from_secs(30);
    while db.count(&of("deny")) == 0 && Instant::now() < deadline {
        assert_eq!(
            b.ready().await,
            None,
            "a node served on a promotion not written"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let denied = db.count(&of("deny"));
    assert!(
        denied >= 1,
        "no follow-up deny: {} allowed, {} promotions",
        db.count(&of("allow")),
        db.count(&format!(
            "SELECT count(*) FROM tenant_audit WHERE tool = '{}'",
            attenuo_audit::PROMOTE_TOOL
        ))
    );
    assert_eq!(db.count(&of("allow")), denied, "each allow has its deny");
    assert_eq!(
        db.count(&format!(
            "SELECT count(*) FROM audit d WHERE d.tool = '{tool}' AND d.decision = 'deny' \
             AND NOT EXISTS (SELECT 1 FROM audit a WHERE a.tool = d.tool AND \
             a.decision = 'allow' AND a.arguments_digest = d.arguments_digest AND a.seq < d.seq)"
        )),
        0,
        "a deny names a promotion no allow named"
    );
    unrefuse(&db, "tenant_audit");
    assert!(b.eventually_serving().await.is_some());
    assert_eq!(db.count(&of("allow")), denied + 1);
    assert_eq!(db.count(&of("deny")), denied);
    assert_eq!(db.count(&in_chains), 0);
    assert_eq!(
        promotions_in(&db, "platform", crate::routes::REASON_ADMIN_ACTION),
        2
    );
}

/// The first takeover after `enable-tenancy` is refused (the tenancy-off leader's guard and
/// tenants differ) before it finishes the enable step. The record of the digests in force is
/// the old leader's, signed with the `[issuer]` key; the store's marker names it, so that
/// takeover, which checks it as the enabled store will, still checks it under that key and
/// compares the digests for real: the operator's accept is not blind, no set of the default
/// tenant is said to have changed, and the node's report verifies the record too. Decided per
/// record: once the store is enabled any other `[issuer]`-signed record stays refused (see
/// `a_promotion_on_an_enabled_store_is_the_platforms_and_signed_with_its_key`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_record_made_before_the_enable_is_checked_under_the_issuer_key_once() {
    let Some(db) =
        Db::new("the_record_made_before_the_enable_is_checked_under_the_issuer_key_once").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start_as("a", &url, true, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    // A second record in the same epoch: the mark is the newest, not the first.
    record_in_force_on(&a).await;
    let before = newest_in_force(&db).await;
    assert_eq!((before.epoch, before.seq), (1, 2));
    let issuer_kid = a.state().tenants().default_tenant().keys().issuer.key_id();
    assert_eq!(before.kid, issuer_kid);
    let first = in_force_at(&db, 1, 1);
    assert_eq!(first.kid, issuer_kid);
    drop(a);
    db.run_out();

    // The command binds that record into the marker.
    let b = db.start("b", &url).await.expect("b starts");
    let marker = b
        .state()
        .unscoped_audit()
        .tenancy_state()
        .unwrap()
        .progress()
        .unwrap()
        .marker
        .pre_enable_in_force;
    assert_eq!(
        marker,
        Some(attenuo_audit::InForceMark {
            epoch: before.epoch,
            seq: before.seq,
        })
    );
    // The first takeover is refused on the guard and tenants before it finishes the enable
    // step: the store stays pending, and its refusal, a platform record, has no chain to go to.
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(
        b.ready().await,
        None,
        "the tenancy-off sets were taken as in force"
    );
    assert_eq!(tenancy_of(&b), "pending");
    assert_eq!(promotions_in(&db, "platform", "cluster_digest_mismatch"), 0);
    for set in crate::cluster_status::DEFAULT_SETS {
        assert_eq!(counter(&b, "mismatches", set), 0, "{set}");
    }
    assert_eq!(counter(&b, "mismatches", "guard"), 1);
    assert_eq!(
        newest_in_force(&db).await,
        before,
        "nothing came into force"
    );
    // `GET /admin/cluster` verifies it too.
    let body = route_of(&b).await;
    assert_eq!(body["in_force"]["verified"], true, "{body}");
    assert_eq!(
        (
            body["in_force"]["epoch"].as_u64(),
            body["in_force"]["seq"].as_u64()
        ),
        (Some(1), Some(2))
    );
    for set in crate::cluster_status::DEFAULT_SETS {
        assert!(
            !body["drift"].as_array().unwrap().iter().any(|d| d == set),
            "{set}: {body}"
        );
    }
    // The node's report verifies the record on the pending store.
    let report = db.report_of(&b).await;
    assert_eq!(report["in_force_verified"], true, "{report}");
    // So does a node whose `[issuer]` keys Vault holds, with those in memory.
    verified_with_vault(&db, &b, true).await;
    let drift = report["drift"].as_array().unwrap().clone();
    for set in crate::cluster_status::DEFAULT_SETS {
        assert!(!drift.iter().any(|d| d == set), "{set} drifts: {report}");
    }

    // The operator accepts; the second takeover compares the digests for real.
    let refused = b
        .state()
        .leadership
        .refused_override()
        .expect("a digest refusal leaves the value that accepts these files");
    assert_eq!((refused.epoch, refused.seq), (before.epoch, before.seq));
    b.state()
        .leadership
        .accept_cluster_digests(&refused.value())
        .unwrap();
    assert!(b.eventually_serving().await.is_some());
    let tool = crate::cluster_status::DEFAULT_SETS_TOOL;
    assert_eq!(
        db.count(&format!("SELECT count(*) FROM audit WHERE tool = '{tool}'")),
        0,
        "no set of the default tenant changed"
    );
    assert_eq!(tenancy_of(&b), "enabled");
    // Only the record at the marked place counts under the `[issuer]` keys: the first record
    // of the same epoch, signed with the same key, does not.
    let issuer = b
        .state()
        .tenants()
        .default_tenant()
        .keys()
        .checkpoint_keys
        .clone();
    let check = |row: &attenuo_audit::InForceRecord| {
        let found = crate::cluster_status::Recorded::of(row.clone());
        crate::cluster_status::check_in_force(b.state(), &found, &issuer).map(|_| ())
    };
    assert!(check(&before).is_ok());
    assert!(matches!(
        check(&first),
        Err(crate::cluster_status::InForceCheck::Signer(_))
    ));
    assert_eq!(
        promotions_in(&db, "platform", crate::routes::REASON_ADMIN_ACTION),
        1
    );
    let platform_kid = b
        .state()
        .platform_chain()
        .signer()
        .expect("the platform key")
        .kid();
    assert_eq!(newest_in_force(&db).await.kid, platform_kid);
    let report = db.report_of(&b).await;
    assert_eq!(report["in_force_verified"], true, "{report}");
    assert_eq!(report["drift"], json!([]), "{report}");
    let body = route_of(&b).await;
    assert_eq!(body["in_force"]["verified"], true, "{body}");
    assert_eq!(body["drift"], json!([]), "{body}");
    // A record of the platform key, with the `[issuer]` keys in Vault.
    let body = verified_with_vault(&db, &b, true).await;
    assert_eq!(body["drift"], json!([]), "{body}");

    // An `[issuer]`-signed record at another place on this marked store does not count, in
    // the route either.
    let state = Arc::clone(b.state());
    let digests = again(newest_in_force(&db).await);
    let (term, epoch) = state.leadership.serving().expect("b serves");
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move {
            state
                .blocking(move |s| {
                    let issuer = s.tenants().default_tenant().keys().issuer.detached_signer();
                    s.leadership
                        .cluster_store()
                        .unwrap()
                        .record_in_force(epoch, &digests, &issuer)
                })
                .await
        },
    )
    .await
    .unwrap();
    let row = newest_in_force(&db).await;
    assert_eq!(row.kid, issuer_kid);
    assert!(matches!(
        check(&row),
        Err(crate::cluster_status::InForceCheck::Signer(_))
    ));
    let body = route_of(&b).await;
    assert_eq!(body["in_force"]["verified"], false, "{body}");
    assert_eq!(db.report_of(&b).await["in_force_verified"], false);
    // Nor is it called not known with the `[issuer]` keys in Vault, or while their files do not
    // answer: the record is the platform key's to sign, and that one was read.
    verified_with_vault(&db, &b, false).await;
    let _held = hold(b.state(), "cluster report: keys");
    let reads = &b.state().reload_reads;
    reads.set_limit("cluster report: keys", Duration::from_millis(100));
    let body = ends(route_of(&b)).await;
    assert_eq!(body["files"]["digests"]["keys"], "unchecked", "{body}");
    assert_eq!(body["in_force"]["verified"], false, "{body}");
    let report = ends(db.report_of(&b)).await;
    assert_eq!(report["in_force_verified"], false, "{report}");
}

/// With an `[issuer.vault]` in `node`'s config file in place of the signing key's file, its
/// report and the route do not read `keys`, and say `verified` of the digests in force. The
/// route's body.
async fn verified_with_vault(db: &Db, node: &Node, verified: bool) -> Value {
    let config = node.state().config_path.clone().unwrap();
    let text = std::fs::read_to_string(&config).unwrap();
    let signing = text.lines().find(|l| l.starts_with("private_key_pem_path"));
    let vault = "\n[issuer.vault]\naddress = \"https://127.0.0.1:1\"\nkey = \"k\"\n\
                 token_path = \"/nowhere\"\nkey_version = 1\nexpected_kids = []\n";
    std::fs::write(&config, text.replace(signing.unwrap(), vault)).unwrap();
    let report = ends(db.report_of(node)).await;
    assert_eq!(report["files"]["digests"]["keys"], "unchecked", "{report}");
    assert_eq!(report["in_force_verified"], verified, "{report}");
    let body = ends(route_of(node)).await;
    assert_eq!(body["files"]["digests"]["keys"], "unchecked", "{body}");
    assert_eq!(body["in_force"]["verified"], verified, "{body}");
    std::fs::write(&config, text).unwrap();
    body
}

/// `GET /admin/cluster` on `node`, its body.
/// The pause after a pass that was slow on this machine does not count.
async fn route_of(node: &Node) -> Value {
    forget_the_last_pass(node);
    crate::cluster_status::cluster_status(axum::extract::State(Arc::clone(node.state())))
        .await
        .unwrap()
        .0
}

fn forget_the_last_pass(node: &Node) {
    if let Some(tenancy) = node.state().tenancy() {
        tenancy.report_checks.forget_the_last();
    }
}

/// The record of the digests in force at `(epoch, seq)`, read as the database's owner.
fn in_force_at(db: &Db, epoch: u64, seq: u64) -> attenuo_audit::InForceRecord {
    let text = db
        .admin
        .with_raw_tx(|tx| {
            tx.value_text(&format!(
                "SELECT row_to_json(t)::text FROM cluster_in_force t WHERE epoch = {epoch} \
                 AND seq = {seq}"
            ))
        })
        .unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    attenuo_audit::InForceRecord {
        epoch: v["epoch"].as_u64().unwrap(),
        seq: v["seq"].as_u64().unwrap(),
        node_id: v["node_id"].as_str().unwrap().to_owned(),
        digests: v["digests"].as_str().unwrap().to_owned(),
        kid: v["kid"].as_str().unwrap().to_owned(),
        signature: v["signature"].as_str().unwrap().to_owned(),
        recorded_at: None,
        // The rows are those of the newest record; no test asks for those of an older one.
        entries: Some(std::collections::BTreeMap::new()),
    }
}

/// Every writer of the digests in force signs with the platform key on an enabled store (D16
/// of the tenancy design), never the `[issuer]` key: a leader's reload (here the tenants
/// reload, whose record is the platform's and lands on the platform chain), the record made
/// again when a reload failed after its record, and the record made after a tenant's change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_record_of_the_digests_in_force_is_signed_with_the_platform_key() {
    let Some(db) =
        Db::new("every_record_of_the_digests_in_force_is_signed_with_the_platform_key").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start("a", &url).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let platform_kid = a
        .state()
        .platform_chain()
        .signer()
        .expect("the platform key")
        .kid();
    assert_ne!(
        platform_kid,
        a.state().tenants().default_tenant().keys().issuer.key_id()
    );
    let mut last = newest_in_force(&db).await;
    assert_eq!(last.kid, platform_kid, "the promotion");

    // A leader's reload: its record on the platform chain, none in the default chain.
    let tool = "admin.tenants.reload";
    reload_tenants_on(&a).await.expect("reloaded");
    assert_eq!(
        db.count(&format!(
            "SELECT count(*) FROM tenant_audit WHERE tenant = 'platform' AND tool = '{tool}'"
        )),
        1
    );
    assert_eq!(
        db.count(&format!("SELECT count(*) FROM audit WHERE tool = '{tool}'")),
        0
    );
    let row = newest_in_force(&db).await;
    assert!(
        (row.epoch, row.seq) > (last.epoch, last.seq),
        "a new record"
    );
    assert_eq!(row.kid, platform_kid, "a leader's reload");
    last = row;

    // A reload that failed after its record, and a tenant's change: each in the term served.
    let (term, epoch) = a.state().leadership.serving().expect("a serves");
    for again in [true, false] {
        let state = Arc::clone(a.state());
        crate::cluster::scoped(
            Some(crate::cluster::Scope::Term { term, epoch }),
            async move {
                state
                    .blocking(move |s| {
                        if again {
                            crate::cluster_status::drop_in_force_write_for_tests(s, epoch);
                        } else {
                            crate::cluster_status::record_in_force_now(s);
                        }
                    })
                    .await
            },
        )
        .await;
        let row = newest_in_force(&db).await;
        assert!(
            (row.epoch, row.seq) > (last.epoch, last.seq),
            "again {again}"
        );
        assert_eq!(row.kid, platform_kid, "again {again}");
        last = row;
    }
}

/// `POST /admin/tenants/{tenant}/retire` on the leader `node`, as a request of the term it
/// serves, by the operator of the tests.
async fn retire_on(node: &Node, tenant: &str) -> Result<Value, crate::error::ApiError> {
    retire_with(node, tenant, br#"{"reason": "the contract ended"}"#).await
}

/// [`retire_on`] of a tenant whose chain nothing signed, as the operator accepts.
async fn retire_unsigned_on(node: &Node, tenant: &str) -> Result<Value, crate::error::ApiError> {
    let body = br#"{"reason": "the contract ended", "accept_unsigned": true}"#;
    retire_with(node, tenant, body).await
}

async fn retire_with(
    node: &Node,
    tenant: &str,
    body: &'static [u8],
) -> Result<Value, crate::error::ApiError> {
    let state = Arc::clone(node.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    let tenant = tenant.to_owned();
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move {
            super::names::retire(
                axum::extract::State(state),
                axum::extract::Path(tenant),
                axum::Extension(crate::operators::AdminIdentity::legacy()),
                crate::routes::extract::Body(axum::body::Bytes::from_static(body)),
            )
            .await
            .map(|j| j.0)
        },
    )
    .await
}

/// A retire with no tenants reload after it: the retire's unit writes the digests in force
/// without the tenant and drops it from the leader's registry, so the next node's takeover,
/// which refuses the retired directory, finds the same digests and leads (no
/// `cluster_digest_mismatch`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_after_a_retire_with_no_reload_leads() {
    let Some(db) = Db::new("a_takeover_after_a_retire_with_no_reload_leads").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "enabled = false\n");
    db.write_tenant("beta", "display_name = \"Beta\"\n");
    db.write_key("acme", &new_key());
    db.write_key("beta", &new_key());
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    let named = |node: &Node| {
        crate::cluster_status::in_memory(node.state())
            .json()
            .contains("tenant:acme")
    };
    assert!(named(&a), "a disabled tenant has its digest in force");
    retire_unsigned_on(&a, "acme").await.unwrap();
    // The leader's registry no longer has the tenant, with no reload.
    assert!(!named(&a));
    let why = last_error_on(&a, "acme").expect("retired");
    assert!(why.contains("tenant_name_retired"), "{why}");
    assert!(a.state().tenants().others().entries["acme"].spec.is_none());
    a.state().leadership.pause_ticks(true);
    drop(a);
    db.run_out();
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert!(
        b.eventually_serving().await.is_some(),
        "the takeover finds the digests in force it computes"
    );
    let why = last_error_on(&b, "acme").expect("refused at the takeover");
    assert!(why.contains("tenant_name_retired"), "{why}");
    assert!(b
        .state()
        .tenants()
        .routable(&attenuo_core::TenantId::parse("beta").unwrap())
        .is_some());
}

/// Tick `node` until its takeover is refused once more, and give the value the refusal printed.
async fn refused_takeover(node: &Node) -> String {
    let leadership = &node.state().leadership;
    let deadline = Instant::now() + Duration::from_secs(60);
    while leadership.refused_override().is_none() {
        assert!(Instant::now() < deadline, "no takeover was refused");
        node.tick().await;
        assert_eq!(node.ready().await, None, "served with files that differ");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    leadership.refused_override().unwrap().value()
}

/// Tick `node` until it serves.
async fn lead(node: &Node) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while node.ready().await.is_none() {
        assert!(Instant::now() < deadline, "it does not serve");
        node.tick().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The directory of a retired tenant that is still on disk has no digest in the files, as it
/// has none in the memory of a node that took over: it is no drift on the leader, on a standby
/// that loaded the tenant before or on one started after, and no gauge says so. It is named in
/// `files.retired_directories`. With another change on the files, the value that
/// `GET /admin/cluster` shows is the one a refused takeover prints, and the one it accepts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_directory_of_a_retired_tenant_is_no_difference() {
    let Some(db) = Db::new("the_directory_of_a_retired_tenant_is_no_difference").await else {
        return;
    };
    let url = String::new();
    // Its policy file is in a directory that a link names.
    let policy = "[policy]\npolicies_path = \"policy/policy.cedar\"\n";
    db.write_tenant("acme", &format!("enabled = false\n{policy}"));
    let of_acme = db.tenants().join("acme");
    let volume = |name: &str| {
        std::fs::create_dir(of_acme.join(name)).unwrap();
        std::fs::write(of_acme.join(name).join("policy.cedar"), "").unwrap();
        let _ = std::fs::remove_file(of_acme.join("policy"));
        std::os::unix::fs::symlink(name, of_acme.join("policy")).unwrap();
    };
    volume("one");
    db.write_tenant("beta", "display_name = \"Beta\"\n");
    db.write_key("acme", &new_key());
    db.write_key("beta", &new_key());
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    retire_unsigned_on(&a, "acme").await.unwrap();
    assert!(of_acme.join("tenant.toml").exists());
    volume("two");
    let c = db.start_with("c", &url, false).await.expect("c starts");
    assert_eq!(c.tick().await, Role::Standby);
    let gauge = |node: &Node| -> u64 {
        let drift = &node.state().leadership.counters().digest_drift;
        let of = |n: &std::sync::atomic::AtomicU64| n.load(std::sync::atomic::Ordering::SeqCst);
        drift.iter().map(of).sum()
    };
    for (name, node) in [("a", &a), ("b", &b), ("c", &c)] {
        let row = ends(db.report_of(node)).await;
        assert_eq!(row["drift"], json!([]), "{name}: {row}");
        let named = &row["files"]["retired_directories"];
        assert_eq!(*named, json!(["acme"]), "{name}: {row}");
        assert_eq!(gauge(node), 0, "{name}");
        let body = ends(route_of(node)).await;
        assert_eq!(body["drift"], json!([]), "{name}: {body}");
        let files = &body["files"];
        assert_eq!(files["retired_directories"], json!(["acme"]), "{name}");
        assert!(files.get("tenants_moved").is_none(), "{name}: {files}");
        let digests = files["digests"].as_object().unwrap();
        let of_acme = |k: &String| k.ends_with(":acme");
        assert!(!digests.keys().any(of_acme), "{name}: {body}");
        assert!(digests.contains_key("tenant:beta"), "{name}: {body}");
    }
    // While the names cannot be read, which directories count is not known.
    let rename = |from: &str, to: &str| {
        let sql = format!("ALTER TABLE {from} RENAME TO {to}");
        db.admin.execute_batch(&sql).unwrap();
    };
    rename("tenant_names", "tenant_names_away");
    let body = ends(route_of(&b)).await;
    rename("tenant_names_away", "tenant_names");
    let why = &body["files"]["unread"]["tenants"]["error"];
    let why = why.as_str().unwrap_or_else(|| panic!("{body}"));
    assert!(why.starts_with("the retired names could not"), "{why}");
    assert_eq!(body["drift"], json!([]), "{body}");
    assert_eq!(body["in_force"]["accept_value"], Value::Null, "{body}");

    db.write_tenant("beta", "display_name = \"Other\"\n");
    let mut shown = Vec::new();
    for node in [&b, &c] {
        let body = ends(route_of(node)).await;
        assert_eq!(body["drift"], json!(["tenant:beta"]), "{body}");
        shown.push(
            body["in_force"]["accept_value"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
    }
    assert_eq!(shown[0], shown[1]);
    drop((a, c));
    db.run_out();
    let promotion = promotion_arguments(&b);
    assert_eq!(refused_takeover(&b).await, shown[0]);
    let args = promotion.lock().unwrap().take().expect("a promotion");
    assert_eq!(args["differing"], json!(["tenant:beta"]), "{args}");
    let accepted = b.state().leadership.accept_cluster_digests(&shown[0]);
    accepted.unwrap();
    lead(&b).await;
    let row = ends(db.report_of(&b)).await;
    assert_eq!(row["drift"], json!([]), "{row}");
    assert_eq!(gauge(&b), 0);
}

/// The files of a tenant that the last load refused: a takeover that refuses them again keeps
/// what is in memory, so the digest of those files is not what it compares. No value is shown
/// for it until a takeover printed one, and that one is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_accept_value_is_shown_for_files_the_last_load_refused() {
    let Some(db) = Db::new("no_accept_value_is_shown_for_files_the_last_load_refused").await else {
        return;
    };
    let url = String::new();
    for tenant in ["acme", "beta"] {
        db.write_tenant(tenant, "");
        db.write_key(tenant, &new_key());
    }
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    // The report reads the bytes of the policy file, a load reads the policies.
    std::fs::write(db.tenants().join("acme/policies.cedar"), "no policy").unwrap();
    db.write_tenant("acme", WITH_POLICIES);
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    assert!(last_error_on(&b, "acme").is_some());
    let value = |body: &Value| body["in_force"]["accept_value"].clone();
    let body = ends(route_of(&b)).await;
    assert_eq!(body["drift"], json!(["tenant:acme"]), "{body}");
    assert_eq!(value(&body), Value::Null, "{body}");
    drop(a);
    db.run_out();
    let printed = refused_takeover(&b).await;
    let body = ends(route_of(&b)).await;
    assert_eq!(value(&body), json!(printed), "{body}");
    let accepted = b.state().leadership.accept_cluster_digests(&printed);
    accepted.unwrap();
    lead(&b).await;
}

/// Files that changed since the start, and that a takeover would refuse: `files.unsettled` names
/// them before the takeover, and no value is shown. From its refusal on the value shown is the
/// one it printed, though it put back what was in memory before. Files that it takes give a
/// value, and the takeover takes that one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_accept_value_shown_after_a_refused_takeover_is_the_one_it_printed() {
    let Some(db) =
        Db::new("the_accept_value_shown_after_a_refused_takeover_is_the_one_it_printed").await
    else {
        return;
    };
    let url = String::new();
    for tenant in ["acme", "beta"] {
        db.write_tenant(tenant, "");
        db.write_key(tenant, &new_key());
    }
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    std::fs::write(db.tenants().join("acme/policies.cedar"), "no policy").unwrap();
    db.write_tenant("acme", WITH_POLICIES);
    db.write_tenant("beta", "display_name = \"Other\"\n");
    let body = ends(route_of(&b)).await;
    assert_eq!(body["files"]["unsettled"], json!(["tenant:acme"]), "{body}");
    assert_eq!(body["in_force"]["accept_value"], Value::Null, "{body}");
    assert_eq!(body["drift"], json!(["tenant:acme", "tenant:beta"]));
    drop(a);
    db.run_out();
    let printed = refused_takeover(&b).await;
    assert!(last_error_on(&b, "acme").is_none(), "put back");
    let body = ends(route_of(&b)).await;
    assert_eq!(body["files"]["unsettled"], json!(["tenant:acme"]), "{body}");
    assert_eq!(body["in_force"]["accept_value"], json!(printed), "{body}");
    // Changed again and no better: still named, and the value is still the one printed.
    std::fs::write(db.tenants().join("acme/policies.cedar"), "nor this").unwrap();
    let body = ends(route_of(&b)).await;
    assert_eq!(body["files"]["unsettled"], json!(["tenant:acme"]), "{body}");
    assert_eq!(body["in_force"]["accept_value"], json!(printed), "{body}");
    // acme put right: its files are as any others again, and the value is that of the files.
    std::fs::write(db.tenants().join("acme/policies.cedar"), "").unwrap();
    let body = ends(route_of(&b)).await;
    assert!(body["files"].get("unsettled").is_none(), "{body}");
    let of_files = body["in_force"]["accept_value"].as_str().unwrap();
    assert_ne!(of_files, printed);
    let accepted = b.state().leadership.accept_cluster_digests(of_files);
    accepted.unwrap();
    lead(&b).await;
    let body = ends(route_of(&b)).await;
    assert!(body["files"].get("unsettled").is_none(), "{body}");
    assert_eq!(body["drift"], json!([]), "{body}");
    // The refused takeover is over: what counts is what the leader's own reload refuses.
    std::fs::write(db.tenants().join("acme/policies.cedar"), "none either").unwrap();
    reload_tenants_on(&b).await.unwrap();
    assert!(last_error_on(&b, "acme").is_some());
    let body = ends(route_of(&b)).await;
    assert_eq!(body["files"]["unsettled"], json!(["tenant:acme"]), "{body}");
    assert_eq!(body["in_force"]["accept_value"], Value::Null, "{body}");
}

/// What the report names of files changed since the start, on a standby and on the leader: a new
/// tenant that a load refuses with its keys, one that the guard on disk refuses, and every
/// changed tenant while the check is not done in time. The value shown once they are right is the
/// one the takeover compares.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changed_files_that_a_load_refuses_are_unsettled() {
    use crate::read_limits_tests::hold;
    let Some(db) = Db::new("changed_files_that_a_load_refuses_are_unsettled").await else {
        return;
    };
    let guard = db.dir.path().join("guard.cedar");
    let any = "@id(\"g\")\nforbid (principal, action, resource) when { resource.name == \"x\" };";
    std::fs::write(&guard, any).unwrap();
    db.write_tenant("acme", "");
    db.write_key("acme", &new_key());
    // acme's share leaves the tenants with a default share one place.
    let share = crate::config::TenantOverride {
        max_sessions: Some(87_499),
        ..Default::default()
    };
    let section = || TenancySection {
        keys_directory: Some(db.keys()),
        guard_policies: Some(guard.clone()),
        overrides: [("acme".to_owned(), share.clone())].into(),
        ..TenancySection::default()
    };
    let a = db.node_in("a", section()).await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    let b = db.node_in("b", section()).await;
    assert_eq!(b.tick().await, Role::Standby);
    let value = |body: &Value| body["in_force"]["accept_value"].clone();
    let body = ends(route_of(&b)).await;
    assert_eq!(body["drift"], json!([]), "{body}");

    db.write_tenant("beta", "display_name = \"\"\n");
    db.write_key("beta", &new_key());
    db.write_tenant("acme", "display_name = \"Other\"\n");
    let unsettled = json!(["tenant-keys:beta", "tenant:beta"]);
    for node in [&a, &b] {
        let body = ends(route_of(node)).await;
        assert_eq!(body["files"]["unsettled"], unsettled, "{body}");
        assert_eq!(value(&body), Value::Null, "{body}");
    }
    let row = ends(db.report_of(&b)).await;
    assert_eq!(row["files"]["unsettled"], unsettled, "{row}");

    db.write_tenant("beta", "");
    let body = ends(route_of(&b)).await;
    assert!(body["files"].get("unsettled").is_none(), "{body}");
    assert!(value(&body).is_string(), "{body}");
    // One directory more than the shares have places for.
    db.write_tenant("gamma", "");
    db.write_key("gamma", &new_key());
    let body = ends(route_of(&b)).await;
    let unfit = json!(["tenant-keys:gamma", "tenant:gamma"]);
    assert_eq!(body["files"]["unsettled"], unfit, "{body}");
    std::fs::remove_dir_all(db.tenants().join("gamma")).unwrap();
    let names = "@id(\"g\")\nforbid (principal, action == Action::\"s/t\", resource);";
    std::fs::write(&guard, names).unwrap();
    let body = ends(route_of(&b)).await;
    let all = json!(["tenant-keys:beta", "tenant:acme", "tenant:beta"]);
    assert_eq!(body["files"]["unsettled"], all, "{body}");
    std::fs::write(&guard, any).unwrap();

    let held = hold(b.state(), "cluster report: changed tenants");
    let limit = [("cluster report: changed tenants", Duration::from_millis(50))];
    b.state().reload_reads.set_limits(&limit);
    let body = ends(route_of(&b)).await;
    assert_eq!(body["files"]["unsettled"], all, "{body}");
    assert!(body["files"].get("unread").is_none(), "{body}");
    drop(held);
    b.state().reload_reads.set_limits(&[]);

    let body = ends(route_of(&b)).await;
    let shown = value(&body);
    assert!(shown.is_string(), "{body}");
    drop(a);
    db.run_out();
    assert_eq!(json!(refused_takeover(&b).await), shown);
}

/// The keys of a tenant that a takeover does not have as its files give them: refused as another
/// tenant's, or with no signing key file, when the takeover holds the tenant to the keys in
/// force. `files.unsettled` names them, the leader's files being the same, and no value is shown
/// for the files. With another change, the value is the one the refused takeover printed, which
/// is the one it accepts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_accept_value_is_shown_for_keys_a_takeover_does_not_load() {
    for missing in [false, true] {
        let Some(db) = Db::new("no_accept_value_is_shown_for_keys_a_takeover_does_not_load").await
        else {
            return;
        };
        let url = String::new();
        let (acme, beta) = (new_key(), new_key());
        db.write_tenant("acme", "");
        db.write_tenant("beta", "");
        // No takeover loads the keys of a tenant that is not enabled, so its missing key file
        // does not count.
        db.write_tenant("gamma", "enabled = false\n");
        db.write_key("acme", &acme);
        db.write_key("beta", &beta);
        if !missing {
            // beta lists the key acme signs with among its retired keys.
            let previous = db.keys().join("beta").join(super::keys::PREVIOUS_DIR);
            std::fs::create_dir_all(&previous).unwrap();
            std::fs::write(previous.join("1.pem"), acme.private_key_pem()).unwrap();
        }
        let a = db.start_with("a", &url, false).await.expect("a starts");
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert!(a.eventually_serving().await.is_some());
        let b = db.start_with("b", &url, false).await.expect("b starts");
        assert_eq!(b.tick().await, Role::Standby);
        if missing {
            let signing = db.keys().join("beta").join(super::keys::SIGNING_FILE);
            std::fs::remove_file(signing).unwrap();
        }
        let value = |body: &Value| body["in_force"]["accept_value"].clone();
        let body = ends(route_of(&b)).await;
        let unsettled = json!(["tenant-keys:beta"]);
        assert_eq!(body["files"]["unsettled"], unsettled, "{missing}: {body}");
        assert_eq!(value(&body), Value::Null, "{missing}: {body}");
        let row = ends(db.report_of(&b)).await;
        assert_eq!(row["files"]["unsettled"], unsettled, "{missing}: {row}");
        // With the key files changed, a takeover may take them: the value is that of the files.
        let file = if missing {
            db.write_key("beta", &beta);
            db.keys().join("beta").join(super::keys::SIGNING_FILE)
        } else {
            let previous = db.keys().join("beta").join(super::keys::PREVIOUS_DIR);
            std::fs::remove_file(previous.join("1.pem")).unwrap();
            previous.join("1.pem")
        };
        let body = ends(route_of(&b)).await;
        assert!(
            body["files"].get("unsettled").is_none(),
            "{missing}: {body}"
        );
        assert!(value(&body).is_string(), "{missing}: {body}");
        if missing {
            std::fs::remove_file(file).unwrap();
        } else {
            std::fs::write(file, acme.private_key_pem()).unwrap();
        }

        db.write_tenant("acme", "display_name = \"Other\"\n");
        drop(a);
        db.run_out();
        let promotion = promotion_arguments(&b);
        let printed = refused_takeover(&b).await;
        let args = promotion.lock().unwrap().take().expect("a promotion");
        // The keys of beta are no difference to the takeover, though its files show one.
        assert_eq!(args["differing"], json!(["tenant:acme"]), "{args}");
        let body = ends(route_of(&b)).await;
        assert_eq!(value(&body), json!(printed), "{missing}: {body}");
        let accepted = b.state().leadership.accept_cluster_digests(&printed);
        accepted.unwrap();
        lead(&b).await;
    }
}

/// A tenant whose files are the leader's, but refused by this node for its own `[tenancy]`: the
/// files show no difference, and the takeover is refused. `files.unsettled` names the tenant
/// before, beside `config` in the drift.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_refused_for_this_nodes_own_settings_is_unsettled() {
    let Some(db) = Db::new("a_tenant_refused_for_this_nodes_own_settings_is_unsettled").await
    else {
        return;
    };
    db.write_tenant("acme", WITH_POLICIES);
    let policy = format!(
        "// {}\npermit(principal, action, resource);\n",
        "x".repeat(9_000)
    );
    std::fs::write(db.tenants().join("acme/policies.cedar"), policy).unwrap();
    db.write_key("acme", &new_key());
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    let narrow = TenancySection {
        keys_directory: Some(db.keys()),
        max_policy_bytes: 8_000,
        ..TenancySection::default()
    };
    let b = db.node_in("b", narrow).await;
    assert_eq!(b.tick().await, Role::Standby);
    assert!(last_error_on(&b, "acme").is_some());
    let body = ends(route_of(&b)).await;
    assert_eq!(body["drift"], json!(["config"]), "{body}");
    let unsettled = json!(["tenant-keys:acme", "tenant:acme"]);
    assert_eq!(body["files"]["unsettled"], unsettled, "{body}");
    assert_eq!(body["in_force"]["accept_value"], Value::Null, "{body}");
    drop(a);
    db.run_out();
    let printed = refused_takeover(&b).await;
    let body = ends(route_of(&b)).await;
    assert_eq!(body["in_force"]["accept_value"], json!(printed), "{body}");
}

/// Append `n` records to the chain of `tenant` on the leader `node`, as its requests would.
async fn activity_on(node: &Node, tenant: &str, n: usize) {
    let tenant = attenuo_core::TenantId::parse(tenant).unwrap();
    let state = Arc::clone(node.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        state.blocking(move |s| {
            let chain = s.stores_of(tenant).audit;
            for i in 0..n {
                let record = crate::routes::admin_record(
                    &crate::takeover::who(),
                    "admin.test.activity",
                    attenuo_core::Decision::Allow,
                    crate::routes::REASON_ADMIN_ACTION,
                    Vec::new(),
                    json!({ "i": i }),
                    s.now(),
                );
                attenuo_audit::AuditSink::append(&*chain, record).unwrap();
            }
        }),
    )
    .await;
}

/// The leader of a new store with `checkpoint_every = 1` and the disabled tenant `acme`, whose
/// chain holds three entries. All are signed, but with no keys the chain trusts no checkpoint, so
/// each counts as unsigned and nothing shortens the tail.
async fn leader_with_a_disabled_tenant_past_the_bound(db: &Db) -> Node {
    db.set_in_config("audit", "checkpoint_every", 1);
    db.write_tenant("acme", "");
    db.write_key("acme", &new_key());
    let a = db.start_with("a", "", false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    activity_on(&a, "acme", 3).await;
    db.write_tenant("acme", "enabled = false\n");
    reload_tenants_on(&a).await.unwrap();
    assert_eq!(chain_signer(&a, "acme"), None);
    a
}

/// A disabled tenant is retired when its chain is past its bound of unsigned entries. The retire
/// is answered and recorded in both chains.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disabled_tenant_is_retired_past_the_bound_of_unsigned_entries() {
    let Some(db) = Db::new("a_disabled_tenant_is_retired_past_the_bound_of_unsigned_entries").await
    else {
        return;
    };
    let a = leader_with_a_disabled_tenant_past_the_bound(&db).await;
    if let Err(e) = retire_on(&a, "acme").await {
        panic!("{}: {}", e.code, e.detail);
    }
    let why = last_error_on(&a, "acme").expect("retired");
    assert!(why.contains("tenant_name_retired"), "{why}");
    for chain in ["acme", "platform"] {
        let records = format!(
            "SELECT count(*) FROM tenant_audit WHERE tenant = '{chain}' AND tool = '{}'",
            attenuo_audit::TOOL_TENANT_RETIRED
        );
        assert_eq!(db.count(&records), 1, "{chain}");
    }
}

/// The change unit of a retire is not committed while the tenant's chain is past its bound of
/// unsigned entries: the tenant's chain has the `allow` and then the `deny` that says that it was
/// not made, and the platform chain has no record of it. The next retire is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_not_made_is_corrected_past_the_bound_of_unsigned_entries() {
    let test = "a_retire_not_made_is_corrected_past_the_bound_of_unsigned_entries";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let a = leader_with_a_disabled_tenant_past_the_bound(&db).await;
    let head = db.count("SELECT max(seq) FROM tenant_audit WHERE tenant = 'acme'");
    unit_log(&a).fail_next_commit(attenuo_audit::postgres::CommitFault::ServerRefused, true);
    let e = retire_on(&a, "acme").await.expect_err("not committed");
    assert_eq!(e.stable_code(), "admin_action_not_audited");
    let says = |seq: i64, decision: &str, reason: &str| {
        db.count(&format!(
            "SELECT count(*) FROM tenant_audit WHERE tenant = 'acme' AND seq = {seq} \
             AND tool = '{}' AND record_json::jsonb->>'decision' = '{decision}' \
             AND record_json::jsonb->>'reason' = '{reason}'",
            attenuo_audit::TOOL_TENANT_RETIRED
        ))
    };
    assert_eq!(says(head + 1, "allow", "admin_action"), 1);
    assert_eq!(says(head + 2, "deny", attenuo_audit::TENANT_NOT_RETIRED), 1);
    let on_platform = format!(
        "SELECT count(*) FROM tenant_audit WHERE tenant = 'platform' AND tool = '{}'",
        attenuo_audit::TOOL_TENANT_RETIRED
    );
    assert_eq!(db.count(&on_platform), 0);
    retire_on(&a, "acme").await.expect("the next one is made");
}

/// `tenant`'s `last_error` on `node`.
fn last_error_on(node: &Node, tenant: &str) -> Option<String> {
    node.state().tenants().others().entries[tenant]
        .last_error
        .clone()
}

/// The audit log whose change unit a retire on `node` commits, for its test hooks.
fn unit_log(node: &Node) -> Arc<attenuo_audit::PostgresAudit> {
    let store = node.state().leadership.cluster_store().unwrap();
    Arc::clone(store.audit().unwrap())
}

/// A transaction of a session of its own that holds the row of a tenant's name. Dropped, it ends
/// the transaction and waits until it has ended: only then is the row free, and a node whose lock
/// timeout is short reads it at once.
struct HeldName {
    release: Option<std::sync::mpsc::Sender<()>>,
    /// The session's thread, once the row is held.
    session: Arc<std::sync::Mutex<Option<std::thread::JoinHandle<()>>>>,
}

impl Drop for HeldName {
    fn drop(&mut self) {
        drop(self.release.take());
        let session = self.session.lock().unwrap().take();
        let ended = session.map(|s| tokio::task::block_in_place(|| s.join()));
        if !std::thread::panicking() {
            assert!(
                !matches!(ended, Some(Err(_))),
                "the session that held the name failed"
            );
        }
    }
}

/// A session of its own that takes the row of `tenant`'s name when the function is run, and holds
/// it until the [`HeldName`] is dropped.
fn holder_of_the_name(db: &Db, tenant: &str) -> (HeldName, impl FnOnce() + Send + 'static) {
    let long = Duration::from_secs(120);
    let mut patient = db.config.clone();
    patient.idle_in_transaction_timeout = long;
    patient.transaction_timeout = long;
    patient.io_timeout = long;
    let holder = PostgresLeaseStore::open(&patient, &Fence::new()).unwrap();
    let sql = format!("SELECT state FROM tenant_names WHERE tenant = '{tenant}' FOR UPDATE");
    let (release, released) = std::sync::mpsc::channel::<()>();
    let (holds, held) = std::sync::mpsc::channel();
    let session = Arc::new(std::sync::Mutex::new(None));
    let name = HeldName {
        release: Some(release),
        session: Arc::clone(&session),
    };
    let hold = move || {
        let thread = std::thread::spawn(move || {
            holder
                .with_raw_tx(|tx| {
                    tx.value_text(&sql)?;
                    holds.send(()).unwrap();
                    let _ = released.recv();
                    Ok(())
                })
                .unwrap();
        });
        *session.lock().unwrap() = Some(thread);
        held.recv().unwrap();
    };
    (name, hold)
}

/// Another session holds the row of `tenant`'s name from the moment the next commit of
/// `node` fails until the answer is dropped.
fn hold_the_name_after_the_commit(db: &Db, node: &Node, tenant: &str) -> HeldName {
    let (release, hold) = holder_of_the_name(db, tenant);
    unit_log(node).before_next_lookup(hold);
    release
}

/// Another session holds the row of `tenant`'s name from now until the answer is dropped.
fn hold_the_name(db: &Db, tenant: &str) -> HeldName {
    let (release, hold) = holder_of_the_name(db, tenant);
    tokio::task::block_in_place(hold);
    release
}

/// What a retire whose commit failed is to come to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Comes {
    Retired,
    Served,
    /// It cannot be told, and the store has it retired or not.
    Unknown {
        retired: bool,
    },
}

/// `acme`'s retire on the leader `a` with its unit's commit failing as `fault`, the lookup of
/// its record answering or not and, with `held`, the name's row held by another session until
/// the retire answers. Then a takeover with no reload before it, by a node that finds the
/// digests in force it computes.
async fn retire_with_a_failed_commit(
    fault: attenuo_audit::postgres::CommitFault,
    lookup_answers: bool,
    held: bool,
    comes: Comes,
) {
    let case = format!("{fault:?}, lookup {lookup_answers}, held {held}");
    let Some(db) = Db::new("retire_with_a_failed_commit").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "enabled = false\n");
    db.write_tenant("beta", "");
    db.write_key("acme", &new_key());
    db.write_key("beta", &new_key());
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    let before = newest_in_force(&db).await;
    let release = held.then(|| hold_the_name_after_the_commit(&db, &a, "acme"));
    unit_log(&a).fail_next_commit(fault, lookup_answers);
    let answer = retire_unsigned_on(&a, "acme").await;
    drop(release);

    let rows = |decision: &str, chain: &str| {
        db.count(&format!(
            "SELECT count(*) FROM tenant_audit WHERE tenant = '{chain}' AND tool = '{}' \
             AND decision = '{decision}'",
            attenuo_audit::TOOL_TENANT_RETIRED
        ))
    };
    let retired = comes == Comes::Retired || comes == Comes::Unknown { retired: true };
    let state = if retired { "retired" } else { "served" };
    assert_eq!(
        db.count(&format!(
            "SELECT count(*) FROM tenant_names WHERE tenant = 'acme' AND state = '{state}'"
        )),
        1,
        "{case}"
    );
    assert_eq!(rows("allow", "platform"), i64::from(retired), "{case}");
    assert_eq!(rows("allow", "acme"), 1, "{case}");
    let after = newest_in_force(&db).await;
    let named = has_in_force(&db, "tenant:acme").await;
    assert_eq!(named, !retired, "{case}: {:?}", after.entries);
    assert_eq!(after.seq, before.seq + u64::from(retired), "{case}");
    let loaded = a.state().tenants().others().entries["acme"].spec.is_some();
    assert_eq!(loaded, comes == Comes::Served, "{case}");
    match comes {
        Comes::Retired => {
            let id = answer.expect(&case)["audit_id"]
                .as_str()
                .unwrap()
                .to_owned();
            assert_eq!(
                db.count(&format!(
                    "SELECT count(*) FROM tenant_names WHERE tenant = 'acme' \
                     AND record_id = '{id}'"
                )),
                1,
                "{case}"
            );
            assert_eq!(rows("deny", "acme") + rows("deny", "platform"), 0, "{case}");
        }
        Comes::Served | Comes::Unknown { .. } => {
            let e = answer.expect_err(&case);
            assert_eq!(e.stable_code(), "admin_action_not_audited", "{case}");
            assert_eq!(
                e.detail.contains("Run a tenants reload"),
                comes != Comes::Served,
                "{case}: {}",
                e.detail
            );
            assert_eq!(rows("deny", "acme"), 1, "{case}");
        }
    }

    // The next node takes over with no reload before it.
    a.state().leadership.pause_ticks(true);
    drop(a);
    db.run_out();
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert!(b.eventually_serving().await.is_some(), "{case}: b leads");
    if retired {
        let why = last_error_on(&b, "acme").expect(&case);
        assert!(why.contains("tenant_name_retired"), "{case}: {why}");
    } else {
        assert_eq!(last_error_on(&b, "acme"), None, "{case}");
        // A second request does it.
        retire_unsigned_on(&b, "acme").await.expect(&case);
    }
}

/// The retire's unit is committed and its answer is lost: found by its record, or by the
/// name's row when the record's lookup gives no answer, it is answered as any other retire.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_whose_commit_answer_is_lost_is_settled_as_retired() {
    use attenuo_audit::postgres::CommitFault::ErrorAfterCommit;
    for lookup_answers in [true, false] {
        retire_with_a_failed_commit(ErrorAfterCommit, lookup_answers, false, Comes::Retired).await;
    }
}

/// The retire's unit is not committed, which the server says or the name's row does: the
/// tenant stays as it was, its digests in force too, and a second request retires it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_that_did_not_commit_is_settled_as_served() {
    use attenuo_audit::postgres::CommitFault::{LostBeforeCommit, ServerRefused};
    for fault in [LostBeforeCommit, ServerRefused] {
        retire_with_a_failed_commit(fault, true, false, Comes::Served).await;
    }
}

/// The name's row cannot be locked in time, so the outcome is not known: the tenant is dropped
/// and the answer says to run a tenants reload. The digests in force are left as the unit left
/// them, so they agree with the row whether it committed or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_whose_row_cannot_be_read_is_not_settled() {
    use attenuo_audit::postgres::CommitFault::{ErrorAfterCommit, LostBeforeCommit};
    for (fault, retired) in [(ErrorAfterCommit, true), (LostBeforeCommit, false)] {
        retire_with_a_failed_commit(fault, false, true, Comes::Unknown { retired }).await;
    }
}

/// A commit that may not have reached a synchronous standby is found on the primary, but may
/// be lost at a failover: it is not answered as made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_that_may_not_be_replicated_is_not_answered_as_made() {
    use attenuo_audit::postgres::CommitFault::NotReplicated;
    let retired = Comes::Unknown { retired: true };
    retire_with_a_failed_commit(NotReplicated, true, false, retired).await;
}

/// The commit of the next retire, held open by the database of `db` until it is let go: a
/// deferred trigger of the names' table waits, inside the `COMMIT`, for an advisory lock that
/// another session holds. The server's client gives the commit up at its own timeout, and the
/// transaction stays open: it may still commit.
struct HeldCommit {
    lock: i32,
    release: std::sync::mpsc::Sender<()>,
    holder: std::thread::JoinHandle<()>,
}

/// How a held commit ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ends {
    Commits,
    RolledBack,
}

impl HeldCommit {
    fn of_the_next_retire(db: &Db) -> Self {
        let lock = i32::from_be_bytes(uuid::Uuid::new_v4().as_bytes()[..4].try_into().unwrap());
        let lock = lock.checked_abs().unwrap_or(1);
        let mut patient = db.config.clone();
        let long = Duration::from_secs(120);
        patient.idle_in_transaction_timeout = long;
        patient.transaction_timeout = long;
        patient.io_timeout = long;
        // Before the trigger is there: a store does not open on a schema with one of ours.
        let holder = PostgresLeaseStore::open(&patient, &Fence::new()).unwrap();
        db.admin
            .execute_batch(&format!(
                "CREATE FUNCTION hold_a_retire() RETURNS trigger LANGUAGE plpgsql \
                     SET lock_timeout = 0 AS $$ BEGIN \
                     PERFORM pg_catalog.pg_advisory_xact_lock({lock}); RETURN NULL; END $$; \
                 CREATE CONSTRAINT TRIGGER hold_a_retire AFTER UPDATE ON tenant_names \
                     DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION hold_a_retire()"
            ))
            .unwrap();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (holds, held) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            holder
                .with_raw_tx(|tx| {
                    tx.batch(&format!("SELECT pg_advisory_xact_lock({lock})"))?;
                    holds.send(()).unwrap();
                    let _ = released.recv();
                    Ok(())
                })
                .unwrap();
        });
        held.recv().unwrap();
        Self {
            lock,
            release,
            holder,
        }
    }

    /// The backend whose commit waits.
    fn waiting(&self) -> String {
        format!(
            "SELECT l.pid FROM pg_locks l WHERE l.locktype = 'advisory' AND NOT l.granted \
             AND l.classid = 0 AND l.objid = {}",
            self.lock
        )
    }

    /// Wait until a locked read of a name waits for this transaction; false when `done` first.
    async fn is_waited_for(&self, db: &Db, done: impl Fn() -> bool) -> bool {
        let sql = format!(
            "SELECT count(*) FROM pg_stat_activity a WHERE a.query LIKE \
             '%FROM tenant_names%FOR UPDATE%' AND EXISTS (SELECT 1 FROM ({}) w \
             WHERE w.pid = ANY (pg_blocking_pids(a.pid)))",
            self.waiting()
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline && !done() {
            if tokio::task::block_in_place(|| db.count(&sql)) > 0 {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        false
    }

    /// End the transaction as `ends` says; no later one is held.
    fn end(self, db: &Db, ends: Ends) {
        assert_eq!(
            db.count(&format!("SELECT count(*) FROM ({}) w", self.waiting())),
            1,
            "the commit waits"
        );
        if ends == Ends::RolledBack {
            let stop = format!(
                "SELECT count(pg_terminate_backend(w.pid)) FROM ({}) w",
                self.waiting()
            );
            assert_eq!(db.count(&stop), 1);
        }
        drop(self.release);
        self.holder.join().unwrap();
        // Taken once the transaction is over: it holds a lock on the table till then.
        db.admin
            .execute_batch("DROP TRIGGER hold_a_retire ON tenant_names")
            .unwrap();
    }
}

/// The names whose retire ended as not known on `node`.
fn open_names_on(node: &Node) -> Vec<String> {
    super::names::open_names(node.state().tenancy().unwrap())
}

/// A leader with the tenants `acme` (disabled) and `beta`, whose retire of `acme` ended as not
/// known: its transaction is still open.
async fn leader_with_an_open_retire(db: &mut Db, url: &str) -> (Node, HeldCommit) {
    db.config.lock_timeout = Duration::from_secs(2);
    db.config.statement_timeout = Duration::from_secs(2);
    db.config.io_timeout = Duration::from_secs(4);
    db.config.transaction_timeout = Duration::from_secs(120);
    db.write_tenant("acme", "enabled = false\n");
    db.write_tenant("beta", "");
    db.write_key("acme", &new_key());
    db.write_key("beta", &new_key());
    let a = db.start_with("a", url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    let held = HeldCommit::of_the_next_retire(db);
    let e = retire_unsigned_on(&a, "acme").await.expect_err("no answer");
    assert_eq!(e.stable_code(), "admin_action_not_audited");
    assert!(e.detail.contains("Run a tenants reload"), "{}", e.detail);
    assert!(e.detail.contains("before any other reload"), "{}", e.detail);
    shows_an_open_retire(&a).await;
    (a, held)
}

/// `acme` is dropped on `node`, in the set of open retires, and `GET /admin/tenants` says so.
async fn shows_an_open_retire(node: &Node) {
    assert_eq!(open_names_on(node), ["acme"]);
    assert!(node.state().tenants().others().entries["acme"]
        .spec
        .is_none());
    let state = Arc::clone(node.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    let list = crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        super::admin::list_tenants(axum::extract::State(state)),
    )
    .await
    .unwrap()
    .0;
    let shown = list["tenants"][0]["last_error"].as_str().unwrap();
    assert!(shown.contains("tenant_retire_unknown"), "{shown}");
    assert!(shown.contains("outcome is not known"), "{shown}");
    assert!(shown.contains("reads the name again"), "{shown}");
}

/// A tenants reload on `a` that waits for the open transaction of `held`, which ends meanwhile.
async fn reload_while_it_ends(db: &Db, a: &Node, held: HeldCommit, ends: Ends) -> Value {
    let done = std::sync::atomic::AtomicBool::new(false);
    let reload = async {
        let body = reload_tenants_on(a).await;
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        body
    };
    let end = async {
        let over = || done.load(std::sync::atomic::Ordering::SeqCst);
        let waited = held.is_waited_for(db, over).await;
        tokio::task::block_in_place(|| held.end(db, ends));
        waited
    };
    let (body, waited) = tokio::join!(reload, end);
    assert!(waited, "the reload reads the name under its lock: {body:?}");
    body.expect("the tenants reload")
}

/// A retire whose outcome is not known and whose transaction is still open: the next tenants
/// reload waits for it. It commits then, so the reload refuses the name as retired, loads
/// nothing under it, and the name is not open any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_waits_for_an_open_retire_that_then_commits() {
    let Some(mut db) = Db::new("a_reload_waits_for_an_open_retire_that_then_commits").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, held) = leader_with_an_open_retire(&mut db, &url).await;
    let body = reload_while_it_ends(&db, &a, held, Ends::Commits).await;
    assert_eq!(body["changes"]["refused"][0]["name"], "acme", "{body}");
    let why = last_error_on(&a, "acme").expect("refused");
    assert!(why.contains("tenant_name_retired"), "{why}");
    assert!(a.state().tenants().others().entries["acme"].spec.is_none());
    assert_eq!(chain_signer(&a, "acme"), None);
    assert!(open_names_on(&a).is_empty());
    let named = has_in_force(&db, "tenant:acme").await;
    assert!(!named, "the digests in force leave it out");
    let e = retire_unsigned_on(&a, "acme")
        .await
        .expect_err("it is made");
    assert_eq!(e.stable_code(), "tenant_name_retired");
}

/// The same with a transaction that is rolled back: the name was never retired, so the reload
/// loads the tenant again, and a second request retires it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_waits_for_an_open_retire_that_is_then_rolled_back() {
    let test = "a_reload_waits_for_an_open_retire_that_is_then_rolled_back";
    let Some(mut db) = Db::new(test).await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, held) = leader_with_an_open_retire(&mut db, &url).await;
    let body = reload_while_it_ends(&db, &a, held, Ends::RolledBack).await;
    assert_eq!(body["changes"]["refused"], json!([]), "{body}");
    assert_eq!(last_error_on(&a, "acme"), None);
    assert!(a.state().tenants().others().entries["acme"].spec.is_some());
    assert!(open_names_on(&a).is_empty());
    let named = has_in_force(&db, "tenant:acme").await;
    assert!(named, "the digests in force have it");
    retire_unsigned_on(&a, "acme")
        .await
        .expect("a second request");
    let why = last_error_on(&a, "acme").expect("retired");
    assert!(why.contains("tenant_name_retired"), "{why}");
    assert!(open_names_on(&a).is_empty());
}

/// The transaction is still open when the reload's wait for the row ends: the reload fails and
/// changes nothing, and the name stays open for the next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_that_cannot_settle_an_open_retire_changes_nothing() {
    let Some(mut db) = Db::new("a_reload_that_cannot_settle_an_open_retire_changes_nothing").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, held) = leader_with_an_open_retire(&mut db, &url).await;
    let before = newest_in_force(&db).await;
    let loaded = a.state().tenants().others().entries["beta"].spec.clone();
    db.write_tenant("beta", "display_name = \"Other\"\n");
    let e = reload_tenants_on(&a).await.expect_err("the row is locked");
    assert_eq!(e.stable_code(), "tenant_names_unavailable", "{e:?}");
    let after = newest_in_force(&db).await;
    assert_eq!((after.epoch, after.seq), (before.epoch, before.seq));
    let still = a.state().tenants().others().entries["beta"].spec.clone();
    assert!(Arc::ptr_eq(&loaded.unwrap(), &still.unwrap()));
    shows_an_open_retire(&a).await;
    tokio::task::block_in_place(|| held.end(&db, Ends::Commits));
    let body = reload_tenants_on(&a).await.expect("the tenants reload");
    assert_eq!(body["changes"]["changed"], json!(["beta"]), "{body}");
    let why = last_error_on(&a, "acme").expect("refused");
    assert!(why.contains("tenant_name_retired"), "{why}");
    assert!(open_names_on(&a).is_empty());
}

/// A leader with the disabled tenants `names`, each with a retire that is in the store and may
/// not have reached the standby, so its outcome is not known.
async fn leader_with_unreplicated_retires(db: &Db, url: &str, names: &[&str]) -> Node {
    for t in names {
        db.write_tenant(t, "enabled = false\n");
        db.write_key(t, &new_key());
    }
    let a = db.start_with("a", url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    for name in names {
        let fault = attenuo_audit::postgres::CommitFault::NotReplicated;
        unit_log(&a).fail_next_commit(fault, true);
        let e = retire_unsigned_on(&a, name).await.expect_err(name);
        assert!(e.detail.contains("Run a tenants reload"), "{}", e.detail);
    }
    assert_eq!(open_names_on(&a), names);
    a
}

/// A retire whose commit may not have reached the standby, then another one with no reload
/// between: the row on the primary says retired, and the answer is still that the outcome is not
/// known, since a failover may lose it and only the tenants reload settles it. Nothing is
/// written. After the reload the name is retired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_retire_before_the_reload_answers_as_open_whatever_the_row_says() {
    let test = "a_second_retire_before_the_reload_answers_as_open_whatever_the_row_says";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = leader_with_unreplicated_retires(&db, &url, &["acme"]).await;
    let retired = "SELECT count(*) FROM tenant_names WHERE tenant = 'acme' AND state = 'retired'";
    assert_eq!(db.count(retired), 1);
    let records = format!(
        "SELECT count(*) FROM tenant_audit WHERE tool = '{}'",
        attenuo_audit::TOOL_TENANT_RETIRED
    );
    let before = (db.count(&records), newest_in_force(&db).await.seq);
    let e = retire_unsigned_on(&a, "acme")
        .await
        .expect_err("it is open");
    assert_eq!(e.stable_code(), "tenant_retire_unknown");
    assert!(e.detail.contains("run a tenants reload"), "{}", e.detail);
    let after = (db.count(&records), newest_in_force(&db).await.seq);
    assert_eq!(before, after, "nothing is written");
    shows_an_open_retire(&a).await;
    reload_tenants_on(&a).await.expect("the tenants reload");
    let e = retire_unsigned_on(&a, "acme")
        .await
        .expect_err("it is made");
    assert_eq!(e.stable_code(), "tenant_name_retired");
    assert_eq!(db.count(&records), before.0);
}

/// A retire whose outcome is not known drops no last keys digest: it stays in the leader's
/// memory, also after a tenants reload that could not read the name's row. The reload that finds
/// the row retired drops it, and the digests in force name nothing of the tenant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_retire_keeps_the_last_keys_until_the_row_is_read_as_retired() {
    let test = "an_open_retire_keeps_the_last_keys_until_the_row_is_read_as_retired";
    let Some(mut db) = Db::new(test).await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.config.lock_timeout = Duration::from_millis(500);
    db.write_tenant("acme", "");
    db.write_key("acme", &new_key());
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    let last = keys_digest_on(&a, "acme");
    db.write_tenant("acme", "enabled = false\n");
    reload_tenants_on(&a).await.expect("turned off");
    let kept = || kept_on(&a).get("acme").cloned();
    assert_eq!(kept(), Some(last.clone()));

    let fault = attenuo_audit::postgres::CommitFault::NotReplicated;
    unit_log(&a).fail_next_commit(fault, true);
    retire_unsigned_on(&a, "acme").await.expect_err("not known");
    assert_eq!(open_names_on(&a), ["acme"]);
    assert_eq!(kept(), Some(last.clone()), "after the retire");
    let release = hold_the_name(&db, "acme");
    let e = reload_tenants_on(&a).await.expect_err("the row is locked");
    assert_eq!(e.stable_code(), "tenant_names_unavailable", "{e:?}");
    assert_eq!(kept(), Some(last), "after a reload that read no row");
    drop(release);
    reload_tenants_on(&a).await.expect("the tenants reload");
    assert_eq!(kept(), None);
    let in_force = in_force_on(&db).await.to_string();
    assert!(!in_force.contains("acme"), "{in_force}");
}

/// A retire writes its row, the digests in force and the platform chain's record together. When
/// the row cannot be written none of them is: the last keys digest stays in the leader's memory
/// and the digests in force stay as they were, also over the next tenants reload. Once the row
/// can be written the next retire is made, and the digests in force then name nothing of the
/// tenant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_whose_row_was_not_written_keeps_the_last_keys() {
    let test = "a_retire_whose_row_was_not_written_keeps_the_last_keys";
    let Some(db) = Db::new(test).await else {
        return;
    };
    db.write_tenant("acme", "");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    assert_eq!(tenancy_of(&a), "enabled");
    let last = keys_digest_on(&a, "acme");
    db.write_tenant("acme", "enabled = false\n");
    reload_tenants_on(&a).await.expect("turned off");
    let kept = || kept_on(&a).get("acme").cloned();
    assert_eq!(kept(), Some(last.clone()));

    let row = "SELECT count(*) FROM tenant_names WHERE tenant = 'acme' AND state = 'retired'";
    db.admin
        .execute_batch(
            "CREATE FUNCTION no_row() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN RAISE EXCEPTION 'test: no row'; END $$; \
             CREATE TRIGGER no_row BEFORE UPDATE ON tenant_names FOR EACH ROW \
             EXECUTE FUNCTION no_row();",
        )
        .unwrap();
    let before = in_force_on(&db).await;
    let e = retire_unsigned_on(&a, "acme").await.expect_err("no row");
    assert_eq!(e.stable_code(), "admin_action_not_audited", "{e:?}");
    assert_eq!(db.count(row), 0);
    assert!(open_names_on(&a).is_empty(), "it is known not to be made");
    assert_eq!(kept(), Some(last.clone()), "the row does not say retired");
    assert_eq!(in_force_on(&db).await, before);
    unrefuse_as(&db, "no_row", "tenant_names");
    reload_tenants_on(&a).await.expect("the tenants reload");
    assert_eq!(db.count(row), 0, "the name is still served");
    assert_eq!(kept(), Some(last));
    assert_eq!(in_force_on(&db).await, before);
    retire_unsigned_on(&a, "acme")
        .await
        .expect("the next one is made");
    assert_eq!(db.count(row), 1);
    assert_eq!(kept(), None);
    let in_force = in_force_on(&db).await.to_string();
    assert!(!in_force.contains("acme"), "{in_force}");
}

/// How the retire of [`a_keys_reload_that_ends_after_its_name_was_retired_names_no_new_keys`] ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetireEnds {
    /// Its records and its row are written.
    Made,
    /// Its change unit is not committed, and the answer says so.
    NotMade,
    /// It cannot be told, and the store has the name retired or not.
    Unknown { retired: bool },
    /// Its row cannot be written, so nothing of its change unit is.
    RowNotWritten,
}

/// A tenant is turned off and its name retired while a keys reload of it has named its new keys
/// in the digests in force. The keys reload is refused, and as it ends it records the digests in
/// force from the leader's memory: never with the new keys. A retire that was made leaves nothing
/// of the name in them, and one that was not, also for its row alone, leaves them as they were.
/// After one whose outcome is not known, that record names the last keys of the name and not the
/// tenant, whatever the row says. A tenants reload makes the digests agree with the row again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keys_reload_that_ends_after_its_name_was_retired_names_no_new_keys() {
    use attenuo_audit::postgres::CommitFault::{LostBeforeCommit, NotReplicated};
    let test = "a_keys_reload_that_ends_after_its_name_was_retired_names_no_new_keys";
    for ends in [
        RetireEnds::Made,
        RetireEnds::NotMade,
        RetireEnds::Unknown { retired: true },
        RetireEnds::Unknown { retired: false },
        RetireEnds::RowNotWritten,
    ] {
        let Some(db) = Db::new(test).await else {
            return;
        };
        let (_reference, _sink, url) = Reference::start().await;
        db.write_tenant("acme", "");
        db.write_tenant("beta", "");
        let (own, other) = (new_key(), new_key());
        db.write_key("acme", &own);
        db.write_key("beta", &new_key());
        let a = db.start_with("a", &url, false).await.expect("a starts");
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert!(a.eventually_serving().await.is_some());
        // What the digests in force name of the tenant: its files, its keys and its last keys.
        let named = || async {
            let d = in_force_on(&db).await;
            ["tenant:acme", "tenant-keys:acme", "tenant-keys-kept:acme"]
                .map(|set| d[set].as_str().map(str::to_owned))
        };
        db.write_key("acme", &other);
        let (refused, (off, retired)) = stopped_at(&a, "acme", StopAt::Record, async {
            assert_eq!(named().await[1], Some(digest_of(&other)), "{ends:?}");
            db.write_tenant("acme", "enabled = false\n");
            reload_tenants_on(&a).await.unwrap();
            let off = named().await;
            let mut held = None;
            match ends {
                RetireEnds::Made => {}
                RetireEnds::NotMade => unit_log(&a).fail_next_commit(LostBeforeCommit, true),
                RetireEnds::Unknown { retired: true } => {
                    unit_log(&a).fail_next_commit(NotReplicated, true);
                }
                RetireEnds::Unknown { retired: false } => {
                    held = Some(hold_the_name_after_the_commit(&db, &a, "acme"));
                    unit_log(&a).fail_next_commit(LostBeforeCommit, false);
                }
                RetireEnds::RowNotWritten => db
                    .admin
                    .execute_batch(
                        "CREATE FUNCTION no_row() RETURNS trigger LANGUAGE plpgsql AS $$ \
                         BEGIN RAISE EXCEPTION 'test: no row'; END $$; \
                         CREATE TRIGGER no_row BEFORE UPDATE ON tenant_names FOR EACH ROW \
                         EXECUTE FUNCTION no_row();",
                    )
                    .unwrap(),
            }
            let answer = retire_unsigned_on(&a, "acme").await;
            drop(held);
            assert_eq!(answer.is_ok(), ends == RetireEnds::Made, "{ends:?}");
            let open = matches!(ends, RetireEnds::Unknown { .. });
            assert_eq!(!open_names_on(&a).is_empty(), open, "{ends:?}");
            (off, named().await)
        })
        .await;
        assert_eq!(
            refused.unwrap_err().stable_code(),
            "tenant_unknown",
            "{ends:?}"
        );
        let last = Some(digest_of(&own));
        assert!(off[0].is_some(), "{ends:?}");
        assert_eq!(off[1..], [Some("nokey".into()), last.clone()], "{ends:?}");
        let nothing = [None, None, None];
        let last_alone = [None, None, last];
        let (by_the_retire, by_the_keys_reload, settled) = match ends {
            RetireEnds::Made => (&nothing, &nothing, &nothing),
            RetireEnds::NotMade | RetireEnds::RowNotWritten => (&off, &off, &off),
            RetireEnds::Unknown { retired: true } => (&nothing, &last_alone, &nothing),
            RetireEnds::Unknown { retired: false } => (&off, &last_alone, &off),
        };
        assert_eq!(&retired, by_the_retire, "{ends:?}: after the retire");
        assert_eq!(
            &named().await,
            by_the_keys_reload,
            "{ends:?}: after the keys reload"
        );
        if ends == RetireEnds::RowNotWritten {
            unrefuse_as(&db, "no_row", "tenant_names");
        }
        reload_tenants_on(&a).await.unwrap();
        assert_eq!(
            &named().await,
            settled,
            "{ends:?}: after the tenants reload"
        );
        let row = if settled == &nothing {
            "retired"
        } else {
            "served"
        };
        assert_eq!(
            db.count(&format!(
                "SELECT count(*) FROM tenant_names WHERE tenant = 'acme' AND state = '{row}'"
            )),
            1,
            "{ends:?}"
        );
    }
}

/// Two names with an open retire, and the row of the first one cannot be read: the reload fails,
/// nothing in force changes, and both names stay open, also the one that could be read. The next
/// reload settles both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_that_cannot_read_the_first_of_two_open_names_keeps_both() {
    let test = "a_reload_that_cannot_read_the_first_of_two_open_names_keeps_both";
    let Some(mut db) = Db::new(test).await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.config.lock_timeout = Duration::from_millis(500);
    db.write_tenant("gamma", "");
    db.write_key("gamma", &new_key());
    let a = leader_with_unreplicated_retires(&db, &url, &["acme", "beta"]).await;
    let before = newest_in_force(&db).await;
    let in_force = a.state().tenants().others();
    let release = hold_the_name(&db, "acme");
    db.write_tenant("gamma", "display_name = \"Other\"\n");
    let e = reload_tenants_on(&a).await.expect_err("the row is locked");
    assert_eq!(e.stable_code(), "tenant_names_unavailable", "{e:?}");
    assert_eq!(open_names_on(&a), ["acme", "beta"]);
    assert!(Arc::ptr_eq(&in_force, &a.state().tenants().others()));
    let after = newest_in_force(&db).await;
    assert_eq!((after.epoch, after.seq), (before.epoch, before.seq));
    drop(release);
    let body = reload_tenants_on(&a).await.expect("the tenants reload");
    assert_eq!(body["changes"]["changed"], json!(["gamma"]), "{body}");
    assert!(open_names_on(&a).is_empty());
    for name in ["acme", "beta"] {
        let why = last_error_on(&a, name).expect("refused");
        assert!(why.contains("tenant_name_retired"), "{why}");
    }
}

/// The request of a tenants reload that waits for the row of an open retire is gone. The wait
/// goes on and still owns the reload's lock; once the transaction that holds the row has ended,
/// the pass ends, the name is not open any more and the lock is free. The transaction ends when
/// this test ends it, and the store's own timeouts are far longer than the test.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reload_whose_request_is_gone_still_owns_the_lock_while_it_waits() {
    let test = "a_reload_whose_request_is_gone_still_owns_the_lock_while_it_waits";
    let Some(mut db) = Db::new(test).await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let long = Duration::from_secs(120);
    db.config.lock_timeout = long;
    db.config.statement_timeout = long;
    db.config.io_timeout = long;
    db.config.transaction_timeout = long;
    let a = leader_with_unreplicated_retires(&db, &url, &["acme"]).await;
    let release = hold_the_name(&db, "acme");
    {
        let reload = reload_tenants_on(&a);
        let waits = a_read_of_a_name_waits(&db);
        tokio::select! {
            r = reload => panic!("the reload ended: {r:?}"),
            () = waits => {}
        }
        // The reload's future is dropped here.
    }
    let tenancy = Arc::clone(a.state().tenancy().unwrap());
    assert!(!tenancy.reload.is_free(), "the pass owns the lock");
    assert_eq!(open_names_on(&a), ["acme"]);
    drop(release);
    let _free = tokio::time::timeout(Duration::from_secs(60), tenancy.reload.whole())
        .await
        .expect("the pass ends");
    assert!(open_names_on(&a).is_empty());
}

/// Wait until a locked read of a name in the schema of `db` waits for another transaction.
async fn a_read_of_a_name_waits(db: &Db) {
    let sql = format!(
        "SELECT count(*) FROM pg_stat_activity a JOIN pg_locks l ON l.pid = a.pid \
         WHERE a.query LIKE '%FROM tenant_names%FOR UPDATE%' \
         AND cardinality(pg_blocking_pids(a.pid)) > 0 \
         AND l.relation = '{}.tenant_names'::regclass",
        db.config.schema
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    while tokio::task::block_in_place(|| db.count(&sql)) == 0 {
        assert!(Instant::now() < deadline, "the reload reads the name");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Two names with an open retire, of which one was made and the other was not: one tenants
/// reload settles both, refuses the first and loads the second again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_settles_two_open_retires_each_by_its_own_row() {
    use attenuo_audit::postgres::CommitFault::{ErrorAfterCommit, LostBeforeCommit};
    let Some(db) = Db::new("a_reload_settles_two_open_retires_each_by_its_own_row").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    for t in ["acme", "beta"] {
        db.write_tenant(t, "enabled = false\n");
        db.write_key(t, &new_key());
    }
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    for (name, fault) in [("acme", ErrorAfterCommit), ("beta", LostBeforeCommit)] {
        let release = hold_the_name_after_the_commit(&db, &a, name);
        unit_log(&a).fail_next_commit(fault, false);
        let e = retire_unsigned_on(&a, name).await.expect_err(name);
        drop(release);
        assert!(e.detail.contains("Run a tenants reload"), "{}", e.detail);
    }
    assert_eq!(open_names_on(&a), ["acme", "beta"]);
    // The second is still open, so it is not retired again before a reload has read it.
    let e = retire_unsigned_on(&a, "beta")
        .await
        .expect_err("it is open");
    assert_eq!(e.stable_code(), "tenant_retire_unknown");
    let body = reload_tenants_on(&a).await.expect("the tenants reload");
    let refused = body["changes"]["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 1, "{body}");
    assert_eq!(refused[0]["name"], "acme", "{body}");
    let why = last_error_on(&a, "acme").expect("refused");
    assert!(why.contains("tenant_name_retired"), "{why}");
    assert_eq!(last_error_on(&a, "beta"), None);
    assert!(a.state().tenants().others().entries["beta"].spec.is_some());
    assert!(open_names_on(&a).is_empty());
    assert!(!has_in_force(&db, "tenant:acme").await);
    assert!(has_in_force(&db, "tenant:beta").await);
}

/// A node that leads again with a name left open in an earlier term of its own: its takeover
/// reads that name first. While the row cannot be read the takeover fails and the name stays
/// open; once it can, the takeover goes through and the name is settled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_settles_the_open_retires_of_the_nodes_earlier_term_first() {
    let test = "a_takeover_settles_the_open_retires_of_the_nodes_earlier_term_first";
    let Some(mut db) = Db::new(test).await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.config.lock_timeout = Duration::from_millis(500);
    db.write_tenant("acme", "enabled = false\n");
    db.write_key("acme", &new_key());
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    let release = hold_the_name_after_the_commit(&db, &a, "acme");
    let fault = attenuo_audit::postgres::CommitFault::ErrorAfterCommit;
    unit_log(&a).fail_next_commit(fault, false);
    retire_unsigned_on(&a, "acme").await.expect_err("no answer");
    assert_eq!(open_names_on(&a), ["acme"]);
    // Another node leads for a moment, and this one then leads again.
    let b = db.start_with("b", &url, false).await.expect("b starts");
    a.state().leadership.pause_ticks(true);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    drop(b);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        db.run_out();
        if a.try_tick().await == Ok(Role::Leader { epoch: 3 }) {
            break;
        }
        assert!(Instant::now() < deadline, "a leads again");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(a.ready().await, None, "the name's row cannot be read");
    assert_eq!(open_names_on(&a), ["acme"], "still open");
    drop(release);
    let deadline = Instant::now() + Duration::from_secs(30);
    while a.ready().await.is_none() {
        assert!(Instant::now() < deadline, "the takeover goes through");
        db.run_out();
        let _ = a.try_tick().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(open_names_on(&a).is_empty());
    let why = last_error_on(&a, "acme").expect("refused");
    assert!(why.contains("tenant_name_retired"), "{why}");
}

/// A change unit that says it was applied and answers an error of a later step is not taken as
/// one that did not happen, whatever the error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_unit_applied_with_another_error_is_not_settled_as_served() {
    use super::names::{settle_unit, Settled};
    let Some(db) = Db::new("a_unit_applied_with_another_error_is_not_settled_as_served").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start_with("a", &url, false).await.expect("a starts");
    let state = Arc::clone(a.state());
    let settled = tokio::task::spawn_blocking(move || {
        let store = state.leadership.cluster_store().unwrap();
        let acme = attenuo_core::TenantId::parse("acme").unwrap();
        [false, true].map(|applied| {
            let failed = attenuo_audit::ChangeFailed {
                error: attenuo_audit::AuditError::Storage("a later step".into()),
                applied,
                not_replicated: false,
            };
            settle_unit(store, &failed, &acme, "record")
        })
    })
    .await
    .unwrap();
    assert_eq!(settled, [Settled::Served, Settled::Unknown]);
}

/// The name's row holds the record of another retire: this one's outcome cannot be told from
/// it, so it is not known. The tenants reload then finds the name retired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_with_another_retires_record_does_not_settle_this_one() {
    let Some(db) = Db::new("a_row_with_another_retires_record_does_not_settle_this_one").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "enabled = false\n");
    db.write_key("acme", &new_key());
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    let other = PostgresLeaseStore::open(&db.config, &Fence::new()).unwrap();
    let sql = format!(
        "UPDATE tenant_names SET state = 'retired', changed_at = now(), record_id = '{}' \
         WHERE tenant = 'acme'",
        uuid::Uuid::new_v4()
    );
    unit_log(&a).before_next_lookup(move || {
        let made = std::thread::spawn(move || other.execute_batch(&sql));
        made.join().unwrap().unwrap();
    });
    unit_log(&a).fail_next_commit(
        attenuo_audit::postgres::CommitFault::LostBeforeCommit,
        false,
    );
    let e = retire_unsigned_on(&a, "acme")
        .await
        .expect_err("not this one's");
    assert!(e.detail.contains("Run a tenants reload"), "{}", e.detail);
    shows_an_open_retire(&a).await;
    reload_tenants_on(&a).await.expect("the tenants reload");
    let why = last_error_on(&a, "acme").expect("refused");
    assert!(why.contains("tenant_name_retired"), "{why}");
    assert!(open_names_on(&a).is_empty());
}

/// `POST /admin/operators/reload` on the leader `node`, as a request of the term it serves.
async fn reload_operators_on(node: &Node) -> Result<Value, crate::error::ApiError> {
    let state = Arc::clone(node.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    let tenant = crate::tenant::TenantCtx::of(Arc::clone(state.tenants().default_tenant()));
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        crate::routes::admin::reload_operators(
            axum::extract::State(state),
            tenant,
            axum::Extension(crate::operators::AdminIdentity::legacy()),
        ),
    )
    .await
    .map(|j| j.0)
}

/// After a retire whose outcome is not known, another reload records the digests in force from
/// memory, where the tenant is dropped. When the retire was not made, the next node still loads
/// the tenant, so its takeover is refused for that digest (fail closed). When it was made, the
/// digests agree; and so they do when a tenants reload runs before the other one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_after_an_open_retire_and_another_reload_fails_closed() {
    use attenuo_audit::postgres::CommitFault::{ErrorAfterCommit, LostBeforeCommit};
    for (fault, tenants_first, refused) in [
        (LostBeforeCommit, false, true),
        (LostBeforeCommit, true, false),
        (ErrorAfterCommit, false, false),
    ] {
        let case = format!("{fault:?}, a tenants reload first {tenants_first}");
        let test = "a_takeover_after_an_open_retire_and_another_reload_fails_closed";
        let Some(db) = Db::new(test).await else {
            return;
        };
        let (_reference, _sink, url) = Reference::start().await;
        db.write_tenant("acme", "enabled = false\n");
        db.write_key("acme", &new_key());
        let a = db.start_with("a", &url, false).await.expect("a starts");
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert!(a.eventually_serving().await.is_some());
        let release = hold_the_name_after_the_commit(&db, &a, "acme");
        unit_log(&a).fail_next_commit(fault, false);
        let e = retire_unsigned_on(&a, "acme").await.expect_err(&case);
        drop(release);
        assert!(e.detail.contains("before any other reload"), "{case}");
        if tenants_first {
            reload_tenants_on(&a).await.expect(&case);
        }
        reload_operators_on(&a).await.expect(&case);
        let named = has_in_force(&db, "tenant:acme").await;
        assert_eq!(named, tenants_first, "{case}");

        a.state().leadership.pause_ticks(true);
        drop(a);
        db.run_out();
        let b = db.start_with("b", &url, false).await.expect("b starts");
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
        if refused {
            assert_eq!(b.ready().await, None, "{case}");
            let computed = crate::cluster_status::in_memory(b.state()).json();
            assert!(computed.contains("tenant:acme"), "{case}: {computed}");
            // The operator accepts these files: the tenant was never retired.
            accept_the_new_files(&b).await;
        } else {
            assert!(b.eventually_serving().await.is_some(), "{case}");
        }
        let loaded = b.state().tenants().others().entries["acme"].spec.is_some();
        assert_eq!(loaded, fault == LostBeforeCommit, "{case}");
    }
}

/// The one step that commits a change with its records says when the commit may not have
/// reached a synchronous standby.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recorded_commit_says_that_it_may_not_be_replicated() {
    use attenuo_audit::postgres::CommitFault::{ErrorAfterCommit, NotReplicated};
    use attenuo_audit::RecordedChanges as _;
    let Some(db) = Db::new("a_recorded_commit_says_that_it_may_not_be_replicated").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    let (term, epoch) = a.state().leadership.serving().expect("a serves");
    for (fault, not_replicated) in [(NotReplicated, true), (ErrorAfterCommit, false)] {
        let state = Arc::clone(a.state());
        unit_log(&a).fail_next_commit(fault, true);
        let commit = async move {
            state
                .blocking(move |s| {
                    let record = crate::routes::admin_record(
                        &crate::operators::AdminIdentity::legacy(),
                        "admin.test.activity",
                        attenuo_core::Decision::Allow,
                        crate::routes::REASON_ADMIN_ACTION,
                        Vec::new(),
                        json!({}),
                        s.now(),
                    );
                    let unit = s.tenants().default_tenant().stores.recorded.begin_change();
                    let opts = attenuo_audit::ChainOptions::default();
                    crate::routes::commit_recorded(s, unit, vec![record], opts).map(drop)
                })
                .await
        };
        let scope = Some(crate::cluster::Scope::Term { term, epoch });
        let failed = crate::cluster::scoped(scope, commit).await.unwrap_err();
        assert_eq!(failed.not_replicated, not_replicated, "{fault:?}");
        assert!(failed.applied, "{fault:?}");
    }
}

/// A served tenant's keys reload has a moment between its two steps, when the second one fails:
/// the new keys are in force for tokens and the tenant is routable until it is held a few steps
/// later. When the store fails as the signer is set, the chain has no signer in that moment, so
/// a record written then waits unsigned. When the signer is set and the trust is refused, the
/// new key signs, which is the tenant's own. After it the tenant is held and its chain closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_moment_between_the_two_steps_of_a_keys_reload_signs_with_no_other_key() {
    let test = "the_moment_between_the_two_steps_of_a_keys_reload_signs_with_no_other_key";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, _, _) = leader_with_gamma(&db, &url, &[]).await;
    let audit = unit_log(&a);
    let place = db.keys().join("gamma");
    let retired = place.join(super::keys::PREVIOUS_DIR);
    std::fs::create_dir_all(&retired).unwrap();
    for (n, trust) in [false, true].into_iter().enumerate() {
        let gamma = attenuo_core::TenantId::parse("gamma").unwrap();
        let key = new_key();
        let kid = key.key_id();
        // The key it had stays among the retired ones: it signed checkpoints not yet delivered.
        let old = std::fs::read(place.join(super::keys::SIGNING_FILE)).unwrap();
        std::fs::write(retired.join(format!("{n}.pem")), old).unwrap();
        db.write_key("gamma", &key);
        let seen = Arc::new(std::sync::Mutex::new(None));
        let (kept, arm, t) = (Arc::clone(&seen), Arc::clone(&audit), gamma.clone());
        let hook: crate::tenancy::TestHook = Arc::new(move |_: &str| {
            if trust {
                arm.fail_next_chain_trusts(1);
            } else {
                arm.fail_next_chain_signers(1);
            }
            let (kept, t) = (Arc::clone(&kept), t.clone());
            super::before_keys_in_force(Box::new(move |s| {
                let keys = s.tenants().tenant_keys("gamma").unwrap();
                let tokens = keys.keys().unwrap().issuer.key_id();
                let signer = s.unscoped_audit().chain_signer_kid(&t);
                let routable = s.tenants().routable(&t).is_some();
                *kept.lock().unwrap() = Some((routable, tokens, signer));
            }));
        });
        let tenancy = a.state().tenancy().unwrap();
        *tenancy.before_keyring_lock.lock().unwrap() = Some(hook);
        let refused = reload_in_term(&a, "gamma", every_flag())
            .await
            .expect_err("the chain does not take the keys");
        *tenancy.before_keyring_lock.lock().unwrap() = None;
        assert!(refused.detail.contains("held"), "{refused:?}");
        let expected = (true, kid.clone(), trust.then_some(kid));
        assert_eq!(*seen.lock().unwrap(), Some(expected), "trust {trust}");
        assert!(held_on(&a).is_some(), "trust {trust}");
        assert!(a.state().tenants().routable(&gamma).is_none());
        assert_eq!(chain_signer(&a, "gamma"), None, "trust {trust}");
        assert!(chain_trust_is_empty(&a, "gamma"), "trust {trust}");
        let body = reload_tenants_on(&a).await.expect("the tenants reload");
        assert_eq!(body["held"], json!([]), "{body}");
        serves_gamma(&a, "the next tenants reload");
    }
}

/// A retire whose record the tenant's own chain does not take writes nothing for the digests
/// in force: none changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_its_tenants_chain_refuses_records_no_digests() {
    use attenuo_audit::postgres::CommitFault::{LostBeforeCommit, ServerRefused};
    let test = "a_retire_its_tenants_chain_refuses_records_no_digests";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "enabled = false\n");
    db.write_key("acme", &new_key());
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    let before = newest_in_force(&db).await;
    for fault in [ServerRefused, LostBeforeCommit] {
        unit_log(&a).fail_next_tenant_commit(fault);
        let e = retire_unsigned_on(&a, "acme")
            .await
            .expect_err("not written");
        assert_eq!(e.stable_code(), "admin_action_not_audited", "{fault:?}");
        let after = newest_in_force(&db).await;
        assert_eq!(
            (after.epoch, after.seq),
            (before.epoch, before.seq),
            "{fault:?}"
        );
        assert!(a.state().tenants().others().entries["acme"].spec.is_some());
    }
    retire_unsigned_on(&a, "acme")
        .await
        .expect("the next one is made");
}

/// On Postgres the leader writes the names (a node that does not lead only reads them), a
/// retire commits the platform chain's record, the row, the export cursors and the withdrawal
/// of the delegated token keys in one unit
/// (the tenant's own chain has its record first, with the same id), a retired name is
/// refused at the next start and at the takeover's reload, and a current confirmation is
/// refused with a message that names the schema owner's step: the runtime role never moves a
/// row from `retired`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_on_postgres_commits_its_record_and_its_row_together() {
    let Some(db) = Db::new("a_retire_on_postgres_commits_its_record_and_its_row_together").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "enabled = false\n");
    db.write_tenant("beta", "display_name = \"Beta\"\n");
    db.write_key("acme", &new_key());
    db.write_key("beta", &new_key());
    let a = db.start_with("a", &url, false).await.expect("a starts");
    // A node that does not lead yet writes no name.
    assert_eq!(db.count("SELECT count(*) FROM tenant_names"), 0);
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    assert_eq!(
        db.count("SELECT count(*) FROM tenant_names WHERE state = 'served'"),
        2,
        "the takeover's reload writes them"
    );
    db.admin
        .execute_batch(
            "INSERT INTO tenant_export_cursors (tenant, name, delivered_seq, created_at, \
             blind_key) VALUES ('acme', 'siem', 0, 'now', decode(repeat('ab', 32), 'hex')), \
             ('beta', 'siem', 0, 'now', decode(repeat('ab', 32), 'hex'))",
        )
        .unwrap();

    // A delegated token key of each: the retire withdraws those of its tenant only.
    db.admin
        .execute_batch(
            "INSERT INTO delegated_keys (tenant, kid, node, certified_by, not_before, \
             not_after, verify_until, certificate, created_at) \
             SELECT t, 'k1', 'n', 'a', 1, 2, 253402300799, '{}', \
             '2026-01-01T00:00:00.000000Z' FROM unnest(array['acme', 'beta']) t",
        )
        .unwrap();

    let err = retire_unsigned_on(&a, "beta").await.unwrap_err();
    assert_eq!(err.stable_code(), "tenant_not_disabled");
    let body = retire_unsigned_on(&a, "acme").await.unwrap();
    let id = body["audit_id"].as_str().unwrap().to_owned();
    assert_eq!(
        db.count(&format!(
            "SELECT count(*) FROM tenant_names WHERE tenant = 'acme' AND state = 'retired' \
             AND record_id = '{id}'"
        )),
        1
    );
    for chain in ["acme", "platform"] {
        assert_eq!(
            db.count(&format!(
                "SELECT count(*) FROM tenant_audit WHERE tenant = '{chain}' AND tool = '{}' \
                 AND record_id = '{id}'",
                attenuo_audit::TOOL_TENANT_RETIRED
            )),
            1,
            "{chain}"
        );
    }
    assert_eq!(
        db.count("SELECT count(*) FROM tenant_export_cursors WHERE tenant = 'acme' AND active"),
        0
    );
    assert_eq!(
        db.count("SELECT count(*) FROM tenant_export_cursors WHERE tenant = 'beta' AND active"),
        1
    );
    for (tenant, in_force) in [("acme", 0), ("beta", 1)] {
        assert_eq!(
            db.count(&format!(
                "SELECT count(*) FROM delegated_keys WHERE tenant = '{tenant}' \
                 AND withdrawn_at IS NULL"
            )),
            in_force,
            "{tenant}"
        );
    }
    let err = retire_unsigned_on(&a, "acme").await.unwrap_err();
    assert_eq!(err.stable_code(), "tenant_name_retired");

    // A new party's directory under the name: the leader's reload refuses it, and so does
    // the next node at its start, before it leads, and at its takeover's reload.
    db.write_tenant("acme", "display_name = \"Other\"\n");
    let body = reload_tenants_on(&a).await.unwrap();
    let why = body["changes"]["refused"][0]["reason"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(why.contains("tenant_name_retired"), "{why}");
    assert_eq!(chain_signer(&a, "acme"), None);
    a.state().leadership.pause_ticks(true);
    drop(a);
    db.run_out();
    let b = db.start_with("b", &url, false).await.expect("b starts");
    let why = last_error_on(&b, "acme").expect("refused at start");
    assert!(why.contains("tenant_name_retired"), "{why}");
    assert_eq!(chain_signer(&b, "acme"), None);
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert!(b.eventually_serving().await.is_some());
    let why = last_error_on(&b, "acme").expect("refused at the takeover");
    assert!(why.contains("tenant_name_retired"), "{why}");
    assert!(b
        .state()
        .tenants()
        .routable(&attenuo_core::TenantId::parse("beta").unwrap())
        .is_some());

    // A current confirmation: refused, naming the owner's step; the row stays retired.
    let confirm = {
        let at = why.find("confirm = \"").unwrap() + "confirm = \"".len();
        why[at..at + 64].to_owned()
    };
    *db.reuse.lock().unwrap() = vec![crate::config::ReuseName {
        name: "acme".into(),
        confirm,
    }];
    b.state().leadership.pause_ticks(true);
    drop(b);
    db.run_out();
    let c = db.start_with("c", &url, false).await.expect("c starts");
    assert_eq!(c.tick().await, Role::Leader { epoch: 3 });
    assert!(c.eventually_serving().await.is_some());
    let body = reload_tenants_on(&c).await.unwrap();
    let why = body["changes"]["refused"][0]["reason"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(why.contains("schema owner's step"), "{why}");
    assert_eq!(
        db.count("SELECT count(*) FROM tenant_names WHERE tenant = 'acme' AND state = 'retired'"),
        1
    );
}

/// `POST /admin/platform/keys/reload` on the leader `node`, as a request of the term it
/// serves, by the operator of the tests.
async fn reload_platform_keys_on(node: &Node) -> Result<Value, crate::error::ApiError> {
    let state = Arc::clone(node.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move {
            super::platform_keys::reload_platform_keys(
                axum::extract::State(state),
                axum::Extension(crate::operators::AdminIdentity::legacy()),
                crate::routes::extract::Body(axum::body::Bytes::new()),
            )
            .await
            .map(|j| j.0)
        },
    )
    .await
}

/// After a rotation of the platform key on the leader, a standby
/// (which does not reload, so it holds the key it started with) checks the digests in force
/// with the platform key its files hold now: its report has them verified and no drift, not
/// every set drifting until it restarts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_checks_the_digests_in_force_with_the_platform_key_of_its_files() {
    let Some(db) =
        Db::new("a_standby_checks_the_digests_in_force_with_the_platform_key_of_its_files").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start("a", &url).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let b = db.start("b", &url).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    let report = db.report_of(&b).await;
    assert_eq!(report["in_force_verified"], true, "{report}");
    assert_eq!(report["drift"], json!([]), "{report}");
    let first = b
        .state()
        .platform_chain()
        .signer()
        .expect("the platform key")
        .kid();
    // The rotation, on the files both nodes read, then the leader's reload.
    let signing = db.platform_key();
    let previous = signing.parent().unwrap().join(super::keys::PREVIOUS_DIR);
    std::fs::create_dir_all(&previous).unwrap();
    std::fs::rename(&signing, previous.join("1.pem")).unwrap();
    let key = attenuo_token::Issuer::generate(
        crate::state::issuer_config(a.state().tenancy().unwrap().platform()).unwrap(),
    );
    std::fs::write(&signing, key.private_key_pem()).unwrap();
    let body = reload_platform_keys_on(&a).await.expect("reloaded");
    assert_eq!(body["changed"], true, "{body}");
    // The reload's own record is signed with the key in force before it; the leader's next
    // one with the new key.
    assert_eq!(newest_in_force(&db).await.kid, first);
    reload_tenants_on(&a).await.expect("reloaded");
    assert_eq!(newest_in_force(&db).await.kid, key.key_id());
    // The standby still holds the first key in memory.
    assert_eq!(
        b.state().platform_chain().signer().map(|s| s.kid()),
        Some(first)
    );
    let report = db.report_of(&b).await;
    assert_eq!(report["in_force_verified"], true, "{report}");
    assert_eq!(report["drift"], json!([]), "{report}");

    // The platform key's files do not answer: whether the record verifies is not known.
    // Once they answer, the route verifies the record as the report does, and the `[issuer]`
    // key files do not matter for it.
    late_platform_key_files(&db, &b).await;
    let _held = hold(b.state(), "cluster report: keys");
    let reads = &b.state().reload_reads;
    reads.set_limit("cluster report: keys", Duration::from_millis(100));
    let body = ends(route_of(&b)).await;
    assert_eq!(body["in_force"]["verified"], true, "{body}");
    assert_eq!(body["drift"], json!([]), "{body}");
    let report = ends(db.report_of(&b)).await;
    assert_eq!(report["in_force_verified"], true, "{report}");
}

/// While the platform key's files of the standby `node` do not answer, its report and its
/// route do not know whether the record of the digests in force verifies, and name no drift.
/// Then they answer again.
async fn late_platform_key_files(db: &Db, node: &Node) {
    let tenancy = Arc::clone(node.state().tenancy().unwrap());
    *tenancy.report_key_reads_deadline.lock().unwrap() = Some(Duration::from_millis(200));
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
        if name == attenuo_core::tenant::PLATFORM {
            let _ = released.lock().unwrap().recv();
        }
    });
    *tenancy.before_report_key_read.lock().unwrap() = Some(hook);
    let report = ends(db.report_of(node)).await;
    assert_eq!(report["in_force_verified"], Value::Null, "{report}");
    assert_eq!(report["drift"], json!([]), "{report}");
    let unread = &report["files"]["unread"];
    assert!(unread["platform-keys"].is_object(), "{report}");
    let body = ends(route_of(node)).await;
    assert_eq!(body["in_force"]["verified"], Value::Null, "{body}");
    assert_eq!(body["drift"], json!([]), "{body}");
    drop(release);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !tenancy.report_key_reads.lock().unwrap().is_empty() {
        assert!(Instant::now() < deadline, "the late read did not end");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    *tenancy.report_key_reads_deadline.lock().unwrap() = None;
}

/// The platform key's files with a rotation made on `node`'s shared keys directory: the
/// signing key moved to `previous/<n>.pem`, a new one written. The new key's `kid`.
fn rotate_platform_key(db: &Db, node: &Node, n: u32) -> String {
    let signing = db.platform_key();
    let previous = signing.parent().unwrap().join(super::keys::PREVIOUS_DIR);
    std::fs::create_dir_all(&previous).unwrap();
    std::fs::rename(&signing, previous.join(format!("{n}.pem"))).unwrap();
    let key = attenuo_token::Issuer::generate(
        crate::state::issuer_config(node.state().tenancy().unwrap().platform()).unwrap(),
    );
    std::fs::write(&signing, key.private_key_pem()).unwrap();
    key.key_id()
}

/// Every `kid` the platform chain signs with or trusts on `node`.
fn platform_trust(node: &Node) -> std::collections::BTreeSet<String> {
    crate::tenancy::key_reload::platform_chain_kids(node.state())
}

/// A store fault inside the platform chain's trust step at a platform key rotation leaves
/// the Postgres store trusting the chain's signing key alone, and while the fault lasts the
/// store's own put-back cannot undo that. The reload puts back the verifying keys in force
/// before as well as the signer, and its answer says what it put back: both when it could,
/// and that the verifying keys were not when the fault outlasted that too. The next reload
/// puts the rotation in force with every retired key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_fault_in_the_platform_trust_step_puts_the_verifying_keys_back() {
    let Some(db) =
        Db::new("a_store_fault_in_the_platform_trust_step_puts_the_verifying_keys_back").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start("a", &url).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let platform = attenuo_core::TenantId::platform();
    let first = a.state().platform_chain().signer().expect("a key").kid();
    // A first rotation, applied: the first key is a retired key from now on.
    let second = rotate_platform_key(&db, &a, 1);
    let body = reload_platform_keys_on(&a).await.expect("reloaded");
    assert_eq!(body["changed"], true, "{body}");
    let before = platform_trust(&a);
    assert!(
        before.contains(&first) && before.contains(&second),
        "{before:?}"
    );

    // A second rotation, with the store failing in the trust step of the swap and of the
    // store's own put-back.
    let third = rotate_platform_key(&db, &a, 2);
    a.state().unscoped_audit().fail_next_chain_trusts(2);
    let e = reload_platform_keys_on(&a).await.unwrap_err();
    assert_eq!(e.code, "platform_keys_swap_failed", "{}", e.detail);
    assert!(
        e.detail
            .contains("the signer and the verifying keys in force before were put back"),
        "{}",
        e.detail
    );
    assert_eq!(platform_trust(&a), before);
    assert_eq!(
        a.state().unscoped_audit().chain_signer_kid(&platform),
        Some(second.clone())
    );

    // A fault that outlasts the put-back too: the answer says the verifying keys were not
    // put back, not that they were.
    a.state().unscoped_audit().fail_next_chain_trusts(3);
    let e = reload_platform_keys_on(&a).await.unwrap_err();
    assert_eq!(e.code, "platform_keys_swap_failed", "{}", e.detail);
    assert!(
        e.detail.contains("but its verifying keys were not"),
        "{}",
        e.detail
    );
    assert!(!e.detail.contains("were put back"), "{}", e.detail);
    assert!(!platform_trust(&a).contains(&first));

    // The store is back: the reload puts the rotation in force, every retired key with it.
    let body = reload_platform_keys_on(&a).await.expect("reloaded");
    assert_eq!(body["signing_kid"], third.as_str(), "{body}");
    let now = platform_trust(&a);
    for kid in [&first, &second, &third] {
        assert!(now.contains(kid), "{kid} not in {now:?}");
    }
}

/// How many `tenant.import` records gamma's own section and the platform chain hold.
fn import_records_on(db: &Db) -> (i64, i64) {
    let of = |chain: &str| {
        db.count(&format!(
            "SELECT count(*) FROM tenant_audit WHERE {chain} AND tool = '{}'",
            attenuo_audit::tenant_import::IMPORT_TOOL
        ))
    };
    (
        of("tenant = 'gamma' AND seq > 4"),
        of("tenant = 'platform'"),
    )
}

impl Db {
    /// `attenuo tenant import` of a new single-tenant store as `gamma`, with no node running.
    async fn import_gamma(&self) -> attenuo_audit::tenant_import::TenantImportMarker {
        self.import_gamma_from(new_key()).await
    }

    /// [`import_gamma`](Self::import_gamma) of a store that `source` signed.
    async fn import_gamma_from(
        &self,
        source: attenuo_token::Issuer,
    ) -> attenuo_audit::tenant_import::TenantImportMarker {
        self.import_from("gamma", source).await
    }

    /// `attenuo tenant import` of a new store that `source` signed, as the tenant `name`.
    async fn import_from(
        &self,
        name: &'static str,
        source: attenuo_token::Issuer,
    ) -> attenuo_audit::tenant_import::TenantImportMarker {
        self.run_out();
        let (config, dir) = (self.config.clone(), self.dir.path().to_owned());
        tokio::task::spawn_blocking(move || {
            crate::tenancy::platform::platform_tests::import_as(
                name,
                attenuo_audit::tenant_import::TenantImportTarget::Postgres(&config),
                &dir,
                &source,
            )
        })
        .await
        .unwrap()
    }

    /// The import marker of gamma names another head than its chain's, as a writer of the
    /// store with its triggers off leaves it.
    fn spoil_import_marker(&self, marker: &attenuo_audit::tenant_import::TenantImportMarker) {
        let mut other = marker.clone();
        other.source_head_seq += 1;
        self.admin
            .execute_batch(&format!(
                "BEGIN; SET LOCAL session_replication_role = replica; \
                 UPDATE audit_meta SET value = '{}' WHERE key = 'tenant_import:gamma'; COMMIT",
                other.to_text()
            ))
            .unwrap();
    }

    /// A store enabled for tenancy whose platform records a first node wrote, that node gone.
    async fn finished(&self, url: &str) {
        let first = self
            .start_with("first", url, false)
            .await
            .expect("a first node");
        assert!(matches!(first.tick().await, Role::Leader { .. }));
        assert!(first.eventually_serving().await.is_some());
        drop(first);
        self.run_out();
    }
}

/// `gamma` is served on the leader `node` with its import's two records, read in its term.
async fn served_on(node: &Node, marker: &attenuo_audit::tenant_import::TenantImportMarker) {
    let (state, marker) = (Arc::clone(node.state()), marker.clone());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    let check = async move {
        state
            .blocking(move |s| {
                crate::tenancy::platform::platform_tests::served_with_its_records(s, &marker);
            })
            .await;
    };
    crate::cluster::scoped(Some(crate::cluster::Scope::Term { term, epoch }), check).await;
}

/// The takeover of `node`, whose files are not those the last leader enforced, is refused for
/// its digests; the operator accepts exactly these files, and it serves.
async fn accept_the_new_files(node: &Node) {
    assert_eq!(node.ready().await, None, "another set of files served");
    let leadership = &node.state().leadership;
    let refused = leadership.refused_override().expect("a digest refusal");
    leadership.accept_cluster_digests(&refused.value()).unwrap();
    assert!(
        node.eventually_serving().await.is_some(),
        "{:?}",
        leadership.takeover_failures()
    );
}

fn held_on(node: &Node) -> Option<(&'static str, String)> {
    crate::tenancy::platform::platform_tests::held(node.state())
}

/// The operator's flow on Postgres: import with no node running, start one, and only then add
/// the tenant's directory and key and reload the tenants on the leader. The tenant is served
/// with its two records; a second node with the same files starts with the tenant in force,
/// and takes over with nothing written again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_import_then_a_tenants_reload_on_the_leader_serves_the_tenant() {
    let Some(db) = Db::new("an_import_then_a_tenants_reload_on_the_leader_serves_the_tenant").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.finished(&url).await;
    let marker = db.import_gamma().await;
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert!(matches!(a.tick().await, Role::Leader { .. }));
    assert!(a.eventually_serving().await.is_some());
    assert_eq!(import_records_on(&db), (0, 0));
    db.write_tenant("gamma", "display_name = \"Gamma\"\n");
    db.write_key("gamma", &new_key());
    reload_tenants_on(&a).await.expect("the tenants reload");
    served_on(&a, &marker).await;
    // A keys reload writes nothing again.
    reload_in_term(&a, "gamma", Default::default())
        .await
        .expect("the keys reload");
    served_on(&a, &marker).await;

    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(held_on(&b), None, "its records are written");
    assert_eq!(b.tick().await, Role::Standby);
    drop(a);
    db.run_out();
    assert!(matches!(b.tick().await, Role::Leader { .. }));
    assert!(b.eventually_serving().await.is_some());
    served_on(&b, &marker).await;
}

/// The records of an import are written by the node that leads only. A node that starts on
/// Postgres does not lead: it holds the tenant and writes nothing, and the store refuses it
/// the records. Its takeover writes both before it serves, and serves the tenant. A node that
/// held the tenant since before that takeover reports the keys digest the leader has in force
/// (it read the same key files), with no drift, and takes over from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_writes_an_imports_records_and_a_start_does_not() {
    let Some(db) = Db::new("a_takeover_writes_an_imports_records_and_a_start_does_not").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.finished(&url).await;
    let marker = db.import_gamma().await;
    db.write_tenant("gamma", "display_name = \"Gamma\"\n");
    let key = new_key();
    db.write_key("gamma", &key);
    let a = db.start_with("a", &url, false).await.expect("a starts");
    let b = db.start_with("b", &url, false).await.expect("b starts");
    for node in [&a, &b] {
        let (code, why) = held_on(node).expect("held at a start");
        assert_eq!(code, "tenant_import_pending");
        assert!(why.contains("the node that leads writes them"), "{why}");
        assert_eq!(chain_signer(node, "gamma"), None);
    }
    let state = Arc::clone(b.state());
    let refused = tokio::task::spawn_blocking(move || {
        attenuo_audit::tenant_import::complete_import(
            &**state.unscoped_audit(),
            crate::state::import_pins_of(&state),
            &attenuo_core::TenantId::parse("gamma").unwrap(),
            None,
            time::OffsetDateTime::now_utc(),
            &mut |_| Ok(()),
        )
    })
    .await
    .unwrap();
    assert!(refused.is_err(), "a node that does not lead wrote records");
    assert_eq!(import_records_on(&db), (0, 0));

    assert!(matches!(a.tick().await, Role::Leader { .. }));
    assert_eq!(b.tick().await, Role::Standby);
    // A refused takeover gives the lease up: b must not take it meanwhile.
    b.state().leadership.pause_ticks(true);
    accept_the_new_files(&a).await;
    served_on(&a, &marker).await;
    let in_force = in_force_on(&db).await;
    assert_eq!(
        in_force["tenant-keys:gamma"],
        json!(keys_digest_on(&a, "gamma"))
    );

    assert!(held_on(&b).is_some(), "b holds it still");
    let report = db.report_of(&b).await;
    for set in ["files", "in_memory"] {
        assert_eq!(
            digest_on(&b, set, "tenant-keys:gamma").await,
            in_force["tenant-keys:gamma"],
            "{set}"
        );
    }
    assert_eq!(report["drift"], json!([]), "{report}");
    drop(a);
    db.run_out();
    assert!(matches!(b.tick().await, Role::Leader { .. }));
    assert!(b.eventually_serving().await.is_some(), "no digest differs");
    assert_eq!(counter(&b, "mismatches", "tenant_keys"), 0);
    served_on(&b, &marker).await;
}

/// A takeover refused because a file set differs from the digests in force writes no record of
/// an import: its last step runs only once the digests passed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_refused_for_its_digests_writes_no_import_record() {
    let Some(db) = Db::new("a_takeover_refused_for_its_digests_writes_no_import_record").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "");
    db.write_key("acme", &new_key());
    db.finished(&url).await;
    let marker = db.import_gamma().await;
    db.write_tenant("gamma", "display_name = \"Gamma\"\n");
    db.write_key("gamma", &new_key());
    db.write_key("acme", &new_key());
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert!(matches!(a.tick().await, Role::Leader { .. }));
    assert_eq!(a.ready().await, None, "another set of files served");
    assert_eq!(import_records_on(&db), (0, 0));
    accept_the_new_files(&a).await;
    served_on(&a, &marker).await;
}

/// An import that does not agree with its marker is never served on Postgres: not after a
/// takeover, a tenants reload or a keys reload (refused with the hold's code), and nothing is
/// written in its chain. The other tenants are served. The digest of its keys is still that
/// of its key files, on the leader and on a standby, so the standby takes over. A takeover
/// also checks the import of a tenant with no keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_import_that_does_not_agree_is_held_across_takeovers_and_reloads() {
    let Some(db) =
        Db::new("an_import_that_does_not_agree_is_held_across_takeovers_and_reloads").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.finished(&url).await;
    let marker = db.import_gamma().await;
    db.spoil_import_marker(&marker);
    db.write_tenant("acme", "");
    db.write_key("acme", &new_key());
    db.write_tenant("gamma", "display_name = \"Gamma\"\n");
    let key = new_key();
    db.write_key("gamma", &key);
    let digest =
        crate::cluster_status::keys_digest(&crate::issuer_keys::IssuerKeys::new(key).unwrap());
    let a = db.start_with("a", &url, false).await.expect("a starts");
    let b = db.start_with("b", &url, false).await.expect("b starts");
    let still_held = |node: &Node, after: &str| {
        let code = held_on(node).map(|h| h.0);
        assert_eq!(code, Some("tenant_import_mismatch"), "{after}");
        assert_eq!(chain_signer(node, "gamma"), None, "{after}");
        assert_eq!(import_records_on(&db), (0, 0), "{after}");
        let own = db.count("SELECT count(*) FROM tenant_audit WHERE tenant = 'gamma' AND seq > 4");
        assert_eq!(own, 0, "{after}");
    };
    still_held(&a, "a start");
    assert!(matches!(a.tick().await, Role::Leader { .. }));
    assert_eq!(b.tick().await, Role::Standby);
    // A refused takeover gives the lease up: b must not take it meanwhile.
    b.state().leadership.pause_ticks(true);
    accept_the_new_files(&a).await;
    still_held(&a, "a takeover");
    assert!(chain_signer(&a, "acme").is_some(), "acme is served");
    reload_tenants_on(&a).await.expect("the tenants reload");
    still_held(&a, "a tenants reload");
    let refused = reload_in_term(&a, "gamma", Default::default())
        .await
        .expect_err("held");
    assert_eq!(refused.code, "tenant_import_mismatch", "{refused:?}");
    still_held(&a, "a keys reload");
    assert_eq!(in_force_on(&db).await["tenant-keys:gamma"], json!(digest));
    let report = db.report_of(&b).await;
    assert_eq!(report["drift"], json!([]), "{report}");
    drop(a);
    // The next takeover finds gamma disabled: its import is checked all the same.
    db.run_out();
    assert!(matches!(b.tick().await, Role::Leader { .. }));
    assert!(b.eventually_serving().await.is_some());
    still_held(&b, "another node's takeover");
    db.write_tenant("gamma", "enabled = false\n");
    reload_tenants_on(&b).await.expect("the tenants reload");
    let faults = |node: &Node| {
        let tenancy = Arc::clone(node.state().tenancy().unwrap());
        let mut kept = tenancy.import_faults.lock().unwrap();
        std::mem::take(&mut *kept)
    };
    assert!(faults(&b)["gamma"].why.contains("tenant_import_mismatch"));
    let c = db.start_with("c", &url, false).await.expect("c starts");
    assert!(faults(&c)["gamma"].why.contains("tenant_import_mismatch"));
    drop(b);
    db.run_out();
    assert!(matches!(c.tick().await, Role::Leader { .. }));
    assert!(c.eventually_serving().await.is_some());
    assert!(
        faults(&c)["gamma"].why.contains("tenant_import_mismatch"),
        "the takeover checks it again"
    );
}

/// One rule for both stores: on Postgres too an imported tenant is served only under its pin. A
/// node whose config has none holds it (`tenant_import_unpinned`) at its start, as it leads
/// and at a reload, writes nothing for it, and serves the others; the digest of its keys is
/// still that of its key files, so a node with the pin takes over from it and serves the
/// tenant. A pin is not in the digests nodes compare.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_with_no_pin_holds_an_import_and_one_with_it_serves_it() {
    use std::sync::atomic::Ordering;
    let Some(db) = Db::new("a_node_with_no_pin_holds_an_import_and_one_with_it_serves_it").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.finished(&url).await;
    let marker = db.import_gamma().await;
    for t in ["acme", "gamma"] {
        db.write_tenant(t, "");
        db.write_key(t, &new_key());
    }
    db.pins_as_stored.store(false, Ordering::SeqCst);
    let a = db.start_with("a", &url, false).await.expect("a starts");
    let b = db.start_with("b", &url, false).await.expect("b starts");
    let held_unpinned = |node: &Node, after: &str| {
        let code = held_on(node).map(|h| h.0);
        assert_eq!(code, Some("tenant_import_unpinned"), "{after}");
        assert_eq!(chain_signer(node, "gamma"), None, "{after}");
        assert_eq!(import_records_on(&db), (0, 0), "{after}");
    };
    held_unpinned(&a, "a start");
    held_unpinned(&b, "a start");
    assert!(matches!(a.tick().await, Role::Leader { .. }));
    // A refused takeover gives the lease up: b must not take it meanwhile.
    b.state().leadership.pause_ticks(true);
    accept_the_new_files(&a).await;
    held_unpinned(&a, "a takeover");
    assert!(chain_signer(&a, "acme").is_some(), "acme is served");
    reload_tenants_on(&a).await.expect("the tenants reload");
    held_unpinned(&a, "a tenants reload");
    let in_force = in_force_on(&db).await;
    assert_eq!(in_force["tenant-keys:gamma"], json!(files_digest_on(&a)));
    assert!(!in_force.to_string().contains(&marker.digest()));
    drop((a, b));
    db.run_out();
    db.pins_as_stored.store(true, Ordering::SeqCst);
    let c = db.start_with("c", &url, false).await.expect("c starts");
    assert!(matches!(c.tick().await, Role::Leader { .. }));
    assert!(c.eventually_serving().await.is_some(), "no digest differs");
    served_on(&c, &marker).await;
}

/// Each node's report and `GET /admin/cluster` show the import markers its config pins and the
/// tenants whose pin is not the leader's: a pin on one side only and another marker count, the
/// same pins do not. It is not known on the leader, nor while the leader's row shows no pins,
/// as one of an older release; then the gauge is not written. A report that cannot read the
/// leader's row leaves the gauge as it was. It is no drift, and it refuses no takeover: the
/// node without the pin leads next, and holds the tenant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_shows_the_import_pins_that_are_not_the_leaders() {
    use std::sync::atomic::Ordering;
    let Some(db) = Db::new("a_node_shows_the_import_pins_that_are_not_the_leaders").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, marker, _) = leader_with_gamma(&db, &url, &["acme"]).await;
    let pinned = format!("sha256:{}", marker.digest());
    let gauge = |node: &Node| {
        let metrics = node.state().metrics.render();
        let line = metrics
            .lines()
            .find_map(|l| l.strip_prefix("attenuo_cluster_import_pins_differing "));
        line.map(|n| n.parse::<u64>().unwrap())
    };
    // What the node's row says, and that the route says the same, for it and of its row.
    let shows = async |node: &Node, pins: Value, differing: Value| {
        let report = db.report_of(node).await;
        assert_eq!(report["import_pins"], pins, "{report}");
        assert_eq!(report["import_pins_differing"], differing, "{report}");
        let body = route_of(node).await;
        let id = node.state().leadership.node_id().unwrap();
        let rows = body["nodes"].as_array().unwrap();
        let row = rows.iter().find(|n| n["node_id"] == json!(id)).unwrap();
        for shown in [&body, row] {
            assert_eq!(shown["import_pins"], pins, "{body}");
            assert_eq!(shown["import_pins_differing"], differing, "{body}");
        }
        assert_eq!(gauge(node), differing.as_array().map(|d| d.len() as u64));
        assert_eq!(report["drift"], json!([]), "no drift: {report}");
    };
    let same = json!({ "gamma": pinned });
    let b = db.start_with("b", &url, false).await.expect("b starts");
    // The leader has not reported yet.
    shows(&b, same.clone(), Value::Null).await;
    shows(&a, same.clone(), Value::Null).await;
    shows(&b, same.clone(), json!([])).await;

    db.pins_as_stored.store(false, Ordering::SeqCst);
    let c = db.start_with("c", &url, false).await.expect("c starts");
    shows(&c, json!({}), json!(["gamma"])).await;
    let other = format!("sha256:{}", "0".repeat(64));
    let pin = crate::config::PinnedImport {
        marker: other.clone(),
    };
    db.imports.lock().unwrap().insert("gamma".into(), pin);
    let d = db.start_with("d", &url, false).await.expect("d starts");
    shows(&d, json!({ "gamma": other }), json!(["gamma"])).await;

    // The leader's row cannot be read: not known, and the gauge stays.
    let rights = |sql: &str| db.admin.execute_batch(sql).unwrap();
    rights("REVOKE SELECT ON cluster_nodes FROM attenuo_runtime");
    crate::cluster_status::report_now(c.state()).await.unwrap();
    assert_eq!(gauge(&c), Some(1));
    rights("GRANT SELECT ON cluster_nodes TO attenuo_runtime");
    let row = route_of(&a).await["nodes"][0].clone();
    assert_eq!(row["import_pins"], json!({}), "{row}");
    assert_eq!(row["import_pins_differing"], Value::Null, "{row}");

    // The leader's row as an older release writes it.
    let id = a.state().leadership.node_id().unwrap();
    rights(&format!(
        "BEGIN; SET LOCAL session_replication_role = replica; \
         UPDATE cluster_nodes SET report = (report::jsonb - 'import_pins')::text \
         WHERE node_id = '{id}'; COMMIT"
    ));
    shows(&c, json!({}), Value::Null).await;

    // c takes over while its pins are known to differ from the last leader's.
    db.report_of(&a).await;
    shows(&c, json!({}), json!(["gamma"])).await;
    let in_force = in_force_on(&db).await;
    assert!(!in_force.to_string().contains(&marker.digest()));
    drop((a, b, d));
    db.run_out();
    assert!(matches!(c.tick().await, Role::Leader { .. }));
    assert!(
        c.eventually_serving().await.is_some(),
        "pins refuse nothing"
    );
    assert_eq!(
        held_on(&c).map(|h| h.0),
        Some("tenant_import_unpinned"),
        "the tenant the report named"
    );
    shows(&c, json!({}), Value::Null).await;
}

/// A node whose pins do not fit in its report leaves them out of every report, and its log says
/// so once, not at each of them.
#[tokio::test]
async fn pins_that_never_fit_in_a_nodes_reports_are_logged_once() {
    use std::sync::atomic::Ordering;
    let Some(db) = Db::new("pins_that_never_fit_in_a_nodes_reports_are_logged_once").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, marker, _) = leader_with_gamma(&db, &url, &["acme"]).await;
    // A start asks for a marker of each name it pins.
    db.admin
        .execute_batch(&format!(
            "BEGIN; SET LOCAL session_replication_role = replica; \
             INSERT INTO audit_meta (key, value) SELECT 'tenant_import:t' || n, '{}' \
             FROM generate_series(1, 250) n; COMMIT",
            marker.to_text()
        ))
        .unwrap();
    db.pins_as_stored.store(false, Ordering::SeqCst);
    for (name, digest) in (1..=250)
        .map(|n| (format!("t{n}"), "0".repeat(64)))
        .chain([("gamma".to_owned(), marker.digest())])
    {
        let marker = format!("sha256:{digest}");
        let pin = crate::config::PinnedImport { marker };
        db.imports.lock().unwrap().insert(name, pin);
    }
    let b = db.start_with("b", &url, false).await.expect("b starts");
    let logged = super::routes::routes_tests::proxy_tests::Logged::default();
    let _log = tracing::subscriber::set_default(logged.subscriber());
    // Until the node wrote its second report.
    let id = b.state().leadership.node_id().unwrap().to_owned();
    let twice = async {
        let mut seen = std::collections::BTreeSet::new();
        while seen.len() < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            let store = Arc::clone(&db.reader);
            let nodes = tokio::task::spawn_blocking(move || store.nodes().unwrap());
            let mut nodes = nodes.await.unwrap().into_iter();
            let Some(row) = nodes.find(|n| n.node_id == id) else {
                continue;
            };
            assert_eq!(row.report.get("import_pins"), None, "{}", row.report);
            assert_eq!(row.report["drift"], json!([]), "{}", row.report);
            seen.insert(row.last_seen);
        }
    };
    crate::cluster_status::report_ticks(Arc::clone(b.state()), twice).await;
    let lines = logged.lines("too long with this member");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("member=\"import_pins\""), "{lines:?}");
    drop((a, b));
}

/// On Postgres the marker is the schema owner's to write, and it is judged under its pin all
/// the same: one put in its place that agrees with the chain and with both records holds the
/// tenant at a start, and one changed after a standby started holds it as that node leads,
/// at its tenants reload and at its keys reload. One that is gone does too, and refuses the
/// next start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_marker_changed_on_the_cluster_holds_its_tenant() {
    let Some(db) = Db::new("a_marker_changed_on_the_cluster_holds_its_tenant").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, marker, _) = leader_with_gamma(&db, &url, &["acme"]).await;
    let pin = crate::config::PinnedImport {
        marker: format!("sha256:{}", marker.digest()),
    };
    db.imports.lock().unwrap().insert("gamma".into(), pin);
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(held_on(&b), None);
    assert_eq!(b.tick().await, Role::Standby);
    drop(a);
    db.run_out();
    let write = |sql: &str| {
        db.admin
            .execute_batch(&format!(
                "BEGIN; SET LOCAL session_replication_role = replica; {sql}; COMMIT"
            ))
            .unwrap();
    };
    let mut other = marker.clone();
    other.at -= time::Duration::days(1);
    write(&format!(
        "UPDATE audit_meta SET value = '{}' WHERE key = 'tenant_import:gamma'",
        other.to_text()
    ));
    let held = |node: &Node, after: &str| {
        let code = held_on(node).map(|h| h.0);
        assert_eq!(code, Some("tenant_import_mismatch"), "{after}");
        assert_eq!(chain_signer(node, "gamma"), None, "{after}");
        assert_eq!(import_records_on(&db), (1, 1), "{after}");
    };
    let c = db.start_with("c", &url, false).await.expect("c starts");
    held(&c, "a start");
    drop(c);
    assert!(matches!(b.tick().await, Role::Leader { .. }));
    assert!(b.eventually_serving().await.is_some());
    held(&b, "a takeover");
    assert!(chain_signer(&b, "acme").is_some(), "acme is served");
    reload_tenants_on(&b).await.expect("the tenants reload");
    held(&b, "a tenants reload");
    write("DELETE FROM audit_meta WHERE key = 'tenant_import:gamma'");
    reload_tenants_on(&b).await.expect("the tenants reload");
    held(&b, "a reload with no marker");
    let refused = reload_in_term(&b, "gamma", Default::default())
        .await
        .expect_err("held");
    assert_eq!(refused.code, "tenant_import_mismatch", "{refused:?}");
    drop(b);
    let refused = db.start_with("d", &url, false).await.err().expect("a pin");
    let refused = format!("{refused:#}");
    assert!(refused.contains("[tenancy.imports.gamma]"), "{refused}");
}

/// The platform key a node reads for a chain without one is checked and installed under the
/// lock every change of a tenant's keys takes: it waits for a change that runs, and is held
/// against the keys that change put in force. A tenant given that very key meanwhile keeps
/// it, and the platform chain gets none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_platform_key_read_late_waits_for_a_change_of_a_tenants_keys() {
    let Some(db) = Db::new("a_platform_key_read_late_waits_for_a_change_of_a_tenants_keys").await
    else {
        return;
    };
    db.write_tenant("acme", "");
    db.write_key("acme", &new_key());
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start("a", &url).await.expect("a starts");
    let b = db.start("b", &url).await.expect("b starts");
    b.state().leadership.pause_ticks(true);
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let platform = attenuo_core::TenantId::platform();
    let pem = std::fs::read_to_string(db.platform_key()).unwrap();
    let signer = |node: &Node| node.state().unscoped_audit().chain_signer_kid(&platform);
    assert_eq!(signer(&b), None);
    let load = tokio::task::block_in_place(|| {
        let state = b.state();
        let changing = state.tenants().lock_keyring();
        let of = Arc::clone(state);
        let load =
            tokio::task::spawn_blocking(move || crate::tenancy::platform::load_missing_key(&of));
        std::thread::sleep(Duration::from_millis(500));
        assert!(!load.is_finished(), "it did not wait for the change");
        assert_eq!(signer(&b), None);
        let mut next = (*state.tenants().keyring()).clone();
        let config = crate::state::issuer_config(state.tenancy().unwrap().platform()).unwrap();
        let same = attenuo_token::Issuer::from_pem(config, &pem).unwrap();
        let taken = next["acme"].with_keys(crate::issuer_keys::IssuerKeys::new(same).unwrap());
        next.insert("acme".into(), Arc::new(taken));
        state
            .leadership
            .hold_memory(|c| state.tenants().replace_keyring(c, Arc::new(next)));
        drop(changing);
        load
    });
    let e = load.await.unwrap().unwrap_err();
    assert!(e.contains(super::platform::PLATFORM_KEY_SHARED), "{e}");
    assert_eq!(signer(&b), None, "a key a tenant holds was installed");
}

/// A platform key a takeover reads from disk is the platform's before it is installed: a
/// tenant whose key files hold it too is held with no keys (`tenant_key_shared`), and the
/// takeover goes on. The other tenants are served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_holds_a_tenant_whose_key_is_the_platform_key_it_reads() {
    let Some(db) =
        Db::new("a_takeover_holds_a_tenant_whose_key_is_the_platform_key_it_reads").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    for t in ["acme", "beta"] {
        db.write_tenant(t, "");
        db.write_key(t, &new_key());
    }
    db.finished(&url).await;
    let b = db.start_with("b", &url, false).await.expect("b starts");
    // After b's start: the platform key moves on, the old one retired, and acme's files name
    // the same new key.
    let next = new_key();
    let previous = db.platform_key().with_file_name("previous");
    std::fs::create_dir(&previous).unwrap();
    std::fs::rename(db.platform_key(), previous.join("old.pem")).unwrap();
    std::fs::write(db.platform_key(), next.private_key_pem()).unwrap();
    db.write_key("acme", &next);
    assert!(matches!(b.tick().await, Role::Leader { .. }));
    accept_the_new_files(&b).await;
    let platform = attenuo_core::TenantId::platform();
    let audit = b.state().unscoped_audit();
    assert_eq!(audit.chain_signer_kid(&platform), Some(next.key_id()));
    let keyring = b.state().tenants().keyring();
    let code = keyring["acme"].keys().err().map(|e| e.code());
    assert_eq!(code, Some("tenant_key_shared"));
    assert_eq!(chain_signer(&b, "acme"), None);
    assert!(chain_signer(&b, "beta").is_some(), "beta is served");
}

/// A takeover records no keys for a tenant whose key files hold a key of an import, its own or
/// another tenant's: the digests in force say so (`nokey`), as every node with those files
/// finds, and not the digest of keys the takeover's last step takes away again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_puts_no_keys_in_force_for_a_tenant_with_a_key_of_an_import() {
    let Some(db) =
        Db::new("a_takeover_puts_no_keys_in_force_for_a_tenant_with_a_key_of_an_import").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.finished(&url).await;
    let source = new_key();
    let copy = |k: &attenuo_token::Issuer| {
        let pem = zeroize::Zeroizing::new(k.private_key_pem());
        attenuo_token::Issuer::from_pem(k.config().clone(), &pem).unwrap()
    };
    db.import_gamma_from(copy(&source)).await;
    for t in ["acme", "gamma"] {
        db.write_tenant(t, "");
        db.write_key(t, &new_key());
    }
    let a = db.start_with("a", &url, false).await.expect("a starts");
    // After the start: the takeover reads other keys than the start did.
    for t in ["acme", "gamma"] {
        db.write_key(t, &source);
    }
    assert!(matches!(a.tick().await, Role::Leader { .. }));
    accept_the_new_files(&a).await;
    let keyring = a.state().tenants().keyring();
    let in_force = in_force_on(&db).await;
    for (t, code) in [
        ("gamma", "tenant_key_imported"),
        ("acme", "tenant_key_shared"),
    ] {
        assert_eq!(keyring[t].keys().err().map(|e| e.code()), Some(code));
        let digest = &in_force[format!("tenant-keys:{t}")];
        assert_eq!(*digest, json!(crate::cluster_status::NOKEY), "{t}");
    }
}

/// On Postgres too, a tenants reload holds a served tenant whose import stops agreeing, and
/// the keys digest in force stays that of its key files.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_reload_on_the_leader_holds_a_served_tenant_whose_import_stops_agreeing() {
    let Some(db) =
        Db::new("a_tenants_reload_on_the_leader_holds_a_served_tenant_whose_import_stops_agreeing")
            .await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.finished(&url).await;
    let marker = db.import_gamma().await;
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert!(matches!(a.tick().await, Role::Leader { .. }));
    assert!(a.eventually_serving().await.is_some());
    db.write_tenant("gamma", "display_name = \"Gamma\"\n");
    db.write_key("gamma", &new_key());
    reload_tenants_on(&a).await.expect("the tenants reload");
    served_on(&a, &marker).await;
    let digest = in_force_on(&db).await["tenant-keys:gamma"].clone();
    db.spoil_import_marker(&marker);
    reload_tenants_on(&a).await.expect("the tenants reload");
    let code = held_on(&a).map(|h| h.0);
    assert_eq!(code, Some("tenant_import_mismatch"));
    assert_eq!(chain_signer(&a, "gamma"), None);
    let gamma = attenuo_core::TenantId::parse("gamma").unwrap();
    assert!(a.state().tenants().routable(&gamma).is_none());
    assert_eq!(in_force_on(&db).await["tenant-keys:gamma"], digest);
}

/// `gamma` is held on `node` because its chain did not take its keys: no route, no signer and
/// no trust, and the digest is still that of its key files.
#[track_caller]
fn unkeyed_on(node: &Node, digest: &str, after: &str) {
    let gamma = attenuo_core::TenantId::parse("gamma").unwrap();
    let code = held_on(node).map(|h| h.0);
    assert_eq!(code, Some(super::keys::TENANT_CHAIN_UNKEYED), "{after}");
    let state = node.state();
    assert!(state.tenants().routable(&gamma).is_none(), "{after}");
    let audit = state.unscoped_audit();
    assert_eq!(audit.chain_signer_kid(&gamma), None, "{after}");
    assert_eq!(audit.chain_trust(&gamma).kids().count(), 0, "{after}");
    let entry = state.tenants().tenant_keys("gamma").unwrap();
    let source = state.tenancy().unwrap().key_source();
    let held = crate::cluster_status::tenant_keys_digest(source, "gamma", &entry);
    assert_eq!(held, digest, "{after}");
}

/// A node `a` that leads, with the tenants `names` served with keys of their own beside an
/// imported `gamma`; and the digest of gamma's keys.
async fn leader_with_gamma(
    db: &Db,
    url: &str,
    names: &[&str],
) -> (
    Node,
    attenuo_audit::tenant_import::TenantImportMarker,
    String,
) {
    db.finished(url).await;
    let marker = db.import_gamma().await;
    let a = db.start_with("a", url, false).await.expect("a starts");
    assert!(matches!(a.tick().await, Role::Leader { .. }));
    assert!(a.eventually_serving().await.is_some());
    for name in names.iter().copied().chain(["gamma"]) {
        db.write_tenant(name, "");
        db.write_key(name, &new_key());
    }
    let body = reload_tenants_on(&a).await.expect("the tenants reload");
    assert_eq!(
        (&body["held"], &body["complete"]),
        (&json!([]), &json!(true))
    );
    served_on(&a, &marker).await;
    let digest = files_digest_on(&a);
    (a, marker, digest)
}

/// The digest of the keys gamma's entry on `node` has, or holds.
fn files_digest_on(node: &Node) -> String {
    let entry = node.state().tenants().tenant_keys("gamma").unwrap();
    let source = node.state().tenancy().unwrap().key_source();
    crate::cluster_status::tenant_keys_digest(source, "gamma", &entry)
}

/// `gamma` is served on `node`: routed, and its chain has its signer and its trust.
#[track_caller]
fn serves_gamma(node: &Node, after: &str) {
    let gamma = attenuo_core::TenantId::parse("gamma").unwrap();
    assert_eq!(held_on(node), None, "{after}");
    assert!(node.state().tenants().routable(&gamma).is_some(), "{after}");
    assert!(chain_signer(node, "gamma").is_some(), "{after}");
    assert!(!chain_trust_is_empty(node, "gamma"), "{after}");
}

/// The default tenant's calls that hold every connection they can get, on a thread of their
/// own ([`load_as_the_keys_go_in_force`]).
struct Load {
    held: std::sync::mpsc::Receiver<usize>,
    end: std::sync::mpsc::Sender<()>,
}

impl Load {
    /// Give the connections back; there were some.
    #[track_caller]
    fn ended(self) {
        assert!(self.held.try_recv().expect("the load ran") > 0);
        self.end.send(()).unwrap();
    }
}

/// In `node`'s next tenants reload the default tenant's calls take every connection they can
/// get right before the tenants' chains get their keys, and hold them until the load ends.
fn load_as_the_keys_go_in_force(node: &Node) -> Load {
    let (holding, held) = std::sync::mpsc::channel();
    let (end, ended) = std::sync::mpsc::channel::<()>();
    let audit = Arc::clone(node.state().unscoped_audit());
    let parts = std::sync::Mutex::new(Some((holding, ended, audit)));
    let hook: crate::tenancy::TestHook = Arc::new(move |_: &str| {
        let Some((holding, ended, audit)) = parts.lock().unwrap().take() else {
            return;
        };
        super::before_keys_in_force(Box::new(move |_| {
            let (ready, wait) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let connections = audit.postgres().hold_shared_connections();
                holding.send(connections.len()).unwrap();
                ready.send(()).unwrap();
                let _ = ended.recv();
            });
            wait.recv().unwrap();
        }));
    });
    let tenancy = node.state().tenancy().unwrap();
    *tenancy.before_keyring_lock.lock().unwrap() = Some(hook);
    Load { held, end }
}

/// A tenant's own calls that hold every connection the tenant may have do not get it held:
/// a tenants reload that changes another tenant leaves it served. Nor do the default tenant's
/// calls that hold every other connection of the pool: the steps that decide whether a tenant
/// has keys have one of their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_at_its_connection_bound_is_not_held_by_a_reload() {
    let Some(db) = Db::new("a_tenant_at_its_connection_bound_is_not_held_by_a_reload").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, marker, _) = leader_with_gamma(&db, &url, &["acme"]).await;
    let audit = Arc::clone(a.state().unscoped_audit());
    let gamma = attenuo_core::TenantId::parse("gamma").unwrap();
    let places = tokio::task::block_in_place(|| audit.postgres().hold_tenant_connections(&gamma));
    assert!(!places.is_empty());
    db.write_tenant("acme", "display_name = \"Acme\"\n");
    let body = reload_tenants_on(&a).await.expect("the tenants reload");
    assert_eq!(body["changes"]["changed"], json!(["acme"]), "{body}");
    assert_eq!(
        (&body["held"], &body["complete"]),
        (&json!([]), &json!(true))
    );
    serves_gamma(&a, "a tenants reload");

    // The default tenant's calls hold every other connection of the pool as well.
    let rest = tokio::task::block_in_place(|| audit.postgres().hold_shared_connections());
    assert!(!rest.is_empty());
    db.write_tenant("acme", "display_name = \"Acme again\"\n");
    // The reload's own record is the platform's, no step of a tenant's keys: it finds no
    // connection, so the reload is refused after its checks, and that holds no tenant.
    let refused = reload_tenants_on(&a).await.expect_err("no connection");
    assert_eq!(refused.stable_code(), "cluster_in_force_unrecorded");
    serves_gamma(&a, "a tenants reload with no other connection left");
    drop((places, rest));
    // The same load from the moment the chains get their keys on: the reload passes.
    let load = load_as_the_keys_go_in_force(&a);
    let body = reload_tenants_on(&a).await.expect("the tenants reload");
    assert_eq!(body["changes"]["changed"], json!(["acme"]), "{body}");
    assert_eq!(
        (&body["held"], &body["complete"]),
        (&json!([]), &json!(true))
    );
    serves_gamma(&a, "a tenants reload under the default tenant's load");
    load.ended();
    served_on(&a, &marker).await;
}

/// Other tenants' calls that hold every connection the tenants may have together do not get a
/// tenant held: not one whose keys a tenants reload leaves as they are, and not one it gives
/// its first keys, an import's records included. So with the default tenant's calls on every
/// other connection, and when two tenants' keys reloads run at once, which share the one
/// connection kept for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_is_not_held_by_a_reload_while_others_hold_the_connections() {
    let Some(db) =
        Db::new("a_tenant_is_not_held_by_a_reload_while_others_hold_the_connections").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, marker, _) = leader_with_gamma(&db, &url, &["acme", "beta"]).await;
    let audit = Arc::clone(a.state().unscoped_audit());
    let fill = || {
        tokio::task::block_in_place(|| {
            ["acme", "beta"].map(|t| {
                let t = attenuo_core::TenantId::parse(t).unwrap();
                audit.postgres().hold_tenant_connections(&t)
            })
        })
    };
    let places = fill();
    let gamma = attenuo_core::TenantId::parse("gamma").unwrap();
    let left = tokio::task::block_in_place(|| audit.postgres().hold_tenant_connections(&gamma));
    assert!(left.is_empty(), "the two hold every place");
    let body = reload_tenants_on(&a).await.expect("the tenants reload");
    assert_eq!(
        (&body["held"], &body["complete"]),
        (&json!([]), &json!(true))
    );
    serves_gamma(&a, "the keys it had");
    drop(places);

    db.write_tenant("gamma", "enabled = false\n");
    reload_tenants_on(&a).await.expect("the tenants reload");
    let places = fill();
    db.write_tenant("gamma", "");
    let body = reload_tenants_on(&a).await.expect("the tenants reload");
    assert_eq!(body["held"], json!([]), "{body}");
    serves_gamma(&a, "its first keys");
    drop(places);
    served_on(&a, &marker).await;

    // Its first keys while the default tenant holds every other connection.
    db.write_tenant("gamma", "enabled = false\n");
    reload_tenants_on(&a).await.expect("the tenants reload");
    db.write_tenant("gamma", "");
    let load = load_as_the_keys_go_in_force(&a);
    let body = reload_tenants_on(&a).await.expect("the tenants reload");
    assert_eq!(body["held"], json!([]), "{body}");
    serves_gamma(&a, "its first keys under the default tenant's load");
    load.ended();

    // Two tenants' keys reloads at once, first with every other connection taken: neither can
    // write its record, and neither tenant is held for it. Then with none taken.
    let kids = || ["acme", "gamma"].map(|t| chain_signer(&a, t));
    let had = kids();
    let mut now = Vec::new();
    for t in ["acme", "gamma"] {
        let place = db.keys().join(t);
        let old = std::fs::read(place.join(super::keys::SIGNING_FILE)).unwrap();
        let key = new_key();
        now.push(Some(key.key_id()));
        db.write_key(t, &key);
        let retired = place.join(super::keys::PREVIOUS_DIR);
        std::fs::create_dir_all(&retired).unwrap();
        std::fs::write(retired.join("old.pem"), old).unwrap();
    }
    let both = || async {
        tokio::join!(
            reload_in_term(&a, "acme", every_flag()),
            reload_in_term(&a, "gamma", every_flag())
        )
    };
    let served = |after: &str| {
        serves_gamma(&a, after);
        let acme = attenuo_core::TenantId::parse("acme").unwrap();
        assert!(a.state().tenants().routable(&acme).is_some(), "{after}");
    };
    let rest = tokio::task::block_in_place(|| audit.postgres().hold_shared_connections());
    let (acme, gamma) = both().await;
    assert!(acme.is_err() && gamma.is_err(), "{acme:?} {gamma:?}");
    served("two keys reloads with no other connection left");
    assert_eq!(kids(), had);
    drop(rest);
    let (acme, gamma) = both().await;
    acme.expect("acme's keys reload");
    gamma.expect("gamma's keys reload");
    served("two keys reloads at once");
    assert_eq!(kids().to_vec(), now);
}

/// A store that stays too busy is asked for a step of a tenant's keys three times once in a
/// tenants reload: each later step of that reload is made once, whatever tenant it is for. The
/// next reload starts fresh.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_asks_a_busy_store_three_times_once() {
    let Some(db) = Db::new("a_reload_asks_a_busy_store_three_times_once").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, marker, _) = leader_with_gamma(&db, &url, &["acme", "beta"]).await;
    let audit = Arc::clone(a.state().unscoped_audit());
    const ARMED: usize = 1000;
    let asked = || ARMED - audit.postgres().key_step_overloads_left();
    let held = |body: &Value| {
        let held = body["held"].as_array().unwrap().iter();
        let names: Vec<_> = held
            .map(|h| h["name"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(names, ["acme", "beta", "gamma"], "{body}");
    };
    // gamma's import is read first, in another step of the reload than the chains' keys: that
    // is asked three times, then once for the keys of all chains together, and acme's and
    // beta's once each.
    audit.postgres().overload_next_key_steps(ARMED);
    held(&reload_tenants_on(&a).await.expect("the tenants reload"));
    assert_eq!(asked(), 3 + 1 + 1 + 1);
    audit.postgres().overload_next_key_steps(ARMED);
    held(&reload_tenants_on(&a).await.expect("the tenants reload"));
    assert_eq!(asked(), 3 + 1 + 1 + 1, "a new reload starts fresh");
    audit.postgres().overload_next_key_steps(0);
    let body = reload_tenants_on(&a).await.expect("the tenants reload");
    assert_eq!(
        (&body["held"], &body["complete"]),
        (&json!([]), &json!(true))
    );
    served_on(&a, &marker).await;
}

/// A tenant refused for its import is closed, unless it keeps its entry, and the tenants before
/// and after it get their keys. When the store's tenancy facts cannot be read, each tenant is
/// refused with an error of its own and its chain has no key; once they can be, the others have
/// their keys again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_refused_for_its_import_keeps_no_other_from_its_keys() {
    let Some(db) = Db::new("a_tenant_refused_for_its_import_keeps_no_other_from_its_keys").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, marker, _) = leader_with_gamma(&db, &url, &["acme", "omega"]).await;
    let state = a.state();
    // With `kept` every tenant keeps the entry it has in the keyring.
    let install = |kept: bool| async move {
        let state = Arc::clone(state);
        let refused = tokio::task::spawn_blocking(move || {
            let next = state.tenants().keyring();
            let none = crate::tenancy::keys::Keyring::new();
            let before = if kept { &*next } else { &none };
            let refused = crate::state::install_chain_keys(&state, &next, before);
            let codes = refused.iter().map(|(n, r)| (n.clone(), r.why.code()));
            codes.collect::<Vec<_>>()
        });
        refused.await.unwrap()
    };
    let with_keys = || {
        let audit = a.state().unscoped_audit();
        let has = |name: &&str| {
            let tenant = attenuo_core::TenantId::parse(name).unwrap();
            let trusts = audit.chain_trust(&tenant).kids().count() > 0;
            let signs = audit.chain_signer_kid(&tenant).is_some();
            assert_eq!(signs, trusts, "{name}");
            signs
        };
        ["acme", "gamma", "omega"]
            .into_iter()
            .filter(has)
            .collect::<Vec<_>>()
    };
    assert_eq!(install(false).await, []);
    assert_eq!(with_keys(), ["acme", "gamma", "omega"]);

    db.spoil_import_marker(&marker);
    // The chain of a tenant that keeps its entry is left to the caller.
    for (kept, with) in [
        (true, &["acme", "gamma", "omega"][..]),
        (false, &["acme", "omega"][..]),
    ] {
        let refused = install(kept).await;
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0].0, "gamma");
        assert_eq!(with_keys(), with, "{kept}");
    }

    let rename = |from: &str, to: &str| {
        db.admin
            .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
    };
    rename("audit_meta", "audit_meta_away");
    let refused = install(false).await;
    let names: Vec<_> = refused.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["acme", "gamma", "omega"], "{refused:?}");
    assert_eq!(with_keys(), [""; 0]);
    rename("audit_meta_away", "audit_meta");
    assert_eq!(install(false).await.len(), 1);
    assert_eq!(with_keys(), ["acme", "omega"]);
}

/// So is one a takeover asks: the re-read of every tenant's keys is one pass, and so is its
/// last step, which finishes the imports.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeovers_passes_ask_a_busy_store_three_times_once_each() {
    let Some(db) = Db::new("a_takeovers_passes_ask_a_busy_store_three_times_once_each").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.finished(&url).await;
    db.import_from("delta", new_key()).await;
    db.import_gamma().await;
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert!(matches!(a.tick().await, Role::Leader { .. }));
    assert!(a.eventually_serving().await.is_some());
    for name in ["acme", "delta", "gamma"] {
        db.write_tenant(name, "");
        db.write_key(name, &new_key());
    }
    let serves_all = || async {
        let body = reload_tenants_on(&a).await.expect("the tenants reload");
        let answer = (&body["held"], &body["complete"]);
        assert_eq!(answer, (&json!([]), &json!(true)), "{body}");
    };
    serves_all().await;
    let audit = Arc::clone(a.state().unscoped_audit());
    const ARMED: usize = 1000;
    let asked = || {
        let asked = ARMED - audit.postgres().key_step_overloads_left();
        audit.postgres().overload_next_key_steps(0);
        asked
    };
    let without_keys = || {
        let keyring = a.state().tenants().keyring();
        let held = keyring.iter().filter(|(_, e)| e.keys().is_err());
        held.map(|(n, _)| n.clone()).collect::<Vec<_>>()
    };
    let (term, epoch) = a.state().leadership.serving().expect("a serves");
    let scope = Some(crate::cluster::Scope::Term { term, epoch });

    // The two imports are read under the keys read again: three times, then once. Then what
    // the chains' keys need is read for all of them together, once, and for acme's, once.
    audit.postgres().overload_next_key_steps(ARMED);
    let reread = crate::tenancy::key_reload::reread_for_takeover(a.state());
    crate::cluster::scoped(scope, reread).await.unwrap();
    assert_eq!(asked(), 3 + 1 + 1 + 1);
    assert_eq!(without_keys(), ["acme", "delta", "gamma"]);
    serves_all().await;

    // The last step reads the two imports.
    audit.postgres().overload_next_key_steps(ARMED);
    let finish = a.state().blocking(crate::tenancy::imports::finish_takeover);
    crate::cluster::scoped(scope, finish).await.unwrap();
    assert_eq!(asked(), 3 + 1);
    assert_eq!(without_keys(), ["delta", "gamma"]);
    serves_all().await;
}

/// A node that leads again while the keys reloads of its earlier term, a tenant's and the
/// platform chain's, are still under way with reads that hang: its takeover waits for the
/// tenant's no longer than the read's limit, for the platform's not at all, and it serves with
/// the keys that are in force. The reloads of the earlier term change nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_is_not_held_by_the_keys_reloads_of_an_earlier_term() {
    let Some(db) = Db::new("a_takeover_is_not_held_by_the_keys_reloads_of_an_earlier_term").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    db.write_tenant("acme", "");
    db.finished(&url).await;
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert!(matches!(a.tick().await, Role::Leader { .. }));
    assert!(a.eventually_serving().await.is_some());
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    let platform = attenuo_core::tenant::PLATFORM;
    let in_force = || {
        let kids = crate::tenancy::key_reload::platform_kids_held(a.state());
        (signing_kid(&a, "acme"), kids)
    };
    let before = in_force();

    let limit = Duration::from_secs(3);
    let held = ["acme", platform];
    let release = crate::tenancy::key_reload::hold_reloaded_keys(a.state(), &held, 1, limit);
    let (term, epoch) = a.state().leadership.serving().expect("a serves");
    let platforms = crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        super::platform_keys::reload_platform_keys(
            axum::extract::State(Arc::clone(a.state())),
            axum::Extension(crate::operators::AdminIdentity::legacy()),
            crate::routes::extract::Body(axum::body::Bytes::new()),
        ),
    );
    let next_terms = async {
        a.state().leadership.pause_ticks(true);
        db.run_out();
        assert!(matches!(b.tick().await, Role::Leader { .. }));
        assert!(b.eventually_serving().await.is_some());
        a.state().leadership.pause_ticks(false);
        assert_eq!(a.tick().await, Role::Standby);
        b.state().leadership.pause_ticks(true);
        db.run_out();
        assert!(matches!(a.tick().await, Role::Leader { .. }));
        a.eventually_serving().await
    };
    let all = async {
        tokio::join!(
            reload_in_term(&a, "acme", Default::default()),
            platforms,
            next_terms
        )
    };
    let (tenants, platforms, serving) = tokio::time::timeout(Duration::from_secs(40), all)
        .await
        .expect("a takeover or a reload waits for a read that hangs");
    assert!(serving > Some(epoch), "{serving:?}");
    assert_eq!(tenants.unwrap_err().stable_code(), "key_file_unreadable");
    assert_eq!(platforms.unwrap_err().stable_code(), "key_file_unreadable");
    assert_eq!(in_force(), before);
    drop(release);
    a.state().reload_reads.all_ended().await;
    assert_eq!(in_force(), before);
}

/// The default tenant's calls that hold every connection they can get from now on, until the
/// next tenants reload of `node` has judged the tenants' chains and read their imports.
fn load_until_the_keyring_lock(node: &Node) {
    let (holding, held) = std::sync::mpsc::channel();
    let (end, ended) = std::sync::mpsc::channel::<()>();
    let (over, gone) = std::sync::mpsc::channel::<()>();
    let audit = Arc::clone(node.state().unscoped_audit());
    std::thread::spawn(move || {
        let connections = audit.postgres().hold_shared_connections();
        holding.send(connections.len()).unwrap();
        let _ = ended.recv();
        drop(connections);
        let _ = over.send(());
    });
    assert!(held.recv().unwrap() > 0, "the load runs");
    let parts = std::sync::Mutex::new(Some((end, gone)));
    let hook: crate::tenancy::TestHook = Arc::new(move |_: &str| {
        if let Some((end, gone)) = parts.lock().unwrap().take() {
            end.send(()).unwrap();
            gone.recv().unwrap();
        }
    });
    let tenancy = node.state().tenancy().unwrap();
    *tenancy.before_keyring_lock.lock().unwrap() = Some(hook);
}

/// A tenant's chain is judged before it gets its keys, on the connection kept for that: with
/// every other one held past the checkout timeout by the default tenant's calls, its chain
/// passes, and a tenants reload that starts under that load gives the tenant its first keys.
/// The default chain's own check is a call like any other and waits with the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_chain_is_judged_while_the_default_tenant_holds_the_connections() {
    let Some(mut db) =
        Db::new("a_tenants_chain_is_judged_while_the_default_tenant_holds_the_connections").await
    else {
        return;
    };
    db.config.checkout_timeout = Duration::from_millis(500);
    let (_reference, _sink, url) = Reference::start().await;
    let (a, marker, _) = leader_with_gamma(&db, &url, &["acme"]).await;
    let audit = Arc::clone(a.state().unscoped_audit());
    let gamma = attenuo_core::TenantId::parse("gamma").unwrap();
    let check = Arc::clone(a.state().leadership.full_check().expect("the full check"));
    let keys = a.state().tenants().tenant_keys("gamma").unwrap();
    let keys = keys.keys().unwrap().checkpoint_keys.clone();
    tokio::task::block_in_place(|| {
        let rest = audit.postgres().hold_shared_connections();
        assert!(!rest.is_empty());
        check.judge_tenant(&gamma, &keys).expect("gamma's chain");
        let default = check.run(crate::rollback::When::Takeover);
        let why = default.expect_err("the default chain's reads find no connection");
        let read = "the database could not be read: ";
        assert!(why.detail().starts_with(read), "{why:?}");
        drop(rest);
        check
            .run(crate::rollback::When::Takeover)
            .expect("every chain, with the connections back");
    });

    db.write_tenant("gamma", "enabled = false\n");
    reload_tenants_on(&a).await.expect("the tenants reload");
    assert!(a.state().tenants().tenant_keys("gamma").is_none());
    db.write_tenant("gamma", "");
    tokio::task::block_in_place(|| load_until_the_keyring_lock(&a));
    let body = reload_tenants_on(&a).await.expect("the tenants reload");
    assert_eq!(
        (&body["held"], &body["complete"]),
        (&json!([]), &json!(true)),
        "{body}"
    );
    serves_gamma(&a, "its first keys, judged under the default tenant's load");
    served_on(&a, &marker).await;
}

/// A store too busy for a step of a tenant's keys is asked again before the tenant is held,
/// and a bounded number of times.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_busy_store_is_asked_again_before_a_tenant_is_held() {
    let Some(db) = Db::new("a_busy_store_is_asked_again_before_a_tenant_is_held").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, marker, digest) = leader_with_gamma(&db, &url, &["acme"]).await;
    let busy = |n| {
        a.state()
            .unscoped_audit()
            .postgres()
            .overload_next_key_steps(n)
    };
    busy(attenuo_audit::chain_share::KEY_STEP_TRIES as usize - 1);
    let body = reload_tenants_on(&a).await.expect("the tenants reload");
    assert_eq!(body["held"], json!([]), "{body}");
    serves_gamma(&a, "a busy store");
    busy(1000);
    let body = reload_tenants_on(&a).await.expect("the tenants reload");
    // gamma's import is read before its chain gets its keys, and is not judged.
    let codes = [super::keys::TENANT_CHAIN_UNKEYED, "tenant_import_pending"];
    let held = json!([
        {"name": "acme", "code": codes[0]},
        {"name": "gamma", "code": codes[1]},
    ]);
    assert_eq!(body["held"], held, "{body}");
    assert_eq!(body["complete"], json!(false));
    busy(0);
    let audit = a.state().unscoped_audit();
    for (name, code) in ["acme", "gamma"].into_iter().zip(codes) {
        let t = attenuo_core::TenantId::parse(name).unwrap();
        let entry = a.state().tenants().tenant_keys(name).unwrap();
        assert_eq!(entry.keys().map(drop).unwrap_err().code(), code);
        assert!(a.state().tenants().routable(&t).is_none(), "{name}");
        assert_eq!(audit.chain_signer_kid(&t), None, "{name}");
        assert_eq!(audit.chain_trust(&t).kids().count(), 0, "{name}");
    }
    assert_eq!(files_digest_on(&a), digest, "a store that stays busy");
    let body = reload_tenants_on(&a).await.expect("the tenants reload");
    assert_eq!(
        (&body["held"], &body["complete"]),
        (&json!([]), &json!(true))
    );
    served_on(&a, &marker).await;
}

/// A store fault as a tenant's signer is put on its chain holds the tenant, at its keys reload
/// and at a tenants reload that gives it its first keys. The next tenants reload serves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_fault_as_a_chain_gets_its_signer_holds_the_tenant() {
    let Some(db) = Db::new("a_store_fault_as_a_chain_gets_its_signer_holds_the_tenant").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, marker, digest) = leader_with_gamma(&db, &url, &[]).await;
    let fail = || {
        a.state()
            .unscoped_audit()
            .postgres()
            .fail_next_chain_signers(1)
    };
    // The same key with another lifetime: its keys reload gives the chain the signer again.
    db.write_tenant("gamma", "[issuer]\ndefault_ttl_seconds = 77\n");
    reload_tenants_on(&a).await.expect("a reload");
    fail();
    let refused = reload_in_term(&a, "gamma", Default::default())
        .await
        .expect_err("a store fault");
    let code = super::keys::TENANT_CHAIN_UNKEYED;
    assert_eq!(refused.stable_code(), code, "{refused:?}");
    unkeyed_on(&a, &digest, "its keys reload");
    // Held: the next reload gives it keys anew.
    fail();
    let body = reload_tenants_on(&a).await.expect("a reload");
    assert_eq!(body["held"], json!([{"name": "gamma", "code": code}]));
    unkeyed_on(&a, &digest, "a tenants reload");
    reload_tenants_on(&a).await.expect("the store is back");
    served_on(&a, &marker).await;
}

/// On Postgres too, a served tenant's keys reload that finds its import does not agree, or
/// finds no marker, holds the tenant; an import that cannot be read leaves it what it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_reload_on_the_leader_holds_a_tenant_whose_import_does_not_agree() {
    let Some(db) =
        Db::new("a_keys_reload_on_the_leader_holds_a_tenant_whose_import_does_not_agree").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, marker, digest) = leader_with_gamma(&db, &url, &[]).await;
    // As a writer of the store with its triggers off.
    let write = |sql: &str| {
        db.admin
            .execute_batch(&format!(
                "BEGIN; SET LOCAL session_replication_role = replica; {sql}; COMMIT"
            ))
            .unwrap();
    };
    let marker_is = |text: &str| {
        write(&format!(
            "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:gamma', '{text}') \
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
        ));
    };
    let mut other = marker.clone();
    other.source_head_seq += 1;
    let code = "tenant_import_mismatch";
    for deleted in [false, true] {
        if deleted {
            write("DELETE FROM audit_meta WHERE key = 'tenant_import:gamma'");
        } else {
            marker_is(&other.to_text());
        }
        let refused = reload_in_term(&a, "gamma", Default::default())
            .await
            .expect_err(code);
        assert_eq!(refused.stable_code(), code, "{refused:?}");
        assert!(refused.detail.contains("is held"), "{refused:?}");
        assert_eq!(held_on(&a).map(|h| h.0), Some(code));
        let gamma = attenuo_core::TenantId::parse("gamma").unwrap();
        assert!(a.state().tenants().routable(&gamma).is_none(), "{code}");
        assert_eq!(chain_signer(&a, "gamma"), None, "{code}");
        assert!(chain_trust_is_empty(&a, "gamma"), "{code}");
        assert_eq!(files_digest_on(&a), digest, "{code}");
        marker_is(&marker.to_text());
        reload_tenants_on(&a)
            .await
            .expect("the import agrees again");
        served_on(&a, &marker).await;
    }
    write(
        "UPDATE tenant_audit SET record_json = 'spoiled' \
         WHERE tenant = 'gamma' AND seq = 5",
    );
    let refused = reload_in_term(&a, "gamma", Default::default())
        .await
        .expect_err("its import record does not read");
    assert_eq!(
        refused.stable_code(),
        "tenant_import_pending",
        "{refused:?}"
    );
    assert!(refused.detail.contains("unchanged"), "{refused:?}");
    serves_gamma(&a, "an import that cannot be read");
}

/// An import that stops agreeing while the tenant's keys reload waits, its new keys named in
/// the digests in force: the reload is refused and holds the tenant, and the digests in force
/// name the keys it had again, not the new ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keys_reload_that_holds_its_tenant_for_its_import_leaves_the_old_keys_in_force() {
    let Some(db) =
        Db::new("a_keys_reload_that_holds_its_tenant_for_its_import_leaves_the_old_keys_in_force")
            .await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, marker, _) = leader_with_gamma(&db, &url, &[]).await;
    let last = in_force_on(&db).await["tenant-keys:gamma"].clone();
    assert_eq!(last, json!(keys_digest_on(&a, "gamma")));
    let other = new_key();
    db.write_key("gamma", &other);
    let (refused, ()) = stopped_at(&a, "gamma", StopAt::Record, async {
        let named = in_force_on(&db).await["tenant-keys:gamma"].clone();
        assert_eq!(named, json!(digest_of(&other)));
        db.spoil_import_marker(&marker);
    })
    .await;
    let code = "tenant_import_mismatch";
    assert_eq!(refused.unwrap_err().stable_code(), code);
    assert_eq!(held_on(&a).map(|h| h.0), Some(code));
    assert_eq!(in_force_on(&db).await["tenant-keys:gamma"], last);
    assert!(!unrecorded(&a));
}

/// On Postgres too, the key that signed the prune anchor over a tenant's import record stays:
/// a keys reload that leaves it out is refused, while the prune has deleted nothing, once it
/// has, and when it is made while the reload runs. A takeover reads the files it finds: with
/// files that lack the key it holds the tenant, also before anything is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_leader_keeps_the_key_of_the_anchor_over_an_import_record() {
    use crate::tenancy::platform::platform_tests::{finish_gammas_prune, prune_gamma};
    let Some(db) = Db::new("a_leader_keeps_the_key_of_the_anchor_over_an_import_record").await
    else {
        return;
    };
    // No sink: only the store's own anchor says anything about the dropped key.
    let url = String::new();
    let (a, marker, digest) = leader_with_gamma(&db, &url, &[]).await;
    let signer = chain_signer(&a, "gamma");
    let first_own = marker.source_head_seq + 1;
    let kept = || {
        let sql = format!(
            "SELECT count(*) FROM tenant_audit WHERE tenant = 'gamma' AND seq = {first_own}"
        );
        db.count(&sql) == 1
    };
    let refused = |after: &'static str| {
        let (a, digest, signer) = (&a, &digest, &signer);
        async move {
            let refused = reload_in_term(a, "gamma", every_flag())
                .await
                .expect_err(after);
            let code = "keys_reload_drops_audit_key";
            assert_eq!(refused.stable_code(), code, "{after}: {refused:?}");
            assert!(refused.detail.contains("prune anchor"), "{refused:?}");
            serves_gamma(a, after);
            assert_eq!(chain_signer(a, "gamma"), *signer, "{after}");
            assert_eq!(files_digest_on(a), *digest, "{after}");
        }
    };
    db.write_key("gamma", &new_key());

    // Made while the reload runs, after its first checks.
    let s = Arc::downgrade(a.state());
    let once = std::sync::Once::new();
    let hook: crate::tenancy::TestHook = Arc::new(move |_: &str| {
        once.call_once(|| prune_gamma(&s.upgrade().unwrap(), false));
    });
    *a.state()
        .tenancy()
        .unwrap()
        .before_keyring_lock
        .lock()
        .unwrap() = Some(hook);
    refused("a prune made meanwhile").await;
    refused("a prune that deleted nothing").await;
    assert!(kept());

    // A takeover with files that lack the key, over that same prune.
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    let (term, epoch) = a.state().leadership.serving().expect("a serves");
    let state = Arc::clone(a.state());
    let finish = async move { state.blocking(finish_gammas_prune).await };
    crate::cluster::scoped(Some(crate::cluster::Scope::Term { term, epoch }), finish).await;
    assert!(!kept());
    refused("a prune that deleted the record").await;
    drop(a);
    db.run_out();
    assert!(matches!(b.tick().await, Role::Leader { .. }));
    accept_the_new_files(&b).await;
    let held = held_on(&b).map(|h| h.0);
    assert_eq!(held, Some("tenant_import_mismatch"), "a takeover");
    assert_eq!(chain_signer(&b, "gamma"), None);
}

/// A reload that would hold the tenant because the sink does not verify its new keys
/// (`allow_hold_unjudged`) is refused all the same for the key of an anchor over its import
/// record that a prune stored while it ran: no flag chooses that hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hold_for_the_sink_drops_no_key_of_an_anchor_over_an_import_record() {
    use crate::tenancy::platform::platform_tests::prune_gamma;
    let Some(db) =
        Db::new("a_hold_for_the_sink_drops_no_key_of_an_anchor_over_an_import_record").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let (a, _, digest) = leader_with_gamma(&db, &url, &[]).await;
    let signer = chain_signer(&a, "gamma");
    // A checkpoint under the key in force, so the sink's side does not verify the new one.
    let state = Arc::clone(a.state());
    let (term, epoch) = state.leadership.serving().expect("a serves");
    let sign = async move {
        let gamma = attenuo_core::TenantId::parse("gamma").unwrap();
        state
            .blocking(move |s| {
                let now = time::OffsetDateTime::now_utc();
                s.unscoped_audit().chain_checkpoint_signed(&gamma, now)
            })
            .await
            .unwrap();
    };
    crate::cluster::scoped(Some(crate::cluster::Scope::Term { term, epoch }), sign).await;
    db.write_key("gamma", &new_key());
    let refused = reload_in_term(&a, "gamma", drop_both())
        .await
        .expect_err("the sink's side");
    let code = "keys_reload_drops_reference_key";
    assert_eq!(refused.stable_code(), code, "{refused:?}");
    let s = Arc::downgrade(a.state());
    let once = std::sync::Once::new();
    let hook: crate::tenancy::TestHook = Arc::new(move |_: &str| {
        once.call_once(|| prune_gamma(&s.upgrade().unwrap(), false));
    });
    *a.state()
        .tenancy()
        .unwrap()
        .before_keyring_lock
        .lock()
        .unwrap() = Some(hook);
    let refused = reload_in_term(&a, "gamma", every_flag())
        .await
        .expect_err("the anchor's key");
    let code = "keys_reload_drops_audit_key";
    assert_eq!(refused.stable_code(), code, "{refused:?}");
    serves_gamma(&a, "the refused reload");
    assert_eq!(chain_signer(&a, "gamma"), signer);
    assert_eq!(files_digest_on(&a), digest);
}

/// A takeover over a prune that has deleted nothing yet: the import record is still there, and
/// the tenant is held all the same when its files lack the key of the anchor over it, which
/// the node's own memory still holds. The hold lasts, over a tenants reload, over disabling and
/// enabling the tenant, and over a start, until the key is back among its retired keys: the
/// tenant is served then, and the prune goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_holds_a_tenant_whose_files_lack_the_key_of_an_unfinished_prune() {
    use crate::tenancy::platform::platform_tests::prune_gamma;
    let Some(db) =
        Db::new("a_takeover_holds_a_tenant_whose_files_lack_the_key_of_an_unfinished_prune").await
    else {
        return;
    };
    // No sink: only the store's own anchor says anything about the dropped key.
    let url = String::new();
    let (a, ..) = leader_with_gamma(&db, &url, &[]).await;
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    let (term, epoch) = a.state().leadership.serving().expect("a serves");
    let state = Arc::clone(a.state());
    let prune = async move { state.blocking(|s| prune_gamma(s, false)).await };
    crate::cluster::scoped(Some(crate::cluster::Scope::Term { term, epoch }), prune).await;
    let place = db.keys().join("gamma").join(super::keys::SIGNING_FILE);
    let old = std::fs::read(&place).unwrap();
    let old_kid = chain_signer(&a, "gamma").expect("gamma's signer");
    db.write_key("gamma", &new_key());
    drop(a);
    db.run_out();
    assert!(matches!(b.tick().await, Role::Leader { .. }));
    accept_the_new_files(&b).await;
    let (code, why) = held_on(&b).expect("gamma is held");
    assert_eq!(code, "tenant_import_mismatch");
    assert!(why.contains("the keys it had hold"), "{why}");
    assert!(why.contains(&format!("{old_kid:?}")), "{why}");
    assert_eq!(chain_signer(&b, "gamma"), None);
    assert!(chain_trust_is_empty(&b, "gamma"));
    let rows = "SELECT count(*) FROM tenant_audit WHERE tenant = 'gamma' AND seq <= 5";
    let unfinished = "SELECT count(*) FROM tenant_audit_anchors \
                      WHERE tenant = 'gamma' AND state = 'deleting'";
    let there = db.count(rows);
    assert!(there > 0);
    let step = |node: &Node| {
        let state = Arc::clone(node.state());
        let (term, epoch) = state.leadership.serving().expect("the node serves");
        let step = async move {
            let gamma = attenuo_core::TenantId::parse("gamma").unwrap();
            let chain = state.unscoped_audit().chain_retention(&gamma).unwrap();
            tokio::task::block_in_place(|| chain.prune_step(100))
        };
        crate::cluster::scoped(Some(crate::cluster::Scope::Term { term, epoch }), step)
    };
    let still_held = |node: &Node, after: &str| {
        let held = held_on(node).map(|h| h.0);
        assert_eq!(held, Some("tenant_import_mismatch"), "{after}");
        assert_eq!(chain_signer(node, "gamma"), None, "{after}");
        assert!(chain_trust_is_empty(node, "gamma"), "{after}");
    };
    reload_tenants_on(&b).await.expect("a reload");
    still_held(&b, "a reload with the key still missing");
    // Enabled again it has no keys in memory at all to compare with.
    db.write_tenant("gamma", "enabled = false\n");
    reload_tenants_on(&b).await.expect("a reload");
    assert!(b.state().tenants().tenant_keys("gamma").is_none());
    db.write_tenant("gamma", "");
    reload_tenants_on(&b).await.expect("a reload");
    still_held(&b, "enabled again");
    drop(b);
    db.run_out();
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert!(matches!(b.tick().await, Role::Leader { .. }));
    assert!(b.eventually_serving().await.is_some());
    still_held(&b, "a start");
    let refused = step(&b).await.expect_err("no key verifies the anchor");
    assert!(
        refused.to_string().contains("nothing was deleted"),
        "{refused}"
    );
    assert_eq!((db.count(rows), db.count(unfinished)), (there, 1));
    // The key back among the retired keys: served, and the prune goes on.
    let retired = db.keys().join("gamma").join(super::keys::PREVIOUS_DIR);
    std::fs::create_dir_all(&retired).unwrap();
    std::fs::write(retired.join("old.pem"), old).unwrap();
    reload_tenants_on(&b).await.expect("a reload");
    serves_gamma(&b, "the key is back");
    while !step(&b).await.expect("the anchor verifies").done {}
    assert_eq!((db.count(rows), db.count(unfinished)), (0, 0));
}

/// The arguments of `node`'s promotion records from now on, the last one made.
fn promotion_arguments(node: &Node) -> crate::cluster_status::promotions::Last {
    crate::cluster_status::promotions::watch(node.state())
}

/// A promotion record with the arguments `args` and the decision `decision` is stored, in the
/// default or the platform chain.
#[track_caller]
fn assert_recorded(db: &Db, args: &Value, decision: &str) {
    let tool = attenuo_audit::PROMOTE_TOOL;
    let digest = attenuo_core::ToolCall::new("attenuo", tool, args.clone()).arguments_digest();
    let stored = |table: &str| {
        db.count(&format!(
            "SELECT count(*) FROM {table} WHERE tool = '{tool}' AND decision = '{decision}' \
             AND arguments_digest = '{digest}'"
        ))
    };
    assert_eq!(stored("audit") + stored("tenant_audit"), 1, "{args}");
}

/// The promotion record says whether the settings that only a start reads differ from the last
/// leader's (`config_differs`): they do, they do not, or the last leader's record says nothing of
/// them, as that of a version without the digest `config`. Only a difference takes the
/// reason that says that no digest differs away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_promotion_record_says_whether_the_config_differs() {
    let Some(db) = Db::new("a_promotion_record_says_whether_the_config_differs").await else {
        return;
    };
    let url = String::new();
    let no_drift = attenuo_audit::PROMOTE_NO_DRIFT;
    let of = |reason: &str| promotions_in(&db, "platform", reason);
    let mut leader = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(leader.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(leader.ready().await, Some(1));
    let first = of("admin_action");
    let file = db.dir.path().join("attenuo.toml");
    let same = std::fs::read_to_string(&file).unwrap();
    let other = format!("{same}\n[oauth_discovery]\nresource_name = \"other\"\n");
    for (step, (text, older, differs, reasons)) in [
        (&other, false, json!(true), (first + 1, 0)),
        (&other, false, json!(false), (first + 1, 1)),
        (&same, true, Value::Null, (first + 1, 2)),
    ]
    .into_iter()
    .enumerate()
    {
        std::fs::write(&file, text).unwrap();
        let name = format!("n{step}");
        let next = db.start_with(&name, &url, false).await.expect("it starts");
        assert_eq!(next.tick().await, Role::Standby);
        if older {
            // The record as a leader of a version without the digest writes it.
            let mut digests = again(newest_in_force(&db).await);
            let mut signed: serde_json::Map<String, Value> =
                serde_json::from_str(&digests.signed).unwrap();
            assert!(signed.remove("config").is_some(), "{signed:?}");
            digests.signed = Value::Object(signed).to_string();
            record_again(&leader, digests).await;
        }
        let promotion = promotion_arguments(&next);
        drop(leader);
        db.run_out();
        assert!(matches!(next.tick().await, Role::Leader { .. }));
        assert!(next.eventually_serving().await.is_some(), "step {step}");
        let args = promotion.lock().unwrap().take().expect("a promotion");
        assert_eq!(args["config_differs"], differs, "step {step}: {args}");
        assert_eq!(args["differing"], json!([]), "step {step}: {args}");
        assert_recorded(&db, &args, "allow");
        assert_eq!((of("admin_action"), of(no_drift)), reasons, "step {step}");
        leader = next;
    }
}

/// `leader` records `digests` as those in force, signed as its own records are.
async fn record_again(leader: &Node, digests: attenuo_audit::InForceDigests) {
    let state = Arc::clone(leader.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    let record = async move {
        let write = move |s: &AppState| {
            let signer = crate::cluster_status::in_force_signer(s, None).unwrap();
            let store = s.leadership.cluster_store().unwrap();
            store.record_in_force(epoch, &digests, &signer)
        };
        state.blocking(write).await
    };
    crate::cluster::scoped(Some(crate::cluster::Scope::Term { term, epoch }), record)
        .await
        .unwrap();
}

/// A tenant whose keys the last leader could not read has the digest `unreadable` in force: no
/// keys were enforced for it, so a standby that reads its files takes over and serves it, with
/// no operator. A standby that cannot read them either keeps no digest for it, so a tenants
/// reload serves it once its files are right.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_goes_on_over_keys_the_last_leader_could_not_read() {
    for read_by_the_standby in [true, false] {
        let Some(db) = Db::new("a_takeover_goes_on_over_keys_the_last_leader_could_not_read").await
        else {
            return;
        };
        db.write_tenant("acme", "");
        db.write_tenant("beta", "");
        db.spoil_key("beta");
        let a = db.node_with_key_files("a").await;
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(a.ready().await, Some(1));
        let acme = signing_kid(&a, "acme");
        assert_eq!(
            in_force_on(&db).await["tenant-keys:beta"],
            json!("unreadable")
        );
        let key = new_key();
        let put_right = || {
            std::fs::remove_file(db.keys().join("beta")).unwrap();
            db.write_key("beta", &key);
        };
        if read_by_the_standby {
            put_right();
        }
        let b = db.node_with_key_files("b").await;
        assert_eq!(b.tick().await, Role::Standby);
        let promotion = promotion_arguments(&b);
        drop(a);
        db.run_out();
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
        assert_eq!(b.ready().await, Some(2), "read: {read_by_the_standby}");
        assert_eq!(kept_on(&b), Default::default());
        // The promotion record names the set passed over, apart from those that differ.
        let args = promotion.lock().unwrap().take().expect("a promotion");
        assert_eq!(args["differing"], json!([]), "{args}");
        let passed_over = if read_by_the_standby {
            json!(["tenant-keys:beta"])
        } else {
            json!([])
        };
        assert_eq!(args["passed_over_unreadable"], passed_over, "{args}");
        assert_recorded(&db, &args, "allow");
        assert_eq!(signing_kid(&b, "acme"), acme);
        if !read_by_the_standby {
            let entry = b.state().tenants().tenant_keys("beta").unwrap();
            assert!(entry.keys().is_err());
            put_right();
            let body = reload_tenants_on(&b).await.expect("a reload");
            assert_eq!(body["without_keys"], json!([]), "{body}");
        }
        assert_eq!(signing_kid(&b, "beta"), key.key_id());
        assert_eq!(chain_signer(&b, "beta"), Some(key.key_id()));
        assert_eq!(
            in_force_on(&db).await["tenant-keys:beta"],
            json!(digest_of(&key))
        );
    }
}

/// A takeover refused for another set names the sets it passed over all the same, in the
/// arguments of its `deny` record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_takeover_names_the_unreadable_sets_it_passed_over() {
    let Some(db) = Db::new("a_refused_takeover_names_the_unreadable_sets_it_passed_over").await
    else {
        return;
    };
    db.write_tenant("acme", "");
    db.write_tenant("beta", "");
    db.spoil_key("beta");
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    // The standby reads beta's keys, and another file of acme.
    std::fs::remove_file(db.keys().join("beta")).unwrap();
    db.write_key("beta", &new_key());
    db.write_tenant("acme", "display_name = \"Acme Corp\"\n");
    let b = db.node_with_key_files("b").await;
    assert_eq!(b.tick().await, Role::Standby);
    let promotion = promotion_arguments(&b);
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "a node with other files served");
    let args = promotion.lock().unwrap().take().expect("a refused one");
    assert_eq!(args["differing"], json!(["tenant:acme"]), "{args}");
    assert_eq!(
        args["passed_over_unreadable"],
        json!(["tenant-keys:beta"]),
        "{args}"
    );
    assert_recorded(&db, &args, "deny");
}

/// Without tenancy no member of a promotion record speaks of tenants: the arguments of one that
/// was made, and of one refused for other files, have these members alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_promotion_record_without_tenancy_has_no_member_for_the_sets_passed_over() {
    let Some(db) =
        Db::new("a_promotion_record_without_tenancy_has_no_member_for_the_sets_passed_over").await
    else {
        return;
    };
    let names = |args: &Value| {
        let mut names: Vec<String> = args.as_object().unwrap().keys().cloned().collect();
        names.sort();
        names
    };
    let refused = [
        "differing",
        "digests",
        "in_force_digests",
        "new_epoch",
        "node_id",
        "old_epoch",
        "reloads",
    ];
    let made = [
        "accepted_digests",
        "config_differs",
        "differing",
        "digests",
        "first_leader",
        "in_force_digests",
        "new_epoch",
        "node_id",
        "old_epoch",
        "reloads",
        "rollback_check",
        "term",
    ];
    let a = db.start_as("a", "", false, false).await.expect("a starts");
    let promotion = promotion_arguments(&a);
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let args = promotion.lock().unwrap().take().expect("a promotion");
    assert_eq!(names(&args), made);
    assert_recorded(&db, &args, "allow");
    // b's files give the default tenant an agent.
    let file = db.dir.path().join("attenuo.toml");
    let text = std::fs::read_to_string(&file).unwrap();
    let agent = crate::operators::token_sha256_hex(&format!("coder-{}", "ab".repeat(16)));
    let agents = format!("[[agents]]\nid = \"coder\"\nsecret_sha256 = \"{agent}\"\n");
    std::fs::write(&file, format!("{text}\n{agents}")).unwrap();
    let b = db.start_as("b", "", false, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    let promotion = promotion_arguments(&b);
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "a node with other agents served");
    let args = promotion.lock().unwrap().take().expect("a refused one");
    assert_eq!(names(&args), refused);
    assert_recorded(&db, &args, "deny");
}

/// A store fault as a tenant's trust is put on its chain, which on Postgres leaves the chain
/// its signer's key alone, holds the tenant: at a tenants reload that gives it its first keys,
/// at one that leaves its keys as they are, at its own keys reload and at a takeover. The next
/// tenants reload serves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_fault_as_a_chain_gets_its_trust_holds_the_tenant() {
    let Some(db) = Db::new("a_store_fault_as_a_chain_gets_its_trust_holds_the_tenant").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert!(matches!(a.tick().await, Role::Leader { .. }));
    assert!(a.eventually_serving().await.is_some());
    let key = new_key();
    let digest = |key: &attenuo_token::Issuer| {
        let config = key.config().clone();
        let same = attenuo_token::Issuer::from_pem(config, &key.private_key_pem()).unwrap();
        crate::cluster_status::keys_digest(&crate::issuer_keys::IssuerKeys::new(same).unwrap())
    };
    db.write_tenant("gamma", "display_name = \"Gamma\"\n");
    db.write_key("gamma", &key);
    let fail = |node: &Node, n| node.state().unscoped_audit().fail_next_chain_trusts(n);
    fail(&a, 1);
    reload_tenants_on(&a).await.expect("a reload");
    unkeyed_on(&a, &digest(&key), "its first keys");
    reload_tenants_on(&a).await.expect("the store is back");
    assert_eq!(held_on(&a), None);
    assert_eq!(chain_signer(&a, "gamma"), Some(key.key_id()));

    fail(&a, 1);
    reload_tenants_on(&a).await.expect("a reload");
    unkeyed_on(&a, &digest(&key), "the keys it had");
    reload_tenants_on(&a).await.expect("the store is back");
    assert_eq!(held_on(&a), None);

    fail(&a, 1);
    let next = new_key();
    db.write_key("gamma", &next);
    let refused = reload_in_term(&a, "gamma", every_flag())
        .await
        .expect_err("a store fault");
    assert_eq!(
        refused.stable_code(),
        super::keys::TENANT_CHAIN_UNKEYED,
        "{refused:?}"
    );
    assert!(!refused.detail.contains("put in by a test"), "{refused:?}");
    unkeyed_on(&a, &digest(&next), "its keys reload");
    reload_tenants_on(&a).await.expect("the store is back");
    assert_eq!(held_on(&a), None);

    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    drop(a);
    db.run_out();
    // In its tenants reload (closing the chain then asks the store nothing), and in its re-read
    // of every tenant's keys, which would put it right.
    fail(&b, 2);
    assert!(matches!(b.tick().await, Role::Leader { .. }));
    assert!(b.eventually_serving().await.is_some());
    unkeyed_on(&b, &digest(&next), "a takeover");
    reload_tenants_on(&b).await.expect("the store is back");
    assert_eq!(held_on(&b), None);
}

/// On Postgres nothing stores how far a key that a tenant's reload drops still counts, so a
/// keys reload that drops a key of the tenant's audit chain is refused, with
/// `allow_drop_audit_key` too, and nothing changes. Only for a key that must go at once it goes
/// with `allow_hold_unjudged` beside it: a verify of the chain then reports what it signed and
/// a prune past its anchor is refused, as the answer says, until the key is back among the
/// tenant's retired keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_reload_on_postgres_keeps_a_key_of_the_tenants_audit_chain() {
    let Some(db) =
        Db::new("a_keys_reload_on_postgres_keeps_a_key_of_the_tenants_audit_chain").await
    else {
        return;
    };
    // No sink: only what the store holds says anything about the dropped key.
    let url = String::new();
    db.write_tenant("acme", "");
    let ka = new_key();
    db.write_key("acme", &ka);
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let acme = || attenuo_core::TenantId::parse("acme").unwrap();

    // `f` on the store as the node's term sees it.
    async fn on<T: Send + 'static>(
        node: &Node,
        f: impl FnOnce(&crate::state::AppState) -> T + Send + 'static,
    ) -> T {
        let state = Arc::clone(node.state());
        let (term, epoch) = state.leadership.serving().expect("the node serves");
        crate::cluster::scoped(Some(crate::cluster::Scope::Term { term, epoch }), async {
            let s = Arc::clone(&state);
            s.blocking(f).await
        })
        .await
    }
    // A prune through the chain's head, after one more record.
    let prune = move |s: &crate::state::AppState| {
        let now = time::OffsetDateTime::now_utc();
        let own = s.stores_of(acme()).audit;
        let one = crate::routes::admin_record(
            &crate::operators::AdminIdentity::legacy(),
            "admin.test",
            attenuo_core::Decision::Allow,
            "admin_action",
            Vec::new(),
            json!({}),
            now,
        );
        attenuo_audit::AuditSink::append(&*own, one).unwrap();
        let through = s
            .unscoped_audit()
            .chain_checkpoint_signed(&acme(), now)
            .unwrap()
            .seq;
        let limits = attenuo_audit::PruneLimits {
            min_age: time::Duration::ZERO,
            sink: None,
            now,
        };
        let record = |arguments: &Value| {
            crate::routes::admin_record(
                &crate::operators::AdminIdentity::legacy(),
                attenuo_audit::PRUNE_TOOL,
                attenuo_core::Decision::Allow,
                "admin_action",
                Vec::new(),
                arguments.clone(),
                now,
            )
        };
        let chain = s.unscoped_audit().chain_retention(&acme()).unwrap();
        chain
            .prune_through_expecting(through, None, &Default::default(), &limits, &record)
            .map_err(|e| e.to_string())?;
        while !chain.prune_step(100).map_err(|e| e.to_string())?.done {}
        Ok::<_, String>(())
    };
    // The kids that signed a checkpoint or anchor of the chain that does not count, under the
    // tenant's keys in force.
    let unknown = move |s: &crate::state::AppState| {
        let keys = s.tenants().tenant_keys("acme").unwrap().keys().unwrap();
        let report = s
            .unscoped_audit()
            .chain_verify_signed(&acme(), &keys.checkpoint_keys)
            .unwrap();
        assert_eq!(
            report.ok,
            report.bad_checkpoints.is_empty() && report.bad_anchors.is_empty()
        );
        let checkpoints = report.bad_checkpoints.into_iter().map(|b| b.reason);
        let anchors = report.bad_anchors.into_iter().map(|b| b.reason);
        checkpoints
            .chain(anchors)
            .collect::<std::collections::BTreeSet<_>>()
    };

    // ka signs a checkpoint and an anchor of the chain; then k2 signs, ka retired.
    on(&a, prune).await.unwrap();
    let k2 = new_key();
    let dir = db.keys().join("acme");
    let prev = dir.join(super::keys::PREVIOUS_DIR);
    std::fs::create_dir_all(&prev).unwrap();
    std::fs::write(prev.join("1.pem"), ka.private_key_pem()).unwrap();
    std::fs::write(dir.join(super::keys::SIGNING_FILE), k2.private_key_pem()).unwrap();
    reload_in_term(&a, "acme", Default::default())
        .await
        .unwrap();
    let in_force = in_force_on(&db).await;
    let trusted = || {
        let trust = a.state().unscoped_audit().chain_trust(&acme());
        trust
            .kids()
            .map(str::to_owned)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let both = trusted();
    assert_eq!(both, [ka.key_id(), k2.key_id()].into_iter().collect());

    std::fs::remove_dir_all(&prev).unwrap();
    for opts in [Default::default(), drop_both()] {
        let e = reload_in_term(&a, "acme", opts).await.unwrap_err();
        assert_eq!(e.stable_code(), "keys_reload_drops_audit_key", "{e:?}");
        assert!(e.detail.contains("not available on Postgres yet"), "{e:?}");
        assert!(e.detail.contains(&ka.key_id()), "{e:?}");
        assert_eq!(trusted(), both);
        assert_eq!(chain_signer(&a, "acme"), Some(k2.key_id()));
        assert_eq!(in_force_on(&db).await, in_force);
        assert!(on(&a, unknown).await.is_empty(), "the chain verifies");
    }

    // It must go at once: it goes, and the answer says what that costs.
    let out = reload_in_term(&a, "acme", every_flag()).await.unwrap();
    assert_eq!(out["removed"], json!([ka.key_id()]), "{out}");
    let warned = out["warnings"].to_string();
    assert!(warned.contains("a verify of the tenant's chain"), "{out}");
    assert_eq!(trusted(), [k2.key_id()].into_iter().collect());
    let bad = on(&a, unknown).await;
    let want = format!("unknown signing key `{}`", ka.key_id());
    assert_eq!(bad, [want].into_iter().collect());
    let refused = on(&a, prune).await.unwrap_err();
    assert!(refused.contains("prune anchor"), "{refused}");
    // It is gone already: a later reload drops nothing, and needs no flag.
    reload_in_term(&a, "acme", Default::default())
        .await
        .unwrap();

    // Back among the retired keys, everything counts again.
    std::fs::create_dir_all(&prev).unwrap();
    std::fs::write(prev.join("1.pem"), ka.private_key_pem()).unwrap();
    reload_in_term(&a, "acme", Default::default())
        .await
        .unwrap();
    assert!(on(&a, unknown).await.is_empty(), "the chain verifies");
    on(&a, prune).await.unwrap();
}

/// A version 1 checkpoint at an imported tenant's place in the sink, signed with a key of the
/// store it came from, is no reference for the rollback check, though that key counts for the
/// imported section: neither one of the section's own head, which would hide that the chain
/// lost later rows, nor one past the chain's head, which would read as a rollback of the
/// database. The tenant is held, as for any object that its keys do not verify, and the node
/// serves; a checkpoint of the tenant's own key puts it right.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_version_1_reference_signed_by_a_source_key_is_refused() {
    for past_the_head in [false, true] {
        let Some(db) = Db::new("a_version_1_reference_signed_by_a_source_key_is_refused").await
        else {
            return;
        };
        let (reference, _sink, url) = Reference::start().await;
        db.finished(&url).await;
        let source = new_key();
        let copy =
            attenuo_token::Issuer::from_pem(source.config().clone(), &source.private_key_pem())
                .unwrap();
        let marker = db.import_gamma_from(copy).await;
        let a = db.start_with("a", &url, false).await.expect("a starts");
        assert!(matches!(a.tick().await, Role::Leader { .. }));
        assert!(a.eventually_serving().await.is_some());
        let own = new_key();
        db.write_tenant("gamma", "");
        db.write_key("gamma", &own);
        reload_tenants_on(&a).await.expect("the tenants reload");
        served_on(&a, &marker).await;
        let gamma = attenuo_core::TenantId::parse("gamma").unwrap();
        let trust = a.state().unscoped_audit().chain_trust(&gamma);
        assert!(
            trust.kids().any(|k| k == source.key_id()),
            "the source's key counts for the imported section"
        );
        let b = db.start_with("b", &url, false).await.expect("b starts");
        assert_eq!(b.tick().await, Role::Standby);

        let (seq, hash) = if past_the_head {
            (marker.source_head_seq + 100, "ab".repeat(32))
        } else {
            (marker.source_head_seq, marker.source_head_hash.clone())
        };
        let version_1 = attenuo_audit::ChainRef::default_chain();
        reference.plant_as("gamma", &version_1, &source, seq, &hash);
        drop(a);
        db.run_out();
        assert!(matches!(b.tick().await, Role::Leader { .. }));
        assert!(b.eventually_serving().await.is_some(), "{past_the_head}");
        assert_eq!(b.state().leadership.rollback_detected(), None);
        let (code, _) = held_on(&b).expect("gamma is held");
        assert_eq!(code, "tenant_chain_unjudged", "{past_the_head}");
        assert_eq!(chain_signer(&b, "gamma"), None);

        let head = chain_head_on(&b, "gamma").await;
        reference.plant_at("gamma", &own, head.seq, &head.entry_hash);
        reload_tenants_on(&b).await.expect("the tenants reload");
        assert_eq!(held_on(&b), None, "{past_the_head}");
        assert_eq!(chain_signer(&b, "gamma"), Some(own.key_id()));
    }
}

/// The store bounds the entries of a record of the digests in force, and each tenant takes two
/// or three of them. A tenants reload whose record would not fit is refused whole: the tenants in
/// force stay, nothing is dropped from the record, and the answer says that there are too many
/// tenants and what makes room. A tenant that is disabled still takes room; its name retired
/// does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_whose_digests_do_not_fit_the_record_is_refused_whole() {
    let Some(db) = Db::new("a_reload_whose_digests_do_not_fit_the_record_is_refused_whole").await
    else {
        return;
    };
    let url = String::new();
    let name = |n: usize| format!("tenant-{n:03}");
    db.write_tenant(&name(0), "");
    let a = db.start_with("a", &url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let recorded = || async { newest_in_force(&db).await.entries.unwrap() };
    let served = |n: usize| {
        let t = attenuo_core::TenantId::parse(&name(n)).unwrap();
        a.state().tenants().routable(&t).is_some()
    };
    // Two tenants, and the last keys of so many that are gone that there is room for one entry
    // more.
    let max = attenuo_audit::IN_FORCE_ENTRIES_MAX;
    let fit = 2;
    let gone = (0..max - 5).map(|n| (format!("gone-{n:05}"), "a digest".to_owned()));
    let kept = &a.state().leadership.kept_keys;
    kept.lock().unwrap().last.extend(gone);
    db.write_tenant(&name(1), "");
    db.write_key(&name(1), &new_key());
    reload_tenants_on(&a).await.unwrap();
    let full = recorded().await;
    assert_eq!(full.len(), max - 1);
    assert!((0..fit).all(served));

    db.write_tenant(&name(fit), "");
    db.write_key(&name(fit), &new_key());
    let e = reload_tenants_on(&a).await.unwrap_err();
    assert_eq!(e.stable_code(), "cluster_in_force_unrecorded", "{e:?}");
    assert!(e.detail.contains("too many tenants"), "{e:?}");
    assert!(e.detail.contains("name is retired"), "{e:?}");
    assert!(recorded().await == full, "nothing in force is dropped");
    assert!((0..fit).all(served) && !served(fit));

    // Without it, one is disabled: its last keys stay in the record, and it does not fit yet.
    let extra = db.tenants().join(name(fit));
    std::fs::rename(&extra, db.dir.path().join("aside")).unwrap();
    db.write_tenant(&name(1), "enabled = false\n");
    reload_tenants_on(&a).await.unwrap();
    let off = recorded().await;
    assert_eq!(off.len(), max);
    std::fs::rename(db.dir.path().join("aside"), &extra).unwrap();
    let e = reload_tenants_on(&a).await.unwrap_err();
    assert_eq!(e.stable_code(), "cluster_in_force_unrecorded", "{e:?}");
    assert!(recorded().await == off);

    // Its name retired, there is room for another.
    retire_unsigned_on(&a, &name(1)).await.unwrap();
    std::fs::remove_dir_all(db.tenants().join(name(1))).unwrap();
    reload_tenants_on(&a).await.unwrap();
    assert!(served(fit));
    assert_eq!(recorded().await.len(), max - 1);
}

/// `node`, with tenancy on, takes the lead at `epoch` over a store a server without tenancy
/// led before, and finishes the enable. Its files hold sets the last leader did not enforce
/// (the tenants, the guard, the platform's keys), so its takeover is refused until the
/// operator accepts them, as for any set.
async fn first_lead_with_tenancy(node: &Node, epoch: u64) {
    assert_eq!(node.tick().await, Role::Leader { epoch });
    assert_eq!(
        node.ready().await,
        None,
        "the new sets are not accepted yet"
    );
    let leadership = &node.state().leadership;
    let refused = leadership
        .refused_override()
        .expect("the takeover is refused for its digests");
    leadership.accept_cluster_digests(&refused.value()).unwrap();
    assert!(
        node.eventually_serving().await.is_some(),
        "{:?}",
        leadership.takeover_failures()
    );
    assert_eq!(tenancy_of(node), "enabled");
}

/// The drift gauges that are 1 on `node`, by set.
fn drift_gauges(node: &Node) -> Vec<String> {
    let rendered = node.state().metrics.render();
    rendered
        .lines()
        .filter_map(|l| l.strip_prefix("attenuo_cluster_digest_drift{set=\""))
        .filter_map(|l| l.strip_suffix("\"} 1"))
        .map(str::to_owned)
        .collect()
}

/// `node`'s row in `cluster_nodes` and its `GET /admin/cluster` say the same of the digests in
/// force: `verified`, and `drift`.
async fn reports(db: &Db, node: &Node, what: &str, verified: Value, drift: &[&str]) {
    let report = ends(db.report_of(node)).await;
    assert_eq!(report["in_force_verified"], verified, "{what}: {report}");
    assert_eq!(report["drift"], json!(drift), "{what}: {report}");
    let body = ends(route_of(node)).await;
    assert_eq!(body["in_force"]["verified"], verified, "{what}: {body}");
    assert_eq!(body["drift"], json!(drift), "{what}: {body}");
}

/// The sets of a node with tenancy on and the tenant `acme` that differ from what a leader
/// without tenancy recorded with the same files.
const NEW_WITH_TENANCY: [&str; 6] = [
    "operators",
    "guard",
    "platform-keys",
    // The `[tenancy]` settings: shown, and no reason to refuse a takeover.
    "config",
    "tenant:acme",
    "tenant-keys:acme",
];

/// A cluster that served without tenancy, its store marked by the command: the leader `a`,
/// which finished turning tenancy on, and the standby `b`, which started before that and
/// reported before it too.
async fn enabled_under_a_standby(db: &Db) -> (Node, Node) {
    db.write_tenant("acme", "display_name = \"Acme\"\n");
    let older = db.start_as("older", "", false, false).await.unwrap();
    assert_eq!(older.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(older.ready().await, Some(1));
    drop(older);
    db.run_out();
    db.enable_now().await;
    let a = db.start_with("a", "", false).await.expect("a starts");
    let b = db.start_with("b", "", false).await.expect("b starts");
    // The store waits for its first leader. The record of the digests in force is the one the
    // marker names: it verifies, and only the sets that tenancy adds or changes differ.
    assert_eq!(tenancy_of(&b), "pending");
    reports(db, &b, "pending", json!(true), &NEW_WITH_TENANCY).await;
    // `a` gives the lease up until its files are accepted: `b` does not take it meanwhile.
    b.state().leadership.pause_ticks(true);
    first_lead_with_tenancy(&a, 2).await;
    b.state().leadership.pause_ticks(false);
    assert_eq!(b.tick().await, Role::Standby);
    (a, b)
}

/// A standby that started before the leader finished turning tenancy on judges the record of
/// the digests in force as its takeover would: the leader signs it with the platform key,
/// which the standby has in its files and not in memory. The same files are no drift. Its
/// report puts nothing in force, and it takes over as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_started_before_the_enable_finished_shows_no_false_drift() {
    let Some(db) =
        Db::new("a_standby_started_before_the_enable_finished_shows_no_false_drift").await
    else {
        return;
    };
    let (a, b) = enabled_under_a_standby(&db).await;
    let platform = attenuo_core::TenantId::platform();
    let signer = |node: &Node| node.state().unscoped_audit().chain_signer_kid(&platform);
    let kid = signer(&a).expect("a signs the platform chain");
    assert_eq!(newest_in_force(&db).await.kid, kid);
    reports(&db, &a, "the leader", json!(true), &[]).await;
    reports(&db, &b, "the standby", json!(true), &[]).await;
    assert_eq!(drift_gauges(&b), Vec::<String>::new());
    // A set that differs is named, and no other.
    db.write_tenant("acme", "display_name = \"Other\"\n");
    reports(&db, &b, "another file", json!(true), &["tenant:acme"]).await;
    assert_eq!(drift_gauges(&b), ["tenants"]);
    db.write_tenant("acme", "display_name = \"Acme\"\n");
    // The leader rotates the platform key: the standby's files have the new one too.
    let kid = rotate_platform_key(&db, &a, 1);
    let body = reload_platform_keys_on(&a).await.expect("reloaded");
    assert_eq!(body["changed"], true, "{body}");
    reload_tenants_on(&a).await.expect("reloaded");
    assert_eq!(newest_in_force(&db).await.kid, kid);
    reports(&db, &b, "after a rotation", json!(true), &[]).await;
    late_platform_key_files(&db, &b).await;
    reports(&db, &b, "the files answer again", json!(true), &[]).await;
    // What the reports read is in force nowhere.
    let chain = b.state().platform_chain();
    assert!(!chain.is_enabled());
    assert_eq!(chain.store_state().number(), Some(1), "as at its start");
    assert_eq!(signer(&b), None);
    assert!(!chain.holds_key());
    assert!(b.state().platform_records().is_none());
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 3 });
    assert!(b.eventually_serving().await.is_some());
    assert!(b.state().platform_chain().is_enabled());
    assert_eq!(signer(&b), Some(kid));
    reports(&db, &b, "after its takeover", json!(true), &[]).await;
}

/// The same standby, which never held a platform key, with other platform key files than the
/// leader's, or with none: the record does not verify with what its files hold, its takeover
/// would be refused, and every set is drift.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_with_another_platform_key_still_shows_every_set_as_drift() {
    let Some(db) =
        Db::new("a_standby_with_another_platform_key_still_shows_every_set_as_drift").await
    else {
        return;
    };
    let (a, b) = enabled_under_a_standby(&db).await;
    let file = db.platform_key();
    let leaders = std::fs::read(&file).unwrap();
    for (what, other) in [
        ("another key", Some(new_key().private_key_pem())),
        ("no key", None),
    ] {
        match other {
            Some(pem) => std::fs::write(&file, pem).unwrap(),
            None => std::fs::remove_file(&file).unwrap(),
        }
        let report = db.report_of(&b).await;
        assert_eq!(
            report["in_force_verified"],
            json!(false),
            "{what}: {report}"
        );
        let every: Vec<String> = serde_json::from_value(report["drift"].clone()).unwrap();
        for set in ["keys", "agents", "platform-keys", "tenant:acme"] {
            assert!(every.iter().any(|s| s == set), "{what}: {report}");
        }
        let every: Vec<&str> = every.iter().map(String::as_str).collect();
        reports(&db, &b, what, json!(false), &every).await;
        std::fs::write(&file, &leaders).unwrap();
        reports(&db, &b, "the leader's key again", json!(true), &[]).await;
    }
    // A record signed with the `[issuer]` key that is not the one the marker names.
    record_with_the_issuer_key(&db, &a).await;
    let report = db.report_of(&b).await;
    assert_eq!(report["in_force_verified"], json!(false), "{report}");
    assert!(report["drift"].as_array().unwrap().len() >= 8, "{report}");
    // And its takeover is refused with another key.
    std::fs::write(&file, new_key().private_key_pem()).unwrap();
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 3 });
    assert_eq!(b.ready().await, None);
    b.refused_to_lead_for("platform_key_mismatch");
}

/// A store that waits for its first leader with tenancy: the `[issuer]` keys vouch for the one
/// record the marker names, in a node's report as in its takeover. An older record that they
/// signed is refused by both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_a_pending_store_a_report_counts_only_the_record_the_marker_names() {
    let test = "on_a_pending_store_a_report_counts_only_the_record_the_marker_names";
    let Some(db) = Db::new(test).await else {
        return;
    };
    db.write_tenant("acme", "display_name = \"Acme\"\n");
    let older = db.start_as("older", "", false, false).await.unwrap();
    assert_eq!(older.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(older.ready().await, Some(1));
    let first = newest_in_force(&db).await;
    record_with_the_issuer_key(&db, &older).await;
    let marked = newest_in_force(&db).await;
    assert!(marked.seq > first.seq);
    drop(older);
    db.run_out();
    db.enable_now().await;
    let b = db.start_with("b", "", false).await.expect("b starts");
    reports(&db, &b, "its record", json!(true), &NEW_WITH_TENANCY).await;
    db.admin
        .execute_batch(&format!(
            "SET session_replication_role = replica; \
             DELETE FROM cluster_in_force WHERE epoch = {} AND seq = {}; \
             SET session_replication_role = origin",
            marked.epoch, marked.seq
        ))
        .unwrap();
    assert_eq!(newest_in_force(&db).await.seq, first.seq);
    let report = db.report_of(&b).await;
    assert_eq!(report["in_force_verified"], json!(false), "{report}");
    let every: Vec<String> = serde_json::from_value(report["drift"].clone()).unwrap();
    assert!(every.iter().any(|s| s == "agents"), "{report}");
    let every: Vec<&str> = every.iter().map(String::as_str).collect();
    reports(&db, &b, "an older record", json!(false), &every).await;
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None);
    b.refused_to_lead_for("cluster_digest");
}

/// The record that the marker names was made without tenancy, so it has no entries. With a row
/// that someone added it does not count: the takeover that would finish turning tenancy on is
/// refused for every set. Once the row is gone it is refused only for those that tenancy brings,
/// which an operator accepts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn on_a_pending_store_an_added_row_refuses_the_record_the_marker_names() {
    let test = "on_a_pending_store_an_added_row_refuses_the_record_the_marker_names";
    let Some(db) = Db::new(test).await else {
        return;
    };
    db.write_tenant("acme", "display_name = \"Acme\"\n");
    let older = db.start_as("older", "", false, false).await.unwrap();
    assert_eq!(older.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(older.ready().await, Some(1));
    drop(older);
    db.run_out();
    db.enable_now().await;
    let sql = |sql: &str| db.admin.execute_batch(sql).unwrap();
    let b = db.start_with("b", "", false).await.expect("b starts");
    sql("INSERT INTO cluster_in_force_entries \
         SELECT 'tenant:acme', 'x', epoch, 1 FROM cluster_epoch");
    let report = db.report_of(&b).await;
    assert_eq!(report["in_force_verified"], json!(false), "{report}");
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None);
    b.refused_to_lead_for("policies");
    assert!(!b.state().platform_chain().is_enabled());
    sql("DELETE FROM cluster_in_force_entries");
    let report = db.report_of(&b).await;
    assert_eq!(report["in_force_verified"], json!(true), "{report}");
    let leadership = &b.state().leadership;
    let deadline = Instant::now() + Duration::from_secs(30);
    let last = loop {
        assert_eq!(b.ready().await, None);
        let last = leadership.takeover_failures().pop().unwrap();
        if !last.contains("policies") || Instant::now() > deadline {
            break last;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(last.contains("cluster_digest_mismatch"), "{last}");
    assert!(
        last.contains("guard") && !last.contains("policies"),
        "{last}"
    );
    let refused = leadership.refused_override().unwrap();
    leadership.accept_cluster_digests(&refused.value()).unwrap();
    assert!(b.eventually_serving().await.is_some());
}

/// Without tenancy no record has entries. A row that someone added makes the newest record not
/// count there too: a standby with the leader's files is refused, and leads once the row is
/// gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_added_row_refuses_the_takeover_of_a_node_without_tenancy() {
    let test = "an_added_row_refuses_the_takeover_of_a_node_without_tenancy";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let a = db.start_as("a", "", false, false).await.unwrap();
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let b = db.start_as("b", "", false, false).await.unwrap();
    assert_eq!(b.tick().await, Role::Standby);
    let sql = |sql: &str| db.admin.execute_batch(sql).unwrap();
    sql("INSERT INTO cluster_in_force_entries VALUES ('tenant:acme', 'x', 1, 1)");
    for node in [&a, &b] {
        let report = db.report_of(node).await;
        assert_eq!(report["in_force_verified"], json!(false), "{report}");
    }
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None, "served on a row nobody signed");
    let why = b.state().leadership.takeover_failures();
    assert!(why[0].starts_with("cluster_digest_mismatch"), "{why:?}");
    sql("DELETE FROM cluster_in_force_entries");
    assert!(b.eventually_serving().await.is_some());
}

/// The same standby when the store's tenancy state cannot be told. Not read in time, or the
/// store refuses its own marker: whether the record verifies is not known, and only the sets
/// that differ are drift. The store cannot be read: the node's row says nothing, the gauges
/// keep their value, and the route still answers with the rest. A leader asks for that state in
/// no report.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_that_cannot_read_the_tenancy_state_claims_nothing_of_the_record() {
    let test = "a_standby_that_cannot_read_the_tenancy_state_claims_nothing_of_the_record";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let (a, b) = enabled_under_a_standby(&db).await;
    let name = format!("cluster report: {}", crate::cluster_status::STORE_STATE);
    let both = [("Acme", vec![]), ("Other", vec!["tenant:acme"])];
    let unknown = async |what: &str| {
        for (acme, drift) in &both {
            db.write_tenant("acme", &format!("display_name = \"{acme}\"\n"));
            reports(&db, &b, what, Value::Null, drift).await;
        }
        db.write_tenant("acme", "display_name = \"Acme\"\n");
    };

    // Not read in time. The leader's reports ask nothing.
    b.state()
        .reload_reads
        .set_limit(&name, Duration::from_millis(100));
    let (held_a, held_b) = (hold(a.state(), &name), hold(b.state(), &name));
    unknown("late").await;
    held_b.began(1).await;
    reports(&db, &a, "the leader", json!(true), &[]).await;
    let asked = tokio::time::timeout(Duration::from_millis(100), held_a.began(1));
    assert!(asked.await.is_err(), "the leader read the store's state");
    drop((held_a, held_b));
    b.state()
        .reload_reads
        .set_limit("no such read", Duration::ZERO);
    reports(&db, &b, "in time", json!(true), &[]).await;

    // The marker is not one: the store refuses it.
    let marker = "SELECT value FROM audit_meta WHERE key = 'tenancy'";
    let good = db.admin.with_raw_tx(|tx| tx.value_text(marker)).unwrap();
    let set = |value: &str| {
        let value = value.replace('\'', "''");
        db.admin
            .execute_batch(&format!(
                "SET session_replication_role = replica; \
                 UPDATE audit_meta SET value = '{value}' WHERE key = 'tenancy'; \
                 SET session_replication_role = origin"
            ))
            .unwrap();
    };
    set("no marker");
    unknown("refused").await;
    // Rows that are not the ones the record signs: no key makes up for that, so the answer is
    // known without the store's state.
    let turn = "UPDATE cluster_in_force_entries SET digest = reverse(digest)";
    db.admin.execute_batch(turn).unwrap();
    let report = db.report_of(&b).await;
    assert_eq!(report["in_force_verified"], json!(false), "{report}");
    db.admin.execute_batch(turn).unwrap();
    unknown("refused, and the rows as they were").await;
    set(&good);

    // The store does not answer: the gauges stay, at 1 and at 0.
    db.write_tenant("acme", "display_name = \"Other\"\n");
    reports(&db, &b, "another file", json!(true), &["tenant:acme"]).await;
    db.write_tenant("acme", "display_name = \"Acme\"\n");
    let rename = |from: &str, to: &str| {
        db.admin
            .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
    };
    rename("chain_meta", "chain_meta_away");
    let report = db.report_of(&b).await;
    assert_eq!(report["drift"], Value::Null, "{report}");
    assert_eq!(report["in_force_verified"], Value::Null, "{report}");
    assert_eq!(drift_gauges(&b), ["tenants"]);
    let body = ends(route_of(&b)).await;
    assert_eq!(body["in_force"]["verified"], Value::Null, "{body}");
    assert_eq!(body["drift"], json!([]), "{body}");
    assert_eq!(body["lease"]["epoch"], json!(2), "{body}");
    rename("chain_meta_away", "chain_meta");
    reports(&db, &b, "again", json!(true), &[]).await;
    assert_eq!(drift_gauges(&b), Vec::<String>::new());
}

/// A start with tenancy on makes every check of the logins that a server's start makes: a
/// runtime login that may do more than the server needs, or a prune login that is the runtime
/// one, is refused, and the store stays pending.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_with_tenancy_on_checks_its_logins() {
    let Some(db) = Db::new("a_start_with_tenancy_on_checks_its_logins").await else {
        return;
    };
    db.enable_now().await;
    let good = db.config_of("a", "", false);
    let mut over = good.clone();
    over.store.url = Some(db.config.url.clone());
    over.store.password_file = None;
    over.store.password_env = Some("PGPASSWORD".into());
    let mut same = good.clone();
    same.store.prune_url = good.store.url.clone();
    same.store.prune_password_file = good.store.password_file.clone();
    for (what, says, cfg) in [
        ("a superuser", "superuser", over),
        ("one login for both", "attenuo_prune", same),
    ] {
        let e = tokio::task::spawn_blocking(move || AppState::from_config(&cfg).err())
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{what}: started"));
        let e = format!("{e:#}");
        assert!(e.contains(says), "{what}: {e}");
    }
    assert_eq!(db.count("SELECT count(*) FROM tenant_audit"), 0);
    let a = db.start_with("a", "", false).await.expect("a starts");
    assert_eq!(tenancy_of(&a), "pending");
}

/// What a server that runs can do to the marker with its own login: nothing. A pool opened from
/// the config of the node that leads, as the node opens its own, can neither write, change nor
/// delete a marker, nor lower the reader version. The store is as enabled as before, for the
/// node and for its next start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_login_of_a_running_server_cannot_change_the_tenancy_marker() {
    let test = "the_login_of_a_running_server_cannot_change_the_tenancy_marker";
    let Some(db) = Db::new(test).await else {
        return;
    };
    db.enable_now().await;
    let node = db.start_with("a", "", false).await.expect("a starts");
    assert_eq!(node.tick().await, Role::Leader { epoch: 1 });
    assert!(node.eventually_serving().await.is_some());
    assert_eq!(tenancy_of(&node), "enabled");
    let meta = || {
        let rows = "SELECT string_agg(key || '=' || value, ',' ORDER BY key) FROM audit_meta \
                    WHERE key IN ('tenancy', 'min_reader_version') OR key LIKE 'tenant_import:%'";
        db.admin.with_raw_tx(|tx| tx.value_text(rows)).unwrap()
    };
    let before = meta();
    assert!(before.contains("min_reader_version=2"), "{before}");

    let pool = db
        .config_of("a", "", false)
        .store
        .postgres_config()
        .unwrap();
    let pool = attenuo_audit::PostgresLeaseStore::open(&pool, &attenuo_audit::Fence::new());
    let pool = pool.unwrap();
    let who = pool
        .with_raw_tx(|tx| tx.value_text("SELECT current_user::text"))
        .unwrap();
    assert!(
        db.runtime.url.contains(&who),
        "not the server's login: {who}"
    );
    for (says, stmt) in [
        (
            "never changed",
            "UPDATE audit_meta SET value = '{}' WHERE key = 'tenancy'",
        ),
        (
            "never deleted or renamed",
            "UPDATE audit_meta SET key = 'other' WHERE key = 'tenancy'",
        ),
        (
            "permission denied",
            "DELETE FROM audit_meta WHERE key = 'tenancy'",
        ),
        (
            "written only by the schema's owner",
            "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:acme', '{}')",
        ),
        (
            "min_reader_version is changed by a migration",
            "UPDATE audit_meta SET value = '1' WHERE key = 'min_reader_version'",
        ),
    ] {
        let e = pool.execute_batch(stmt).unwrap_err().to_string();
        assert!(e.contains(says), "{stmt}: {e}");
    }
    assert_eq!(meta(), before);
    drop(node);
    db.run_out();
    let node = db.start_with("a", "", false).await.expect("a starts again");
    assert_eq!(tenancy_of(&node), "enabled");
}

/// The same with the store's enable finished: another node led with tenancy on while the
/// standby waited.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenancy_off_standby_refuses_to_take_over_an_enabled_store() {
    let Some(db) = Db::new("a_tenancy_off_standby_refuses_to_take_over_an_enabled_store").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start_as("a", &url, true, false).await.expect("a starts");
    let b = db.start_as("b", &url, true, false).await.expect("b starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    assert_eq!(b.tick().await, Role::Standby);
    b.state().leadership.pause_ticks(true);
    drop(a);
    db.run_out();
    db.enable_now().await;
    let c = db.start("c", &url).await.expect("c starts");
    first_lead_with_tenancy(&c, 2).await;
    drop(c);
    db.run_out();
    let rows = |db: &Db| {
        (
            db.count("SELECT count(*) FROM audit"),
            db.count("SELECT count(*) FROM tenant_audit"),
        )
    };
    let before = rows(&db);
    assert!(matches!(b.tick().await, Role::Leader { .. }));
    assert_eq!(
        b.ready().await,
        None,
        "a node with tenancy off served an enabled store"
    );
    b.refused_to_lead_for(super::platform::TENANCY_REQUIRED_BY_STORE);
    assert_eq!(rows(&db), before, "nothing written");
}

/// A server without tenancy does not start on a store pending or enabled for it, whoever
/// leads: a real start, through the runtime login.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_with_tenancy_off_refuses_a_pending_and_an_enabled_store() {
    let Some(db) = Db::new("a_start_with_tenancy_off_refuses_a_pending_and_an_enabled_store").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let refused = |r: anyhow::Result<Node>| {
        let e = format!("{:#}", r.err().expect("refused"));
        assert!(
            e.contains(super::platform::TENANCY_REQUIRED_BY_STORE),
            "{e}"
        );
        assert!(e.contains("attenuo store enable-tenancy"), "{e}");
    };
    db.enable_now().await;
    refused(db.start_as("off", &url, true, false).await);
    assert_eq!(db.count("SELECT count(*) FROM tenant_audit"), 0);
    assert!(!db.platform_key().exists());
    let a = db.start("a", &url).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    assert_eq!(tenancy_of(&a), "enabled");
    refused(db.start_as("off", &url, true, false).await);
}

impl Db {
    /// The (seq, tool, decision, reason) of each record of the default chain, in order.
    fn default_records(&self) -> String {
        self.admin
            .with_raw_tx(|tx| {
                tx.value_text(
                    "SELECT coalesce(string_agg(concat_ws(' ', seq, tool, \
                     record_json::jsonb ->> 'decision', record_json::jsonb ->> 'reason'), E'\n' \
                     ORDER BY seq), '') FROM audit",
                )
            })
            .unwrap()
    }

    /// Each table of the schema with its number of rows.
    fn table_rows(&self) -> String {
        self.admin
            .with_raw_tx(|tx| {
                tx.value_text(
                    "SELECT string_agg(t.tablename || ' ' || (xpath('/row/n/text()', \
                     query_to_xml(format('SELECT count(*) AS n FROM %I.%I', t.schemaname, \
                     t.tablename), false, true, '')))[1]::text, E'\n' ORDER BY t.tablename) \
                     FROM pg_tables t WHERE t.schemaname = current_schema()",
                )
            })
            .unwrap()
    }
}

/// The node's `/readyz`, without a credential, in process.
async fn readyz_of(node: &Node, cfg: &Config) -> (u16, Value) {
    use tower::ServiceExt as _;
    let app = crate::router(Arc::clone(node.state()), Vec::new(), cfg);
    let req = axum::http::Request::builder()
        .uri("/readyz")
        .body(axum::body::Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// A server without tenancy on a Postgres store never enabled for it starts, waits and takes
/// over as before the rules ran on every start: held against nodes with no rules at all, the
/// leader and the standby answer the same `/readyz`, have the same metric series, and the
/// store holds the same rows and records.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_without_tenancy_on_a_store_never_enabled_is_as_before() {
    let mut seen = Vec::new();
    for rules in [true, false] {
        let Some(db) =
            Db::new("a_node_without_tenancy_on_a_store_never_enabled_is_as_before").await
        else {
            return;
        };
        let (reference, _sink, url) = Reference::start().await;
        let mut shown = Vec::new();
        let start = |name: &'static str| {
            let (db, url) = (&db, &url);
            async move {
                if rules {
                    db.start_as(name, url, true, false).await
                } else {
                    db.start_without_rules(name, url).await
                }
                .expect("starts")
            }
        };
        let a = start("a").await;
        let b = start("b").await;
        for n in [&a, &b] {
            assert_eq!(n.state().store_rules().is_some(), rules);
            let check = n.state().leadership.full_check().expect("a full check");
            assert!(!check.loads_a_platform_key(), "there is no platform key");
        }
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(a.ready().await, Some(1));
        assert_eq!(b.tick().await, Role::Standby);
        let cfg = Config::load(&db.dir.path().join("attenuo-a.toml")).unwrap();
        let show = |n: &Node| {
            n.state()
                .metrics
                .render()
                .lines()
                .filter(|l| l.starts_with("# TYPE "))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        shown.push((show(&b), readyz_of(&b, &cfg).await));
        b.state().leadership.pause_ticks(true);
        drop(a);
        db.run_out();
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
        assert!(b.eventually_serving().await.is_some());
        shown.push((show(&b), readyz_of(&b, &cfg).await));
        let held = (db.default_records(), db.table_rows());
        assert!(held.0.contains(attenuo_audit::PROMOTE_TOOL), "{}", held.0);
        assert!(!db.platform_key().exists());
        // The sink is asked for the default chain's reference only.
        assert_eq!(*reference.asked.lock().unwrap(), [None].into());
        seen.push((shown, held));
    }
    let (with, without) = (&seen[0], &seen[1]);
    for (i, node) in ["the standby", "the new leader"].iter().enumerate() {
        assert_eq!(with.0[i].0, without.0[i].0, "{node}: the metrics");
        assert_eq!(with.0[i].1, without.0[i].1, "{node}: /readyz");
        assert!(with.0[i].1 .1["checks"].get("platform_chain").is_none());
    }
    assert_eq!(with.1 .0, without.1 .0, "the records");
    assert_eq!(with.1 .1, without.1 .1, "the rows of each table");
}

/// The rules fail closed on Postgres too: a store that does not answer the read of its
/// tenancy is not taken for one never enabled. A start is refused, and a standby that
/// started before steps down at its takeover.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_whose_tenancy_cannot_be_read_is_not_served() {
    let Some(db) = Db::new("a_store_whose_tenancy_cannot_be_read_is_not_served").await else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let b = db.start_as("b", &url, true, false).await.expect("b starts");
    b.state().leadership.pause_ticks(true);
    db.admin
        .execute_batch("REVOKE SELECT ON tenant_audit_anchors FROM attenuo_runtime")
        .unwrap();
    let e = format!(
        "{:#}",
        db.start_as("c", &url, true, false)
            .await
            .err()
            .expect("refused")
    );
    assert!(e.contains("tenant_audit_anchors"), "{e}");
    assert_eq!(b.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.ready().await, None, "served a store it could not read");
    b.refused_to_lead_for("tenant_audit_anchors");
    assert_eq!(db.count("SELECT count(*) FROM audit"), 0);
    // The read answers again: the next takeover serves.
    db.admin
        .execute_batch("GRANT SELECT ON tenant_audit_anchors TO attenuo_runtime")
        .unwrap();
    b.state().leadership.pause_ticks(false);
    assert!(b.eventually_serving().await.is_some());
}

impl Db {
    /// Every table of the schema as it is now, into the schema `<schema>_bak`.
    fn back_up(&self) {
        self.admin
            .execute_batch(&format!(
                "CREATE SCHEMA {s}_bak; DO $$ DECLARE t text; BEGIN \
                 FOR t IN SELECT tablename FROM pg_tables WHERE schemaname = '{s}' LOOP \
                 EXECUTE format('CREATE TABLE {s}_bak.%I AS TABLE {s}.%I', t, t); \
                 END LOOP; END $$",
                s = self.config.schema
            ))
            .unwrap();
    }

    /// Every table as [`back_up`](Self::back_up) left it, as a restore of a backup writes it:
    /// with no trigger and no foreign key run.
    fn restore(&self) {
        self.admin
            .execute_batch(&format!(
                "DO $$ DECLARE t text; cols text; BEGIN \
                 PERFORM set_config('session_replication_role', 'replica', true); \
                 SELECT string_agg(format('{s}.%I', tablename), ', ') INTO t \
                 FROM pg_tables WHERE schemaname = '{s}'; \
                 EXECUTE 'TRUNCATE ' || t; \
                 FOR t IN SELECT tablename FROM pg_tables WHERE schemaname = '{s}' LOOP \
                 SELECT string_agg(quote_ident(column_name), ', ') INTO cols \
                 FROM information_schema.columns WHERE table_schema = '{s}' \
                 AND table_name = t AND is_generated = 'NEVER'; \
                 EXECUTE format('INSERT INTO {s}.%I (%s) OVERRIDING SYSTEM VALUE \
                 SELECT %s FROM {s}_bak.%I', t, cols, cols, t); \
                 END LOOP; END $$; DROP SCHEMA {s}_bak CASCADE",
                s = self.config.schema
            ))
            .unwrap();
    }
}

/// A backup made before the command, put back after the store was enabled and served. With a
/// reference in the sink the start finds what was lost: the newest checkpoint of the default
/// chain there is past its head. A server without tenancy is refused like one with it, so an
/// old backup does not bring back a store "never enabled" unseen.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restoring_a_pre_enable_backup_with_a_sink_reference_refuses_the_start() {
    let Some(db) =
        Db::new("restoring_a_pre_enable_backup_with_a_sink_reference_refuses_the_start").await
    else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    let a = db.start_as("a", &url, true, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    drop(a);
    db.run_out();
    db.back_up();
    db.enable_now().await;
    let a = db.start("a", &url).await.expect("a starts with tenancy");
    first_lead_with_tenancy(&a, 2).await;
    // The sink's newest checkpoint of the default chain: over the head the enable gave it.
    let seq = db.count("SELECT max(seq) FROM audit");
    let hash = db
        .admin
        .with_raw_tx(|tx| {
            tx.value_text("SELECT entry_hash::text FROM audit ORDER BY seq DESC LIMIT 1")
        })
        .unwrap();
    let issuer = attenuo_token::Issuer::from_pem(
        crate::state::issuer_config(a.state().tenancy().unwrap().platform()).unwrap(),
        &std::fs::read_to_string(db.dir.path().join("k1.pem")).unwrap(),
    )
    .unwrap();
    let newest = attenuo_audit::Checkpoint::sign_in(
        &issuer.detached_signer(),
        &attenuo_audit::ChainRef::default_chain(),
        u64::try_from(seq).unwrap(),
        &hash,
        time::OffsetDateTime::now_utc(),
    )
    .unwrap();
    let line = attenuo_audit::ShippedCheckpoint::new(&newest, None).to_canonical_json();
    reference.got.lock().unwrap().push(line.into());
    drop(a);
    db.run_out();
    // The store as it is passes the check.
    drop(db.start("b", &url).await.expect("nothing lost yet"));

    db.run_out();
    db.restore();
    assert!(db.count("SELECT max(seq) FROM audit") < seq);
    for tenancy_on in [false, true] {
        let e = db.start_as("c", &url, true, tenancy_on).await;
        let e = format!("{:#}", e.err().expect("refused"));
        assert!(
            e.contains(crate::rollback::ROLLBACK_DETECTED)
                || (tenancy_on && e.contains(super::platform::TENANCY_STORE_NOT_ENABLED)),
            "tenancy {tenancy_on}: {e}"
        );
    }
}

/// The same with no reference: the store is one never enabled for tenancy. A server without
/// tenancy starts and leads on it; one with tenancy refuses it until the command ran again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restoring_a_pre_enable_backup_without_a_sink_is_a_store_not_enabled() {
    let Some(db) =
        Db::new("restoring_a_pre_enable_backup_without_a_sink_is_a_store_not_enabled").await
    else {
        return;
    };
    let a = db.start_as("a", "", false, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    drop(a);
    db.run_out();
    db.back_up();
    db.enable_now().await;
    let a = db.start_with("a", "", false).await.expect("a starts");
    first_lead_with_tenancy(&a, 2).await;
    drop(a);
    db.run_out();
    db.restore();
    let e = db.start_with("b", "", false).await.err().expect("refused");
    let e = format!("{e:#}");
    assert!(
        e.contains(super::platform::TENANCY_STORE_NOT_ENABLED),
        "{e}"
    );
    let b = db.start_as("b", "", false, false).await.expect("b starts");
    assert_eq!(db.count("SELECT count(*) FROM tenant_audit"), 0);
    assert!(matches!(b.tick().await, Role::Leader { .. }));
    assert!(b.eventually_serving().await.is_some());
}

/// What `node` shows of the platform chain: the gauge and `/readyz` with its status.
async fn chain_shown(node: &Node, base: Option<&str>) -> (Option<u8>, u16, Value) {
    let gauge = node.state().metrics.render().lines().find_map(|l| {
        l.strip_prefix("attenuo_tenancy_store_state ")
            .map(|n| n.parse().unwrap())
    });
    let (status, body) = match base {
        // The leader's read of the head needs the term of a request of its real server.
        Some(base) => get_from(base, "/readyz", "none").await,
        None => {
            let cfg = Config::from_toml("").unwrap();
            readyz_of(node, &cfg).await
        }
    };
    (gauge, status, body["checks"]["platform_chain"].clone())
}

/// A node that could not make the platform key a pending store needs stays not ready
/// (`nokey`) while it waits: a rollback check that finds the store still waiting for the key
/// does not clear it. Once the key can be made, its next takeover makes it and serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_could_not_be_made_shows_until_a_takeover_makes_it() {
    let Some(db) = Db::new("a_key_that_could_not_be_made_shows_until_a_takeover_makes_it").await
    else {
        return;
    };
    let (_reference, _sink, url) = Reference::start().await;
    let b = db.start_with("b", &url, false).await.expect("b starts");
    b.state().leadership.pause_ticks(true);
    // The volume of the keys directory is not there: its link names nothing.
    let keys = db.platform_key().ancestors().nth(2).unwrap().to_owned();
    let volume = db.dir.path().join("volume");
    std::fs::rename(&keys, &volume).unwrap();
    std::os::unix::fs::symlink(db.dir.path().join("not-mounted"), &keys).unwrap();
    assert_eq!(b.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.ready().await, None);
    b.refused_to_lead_for(super::platform::PLATFORM_KEY_UNAVAILABLE);
    let nokey = (Some(1), 503, json!("nokey"));
    assert_eq!(chain_shown(&b, None).await, nokey);
    b.reopen_lease().await;
    let checked = b.try_tick().await;
    assert!(checked.is_ok(), "{checked:?}");
    assert_eq!(chain_shown(&b, None).await, nokey);

    std::fs::remove_file(&keys).unwrap();
    std::fs::rename(&volume, &keys).unwrap();
    b.state().leadership.pause_ticks(false);
    assert!(b.eventually_serving().await.is_some());
    assert!(b.state().platform_chain().trouble().is_none());
    assert_eq!(chain_shown(&b, None).await.0, Some(2));
}

/// Hold every read and every making of the platform chain's key on `node` after the first
/// `passed` of them until the answer is dropped, each with a limit of 300 ms (a held one blocks
/// its thread, so the clock cannot be paused).
fn hold_platform_key(node: &Node, passed: usize) -> std::sync::mpsc::Sender<()> {
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = std::sync::Mutex::new(held);
    let began = std::sync::atomic::AtomicUsize::new(0);
    let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
        let order = std::sync::atomic::Ordering::SeqCst;
        if name == attenuo_core::tenant::PLATFORM && began.fetch_add(1, order) >= passed {
            let _ = held.lock().unwrap().recv();
        }
    });
    let tenancy = node.state().tenancy().unwrap();
    *tenancy.before_key_read.lock().unwrap() = Some(hook);
    node.state().reload_reads.set_limit(
        crate::reload_reads::PLATFORM_KEYS_AT_TAKEOVER,
        Duration::from_millis(300),
    );
    release
}

/// The platform chain's key has a limit at a takeover, and where the full rollback check reads
/// the one it lacks on the thread that keeps the lease: with a disk that does not answer both
/// end, the node does not lead (`platform_key_unavailable`), and it leads once the disk answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_platform_key_that_hangs_holds_neither_a_takeover_nor_the_rollback_check() {
    let Some(db) =
        Db::new("a_platform_key_that_hangs_holds_neither_a_takeover_nor_the_rollback_check").await
    else {
        return;
    };
    let in_time = Duration::from_secs(30);
    let late = "not done within 0.3 s";
    let (_reference, _sink, url) = Reference::start().await;
    let a = db.start("a", &url).await.expect("a starts");
    let b = db.start("b", &url).await.expect("b starts");
    b.state().leadership.pause_ticks(true);

    // The takeover that makes the key: the reads before it answer that there is none.
    let release = hold_platform_key(&a, 2);
    a.state().leadership.pause_ticks(true);
    let took = tokio::time::timeout(in_time, async {
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        a.ready().await
    });
    assert_eq!(took.await.expect("a takeover waits for a key"), None);
    a.refused_to_lead_for(super::platform::PLATFORM_KEY_UNAVAILABLE);
    a.refused_to_lead_for(late);
    drop(release);
    a.state().reload_reads.all_ended().await;
    a.state().leadership.pause_ticks(false);
    let serving = tokio::time::timeout(in_time, a.eventually_serving()).await;
    assert!(serving.unwrap().is_some());

    // The check of the node that holds no key: as often as it is made, and no more reads hang
    // than of one file.
    let release = hold_platform_key(&b, 0);
    let load = || {
        let state = Arc::clone(b.state());
        let load = move || crate::tenancy::platform::load_missing_key(&state);
        tokio::time::timeout(in_time, tokio::task::spawn_blocking(load))
    };
    for _ in 0..crate::reload_reads::MAX_UNENDED {
        let read = load().await.expect("the check waits for a key");
        let e = read.unwrap().unwrap_err();
        assert!(e.contains(super::platform::PLATFORM_KEY_UNAVAILABLE), "{e}");
        assert!(e.contains(late), "{e}");
    }
    let e = load().await.unwrap().unwrap().unwrap_err();
    assert!(e.contains("8 earlier reads have not ended"), "{e}");
    drop(release);
    b.state().reload_reads.all_ended().await;
    load().await.unwrap().unwrap().unwrap();
    let platform = attenuo_core::TenantId::platform();
    let signer = |node: &Node| node.state().unscoped_audit().chain_signer_kid(&platform);
    assert!(signer(&b).is_some());
    assert_eq!(signer(&b), signer(&a));

    // The check that reads it again, for a checkpoint the key of this node does not verify.
    let release = hold_platform_key(&b, 0);
    let again = |when| {
        let state = Arc::clone(b.state());
        let read = move || crate::tenancy::platform::read_keys_again(&state, when);
        tokio::time::timeout(in_time, tokio::task::spawn_blocking(read))
    };
    use crate::rollback::When;
    for when in [When::Takeover, When::Reconnect] {
        let read = again(when).await.expect("the check waits for a key");
        let e = read.unwrap().expect_err("the read hangs");
        assert!(e.contains(late), "{e}");
    }
    drop(release);
    b.state().reload_reads.all_ended().await;
    let read = again(When::Reconnect).await.unwrap().unwrap().unwrap();
    assert!(read.kids().any(|kid| Some(kid) == signer(&a).as_deref()));

    // The takeover that reads it.
    let release = hold_platform_key(&b, 0);
    a.state().leadership.pause_ticks(true);
    db.run_out();
    let took = tokio::time::timeout(in_time, async {
        assert!(matches!(b.tick().await, Role::Leader { .. }));
        b.ready().await
    });
    assert_eq!(took.await.expect("a takeover waits for a key"), None);
    b.refused_to_lead_for(late);
    drop(release);
    b.state().reload_reads.all_ended().await;
    b.state().leadership.pause_ticks(false);
    let serving = tokio::time::timeout(in_time, b.eventually_serving()).await;
    assert!(serving.unwrap().is_some());
}

/// On Postgres, with tenancy on, the gauge and `/readyz` follow the platform chain: a standby
/// of a pending store is `1`, `pending` and ready; the leader that finished the step is `2`
/// and `ok`, read under the term of the request; a standby whose platform key is gone at its
/// takeover is not ready with `nokey`, and with a newest checkpoint its keys cannot verify
/// with `unjudged`; and `ok` again once a takeover went through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readyz_and_the_metrics_follow_the_platform_chain_on_postgres() {
    let Some(db) = Db::new("readyz_and_the_metrics_follow_the_platform_chain_on_postgres").await
    else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    let a = db.start_with("a", &url, false).await.expect("a starts");
    let b = db.start_with("b", &url, false).await.expect("b starts");
    b.state().leadership.pause_ticks(true);
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(
        chain_shown(&b, None).await,
        (Some(1), 200, json!("pending"))
    );

    // b, which holds no key yet, finds one it cannot read when it opens its lease's connection
    // again; once the file is gone the store needs none, and b is ready as before.
    std::fs::create_dir_all(db.platform_key().parent().unwrap()).unwrap();
    std::fs::write(db.platform_key(), "no key").unwrap();
    b.reopen_lease().await;
    assert!(b.try_tick().await.is_err());
    assert_eq!(chain_shown(&b, None).await, (Some(1), 503, json!("nokey")));
    std::fs::remove_file(db.platform_key()).unwrap();
    b.reopen_lease().await;
    assert_eq!(b.try_tick().await.unwrap(), Role::Standby);
    assert_eq!(
        chain_shown(&b, None).await,
        (Some(1), 200, json!("pending"))
    );

    // A checkpoint in the sink of a chain the store does not hold: it is the chain that b
    // cannot judge, and no key of b is missing.
    reference.plant(attenuo_core::tenant::PLATFORM, &new_key(), 13);
    b.reopen_lease().await;
    assert!(b.try_tick().await.is_err());
    assert_eq!(
        chain_shown(&b, None).await,
        (Some(1), 503, json!("unjudged"))
    );
    reference.planted.lock().unwrap().clear();
    b.reopen_lease().await;
    assert_eq!(b.try_tick().await.unwrap(), Role::Standby);
    assert_eq!(
        chain_shown(&b, None).await,
        (Some(1), 200, json!("pending"))
    );
    assert_eq!(a.ready().await, Some(1));

    let app = crate::router(
        Arc::clone(a.state()),
        Vec::new(),
        &Config::load(&db.dir.path().join("attenuo-a.toml")).unwrap(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(crate::listen::serve(
        listener,
        app,
        crate::listen::Transport::Plain,
        Duration::from_secs(10),
        async move {
            let _ = stopped.await;
        },
    ));
    assert_eq!(
        chain_shown(&a, Some(&base)).await,
        (Some(2), 200, json!("ok"))
    );
    stop.send(()).unwrap();
    server.await.unwrap();

    // The key goes; b tries to lead, and says why it cannot.
    let pem = std::fs::read_to_string(db.platform_key()).unwrap();
    std::fs::remove_file(db.platform_key()).unwrap();
    a.state().leadership.pause_ticks(true);
    drop(a);
    db.run_out();
    assert!(matches!(b.tick().await, Role::Leader { .. }));
    assert_eq!(b.ready().await, None);
    let shown = chain_shown(&b, None).await;
    assert_eq!((shown.1, shown.2), (503, json!("nokey")));

    // The key is back, and the sink's newest checkpoint is signed with a key b does not hold.
    std::fs::write(db.platform_key(), &pem).unwrap();
    let other = new_key();
    reference.plant(attenuo_core::tenant::PLATFORM, &other, 13);
    db.run_out();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let _ = b.try_tick().await;
        let _ = b.ready().await;
        let shown = chain_shown(&b, None).await;
        if shown.2 == json!("unjudged") {
            assert_eq!(shown.1, 503);
            break;
        }
        assert!(Instant::now() < deadline, "{shown:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Nothing is in the way any more: b leads, and is ready.
    reference.planted.lock().unwrap().clear();
    b.state().leadership.pause_ticks(false);
    assert!(b.eventually_serving().await.is_some());
    let shown = chain_shown(&b, None).await;
    assert_eq!(shown.0, Some(2));
    assert!(b.state().platform_chain().trouble().is_none());
}

/// A start with `[store] backend = "postgres"` takes `[admin_ui.scim]`, with every check of such a
/// start, and the node leads with the provider's token in force. A mistake in the section still
/// refuses it, and so does `[encryption]` beside it. On SQLite it is
/// `a_start_takes_the_section_and_says_that_it_is_experimental` in `scim_tests`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_takes_the_section_for_a_scim_provider() {
    let Some(db) = Db::new("a_start_takes_the_section_for_a_scim_provider").await else {
        return;
    };
    let mut cfg = db.config_of("a", "", false);
    cfg.tenancy = None;
    let secret = db.dir.path().join("console-secret");
    std::fs::write(&secret, "not used here").unwrap();
    std::fs::set_permissions(&secret, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    cfg.admin_ui = serde_json::from_value(json!({
        "enabled": true,
        "listen": "127.0.0.1:9101",
        "oidc": {
            "issuer": "https://idp.example",
            "client_id": "console",
            "client_secret_file": secret,
            "redirect_uri": "http://localhost:9101/admin/ui/callback",
            "roles": [{ "claim": "groups", "value": "admins", "role": "admin" }],
        },
        "scim": {
            "listen": "127.0.0.1:9104",
            "name": "idp",
            "join_claim": "oid",
            "unknown_accounts": "refuse",
            "tokens": [{ "token_sha256": crate::operators::token_sha256_hex("provider") }],
        },
    }))
    .unwrap();
    let start = |cfg: Config| async move {
        tokio::task::spawn_blocking(move || AppState::from_config(&cfg).map(Arc::new))
            .await
            .unwrap()
    };
    let refused = |state: anyhow::Result<Arc<AppState>>| format!("{:#}", state.err().unwrap());

    let mut sealed = cfg.clone();
    sealed.encryption = Some(serde_json::from_value(json!({ "backend": "file" })).unwrap());
    let e = refused(start(sealed).await);
    assert!(e.contains("[encryption]"), "{e}");
    let mut wrong = cfg.clone();
    wrong.admin_ui.scim.as_mut().unwrap().join_claim = "email".into();
    let e = refused(start(wrong).await);
    assert!(e.contains("join_claim = \"email\""), "{e}");

    let state = start(cfg).await.expect("a start with the section");
    crate::takeover::install(&state);
    let node = Node { state: Some(state) };
    assert!(node.eventually_serving().await.is_some());
    let scim = node
        .state()
        .console_scim()
        .expect("the section is in force");
    let now = node.state().now();
    assert_eq!(
        scim.tokens().check("provider", now),
        crate::console_scim::TokenCheck::Live
    );
}

/// A tenant's file with a policy file beside it.
const WITH_POLICIES: &str = "[policy]\npolicies_path = \"policies.cedar\"\n";

/// Put a policy file of `tenant` on the shared disk that differs with `mark`.
fn write_policies(db: &Db, tenant: &str, mark: &str) {
    let text = format!("@id(\"none\")\nforbid (principal, action, resource);\n// {mark}\n");
    std::fs::write(db.tenants().join(tenant).join("policies.cedar"), text).unwrap();
}

/// `POST /t/{tenant}/admin/policies/reload` on the leader `node`, in a task of its own, as a
/// request of the term it serves.
fn policies_reload_on(
    node: &Node,
    tenant: &'static str,
) -> tokio::task::JoinHandle<Result<Value, crate::error::ApiError>> {
    let state = Arc::clone(node.state());
    let (term, epoch) = state.leadership.serving().expect("the node serves");
    tokio::spawn(crate::cluster::scoped(
        Some(crate::cluster::Scope::Term { term, epoch }),
        async move {
            super::policy_reload::reload_tenant_policies(
                &state,
                tenant,
                crate::operators::AdminIdentity::legacy(),
            )
            .await
        },
    ))
}

/// Two tenants of a leader put new policies in force at the same moment, many times: each time
/// both changes are in force on the node and in the newest record of the digests in force, and
/// each chain has its record of each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_digests_in_force_hold_the_policies_of_tenants_that_reload_at_the_same_moment() {
    const ROUNDS: i64 = 25;
    let Some(db) =
        Db::new("the_digests_in_force_hold_the_policies_of_tenants_that_reload_at_the_same_moment")
            .await
    else {
        return;
    };
    let names = ["alpha", "beta"];
    for name in names {
        db.write_tenant(name, WITH_POLICIES);
        write_policies(&db, name, "first");
    }
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    a.state().tenancy().unwrap().reload.make_room_for(2);
    // The one that comes first takes its time, so the other comes while it swaps.
    *a.state()
        .tenancy()
        .unwrap()
        .before_policy_swap
        .lock()
        .unwrap() = Some(Arc::new(|_: &str| {
        std::thread::sleep(Duration::from_millis(20));
    }));
    for round in 0..ROUNDS {
        for name in names {
            write_policies(&db, name, &format!("round {round}"));
        }
        // Both at the last step before their record at the same time.
        let together = Meeting::default();
        let tenancy = a.state().tenancy().unwrap();
        *tenancy.before_files_check.lock().unwrap() =
            Some(Arc::new(move |_: &str| together.wait()));
        let both = names.map(|name| policies_reload_on(&a, name));
        let mut digests = Vec::new();
        for one in both {
            let answer = tokio::time::timeout(Meeting::ANSWER_LIMIT, one).await;
            let answer = answer.expect("in time").unwrap().unwrap();
            assert_eq!(answer["changed"], true, "{round}: {answer}");
            digests.push(answer["digest"].clone());
        }
        let in_memory = crate::cluster_status::in_memory(a.state());
        let recorded = in_force_on(&db).await;
        for (name, digest) in names.into_iter().zip(digests) {
            let set = format!("tenant:{name}");
            assert_eq!(json!(in_memory.0.get(&set)), digest, "{round}");
            assert_eq!(recorded[&set], digest, "{round}: {recorded}");
        }
    }
    for name in names {
        assert_eq!(
            db.count(&format!(
                "SELECT count(*) FROM tenant_audit WHERE tenant = '{name}' \
                 AND tool = '{}' AND decision = 'allow'",
                super::policy_reload::TOOL
            )),
            ROUNDS,
            "{name}"
        );
    }
}

/// The policy reloads of many tenants that come to record the digests in force while one record
/// is under way make one record for all of them, not one each: how long a reload of the platform
/// waits for them does not grow with their number.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_reloads_at_the_same_moment_share_one_record_of_the_digests_in_force() {
    let Some(db) =
        Db::new("policy_reloads_at_the_same_moment_share_one_record_of_the_digests_in_force").await
    else {
        return;
    };
    let names = ["alpha", "beta", "gamma", "delta", "epsilon"];
    for name in names {
        db.write_tenant(name, WITH_POLICIES);
        write_policies(&db, name, "first");
    }
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    a.state()
        .tenancy()
        .unwrap()
        .reload
        .make_room_for(names.len());
    let before = newest_in_force(&db).await.seq;
    for name in names {
        write_policies(&db, name, "second");
    }
    let asked = {
        let state = Arc::clone(a.state());
        move || {
            let asked = &state.leadership.in_force_asked;
            asked.load(std::sync::atomic::Ordering::SeqCst)
        }
    };
    let asked_before = asked();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let (taken, is_taken) = tokio::sync::oneshot::channel();
    let holder = std::thread::spawn({
        let state = Arc::clone(a.state());
        move || {
            let _under_way = state.leadership.in_force_lock.lock().unwrap();
            taken.send(()).unwrap();
            let _ = held.recv();
        }
    });
    is_taken.await.unwrap();
    let all = names.map(|name| policies_reload_on(&a, name));
    let from = Instant::now();
    while asked() < asked_before + names.len() as u64 {
        assert!(from.elapsed() < Duration::from_secs(60), "they never came");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(release);
    holder.join().unwrap();
    let mut digests = Vec::new();
    for one in all {
        digests.push(one.await.unwrap().unwrap()["digest"].clone());
    }
    let recorded = in_force_on(&db).await;
    for (name, digest) in names.into_iter().zip(digests) {
        assert_eq!(recorded[format!("tenant:{name}")], digest, "{recorded}");
    }
    assert_eq!(newest_in_force(&db).await.seq, before + 1, "one for all");

    // A change after that record has one of its own.
    write_policies(&db, "alpha", "third");
    let last = policies_reload_on(&a, "alpha").await.unwrap().unwrap();
    assert_eq!(in_force_on(&db).await["tenant:alpha"], last["digest"]);
    assert_eq!(newest_in_force(&db).await.seq, before + 2);
}

/// A leader with the tenants alpha and beta, which have room to reload their policies at the same
/// moment, and a changed policy file of each on the disk.
async fn two_with_changed_policies(db: &Db) -> Node {
    for name in ["alpha", "beta"] {
        db.write_tenant(name, WITH_POLICIES);
        write_policies(db, name, "first");
    }
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    a.state().tenancy().unwrap().reload.make_room_for(2);
    for name in ["alpha", "beta"] {
        write_policies(db, name, "second");
    }
    a
}

/// Wait until `n` changes in all have asked for a record of the digests in force on `node`.
async fn asked_for_a_record(node: &Node, n: u64) {
    let asked = &node.state().leadership.in_force_asked;
    let from = Instant::now();
    while asked.load(std::sync::atomic::Ordering::SeqCst) < n {
        assert!(from.elapsed() < Duration::from_secs(60), "they never came");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// What `reload` answered, which has to be that it put new policies in force.
async fn changed_by(
    reload: tokio::task::JoinHandle<Result<Value, crate::error::ApiError>>,
) -> Value {
    let answer = tokio::time::timeout(Duration::from_secs(60), reload).await;
    let answer = answer.expect("in time").unwrap().unwrap();
    assert_eq!(answer["changed"], true, "{answer}");
    answer
}

/// A policy reload that comes in force after the digests in force were read for a record, and
/// before that record is written, is not covered by it: it makes a record of its own. The count
/// of the changes that a record covers is read before the digests it holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_made_after_the_digests_were_read_has_a_record_of_its_own() {
    let Some(db) =
        Db::new("a_change_made_after_the_digests_were_read_has_a_record_of_its_own").await
    else {
        return;
    };
    let a = two_with_changed_policies(&db).await;
    let before = newest_in_force(&db).await.seq;
    let asked = &a.state().leadership.in_force_asked;
    let asked = asked.load(std::sync::atomic::Ordering::SeqCst);
    // The first record waits with its digests read.
    let (has_read, is_read) = tokio::sync::oneshot::channel::<()>();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let first = std::sync::Mutex::new(Some((has_read, held)));
    *a.state()
        .tenancy()
        .unwrap()
        .after_in_force_read
        .lock()
        .unwrap() = Some(Arc::new(move |_: &str| {
        let first = first.lock().unwrap().take();
        if let Some((has_read, held)) = first {
            let _ = has_read.send(());
            let _ = held.recv();
        }
    }));
    let alpha = policies_reload_on(&a, "alpha");
    let read = tokio::time::timeout(Duration::from_secs(60), is_read).await;
    read.expect("in time").unwrap();
    let beta = policies_reload_on(&a, "beta");
    asked_for_a_record(&a, asked + 2).await;
    drop(release);
    let (alpha, beta) = (changed_by(alpha).await, changed_by(beta).await);

    let recorded = in_force_on(&db).await;
    assert_eq!(recorded["tenant:alpha"], alpha["digest"], "{recorded}");
    assert_eq!(
        recorded["tenant:beta"], beta["digest"],
        "the first record was taken to cover beta: {recorded}"
    );
    assert_eq!(newest_in_force(&db).await.seq, before + 2, "one of each");
}

/// The policy reloads that one try to record the digests in force stands for have no other try
/// when that one fails: the leader says that a record is missing, and its report makes one that
/// holds them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_report_records_the_policy_reloads_that_a_failed_record_stood_for() {
    let Some(db) =
        Db::new("the_report_records_the_policy_reloads_that_a_failed_record_stood_for").await
    else {
        return;
    };
    let a = two_with_changed_policies(&db).await;
    let before = newest_in_force(&db).await.seq;
    let old = in_force_on(&db).await;
    let asked = &a.state().leadership.in_force_asked;
    let asked = asked.load(std::sync::atomic::Ordering::SeqCst);
    let tries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&tries);
    *a.state()
        .tenancy()
        .unwrap()
        .after_in_force_read
        .lock()
        .unwrap() = Some(Arc::new(move |_: &str| {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }));
    let tried = || tries.load(std::sync::atomic::Ordering::SeqCst);
    refuse(&db, "cluster_in_force_entries", "true");
    // Both changes are made before the one try for them begins.
    let (release, held) = std::sync::mpsc::channel::<()>();
    let (taken, is_taken) = tokio::sync::oneshot::channel();
    let holder = std::thread::spawn({
        let state = Arc::clone(a.state());
        move || {
            let _under_way = state.leadership.in_force_lock.lock().unwrap();
            taken.send(()).unwrap();
            let _ = held.recv();
        }
    });
    is_taken.await.unwrap();
    let both = ["alpha", "beta"].map(|name| policies_reload_on(&a, name));
    asked_for_a_record(&a, asked + 2).await;
    drop(release);
    holder.join().unwrap();
    let mut digests = Vec::new();
    for one in both {
        digests.push(changed_by(one).await["digest"].clone());
    }
    assert_eq!(tried(), 1, "one try for both");
    assert_eq!(in_force_on(&db).await, old, "it failed");
    let report = db.report_of(&a).await;
    assert_eq!(report["in_force_unrecorded"], json!(true), "{report}");
    assert_eq!(tried(), 2, "the report tries again");
    assert_eq!(in_force_on(&db).await, old, "and fails again");

    unrefuse(&db, "cluster_in_force_entries");
    let report = db.report_of(&a).await;
    assert_eq!(report["in_force_unrecorded"], json!(false), "{report}");
    let recorded = in_force_on(&db).await;
    for (name, digest) in ["alpha", "beta"].into_iter().zip(digests) {
        assert_eq!(recorded[format!("tenant:{name}")], digest, "{recorded}");
    }
    assert_eq!(newest_in_force(&db).await.seq, before + 1, "one for both");
}

/// The start of a node beside a leader, and a takeover, send the database the same statements
/// for 20 tenants as for 300, each with a chain of its own, and those of one page of chains
/// more (a page has 256). One statement for each tenant would be 280 more.
///
/// The threads of `ON_A_TIMER` are counted apart: what they send grows with the time a step
/// takes, so with the load of the machine. Each may send what its rounds in that time cost, a
/// cost that does not depend on the number of tenants. The claim of the lease, which the
/// lease's thread sends, is counted on its own, with the renewals paused. The signer of a new
/// leader looks at each chain once, in the background and after the node serves: it is counted
/// until it has gone through them all.
///
/// What this does not show: a statement for each tenant that the lease's thread sends once in a
/// start, and not in each round. The bound of its rounds has room for 300 of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_and_a_takeover_send_no_statement_for_each_tenant() {
    const LEASE: &str = "attenuo-leader-lease";
    const SIGNER: &str = "attenuo-audit-pg-signer";
    /// The threads that send on a timer, the time between two rounds, and the most statements
    /// of a round: the drain of the pending records, the liveness marker, and the ticks of the
    /// lease (`Db::node_of` sets their time).
    const ON_A_TIMER: [(&str, Duration, u64); 3] = [
        ("attenuo-audit-pg-drain", Duration::from_secs(1), 5),
        ("attenuo-dpop-liveness", Duration::from_secs(5), 6),
        (LEASE, Duration::from_millis(200), 12),
    ];
    /// The passes of the signer the test waits for after the takeover.
    const PASSES: u64 = 4;
    type ByThread = std::collections::BTreeMap<String, u64>;
    /// What each thread of `ON_A_TIMER` sent since `before`, the signer, and all others.
    fn since(before: &ByThread, now: &ByThread) -> ([u64; 3], u64, u64) {
        let of = |name: &str| {
            let n = |m: &ByThread| m.get(name).copied().unwrap_or_default();
            n(now) - n(before)
        };
        let timers = ON_A_TIMER.map(|(name, ..)| of(name));
        let signer = of(SIGNER);
        let all: u64 = now.keys().map(|name| of(name)).sum();
        (timers, signer, all - signer - timers.iter().sum::<u64>())
    }
    let mut sent = Vec::new();
    for tenants in [20, 300] {
        let test = "a_start_and_a_takeover_send_no_statement_for_each_tenant";
        let Some(db) = Db::new(test).await else {
            return;
        };
        let names: Vec<String> = (0..tenants).map(|n| format!("tenant-{n:04}")).collect();
        for name in &names {
            db.write_tenant(name, "");
        }
        let a = db.node_with_key_files("a").await;
        assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
        assert_eq!(a.ready().await, Some(1));
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        for signed in three_records_in(&a, &names).await {
            signed.unwrap();
        }
        let count = || attenuo_audit::postgres::statements_of_schema(&db.config.schema);
        // Two nodes run in a window at most, and a round may be under way at each end of it.
        let within_their_rounds = |step: &str, timers: [u64; 3], took: Duration| {
            for ((name, every, round), sent) in ON_A_TIMER.into_iter().zip(timers) {
                let rounds = u64::try_from(took.as_millis() / every.as_millis()).unwrap() + 2;
                assert!(
                    sent <= 2 * rounds * round,
                    "{tenants} tenants, {step}: {name} sent {sent} statements in {took:?}"
                );
            }
        };
        let (before, began) = (count(), Instant::now());
        let b = db.node_with_key_files("b").await;
        let (timers, signer, start) = since(&before, &count());
        let took = began.elapsed();
        println!("{tenants} tenants, {took:?}: start {start}, {timers:?}, signer {signer}");
        within_their_rounds("start", timers, took);
        // All was signed before, and a node that does not lead signs nothing.
        assert!(
            signer < 40,
            "{tenants} tenants, start: the signer sent {signer}"
        );
        // While a leads: b's own timer would claim the lease as soon as a is gone.
        b.state().leadership.pause_ticks(true);
        drop(a);
        db.run_out();
        let before = count();
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
        let claimed = count();
        let ([.., claim], ..) = since(&before, &claimed);
        let began = Instant::now();
        b.state().leadership.pause_ticks(false);
        assert_eq!(b.ready().await, Some(2));
        let now = count();
        let took = began.elapsed();
        let (timers, ..) = since(&claimed, &now);
        let (_, _, takeover) = since(&before, &now);
        // Each waits for a pass that starts after it is asked for: more passes than there are
        // pages of chains.
        for _ in 0..PASSES {
            a_pass_of_the_signer(&b).await;
        }
        let (_, signer, _) = since(&before, &count());
        println!(
            "{tenants} tenants, {took:?}: claim {claim}, takeover {takeover}, {timers:?}, \
             signer {signer}"
        );
        within_their_rounds("takeover", timers, took);
        // A pass is about 11 statements and a page of chains 7 more. A chain read by itself
        // is 7, so a pass that reads 32 of them so is more than 200.
        assert!(
            signer > 0 && signer < 50 * PASSES,
            "{tenants} tenants, takeover: the signer sent {signer}"
        );
        sent.push((start, claim, takeover));
    }
    let [few, many] = sent[..] else {
        panic!("{sent:?}");
    };
    println!("statements of a start, of a claim of the lease and of a takeover: {sent:?}");
    assert!(
        few.0 > 0 && few.1 > 0 && few.2 > 0,
        "nothing was counted: {sent:?}"
    );
    assert_eq!(few.1, many.1, "the claim of the lease: {sent:?}");
    // The page more is 10 at the start and 22 at the takeover; a connection opened meanwhile
    // is 2 more.
    assert!(many.0 < few.0 + 20 && many.2 < few.2 + 40, "{sent:?}");
}

/// The number of tenants the operator guide names: a leader starts with 2,000 tenants, each
/// gets a chain, a second node starts beside it, and takes over inside the time a takeover has
/// ([`crate::cluster::RELOAD_TIMEOUT`]), at its first try.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_thousand_tenants_start_and_change_the_leader() {
    let test = "two_thousand_tenants_start_and_change_the_leader";
    let Some(db) = Db::new(test).await else {
        return;
    };
    // Each tenant needs a place of its own in each share.
    db.set_in_config("limits", "max_in_flight", 4096);
    db.set_in_config("audit", "append_queue_max", 4096);
    let names: Vec<String> = (0..2_000).map(|n| format!("tenant-{n:04}")).collect();
    for name in &names {
        db.write_tenant(name, "");
    }
    let a = db.node_with_key_files("a").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(a.ready().await, Some(1));
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    for signed in three_records_in(&a, &names).await {
        signed.unwrap();
    }
    let b = db.node_with_key_files("b").await;
    assert_eq!(b.tick().await, Role::Standby);
    drop(a);
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, Some(2));
}

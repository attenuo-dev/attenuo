//! The tenants' digests across a cluster on Postgres (plan PR 6): a standby publishes one
//! digest per tenant in `cluster_nodes`, and a takeover whose tenant files differ from the
//! ones the last leader enforced is refused, with the same override as any other set.
//!
//! The database comes from `ATTENUO_TEST_POSTGRES_URL`, as for `tests/cluster_postgres.rs`;
//! without it the test says why and passes, unless `ATTENUO_REQUIRE_POSTGRES=1`. Tenancy is
//! turned on through the test-only constructor, so this test lives in the library (an
//! integration test cannot turn it on until plan PR 13).
#![cfg(feature = "postgres")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::{Fence, LeaderConfig, PasswordSource, PostgresConfig, PostgresLeaseStore};
use serde_json::{json, Value};

use crate::cluster::Role;
use crate::config::{Config, TenancySection, TenancyVaultSection};
use crate::AppState;

const URL_ENV: &str = "ATTENUO_TEST_POSTGRES_URL";
const REQUIRE_ENV: &str = "ATTENUO_REQUIRE_POSTGRES";

struct Db {
    config: PostgresConfig,
    admin: PostgresLeaseStore,
    reader: Arc<attenuo_audit::ClusterStore>,
    dir: tempfile::TempDir,
}

impl Db {
    async fn new(test: &str) -> Option<Self> {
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
        config.schema = format!("pgtenancy_{}", uuid::Uuid::new_v4().simple());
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
        let admin_token = format!("tenancy-cluster-admin-{}", "0123456789".repeat(3));
        let text = format!(
            "[issuer]\nissuer = \"https://attenuo.example\"\naudience = \"attenuo-test\"\n\
             private_key_pem_path = {key:?}\n\n\
             [audit]\nsqlite_path = {sqlite:?}\n\n\
             [token]\ndpop = \"off\"\n\n\
             [admin]\ntoken = \"{admin}\"\n",
            key = dir.path().join("k1.pem").display().to_string(),
            sqlite = dir.path().join("unused.sqlite").display().to_string(),
            admin = admin_token,
        );
        std::fs::write(dir.path().join("attenuo.toml"), text).unwrap();
        std::fs::create_dir(dir.path().join("tenants")).unwrap();
        Some(Self {
            config,
            admin,
            reader: Arc::new(reader),
            dir,
        })
    }

    fn tenants(&self) -> std::path::PathBuf {
        std::fs::canonicalize(self.dir.path().join("tenants")).unwrap()
    }

    fn write_tenant(&self, name: &str, toml: &str) {
        let root = self.tenants().join(name);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(super::spec::TENANT_FILE), toml).unwrap();
    }

    /// A node named `name` from the shared files, with tenancy on over the tenants directory
    /// (the config file itself has no `[tenancy]`: a real start refuses it).
    async fn node(&self, name: &str) -> Node {
        let cfg = Config::load(&self.dir.path().join("attenuo.toml")).unwrap();
        let mut with = cfg.clone();
        with.server.public_url = Some("https://attenuo.example".into());
        with.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(self.tenants()),
            egress_allow: vec!["10.0.0.0/8".into()],
            vault: Some(TenancyVaultSection {
                key_prefix: "tenant-".into(),
                ..TenancyVaultSection::default()
            }),
            max_live_leases: Some(1000),
            ..TenancySection::default()
        });
        let mut leader = LeaderConfig::new(name);
        leader.ttl = Duration::from_millis(2_000);
        leader.renew_every = Duration::from_millis(200);
        leader.margin = Duration::from_millis(500);
        let pg = self.config.clone();
        let state = tokio::task::spawn_blocking(move || {
            AppState::from_config_on_postgres(
                &cfg,
                attenuo_core::clock::system_clock(),
                &pg,
                leader,
            )
            .and_then(|s| s.with_tenancy_for_tests(&with))
            .map(Arc::new)
        })
        .await
        .unwrap()
        .expect("a node on Postgres with tenancy");
        crate::takeover::install(&state);
        Node { state: Some(state) }
    }

    fn run_out(&self) {
        self.admin
            .execute_batch("UPDATE cluster_lease SET lease_until = '-infinity'")
            .unwrap();
    }

    async fn report_of(&self, node: &Node) -> Value {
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
    }
}

struct Node {
    state: Option<Arc<AppState>>,
}

impl Node {
    fn state(&self) -> &Arc<AppState> {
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
    let a = db.node("a").await;
    let b = db.node("b").await;
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(a.ready().await, Some(1));
    let store = Arc::clone(&db.reader);
    let row = tokio::task::spawn_blocking(move || store.newest_in_force().unwrap())
        .await
        .unwrap()
        .expect("the digests in force");
    let in_force: Value = serde_json::from_str(&row.digests).unwrap();
    let acme = a.state().tenants().others().entries["acme"]
        .spec
        .as_ref()
        .unwrap()
        .digest
        .clone();
    assert_eq!(in_force["tenant:acme"], json!(acme), "{in_force}");
    assert!(in_force.get("tenant:beta").is_some(), "{in_force}");

    // The standby, same files: its row names each tenant's digest, and no drift.
    let report = db.report_of(&b).await;
    assert_eq!(
        report["files"]["digests"]["tenant:acme"],
        json!(acme),
        "{report}"
    );
    assert_eq!(report["drift"], json!([]), "{report}");

    // acme's file changes on the standby's disk only (the leader never reloaded it).
    db.write_tenant("acme", "display_name = \"Acme Corp\"\n");
    let report = db.report_of(&b).await;
    assert_eq!(report["drift"], json!(["tenant:acme"]), "{report}");
    assert_ne!(
        report["files"]["digests"]["tenant:acme"],
        json!(acme),
        "{report}"
    );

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
    assert_ne!(others.entries["acme"].spec.as_ref().unwrap().digest, acme);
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

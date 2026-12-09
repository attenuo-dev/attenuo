//! Tenancy across a cluster on Postgres. The tenants' digests (plan PR 6): a standby
//! publishes one digest per tenant in `cluster_nodes`, and a takeover whose tenant files
//! differ from the ones the last leader enforced is refused, with the same override as any
//! other set. The tenants' keys at a takeover (plan PR 7), and a start with tenants and the
//! full rollback check (plan PR 13).
//!
//! The database comes from `ATTENUO_TEST_POSTGRES_URL`, as for `tests/cluster_postgres.rs`;
//! without it the test says why and passes, unless `ATTENUO_REQUIRE_POSTGRES=1`. Tenancy is
//! turned on through the test-only constructors, so this test lives in the library (an
//! integration test cannot turn it on until plan PR 13 accepts it). The tests of a real start
//! run `AppState::from_config_on_postgres_accepting_tenancy_for_tests`, the start with only
//! the refusal of `[tenancy] enabled = true` skipped.
#![cfg(feature = "postgres")]

use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::{
    Fence, LeaderConfig, NoticeOutbox as _, PasswordSource, PostgresConfig, PostgresLeaseStore,
};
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
        self.node_in(
            name,
            TenancySection {
                vault: Some(TenancyVaultSection {
                    key_prefix: "tenant-".into(),
                    ..TenancyVaultSection::default()
                }),
                ..TenancySection::default()
            },
        )
        .await
    }

    /// The tenants' keys directory beside the tenants directory (made on first use).
    fn keys(&self) -> std::path::PathBuf {
        let keys = self.dir.path().join("keys");
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::canonicalize(keys).unwrap()
    }

    /// As [`node`](Self::node), the tenants' keys in files under [`keys`](Self::keys).
    async fn node_with_key_files(&self, name: &str) -> Node {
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
        let cfg = Config::load(&self.dir.path().join("attenuo.toml")).unwrap();
        let mut with = cfg.clone();
        with.server.public_url = Some("https://attenuo.example".into());
        with.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(self.tenants()),
            egress_allow: [vec!["10.0.0.0/8".into()], keys.egress_allow.clone()].concat(),
            max_live_leases: Some(1000),
            ..keys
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
        vault: Some(TenancyVaultSection {
            key_prefix: "tenant-".into(),
            ..TenancyVaultSection::default()
        }),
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
    let in_force: Value = serde_json::from_str(&row.digests).unwrap();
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

fn refuse(db: &Db, table: &str, when: &str) {
    db.admin
        .execute_batch(&format!(
            "CREATE FUNCTION test_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ \
             BEGIN RAISE EXCEPTION 'test: refused'; END $$; \
             CREATE TRIGGER test_refuse BEFORE INSERT ON {table} FOR EACH ROW \
             WHEN ({when}) EXECUTE FUNCTION test_refuse();"
        ))
        .unwrap();
}

fn unrefuse(db: &Db, table: &str) {
    db.admin
        .execute_batch(&format!(
            "DROP TRIGGER test_refuse ON {table}; DROP FUNCTION test_refuse();"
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
    let drop_both = || crate::tenancy::key_reload::TenantKeysReloadBody {
        allow_drop_current: true,
        allow_drop_audit_key: true,
    };

    // A new signing key, the old one dropped; its record refused: nothing changes.
    let k1 = new_key();
    let old_pem = std::fs::read(&signing).unwrap();
    std::fs::write(&signing, k1.private_key_pem()).unwrap();
    refuse(&db, "tenant_audit", "NEW.tool = 'admin.keys.reload'");
    let e = reload_in_term(&a, "acme", drop_both()).await.unwrap_err();
    assert_eq!(e.stable_code(), "admin_action_not_audited", "{e:?}");
    assert_eq!(signing_kid(&a, "acme"), k0);

    // Adding a key drops none: sent with a drop flag, it needs its record all the same;
    // sent without one, it is applied, unrecorded.
    std::fs::write(&signing, &old_pem).unwrap();
    std::fs::create_dir_all(&prev).unwrap();
    std::fs::write(prev.join("1.pem"), k1.private_key_pem()).unwrap();
    let e = reload_in_term(&a, "acme", drop_both()).await.unwrap_err();
    assert_eq!(e.stable_code(), "admin_action_not_audited", "{e:?}");
    let answer = reload_in_term(&a, "acme", Default::default())
        .await
        .unwrap();
    assert_eq!(answer["audit_id"], Value::Null, "{answer}");
    assert_eq!(answer["added"], json!([k1.key_id()]), "{answer}");
    unrefuse(&db, "tenant_audit");

    // Recorded, the drop goes in.
    std::fs::remove_file(prev.join("1.pem")).unwrap();
    let answer = reload_in_term(&a, "acme", drop_both()).await.unwrap();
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
    let e = reload_in_term(&a, "acme", drop_both()).await.unwrap_err();
    assert_eq!(e.stable_code(), "tenant_key_shared", "{e:?}");
    assert_eq!(signing_kid(&a, "acme"), k0);
}

/// A takeover reads every tenant's keys again after its tenants reload, and fails closed: a
/// tenant whose key files changed on this node's disk since it started serves with the new
/// ones, and a tenant whose key cannot be read has no keys (its chain no signer), not the keys
/// it had.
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
    assert!(b.eventually_serving().await.is_some());
    assert_eq!(signing_kid(&b, "acme"), k1.key_id());
    let entry = b.state().tenants().tenant_keys("beta").unwrap();
    assert_eq!(entry.keys().unwrap_err().code(), "key_file_unreadable");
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
    let drop_both = crate::tenancy::key_reload::TenantKeysReloadBody {
        allow_drop_current: true,
        allow_drop_audit_key: true,
    };
    reload_in_term(&a, "acme", drop_both).await.unwrap();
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
                crate::tenancy::key_reload::TenantKeysReloadBody {
                    allow_drop_current: true,
                    allow_drop_audit_key: true,
                },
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
    std::fs::write(
        db.keys().join("acme").join(super::keys::SIGNING_FILE),
        new_key().private_key_pem(),
    )
    .unwrap();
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
                crate::tenancy::key_reload::TenantKeysReloadBody {
                    allow_drop_current: true,
                    allow_drop_audit_key: true,
                },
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
    let a = db.node("a").await;
    let b = db.node("b").await;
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

/// On Postgres the units of an issuance write with a lease store of the audit log's own: the
/// server gives it the tenant's quotas too, so a unit past `max_live_leases` is refused as the
/// lease store's own write is, and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_unit_on_postgres_keeps_the_tenants_lease_quota() {
    let Some(db) = Db::new("a_unit_on_postgres_keeps_the_tenants_lease_quota").await else {
        return;
    };
    db.write_tenant("acme", "[limits]\nmax_live_leases = 1\n");
    let a = db.node("a").await;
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
    let loopback = || TenancySection {
        egress_allow: vec!["127.0.0.1/32".into()],
        vault: Some(TenancyVaultSection {
            key_prefix: "tenant-".into(),
            ..TenancyVaultSection::default()
        }),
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
/// that accepts every delivery and answers `GET` with `tenant=<t>` with what was planted for
/// `t` (404 for nothing), and `GET` with no tenant with 404.
#[derive(Default)]
struct Reference {
    planted: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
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
            let planted = q
                .get("tenant")
                .and_then(|t| r.planted.lock().unwrap().get(t).cloned());
            match planted {
                Some(body) => body.into_response(),
                None => axum::http::StatusCode::NOT_FOUND.into_response(),
            }
        }
        let reference = Arc::new(Self::default());
        let app = axum::Router::new()
            .route(
                "/sink",
                axum::routing::post(|| async { axum::http::StatusCode::OK }).get(newest),
            )
            .with_state(Arc::clone(&reference));
        let spawned = attenuo_proxy::testing::spawn_router(app).await.unwrap();
        let url = spawned.url("/sink");
        (reference, spawned, url)
    }

    /// The sink holds a checkpoint of `tenant`'s chain at `seq`, signed with `key`, over a
    /// hash no row has: what it holds when the database lost that chain's entries.
    fn plant(&self, tenant: &str, key: &attenuo_token::Issuer, seq: u64) {
        let c = attenuo_audit::Checkpoint::sign_in(
            &key.detached_signer(),
            &attenuo_audit::ChainRef::of(&attenuo_core::TenantId::parse(tenant).unwrap()),
            seq,
            &"ab".repeat(32),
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

    /// A node named `name` started as a release that accepts `[tenancy] enabled = true` will
    /// start it (the config carries the section; only its refusal is skipped), with the
    /// tenants' keys in files, and a rollback reference required: a webhook sink at `sink`.
    async fn start(&self, name: &str, sink: &str) -> anyhow::Result<Node> {
        let text = std::fs::read_to_string(self.dir.path().join("attenuo.toml")).unwrap();
        let path = self.dir.path().join(format!("attenuo-{name}.toml"));
        std::fs::write(
            &path,
            format!(
                "{text}\n[audit.sink]\nkind = \"webhook\"\nurl = {sink:?}\nreference_url = \
                 {sink:?}\n"
            ),
        )
        .unwrap();
        let mut cfg = Config::load(&path).unwrap();
        cfg.server.public_url = Some("https://attenuo.example".into());
        cfg.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(self.tenants()),
            keys_directory: Some(self.keys()),
            egress_allow: vec!["10.0.0.0/8".into()],
            max_live_leases: Some(1000),
            ..TenancySection::default()
        });
        let mut pg = self.config.clone();
        pg.rollback_reference = attenuo_audit::RollbackReference::Required;
        let mut leader = LeaderConfig::new(name);
        leader.ttl = Duration::from_millis(2_000);
        leader.renew_every = Duration::from_millis(200);
        leader.margin = Duration::from_millis(500);
        let state = tokio::task::spawn_blocking(move || {
            AppState::from_config_on_postgres_accepting_tenancy_for_tests(
                &cfg,
                attenuo_core::clock::system_clock(),
                &pg,
                leader,
            )
            .map(Arc::new)
        })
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

/// A real start with tenants on Postgres gives each tenant's chain its own keys before the
/// full rollback check, and the check judges every registered tenant under them: a database
/// that lost a tenant's whole chain (the sink holds its checkpoint, the database no row of
/// it) is a rollback, and the node does not start. Two tenants with the same files; a
/// checkpoint at acme's place signed with beta's key is no reference for acme's chain, so
/// with the reference required the check cannot pass.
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

    // At acme's place, a checkpoint signed with beta's key: no reference for acme.
    reference.plant("acme", &kb, 13);
    let err = format!("{:#}", db.start("c", &url).await.err().expect("refused"));
    assert!(err.contains("could not be made at start"), "{err}");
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
    let Some(db) =
        Db::new("a_tenant_with_no_keys_is_held_until_its_chain_is_judged_under_them").await
    else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    for t in ["acme", "gamma"] {
        db.write_tenant(t, "display_name = \"Same\"\n");
        db.spoil_key(t);
    }
    let (ka, kg) = (new_key(), new_key());
    reference.plant("acme", &ka, 13);
    let a = db.start("a", &url).await.expect("a starts");
    for t in ["acme", "gamma"] {
        assert!(a.state().tenants().tenant_keys(t).unwrap().keys().is_err());
        assert_eq!(chain_signer(&a, t), None);
    }
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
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
    // key, which is no reference for acme's chain: the chain cannot be judged, so neither a
    // tenants reload nor acme's keys reload puts its keys in force.
    db.write_key("acme", &ka);
    reference.plant("acme", &kg, 13);
    reload_tenants_on(&a).await.unwrap();
    let entry = a.state().tenants().tenant_keys("acme").unwrap();
    let err = entry.keys().unwrap_err();
    assert_eq!(err.code(), "tenant_chain_unjudged", "{err}");
    assert!(err.to_string().contains("could not be judged"), "{err}");
    assert_eq!(chain_signer(&a, "acme"), None);
    let e = reload_in_term(&a, "acme", Default::default())
        .await
        .unwrap_err();
    assert_eq!(e.stable_code(), "tenant_chain_unjudged", "{e:?}");
    assert_eq!(chain_signer(&a, "acme"), None);
    assert!(a.state().leadership.rollback_detected().is_none());

    // The sink holds a checkpoint of acme's chain signed with acme's key, which the database
    // does not hold: judged at the tenants reload, a rollback. The node keeps it and steps
    // down, so the reload ends as `not_leader`, and acme still has no keys.
    reference.plant("acme", &ka, 13);
    let e = reload_tenants_on(&a).await.unwrap_err();
    assert_eq!(e.stable_code(), "not_leader", "{e:?}");
    assert!(a
        .state()
        .tenants()
        .tenant_keys("acme")
        .is_some_and(|k| k.keys().is_err()));
    assert_eq!(chain_signer(&a, "acme"), None);
    let why = a
        .state()
        .leadership
        .rollback_detected()
        .expect("the rollback is kept");
    assert!(why.contains("tenant `acme`"), "{why}");
    assert_eq!(chain_signer(&a, "gamma"), Some(kg.key_id()));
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

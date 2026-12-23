//! `[issuer.vault] max_signatures_per_second` with tenancy on: one limit for every signer of
//! the server, kept over every reload. The limiter goes by a clock moved by hand, so while a
//! test does not move it, each signature is one slot less and nothing comes back.

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::StatusCode;
use serde_json::{json, Value};
use tower::ServiceExt as _;

use crate::config::Config;
use crate::external_signer::limiter::{with_manual_time, ManualTime};
use crate::external_signer::test_vault::TestVault;
use crate::operators::AdminIdentity;
use crate::state::AppState;

/// The tenants the platform pins a key for.
const PINNED: [&str; 6] = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta"];
/// The default tenant's key in Vault.
const DEFAULT_KEY: &str = "issuer";

/// A Vault with every key, a tenants directory, and the config file of a server over them.
struct Fixture {
    root: PathBuf,
    _tmp: tempfile::TempDir,
    admin: String,
    vault: TestVault,
    config: Config,
}

/// A server of the fixture.
struct Server {
    state: Arc<AppState>,
    app: axum::Router,
    time: Arc<ManualTime>,
}

impl Fixture {
    fn new(tenants: &[&str], limit: Option<u32>) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        for d in ["tenants", "store", "keys"] {
            std::fs::create_dir(root.join(d)).unwrap();
        }
        let vault = TestVault::start();
        crate::state::write_private_key(&root.join("vault-token"), vault.token()).unwrap();
        let mut f = Self {
            root,
            _tmp: tmp,
            admin: uuid::Uuid::new_v4().simple().to_string(),
            vault,
            config: Config::from_toml("").unwrap(),
        };
        for t in tenants {
            f.tenant(t, "");
        }
        f.write(&f.vault_issuer(limit));
        f.config = Config::load(&f.path()).unwrap();
        super::platform::platform_tests::pending_sqlite_for_tests(
            &mut f.config,
            &f.root.join("store"),
        );
        f
    }

    fn path(&self) -> PathBuf {
        self.root.join("attenuo.toml")
    }

    /// The directory of the tenant `name`, with `text` as its `tenant.toml`.
    fn tenant(&self, name: &str, text: &str) {
        let dir = self.root.join("tenants").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(super::spec::TENANT_FILE), text).unwrap();
    }

    /// `[issuer]` with the default tenant's key in Vault.
    fn vault_issuer(&self, limit: Option<u32>) -> String {
        let limit = limit.map_or(String::new(), |l| {
            format!("max_signatures_per_second = {l}\n")
        });
        format!(
            "[issuer]\n[issuer.vault]\naddress = \"{}\"\nkey = \"{DEFAULT_KEY}\"\nkey_version = 1\n\
             expected_kids = [\"{}\"]\ntoken_path = \"{}\"\n{limit}",
            self.vault.address(),
            self.vault.kid(DEFAULT_KEY),
            self.root.join("vault-token").display(),
        )
    }

    /// `[issuer]` with a new key file of the default tenant, the key in Vault kept as a
    /// retired one.
    fn file_issuer(&self) -> String {
        let key = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        });
        let path = self.root.join("issuer.pem");
        crate::state::write_private_key(&path, &key.private_key_pem()).unwrap();
        format!("[issuer]\nprivate_key_pem_path = \"{}\"\n", path.display())
    }

    /// Write the config file: `issuer` with what every test shares.
    fn write(&self, issuer: &str) {
        let pins: String = PINNED
            .iter()
            .map(|t| {
                format!(
                    "[tenancy.vault.tenants.{t}]\nkey_version = 1\nexpected_kids = [\"{}\"]\n",
                    self.vault.kid(&format!("tenant-{t}"))
                )
            })
            .collect();
        let text = format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
             [admin]\ntoken = \"{}\"\n[tenancy]\nenabled = true\ndirectory = \"{}\"\n\
             egress_allow = [\"mcp.example.com\"]\n[tenancy.vault]\nkey_prefix = \"tenant-\"\n\
             [tenancy.vault.platform]\nkey_version = 1\nexpected_kids = [\"{}\"]\n{pins}{issuer}",
            self.admin,
            self.root.join("tenants").display(),
            self.vault.kid("tenant-platform"),
        );
        std::fs::write(self.path(), text).unwrap();
    }

    fn start(&self) -> Server {
        let (state, time) = with_manual_time(|| {
            AppState::from_config_accepting_tenancy_for_tests(&self.config).unwrap()
        });
        let state = Arc::new(state);
        let app = crate::router(Arc::clone(&state), Vec::new(), &self.config);
        Server { state, app, time }
    }

    /// The default tenant's keys reload.
    async fn reload_default(&self, server: &Server) -> (StatusCode, Value) {
        let request = axum::http::Request::post("/admin/keys/reload")
            .header("authorization", format!("Bearer {}", self.admin))
            .header("content-type", "application/json")
            .body(Body::from(
                "{\"allow_mismatch\": true, \"allow_drop_current\": true, \
                 \"allow_drop_audit_key\": true}",
            ))
            .unwrap();
        let resp = server.app.clone().oneshot(request).await.unwrap();
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }
}

impl Server {
    /// The tenants that share the limit.
    fn counted(&self) -> Vec<String> {
        self.state.signature_limiter.counted()
    }

    fn slots(&self) -> usize {
        usize::try_from(self.state.signature_limiter.slots()).unwrap()
    }

    async fn reload_tenants(&self) -> Value {
        let answer = super::admin::reload_tenants(
            axum::extract::State(Arc::clone(&self.state)),
            axum::Extension(AdminIdentity::legacy()),
        )
        .await;
        answer.unwrap().0
    }

    async fn reload_own_keys(&self, tenant: &str) -> Value {
        super::key_reload::reload_tenant_keys(
            &self.state,
            tenant,
            AdminIdentity::legacy(),
            Default::default(),
        )
        .await
        .unwrap()
    }

    fn keys_of(&self, tenant: &str) -> Arc<crate::issuer_keys::IssuerKeys> {
        let entry = self.state.tenants().tenant_keys(tenant).unwrap();
        entry
            .keys()
            .unwrap_or_else(|e| panic!("{tenant} has no keys: {e}"))
    }
}

/// Every signature of the server, whoever it is for, takes its slot from the one limiter: the
/// default tenant's, the platform chain's, each tenant's. No reload fills it again, and none
/// leaves a tenant with two parts or none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_limit_holds_for_every_signer_and_over_every_reload() {
    let f = Fixture::new(&["alpha", "beta"], Some(100));
    let s = f.start();
    let all = ["alpha", "beta", "default"];
    assert_eq!(s.counted(), all);
    for key in [
        DEFAULT_KEY,
        "tenant-platform",
        "tenant-alpha",
        "tenant-beta",
    ] {
        assert!(f.vault.signatures_of(key) >= 2, "{key} signed no self-test");
    }
    let spent = |when: &str| {
        assert_eq!(s.time.passed(), std::time::Duration::ZERO, "{when}");
        assert_eq!(s.slots() + f.vault.signatures(), 100, "{when}");
        assert_eq!(s.counted(), all, "{when}");
    };
    spent("a start");
    let before = f.vault.signatures();
    // The signer in use before is held by a request, beside the new one.
    let old = s.state.tenants().default_tenant().keys();
    let (status, body) = f.reload_default(&s).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["warnings"], json!([]));
    assert!(f.vault.signatures() >= before + 2);
    assert!(!Arc::ptr_eq(
        &old,
        &s.state.tenants().default_tenant().keys()
    ));
    spent("the default tenant's keys reload");
    drop(old);
    spent("the end of the request with the old keys");
    s.reload_own_keys("alpha").await;
    spent("a tenant's own keys reload");
    let answer = s.reload_tenants().await;
    assert_eq!(answer["complete"], true, "{answer}");
    assert_eq!(answer["warnings"], json!([]));
    spent("a tenants reload");
}

/// Who shares the limit follows the tenants in force: one that is added takes part, one that is
/// disabled or removed does not, though a request still holds its signer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_share_ends_with_its_tenant() {
    let f = Fixture::new(&["alpha", "beta"], Some(100));
    let s = f.start();
    let held = [s.keys_of("alpha"), s.keys_of("beta")];
    f.tenant("alpha", "enabled = false\n");
    std::fs::remove_dir_all(f.root.join("tenants/beta")).unwrap();
    f.tenant("gamma", "");
    let answer = s.reload_tenants().await;
    assert_eq!(answer["complete"], true, "{answer}");
    assert_eq!(s.counted(), ["default", "gamma"]);
    // Back again, beside the signer it had before.
    f.tenant("alpha", "");
    s.reload_tenants().await;
    assert_eq!(s.counted(), ["alpha", "default", "gamma"]);
    drop(held);
    assert_eq!(s.counted(), ["alpha", "default", "gamma"]);
    assert_eq!(s.slots() + f.vault.signatures(), 100);
}

/// The default tenant's keys reload changes the limit for every tenant's signer at once, the
/// ones there were included, and only when it succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_reload_changes_the_limit_for_every_tenant() {
    let f = Fixture::new(&["alpha", "beta"], Some(100));
    let s = f.start();
    let limiter = Arc::clone(&s.state.signature_limiter);
    // Refused: nothing changes.
    f.vault.refuse(true);
    f.write(&f.vault_issuer(Some(50)));
    let (status, body) = f.reload_default(&s).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(limiter.rate(), Some(100));
    f.vault.refuse(false);
    // Too low to be a limit: refused before anything changes.
    f.write(&f.vault_issuer(Some(4)));
    let (status, _) = f.reload_default(&s).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(limiter.rate(), Some(100));
    // Lower: at once, with no more slots than the new limit has in a second.
    f.write(&f.vault_issuer(Some(50)));
    let (status, body) = f.reload_default(&s).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(limiter.rate(), Some(50));
    let left = s.slots();
    assert!(left <= 50, "{left}");
    // Higher: no slot more, and less what the reload signed.
    f.write(&f.vault_issuer(Some(200)));
    f.reload_default(&s).await;
    assert_eq!(limiter.rate(), Some(200));
    assert!(s.slots() < left, "{} slots after {left}", s.slots());
    // A tenants reload and a tenant's own do not bring the limit of the start back.
    s.reload_tenants().await;
    s.reload_own_keys("alpha").await;
    assert_eq!(limiter.rate(), Some(200));
    // Taken away, and set again.
    f.write(&f.vault_issuer(None));
    f.reload_default(&s).await;
    assert_eq!(limiter.rate(), None);
    let alpha = s.keys_of("alpha");
    for _ in 0..210 {
        alpha.issuer.self_test().unwrap();
    }
    f.write(&f.vault_issuer(Some(10)));
    f.reload_default(&s).await;
    assert_eq!(limiter.rate(), Some(10));
    let refused = (0..10).find_map(|_| alpha.issuer.self_test().err());
    assert!(refused.is_some(), "the signer there was is not limited");
    assert!(Arc::ptr_eq(&limiter, &s.state.signature_limiter));
}

/// A default tenant that moves to a key file signs through the limit no more, and leaves it in
/// force for the tenants, who still sign through the connection of the start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_default_tenant_with_a_key_file_leaves_the_limit_to_the_tenants() {
    let f = Fixture::new(&["alpha"], Some(100));
    let s = f.start();
    let old = s.state.tenants().default_tenant().keys();
    f.write(&f.file_issuer());
    let (status, body) = f.reload_default(&s).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(s.counted(), ["alpha"]);
    drop(old);
    assert_eq!(s.state.signature_limiter.rate(), Some(100));
    s.reload_own_keys("alpha").await;
    assert_eq!(s.slots() + f.vault.signatures(), 100);
    f.write(&f.vault_issuer(Some(100)));
    let (status, body) = f.reload_default(&s).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(s.counted(), ["alpha", "default"]);
}

/// Tenants whose keys are files take no part of the limit: it is the default tenant's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tenants_with_key_files_take_no_share() {
    let mut f = Fixture::new(&["alpha", "beta"], Some(5));
    let tenancy = f.config.tenancy.as_mut().unwrap();
    tenancy.vault = None;
    tenancy.keys_directory = Some(f.root.join("keys"));
    let s = f.start();
    s.keys_of("alpha");
    assert_eq!(s.counted(), ["default"]);
    let answer = s.reload_tenants().await;
    assert_eq!(answer["complete"], true, "{answer}");
    assert_eq!(s.counted(), ["default"]);
}

/// A limit that leaves less than a signature a second to each tenant refuses nothing: the
/// server starts, the tenant that is one too many is served as the others are, and each of the
/// reloads that can bring it about says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_limit_too_low_for_the_tenants_is_said_and_stops_nobody() {
    // Three signatures a second for tokens, and three tenants.
    let f = Fixture::new(&["alpha", "beta"], Some(5));
    let s = f.start();
    assert_eq!(s.state.signature_limiter.crowded(), None);
    s.time.advance(std::time::Duration::from_secs(1));
    f.tenant("gamma", "");
    let answer = s.reload_tenants().await;
    assert_eq!(answer["complete"], true, "{answer}");
    let warnings = answer["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "{answer}");
    let text = warnings[0].as_str().unwrap();
    assert!(
        text.contains("max_signatures_per_second = 5 leaves 3")
            && text.contains("4 tenants")
            && text.contains("6 is the lowest"),
        "{text}"
    );
    for t in ["alpha", "beta", "gamma"] {
        s.keys_of(t);
    }
    // Enough again by a keys reload, then too low by another.
    for (limit, warned) in [(6, 0), (5, 1)] {
        s.time.advance(std::time::Duration::from_secs(1));
        f.write(&f.vault_issuer(Some(limit)));
        let (status, body) = f.reload_default(&s).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["warnings"].as_array().unwrap().len(), warned, "{body}");
    }
    // A server that starts so runs, with every tenant.
    let over = Fixture::new(&["alpha", "beta", "gamma"], Some(5));
    let started = over.start();
    assert!(started.state.signature_limiter.crowded().is_some());
    assert_eq!(started.counted(), ["alpha", "beta", "default", "gamma"]);
}

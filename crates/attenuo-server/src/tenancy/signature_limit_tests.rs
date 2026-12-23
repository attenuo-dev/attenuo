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
        f.load();
        f
    }

    /// Take the config file as it is now for the servers started from here on.
    fn load(&mut self) {
        self.config = Config::load(&self.path()).unwrap();
        super::platform::platform_tests::pending_sqlite_for_tests(
            &mut self.config,
            &self.root.join("store"),
        );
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
        self.issuer_with(DEFAULT_KEY, limit)
    }

    /// `[issuer]` with the key `key` in Vault as the default tenant's.
    fn issuer_with(&self, key: &str, limit: Option<u32>) -> String {
        let limit = limit.map_or(String::new(), |l| {
            format!("max_signatures_per_second = {l}\n")
        });
        format!(
            "[issuer]\n[issuer.vault]\naddress = \"{}\"\nkey = \"{key}\"\nkey_version = 1\n\
             expected_kids = [\"{}\"]\ntoken_path = \"{}\"\n{limit}",
            self.vault.address(),
            self.vault.kid(key),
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
        self.serve(with_manual_time(|| {
            AppState::from_config_accepting_tenancy_for_tests(&self.config).unwrap()
        }))
    }

    fn serve(&self, (state, time): (AppState, Arc<ManualTime>)) -> Server {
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
    // Said in the answer and the record, as every change of it.
    let named = |body: &Value| {
        let limits = [
            "max_signatures_per_second",
            "previous_max_signatures_per_second",
        ];
        limits.map(|field| body.get(field).cloned())
    };
    assert_eq!(named(&body), [Some(json!(50)), Some(json!(100))]);
    let log = Arc::clone(&s.state.tenants().default_tenant().stores.audit);
    let records = attenuo_audit::AuditSink::range(&*log, 1, 1_000).unwrap();
    let record = &records.last().unwrap().record;
    assert_eq!(body["audit_id"], json!(record.id));
    let args = json!({
        "path": f.path(),
        "signing_kid": body["signing_kid"],
        "previous_signing_kid": body["previous_signing_kid"],
        "changed": false,
        "verifying_kids": body["verifying_kids"],
        "added": [],
        "removed": [],
        "restart_needed": body["restart_needed"],
        "max_signatures_per_second": 50,
        "previous_max_signatures_per_second": 100,
    });
    let call = attenuo_core::ToolCall::new(crate::routes::AUDIT_SERVER, &record.tool, args);
    assert_eq!(record.arguments_digest, call.arguments_digest());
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
    // The same limit once more is no change, and is not named.
    let (_, body) = f.reload_default(&s).await;
    assert_eq!(named(&body), [None, None]);
    // Taken away, and set again.
    f.write(&f.vault_issuer(None));
    let (_, body) = f.reload_default(&s).await;
    assert_eq!(named(&body), [Some(Value::Null), Some(json!(200))]);
    assert_eq!(limiter.rate(), None);
    let alpha = s.keys_of("alpha");
    for _ in 0..210 {
        alpha.issuer.self_test().unwrap();
    }
    f.write(&f.vault_issuer(Some(10)));
    let (_, body) = f.reload_default(&s).await;
    assert_eq!(named(&body), [Some(json!(10)), Some(Value::Null)]);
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

/// A signature may take 400 ms, and the slots of a self-test come after 600: the read of a
/// tenant's key waits for them within its own limit, not within that of one signature.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_read_of_a_tenants_key_waits_for_its_slots() {
    let mut f = Fixture::new(&["alpha"], None);
    f.write(&format!(
        "{}timeout_ms = 400\nmax_attempts = 1\nmax_signatures_per_second = 5\n",
        f.vault_issuer(None)
    ));
    f.load();
    let s = f.start();
    let limiter = Arc::clone(&s.state.signature_limiter);
    while limiter.audit_slot(std::time::Duration::ZERO).is_some() {}
    let before = s.time.passed();
    s.reload_own_keys("alpha").await;
    // The three slots, and the one of the reload's own audit record if it is signed at once.
    assert!(s.time.passed() - before >= std::time::Duration::from_millis(600));
}

/// With the audit log taking every slot as it comes in, the default tenant's keys reload still
/// passes: at the lowest limit, the one that raises it, the one that takes it away, and one that
/// replaces the key and leaves the limit as it is. No signature of the audit log is lost for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_reload_passes_whatever_the_audit_log_asks_for() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let f = Fixture::new(&["alpha"], Some(5));
    for (key, limit) in [
        ("issuer-next", Some(5)),
        (DEFAULT_KEY, Some(500)),
        (DEFAULT_KEY, None),
    ] {
        f.write(&f.vault_issuer(Some(5)));
        let s = f.start();
        let limiter = Arc::clone(&s.state.signature_limiter);
        let (end, signed, lost) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        let audit = {
            let (limiter, end) = (Arc::clone(&limiter), Arc::clone(&end));
            let (signed, lost) = (Arc::clone(&signed), Arc::clone(&lost));
            std::thread::spawn(move || {
                while !end.load(Ordering::SeqCst) {
                    match limiter.audit_slot(std::time::Duration::from_millis(2_100)) {
                        Some(_) => &signed,
                        None => &lost,
                    }
                    .fetch_add(1, Ordering::SeqCst);
                }
            })
        };
        while signed.load(Ordering::SeqCst) < 10 {
            std::thread::yield_now();
        }
        f.write(&f.issuer_with(key, limit));
        let (status, body) = f.reload_default(&s).await;
        let during = signed.load(Ordering::SeqCst);
        while signed.load(Ordering::SeqCst) < during + 10 && !audit.is_finished() {
            std::thread::yield_now();
        }
        end.store(true, Ordering::SeqCst);
        audit.join().unwrap();
        assert_eq!(status, StatusCode::OK, "{key} {limit:?}: {body}");
        assert_eq!(limiter.rate(), limit);
        assert_eq!(lost.load(Ordering::SeqCst), 0, "{key} {limit:?}");
        assert_eq!(body["signing_kid"], json!(f.vault.kid(key)));
    }
}

/// A tenant whose key is in Vault and that has none in force, as when its signatures were not
/// asked for, is one the limit is too low for: it counts in the warning and takes no share.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_without_its_keys_counts_in_the_warning() {
    let f = Fixture::new(&["alpha", "beta", "gamma"], Some(5));
    f.vault.remove("tenant-gamma");
    let s = f.start();
    assert_eq!(s.counted(), ["alpha", "beta", "default"]);
    let crowded = s.state.signature_limiter.crowded().unwrap();
    assert_eq!((crowded.for_tokens, crowded.tenants), (3, 4));
}

/// A takeover that fails after its tenants reload puts back who shares the limit with the
/// tenants, not only the limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_takeover_puts_back_who_shares_the_limit() {
    let f = Fixture::new(&["alpha", "beta"], Some(100));
    // A node that does not serve, as one whose takeover failed.
    let mut base = f.config.clone();
    base.tenancy = None;
    let s = f.serve(with_manual_time(|| {
        // The rules of the store are of its real start: the fixture enabled it for tenancy.
        AppState::without_store_rules_for_tests(
            &base,
            attenuo_core::clock::system_clock(),
            crate::state::Storage::Sqlite(Some(Box::new(crate::cluster::Leadership::manual(None)))),
        )
        .and_then(|state| state.with_tenancy_for_tests(&f.config))
        .unwrap()
    }));
    assert_eq!(s.counted(), ["alpha", "beta", "default"]);
    let state = Arc::clone(&s.state);
    let without_beta = move || {
        let undo = crate::takeover::undo_for_tests(&state);
        let mut others = (*state.tenants().others()).clone();
        let mut keyring = (*state.tenants().keyring()).clone();
        others.entries.remove("beta");
        keyring.remove("beta");
        let changed = state.leadership.put_back_memory(|c| {
            state.tenants().put_back_others(c, Arc::new(others));
            state.tenants().replace_keyring(c, Arc::new(keyring));
        });
        assert!(changed.is_some());
        super::forget_unserved(&state);
        let during = state.signature_limiter.counted();
        undo(&state);
        during
    };
    let during = tokio::task::spawn_blocking(without_beta).await.unwrap();
    assert_eq!(during, ["alpha", "default"]);
    assert_eq!(s.counted(), ["alpha", "beta", "default"]);
}

/// A key in Vault that a keys reload does not get in time is refused as one Vault does not give,
/// a tenant's and the platform chain's: the key in force stays, and the signer that a late read
/// makes is dropped, so it holds no place among those that share the limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_in_vault_that_is_not_read_in_time_is_refused_as_one_that_cannot_be_used() {
    let f = Fixture::new(&["alpha"], None);
    let server = f.start();
    let state = &server.state;
    let limit = std::time::Duration::from_millis(300);
    let counted = server.counted();
    let release = super::key_reload::hold_reloaded_keys(state, &["alpha"], 1, limit);
    let reload = super::key_reload::reload_tenant_keys(
        state,
        "alpha",
        AdminIdentity::legacy(),
        Default::default(),
    );
    let in_time = std::time::Duration::from_secs(20);
    let answer = tokio::time::timeout(in_time, reload).await;
    let refused = answer.expect("the reload answers").unwrap_err();
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.stable_code(), "keys_signer_failed");
    assert!(
        refused
            .detail
            .contains("connecting to Vault for its key: not done within 0.3 s"),
        "{}",
        refused.detail
    );
    drop(release);
    state.reload_reads.all_ended().await;
    assert_eq!(server.counted(), counted);
    server.reload_own_keys("alpha").await;

    let platform = attenuo_core::tenant::PLATFORM;
    let release = super::key_reload::hold_reloaded_keys(state, &[platform], 1, limit);
    let reload = super::platform_keys::reload_platform_keys(
        axum::extract::State(Arc::clone(state)),
        axum::Extension(AdminIdentity::legacy()),
        crate::routes::extract::Body(axum::body::Bytes::new()),
    );
    let answer = tokio::time::timeout(in_time, reload).await;
    let refused = answer.expect("the reload answers").unwrap_err();
    assert_eq!(refused.stable_code(), "keys_signer_failed");
    drop(release);
    state.reload_reads.all_ended().await;
    assert_eq!(server.counted(), counted);
}

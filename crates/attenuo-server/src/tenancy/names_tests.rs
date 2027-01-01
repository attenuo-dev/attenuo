//! The name guard on SQLite (`crate::tenancy::names`), through a real
//! start: a retired name is refused at a start and at a tenants reload, a missing, disabled or
//! unreadable directory never retires a name, a retire needs a disabled or absent tenant and
//! writes its records in both chains, a reuse needs the current confirmation and a key that
//! verifies the old chain, and a stop between the records and the row is put right at the
//! next start. Every secret is made at run time.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::{
    AuditSink as _, ExportSinkSpec, ExportStart, NameState, TOOL_TENANT_NAME_REUSED,
    TOOL_TENANT_RETIRED,
};
use attenuo_core::{Decision, RecordKind, TenantId};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt as _;

use crate::config::{AdminOperator, Config, ReuseName, TenancySection};
use crate::operators::AdminRole;
use crate::state::AppState;
use crate::tenancy::names::{hooks, Dir, Guard, PlatformRecords, Writes, NAMES_AT_ONCE};

mod last_checkpoint_tests;

/// A bearer made at run time for `who`.
fn secret(who: &str) -> String {
    format!("{who}-{}", "0123456789abcdef".repeat(3))
}

/// The `[admin] token`: the platform's admin with tenancy on.
fn platform() -> String {
    secret("platform")
}

/// The bearer of `tenant`'s own admin operator.
fn tenant_admin(tenant: &str) -> String {
    secret(&format!("{tenant}-admin"))
}

fn sha256_hex(s: &str) -> String {
    crate::operators::token_sha256_hex(s)
}

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    config: Config,
    /// Resolves when the server started last has let go of the store.
    last: std::sync::Mutex<Option<Released>>,
}

type Released = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// A started server: its router and its state.
struct Server {
    app: axum::Router,
    state: Arc<AppState>,
}

impl Fixture {
    /// Tenancy on over an empty tenants directory, the tenants' keys in files, a SQLite store
    /// enabled for tenancy by the command (the first start finishes the step), and a
    /// platform viewer beside `[admin] token`.
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        for d in ["tenants", "keys", "store"] {
            std::fs::create_dir(root.join(d)).unwrap();
        }
        let key = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        });
        std::fs::write(root.join("issuer.pem"), key.private_key_pem()).unwrap();
        let mut config = Config::from_toml(&format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
             [issuer]\nissuer = \"https://attenuo.example\"\naudience = \"attenuo\"\n\
             private_key_pem_path = {:?}\n[audit]\ncheckpoint_every = 4\n\
             [admin]\nserve_on_main_listener = true\ntoken = \"{}\"\n",
            root.join("issuer.pem").display().to_string(),
            platform(),
        ))
        .unwrap();
        config.admin.operators = vec![AdminOperator {
            name: "platform-viewer".into(),
            token_sha256: sha256_hex(&secret("platform-viewer")),
            role: AdminRole::Viewer,
            expires_at: None,
            scope: Some("platform".into()),
            tenant: None,
        }];
        config.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(root.join("tenants")),
            egress_allow: vec!["mcp.example.com".into()],
            keys_directory: Some(root.join("keys")),
            ..TenancySection::default()
        });
        crate::tenancy::platform::platform_tests::pending_sqlite_for_tests(
            &mut config,
            &root.join("store"),
        );
        Self {
            _tmp: tmp,
            root,
            config,
            last: std::sync::Mutex::default(),
        }
    }

    /// Wait until the server before this one, which the test dropped, has let go of the
    /// store: a tenant's export sink can hold it for a moment longer. A start goes on after
    /// the wait in any case, and is refused if the store is still held.
    fn wait_for_the_last(&self) {
        use futures_util::FutureExt as _;
        let Some(mut released) = self.last.lock().unwrap().take() else {
            return;
        };
        let until = Instant::now() + Duration::from_secs(10);
        while released.as_mut().now_or_never().is_none() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// `tenant`'s directory with a `tenant.toml` (enabled or not) and an admin of its own.
    fn tenant(&self, tenant: &str, enabled: bool) {
        let dir = self.root.join("tenants").join(tenant);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(crate::tenancy::spec::TENANT_FILE),
            format!(
                "enabled = {enabled}\n[[operators]]\nname = \"admin-op\"\ntoken_sha256 = \
                 \"{}\"\nrole = \"admin\"\n",
                sha256_hex(&tenant_admin(tenant))
            ),
        )
        .unwrap();
    }

    /// `tenant`'s files do not load (a section a tenant may not have).
    fn spoil(&self, tenant: &str) {
        let dir = self.root.join("tenants").join(tenant);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(crate::tenancy::spec::TENANT_FILE),
            "[admin]\ntoken = \"x\"\n",
        )
        .unwrap();
    }

    fn remove(&self, tenant: &str) {
        std::fs::remove_dir_all(self.root.join("tenants").join(tenant)).unwrap();
    }

    /// `tenant`'s signing key file, as the server made it.
    fn key_file(&self, tenant: &str) -> PathBuf {
        self.root
            .join("keys")
            .join(tenant)
            .join(crate::tenancy::keys::SIGNING_FILE)
    }

    fn reuse(&mut self, entries: &[(&str, &str)]) {
        self.config.tenancy.as_mut().unwrap().reuse_names = entries
            .iter()
            .map(|(name, confirm)| ReuseName {
                name: (*name).to_owned(),
                confirm: (*confirm).to_owned(),
            })
            .collect();
    }

    fn try_start(&self) -> anyhow::Result<Server> {
        self.wait_for_the_last();
        let state = Arc::new(AppState::from_config(&self.config)?);
        *self.last.lock().unwrap() = Some(Box::pin(state.released()));
        let mut plain = self.config.clone();
        plain.tenancy = None;
        Ok(Server {
            app: crate::router(state.clone(), Vec::new(), &plain),
            state,
        })
    }

    fn start(&self) -> Server {
        self.try_start().expect("the server starts")
    }
}

impl Server {
    async fn send(&self, method: &str, path: &str, token: &str, body: &str) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn reload(&self) -> Value {
        let (status, body) = self
            .send("POST", "/admin/tenants/reload", &platform(), "{}")
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn retire_as(&self, tenant: &str, token: &str) -> (StatusCode, Value) {
        self.send(
            "POST",
            &format!("/admin/tenants/{tenant}/retire"),
            token,
            r#"{"reason": "the contract ended"}"#,
        )
        .await
    }

    async fn retire(&self, tenant: &str) -> (StatusCode, Value) {
        self.retire_as(tenant, &platform()).await
    }

    /// [`retire`](Self::retire) of a tenant whose chain nothing signed, as the operator accepts.
    async fn retire_unsigned(&self, tenant: &str) -> (StatusCode, Value) {
        let body = r#"{"reason": "the contract ended", "accept_unsigned": true}"#;
        let path = format!("/admin/tenants/{tenant}/retire");
        self.send("POST", &path, &platform(), body).await
    }

    /// The state of `tenant`'s row, `None` with no row.
    fn row(&self, tenant: &str) -> Option<NameState> {
        self.state
            .unscoped_audit()
            .tenant_names()
            .unwrap()
            .into_iter()
            .find(|r| r.tenant.as_str() == tenant)
            .map(|r| r.state)
    }

    /// Whether `tenant` is served: loaded, enabled, with routes.
    fn serves(&self, tenant: &str) -> bool {
        self.state
            .tenants()
            .routable(&TenantId::parse(tenant).unwrap())
            .is_some()
    }

    /// `tenant`'s `last_error` in the registry.
    fn last_error(&self, tenant: &str) -> Option<String> {
        self.state.tenants().others().entries[tenant]
            .last_error
            .clone()
    }

    fn chain_kid(&self, tenant: &str) -> Option<String> {
        self.state
            .unscoped_audit()
            .chain_signer_kid(&TenantId::parse(tenant).unwrap())
    }

    /// The `allow` records of `tool` in `tenant`'s chain, newest last, by record id.
    fn records_in(&self, tenant: &TenantId, tool: &str) -> Vec<String> {
        self.state
            .unscoped_audit()
            .chain_range(tenant, 1, 10_000)
            .unwrap()
            .into_iter()
            .filter(|e| e.record.tool == tool && e.record.decision == Decision::Allow)
            .map(|e| e.record.id.to_string())
            .collect()
    }

    /// Append `n` records to `tenant`'s chain, as its requests would.
    fn activity(&self, tenant: &str, n: usize) {
        let chain = self.state.stores_of(TenantId::parse(tenant).unwrap()).audit;
        for i in 0..n {
            let record = crate::routes::admin_record(
                &crate::takeover::who(),
                "admin.test.activity",
                Decision::Allow,
                crate::routes::REASON_ADMIN_ACTION,
                Vec::new(),
                json!({ "i": i }),
                self.state.now(),
            );
            chain.append(record).unwrap();
        }
    }

    /// Wait until `tenant`'s chain has a signed checkpoint (the signer runs in the
    /// background).
    fn signed(&self, tenant: &str) {
        let t = TenantId::parse(tenant).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let cps = self
                .state
                .unscoped_audit()
                .chain_checkpoints_before(&t, u64::MAX, 1)
                .unwrap();
            if !cps.is_empty() {
                return;
            }
            assert!(Instant::now() < deadline, "no checkpoint of {tenant}");
            std::thread::yield_now();
        }
    }

    /// Write the two records of an act on `tenant`'s name (its chain, then the platform
    /// chain, one id) and nothing else: what a stop between the records and the row leaves.
    /// With `twin` false, the platform chain's record is left out.
    fn records_only(&self, tenant: &str, tool: &str, twin: bool) -> String {
        let twin = twin.then_some((tool, RecordKind::Admin, Decision::Allow));
        self.records_with_twin(tenant, tool, twin)
    }

    /// [`records_only`](Self::records_only) with the platform chain's record, when written,
    /// of the tool, kind and decision given (same id).
    fn records_with_twin(
        &self,
        tenant: &str,
        tool: &str,
        twin: Option<(&str, RecordKind, Decision)>,
    ) -> String {
        let t = TenantId::parse(tenant).unwrap();
        let record = crate::routes::admin_record(
            &crate::takeover::who(),
            tool,
            Decision::Allow,
            crate::routes::REASON_ADMIN_ACTION,
            Vec::new(),
            json!({ "tenant": tenant }),
            self.state.now(),
        );
        let id = record.id.to_string();
        self.state
            .stores_of(t)
            .audit
            .append(record.clone())
            .unwrap();
        if let Some((tool, kind, decision)) = twin {
            let mut twin = record;
            twin.tool = tool.to_owned();
            twin.kind = kind;
            twin.decision = decision;
            crate::routes::platform_audit(&self.state)
                .unwrap()
                .append(twin)
                .unwrap();
        }
        id
    }

    /// The record id `tenant`'s row names.
    fn row_record(&self, tenant: &str) -> Option<String> {
        self.state
            .unscoped_audit()
            .tenant_names()
            .unwrap()
            .into_iter()
            .find(|r| r.tenant.as_str() == tenant)
            .and_then(|r| r.record_id)
    }
}

/// The confirmation a refusal of a retired name names (`confirm = "<digest>"`).
fn confirm_in(text: &str) -> String {
    let at = text.find("confirm = \"").expect("a confirmation") + "confirm = \"".len();
    text[at..at + 64].to_owned()
}

fn tenant_id(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

/// A retired name is refused at the next start: its directory serves nothing, its chain gets
/// no key, and its `last_error` says why and what serving it again would take over. Every
/// tenants reload refuses it too, and the others load.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retired_tenants_name_is_refused_after_a_restart() {
    let f = Fixture::new();
    f.tenant("acme", true);
    f.tenant("beta", true);
    let s = f.start();
    assert_eq!(s.row("acme"), Some(NameState::Served));
    assert_eq!(s.row("beta"), Some(NameState::Served));
    assert!(s.serves("acme"));
    f.tenant("acme", false);
    s.reload().await;
    let (status, body) = s.retire_unsigned("acme").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "retired");
    assert_eq!(s.row("acme"), Some(NameState::Retired));
    // A new party's directory under the old name, enabled.
    f.tenant("acme", true);
    drop(s);

    let s = f.start();
    assert!(!s.serves("acme"));
    assert!(s.serves("beta"));
    assert_eq!(s.chain_kid("acme"), None, "no key on the old chain");
    // Its files load, and still nothing is known of its policies, here and after a reload.
    let known = |s: &Server| s.state.tenancy().unwrap().policy_checks.names();
    assert_eq!(known(&s), ["beta"]);
    let why = s.last_error("acme").expect("refused");
    assert!(why.contains("tenant_name_retired"), "{why}");
    assert!(why.contains("never to give it to another party"), "{why}");
    assert!(why.contains("\"head_seq\""), "{why}");
    assert_eq!(confirm_in(&why).len(), 64);
    assert!(s
        .state
        .metrics
        .render()
        .contains("attenuo_tenant_name_reuse_refused_total 1\n"));

    // A reload refuses it too, and loads the others.
    let body = s.reload().await;
    assert_eq!(body["complete"], false);
    let refused = body["changes"]["refused"].as_array().unwrap();
    let acme = refused.iter().find(|r| r["name"] == "acme").unwrap();
    assert!(acme["reason"]
        .as_str()
        .unwrap()
        .contains("tenant_name_retired"));
    assert_eq!(acme["kept_previous"], false);
    assert!(!s.serves("acme"));
    assert!(s.serves("beta"));
    assert_eq!(known(&s), ["beta"]);
    assert_eq!(s.row("acme"), Some(NameState::Retired));
}

/// A directory that goes missing changes nothing: the name stays served through a reload and
/// a restart, and the directory coming back serves the tenant again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_directory_never_retires_a_name() {
    let f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    let kid = s.chain_kid("acme").expect("acme's key");
    f.remove("acme");
    let body = s.reload().await;
    assert_eq!(body["changes"]["removed"], json!(["acme"]));
    assert_eq!(s.row("acme"), Some(NameState::Served));
    drop(s);
    let s = f.start();
    assert_eq!(s.row("acme"), Some(NameState::Served));
    f.tenant("acme", true);
    s.reload().await;
    assert!(s.serves("acme"));
    assert_eq!(s.chain_kid("acme"), Some(kid));
    drop(s);
    let s = f.start();
    assert!(s.serves("acme"));
}

/// A store too busy for the first try of each read of the tenant names is asked again: a tenants
/// reload goes on, serves the tenants it served, and refuses a retired name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_busy_store_is_asked_again_for_the_tenant_names() {
    let f = Fixture::new();
    f.tenant("acme", true);
    f.tenant("beta", false);
    let s = f.start();
    assert_eq!(s.retire_unsigned("beta").await.0, StatusCode::OK);
    f.tenant("beta", true);
    let audit = &**s.state.unscoped_audit();
    crate::tenancy::names::hooks::start(audit);
    s.reload().await;
    // The names, the records of both names, the last act of each, and the counts of beta's.
    assert_eq!(crate::tenancy::names::hooks::end(audit), 5);
    assert!(s.serves("acme") && !s.serves("beta"));
    let why = s.last_error("beta").expect("beta is refused");
    assert!(why.contains("tenant_name_retired"), "{why}");
}

/// A disabled tenant keeps its name: through a reload and a restart its row stays served,
/// and enabling it again serves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disabled_tenant_is_not_retired() {
    let f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    f.tenant("acme", false);
    let body = s.reload().await;
    assert_eq!(body["changes"]["disabled"], json!(["acme"]));
    assert_eq!(s.row("acme"), Some(NameState::Served));
    drop(s);
    let s = f.start();
    assert_eq!(s.row("acme"), Some(NameState::Served));
    assert!(s.last_error("acme").is_none());
    f.tenant("acme", true);
    s.reload().await;
    assert!(s.serves("acme"));
}

/// A directory whose files do not load keeps its name: its row stays served (a new one gets
/// a row too), and once the files are fixed the tenant is served again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_tenant_directory_is_not_retired() {
    let f = Fixture::new();
    f.tenant("acme", true);
    f.spoil("beta");
    let s = f.start();
    assert_eq!(
        s.row("beta"),
        Some(NameState::Served),
        "a row for every directory"
    );
    f.spoil("acme");
    s.reload().await;
    assert_eq!(s.row("acme"), Some(NameState::Served));
    drop(s);
    let s = f.start();
    assert_eq!(s.row("acme"), Some(NameState::Served));
    assert!(!s
        .last_error("acme")
        .unwrap()
        .contains("tenant_name_retired"));
    f.tenant("acme", true);
    f.tenant("beta", true);
    s.reload().await;
    assert!(s.serves("acme"));
    assert!(s.serves("beta"));
}

/// The retire route takes a tenant that is disabled or has no directory, and nothing else:
/// an enabled tenant, a directory whose files do not load (even one that kept a disabled
/// spec), a name never served, `default`, `platform` and a name that is not a tenant's are
/// refused, and so are a bad reason, a viewer and a tenant's own admin (on its own name or
/// another's). A name is retired once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retire_needs_a_disabled_or_absent_tenant() {
    let f = Fixture::new();
    f.tenant("acme", true);
    f.tenant("beta", true);
    f.tenant("gamma", true);
    let s = f.start();
    let (status, body) = s.retire("acme").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "tenant_not_disabled");
    // Disabled, then files that do not load: the spec kept is disabled, but the directory
    // holds something else now.
    f.tenant("gamma", false);
    s.reload().await;
    f.spoil("gamma");
    s.reload().await;
    let (status, body) = s.retire("gamma").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "tenant_not_disabled");
    for segment in ["zeta", "default", "platform", "Bad", "a..b"] {
        let (status, body) = s.retire(segment).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{segment}: {body}");
        assert_eq!(body["code"], "tenant_unknown", "{segment}");
    }
    f.tenant("acme", false);
    s.reload().await;
    for bad in [
        r#"{"reason": ""}"#,
        r#"{"reason": "a\u0007b"}"#,
        r#"{}"#,
        r#"{"reason": "x", "y": 1}"#,
    ] {
        let (status, body) = s
            .send("POST", "/admin/tenants/acme/retire", &platform(), bad)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    let long = json!({ "reason": "x".repeat(501) }).to_string();
    let (status, _) = s
        .send("POST", "/admin/tenants/acme/retire", &platform(), &long)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = s.retire_as("acme", &secret("platform-viewer")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    // A tenant's admin is no platform admin: its token is no credential on the platform's
    // path, and its own admin path has no such route, for its own name or another's.
    for name in ["acme", "beta"] {
        let (status, body) = s.retire_as(name, &tenant_admin("beta")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {body}");
        let (status, body) = s
            .send(
                "POST",
                &format!("/t/beta/admin/tenants/{name}/retire"),
                &tenant_admin("beta"),
                r#"{"reason": "mine now"}"#,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{name}: {body}");
    }
    assert_eq!(s.row("acme"), Some(NameState::Served));
    assert_eq!(s.row("beta"), Some(NameState::Served));
    let (status, body) = s.retire_unsigned("acme").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = s.retire("acme").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "tenant_name_retired");
    // No directory at all: retired.
    f.remove("beta");
    s.reload().await;
    let (status, body) = s.retire_unsigned("beta").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(s.row("beta"), Some(NameState::Retired));
}

/// A retire writes `tenant.retired` to the tenant's own chain and to the platform chain, one
/// record id, sets the row and marks the tenant's export cursors inactive, the rows kept;
/// another tenant's cursors are left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retire_marks_the_export_cursors_inactive_and_records_it_in_both_chains() {
    let f = Fixture::new();
    f.tenant("acme", true);
    f.tenant("beta", true);
    let s = f.start();
    let audit = s.state.unscoped_audit();
    let spec = |n: &str| ExportSinkSpec {
        name: n.into(),
        max_lag_records: None,
        start: ExportStart::Beginning,
    };
    for t in ["acme", "beta"] {
        audit
            .chain_export_cursors(&tenant_id(t))
            .unwrap()
            .export_register(&[spec("siem")], s.state.now())
            .unwrap();
    }
    f.tenant("acme", false);
    s.reload().await;
    let (status, body) = s.retire_unsigned("acme").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["audit_id"].as_str().unwrap().to_owned();
    let acme = tenant_id("acme");
    assert_eq!(s.records_in(&acme, TOOL_TENANT_RETIRED), vec![id.clone()]);
    let head = audit.chain_head(&acme).unwrap().unwrap();
    assert_eq!(
        head.record.tool, TOOL_TENANT_RETIRED,
        "its history ends with why"
    );
    assert_eq!(
        s.records_in(&TenantId::platform(), TOOL_TENANT_RETIRED),
        vec![id.clone()]
    );
    let row = audit
        .tenant_names()
        .unwrap()
        .into_iter()
        .find(|r| r.tenant == acme)
        .unwrap();
    assert_eq!(row.record_id.as_deref(), Some(id.as_str()));
    let cursors = |t: &str| {
        audit
            .chain_export_cursors(&tenant_id(t))
            .unwrap()
            .export_cursors()
            .unwrap()
            .into_iter()
            .map(|c| (c.name, c.active))
            .collect::<Vec<_>>()
    };
    assert_eq!(cursors("acme"), vec![("siem".to_owned(), false)]);
    assert_eq!(cursors("beta"), vec![("siem".to_owned(), true)]);
}

/// A confirmation is for the files it was taken with: other files under the name (here a
/// display name added) make it stale, though no count changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmation_does_not_serve_other_files() {
    let mut f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    s.activity("acme", 4);
    s.signed("acme");
    f.tenant("acme", false);
    s.reload().await;
    assert_eq!(s.retire("acme").await.0, StatusCode::OK);
    f.tenant("acme", true);
    let body = s.reload().await;
    let confirm = confirm_in(body["changes"]["refused"][0]["reason"].as_str().unwrap());
    drop(s);
    let toml = f
        .root
        .join("tenants/acme")
        .join(crate::tenancy::spec::TENANT_FILE);
    let text = std::fs::read_to_string(&toml).unwrap();
    std::fs::write(&toml, format!("display_name = \"Other\"\n{text}")).unwrap();
    f.reuse(&[("acme", &confirm)]);
    let s = f.start();
    let body = s.reload().await;
    let why = body["changes"]["refused"][0]["reason"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(why.contains("not the digest of the counts now"), "{why}");
    assert_ne!(confirm_in(&why), confirm);
    assert!(!s.serves("acme"));
    assert_eq!(s.row("acme"), Some(NameState::Retired));
}

/// A disabled tenant is retired when its chain is past its bound of unsigned entries: the chain
/// has no keys while the tenant is disabled, so nothing can shorten it. Both chains get the
/// record, and the name is refused from then on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disabled_tenant_is_retired_past_the_bound_of_unsigned_entries() {
    let mut f = Fixture::new();
    f.config.audit.checkpoint_every = 1000;
    f.tenant("acme", true);
    let s = f.start();
    s.activity("acme", 3);
    drop(s);
    f.tenant("acme", false);
    f.config.audit.checkpoint_every = 1;
    let s = f.start();
    assert_eq!(s.chain_kid("acme"), None);
    let (status, body) = s.retire_unsigned("acme").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(s.row("acme"), Some(NameState::Retired));
    let mine = s.records_in(&tenant_id("acme"), TOOL_TENANT_RETIRED);
    assert_eq!(mine.len(), 1);
    assert_eq!(
        s.records_in(&TenantId::platform(), TOOL_TENANT_RETIRED),
        mine
    );
}

/// The platform chain refuses its record of a retire while the tenant's chain is past its bound of
/// unsigned entries: the tenant's chain has the `allow` and then the `deny` that says that it was
/// not made. The tenant stays as it was, and the next retire is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_not_made_is_corrected_past_the_bound_of_unsigned_entries() {
    let mut f = Fixture::new();
    f.config.audit.checkpoint_every = 1000;
    f.tenant("acme", true);
    let s = f.start();
    s.activity("acme", 3);
    drop(s);
    f.tenant("acme", false);
    f.config.audit.checkpoint_every = 1;
    let s = f.start();
    // The tenant's own record goes by, then the platform's is refused.
    let refused = attenuo_audit::CommitFault::BusyLeftOpen;
    s.state.unscoped_audit().fail_commit_after(1, refused, true);
    let (status, body) = s.retire_unsigned("acme").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["code"], "admin_action_not_audited", "{body}");
    let rows = s
        .state
        .unscoped_audit()
        .chain_range(&tenant_id("acme"), 4, 100)
        .unwrap();
    let said: Vec<_> = rows
        .iter()
        .map(|e| (e.record.tool.as_str(), e.record.decision.clone()))
        .collect();
    assert_eq!(
        said,
        [
            (TOOL_TENANT_RETIRED, Decision::Allow),
            (TOOL_TENANT_RETIRED, Decision::Deny)
        ]
    );
    assert_eq!(rows[1].record.reason, attenuo_audit::TENANT_NOT_RETIRED);
    assert_eq!(retires(&s, Decision::Allow), [1, 0]);
    assert_eq!(s.row("acme"), Some(NameState::Served));
    assert!(still_loaded(&s));
    let (status, body) = s.retire_unsigned("acme").await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A retired name is served again only with the current confirmation, by a tenants reload:
/// a wrong one is refused, a current one at a start waits for the reload, and one that went
/// stale (the old chain grew) is refused. Then `tenant.name_reused` is in both chains, one id,
/// and the row is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reuse_names_needs_the_current_confirmation() {
    let mut f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    s.activity("acme", 4);
    s.signed("acme");
    f.tenant("acme", false);
    s.reload().await;
    assert_eq!(s.retire("acme").await.0, StatusCode::OK);
    f.tenant("acme", true);
    let body = s.reload().await;
    let refused = body["changes"]["refused"].as_array().unwrap();
    let why = refused[0]["reason"].as_str().unwrap().to_owned();
    let confirm = confirm_in(&why);
    drop(s);

    let wrong: String = confirm
        .chars()
        .map(|c| if c == '0' { '1' } else { '0' })
        .collect();
    // Every character counts: one that is wrong at the end only is refused too.
    let nearly = format!("{}{}", &confirm[..63], &wrong[63..]);
    for wrong in [wrong, nearly] {
        f.reuse(&[("acme", &wrong)]);
        let s = f.start();
        let why = s.last_error("acme").unwrap();
        assert!(why.contains("not the digest of the counts now"), "{why}");
        s.reload().await;
        assert!(!s.serves("acme"));
        assert_eq!(s.row("acme"), Some(NameState::Retired));
    }

    f.reuse(&[("acme", &confirm)]);
    let s = f.start();
    let why = s.last_error("acme").unwrap();
    assert!(why.contains("not at a start"), "{why}");
    assert!(!s.serves("acme"));
    // The old chain grows (the platform reads or prunes it; here a record): stale.
    s.activity("acme", 1);
    let body = s.reload().await;
    let why = body["changes"]["refused"][0]["reason"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(why.contains("not the digest of the counts now"), "{why}");
    assert!(!s.serves("acme"));
    drop(s);

    let fresh = {
        let s = f.start();
        confirm_in(&s.last_error("acme").unwrap())
    };
    assert_ne!(fresh, confirm);
    f.reuse(&[("acme", &fresh)]);
    let s = f.start();
    let body = s.reload().await;
    assert_eq!(body["changes"]["added"], json!(["acme"]), "{body}");
    assert!(s.serves("acme"));
    assert_eq!(s.row("acme"), Some(NameState::Served));
    let acme = tenant_id("acme");
    let mine = s.records_in(&acme, TOOL_TENANT_NAME_REUSED);
    assert_eq!(mine.len(), 1);
    assert_eq!(
        s.records_in(&TenantId::platform(), TOOL_TENANT_NAME_REUSED),
        mine
    );
    // A second reload with the entry left in place changes nothing.
    s.reload().await;
    assert_eq!(s.records_in(&acme, TOOL_TENANT_NAME_REUSED).len(), 1);
    assert!(s.serves("acme"));
}

/// The connections of a retired name's users stay, and serving the name again would take them
/// over: the refusal counts them, those of no other tenant, and a confirmation given before one
/// of them went is stale.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retired_names_connections_are_counted_and_confirmed() {
    let mut f = Fixture::new();
    for name in ["acme", "beta"] {
        f.tenant(name, true);
    }
    let s = f.start();
    s.activity("acme", 4);
    s.signed("acme");
    drop(s);
    let path = f.config.audit.sqlite_path.clone();
    let db = |sql: &str| {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch(sql).unwrap();
        db.query_row(
            "SELECT count(*) FROM user_connections WHERE tenant = 'acme'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
    };
    let mut rows = 0;
    for (tenant, n) in [("acme", 1), ("acme", 2), ("beta", 3)] {
        rows = db(&format!(
            "INSERT INTO user_connections (tenant, id, provider, user_tag, user_info, \
             credential, state, version, created_at, updated_at) \
             VALUES ('{tenant}', '{n:032x}', 'github', 't1:{n:032x}', '{{\"ct\":\"AA\"}}', \
             '{{\"ct\":\"AB\"}}', 'connected', 1, '2026-12-10T00:00:00Z', \
             '2026-12-10T00:00:00Z')"
        ));
    }
    assert_eq!(rows, 2);

    f.tenant("acme", false);
    let s = f.start();
    assert_eq!(s.retire("acme").await.0, StatusCode::OK);
    f.tenant("acme", true);
    s.reload().await;
    let why = s.last_error("acme").unwrap();
    assert!(why.contains("\"user_connections\":2"), "{why}");
    let confirm = confirm_in(&why);
    drop(s);

    let one = format!("DELETE FROM user_connections WHERE id = '{:032x}'", 1);
    assert_eq!(db(&one), 1);
    f.reuse(&[("acme", &confirm)]);
    let s = f.start();
    s.reload().await;
    let why = s.last_error("acme").unwrap();
    assert!(why.contains("not the digest of the counts now"), "{why}");
    assert!(why.contains("\"user_connections\":1"), "{why}");
    assert!(!s.serves("acme"));
    let confirm = confirm_in(&why);
    drop(s);

    f.reuse(&[("acme", &confirm)]);
    let s = f.start();
    s.reload().await;
    assert!(s.serves("acme"));
    assert_eq!(db(""), 1);
}

/// A confirmed reuse is served with `checkpoint_every = 1`: the record of the retire is the one
/// unsigned entry the old chain's bound takes, and the record of the reuse goes to the chain
/// before it has its keys. Under them the signer then covers both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_is_reused_past_the_bound_of_unsigned_entries() {
    let mut f = Fixture::new();
    f.config.audit.checkpoint_every = 1;
    f.tenant("acme", true);
    let s = f.start();
    s.activity("acme", 2);
    s.signed("acme");
    f.tenant("acme", false);
    s.reload().await;
    let (status, body) = s.retire("acme").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    drop(s);
    f.tenant("acme", true);
    let confirm = confirm_in(&f.start().last_error("acme").unwrap());
    f.reuse(&[("acme", &confirm)]);
    let s = f.start();
    s.reload().await;
    assert!(s.serves("acme"));
    let acme = tenant_id("acme");
    assert_eq!(s.records_in(&acme, TOOL_TENANT_NAME_REUSED).len(), 1);
    let audit = s.state.unscoped_audit();
    let head = audit.chain_head(&acme).unwrap().unwrap().seq;
    let cp = audit.chain_checkpoint_signed(&acme, s.state.now()).unwrap();
    assert!(cp.seq >= head);
}

/// While a takeover holds its records back, a confirmed reuse waits: the name is refused, no
/// record is written and the row stays retired. The next tenants reload serves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmed_reuse_waits_while_a_takeover_holds() {
    let mut f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    s.activity("acme", 4);
    s.signed("acme");
    f.tenant("acme", false);
    s.reload().await;
    assert_eq!(s.retire("acme").await.0, StatusCode::OK);
    drop(s);
    f.tenant("acme", true);
    let confirm = confirm_in(&f.start().last_error("acme").unwrap());
    f.reuse(&[("acme", &confirm)]);
    let s = f.start();
    let tenancy = Arc::clone(s.state.tenancy().unwrap());
    let scan = tenancy
        .scan(s.state.now(), s.state.tenants().guard())
        .unwrap();
    assert_eq!(tenancy.policy_checks.names(), ["acme"], "its files load");
    let takeover = crate::cluster::Scope::Takeover {
        term: 1,
        epoch: 1,
        attempt: 1,
    };
    let verdict = crate::cluster::Scope::run(Some(takeover), || {
        crate::cluster_status::begin_holding(&s.state);
        let who = crate::takeover::who();
        let verdict =
            crate::tenancy::names::at_reload(&s.state, &tenancy, &who, &scan, s.state.now());
        crate::cluster_status::end_holding(&s.state);
        verdict.unwrap()
    });
    assert!(verdict.reused.is_empty());
    let why = &verdict.refused["acme"];
    assert!(why.contains(crate::tenancy::names::NAME_RETIRED), "{why}");
    // The refusal forgets it, whether or not a reload still waits for it.
    assert!(tenancy.policy_checks.names().is_empty());
    let acme = tenant_id("acme");
    assert!(s.records_in(&acme, TOOL_TENANT_NAME_REUSED).is_empty());
    assert_eq!(s.row("acme"), Some(NameState::Retired));
    s.reload().await;
    assert_eq!(s.records_in(&acme, TOOL_TENANT_NAME_REUSED).len(), 1);
    assert!(s.serves("acme"));
}

/// A confirmed reuse of a name whose old chain's import does not agree with its marker is
/// refused for that directory only: nothing is written in the chain, the row stays retired, and
/// the reload loads the other tenants.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reuse_of_a_name_whose_import_does_not_agree_is_refused_alone() {
    let mut f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    s.activity("acme", 4);
    s.signed("acme");
    f.tenant("acme", false);
    s.reload().await;
    assert_eq!(s.retire("acme").await.0, StatusCode::OK);
    drop(s);
    f.tenant("acme", true);
    let confirm = confirm_in(&f.start().last_error("acme").unwrap());
    f.reuse(&[("acme", &confirm)]);
    let s = f.start();
    // A marker for a chain that was not imported, which no config pins.
    rusqlite::Connection::open(&f.config.audit.sqlite_path)
        .unwrap()
        .execute(
            "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:acme', '{}')",
            [],
        )
        .unwrap();
    f.tenant("beta", true);
    let body = s.reload().await;
    let why = s.last_error("acme").unwrap();
    assert!(why.contains("tenant_import_unpinned"), "{why}");
    assert_eq!(body["changes"]["added"], json!(["beta"]), "{body}");
    let acme = tenant_id("acme");
    assert!(s.records_in(&acme, TOOL_TENANT_NAME_REUSED).is_empty());
    assert_eq!(s.row("acme"), Some(NameState::Retired));
    assert!(!s.serves("acme"));
    assert!(s.serves("beta"));
}

/// How [`Transit`] answers a request.
#[derive(Clone)]
pub(crate) enum Reply {
    /// This status and body.
    Text(u16, String),
    /// Nothing, until the test ends.
    Never,
}

/// A small server in Vault's place: it answers the read of a key and a signature as told.
pub(crate) struct Transit {
    pub(crate) address: String,
    replies: Arc<std::sync::Mutex<(Reply, Reply)>>,
}

impl Transit {
    pub(crate) fn start() -> Self {
        use std::io::{BufRead as _, Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let replies = Arc::new(std::sync::Mutex::new((Reply::Never, Reply::Never)));
        let said = Arc::clone(&replies);
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            for conn in listener.incoming() {
                let Ok(mut conn) = conn else { break };
                let mut reader = std::io::BufReader::new(conn.try_clone().unwrap());
                let (mut first, mut length) = (String::new(), 0);
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(n) = lower.strip_prefix("content-length:") {
                        length = n.trim().parse().unwrap();
                    }
                    if first.is_empty() {
                        first = line;
                    }
                }
                let mut body = vec![0; length];
                let _ = reader.read_exact(&mut body);
                let (key, sign) = said.lock().unwrap().clone();
                match if first.starts_with("GET") { key } else { sign } {
                    Reply::Text(status, text) => {
                        let _ = write!(
                            conn,
                            "HTTP/1.1 {status} Told\r\ncontent-type: application/json\r\n\
                             content-length: {}\r\nconnection: close\r\n\r\n{text}",
                            text.len()
                        );
                    }
                    Reply::Never => kept.push(conn),
                }
            }
        });
        Self { address, replies }
    }

    /// Answer the read of the key with `key` and a signature with `sign` from now on.
    pub(crate) fn say(&self, key: Reply, sign: Reply) {
        *self.replies.lock().unwrap() = (key, sign);
    }

    /// Vault's answer to the read of a key of type `kind` whose one version is `issuer`'s.
    pub(crate) fn listing(issuer: &attenuo_token::Issuer, kind: &str) -> Reply {
        use base64::Engine as _;
        let raw = issuer.detached_signer().public_key();
        let public = base64::engine::general_purpose::STANDARD.encode(raw);
        Reply::Text(
            200,
            json!({"data": {"type": kind, "derived": false, "latest_version": 1,
                "keys": {"1": {"public_key": public}}}})
            .to_string(),
        )
    }

    /// `config` with the tenants' keys at this server, `tenant`'s pinned to `kid`, the token
    /// in a file of `root`. One try of 500 ms for each request.
    pub(crate) fn config(
        &self,
        config: &Config,
        root: &std::path::Path,
        tenant: &str,
        kid: &str,
    ) -> Config {
        let token = root.join("vault-token");
        std::fs::write(&token, secret("vault")).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&token, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let mut vault = config.clone();
        vault.issuer.vault = Some(
            toml::from_str(&format!(
                "address = \"{}\"\nmount = \"transit\"\nkey = \"main\"\nkey_version = 1\n\
                 expected_kids = [\"main-kid\"]\ntoken_path = {:?}\ntimeout_ms = 500\n\
                 max_attempts = 1\n",
                self.address,
                token.display().to_string(),
            ))
            .unwrap(),
        );
        vault.issuer.private_key_pem_path = None;
        let t = vault.tenancy.as_mut().unwrap();
        t.keys_directory = None;
        t.vault = Some(
            toml::from_str(&format!(
                "key_prefix = \"tenant-\"\n[platform]\nkey_version = 1\n\
                 expected_kids = [\"platform-kid\"]\n[tenants.{tenant}]\nkey_version = 1\n\
                 expected_kids = [\"{kid}\"]\n"
            ))
            .unwrap(),
        );
        vault
    }
}

/// A tenant's own keys that Vault does not give now may be read later: it does not answer, not
/// in time, says it cannot serve now, or limits the rate, at the read of the key or at the
/// signature that tests it. Not those of a broken key file, of a Vault key the config does not
/// pin, or whose pin, type, name or token Vault's answer refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_keys_vault_may_give_later_are_worth_another_try() {
    let f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    let spec = s.state.tenants().others().entries["acme"]
        .spec
        .clone()
        .unwrap();
    let ask = |config: &Config| {
        let tenancy = crate::tenancy::Tenancy::from_config(config)
            .unwrap()
            .unwrap();
        tokio::task::block_in_place(|| {
            crate::tenancy::names::own_keys_of(&s.state, &tenancy, &spec)
        })
        .map(drop)
        .map_err(|e| (e.why, e.retry))
    };
    assert_eq!(ask(&f.config), Ok(()));
    std::fs::write(f.key_file("acme"), "no key").unwrap();
    assert_eq!(ask(&f.config), Err(("key_file_invalid".into(), false)));
    let signer = |retry| Err(("keys_signer_failed".to_owned(), retry));
    let issuer = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let transit = Transit::start();
    let config = transit.config(&f.config, &f.root, "acme", &issuer.key_id());
    // Nothing answers at that address.
    let mut gone = config.clone();
    gone.issuer.vault.as_mut().unwrap().address = "http://127.0.0.1:1".into();
    assert_eq!(ask(&gone), signer(true));
    // No pin, and a token file that is not there: nothing is asked.
    let other = transit.config(&f.config, &f.root, "beta", &issuer.key_id());
    assert_eq!(ask(&other), signer(false));
    let mut no_token = config.clone();
    let vault = no_token.issuer.vault.as_mut().unwrap();
    vault.token_path = Some(f.root.join("no-such-token"));
    assert_eq!(ask(&no_token), signer(false));

    let said = |status: u16| Reply::Text(status, r#"{"errors": ["told"]}"#.to_owned());
    let key = || Transit::listing(&issuer, "ed25519");
    let other_type = Transit::listing(&issuer, "aes256-gcm96");
    let not_json = Reply::Text(200, "<html>".to_owned());
    let bad_signature = || {
        use base64::Engine as _;
        let sig = base64::engine::general_purpose::STANDARD.encode([7u8; 64]);
        let body = json!({"data": {"signature": format!("vault:v1:{sig}"), "key_version": 1}});
        Reply::Text(200, body.to_string())
    };
    for (what, read, sign, retry) in [
        ("503", said(503), Reply::Never, true),
        ("429", said(429), Reply::Never, true),
        ("no answer in time", Reply::Never, Reply::Never, true),
        ("401", said(401), Reply::Never, false),
        // A redirect is not followed: a standby answers so, and a wrong address may too.
        ("307", said(307), Reply::Never, true),
        ("403", said(403), Reply::Never, false),
        ("404", said(404), Reply::Never, false),
        // A node that cannot serve the request yet; another one may.
        ("412", said(412), Reply::Never, true),
        ("472", said(472), Reply::Never, true),
        ("473", said(473), Reply::Never, true),
        ("another type", other_type, Reply::Never, false),
        ("not JSON", not_json, Reply::Never, false),
        ("a signature: 503", key(), said(503), true),
        ("a signature: 429", key(), said(429), true),
        ("a signature: no answer in time", key(), Reply::Never, true),
        ("a signature: 403", key(), said(403), false),
        (
            "a signature that does not verify",
            key(),
            bad_signature(),
            false,
        ),
    ] {
        transit.say(read, sign);
        assert_eq!(ask(&config), signer(retry), "{what}");
    }
    // A pin of another key than Vault's.
    let elsewhere =
        attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let config = transit.config(&f.config, &f.root, "acme", &elsewhere.key_id());
    transit.say(key(), said(503));
    assert_eq!(ask(&config), signer(false), "another key");
}

/// The current confirmation is not enough: the tenant's keys must verify the old chain's
/// newest checkpoint. A new key (another party's) is refused (`tenant_name_reuse_keys`) and
/// the name stays retired; the old key takes the rows back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reuse_names_needs_a_key_that_verifies_the_old_chain() {
    let mut f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    s.activity("acme", 4);
    s.signed("acme");
    f.tenant("acme", false);
    s.reload().await;
    assert_eq!(s.retire("acme").await.0, StatusCode::OK);
    drop(s);
    // Another party's key in the old name's place.
    let old_key = std::fs::read(f.key_file("acme")).unwrap();
    let other = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    std::fs::write(f.key_file("acme"), other.private_key_pem()).unwrap();
    f.tenant("acme", true);
    let confirm = {
        let s = f.start();
        confirm_in(&s.last_error("acme").unwrap())
    };
    f.reuse(&[("acme", &confirm)]);
    let s = f.start();
    let body = s.reload().await;
    let why = body["changes"]["refused"][0]["reason"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(why.contains("tenant_name_reuse_keys"), "{why}");
    assert!(!s.serves("acme"));
    assert_eq!(s.row("acme"), Some(NameState::Retired));
    assert!(s
        .records_in(&tenant_id("acme"), TOOL_TENANT_NAME_REUSED)
        .is_empty());
    // The old key back: served.
    std::fs::write(f.key_file("acme"), old_key).unwrap();
    s.reload().await;
    assert!(s.serves("acme"));
    assert_eq!(s.row("acme"), Some(NameState::Served));
}

/// Hold the read of `tenant`'s own keys until the answer is dropped, with a limit of 300 ms for
/// it (a held read blocks its thread, so the clock cannot be paused).
fn hold_own_keys(s: &AppState, tenant: &'static str) -> std::sync::mpsc::Sender<()> {
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = std::sync::Mutex::new(held);
    let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
        if name == tenant {
            let _ = held.lock().unwrap().recv();
        }
    });
    *s.tenancy().unwrap().before_key_read.lock().unwrap() = Some(hook);
    s.reload_reads.set_limit(
        &format!("the keys of tenant `{tenant}`"),
        std::time::Duration::from_millis(300),
    );
    release
}

/// A reused name whose key file does not answer is refused, with why; the other tenants load,
/// and the name is served by the next reload once the file answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reused_names_key_that_hangs_holds_no_reload() {
    let mut f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    s.activity("acme", 4);
    s.signed("acme");
    f.tenant("acme", false);
    s.reload().await;
    assert_eq!(s.retire("acme").await.0, StatusCode::OK);
    drop(s);
    f.tenant("acme", true);
    let confirm = confirm_in(&f.start().last_error("acme").unwrap());
    f.reuse(&[("acme", &confirm)]);
    // Another key while the server starts, so the name waits for a reload.
    let old_key = std::fs::read(f.key_file("acme")).unwrap();
    std::fs::write(f.key_file("acme"), "no key").unwrap();
    let s = f.start();
    assert!(!s.serves("acme"));
    std::fs::write(f.key_file("acme"), old_key).unwrap();
    f.tenant("beta", true);
    let release = hold_own_keys(&s.state, "acme");
    let reload = tokio::time::timeout(std::time::Duration::from_secs(20), s.reload());
    let body = reload.await.expect("the reload waits for a held read");
    let why = body["changes"]["refused"][0]["reason"].as_str().unwrap();
    assert!(
        why.contains("reading its keys: not done within 0.3 s"),
        "{why}"
    );
    assert!(!s.serves("acme"));
    assert_eq!(s.row("acme"), Some(NameState::Retired));
    assert!(s.serves("beta"));
    // Such a read is worth another try: a retire that needs it answers 503.
    let spec = s.state.tenants().others().entries["beta"].spec.clone();
    let held_beta = hold_own_keys(&s.state, "beta");
    let tenancy = Arc::clone(s.state.tenancy().unwrap());
    let spec = spec.unwrap();
    // Two reads that hang are all there are of one name: the next is refused at once.
    for why in [
        "not done within 0.3 s",
        "not done within 0.3 s",
        "2 earlier reads have not ended",
    ] {
        let unread = tokio::task::block_in_place(|| {
            crate::tenancy::names::own_keys_of(&s.state, &tenancy, &spec).unwrap_err()
        });
        assert!(unread.retry, "{}", unread.why);
        assert!(unread.why.contains(why), "{}", unread.why);
    }
    drop(held_beta);
    drop(release);
    s.reload().await;
    assert!(s.serves("acme"));
}

/// A server that may serve the names `names` again, retired by the one before it, at the next
/// tenants reload.
async fn names_to_serve_again(names: [&str; 3]) -> (Fixture, Server) {
    let mut f = Fixture::new();
    for name in names {
        f.tenant(name, true);
    }
    let s = f.start();
    for name in names {
        s.activity(name, 4);
        s.signed(name);
        f.tenant(name, false);
    }
    s.reload().await;
    for name in names {
        assert_eq!(s.retire(name).await.0, StatusCode::OK);
        f.tenant(name, true);
    }
    drop(s);
    let first = f.start();
    let confirms = names.map(|n| confirm_in(&first.last_error(n).unwrap()));
    drop(first);
    let reuse: Vec<(&str, &str)> = names
        .into_iter()
        .zip(confirms.iter().map(String::as_str))
        .collect();
    f.reuse(&reuse);
    // Other keys while the server starts, so the names wait for a reload.
    let keys = names.map(|n| std::fs::read(f.key_file(n)).unwrap());
    for name in names {
        std::fs::write(f.key_file(name), "no key").unwrap();
    }
    let s = f.start();
    for (name, key) in names.iter().zip(&keys) {
        assert!(!s.serves(name));
        std::fs::write(f.key_file(name), key).unwrap();
    }
    (f, s)
}

/// The keys of all the names one reload serves again share one limit: when the files of the
/// first ones hang, the rest are refused with why, and the reload ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_keys_of_all_the_reused_names_have_a_limit_together() {
    let names = ["n1", "n2", "n3"];
    let (_f, s) = names_to_serve_again(names).await;
    let release = hold_own_keys(&s.state, "n1");
    let ms = std::time::Duration::from_millis(300);
    s.state.reload_reads.set_limits(&[("the keys of", ms)]);
    let reload = tokio::time::timeout(std::time::Duration::from_secs(20), s.reload());
    let body = reload.await.expect("the reload waits for a held read");
    let refused = body["changes"]["refused"].as_array().unwrap();
    let why = |i: usize| refused[i]["reason"].as_str().unwrap();
    assert_eq!(refused.len(), 3, "{body}");
    assert!(why(0).contains("not done within 0.3 s"), "{}", why(0));
    for i in [1, 2] {
        assert!(
            why(i).contains("took the 0.3 s there are for all"),
            "{}",
            why(i)
        );
    }
    drop(release);
    s.reload().await;
    for name in names {
        assert!(s.serves(name), "{name}");
    }
}

/// The keys of one name that hang take no more than the limit of one read of the time there is
/// for all of them: the other names are served by the same reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_names_keys_that_hang_leave_time_for_the_other_names() {
    let (_f, s) = names_to_serve_again(["n1", "n2", "n3"]).await;
    let release = hold_own_keys(&s.state, "n1");
    // The limits of the server: the time of all is longer than the one of a read.
    s.state.reload_reads.set_limits(&[]);
    let reload = tokio::time::timeout(std::time::Duration::from_secs(20), s.reload());
    let body = reload.await.expect("the reload waits for a held read");
    let refused = body["changes"]["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 1, "{body}");
    let why = refused[0]["reason"].as_str().unwrap();
    assert!(
        why.contains("reading its keys: not done within 5 s"),
        "{why}"
    );
    assert!(s.serves("n2") && s.serves("n3") && !s.serves("n1"));
    drop(release);
    s.reload().await;
    assert!(s.serves("n1"));
}

/// A chain with no signed checkpoint and no anchor proves no key: the reuse is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reuse_of_a_chain_nothing_signed_is_refused() {
    let mut f = Fixture::new();
    f.tenant("acme", false);
    let s = f.start();
    assert_eq!(s.retire_unsigned("acme").await.0, StatusCode::OK);
    f.tenant("acme", true);
    let body = s.reload().await;
    let confirm = confirm_in(body["changes"]["refused"][0]["reason"].as_str().unwrap());
    drop(s);
    f.reuse(&[("acme", &confirm)]);
    let s = f.start();
    let body = s.reload().await;
    let why = body["changes"]["refused"][0]["reason"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(why.contains("tenant_name_reuse_keys"), "{why}");
    assert!(why.contains("no signed checkpoint or anchor"), "{why}");
    assert_eq!(s.row("acme"), Some(NameState::Retired));
}

/// How many records of a retire with `decision` each chain holds: `acme`'s, the platform's.
fn retires(s: &Server, decision: Decision) -> [usize; 2] {
    [tenant_id("acme"), TenantId::platform()].map(|chain| {
        let rows = s
            .state
            .unscoped_audit()
            .chain_range(&chain, 1, 10_000)
            .unwrap();
        rows.iter()
            .filter(|e| e.record.tool == TOOL_TENANT_RETIRED && e.record.decision == decision)
            .count()
    })
}

/// Whether `acme`, disabled, is still in the registry as its files say.
fn still_loaded(s: &Server) -> bool {
    let others = s.state.tenants().others();
    let entry = &others.entries["acme"];
    entry.spec.is_some() && entry.last_error.is_none()
}

/// The platform's record of a retire is committed and its answer is lost: the record is found
/// by its id, so the retire is made and answered as any other, with no `deny` after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_whose_commit_answer_is_lost_is_answered_as_made() {
    for lookup_answers in [true, false] {
        let f = Fixture::new();
        f.tenant("acme", false);
        let s = f.start();
        // The tenant's own record goes by, then the platform's.
        s.state.unscoped_audit().fail_commit_after(
            1,
            attenuo_audit::CommitFault::ErrorAfterCommit,
            lookup_answers,
        );
        let (status, body) = s.retire_unsigned("acme").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["state"], "retired");
        let id = body["audit_id"].as_str().unwrap().to_owned();
        for chain in [tenant_id("acme"), TenantId::platform()] {
            assert_eq!(
                s.records_in(&chain, TOOL_TENANT_RETIRED),
                std::slice::from_ref(&id)
            );
        }
        assert_eq!(retires(&s, Decision::Deny), [0, 0]);
        assert_eq!(s.row("acme"), Some(NameState::Retired));
        assert_eq!(s.row_record("acme").as_deref(), Some(id.as_str()));
        assert!(!still_loaded(&s));
        drop(s);
        let why = f.start().last_error("acme").unwrap();
        assert!(why.contains("tenant_name_retired"), "{why}");
    }
}

/// The platform's record is not committed: the name is served as before, each chain that may
/// hold the retire gets a `deny`, and a second request retires the name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_that_was_not_committed_leaves_the_tenant_as_it_was() {
    use attenuo_audit::CommitFault::{AutoRolledBack, BusyLeftOpen};
    for (fault, denies) in [(AutoRolledBack, [1, 1]), (BusyLeftOpen, [1, 0])] {
        let f = Fixture::new();
        f.tenant("acme", false);
        let s = f.start();
        s.state.unscoped_audit().fail_commit_after(1, fault, true);
        let (status, body) = s.retire_unsigned("acme").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["code"], "admin_action_not_audited", "{body}");
        assert_eq!(s.row("acme"), Some(NameState::Served), "{fault:?}");
        assert!(still_loaded(&s), "{fault:?}");
        assert_eq!(retires(&s, Decision::Allow), [1, 0], "{fault:?}");
        assert_eq!(retires(&s, Decision::Deny), denies, "{fault:?}");
        // A start does not take it for a retired name either.
        drop(s);
        let s = f.start();
        assert!(still_loaded(&s), "{fault:?}");
        let (status, body) = s.retire_unsigned("acme").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(s.row("acme"), Some(NameState::Retired));
    }
}

/// The names whose retire ended as not known on `s`.
fn open_names(s: &Server) -> Vec<String> {
    crate::tenancy::names::open_names(s.state.tenancy().unwrap())
}

/// What the commit came to cannot be read: the tenant is dropped, the answer says to run a
/// tenants reload, and that reload finds the name as the store has it, retired or served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_whose_outcome_cannot_be_read_waits_for_a_reload() {
    use attenuo_audit::CommitFault::{AutoRolledBack, ErrorAfterCommit};
    for (fault, committed) in [(ErrorAfterCommit, true), (AutoRolledBack, false)] {
        let f = Fixture::new();
        f.tenant("acme", false);
        let s = f.start();
        let audit = s.state.unscoped_audit();
        audit.fail_commit_after(1, fault, false);
        // The name's last act is read first, before anything is written.
        hooks::break_reads_after(&**audit, 1);
        let (status, body) = s.retire_unsigned("acme").await;
        hooks::mend(&**audit);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["code"], "admin_action_not_audited", "{body}");
        let detail = body["detail"].as_str().unwrap();
        assert!(detail.contains("Run a tenants reload"), "{detail}");
        assert!(!still_loaded(&s), "{fault:?}");
        assert_eq!(retires(&s, Decision::Deny), [1, 1], "{fault:?}");
        // Until a reload has read the name, the list says that the outcome is not known.
        assert_eq!(open_names(&s), ["acme"], "{fault:?}");
        let (status, list) = s.send("GET", "/admin/tenants", &platform(), "").await;
        assert_eq!(status, StatusCode::OK, "{list}");
        let shown = list["tenants"][0]["last_error"].as_str().unwrap();
        assert!(shown.contains("tenant_retire_unknown"), "{shown}");
        assert!(shown.contains("outcome is not known"), "{shown}");
        assert!(shown.contains("reads the name again"), "{shown}");
        assert!(!shown.contains("tenant_name_retired"), "{shown}");
        s.reload().await;
        assert!(open_names(&s).is_empty(), "{fault:?}");
        let why = s.last_error("acme").unwrap_or_default();
        assert_eq!(why.contains("tenant_name_retired"), committed, "{why}");
        assert!(!why.contains("tenant_retire_unknown"), "{why}");
        assert_eq!(still_loaded(&s), !committed, "{fault:?}");
        let state = if committed {
            NameState::Retired
        } else {
            NameState::Served
        };
        assert_eq!(s.row("acme"), Some(state), "{fault:?}");
    }
}

/// The next retire on `s` ends as not known: the commit of the platform's record comes to
/// `fault` and nothing can be read back.
async fn retire_with_no_answer(s: &Server, tenant: &str, fault: attenuo_audit::CommitFault) {
    let audit = s.state.unscoped_audit();
    audit.fail_commit_after(1, fault, false);
    // The name's last act is read first, before anything is written.
    hooks::break_reads_after(&**audit, 1);
    let (status, body) = s.retire_unsigned(tenant).await;
    hooks::mend(&**audit);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["code"], "admin_action_not_audited", "{body}");
}

/// A name with no directory whose retire has no known outcome: the registry gets an entry that
/// only shows it. A second retire is refused with a text of its own. The next tenants reload
/// takes the entry away and names it under `removed`, and another retire then shows the outcome:
/// a retire that was made is not recorded again, and its row is put right; one that was not made
/// is made now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_retire_of_a_name_with_no_directory_is_shown_until_a_reload() {
    use attenuo_audit::CommitFault::{AutoRolledBack, ErrorAfterCommit};
    for fault in [ErrorAfterCommit, AutoRolledBack] {
        let f = Fixture::new();
        f.tenant("acme", false);
        let s = f.start();
        f.remove("acme");
        let body = s.reload().await;
        assert_eq!(body["changes"]["removed"], json!(["acme"]), "{body}");
        assert!(!s.state.tenants().others().entries.contains_key("acme"));
        retire_with_no_answer(&s, "acme", fault).await;
        let entry = s.state.tenants().others().entries["acme"].clone();
        assert!(entry.spec.is_none() && entry.loaded_at.is_none());
        assert_eq!(
            entry.retire_unknown,
            Some(crate::tenancy::RetireUnknown {
                had_directory: false
            })
        );
        let (_, list) = s.send("GET", "/admin/tenants", &platform(), "").await;
        let shown = list["tenants"][0]["last_error"].as_str().unwrap();
        assert!(shown.contains("tenant_retire_unknown"), "{shown}");
        assert_eq!(list["tenants"][0]["loaded"], false, "{list}");
        let (status, body) = s.retire_unsigned("acme").await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "tenant_retire_unknown", "{body}");
        assert!(
            body["detail"].as_str().unwrap().contains("tenants reload"),
            "{body}"
        );
        assert_eq!(open_names(&s), ["acme"]);
        let body = s.reload().await;
        assert_eq!(body["changes"]["removed"], json!(["acme"]), "{body}");
        assert_eq!(body["changes"]["refused"], json!([]), "{body}");
        assert_eq!(body["tenants"], json!([]), "{body}");
        assert!(open_names(&s).is_empty());
        // With no directory the pass does not judge the name: a retire shows the outcome.
        assert_eq!(s.row("acme"), Some(NameState::Served), "{fault:?}");
        let made = s.records_in(&TenantId::platform(), TOOL_TENANT_RETIRED);
        let (status, body) = s.retire_unsigned("acme").await;
        if fault == ErrorAfterCommit {
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert_eq!(body["code"], "tenant_name_retired", "{body}");
            assert_eq!(retires(&s, Decision::Allow), [1, 1]);
            assert_eq!(made.len(), 1);
            assert_eq!(s.row_record("acme"), Some(made[0].clone()));
        } else {
            assert_eq!(status, StatusCode::OK, "{body}");
            assert!(made.is_empty(), "{made:?}");
            assert_eq!(s.row_record("acme").as_deref(), body["audit_id"].as_str());
        }
        assert_eq!(s.row("acme"), Some(NameState::Retired), "{fault:?}");
    }
}

/// A retire whose two records are written and whose row is not: the name is retired. The next
/// retire of it, with no start and no reload between, writes no second pair of records and puts
/// the row right with the first one's id, whether the name has a directory or not. While the row
/// still cannot be written it answers as the first one did.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_whose_row_was_not_written_is_not_recorded_again() {
    for has_directory in [true, false] {
        let f = Fixture::new();
        f.tenant("acme", false);
        let s = f.start();
        if !has_directory {
            f.remove("acme");
            s.reload().await;
        }
        let db = rusqlite::Connection::open(&f.config.audit.sqlite_path).unwrap();
        db.execute_batch(
            "CREATE TRIGGER no_row BEFORE UPDATE ON tenant_names \
             BEGIN SELECT RAISE(ABORT, 'no row'); END",
        )
        .unwrap();
        for _ in 0..2 {
            let (status, body) = s.retire_unsigned("acme").await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
            assert_eq!(body["code"], "tenant_names_unavailable", "{body}");
            assert_eq!(retires(&s, Decision::Allow), [1, 1], "{has_directory}");
            assert_eq!(s.row("acme"), Some(NameState::Served), "{has_directory}");
        }
        db.execute_batch("DROP TRIGGER no_row").unwrap();
        let entry = s.state.tenants().others().entries.get("acme").cloned();
        assert_eq!(entry.is_some(), has_directory);
        assert!(entry.is_none_or(|e| e.spec.is_none()));
        let (status, body) = s.retire_unsigned("acme").await;
        assert_eq!(status, StatusCode::CONFLICT, "{has_directory}: {body}");
        assert_eq!(body["code"], "tenant_name_retired", "{body}");
        assert_eq!(retires(&s, Decision::Allow), [1, 1], "{has_directory}");
        assert_eq!(retires(&s, Decision::Deny), [0, 0], "{has_directory}");
        assert_eq!(s.row("acme"), Some(NameState::Retired), "{has_directory}");
        let first = s.records_in(&TenantId::platform(), TOOL_TENANT_RETIRED);
        assert_eq!(s.row_record("acme"), Some(first[0].clone()));
    }
}

/// A name served again after a retire (a confirmed reuse) is served: its older retire does not
/// stand in the way of a new one, which writes records of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_reused_after_a_retire_can_be_retired_again() {
    let mut f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    s.activity("acme", 4);
    s.signed("acme");
    f.tenant("acme", false);
    s.reload().await;
    let (status, first) = s.retire("acme").await;
    assert_eq!(status, StatusCode::OK, "{first}");
    drop(s);
    let confirm = confirm_in(&f.start().last_error("acme").unwrap());
    f.reuse(&[("acme", &confirm)]);
    let s = f.start();
    s.reload().await;
    assert_eq!(s.row("acme"), Some(NameState::Served));
    assert_eq!(
        s.records_in(&tenant_id("acme"), TOOL_TENANT_NAME_REUSED)
            .len(),
        1
    );
    let (status, second) = s.retire("acme").await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_ne!(first["audit_id"], second["audit_id"]);
    assert_eq!(retires(&s, Decision::Allow), [2, 2]);
    assert_eq!(s.row("acme"), Some(NameState::Retired));
    assert_eq!(s.row_record("acme").as_deref(), second["audit_id"].as_str());
}

/// The records of a name whose row says served cannot be read: whether it is retired is not
/// known, so nothing is written in any chain, the row and the tenant stay, and the same call
/// retires the name once they can. They are asked before the import records of the tenant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_that_cannot_read_the_last_act_of_the_name_writes_nothing() {
    let f = Fixture::new();
    f.tenant("acme", false);
    f.tenant("beta", false);
    let s = f.start();
    let audit = Arc::clone(s.state.unscoped_audit());
    let chains = || {
        [tenant_id("acme"), TenantId::platform()]
            .map(|chain| audit.chain_range(&chain, 1, 10_000).unwrap().len())
    };
    let before = chains();
    hooks::break_reads(&*audit);
    let (status, body) = s.retire_unsigned("acme").await;
    hooks::mend(&*audit);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["code"], "tenant_names_unavailable", "{body}");
    assert_eq!(chains(), before);
    assert_eq!(s.row("acme"), Some(NameState::Served));
    assert!(still_loaded(&s));
    assert!(open_names(&s).is_empty());
    let (status, body) = s.retire_unsigned("acme").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The step of the import refuses this one: a marker for a chain that was not imported.
    rusqlite::Connection::open(&f.config.audit.sqlite_path)
        .unwrap()
        .execute(
            "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:beta', '{}')",
            [],
        )
        .unwrap();
    for (broken, code) in [
        (true, "tenant_names_unavailable"),
        (false, "admin_action_not_audited"),
    ] {
        if broken {
            hooks::break_reads(&*audit);
        }
        let (status, body) = s.retire_unsigned("beta").await;
        hooks::mend(&*audit);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["code"], code, "{body}");
    }
}

/// A second retire of a tenant whose first one has no known outcome is refused with a text of
/// its own, writes nothing, and says to run the tenants reload. After it the retire is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_retire_of_an_open_name_says_to_reload_the_tenants() {
    let f = Fixture::new();
    f.tenant("acme", false);
    let s = f.start();
    retire_with_no_answer(&s, "acme", attenuo_audit::CommitFault::AutoRolledBack).await;
    let before = [Decision::Allow, Decision::Deny].map(|d| retires(&s, d));
    let (status, body) = s.retire_unsigned("acme").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "tenant_retire_unknown", "{body}");
    let detail = body["detail"].as_str().unwrap();
    assert!(detail.contains("is not known"), "{detail}");
    assert!(detail.contains("run a tenants reload"), "{detail}");
    let after = [Decision::Allow, Decision::Deny].map(|d| retires(&s, d));
    assert_eq!(before, after);
    assert_eq!(open_names(&s), ["acme"]);
    s.reload().await;
    let (status, body) = s.retire_unsigned("acme").await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// An entry that only shows an open retire of a name with no directory is no directory counted
/// before: one added for the name later is checked as any new one, and refused when the tenants'
/// shares are full. The directories counted stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_retire_with_no_directory_does_not_hold_a_place_in_the_shares() {
    let mut f = Fixture::new();
    f.config.proxy.max_sessions = 800;
    // 700 for the tenants: `big` leaves two default places.
    f.config.tenancy.as_mut().unwrap().overrides.insert(
        "big".into(),
        crate::config::TenantOverride {
            max_sessions: Some(698),
            ..Default::default()
        },
    );
    for t in ["acme", "big", "one"] {
        f.tenant(t, false);
    }
    let s = f.start();
    f.remove("acme");
    f.tenant("two", false);
    let body = s.reload().await;
    assert_eq!(body["changes"]["refused"], json!([]), "{body}");
    retire_with_no_answer(&s, "acme", attenuo_audit::CommitFault::AutoRolledBack).await;
    f.tenant("acme", true);
    for _ in 0..2 {
        let body = s.reload().await;
        let refused = body["changes"]["refused"].as_array().unwrap();
        assert_eq!(refused.len(), 1, "{body}");
        assert_eq!(refused[0]["name"], "acme", "{body}");
        let why = refused[0]["reason"].as_str().unwrap();
        assert!(why.contains(crate::tenancy::DOES_NOT_FIT), "{why}");
        assert!(!s.serves("acme"));
    }
    // One of a tenant that had its directory all along keeps its place.
    retire_with_no_answer(&s, "one", attenuo_audit::CommitFault::AutoRolledBack).await;
    let body = s.reload().await;
    let refused = body["changes"]["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 1, "{body}");
    assert_eq!(refused[0]["name"], "acme", "{body}");
}

/// The pass of a tenants reload over the names, and its writes for the imports, own the
/// reload's lock: when the request is gone, a retire sent meanwhile waits until the step has
/// ended. Its own open name then stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reload_whose_request_is_gone_keeps_the_lock_until_its_step_ends() {
    for held_at in [hooks::JUDGED, hooks::IMPORTS] {
        let f = Fixture::new();
        f.tenant("acme", false);
        f.tenant("beta", false);
        let s = Arc::new(f.start());
        let audit = Arc::clone(s.state.unscoped_audit());
        retire_with_no_answer(&s, "acme", attenuo_audit::CommitFault::AutoRolledBack).await;
        let (reached, at_step) = std::sync::mpsc::channel::<()>();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let (reached, wait) = (std::sync::Mutex::new(reached), std::sync::Mutex::new(wait));
        hooks::on_steps(&*audit, move |step| {
            if step == held_at {
                let _ = reached.lock().unwrap().send(());
                let _ = wait.lock().unwrap().recv();
            }
        });
        let reload = tokio::spawn({
            let s = Arc::clone(&s);
            async move { s.reload().await }
        });
        let at_step = tokio::task::spawn_blocking(move || {
            at_step.recv_timeout(Duration::from_secs(30)).unwrap();
        });
        at_step.await.unwrap();
        // The request is gone; the step goes on.
        reload.abort();
        assert!(reload.await.unwrap_err().is_cancelled());
        let tenancy = Arc::clone(s.state.tenancy().unwrap());
        assert!(
            !tenancy.reload.is_free(),
            "{held_at}: the step owns the lock"
        );
        let open_before = open_names(&s);
        audit.fail_commit_after(1, attenuo_audit::CommitFault::AutoRolledBack, false);
        // The name's last act is read first, before anything is written.
        hooks::break_reads_after(&*audit, 1);
        let retire = tokio::spawn({
            let s = Arc::clone(&s);
            async move { s.retire_unsigned("beta").await }
        });
        for _ in 0..60 {
            assert!(!retire.is_finished(), "{held_at}: the retire waits");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(open_names(&s), open_before, "{held_at}: nothing in between");
        let beta = s.records_in(&tenant_id("beta"), TOOL_TENANT_RETIRED);
        assert!(beta.is_empty(), "{held_at}: {beta:?}");
        go.send(()).unwrap();
        let (status, body) = retire.await.unwrap();
        hooks::mend(&*audit);
        hooks::no_steps(&*audit);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        let detail = body["detail"].as_str().unwrap();
        assert!(detail.contains("Run a tenants reload"), "{detail}");
        // The reload took out the name it judged, and only that one.
        assert_eq!(open_names(&s), ["beta"], "{held_at}");
        s.reload().await;
        assert!(open_names(&s).is_empty(), "{held_at}");
    }
}

/// A panic in the task that owns the reload's lock: the lock is free afterwards, the open names
/// are as that task left them, and the next tenants reload works.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panic_in_a_step_of_a_reload_frees_the_lock() {
    for (at, still_open) in [(hooks::JUDGED, true), (hooks::IMPORTS, false)] {
        let f = Fixture::new();
        f.tenant("acme", false);
        let s = Arc::new(f.start());
        let audit = Arc::clone(s.state.unscoped_audit());
        retire_with_no_answer(&s, "acme", attenuo_audit::CommitFault::AutoRolledBack).await;
        hooks::on_steps(&*audit, move |step| {
            assert_ne!(step, at, "a panic put in by a test");
        });
        let reload = tokio::spawn({
            let s = Arc::clone(&s);
            async move { s.reload().await }
        });
        assert!(reload.await.unwrap_err().is_panic(), "{at}");
        hooks::no_steps(&*audit);
        let lock = &s.state.tenancy().unwrap().reload;
        assert!(lock.is_free(), "{at}: the lock is free");
        assert_eq!(open_names(&s) == ["acme"], still_open, "{at}");
        assert!(!still_loaded(&s), "{at}: nothing in force changed");
        s.reload().await;
        assert!(open_names(&s).is_empty(), "{at}");
        assert!(still_loaded(&s), "{at}");
    }
}

/// Only what a pass settled leaves the set of open retires: a name whose retire is another one
/// by the end of the pass stays, and so does a name that came meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pass_takes_out_only_the_open_retires_it_settled() {
    let f = Fixture::new();
    f.tenant("acme", false);
    let s = f.start();
    let audit = Arc::clone(s.state.unscoped_audit());
    let tenancy = Arc::clone(s.state.tenancy().unwrap());
    let set = |names: &[(&str, &str)]| {
        let names = names.iter().map(|(n, r)| (tenant_id(n), (*r).to_owned()));
        tenancy.open_retires.lock().unwrap().extend(names);
    };
    set(&[("acme", "first"), ("beta", "first")]);
    let during = Arc::clone(&tenancy);
    hooks::on_steps(&*audit, move |step| {
        if step == hooks::JUDGED {
            let mut open = during.open_retires.lock().unwrap();
            open.insert(tenant_id("acme"), "second".to_owned());
            open.insert(tenant_id("gamma"), "first".to_owned());
        }
    });
    s.reload().await;
    hooks::no_steps(&*audit);
    let left = tenancy.open_retires.lock().unwrap().clone();
    let expected = [("acme", "second"), ("gamma", "first")];
    let expected = expected.map(|(n, r)| (tenant_id(n), r.to_owned()));
    assert_eq!(left, std::collections::BTreeMap::from(expected));
}

/// A tenants reload that fails at its record, after the names were judged: nothing in force
/// changes, the list still shows the open retire, and a second retire is refused as open. The
/// name itself was read, so the next reload has nothing left to wait for and judges it afresh.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_that_fails_after_it_judged_the_names_leaves_the_tenant_dropped() {
    use attenuo_audit::CommitFault::{AutoRolledBack, ErrorAfterCommit};
    for (fault, committed) in [(ErrorAfterCommit, true), (AutoRolledBack, false)] {
        let f = Fixture::new();
        f.tenant("acme", false);
        let s = f.start();
        retire_with_no_answer(&s, "acme", fault).await;
        let db = rusqlite::Connection::open(&f.config.audit.sqlite_path).unwrap();
        db.execute_batch(
            "CREATE TRIGGER no_reload BEFORE INSERT ON tenant_audit \
             WHEN json_extract(NEW.record_json, '$.tool') = 'admin.tenants.reload' \
             BEGIN SELECT RAISE(ABORT, 'no reload'); END",
        )
        .unwrap();
        let (status, body) = s
            .send("POST", "/admin/tenants/reload", &platform(), "{}")
            .await;
        db.execute_batch("DROP TRIGGER no_reload").unwrap();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["code"], "admin_action_not_audited", "{body}");
        assert!(open_names(&s).is_empty(), "{fault:?}: it was read");
        let shown = s.last_error("acme").unwrap();
        assert!(shown.contains("tenant_retire_unknown"), "{shown}");
        assert!(!still_loaded(&s));
        let (status, body) = s.retire_unsigned("acme").await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        // Also when the guard wrote the row before the reload failed.
        let row = if committed {
            NameState::Retired
        } else {
            NameState::Served
        };
        assert_eq!(s.row("acme"), Some(row), "{fault:?}");
        assert_eq!(body["code"], "tenant_retire_unknown", "{fault:?}");
        s.reload().await;
        assert_eq!(still_loaded(&s), !committed, "{fault:?}");
        let why = s.last_error("acme").unwrap_or_default();
        assert_eq!(why.contains("tenant_name_retired"), committed, "{why}");
    }
}

/// A commit SQLite rolled back itself may come back from the file's log until another commit
/// is made after it. With no `deny` written the tenant is dropped, as when nothing could be
/// read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_not_found_with_no_commit_after_it_is_not_taken_as_served() {
    let f = Fixture::new();
    f.tenant("acme", false);
    let s = f.start();
    let db = rusqlite::Connection::open(&f.config.audit.sqlite_path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER no_deny BEFORE INSERT ON tenant_audit \
         WHEN json_extract(NEW.record_json, '$.decision') = 'deny' \
         BEGIN SELECT RAISE(ABORT, 'no deny'); END",
    )
    .unwrap();
    s.state
        .unscoped_audit()
        .fail_commit_after(1, attenuo_audit::CommitFault::AutoRolledBack, true);
    let (status, body) = s.retire_unsigned("acme").await;
    db.execute_batch("DROP TRIGGER no_deny").unwrap();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let detail = body["detail"].as_str().unwrap();
    assert!(detail.contains("Run a tenants reload"), "{detail}");
    assert_eq!(retires(&s, Decision::Deny), [0, 0]);
    assert!(!still_loaded(&s));
    s.reload().await;
    assert!(still_loaded(&s));
}

/// The row of `acme`'s name is gone from the file of `f`, as someone who can write the file
/// takes it away: with the table's guards off, and on again after it.
fn forget(f: &Fixture) {
    let gone = "DELETE FROM tenant_names WHERE tenant = 'acme'";
    assert_eq!(past_the_guards(f, "tenant_names", gone), 1);
}

/// The rows `change` changes in `table` of the file of `f`, with the table's guards off, and on
/// again after it.
fn past_the_guards(f: &Fixture, table: &str, change: &str) -> usize {
    let db = rusqlite::Connection::open(&f.config.audit.sqlite_path).unwrap();
    let guards: Vec<String> = db
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'trigger' AND tbl_name = ?1")
        .unwrap()
        .query_map([table], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let sql = |name: &str| -> String {
        let text = "SELECT sql FROM sqlite_schema WHERE name = ?1";
        db.query_row(text, [name], |r| r.get(0)).unwrap()
    };
    let back: Vec<String> = guards.iter().map(|g| sql(g)).collect();
    for g in &guards {
        db.execute_batch(&format!("DROP TRIGGER \"{g}\"")).unwrap();
    }
    let changed = db.execute(change, []).unwrap();
    for sql in back {
        db.execute_batch(&sql).unwrap();
    }
    changed
}

/// The records of many names are read together, a page of them at a time. One that does not read
/// refuses the start, which says whose it is, on the first page and past it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_does_not_read_is_told_with_its_tenant() {
    for name in ["beta", "gamma"] {
        let f = Fixture::new();
        for name in ["acme", "beta", "gamma"] {
            f.tenant(name, false);
        }
        if name == "gamma" {
            // As many as a page has, sorted before gamma.
            for i in 0..NAMES_AT_ONCE {
                f.tenant(&format!("filler-{i:03}"), false);
            }
        }
        let s = f.start();
        assert_eq!(s.retire_unsigned(name).await.0, StatusCode::OK);
        drop(s);
        let change = format!(
            "UPDATE tenant_audit SET record_json = 'x' WHERE tool = 'tenant.retired' \
             AND tenant = '{name}'"
        );
        assert_eq!(past_the_guards(&f, "tenant_audit", &change), 1);
        let Err(e) = f.try_start() else {
            panic!("the server started");
        };
        let e = format!("{e:#}");
        let whose = format!("the records of tenant `{name}` cannot be read");
        assert!(e.contains(&whose), "{e}");
    }
}

/// A store that gives no read is an error of no tenant: not when the records of all are read, and
/// not when the store goes away while the chain with a bad record is looked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_that_does_not_read_is_told_with_no_tenant() {
    let f = Fixture::new();
    for name in ["acme", "beta"] {
        f.tenant(name, false);
    }
    let s = f.start();
    let audit = &**s.state.unscoped_audit();
    let guard = Guard {
        audit,
        records: PlatformRecords::Platform,
        writes: Writes::Sqlite,
        reuse: &[],
        now: time::OffsetDateTime::now_utc(),
        keys_of: &|_| Err("no keys".into()),
        reuse_records: None,
    };
    let dirs = ["acme", "beta"].map(|name| Dir { name, spec: None });
    // What the guard says when it gets `good` more reads.
    let fails = |good: usize| {
        hooks::break_reads_after(audit, good);
        let why = guard.run(&dirs).unwrap_err();
        hooks::mend(audit);
        why
    };
    let of_all = "the records of the tenants cannot be read";
    // Gone at each read: that of the page's records, and each name's in the platform's records.
    for good in 1..=1 + dirs.len() {
        let why = fails(good);
        assert!(why.contains(of_all), "{good}: {why}");
        assert!(why.contains("a broken store"), "{good}: {why}");
    }
    assert_eq!(s.retire_unsigned("beta").await.0, StatusCode::OK);
    let change = "UPDATE tenant_audit SET record_json = 'x' WHERE tool = 'tenant.retired' \
                  AND tenant = 'beta'";
    assert_eq!(past_the_guards(&f, "tenant_audit", change), 1);
    // The records of both together, and then those of acme alone or of none.
    for (good, told) in [
        (2, of_all),
        (3, of_all),
        (4, "the records of tenant `beta`"),
    ] {
        let why = fails(good);
        assert!(why.contains(told), "{good}: {why}");
        assert!(!why.contains("a broken store"), "{good}: {why}");
    }
}

/// The row of a retired name is gone from the file and its chain is still there: the name is
/// not a new one. It is refused at a start and at a tenants reload, its row is back as the
/// retire left it, and a confirmed reuse finds it. A name with no chain is new, and served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retired_name_with_no_row_is_refused_by_its_chain() {
    let mut f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    s.activity("acme", 4);
    s.signed("acme");
    f.tenant("acme", false);
    s.reload().await;
    let (status, body) = s.retire("acme").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["audit_id"].as_str().unwrap().to_owned();
    f.tenant("acme", true);
    let refused = |s: &Server, at: &str| {
        let why = s.last_error("acme").expect(at);
        assert!(why.contains("tenant_name_retired"), "{at}: {why}");
        assert!(!s.serves("acme"), "{at}");
        assert_eq!(s.chain_kid("acme"), None, "{at}");
        assert_eq!(s.row("acme"), Some(NameState::Retired), "{at}");
        assert_eq!(s.row_record("acme").as_deref(), Some(id.as_str()), "{at}");
        let known = s.state.tenants().others().names.get("acme").copied();
        assert_eq!(known, Some(NameState::Retired), "{at}");
        why
    };
    // At a tenants reload, beside a name that was never used.
    forget(&f);
    assert_eq!(s.row("acme"), None);
    f.tenant("beta", true);
    s.reload().await;
    refused(&s, "a reload");
    assert!(s.serves("beta"));
    assert_eq!(s.row("beta"), Some(NameState::Served));
    drop(s);
    // At a start.
    forget(&f);
    f.tenant("gamma", true);
    let s = f.start();
    let why = refused(&s, "a start");
    assert!(s.serves("gamma"));
    assert_eq!(s.row("gamma"), Some(NameState::Served));
    drop(s);
    // The confirmation the refusal shows serves it again.
    f.reuse(&[("acme", &confirm_in(&why))]);
    let s = f.start();
    s.reload().await;
    assert!(s.serves("acme"));
}

/// A pass that finds a retired name with no row puts the row back as `served` and then retires
/// it. A stop between the two leaves a `served` row: the next reload, and the next start, still
/// refuse the name by its chain and retire the row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_between_putting_a_row_back_and_retiring_it_still_refuses_the_name() {
    let f = Fixture::new();
    f.tenant("acme", false);
    let s = f.start();
    let (status, body) = s.retire_unsigned("acme").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["audit_id"].as_str().unwrap().to_owned();
    f.tenant("acme", true);
    let stopped = |s: &Server| {
        forget(&f);
        let (audit, now) = (s.state.unscoped_audit(), s.state.now());
        audit.tenant_names_serve(&[tenant_id("acme")], now).unwrap();
        assert_eq!(s.row("acme"), Some(NameState::Served));
        assert_eq!(s.row_record("acme"), None);
    };
    let refused = |s: &Server, at: &str| {
        let why = s.last_error("acme").expect(at);
        assert!(why.contains("tenant_name_retired"), "{at}: {why}");
        assert!(!s.serves("acme"), "{at}");
        assert_eq!(s.row("acme"), Some(NameState::Retired), "{at}");
        assert_eq!(s.row_record("acme").as_deref(), Some(id.as_str()), "{at}");
    };
    stopped(&s);
    s.reload().await;
    refused(&s, "a reload");
    stopped(&s);
    drop(s);
    let s = f.start();
    refused(&s, "a start");
}

/// An entry of `reuse_names` for a name that is not retired is logged. One whose name this pass
/// finds retired by its chain, its row gone, is not: the entry is not stale.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reuse_entry_of_a_name_refused_by_its_chain_is_not_logged_as_stale() {
    let mut f = Fixture::new();
    f.tenant("acme", false);
    f.tenant("beta", true);
    let s = f.start();
    let (status, body) = s.retire_unsigned("acme").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    drop(s);
    let none = "0".repeat(64);
    f.reuse(&[("acme", &none), ("beta", &none)]);
    let stale = |f: &Fixture, at: &str| {
        let (s, log) = crate::tenancy::platform::platform_tests::logged(|| f.start());
        let why = s.last_error("acme").expect(at);
        assert!(why.contains("tenant_name_retired"), "{at}: {why}");
        log.lines()
            .filter(|l| l.contains("reuse_names") && l.contains("not retired"))
            .map(|l| l.contains("tenant=beta"))
            .collect::<Vec<_>>()
    };
    assert_eq!(stale(&f, "with its row"), [true]);
    forget(&f);
    assert_eq!(stale(&f, "with no row"), [true]);
}

/// A stop between a retire's records and its row: the next start reads the records back,
/// retires the row and refuses the directory. A record whose twin in the platform chain was
/// never written did not happen: the name stays served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_between_a_retires_records_and_its_row_is_put_right_at_the_next_start() {
    let f = Fixture::new();
    f.tenant("acme", true);
    f.tenant("beta", true);
    let s = f.start();
    let retired = s.records_only("acme", TOOL_TENANT_RETIRED, true);
    s.records_only("beta", TOOL_TENANT_RETIRED, false);
    let ended = s.state.admin_access.ended_for("acme");
    // A tenants reload reads them back too, and the tenant served till now keeps nothing: no
    // spec, no key, no platform access grant.
    let body = s.reload().await;
    assert!(s.state.admin_access.ended_for("acme") > ended);
    assert_eq!(s.state.admin_access.ended_for("beta"), 0);
    // The row names the record that retired the name.
    assert_eq!(s.row_record("acme"), Some(retired.clone()));
    let acme = body["changes"]["refused"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "acme")
        .cloned()
        .expect("acme refused");
    assert_eq!(acme["kept_previous"], false);
    assert!(!s.serves("acme"));
    assert_eq!(s.chain_kid("acme"), None);
    assert!(s.serves("beta"));
    drop(s);
    let s = f.start();
    assert_eq!(s.row("acme"), Some(NameState::Retired));
    assert_eq!(s.row_record("acme"), Some(retired));
    assert!(!s.serves("acme"));
    assert!(s
        .last_error("acme")
        .unwrap()
        .contains("tenant_name_retired"));
    assert_eq!(s.row("beta"), Some(NameState::Served));
    assert!(s.serves("beta"));
}

/// Store a delegated token key of `tenant` that is in force for an hour from now on. Its row.
pub(super) fn key_in_force(state: &AppState, tenant: &TenantId) -> attenuo_audit::DelegatedKeyRow {
    use attenuo_audit::DelegatedKeys as _;
    let (now, hour) = (state.now(), time::Duration::HOUR);
    let key = attenuo_token::DelegatedKey::generate().unwrap();
    let issuer = &state.tenants().default_tenant().keys().issuer;
    let certificate = issuer.certify(&key, tenant.as_str(), "single", now, now + hour, now + hour);
    let row = attenuo_audit::DelegatedKeyRow::new(tenant, &certificate.unwrap(), None, now);
    let row = row.unwrap();
    let leases = state.stores_of(tenant.clone()).leases;
    assert!(leases.insert_delegated_key(&row).unwrap());
    row
}

/// A retire withdraws the tenant's delegated token keys with the name's row. One stored after
/// it keeps the name from being served again: a confirmation that is current is refused, and
/// nothing is recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retired_name_with_a_token_key_in_force_is_not_served_again() {
    use attenuo_audit::DelegatedKeys as _;
    let mut f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    s.activity("acme", 4);
    s.signed("acme");
    let acme = tenant_id("acme");
    let first = key_in_force(&s.state, &acme);
    f.tenant("acme", false);
    s.reload().await;
    assert_eq!(s.retire("acme").await.0, StatusCode::OK);
    let leases = s.state.stores_of(acme.clone()).leases;
    let kept = leases.delegated_key(&first.kid).unwrap().unwrap();
    assert!(kept.withdrawn_at.is_some());
    f.tenant("acme", true);
    s.reload().await;
    let without = confirm_in(&s.last_error("acme").unwrap());

    key_in_force(&s.state, &acme);
    s.reload().await;
    let confirm = confirm_in(&s.last_error("acme").unwrap());
    assert_ne!(confirm, without);
    drop((leases, s));
    f.reuse(&[("acme", &confirm)]);
    let s = f.start();
    s.reload().await;
    let why = s.last_error("acme").unwrap();
    assert!(why.contains("tenant_name_retired"), "{why}");
    assert!(why.contains("tenant_name_keys_in_force"), "{why}");
    assert!(!s.serves("acme"));
    assert_eq!(s.row("acme"), Some(NameState::Retired));
    assert!(s.records_in(&acme, TOOL_TENANT_NAME_REUSED).is_empty());

    // Withdrawn, it is in nobody's way.
    let leases = s.state.stores_of(acme.clone()).leases;
    leases.withdraw_delegated_keys(s.state.now()).unwrap();
    drop((leases, s));
    f.reuse(&[("acme", &without)]);
    let s = f.start();
    s.reload().await;
    assert!(s.serves("acme"), "{:?}", s.last_error("acme"));
}

/// The repair at a start, not a reload, also names the record that retired the name, and
/// withdraws the delegated token keys the stop left in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_repairs_a_retire_with_its_own_record_id() {
    let f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    let acme = tenant_id("acme");
    let key = key_in_force(&s.state, &acme);
    let retired = s.records_only("acme", TOOL_TENANT_RETIRED, true);
    drop(s);
    let s = f.start();
    let leases = s.state.stores_of(acme).leases;
    let row = attenuo_audit::DelegatedKeys::delegated_key(&*leases, &key.kid).unwrap();
    assert!(row.unwrap().withdrawn_at.is_some());
    assert_eq!(s.row("acme"), Some(NameState::Retired));
    assert_eq!(s.row_record("acme"), Some(retired));
    assert!(!s.serves("acme"));
}

/// A twin counts only as the same act: the platform chain's record of the same id but of
/// another tool, another kind or another decision is no twin, and the name stays served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_twin_of_another_tool_kind_or_decision_does_not_count() {
    let f = Fixture::new();
    let cases = [
        (
            "t-tool",
            TOOL_TENANT_NAME_REUSED,
            RecordKind::Admin,
            Decision::Allow,
        ),
        (
            "t-kind",
            TOOL_TENANT_RETIRED,
            RecordKind::Decision,
            Decision::Allow,
        ),
        (
            "t-deny",
            TOOL_TENANT_RETIRED,
            RecordKind::Admin,
            Decision::Deny,
        ),
        (
            "t-same",
            TOOL_TENANT_RETIRED,
            RecordKind::Admin,
            Decision::Allow,
        ),
    ];
    for (t, ..) in &cases {
        f.tenant(t, true);
    }
    let s = f.start();
    for (t, tool, kind, decision) in &cases {
        s.records_with_twin(
            t,
            TOOL_TENANT_RETIRED,
            Some((tool, *kind, decision.clone())),
        );
    }
    s.reload().await;
    for (t, ..) in &cases[..3] {
        assert_eq!(s.row(t), Some(NameState::Served), "{t}");
        assert!(s.serves(t), "{t}");
    }
    assert_eq!(s.row("t-same"), Some(NameState::Retired));
    assert!(!s.serves("t-same"));
}

/// The newest act wins by its seq: a retire written after a reuse (both stopped before their
/// rows) leaves the name retired, and a reuse after a retire serves it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_newest_act_of_a_name_wins() {
    let f = Fixture::new();
    f.tenant("acme", false);
    f.tenant("beta", false);
    let s = f.start();
    for t in ["acme", "beta"] {
        assert_eq!(s.retire_unsigned(t).await.0, StatusCode::OK, "{t}");
    }
    // acme: reused, then retired again; beta: retired again, then reused.
    s.records_only("acme", TOOL_TENANT_NAME_REUSED, true);
    s.records_only("acme", TOOL_TENANT_RETIRED, true);
    s.records_only("beta", TOOL_TENANT_RETIRED, true);
    s.records_only("beta", TOOL_TENANT_NAME_REUSED, true);
    f.tenant("acme", true);
    f.tenant("beta", true);
    drop(s);
    let s = f.start();
    assert_eq!(s.row("acme"), Some(NameState::Retired));
    assert!(!s.serves("acme"));
    assert_eq!(s.row("beta"), Some(NameState::Served));
    assert!(s.serves("beta"));
}

/// Records whose twin was never written are passed over: a reuse with its twin, then a newer
/// reuse that stopped before its twin, still serves the name again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_act_with_no_twin_is_passed_over() {
    let f = Fixture::new();
    f.tenant("acme", false);
    let s = f.start();
    assert_eq!(s.retire_unsigned("acme").await.0, StatusCode::OK);
    s.records_only("acme", TOOL_TENANT_NAME_REUSED, true);
    s.records_only("acme", TOOL_TENANT_NAME_REUSED, false);
    s.records_only("acme", TOOL_TENANT_NAME_REUSED, false);
    f.tenant("acme", true);
    drop(s);
    let s = f.start();
    assert_eq!(s.row("acme"), Some(NameState::Served));
    assert!(s.serves("acme"));
}

/// A retire with no tenants reload after it: the registry already holds the tenant as
/// refused for its retired name (no spec, `last_error` says so), as the next reload would.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_drops_the_tenant_from_the_registry_at_once() {
    let f = Fixture::new();
    f.tenant("acme", false);
    let s = f.start();
    assert!(s.state.tenants().others().entries["acme"].spec.is_some());
    let built = || s.state.tenancy().unwrap().policy_checks.names();
    assert_eq!(built(), ["acme"]);
    assert_eq!(s.retire_unsigned("acme").await.0, StatusCode::OK);
    let entry = s.state.tenants().others().entries["acme"].clone();
    assert!(entry.spec.is_none());
    assert!(entry.last_error.unwrap().contains("tenant_name_retired"));
    // Nor what this process built of its policies.
    assert!(built().is_empty());
}

/// A stop between a reuse's records and its row: the next start on SQLite serves the row,
/// and the tenant loads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_between_a_reuses_records_and_its_row_is_put_right_at_the_next_start() {
    let f = Fixture::new();
    f.tenant("acme", false);
    let s = f.start();
    assert_eq!(s.retire_unsigned("acme").await.0, StatusCode::OK);
    s.records_only("acme", TOOL_TENANT_NAME_REUSED, true);
    f.tenant("acme", true);
    drop(s);
    let s = f.start();
    assert_eq!(s.row("acme"), Some(NameState::Served));
    assert!(s.serves("acme"));
}

/// A retire and a tenants reload that enables the tenant meanwhile take the reload's lock in
/// turn: whichever goes first, the name ends retired with the tenant not served, or the
/// retire is refused with the tenant served. Never a served tenant on a retired name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_racing_a_reload_never_serves_a_retired_name() {
    let f = Fixture::new();
    let names = ["t0", "t1", "t2", "t3", "t4", "t5"];
    for t in names {
        f.tenant(t, false);
    }
    let s = f.start();
    for (i, t) in names.iter().enumerate() {
        f.tenant(t, true);
        let (retired, _) = if i % 2 == 0 {
            tokio::join!(s.retire_unsigned(t), s.reload())
        } else {
            let (b, a) = tokio::join!(s.reload(), s.retire_unsigned(t));
            (a, b)
        };
        match retired.0 {
            StatusCode::OK => {
                assert_eq!(s.row(t), Some(NameState::Retired), "{t}");
                // The reload after it refused the name, or a reload now does.
                s.reload().await;
                assert!(!s.serves(t), "{t}");
            }
            StatusCode::CONFLICT => {
                assert_eq!(retired.1["code"], "tenant_not_disabled", "{t}");
                assert_eq!(s.row(t), Some(NameState::Served), "{t}");
                assert!(s.serves(t), "{t}");
            }
            other => panic!("{t}: {other} {}", retired.1),
        }
    }
}

/// A `reuse_names` entry is checked at load: a name that is not a tenant's, a name twice, or a
/// confirmation that is not a digest refuses the config.
#[test]
fn a_reuse_names_entry_is_checked_at_load() {
    let mut f = Fixture::new();
    let digest = "ab".repeat(32);
    for (entries, needle) in [
        (vec![("Bad", digest.as_str())], "reuse_names"),
        (
            vec![("acme", digest.as_str()), ("acme", digest.as_str())],
            "twice",
        ),
        (vec![("acme", "abc")], "confirm"),
        (vec![("default", digest.as_str())], "not a tenant name"),
        (vec![("platform", digest.as_str())], "not a tenant name"),
    ] {
        f.reuse(&entries);
        let err = format!(
            "{:#}",
            f.config
                .tenancy
                .as_ref()
                .unwrap()
                .check_reuse_names()
                .expect_err("refused")
        );
        assert!(err.contains(needle), "{needle}: {err}");
    }
}

// What is shown of a tenant's files, on this file's fixture (a store that a restart keeps).
#[path = "digests_tests.rs"]
mod digests_tests;

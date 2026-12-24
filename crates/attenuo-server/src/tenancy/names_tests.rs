//! The name guard on SQLite (`crate::tenancy::names`), through a real start of the tests'
//! seam: a retired name is refused at a start and at a tenants reload, a missing, disabled or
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
}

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
             [admin]\ntoken = \"{}\"\n",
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
        let state = Arc::new(AppState::from_config_accepting_tenancy_for_tests(
            &self.config,
        )?);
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
    let (status, body) = s.retire("acme").await;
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
    assert_eq!(s.retire("beta").await.0, StatusCode::OK);
    f.tenant("beta", true);
    let audit = &**s.state.unscoped_audit();
    crate::tenancy::names::hooks::start(audit);
    s.reload().await;
    // The names, the last act of acme's and of beta's, and the counts of beta's.
    assert_eq!(crate::tenancy::names::hooks::end(audit), 4);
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
    let (status, body) = s.retire("acme").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = s.retire("acme").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "tenant_name_retired");
    // No directory at all: retired.
    f.remove("beta");
    s.reload().await;
    let (status, body) = s.retire("beta").await;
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
    let (status, body) = s.retire("acme").await;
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
    f.reuse(&[("acme", &wrong)]);
    let s = f.start();
    let why = s.last_error("acme").unwrap();
    assert!(why.contains("not the digest of the counts now"), "{why}");
    s.reload().await;
    assert!(!s.serves("acme"));
    assert_eq!(s.row("acme"), Some(NameState::Retired));
    drop(s);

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

/// A tenant's own keys that Vault does not give now may be read later; those of a broken key
/// file, or of a Vault key the config does not pin, not.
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
    // Nothing answers at that address.
    let mut vault = f.config.clone();
    vault.issuer.vault = Some(
        toml::from_str(
            "address = \"http://127.0.0.1:1\"\nmount = \"transit\"\nkey = \"main\"\n\
             key_version = 1\nexpected_kids = [\"main-kid\"]\ntoken_env = \"PATH\"\n",
        )
        .unwrap(),
    );
    vault.issuer.private_key_pem_path = None;
    let t = vault.tenancy.as_mut().unwrap();
    t.keys_directory = None;
    let pins = "key_prefix = \"tenant-\"\n[platform]\nkey_version = 1\n\
                expected_kids = [\"platform-kid\"]\n";
    t.vault = Some(toml::from_str(pins).unwrap());
    assert_eq!(ask(&vault), Err(("keys_signer_failed".into(), false)));
    let pin = "[tenants.acme]\nkey_version = 1\nexpected_kids = [\"acme-kid\"]\n";
    let t = vault.tenancy.as_mut().unwrap();
    t.vault = Some(toml::from_str(&format!("{pins}{pin}")).unwrap());
    assert_eq!(ask(&vault), Err(("keys_signer_failed".into(), true)));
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
    assert_eq!(s.retire("acme").await.0, StatusCode::OK);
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
        assert_eq!(s.retire(t).await.0, StatusCode::OK, "{t}");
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
    assert_eq!(s.retire("acme").await.0, StatusCode::OK);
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
    assert_eq!(s.retire("acme").await.0, StatusCode::OK);
    let entry = s.state.tenants().others().entries["acme"].clone();
    assert!(entry.spec.is_none());
    assert!(entry.last_error.unwrap().contains("tenant_name_retired"));
}

/// A stop between a reuse's records and its row: the next start on SQLite serves the row,
/// and the tenant loads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_between_a_reuses_records_and_its_row_is_put_right_at_the_next_start() {
    let f = Fixture::new();
    f.tenant("acme", false);
    let s = f.start();
    assert_eq!(s.retire("acme").await.0, StatusCode::OK);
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
            tokio::join!(s.retire(t), s.reload())
        } else {
            let (b, a) = tokio::join!(s.reload(), s.retire(t));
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

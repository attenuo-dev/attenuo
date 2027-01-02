//! The admin scopes on the server (ADR-0039 section 4; plan PR 10): a tenant's operators act
//! in their tenant only, and answer `404 tenant_unknown` on any other tenant's path; a platform
//! operator acts on the platform routes, and on a tenant only as its admin, after
//! `POST /admin/tenants/{tenant}/access` and for one hour, with a record in the tenant's chain
//! and in the platform's. Every secret is made at run time.

use std::sync::Arc;

use attenuo_audit::AuditLog as _;
use attenuo_audit::AuditSink as _;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt as _;

use crate::config::{AdminOperator, Config, TenancySection};
use crate::operators::AdminRole;
use crate::state::AppState;
use crate::tenant::TenantState;

// Said again here, for the source scans, which read each file by itself.
#[cfg(test)]
mod key_bundle_tests;
#[cfg(test)]
mod opened_reads_tests;
#[cfg(test)]
pub(crate) mod revoke_place_tests;

const PUBLIC: &str = "https://attenuo.example";

const ROLES: [&str; 3] = ["viewer", "operator", "admin"];

/// A bearer made at run time for `who`.
fn secret(who: &str) -> String {
    format!("{who}-{}", "0123456789abcdef".repeat(3))
}

/// The `[admin] token` of the fixture.
fn legacy() -> String {
    secret("legacy")
}

/// The bearer of the `role` operator of `tenant`.
fn tenant_op(tenant: &str, role: &str) -> String {
    secret(&format!("{tenant}-{role}"))
}

/// The bearer of the platform operator with `role`.
fn platform_op(role: &str) -> String {
    secret(&format!("platform-{role}"))
}

fn sha256_hex(s: &str) -> String {
    crate::operators::token_sha256_hex(s)
}

fn policy(tenant: &str) -> String {
    format!(
        "@id(\"own\")\npermit (principal, action, resource) when \
         {{ context.attenuo_tenant == \"{tenant}\" }};\n"
    )
}

/// The sections of a tenant or the default, with `[[operators]]` (one per role) for a tenant.
fn sections(tenant: &str, policy_path: &str, operators: bool) -> String {
    let mut out = format!(
        "[policy]\npolicies_path = \"{policy_path}\"\nunknown_tools = \"allow\"\n\
         [[agents]]\nid = \"coder\"\nsecret_sha256 = \"{}\"\n\
         [[upstreams]]\nname = \"github\"\nurl = \"https://mcp.example.com/github\"\n",
        sha256_hex(&format!("{tenant}-coder-pass")),
    );
    if operators {
        for role in ROLES {
            out.push_str(&format!(
                "[[operators]]\nname = \"{role}-op\"\ntoken_sha256 = \"{}\"\nrole = \"{role}\"\n",
                sha256_hex(&tenant_op(tenant, role))
            ));
        }
    }
    out
}

fn platform_operator(role: &str, r: AdminRole) -> AdminOperator {
    AdminOperator {
        name: format!("platform-{role}"),
        token_sha256: sha256_hex(&platform_op(role)),
        role: r,
        expires_at: None,
        scope: Some("platform".into()),
        tenant: None,
    }
}

struct Fixture {
    _tmp: tempfile::TempDir,
    config: Config,
}

impl Fixture {
    /// The default tenant with `[admin] token` and a platform viewer and admin, and the
    /// tenants `alpha` and `beta`, each with a viewer, an operator and an admin of its own.
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let (tenants, keys) = (root.join("tenants"), root.join("keys"));
        std::fs::create_dir(&tenants).unwrap();
        std::fs::create_dir(&keys).unwrap();
        let default_policy = root.join("default.cedar");
        std::fs::write(&default_policy, policy("default")).unwrap();
        let mut config = Config::from_toml(&format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"{PUBLIC}\"\n\
             [issuer]\nissuer = \"{PUBLIC}\"\n\
             [admin]\nserve_on_main_listener = true\ntoken = \"{}\"\n{}",
            legacy(),
            sections("default", &default_policy.display().to_string(), false)
        ))
        .unwrap();
        config.admin.operators = vec![
            platform_operator("viewer", AdminRole::Viewer),
            platform_operator("admin", AdminRole::Admin),
        ];
        // These tests send far more refused tokens than `admin_failed_auth_per_minute` lets
        // one address send, all from one (the router is driven without a peer address). That
        // limit has tests of its own (`limits` and `tests/limits.rs`).
        config.limits.admin_failed_auth_per_minute = 0;
        config.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(tenants.clone()),
            egress_allow: vec!["mcp.example.com".into()],
            keys_directory: Some(keys),
            ..TenancySection::default()
        });
        for name in ["alpha", "beta"] {
            let dir = tenants.join(name);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("policies.cedar"), policy(name)).unwrap();
            std::fs::write(
                dir.join(crate::tenancy::spec::TENANT_FILE),
                sections(name, "policies.cedar", true),
            )
            .unwrap();
        }
        Self { _tmp: tmp, config }
    }

    /// The tenants directory.
    fn tenants(&self) -> std::path::PathBuf {
        self.config
            .tenancy
            .as_ref()
            .unwrap()
            .directory
            .clone()
            .unwrap()
    }

    /// `name`'s `tenant.toml`.
    fn tenant_file(&self, name: &str) -> std::path::PathBuf {
        self.tenants()
            .join(name)
            .join(crate::tenancy::spec::TENANT_FILE)
    }

    /// A tenant `name` with its policies and agents, and `extra` at the end of its file.
    fn add_tenant(&self, name: &str, extra: &str) {
        let dir = self.tenants().join(name);
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("policies.cedar"), policy(name)).unwrap();
        std::fs::write(
            self.tenant_file(name),
            format!("{}{extra}", sections(name, "policies.cedar", false)),
        )
        .unwrap();
    }

    /// Add `extra` at the end of `name`'s `tenant.toml`.
    fn append(&self, name: &str, extra: &str) {
        let file = self.tenant_file(name);
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, format!("{text}{extra}")).unwrap();
    }

    /// [`Fixture::server`] with the platform config file at `path`, for the operators reload.
    fn server_with_config_file(&self, path: &std::path::Path) -> (axum::Router, Arc<AppState>) {
        let mut state = AppState::from_config_with_tenancy_for_tests(&self.config).unwrap();
        state.config_path = Some(path.to_owned());
        let state = Arc::new(state);
        (self.router(&state), state)
    }

    /// [`Fixture::server`] on a node whose leadership the test sets, leading at epoch 1.
    fn led_server(&self) -> (axum::Router, Arc<AppState>) {
        let state = AppState::on_enabled_store_for_tests(
            &self.config,
            attenuo_core::clock::system_clock(),
            crate::state::Storage::Sqlite(Some(Box::new(crate::cluster::Leadership::manual(
                Some(1),
            )))),
            None,
        )
        .unwrap();
        let state = Arc::new(state);
        (self.router(&state), state)
    }

    /// A node on a manual leadership, leading at epoch 1, started from a platform config file
    /// in `dir` (an issuer key file, `[admin] token`, the default tenant's sections and
    /// `operators` as `[[admin.operators]]` with the platform's scope), with the fixture's
    /// tenants: a takeover (`crate::takeover`) reloads every set from these files.
    fn takeover_server(
        &self,
        dir: &std::path::Path,
        operators: &[(&str, String, &str)],
    ) -> (axum::Router, Arc<AppState>, std::path::PathBuf) {
        let key = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: PUBLIC.into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        });
        let key_path = dir.join("issuer.pem");
        std::fs::write(&key_path, key.private_key_pem()).unwrap();
        let default_policy = dir.join("default.cedar");
        std::fs::write(&default_policy, policy("default")).unwrap();
        let head = format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"{PUBLIC}\"\n\
             [issuer]\nissuer = \"{PUBLIC}\"\naudience = \"attenuo-test\"\n\
             private_key_pem_path = {key:?}\n\
             [audit]\nsqlite_path = {store:?}\n\
             [admin]\nserve_on_main_listener = true\ntoken = \"{}\"\n{}",
            legacy(),
            sections("default", &default_policy.display().to_string(), false),
            key = key_path.display().to_string(),
            store = dir.join("audit.db").display().to_string(),
        );
        std::fs::write(dir.join("head.toml"), &head).unwrap();
        let path = takeover_config(dir, operators);
        let base = Config::load(&path).unwrap();
        let mut with = base.clone();
        with.tenancy = self.config.tenancy.clone();
        let mut state = AppState::on_enabled_store_for_tests(
            &with,
            attenuo_core::clock::system_clock(),
            crate::state::Storage::Sqlite(Some(Box::new(crate::cluster::Leadership::manual(
                Some(1),
            )))),
            None,
        )
        .unwrap();
        state.config_path = Some(path.clone());
        let state = Arc::new(state);
        crate::takeover::install(&state);
        (self.router(&state), state, path)
    }

    fn router(&self, state: &Arc<AppState>) -> axum::Router {
        let mut plain = self.config.clone();
        plain.tenancy = None;
        crate::router(Arc::clone(state), plain.upstreams.clone(), &plain)
    }

    fn server(&self) -> (axum::Router, Arc<AppState>) {
        let state = Arc::new(AppState::from_config_with_tenancy_for_tests(&self.config).unwrap());
        (self.router(&state), state)
    }

    /// [`Fixture::server`], reading the time from `clock`.
    fn server_on(&self, clock: Arc<dyn attenuo_core::Clock>) -> (axum::Router, Arc<AppState>) {
        let state = AppState::on_enabled_store_for_tests(
            &self.config,
            clock,
            crate::state::Storage::Sqlite(None),
            None,
        )
        .unwrap();
        let state = Arc::new(state);
        (self.router(&state), state)
    }
}

async fn send(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 22)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn get(app: &axum::Router, path: &str, token: &str) -> (StatusCode, Value) {
    send(app, "GET", path, Some(token), None).await
}

async fn post(app: &axum::Router, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
    send(app, "POST", path, Some(token), Some(body)).await
}

async fn access(app: &axum::Router, tenant: &str, token: &str) -> (StatusCode, Value) {
    post(
        app,
        &format!("/admin/tenants/{tenant}/access"),
        token,
        json!({"reason": "support case 12"}),
    )
    .await
}

/// An `[[operators]]` entry of role `admin` named `name` whose token is `token`.
fn operator_entry(name: &str, token: &str) -> String {
    format!(
        "[[operators]]\nname = \"{name}\"\ntoken_sha256 = \"{}\"\nrole = \"admin\"\n",
        sha256_hex(token)
    )
}

/// A platform config file holding `[[admin.operators]]`: `operators`, as `(name, token, role)`,
/// each with the platform's scope.
fn operators_file(dir: &std::path::Path, operators: &[(&str, String, &str)]) -> std::path::PathBuf {
    let path = dir.join("attenuo.toml");
    let mut text = String::new();
    for (name, token, role) in operators {
        text.push_str(&format!(
            "[[admin.operators]]\nname = \"{name}\"\ntoken_sha256 = \"{}\"\nrole = \"{role}\"\n\
             scope = \"platform\"\n",
            sha256_hex(token)
        ));
    }
    std::fs::write(&path, text).unwrap();
    path
}

/// The platform config file of [`Fixture::takeover_server`] in `dir`: its fixed part with
/// `operators` as `[[admin.operators]]` with the platform's scope.
fn takeover_config(
    dir: &std::path::Path,
    operators: &[(&str, String, &str)],
) -> std::path::PathBuf {
    let mut text = std::fs::read_to_string(dir.join("head.toml")).unwrap();
    for (name, token, role) in operators {
        text.push_str(&format!(
            "[[admin.operators]]\nname = \"{name}\"\ntoken_sha256 = \"{}\"\nrole = \"{role}\"\n\
             scope = \"platform\"\n",
            sha256_hex(token)
        ));
    }
    let path = dir.join("attenuo.toml");
    std::fs::write(&path, text).unwrap();
    path
}

/// Take over at epoch 2 (the node stood by in between) and whether the node serves after.
async fn take_over(state: &Arc<AppState>) -> bool {
    state.leadership.set_serving(None);
    state.leadership.set_serving(Some(2));
    state.leadership.ensure_ready().await;
    state.leadership.serving().is_some()
}

/// The fixture's platform operators, as [`operators_file`] takes them.
fn fixture_operators() -> Vec<(&'static str, String, &'static str)> {
    vec![
        ("platform-viewer", platform_op("viewer"), "viewer"),
        ("platform-admin", platform_op("admin"), "admin"),
    ]
}

async fn tenant(state: &Arc<AppState>, name: &str) -> Arc<TenantState> {
    if name == "default" {
        return Arc::clone(state.tenants().default_tenant());
    }
    let id = attenuo_core::TenantId::parse(name).unwrap();
    let others = state.tenants().others();
    let why = format!(
        "{:?} {:?}",
        others.entries.get(name).map(|e| &e.last_error),
        others.refused
    );
    crate::tenancy::routes::resolve(state, &id)
        .await
        .unwrap_or_else(|| panic!("`{name}` has routes: {why}"))
}

/// The records of `t`'s own chain for `tool`.
fn records_of(t: &TenantState, tool: &str) -> Vec<attenuo_core::DecisionRecord> {
    t.stores
        .audit
        .range(1, 10_000)
        .unwrap()
        .into_iter()
        .map(|e| e.record)
        .filter(|r| r.tool == tool)
        .collect()
}

/// Every admin route mounted under `/t/{tenant}/admin/`, with its method; the paths' own
/// parameters filled in.
pub(super) const TENANT_ROUTES: &[(&str, &str)] = &[
    ("GET", "/admin/whoami"),
    ("GET", "/admin/readyz"),
    ("POST", "/admin/leases/revoke"),
    ("GET", "/admin/leases/{lease_id}"),
    ("POST", "/admin/leases/{lease_id}/revoke"),
    ("GET", "/admin/leases/{lease_id}/tree"),
    ("POST", "/admin/connections/delete"),
    ("POST", "/admin/budgets/refund"),
    ("GET", "/admin/audit"),
    ("GET", "/admin/audit/verify"),
    ("GET", "/admin/audit/entries/{seq}"),
    ("GET", "/admin/audit/records/{id}"),
    ("GET", "/admin/audit/checkpoints"),
    ("GET", "/admin/audit/checkpoint"),
    ("GET", "/admin/audit/export"),
    ("GET", "/admin/audit/export/sinks"),
    ("GET", "/admin/encryption/keys"),
    ("GET", "/admin/policies"),
    ("POST", "/admin/policies/evaluate"),
    ("POST", "/admin/policies/reload"),
    ("POST", "/admin/keys/reload"),
    ("GET", "/admin/approvals"),
    ("GET", "/admin/approvals/{id}"),
    ("POST", "/admin/approvals/{id}"),
];

/// `route` under `tenant`'s prefix, its parameters filled in.
fn at(tenant: &str, route: &str) -> String {
    let path = route
        .replace("{lease_id}", &uuid::Uuid::new_v4().to_string())
        .replace("{seq}", "1")
        .replace("{id}", &uuid::Uuid::new_v4().to_string());
    format!("/t/{tenant}{path}")
}

/// The list above is every route `tenancy/admin_routes.rs` mounts under the prefix.
#[test]
fn the_list_is_every_tenant_admin_route() {
    let code = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tenancy/admin_routes.rs"),
    )
    .unwrap();
    let mut mounted: Vec<String> = code
        .match_indices("\"/t/{tenant}/admin/")
        .map(|(i, _)| {
            let rest = &code[i + 1..];
            let end = rest.find('"').unwrap();
            rest["/t/{tenant}".len()..end].to_owned()
        })
        .collect();
    mounted.sort();
    mounted.dedup();
    let mut listed: Vec<String> = TENANT_ROUTES.iter().map(|(_, p)| (*p).to_owned()).collect();
    listed.sort();
    listed.dedup();
    assert_eq!(mounted, listed);
}

/// A's viewer, operator and admin get the fixed `404 tenant_unknown` on every admin route of
/// B's path, the very answer of a tenant that does not exist. A tenant's operator is tried on
/// its own tenant's path only: on the default tenant's routes (no prefix, whoami included)
/// and the platform routes its token is an unknown credential, `401`.
#[tokio::test]
async fn a_tenants_operators_get_404_on_another_tenants_routes() {
    let f = Fixture::new();
    let (app, state) = f.server();
    tenant(&state, "alpha").await;
    tenant(&state, "beta").await;
    let (status, unknown) = get(&app, "/t/nobody/admin/whoami", &tenant_op("alpha", "admin")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(unknown["code"], "tenant_unknown");
    for role in ROLES {
        let token = tenant_op("alpha", role);
        // Its own tenant: in (the control).
        let (status, body) = get(&app, "/t/alpha/admin/whoami", &token).await;
        assert_eq!(status, StatusCode::OK, "{role}: {body}");
        for (method, route) in TENANT_ROUTES {
            let (status, body) = send(
                &app,
                method,
                &at("beta", route),
                Some(&token),
                Some(json!({})),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::NOT_FOUND,
                "{role} {method} {route}: {body}"
            );
            assert_eq!(body, unknown, "{role} {method} {route}");
            // The default tenant's route, with no prefix (whoami included): a tenant's
            // operator is not tried there, so its token is an unknown credential. A tenant's
            // readiness has no unprefixed form (`/readyz` is the platform's).
            if *route == "/admin/readyz" {
                continue;
            }
            let path = at("x", route).trim_start_matches("/t/x").to_owned();
            let (status, body) = send(&app, method, &path, Some(&token), Some(json!({}))).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{role} {method} {path}: {body}"
            );
            assert_eq!(body["code"], "invalid_token", "{role} {method} {path}");
        }
        for (method, path) in [
            ("GET", "/admin/tenants"),
            ("POST", "/admin/tenants/reload"),
            ("POST", "/admin/tenants/alpha/access"),
            ("POST", "/admin/guard/reload"),
            ("GET", "/admin/cluster"),
        ] {
            let (status, body) = send(&app, method, path, Some(&token), Some(json!({}))).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{role} {method} {path}: {body}"
            );
            assert_eq!(body["code"], "invalid_token", "{role} {method} {path}");
        }
    }
    // Their roles hold inside their tenant: a viewer cannot write.
    let (status, body) = post(
        &app,
        "/t/alpha/admin/policies/reload",
        &tenant_op("alpha", "viewer"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], "admin_role_insufficient");
}

/// A segment that names no tenant answers `404 tenant_unknown` before any credential is
/// read: with no bearer, a wrong one, or a good one.
#[tokio::test]
async fn an_unknown_tenant_answers_before_the_credential() {
    let f = Fixture::new();
    let (app, _) = f.server();
    let (_, unknown) = get(&app, "/t/nobody/admin/audit", &legacy()).await;
    assert_eq!(unknown["code"], "tenant_unknown");
    for token in [None, Some("wrong"), Some(legacy().as_str())] {
        for path in ["/t/nobody/admin/audit", "/t/Not_A_Name/admin/audit"] {
            let (status, body) = send(&app, "GET", path, token, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path} {token:?}");
            assert_eq!(body, unknown);
        }
    }
    // A known tenant without a credential: 401.
    let (status, _) = send(&app, "GET", "/t/alpha/admin/audit", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// The platform viewer reaches no tenant's routes: every tenant route
/// answers `404 tenant_unknown`, the default tenant's too; it cannot take an access.
#[tokio::test]
async fn the_platform_viewer_gets_404_on_tenant_routes() {
    let f = Fixture::new();
    let (app, state) = f.server();
    tenant(&state, "alpha").await;
    let token = platform_op("viewer");
    // `GET /admin/cluster` is a platform route of role admin: the viewer's role, not its
    // scope, keeps it out.
    let (status, body) = get(&app, "/admin/cluster", &token).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, body) = get(&app, "/admin/cluster", &platform_op("admin")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, "/admin/whoami", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["scope"], json!({"platform": true, "tenant": null}));
    for (method, route) in TENANT_ROUTES {
        let (status, body) = send(
            &app,
            method,
            &at("alpha", route),
            Some(&token),
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {route}: {body}");
        assert_eq!(body["code"], "tenant_unknown");
    }
    let (status, body) = get(&app, "/admin/audit", &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "tenant_unknown");
    let (status, body) = access(&app, "alpha", &token).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], "admin_role_insufficient");
    assert!(records_of(
        &*tenant(&state, "alpha").await,
        crate::tenancy::access::TOOL
    )
    .is_empty());
}

/// The platform admin reaches a tenant only after `POST /admin/tenants/{tenant}/access`,
/// which writes `platform.access` in the tenant's chain and in the platform's; the access
/// covers that tenant only, and ends after its hour.
#[tokio::test]
async fn the_platform_admin_gets_in_after_an_access_for_one_hour() {
    let f = Fixture::new();
    let clock = attenuo_core::clock::ManualClock::new();
    let (app, state) = f.server_on(clock.clone() as Arc<dyn attenuo_core::Clock>);
    let beta = tenant(&state, "beta").await;
    let token = platform_op("admin");
    let (status, body) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "tenant_unknown");

    let (status, granted) = access(&app, "beta", &token).await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    assert_eq!(granted["tenant"], "beta");
    let in_beta = records_of(&beta, crate::tenancy::access::TOOL);
    assert_eq!(in_beta.len(), 1);
    assert_eq!(
        in_beta[0].id.to_string(),
        granted["audit_id"].as_str().unwrap()
    );
    assert_eq!(in_beta[0].decision, attenuo_core::Decision::Allow);
    assert_eq!(
        in_beta[0].originating_subject,
        "urn:attenuo:admin:platform-admin"
    );
    let in_platform = platform_records_of(&state, crate::tenancy::access::TOOL);
    assert_eq!(in_platform.len(), 1);
    assert_eq!(
        in_platform[0].id.to_string(),
        granted["platform_audit_id"].as_str().unwrap()
    );
    assert_eq!(in_platform[0].arguments_digest, in_beta[0].arguments_digest);

    // In beta, as its admin; not in alpha, nor in the default tenant.
    let (status, body) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = post(&app, "/t/beta/admin/policies/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = get(&app, "/t/alpha/admin/audit", &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = get(&app, "/admin/audit", &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The platform viewer gains nothing from the admin's access.
    let (status, _) = get(&app, "/t/beta/admin/audit", &platform_op("viewer")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // The hour: in one second before its end, out at its end.
    clock.advance(std::time::Duration::from_secs(3599));
    let (status, body) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    clock.advance(std::time::Duration::from_secs(1));
    let (status, body) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "tenant_unknown");
    // A new access writes both records again and starts a new hour.
    let (status, body) = access(&app, "beta", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(records_of(&beta, crate::tenancy::access::TOOL).len(), 2);
    assert_eq!(
        platform_records_of(&state, crate::tenancy::access::TOOL).len(),
        2
    );
    let (status, _) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::OK);
}

/// `[admin] token` with tenancy on is a platform admin that also administers the default
/// tenant: it reaches the default tenant's routes, and another tenant only after an access.
/// An access to the default tenant writes two records too, one in each chain.
#[tokio::test]
async fn the_admin_token_with_tenancy_on_is_the_platform_and_the_default() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let token = legacy();
    let (status, body) = get(&app, "/admin/audit", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, "/admin/whoami", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["scope"],
        json!({"platform": true, "tenant": "default"})
    );
    let (status, _) = get(&app, "/t/alpha/admin/audit", &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, body) = access(&app, "default", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let default = tenant(&state, "default").await;
    let in_default = records_of(&default, crate::tenancy::access::TOOL);
    let in_platform = platform_records_of(&state, crate::tenancy::access::TOOL);
    assert_eq!((in_default.len(), in_platform.len()), (1, 1));
    assert_eq!(in_default[0].id.to_string(), body["audit_id"]);
    assert_eq!(in_platform[0].id.to_string(), body["platform_audit_id"]);
    assert_ne!(body["audit_id"], body["platform_audit_id"]);
}

/// The access refuses a reason that is blank, too long or holds a control character, a body
/// with another member, and a tenant that is not served here; none of them writes a record.
#[tokio::test]
async fn an_access_needs_a_reason_and_a_tenant() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let token = platform_op("admin");
    for body in [
        json!({"reason": ""}),
        json!({"reason": "   "}),
        json!({"reason": "a".repeat(501)}),
        json!({"reason": "line\nbreak"}),
        json!({}),
        json!({"reason": "ok", "hours": 8}),
    ] {
        let (status, answer) =
            post(&app, "/admin/tenants/alpha/access", &token, body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
    }
    let (status, body) = access(&app, "nobody", &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "tenant_unknown");
    let alpha = tenant(&state, "alpha").await;
    assert!(records_of(&alpha, crate::tenancy::access::TOOL).is_empty());
    let (status, _) = get(&app, "/t/alpha/admin/audit", &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // 500 characters is the most.
    let (status, body) = post(
        &app,
        "/admin/tenants/alpha/access",
        &token,
        json!({"reason": "a".repeat(500)}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A tenant operator's action is recorded in its tenant's chain, under its tenant subject,
/// and in no other chain.
#[tokio::test]
async fn a_tenant_operators_action_is_in_its_own_chain() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let beta = tenant(&state, "beta").await;
    let default = tenant(&state, "default").await;
    let (status, body) = post(
        &app,
        "/t/alpha/admin/policies/reload",
        &tenant_op("alpha", "admin"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let tool = crate::tenancy::policy_reload::TOOL;
    let mine = records_of(&alpha, tool);
    assert_eq!(mine.len(), 1);
    assert_eq!(
        mine[0].originating_subject,
        "urn:attenuo:admin:t:alpha:admin-op"
    );
    assert!(records_of(&beta, tool).is_empty());
    assert!(records_of(&default, tool).is_empty());
    let (status, body) = get(
        &app,
        "/t/alpha/admin/whoami",
        &tenant_op("alpha", "operator"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["scope"], json!({"platform": false, "tenant": "alpha"}));
    assert_eq!(body["role"], "operator");
}

/// Every tenant admin route that reads a body: its operator was let in on the state the request
/// found, and a tenants reload replaced that state before the body had come. The request is
/// refused whatever it asked for, a revocation of a live lease included; the same body sent
/// again is read. An operator that the reload took out gets the answer of any other stranger
/// then.
#[tokio::test]
async fn an_admin_body_that_came_across_a_reload_is_refused() {
    use crate::tenancy::routes::routes_tests::in_force_tests::{assert_replaced, send_held};
    use crate::tenancy::routes::routes_tests::mint_root;
    use attenuo_audit::LeaseRegistry as _;
    let f = Fixture::new();
    let (app, state) = f.server();
    let reload = || async {
        let _changed = crate::tenancy::admin::reload_tenants(
            axum::extract::State(Arc::clone(&state)),
            axum::Extension(crate::takeover::who()),
        )
        .await
        .unwrap();
    };
    let auth = format!("Bearer {}", tenant_op("alpha", "admin"));
    let auth = [("authorization", auth.as_str())];
    // The policy reload reads no body.
    let reading = TENANT_ROUTES
        .iter()
        .filter(|(method, path)| *method == "POST" && *path != "/admin/policies/reload");
    let mut routes = 0;
    for (n, (_, route)) in reading.enumerate() {
        let _served = tenant(&state, "alpha").await;
        f.append("alpha", &format!("# change {n}\n"));
        let held = send_held(&app, &at("alpha", route), &auth, &json!({}), reload()).await;
        assert_replaced(route, &held);
        routes += 1;
    }
    assert_eq!(routes, 7);

    let alpha = tenant(&state, "alpha").await;
    let (_, lease) = mint_root(&state, &alpha);
    let path = format!("/t/alpha/admin/leases/{}/revoke", lease.0);
    let live = || {
        let now = state.now();
        let checked = alpha.stores.leases.check_all(&[&lease], now).unwrap();
        checked.active
    };
    f.append("alpha", "# one more\n");
    let held = send_held(&app, &path, &auth, &json!({}), reload()).await;
    assert_replaced("a revocation", &held);
    assert!(live(), "nothing was revoked");
    let gone = sections("alpha", "policies.cedar", false);
    let _served = tenant(&state, "alpha").await;
    std::fs::write(f.tenant_file("alpha"), gone).unwrap();
    let held = send_held(&app, &path, &auth, &json!({}), reload()).await;
    assert_replaced("an operator taken out", &held);
    let admin = tenant_op("alpha", "admin");
    let (status, body) = post(&app, &path, &admin, json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert!(live(), "nothing was revoked");
}

/// A tenant's operators stop with their tenant: disabled, its tokens reach nothing.
#[tokio::test]
async fn a_disabled_tenants_operators_reach_nothing() {
    let f = Fixture::new();
    let (app, _) = f.server();
    let token = tenant_op("alpha", "admin");
    let (status, _) = get(&app, "/t/alpha/admin/audit", &token).await;
    assert_eq!(status, StatusCode::OK);
    let file = f
        .config
        .tenancy
        .as_ref()
        .unwrap()
        .directory
        .clone()
        .unwrap()
        .join("alpha")
        .join(crate::tenancy::spec::TENANT_FILE);
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, format!("enabled = false\n{text}")).unwrap();
    let (status, body) = post(&app, "/admin/tenants/reload", &legacy(), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, "/t/alpha/admin/audit", &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    // The platform routes answer as for an unknown credential.
    let (status, _) = get(&app, "/admin/tenants", &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// The server's own file may have the settings of a user credential (ADR-0046) with tenancy on,
/// under the same checks as without tenants: they are the default tenant's.
#[test]
fn a_user_credential_of_the_platform_is_accepted_with_tenancy_on() {
    let f = Fixture::new();
    let secret = f._tmp.path().join("broker.secret");
    std::fs::write(&secret, "s".repeat(20)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut config = f.config.clone();
    config.idps.push(
        serde_json::from_value(json!({
            "issuer": "https://idp.test", "user_key_claim": "oid", "attribute_claims": ["oid"],
        }))
        .unwrap(),
    );
    config.token_brokers.push(
        serde_json::from_value(json!({
            "name": "corp", "token_url": "https://sso.test/token", "grant": "jwt_bearer",
            "assertion_audience": "https://sso.test", "idp": "https://idp.test",
            "client_id": "attenuo-proxy", "client_auth": "client_secret_basic",
            "client_secret_path": secret,
        }))
        .unwrap(),
    );
    config.upstreams.push(
        serde_json::from_value(json!({
            "name": "jira", "url": "https://jira.test/mcp",
            "credential": {"kind": "user_exchange", "broker": "corp", "scope": "read"},
        }))
        .unwrap(),
    );
    let state = AppState::from_config_with_tenancy_for_tests(&config).unwrap();
    let source = state.tenants().default_tenant().user_exchange.clone();
    assert!(source.is_some_and(|s| s.serves("jira", "https://jira.test/mcp")));
    // Each check that the server without tenants makes.
    config.token_brokers[0].idp = "https://other.test".into();
    let e = AppState::from_config_with_tenancy_for_tests(&config)
        .err()
        .expect("refused");
    assert!(
        format!("{e:#}").contains("idp is not the issuer of an [[idps]] entry"),
        "{e:#}"
    );
}

/// With tenancy on, a `[[admin.operators]]` entry without a scope stops the start, and an
/// operators reload refuses one; `tenant` names the default tenant only.
#[test]
fn an_unscoped_platform_operator_is_refused_with_tenancy_on() {
    let f = Fixture::new();
    let mut config = f.config.clone();
    config.admin.operators.push(AdminOperator {
        name: "old".into(),
        token_sha256: sha256_hex(&secret("old")),
        role: AdminRole::Admin,
        expires_at: None,
        scope: None,
        tenant: None,
    });
    let e = AppState::from_config_with_tenancy_for_tests(&config)
        .err()
        .expect("refused");
    assert!(format!("{e:#}").contains("has no scope"), "{e:#}");
    let mut other = f.config.clone();
    other.admin.operators.push(AdminOperator {
        name: "other".into(),
        token_sha256: sha256_hex(&secret("other")),
        role: AdminRole::Admin,
        expires_at: None,
        scope: None,
        tenant: Some("alpha".into()),
    });
    assert!(AppState::from_config_with_tenancy_for_tests(&other).is_err());
    // A reload of the operators checks the same way.
    let state = AppState::from_config_with_tenancy_for_tests(&f.config).unwrap();
    let current = state.admin_credentials.snapshot();
    assert!(current.with_operators(&config.admin.operators).is_err());
    assert!(current.with_operators(&f.config.admin.operators).is_ok());
}

/// With tenancy off, `[admin] token` reaches every admin route as before: no route answers
/// it 401, 403 or `tenant_unknown`.
#[tokio::test]
async fn the_admin_token_with_tenancy_off_reaches_every_route() {
    let f = Fixture::new();
    let mut plain = f.config.clone();
    plain.tenancy = None;
    plain.admin.operators.clear();
    let (app, state) = crate::build(&plain).unwrap();
    assert!(state.tenancy().is_none());
    for (method, route, _, _) in crate::operators::ROUTE_ROLES {
        let path = at("x", route).trim_start_matches("/t/x").to_owned();
        let path = path.replace("{tenant}", "alpha");
        let (status, body) = send(&app, method, &path, Some(&legacy()), Some(json!({}))).await;
        assert!(
            status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN,
            "{method} {path}: {status} {body}"
        );
        assert_ne!(body["code"], "tenant_unknown", "{method} {path}");
    }
}

/// An access whose platform record cannot be written grants nothing: the answer is
/// `admin_action_not_audited`, and the tenant's chain shows the allow followed by a deny with
/// the same tool, so its log does not show a grant that was never made.
#[tokio::test]
async fn an_access_whose_platform_record_fails_grants_nothing() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let beta = tenant(&state, "beta").await;
    let tool = crate::tenancy::access::TOOL;
    // The platform chain refuses the record.
    state
        .unscoped_audit()
        .with_connection(|c| {
            c.execute_batch(&format!(
                "CREATE TRIGGER refuse_access BEFORE INSERT ON tenant_audit \
                 WHEN NEW.tool = '{tool}' AND NEW.tenant = 'platform' \
                 BEGIN SELECT RAISE(ABORT, 'refused'); END;"
            ))
            .map_err(Into::into)
        })
        .unwrap();
    let token = platform_op("admin");
    let (status, body) = access(&app, "beta", &token).await;
    assert!(status.is_server_error(), "{status} {body}");
    assert_eq!(body["code"], "admin_action_not_audited", "{body}");
    let in_beta = records_of(&beta, tool);
    assert_eq!(in_beta.len(), 2, "{in_beta:?}");
    assert_eq!(in_beta[0].decision, attenuo_core::Decision::Allow);
    assert_eq!(in_beta[1].decision, attenuo_core::Decision::Deny);
    assert_eq!(in_beta[1].reason, "admin_action_not_audited");
    let (status, _) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(platform_records_of(&state, tool).is_empty());
    assert!(records_of(&*tenant(&state, "default").await, tool).is_empty());
}

/// An out-of-scope answer on a tenant's admin path is the unknown tenant's, headers included,
/// so neither the status, the body nor a header tells whether the tenant exists: on a read
/// route and on a write route.
#[tokio::test]
async fn an_out_of_scope_answer_is_the_unknown_tenants_whole_answer() {
    let f = Fixture::new();
    let (app, state) = f.server();
    tenant(&state, "beta").await;
    let answer = |method: &'static str, path: &'static str| {
        let app = app.clone();
        async move {
            let req = Request::builder()
                .method(method)
                .uri(path)
                .header(
                    "authorization",
                    format!("Bearer {}", tenant_op("alpha", "admin")),
                )
                .header("content-type", "application/json")
                .body(if method == "GET" {
                    Body::empty()
                } else {
                    Body::from("{}")
                })
                .unwrap();
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let mut headers: Vec<(String, String)> = res
                .headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
                .collect();
            headers.sort();
            let body = axum::body::to_bytes(res.into_body(), 1 << 20)
                .await
                .unwrap();
            (status, headers, body)
        }
    };
    let unknown = answer("GET", "/t/nobody/admin/audit").await;
    let out_of_scope = answer("GET", "/t/beta/admin/audit").await;
    assert_eq!(unknown.0, StatusCode::NOT_FOUND);
    assert_eq!(unknown, out_of_scope);
    let unknown = answer("POST", "/t/nobody/admin/policies/reload").await;
    let out_of_scope = answer("POST", "/t/beta/admin/policies/reload").await;
    assert_eq!(unknown.0, StatusCode::NOT_FOUND);
    assert_eq!(unknown, out_of_scope);
    // Nothing was done in beta.
    let beta = tenant(&state, "beta").await;
    assert!(records_of(&beta, crate::tenancy::policy_reload::TOOL).is_empty());
}

/// On another tenant's admin path, a token that is no credential there answers as a tenant
/// that does not exist: an unknown token, a tenant's agent token, a platform credential that
/// expired. A request with no token answers `401`, and so does the tenant's own expired
/// operator, with the reason that says so.
#[tokio::test]
async fn a_token_that_fails_on_a_tenants_path_answers_as_an_unknown_tenant() {
    let mut f = Fixture::new();
    f.config.admin.operators.push(AdminOperator {
        name: "gone".into(),
        token_sha256: sha256_hex(&secret("gone")),
        role: AdminRole::Admin,
        expires_at: Some(time::macros::datetime!(2000-01-01 0:00 UTC)),
        scope: Some("platform".into()),
        tenant: None,
    });
    f.append(
        "alpha",
        &format!(
            "{}expires_at = 2000-01-01T00:00:00Z\n",
            operator_entry("old", &secret("old"))
        ),
    );
    let (app, state) = f.server();
    tenant(&state, "alpha").await;
    let (_, unknown) = get(&app, "/t/nobody/admin/audit", &secret("wrong")).await;
    assert_eq!(unknown["code"], "tenant_unknown");
    for token in [secret("wrong"), secret("gone")] {
        let (status, body) = get(&app, "/t/alpha/admin/audit", &token).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{token}: {body}");
        assert_eq!(body, unknown, "{token}");
    }
    // Unprefixed, the expired platform credential is told so.
    let (status, body) = get(&app, "/admin/whoami", &secret("gone")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let expired = body["code"].clone();
    assert_ne!(expired, "invalid_token", "{body}");
    let (status, body) = get(&app, "/t/alpha/admin/audit", &secret("old")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["code"], expired, "{body}");
    let (status, body) = send(&app, "GET", "/t/alpha/admin/audit", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

/// Assert that `reason` names why and never shows a token or its digest.
fn refused_for(reason: &str, why: &str, tokens: &[String]) {
    assert!(reason.contains(why), "{reason}");
    for t in tokens {
        assert!(!reason.contains(t.as_str()), "{reason}");
        assert!(!reason.contains(&sha256_hex(t)), "{reason}");
    }
}

/// At start, a tenant whose operator has the token of `[admin] token` or of a platform
/// operator is refused and not served; `[admin] token` and the platform operators keep
/// working, and the other tenants load.
#[tokio::test]
async fn a_tenant_operator_with_a_platform_token_is_refused_at_start() {
    let f = Fixture::new();
    f.add_tenant("gamma", &operator_entry("thief", &legacy()));
    f.add_tenant("delta", &operator_entry("thief", &platform_op("admin")));
    let (app, state) = f.server();
    let tokens = [legacy(), platform_op("admin")];
    let others = state.tenants().others();
    let known = state.tenancy().unwrap().policy_checks.names();
    assert!(!known.is_empty());
    for name in ["gamma", "delta"] {
        // Its files load, and still nothing is known of its policies.
        assert!(!known.contains(&name.to_owned()), "{known:?}");
        let entry = &others.entries[name];
        assert!(entry.spec.is_none(), "{name}");
        refused_for(
            entry.last_error.as_deref().unwrap(),
            "[[operators]] `thief` has the token of a platform credential",
            &tokens,
        );
        let (status, body) = get(&app, &format!("/t/{name}/admin/whoami"), &legacy()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{name}: {body}");
    }
    // Break-glass and the platform's operators.
    let (status, body) = get(&app, "/admin/audit", &legacy()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, "/admin/whoami", &legacy()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "admin");
    let (status, body) = get(&app, "/admin/whoami", &platform_op("admin")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "platform-admin");
    // The tenants that share nothing load.
    let (status, body) = get(&app, "/t/alpha/admin/whoami", &tenant_op("alpha", "admin")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Beta's file names the token of alpha's admin, and the server starts again: both tenants
/// are served, and the token is each tenant's own operator on that tenant's path only (alpha's
/// `admin-op` on alpha's, beta's `copy` on beta's, each acting in its own chain), and an
/// unknown credential on the unprefixed routes. A tenants reload with it refuses nothing.
#[tokio::test]
async fn a_token_two_tenants_name_is_each_tenants_own_operator_after_a_restart() {
    let f = Fixture::new();
    let token = tenant_op("alpha", "admin");
    f.append("beta", &operator_entry("copy", &token));
    let (app, state) = f.server();
    let others = state.tenants().others();
    for name in ["alpha", "beta"] {
        assert!(others.entries[name].enabled(), "{name}");
        assert!(others.entries[name].last_error.is_none(), "{name}");
    }
    for (name, op) in [("alpha", "admin-op"), ("beta", "copy")] {
        let (status, body) = get(&app, &format!("/t/{name}/admin/whoami"), &token).await;
        assert_eq!(status, StatusCode::OK, "{name}: {body}");
        assert_eq!(body["name"], op, "{name}: {body}");
        assert_eq!(
            body["scope"],
            json!({"platform": false, "tenant": name}),
            "{name}: {body}"
        );
        let (status, body) = post(
            &app,
            &format!("/t/{name}/admin/policies/reload"),
            &token,
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{name}: {body}");
    }
    for (name, op) in [("alpha", "admin-op"), ("beta", "copy")] {
        let t = tenant(&state, name).await;
        let records = records_of(&t, crate::tenancy::policy_reload::TOOL);
        assert_eq!(records.len(), 1, "{name}");
        assert_eq!(
            records[0].originating_subject,
            format!("urn:attenuo:admin:t:{name}:{op}"),
            "{name}"
        );
    }
    let (status, body) = get(&app, "/admin/whoami", &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["code"], "invalid_token");
    let (status, body) = post(&app, "/admin/tenants/reload", &legacy(), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["complete"], true, "{body}");
}

/// At a tenants reload, a tenant that now names the token of `[admin] token` or of a platform
/// operator is refused and keeps what it had: `[admin] token` and the platform operators keep
/// theirs, the tenant's own operators keep working, and the answer shows no token or digest.
/// Once the entry is gone, the tenant loads.
#[tokio::test]
async fn a_tenants_reload_refuses_a_tenant_operator_with_a_platform_token() {
    let f = Fixture::new();
    let (app, state) = f.server();
    // Built before its files change on disk, as a tenant that serves is.
    tenant(&state, "alpha").await;
    let tokens = [legacy(), platform_op("admin")];
    for (taken, what) in [
        (legacy(), "`[admin] token`"),
        (platform_op("admin"), "operator"),
    ] {
        let alpha_before = std::fs::read_to_string(f.tenant_file("alpha")).unwrap();
        f.append("alpha", &operator_entry("thief", &taken));
        let (status, body) = post(&app, "/admin/tenants/reload", &legacy(), json!({})).await;
        assert_eq!(status, StatusCode::OK, "{what}: {body}");
        let refused = &body["changes"]["refused"];
        assert_eq!(refused.as_array().unwrap().len(), 1, "{what}: {body}");
        assert_eq!(refused[0]["name"], "alpha");
        assert_eq!(refused[0]["kept_previous"], true);
        refused_for(
            refused[0]["reason"].as_str().unwrap(),
            "[[operators]] `thief` has the token of a platform credential",
            &tokens,
        );
        for t in &tokens {
            assert!(!body.to_string().contains(&sha256_hex(t)));
        }
        let (status, body) = get(&app, "/admin/whoami", &taken).await;
        assert_eq!(status, StatusCode::OK, "{what}: {body}");
        assert_eq!(body["scope"]["platform"], true, "{what}: {body}");
        let (status, body) = get(&app, "/admin/audit", &legacy()).await;
        assert_eq!(status, StatusCode::OK, "{what}: {body}");
        let (status, body) = get(&app, "/t/alpha/admin/whoami", &tenant_op("alpha", "admin")).await;
        assert_eq!(status, StatusCode::OK, "{what}: {body}");
        std::fs::write(f.tenant_file("alpha"), alpha_before).unwrap();
    }
    let (status, body) = post(&app, "/admin/tenants/reload", &legacy(), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["complete"], true, "{body}");
}

/// An operators reload that would give a platform credential the token of a loaded tenant's
/// operator is refused, `422 operators_invalid` audited as a `deny`: the message names each
/// tenant and operator, in order, never a token or digest, and the operators in force stay
/// (the tenant's operator keeps its tenant, the token is no platform credential).
#[tokio::test]
async fn an_operators_reload_that_takes_a_tenant_operators_token_is_refused() {
    let f = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let mut ops = fixture_operators();
    let path = operators_file(dir.path(), &ops);
    let (app, state) = f.server_with_config_file(&path);
    tenant(&state, "alpha").await;
    let taken = tenant_op("alpha", "admin");
    let also = tenant_op("beta", "viewer");
    // Listed beta first: the message is in order all the same.
    ops.push(("taker-b", also.clone(), "viewer"));
    ops.push(("taker-a", taken.clone(), "viewer"));
    operators_file(dir.path(), &ops);
    let before = state.admin_credentials.snapshot().fingerprint();
    let (status, body) = post(&app, "/admin/operators/reload", &legacy(), json!({})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "operators_invalid");
    let message = body["detail"].as_str().unwrap().to_owned();
    let named = "tenant `alpha` operator `admin-op`, tenant `beta` operator `viewer-op`";
    refused_for(&message, named, &[taken.clone(), also.clone()]);
    assert_eq!(state.admin_credentials.snapshot().fingerprint(), before);
    let records = platform_records_of(&state, "admin.operators.reload");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].decision, attenuo_core::Decision::Deny);
    let (status, body) = get(&app, "/admin/whoami", &taken).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (status, body) = get(&app, "/t/alpha/admin/audit", &taken).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, "/admin/audit", &legacy()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Without the colliding entries the reload goes through.
    ops.truncate(2);
    ops.push(("new-viewer", secret("new-viewer"), "viewer"));
    operators_file(dir.path(), &ops);
    let (status, body) = post(&app, "/admin/operators/reload", &legacy(), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// An operator of the default tenant (`tenant = "default"`) administers the default tenant's
/// own routes, its chain's keys reload and prune included (D4 and D5 of the tenancy design:
/// the platform's records are in the platform chain), but no platform route and no other
/// tenant. `[admin] token` reaches them too; a platform admin reaches the default chain's keys
/// reload and prune only with an access to the default tenant.
#[tokio::test]
async fn a_default_tenant_operator_prunes_and_reloads_its_own_chain() {
    let mut f = Fixture::new();
    f.config.admin.operators.push(AdminOperator {
        name: "home".into(),
        token_sha256: sha256_hex(&secret("home")),
        role: AdminRole::Admin,
        expires_at: None,
        scope: None,
        tenant: Some("default".into()),
    });
    let (app, state) = f.server();
    tenant(&state, "alpha").await;
    let home = secret("home");
    let (status, body) = get(&app, "/admin/whoami", &home).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["scope"],
        json!({"platform": false, "tenant": "default"})
    );
    // Its own routes, the default chain's keys reload and prune among them.
    let own = [
        ("GET", "/admin/audit"),
        ("GET", "/admin/audit/prune/plan?through=1"),
        ("GET", "/admin/audit/anchors"),
        ("GET", "/admin/policies"),
        ("POST", "/admin/policies/reload"),
        ("POST", "/admin/agents/reload"),
        ("POST", "/admin/keys/reload"),
        ("POST", "/admin/audit/prune"),
    ];
    for (method, path) in own {
        let (status, body) = send(&app, method, path, Some(&home), Some(json!({}))).await;
        assert_ne!(status, StatusCode::NOT_FOUND, "{method} {path}: {body}");
        assert_ne!(body["code"], "tenant_unknown", "{method} {path}");
        assert_ne!(status, StatusCode::FORBIDDEN, "{method} {path}: {body}");
    }
    // The platform's routes, and another tenant: as if they were not there.
    let (_, unknown) = get(&app, "/t/nobody/admin/whoami", &home).await;
    for (method, path) in [
        ("POST", "/admin/operators/reload"),
        ("GET", "/admin/tenants"),
        ("POST", "/admin/tenants/alpha/access"),
        ("GET", "/t/alpha/admin/audit"),
        ("GET", "/t/alpha/admin/whoami"),
        ("POST", "/t/alpha/admin/keys/reload"),
    ] {
        let (status, body) = send(&app, method, path, Some(&home), Some(json!({}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {body}");
        assert_eq!(body, unknown, "{method} {path}");
    }
    // `[admin] token` reaches the default chain's keys reload and prune; a platform admin
    // only once it holds an access to the default tenant.
    let reached = |status: StatusCode, body: &Value| {
        status != StatusCode::NOT_FOUND && body["code"] != "tenant_unknown"
    };
    let platform = platform_op("admin");
    for (method, path) in [
        ("POST", "/admin/keys/reload"),
        ("POST", "/admin/audit/prune"),
    ] {
        let (status, body) = send(&app, method, path, Some(&legacy()), Some(json!({}))).await;
        assert!(reached(status, &body), "{method} {path}: {status} {body}");
        let (status, body) = send(&app, method, path, Some(&platform), Some(json!({}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {body}");
        assert_eq!(body, unknown, "{method} {path}");
    }
    let (status, body) = access(&app, "default", &platform).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for (method, path) in [
        ("POST", "/admin/keys/reload"),
        ("POST", "/admin/audit/prune"),
    ] {
        let (status, body) = send(&app, method, path, Some(&platform), Some(json!({}))).await;
        assert!(reached(status, &body), "{method} {path}: {status} {body}");
    }
    // A tenant's operator still reaches its own keys reload under its prefix.
    let (status, body) = post(
        &app,
        "/t/alpha/admin/keys/reload",
        &tenant_op("alpha", "admin"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A grant is held by the credential and subject it was made to: neither another platform
/// admin nor `[admin] token` rides on it.
#[tokio::test]
async fn a_grant_is_its_own_credentials_only() {
    let mut f = Fixture::new();
    f.config.admin.operators.push(AdminOperator {
        name: "platform-admin-2".into(),
        token_sha256: sha256_hex(&secret("second")),
        role: AdminRole::Admin,
        expires_at: None,
        scope: Some("platform".into()),
        tenant: None,
    });
    let (app, _state) = f.server();
    let (status, body) = access(&app, "beta", &platform_op("admin")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, "/t/beta/admin/audit", &platform_op("admin")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for other in [secret("second"), legacy()] {
        let (status, body) = get(&app, "/t/beta/admin/audit", &other).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["code"], "tenant_unknown");
    }
    // Each gets in with an access of its own.
    let (status, body) = access(&app, "beta", &secret("second")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, "/t/beta/admin/audit", &secret("second")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A tenant's grants end when a tenants reload loads it with other files, or removes it (it
/// comes back with none); the grants of the other tenants stay. A reload of the tenant's
/// policies, by its own admin or by the grant's holder, ends no grant: the tenant cannot end
/// the platform's access at will.
#[tokio::test]
async fn a_grant_ends_when_its_tenant_changes_or_goes() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let token = platform_op("admin");
    let reach = |tenant: &'static str| {
        let app = app.clone();
        let token = token.clone();
        async move {
            get(&app, &format!("/t/{tenant}/admin/audit"), &token)
                .await
                .0
        }
    };
    for t in ["alpha", "beta"] {
        let (status, body) = access(&app, t, &token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    // Beta with other files.
    let file = f.tenant_file("beta");
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, format!("display_name = \"Beta\"\n{text}")).unwrap();
    let (status, body) = post(&app, "/admin/tenants/reload", &legacy(), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changes"]["changed"], json!(["beta"]), "{body}");
    assert_eq!(reach("beta").await, StatusCode::NOT_FOUND);
    assert_eq!(reach("alpha").await, StatusCode::OK);

    // Alpha removed, then back with the same files: no grant.
    let away = f.tenants().join(".alpha-away");
    std::fs::rename(f.tenants().join("alpha"), &away).unwrap();
    let (status, body) = post(&app, "/admin/tenants/reload", &legacy(), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changes"]["removed"], json!(["alpha"]), "{body}");
    std::fs::rename(&away, f.tenants().join("alpha")).unwrap();
    let (status, body) = post(&app, "/admin/tenants/reload", &legacy(), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changes"]["added"], json!(["alpha"]), "{body}");
    let (status, body) = get(&app, "/t/alpha/admin/audit", &tenant_op("alpha", "admin")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(reach("alpha").await, StatusCode::NOT_FOUND);

    // Alpha's policies reloaded with other policies, by its own admin, then by the holder.
    for t in ["alpha", "beta"] {
        let (status, body) = access(&app, t, &token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    std::fs::write(
        f.tenants().join("alpha").join("policies.cedar"),
        format!(
            "{}\n@id(\"more\")\nforbid (principal, action, resource) when {{ false }};\n",
            policy("alpha")
        ),
    )
    .unwrap();
    let (status, body) = post(
        &app,
        "/t/alpha/admin/policies/reload",
        &tenant_op("alpha", "admin"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed"], true, "{body}");
    assert_eq!(reach("alpha").await, StatusCode::OK);
    assert_eq!(reach("beta").await, StatusCode::OK);
    std::fs::write(
        f.tenants().join("alpha").join("policies.cedar"),
        policy("alpha"),
    )
    .unwrap();
    let (status, body) = post(&app, "/t/alpha/admin/policies/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed"], true, "{body}");
    assert_eq!(reach("alpha").await, StatusCode::OK);
    assert_eq!(state.admin_access.len(), 2);
}

/// A platform admin's grants end when an operators reload takes away its role `admin`, even
/// when a later reload gives it back, and when the reload removes it; another admin's grant
/// stays.
#[tokio::test]
async fn a_grant_ends_when_an_operators_reload_changes_its_admin() {
    let f = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let mut ops = fixture_operators();
    ops.push(("platform-admin-2", secret("second"), "admin"));
    let path = operators_file(dir.path(), &ops);
    let mut config = f.config.clone();
    config.admin.operators =
        crate::operators::operators_from_toml(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let f = Fixture { config, ..f };
    let (app, _state) = f.server_with_config_file(&path);
    let reload = || {
        let app = app.clone();
        async move {
            let (status, body) = post(&app, "/admin/operators/reload", &legacy(), json!({})).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
    };
    for token in [platform_op("admin"), secret("second")] {
        let (status, body) = access(&app, "beta", &token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    // The same operators: every grant stays.
    reload().await;
    for token in [platform_op("admin"), secret("second")] {
        let (status, body) = get(&app, "/t/beta/admin/audit", &token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    // Demoted, then admin again: its grant is gone; the other admin's stays.
    ops[1].2 = "operator";
    operators_file(dir.path(), &ops);
    reload().await;
    ops[1].2 = "admin";
    operators_file(dir.path(), &ops);
    reload().await;
    let (status, body) = get(&app, "/t/beta/admin/audit", &platform_op("admin")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = get(&app, "/t/beta/admin/audit", &secret("second")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Removed, then back: no grant.
    let second = ops.pop().unwrap();
    operators_file(dir.path(), &ops);
    reload().await;
    ops.push(second);
    operators_file(dir.path(), &ops);
    reload().await;
    let (status, body) = get(&app, "/t/beta/admin/audit", &secret("second")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

/// An operators reload between an access's check and its grant that changes the credential
/// that asked leaves no grant, and the access is answered as a request with that credential
/// would be answered now: demoted, `403 admin_role_insufficient`; moved to the default
/// tenant's scope, `404 tenant_unknown`; expired, `401 admin_credential_expired`; removed,
/// `401 invalid_token`. Each time the access's `allow` in each chain is followed by a `deny`.
/// A reload that keeps the credential as it was stops nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_access_whose_credential_changes_before_its_grant_grants_nothing() {
    let f = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let ops = fixture_operators();
    let path = operators_file(dir.path(), &ops);
    let mut config = f.config.clone();
    config.admin.operators =
        crate::operators::operators_from_toml(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let f = Fixture { config, ..f };
    let (app, state) = f.server_with_config_file(&path);
    let beta = tenant(&state, "beta").await;
    let tool = crate::tenancy::access::TOOL;
    let token = platform_op("admin");
    let decisions =
        |records: Vec<attenuo_core::DecisionRecord>| -> Vec<(attenuo_core::Decision, String)> {
            records
                .into_iter()
                .map(|r| (r.decision, r.reason))
                .collect()
        };
    let allow = (
        attenuo_core::Decision::Allow,
        crate::routes::REASON_ADMIN_ACTION.to_owned(),
    );
    let deny = (
        attenuo_core::Decision::Deny,
        "admin_action_not_audited".to_owned(),
    );
    // The platform config with the viewer as in the fixture and the platform admin's entry
    // ending in `admin`.
    let file = |admin: Option<&str>| {
        let mut text = format!(
            "[[admin.operators]]\nname = \"platform-viewer\"\ntoken_sha256 = \"{}\"\n\
             role = \"viewer\"\nscope = \"platform\"\n",
            sha256_hex(&platform_op("viewer"))
        );
        if let Some(admin) = admin {
            text.push_str(&format!(
                "[[admin.operators]]\nname = \"platform-admin\"\ntoken_sha256 = \"{}\"\n{admin}\n",
                sha256_hex(&token)
            ));
        }
        text
    };
    let as_was = file(Some("role = \"admin\"\nscope = \"platform\""));
    let answers = Arc::new(std::sync::Mutex::new(None));
    // Write `text` as the platform config and reload the operators from the hook.
    let install = |text: String| {
        let reloader = app.clone();
        let seen = Arc::clone(&answers);
        let path = path.clone();
        let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
            assert_eq!(name, "beta");
            std::fs::write(&path, &text).unwrap();
            let answer = tokio::runtime::Handle::current().block_on(post(
                &reloader,
                "/admin/operators/reload",
                &legacy(),
                json!({}),
            ));
            *seen.lock().unwrap() = Some(answer);
        });
        *state.tenancy().unwrap().before_access_grant.lock().unwrap() = Some(hook);
    };
    let mut expected = Vec::new();

    // The same operators in between: the access is granted.
    install(as_was.clone());
    let (status, body) = access(&app, "beta", &token).await;
    let (reload_status, reload) = answers.lock().unwrap().take().unwrap();
    assert_eq!(reload_status, StatusCode::OK, "{reload}");
    assert_eq!(status, StatusCode::OK, "{body}");
    expected.push(allow.clone());
    let (status, body) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    state.admin_access.retain(|_, _| false);

    for (what, entry, answer, code) in [
        (
            "demoted",
            Some("role = \"operator\"\nscope = \"platform\""),
            StatusCode::FORBIDDEN,
            "admin_role_insufficient",
        ),
        (
            "moved to the default tenant",
            Some("role = \"admin\"\ntenant = \"default\""),
            StatusCode::NOT_FOUND,
            "tenant_unknown",
        ),
        (
            "expired",
            Some("role = \"admin\"\nscope = \"platform\"\nexpires_at = \"2001-01-01T00:00:00Z\""),
            StatusCode::UNAUTHORIZED,
            "admin_credential_expired",
        ),
        ("removed", None, StatusCode::UNAUTHORIZED, "invalid_token"),
    ] {
        install(file(entry));
        let (status, body) = access(&app, "beta", &token).await;
        let (reload_status, reload) = answers.lock().unwrap().take().unwrap();
        assert_eq!(reload_status, StatusCode::OK, "{what}: {reload}");
        assert_eq!(status, answer, "{what}: {body}");
        assert_eq!(body["code"], code, "{what}: {body}");
        expected.extend([allow.clone(), deny.clone()]);
        for (chain, records) in [
            ("beta", records_of(&beta, tool)),
            ("platform", platform_records_of(&state, tool)),
        ] {
            assert_eq!(decisions(records), expected, "{what}: {chain}");
        }
        assert!(state.admin_access.is_empty(), "{what}");
        // Back as it was, for the next round and the control.
        std::fs::write(&path, &as_was).unwrap();
        let (status, body) = post(&app, "/admin/operators/reload", &legacy(), json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _) = get(&app, "/t/beta/admin/audit", &token).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{what}");
    }
    // The control: nothing in between.
    *state.tenancy().unwrap().before_access_grant.lock().unwrap() = None;
    let (status, body) = access(&app, "beta", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A grant is live in the term it was made in only: once the node served another term, it
/// is gone, though its hour is not over.
#[tokio::test]
async fn a_grant_ends_with_its_term() {
    let f = Fixture::new();
    let (app, state) = f.led_server();
    let token = platform_op("admin");
    let (status, body) = access(&app, "beta", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    state.leadership.set_serving(None);
    state.leadership.set_serving(Some(2));
    let (status, body) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "tenant_unknown");
    // A new access in this term.
    let (status, body) = access(&app, "beta", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// A takeover on this node ends every grant before it does anything else, whatever its
/// outcome.
#[tokio::test]
async fn a_takeover_ends_every_grant() {
    let f = Fixture::new();
    let (app, state) = f.led_server();
    let token = platform_op("admin");
    let (status, body) = access(&app, "beta", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(state.admin_access.len(), 1);
    crate::takeover::install(&state);
    state.leadership.set_serving(None);
    state.leadership.set_serving(Some(2));
    state.leadership.ensure_ready().await;
    assert!(state.admin_access.is_empty());
}

/// An access whose grant is refused after both records were written (the node lost its term
/// meanwhile) grants nothing, and a `deny` follows the `allow` in both chains.
#[tokio::test]
async fn an_access_whose_grant_is_refused_is_denied_in_both_chains() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let beta = tenant(&state, "beta").await;
    let tool = crate::tenancy::access::TOOL;
    state
        .tenancy()
        .unwrap()
        .fail_access_grant
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let token = platform_op("admin");
    let (status, body) = access(&app, "beta", &token).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "not_leader", "{body}");
    for (chain, records) in [
        ("beta", records_of(&beta, tool)),
        ("platform", platform_records_of(&state, tool)),
    ] {
        let decisions: Vec<_> = records
            .iter()
            .map(|r| (r.decision.clone(), r.reason.as_str()))
            .collect();
        assert_eq!(
            decisions,
            [
                (
                    attenuo_core::Decision::Allow,
                    crate::routes::REASON_ADMIN_ACTION
                ),
                (attenuo_core::Decision::Deny, "admin_action_not_audited"),
            ],
            "{chain}"
        );
    }
    assert!(state.admin_access.is_empty());
    let (status, _) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Between an access's check and its grant: a reload of the tenant's policies, by the
/// tenant's own admin, stops nothing (the access is granted); a tenants reload that loads the
/// tenant with other files leaves no grant: the access answers `404 tenant_unknown`, and its
/// `allow` in each chain is followed by a `deny`. Once nothing changes in between, the access
/// is granted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_access_whose_tenant_changes_before_its_grant_grants_nothing() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let beta = tenant(&state, "beta").await;
    let tool = crate::tenancy::access::TOOL;
    let token = platform_op("admin");
    let decisions =
        |records: Vec<attenuo_core::DecisionRecord>| -> Vec<(attenuo_core::Decision, String)> {
            records
                .into_iter()
                .map(|r| (r.decision, r.reason))
                .collect()
        };
    let allow = (
        attenuo_core::Decision::Allow,
        crate::routes::REASON_ADMIN_ACTION.to_owned(),
    );
    let deny = (
        attenuo_core::Decision::Deny,
        "admin_action_not_audited".to_owned(),
    );
    let answers = Arc::new(std::sync::Mutex::new(None));
    // Run `reload` (a path, a token, and the file to change first) from the hook.
    let install = |path: &'static str, by: String, file: std::path::PathBuf, text: String| {
        let reloader = app.clone();
        let seen = Arc::clone(&answers);
        let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
            assert_eq!(name, "beta");
            std::fs::write(&file, &text).unwrap();
            let answer =
                tokio::runtime::Handle::current().block_on(post(&reloader, path, &by, json!({})));
            *seen.lock().unwrap() = Some(answer);
        });
        *state.tenancy().unwrap().before_access_grant.lock().unwrap() = Some(hook);
    };

    // The tenant's own admin reloads its policies in between: the access is granted.
    let policies = f.tenants().join("beta").join("policies.cedar");
    install(
        "/t/beta/admin/policies/reload",
        tenant_op("beta", "admin"),
        policies,
        format!(
            "{}\n@id(\"more\")\nforbid (principal, action, resource) when {{ false }};\n",
            policy("beta")
        ),
    );
    let (status, body) = access(&app, "beta", &token).await;
    let (reload_status, reload) = answers.lock().unwrap().take().unwrap();
    assert_eq!(reload_status, StatusCode::OK, "{reload}");
    assert_eq!(reload["changed"], true, "{reload}");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        decisions(records_of(&beta, tool)),
        std::slice::from_ref(&allow)
    );
    assert_eq!(
        decisions(platform_records_of(&state, tool)),
        std::slice::from_ref(&allow)
    );
    let (status, body) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // A tenants reload loads beta with another `tenant.toml` in between: no grant.
    let file = f.tenant_file("beta");
    let text = std::fs::read_to_string(&file).unwrap();
    install(
        "/admin/tenants/reload",
        legacy(),
        file,
        format!("display_name = \"Beta\"\n{text}"),
    );
    let (status, body) = access(&app, "beta", &token).await;
    let (reload_status, reload) = answers.lock().unwrap().take().unwrap();
    assert_eq!(reload_status, StatusCode::OK, "{reload}");
    assert_eq!(reload["changes"]["changed"], json!(["beta"]), "{reload}");
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "tenant_unknown", "{body}");
    let beta = tenant(&state, "beta").await;
    for (chain, records) in [
        ("beta", records_of(&beta, tool)),
        ("platform", platform_records_of(&state, tool)),
    ] {
        assert_eq!(
            decisions(records),
            [allow.clone(), allow.clone(), deny.clone()],
            "{chain}"
        );
    }
    assert!(state.admin_access.is_empty());
    let (status, _) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The control: nothing in between.
    *state.tenancy().unwrap().before_access_grant.lock().unwrap() = None;
    let (status, body) = access(&app, "beta", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The reason of an access refuses the characters that change how text reads without
/// showing: every format character (bidirectional controls and isolates, zero-width
/// characters, the byte order mark, tags), the line and paragraph separators, the fillers and
/// the variation selectors.
#[test]
fn an_access_reason_refuses_invisible_formatting() {
    use crate::tenancy::access::reason_problem;
    assert_eq!(
        reason_problem("support case 12, ticket \u{e9}t\u{e9}"),
        None
    );
    for c in [
        '\u{202E}',
        '\u{2066}',
        '\u{200B}',
        '\u{200D}',
        '\u{FEFF}',
        '\u{00AD}',
        '\u{2060}',
        // Format characters (Cf) beyond the bidirectional and zero-width ones.
        '\u{0600}',
        '\u{0605}',
        '\u{06DD}',
        '\u{070F}',
        '\u{0890}',
        '\u{08E2}',
        '\u{180E}',
        '\u{110BD}',
        '\u{110CD}',
        '\u{13430}',
        '\u{1343F}',
        '\u{1BCA0}',
        '\u{1D173}',
        '\u{1D17A}',
        '\u{206F}',
        // Line and paragraph separators (Zl, Zp).
        '\u{2028}',
        '\u{2029}',
        // The combining grapheme joiner and the Hangul fillers.
        '\u{034F}',
        '\u{115F}',
        '\u{1160}',
        '\u{3164}',
        '\u{FFA0}',
        // The Khmer inherent vowels, the blank braille pattern, the object replacement.
        '\u{17B4}',
        '\u{17B5}',
        '\u{2800}',
        '\u{FFFC}',
        // Interlinear annotation.
        '\u{FFF9}',
        '\u{FFFA}',
        '\u{FFFB}',
        // Tags.
        '\u{E0000}',
        '\u{E0001}',
        '\u{E0020}',
        '\u{E007F}',
        // Variation selectors.
        '\u{FE00}',
        '\u{FE0F}',
        '\u{E0100}',
        '\u{E01EF}',
    ] {
        assert_eq!(
            reason_problem(&format!("case{c}12")),
            Some("holds an invisible formatting character"),
            "{:?}",
            c
        );
    }
    assert_eq!(reason_problem("a\u{7}b"), Some("holds a control character"));
    // Their neighbours that show are allowed.
    for c in [
        '\u{034E}',
        '\u{0350}',
        '\u{115E}',
        '\u{1161}',
        '\u{3163}',
        '\u{3165}',
        '\u{FDFF}',
        '\u{FE10}',
        '\u{FF9F}',
        '\u{FFA1}',
        '\u{FFFD}',
        '\u{17B3}',
        '\u{17B6}',
        '\u{2801}',
        '\u{E0080}',
        '\u{E01F0}',
        '\u{AC00}',
    ] {
        assert_eq!(reason_problem(&format!("case{c}12")), None, "{c:?}");
    }
}

/// A tenant file with more than 32 `[[operators]]` is refused, with the reason.
#[test]
fn a_tenant_has_at_most_32_operators() {
    let f = Fixture::new();
    let many = |n: usize| {
        (0..n)
            .map(|i| operator_entry(&format!("op{i}"), &secret(&format!("many-{i}"))))
            .collect::<String>()
    };
    f.add_tenant("gamma", &many(32));
    f.add_tenant("delta", &many(33).replace("many-", "lots-"));
    let state = AppState::from_config_with_tenancy_for_tests(&f.config).unwrap();
    let others = state.tenants().others();
    assert!(others.entries["gamma"].spec.is_some());
    let delta = &others.entries["delta"];
    assert!(delta.spec.is_none());
    let reason = delta.last_error.as_deref().unwrap();
    assert!(
        reason.contains("[[operators]] has 33 entries; at most 32 are allowed"),
        "{reason}"
    );
}

/// A standby holds the tenants it loaded at its start. Meanwhile the token `x` moved from
/// alpha's `[[operators]]` to a platform operator, both accepted. The takeover's operators
/// reload does not compare the new platform set with the stale alpha, so the takeover goes
/// through, and ends with the files on disk: `x` is the platform's, and no longer alpha's.
#[tokio::test]
async fn a_takeover_on_a_stale_standby_takes_a_token_moved_to_the_platform() {
    let f = Fixture::new();
    let x = secret("x");
    let alpha_before = std::fs::read_to_string(f.tenant_file("alpha")).unwrap();
    f.append("alpha", &operator_entry("xop", &x));
    let dir = tempfile::tempdir().unwrap();
    let mut ops = fixture_operators();
    let (app, state, _) = f.takeover_server(dir.path(), &ops);
    let (status, body) = get(&app, "/t/alpha/admin/whoami", &x).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "xop");
    // On the disk of the standby: the leader's files.
    std::fs::write(f.tenant_file("alpha"), alpha_before).unwrap();
    ops.push(("x-plat", x.clone(), "viewer"));
    takeover_config(dir.path(), &ops);
    assert!(take_over(&state).await, "the takeover went through");
    let (status, body) = get(&app, "/admin/whoami", &x).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "x-plat");
    let (status, body) = get(&app, "/t/alpha/admin/whoami", &x).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let alpha = &state.tenants().others().entries["alpha"];
    assert!(alpha.last_error.is_none(), "{:?}", alpha.last_error);
    let (status, body) = get(&app, "/t/alpha/admin/whoami", &tenant_op("alpha", "admin")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The mirror: the token `x` moved from a platform operator to beta's `[[operators]]` while
/// the standby stood by. The takeover goes through and ends with the files on disk: `x` is
/// beta's operator on beta's path, and no platform credential.
#[tokio::test]
async fn a_takeover_on_a_stale_standby_takes_a_token_moved_to_a_tenant() {
    let f = Fixture::new();
    let x = secret("x");
    let dir = tempfile::tempdir().unwrap();
    let mut ops = fixture_operators();
    ops.push(("x-plat", x.clone(), "viewer"));
    let (app, state, _) = f.takeover_server(dir.path(), &ops);
    let (status, body) = get(&app, "/admin/whoami", &x).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    tenant(&state, "beta").await;
    ops.pop();
    takeover_config(dir.path(), &ops);
    f.append("beta", &operator_entry("xop", &x));
    assert!(take_over(&state).await, "the takeover went through");
    let (status, body) = get(&app, "/admin/whoami", &x).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (status, body) = get(&app, "/t/beta/admin/whoami", &x).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "xop");
}

/// A token that the files on disk really give both a platform operator and beta: the
/// takeover goes through, beta's files are refused (beta keeps the spec it had, and since its
/// files on disk are not that spec's it is not served) and the platform credential works.
/// Once the clash is gone from beta's file, a tenants reload serves beta again.
#[tokio::test]
async fn a_takeover_with_a_real_clash_on_disk_refuses_the_tenant() {
    let f = Fixture::new();
    let x = secret("x");
    let dir = tempfile::tempdir().unwrap();
    let mut ops = fixture_operators();
    let (app, state, _) = f.takeover_server(dir.path(), &ops);
    tenant(&state, "beta").await;
    ops.push(("x-plat", x.clone(), "viewer"));
    takeover_config(dir.path(), &ops);
    f.append("beta", &operator_entry("xop", &x));
    assert!(take_over(&state).await, "the takeover went through");
    let (status, body) = get(&app, "/admin/whoami", &x).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "x-plat");
    let beta = &state.tenants().others().entries["beta"];
    refused_for(
        beta.last_error.as_deref().unwrap(),
        "[[operators]] `xop` has the token of a platform credential",
        std::slice::from_ref(&x),
    );
    // Beta keeps the spec it had, but its files on disk are no longer those: it answers as an
    // unknown tenant until a tenants reload loads files that pass (fail closed).
    for token in [x.clone(), tenant_op("beta", "admin")] {
        let (status, body) = get(&app, "/t/beta/admin/whoami", &token).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }
    std::fs::write(
        f.tenant_file("beta"),
        std::fs::read_to_string(f.tenant_file("beta"))
            .unwrap()
            .replace(&operator_entry("xop", &x), ""),
    )
    .unwrap();
    let (status, body) = post(&app, "/admin/tenants/reload", &legacy(), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["complete"], true, "{body}");
    let (status, body) = get(&app, "/t/beta/admin/whoami", &tenant_op("beta", "admin")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Each admin route with a path parameter of its own answers for the tenant at its own path
/// as on the platform's: its parameter is read beside the route's `{tenant}`, never a `500`.
/// A seq that is not a number is `400` on both.
#[tokio::test]
async fn a_tenants_admin_routes_with_a_path_parameter_answer_as_the_platforms() {
    let f = Fixture::new();
    let (app, _state) = f.server();
    let unknown = uuid::Uuid::new_v4().to_string();
    let cases: [(&str, String, Option<Value>, StatusCode); 7] = [
        (
            "GET",
            format!("/admin/leases/{unknown}"),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "POST",
            format!("/admin/leases/{unknown}/revoke"),
            Some(json!({"reason": "test"})),
            StatusCode::NOT_FOUND,
        ),
        (
            "GET",
            format!("/admin/leases/{unknown}/tree"),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "GET",
            format!("/admin/audit/records/{unknown}"),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "GET",
            "/admin/audit/entries/not-a-seq".to_owned(),
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "GET",
            format!("/admin/approvals/{unknown}"),
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "POST",
            format!("/admin/approvals/{unknown}"),
            Some(json!({"decision": "decline"})),
            StatusCode::NOT_FOUND,
        ),
    ];
    for (method, path, body, want) in cases {
        for (prefix, token) in [
            ("/t/alpha", tenant_op("alpha", "admin")),
            // The default tenant's, with the admin token.
            ("", legacy()),
        ] {
            let at = format!("{prefix}{path}");
            let (status, got) = send(&app, method, &at, Some(&token), body.clone()).await;
            assert_eq!(status, want, "{method} {at}: {got}");
            let code = if want == StatusCode::NOT_FOUND {
                "not_found"
            } else {
                "invalid_request"
            };
            assert_eq!(got["code"], code, "{method} {at}: {got}");
        }
    }
    // An entry of the tenant's own chain, by its seq.
    let (status, got) = post(
        &app,
        "/t/alpha/admin/policies/reload",
        &tenant_op("alpha", "admin"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{got}");
    let (status, got) = get(
        &app,
        "/t/alpha/admin/audit/entries/1",
        &tenant_op("alpha", "admin"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{got}");
    assert_eq!(got["entry"]["seq"], 1, "{got}");
    assert_eq!(got["entry"]["record"]["tenant"], "alpha", "{got}");
}

// ----- The platform's records on a store enabled for tenancy (D4, D5 and D16 to D17 of the
// tenancy design, section 3.5) -----

/// The fixture's server on a SQLite store enabled for tenancy by the command and started
/// as a server starts, so the store's rules run and the platform chain is in use; with
/// `config_path` as the platform config file.
fn enabled_server(
    f: &Fixture,
    config: &Config,
    config_path: Option<&std::path::Path>,
) -> (axum::Router, Arc<AppState>) {
    let mut config = config.clone();
    let dir = f._tmp.path().join("store");
    std::fs::create_dir(&dir).unwrap();
    crate::tenancy::platform::platform_tests::pending_sqlite_for_tests(&mut config, &dir);
    let mut state = AppState::from_config(&config).unwrap();
    state.config_path = config_path.map(ToOwned::to_owned);
    let state = Arc::new(state);
    assert!(state.platform_records().is_some(), "the store is enabled");
    (f.router(&state), state)
}

/// The records of the platform chain for `tool`.
pub(super) fn platform_records_of(
    state: &AppState,
    tool: &str,
) -> Vec<attenuo_core::DecisionRecord> {
    state
        .stores_of(attenuo_core::TenantId::platform())
        .audit
        .range(1, 10_000)
        .unwrap()
        .into_iter()
        .map(|e| e.record)
        .filter(|r| r.tool == tool)
        .collect()
}

/// A whole platform config file in `dir`: the issuer's key at `key`, `[admin] token`, the
/// default tenant's sections, the fixture's platform operators and `extra` at the end.
fn platform_config_file(
    dir: &std::path::Path,
    key: &std::path::Path,
    extra: &str,
) -> std::path::PathBuf {
    let default_policy = dir.join("default.cedar");
    std::fs::write(&default_policy, policy("default")).unwrap();
    let mut text = format!(
        "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"{PUBLIC}\"\n\
         [issuer]\nissuer = \"{PUBLIC}\"\nprivate_key_pem_path = {:?}\n\
         [admin]\nserve_on_main_listener = true\ntoken = \"{}\"\n{}",
        key.display().to_string(),
        legacy(),
        sections("default", &default_policy.display().to_string(), false)
    );
    for (name, token, role) in fixture_operators() {
        text.push_str(&format!(
            "[[admin.operators]]\nname = \"{name}\"\ntoken_sha256 = \"{}\"\nrole = \"{role}\"\n\
             scope = \"platform\"\n",
            sha256_hex(&token)
        ));
    }
    text.push_str(extra);
    let path = dir.join("attenuo.toml");
    std::fs::write(&path, text).unwrap();
    path
}

/// A new key of the issuer settings of `config`, as PEM text.
fn new_key_pem(config: &Config) -> (String, String) {
    let key = attenuo_token::Issuer::generate(crate::state::issuer_config(config).unwrap());
    (key.private_key_pem(), key.key_id())
}

/// Once the store is enabled for tenancy, every record of the platform's writers is in the
/// platform chain and none is in the default tenant's: the tenants, guard and operators
/// reloads (allowed and refused) over HTTP, and every platform tool through the one choice
/// point. A platform tool sent to the default chain's handle is refused and writes nothing.
/// The default tenant's own reloads stay in its chain.
#[tokio::test]
async fn every_platform_tool_lands_in_the_platform_chain_once_enabled() {
    let f = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let path = operators_file(dir.path(), &fixture_operators());
    let guard = dir.path().join("guard.cedar");
    let forbid = "@id(\"no-push\")\nforbid (principal, action, resource) when { resource.name == \"push\" };\n";
    std::fs::write(&guard, forbid).unwrap();
    let mut config = f.config.clone();
    config.tenancy.as_mut().unwrap().guard_policies = Some(guard.clone());
    let (app, state) = enabled_server(&f, &config, Some(&path));
    let default = tenant(&state, "default").await;
    let token = legacy();
    let (status, body) = post(&app, "/admin/tenants/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = post(&app, "/admin/operators/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // A refused operators reload: its `deny` is the platform's too.
    std::fs::write(&path, "[[admin.operators]]\nname = 1\n").unwrap();
    let (status, body) = post(&app, "/admin/operators/reload", &token, json!({})).await;
    assert!(status.is_client_error(), "{status} {body}");
    // A guard reload, allowed and then refused for a file that does not compile.
    std::fs::write(&guard, format!("{forbid}// changed\n")).unwrap();
    let (status, body) = post(&app, "/admin/guard/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    std::fs::write(&guard, "forbid (").unwrap();
    let (status, body) = post(&app, "/admin/guard/reload", &token, json!({})).await;
    assert!(status.is_client_error(), "{status} {body}");
    for tool in [
        "admin.tenants.reload",
        "admin.operators.reload",
        "admin.guard.reload",
    ] {
        assert!(!platform_records_of(&state, tool).is_empty(), "{tool}");
        assert!(records_of(&default, tool).is_empty(), "{tool}");
    }
    let operators = platform_records_of(&state, "admin.operators.reload");
    let decisions: Vec<_> = operators.iter().map(|r| r.decision.clone()).collect();
    assert_eq!(
        decisions,
        [attenuo_core::Decision::Allow, attenuo_core::Decision::Deny]
    );
    let guards = platform_records_of(&state, "admin.guard.reload");
    let decisions: Vec<_> = guards.iter().map(|r| r.decision.clone()).collect();
    assert_eq!(
        decisions,
        [attenuo_core::Decision::Allow, attenuo_core::Decision::Deny]
    );
    // Every platform tool, through the one choice point.
    let who = crate::operators::AdminIdentity::legacy();
    for tool in crate::routes::PLATFORM_TOOLS {
        let id = crate::routes::audit_platform(
            &state,
            &who,
            tool,
            attenuo_core::Decision::Allow,
            crate::routes::REASON_ADMIN_ACTION,
            Vec::new(),
            json!({}),
            state.now(),
        )
        .unwrap();
        assert!(
            platform_records_of(&state, tool).iter().any(|r| r.id == id),
            "{tool}"
        );
        assert!(records_of(&default, tool).is_empty(), "{tool}");
        // The same tool sent to the default chain's handle: refused, nothing written.
        let refused = crate::routes::audit_admin(
            &state,
            &default,
            &who,
            tool,
            attenuo_core::Decision::Allow,
            crate::routes::REASON_ADMIN_ACTION,
            Vec::new(),
            json!({}),
            state.now(),
        )
        .unwrap_err();
        assert!(refused.status.is_server_error(), "{tool}: {refused:?}");
        assert!(records_of(&default, tool).is_empty(), "{tool}");
    }
    // The default tenant's own reloads: in its chain, not the platform's.
    operators_file(dir.path(), &fixture_operators());
    for (route, tool, ask) in [
        ("/admin/policies/reload", "admin.policies.reload", json!({})),
        (
            "/admin/agents/reload",
            "admin.agents.reload",
            json!({"allow_empty": true, "allow_mismatch": true}),
        ),
    ] {
        let (status, body) = post(&app, route, &token, ask).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(records_of(&default, tool).len(), 1, "{tool}");
        assert!(platform_records_of(&state, tool).is_empty(), "{tool}");
    }
}

/// A platform access to a tenant is written to the tenant's chain and to the platform chain,
/// never the default tenant's. Both records carry the `access` member: the tenant, the reason
/// and the end as text, and the ids of both records; the grant ends at that end. An access to
/// the default tenant is two records too, one in each chain. When the platform chain refuses
/// its record, the tenant's follow-up `deny` carries the member as well.
#[tokio::test]
async fn an_access_is_in_the_tenants_chain_and_the_platform_chain_only() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let beta = tenant(&state, "beta").await;
    let default = tenant(&state, "default").await;
    let tool = crate::tenancy::access::TOOL;
    let token = platform_op("admin");
    let (status, granted) = access(&app, "beta", &token).await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    let in_beta = records_of(&beta, tool);
    let in_platform = platform_records_of(&state, tool);
    assert_eq!((in_beta.len(), in_platform.len()), (1, 1));
    assert!(records_of(&default, tool).is_empty());
    assert_eq!(in_beta[0].id.to_string(), granted["audit_id"]);
    assert_eq!(in_platform[0].id.to_string(), granted["platform_audit_id"]);
    let until = time::OffsetDateTime::parse(
        granted["expires_at"].as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let member = attenuo_core::AccessInfo {
        tenant: "beta".into(),
        reason: "support case 12".into(),
        expires_at: until,
        tenant_record_id: in_beta[0].id,
        platform_record_id: in_platform[0].id,
    };
    assert_eq!(in_beta[0].access.as_ref(), Some(&member));
    assert_eq!(in_platform[0].access.as_ref(), Some(&member));
    // The grant never outlives the end its records name.
    let (status, me) = get(&app, "/admin/whoami", &token).await;
    assert_eq!(status, StatusCode::OK, "{me}");
    let held = me["roles"]["tenants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["tenant"] == "beta")
        .cloned()
        .unwrap_or_else(|| panic!("{me}"));
    assert_eq!(held["access_until"], granted["expires_at"], "{me}");

    // The default tenant: two records, one in each chain.
    let (status, body) = access(&app, "default", &legacy()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(body["audit_id"], body["platform_audit_id"]);
    let in_default = records_of(&default, tool);
    assert_eq!(in_default.len(), 1);
    assert_eq!(in_default[0].id.to_string(), body["audit_id"]);
    assert_eq!(
        in_default[0].access.as_ref().map(|a| a.tenant.as_str()),
        Some("default")
    );
    assert!(platform_records_of(&state, tool)
        .iter()
        .any(|r| r.id.to_string() == body["platform_audit_id"]));

    // The platform chain refuses the record: no grant, and the tenant's `deny` names the
    // access as its `allow` did.
    state
        .unscoped_audit()
        .with_connection(|c| {
            c.execute_batch(&format!(
                "CREATE TRIGGER refuse_access BEFORE INSERT ON tenant_audit \
                 WHEN NEW.tool = '{tool}' AND NEW.tenant = 'platform' \
                 BEGIN SELECT RAISE(ABORT, 'refused'); END;"
            ))
            .map_err(Into::into)
        })
        .unwrap();
    let alpha = tenant(&state, "alpha").await;
    let (status, body) = access(&app, "alpha", &token).await;
    assert_eq!(body["code"], "admin_action_not_audited", "{status} {body}");
    let in_alpha = records_of(&alpha, tool);
    assert_eq!(in_alpha.len(), 2, "{in_alpha:?}");
    assert_eq!(in_alpha[1].decision, attenuo_core::Decision::Deny);
    assert_eq!(in_alpha[1].access, in_alpha[0].access);
    assert!(in_alpha[1].access.is_some());
    let (status, _) = get(&app, "/t/alpha/admin/audit", &token).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// An access whose first record (the tenant chain's) fails with its outcome open, the record
/// in the chain after all: its follow-up `deny` goes to the tenant chain, so the chain does not
/// show an access that was never granted. A failure that wrote nothing (`SQLITE_BUSY`, the
/// transaction left open) gets none, and the platform chain gets nothing in either case.
#[tokio::test]
async fn an_access_whose_first_record_may_be_in_the_chain_is_denied_there() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let tool = crate::tenancy::access::TOOL;
    let token = platform_op("admin");
    let beta = tenant(&state, "beta").await;
    state
        .unscoped_audit()
        .fail_next_commit(attenuo_audit::CommitFault::ErrorAfterCommit, true);
    let (status, body) = access(&app, "beta", &token).await;
    assert_eq!(body["code"], "admin_action_not_audited", "{status} {body}");
    let in_beta = records_of(&beta, tool);
    let decisions: Vec<_> = in_beta.iter().map(|r| r.decision.clone()).collect();
    assert_eq!(
        decisions,
        [attenuo_core::Decision::Allow, attenuo_core::Decision::Deny],
        "{in_beta:?}"
    );
    assert_eq!(in_beta[1].access, in_beta[0].access);
    assert!(platform_records_of(&state, tool).is_empty());

    let alpha = tenant(&state, "alpha").await;
    state
        .unscoped_audit()
        .fail_next_commit(attenuo_audit::CommitFault::BusyLeftOpen, true);
    let (status, body) = access(&app, "alpha", &token).await;
    assert_eq!(body["code"], "admin_action_not_audited", "{status} {body}");
    assert!(records_of(&alpha, tool).is_empty());
    assert!(platform_records_of(&state, tool).is_empty());
}

/// An access whose platform record fails with its outcome open, the record in the platform
/// chain after all: both chains get their follow-up `deny`, so neither shows an access that
/// was never granted.
#[tokio::test]
async fn an_access_whose_platform_record_may_be_in_its_chain_is_denied_in_both() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let tool = crate::tenancy::access::TOOL;
    let token = platform_op("admin");
    let beta = tenant(&state, "beta").await;
    let armed = Arc::clone(&state);
    crate::tenancy::access::hooks::on_platform_append(&state, "beta", move || {
        armed
            .unscoped_audit()
            .fail_next_commit(attenuo_audit::CommitFault::ErrorAfterCommit, true);
    });
    let (status, body) = access(&app, "beta", &token).await;
    assert_eq!(body["code"], "admin_action_not_audited", "{status} {body}");
    let decisions = |records: Vec<attenuo_core::DecisionRecord>| -> Vec<attenuo_core::Decision> {
        records
            .into_iter()
            .filter(|r| r.access.as_ref().is_some_and(|a| a.tenant == "beta"))
            .map(|r| r.decision)
            .collect()
    };
    let both = [attenuo_core::Decision::Allow, attenuo_core::Decision::Deny];
    assert_eq!(decisions(records_of(&beta, tool)), both);
    assert_eq!(decisions(platform_records_of(&state, tool)), both);
}

/// `name` loses its keys on `state`, as a reload that finds a reason to hold it does.
fn hold(state: &AppState, name: &str) {
    let why = crate::tenancy::keys::KeyLoadError::Unjudged("held".into());
    crate::tenancy::hold_one(state, name, why);
}

/// How many records the chain of `t` has, and the decisions of its platform accesses.
fn accesses_in(t: &TenantState) -> (usize, Vec<attenuo_core::Decision>) {
    let all = t.stores.audit.range(1, 10_000).unwrap().len();
    let records = records_of(t, crate::tenancy::access::TOOL);
    (all, records.into_iter().map(|r| r.decision).collect())
}

/// The decisions of the platform chain's records of an access.
fn accesses_in_platform(state: &AppState) -> Vec<attenuo_core::Decision> {
    let records = platform_records_of(state, crate::tenancy::access::TOOL);
    records.into_iter().map(|r| r.decision).collect()
}

/// A tenant that is held after a platform access checked it and before the access's first
/// record: the access is answered as for a tenant that is not served, and neither chain has a
/// record of it.
#[tokio::test]
async fn an_access_to_a_tenant_held_before_its_first_record_writes_nothing() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let beta = tenant(&state, "beta").await;
    let before = accesses_in(&beta);
    let s = Arc::clone(&state);
    crate::tenancy::access::hooks::on_tenant_append(&state, "beta", move || hold(&s, "beta"));
    let (status, body) = access(&app, "beta", &platform_op("admin")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "tenant_unknown", "{body}");
    assert_eq!(accesses_in(&beta), before);
    assert!(accesses_in_platform(&state).is_empty());
    assert!(state.admin_access.is_empty());
}

/// A tenant that is held after both records of a platform access, before its grant: nothing is
/// granted, the follow-up `deny` is in the platform chain, and the tenant's chain has no record
/// after the hold.
#[tokio::test]
async fn an_access_to_a_tenant_held_before_its_grant_is_denied_in_the_platform_chain_only() {
    use attenuo_core::Decision::{Allow, Deny};
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let beta = tenant(&state, "beta").await;
    let (before, _) = accesses_in(&beta);
    let s = Arc::clone(&state);
    let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| hold(&s, name));
    *state.tenancy().unwrap().before_access_grant.lock().unwrap() = Some(hook);
    let (status, body) = access(&app, "beta", &platform_op("admin")).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "tenant_unknown", "{body}");
    assert_eq!(accesses_in(&beta), (before + 1, vec![Allow]));
    assert_eq!(accesses_in_platform(&state), [Allow, Deny]);
    assert!(state.admin_access.is_empty());
}

/// The same when the tenant is held before the platform chain's append and that append fails
/// with its outcome open: the tenant's chain has no record after the hold.
#[tokio::test]
async fn an_access_whose_platform_record_fails_after_a_hold_adds_nothing_to_the_tenants_chain() {
    use attenuo_core::Decision::{Allow, Deny};
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let beta = tenant(&state, "beta").await;
    let (before, _) = accesses_in(&beta);
    let s = Arc::clone(&state);
    crate::tenancy::access::hooks::on_platform_append(&state, "beta", move || {
        hold(&s, "beta");
        s.unscoped_audit()
            .fail_next_commit(attenuo_audit::CommitFault::ErrorAfterCommit, true);
    });
    let (status, body) = access(&app, "beta", &platform_op("admin")).await;
    assert_eq!(body["code"], "admin_action_not_audited", "{status} {body}");
    assert_eq!(accesses_in(&beta), (before + 1, vec![Allow]));
    assert_eq!(accesses_in_platform(&state), [Allow, Deny]);
    assert!(state.admin_access.is_empty());
}

/// A tenant that is held right after its chain failed the first record of a platform access
/// with its outcome open: the tenant's chain may hold the record and takes no more, so the
/// follow-up `deny` is in the platform chain, with the same `access` member. A first record
/// that surely was not written leaves nothing in either.
#[tokio::test]
async fn an_access_whose_first_record_may_be_in_a_chain_held_since_is_denied_in_the_platform_chain()
{
    use attenuo_core::Decision::{Allow, Deny};
    for fault in [
        attenuo_audit::CommitFault::ErrorAfterCommit,
        attenuo_audit::CommitFault::BusyLeftOpen,
    ] {
        let written = fault == attenuo_audit::CommitFault::ErrorAfterCommit;
        let f = Fixture::new();
        let (app, state) = enabled_server(&f, &f.config, None);
        let beta = tenant(&state, "beta").await;
        let (before, _) = accesses_in(&beta);
        let s = Arc::clone(&state);
        crate::tenancy::access::hooks::on_tenant_append_failed(&state, "beta", move || {
            hold(&s, "beta");
        });
        state.unscoped_audit().fail_next_commit(fault, true);
        let (status, body) = access(&app, "beta", &platform_op("admin")).await;
        assert_eq!(body["code"], "admin_action_not_audited", "{status} {body}");
        assert!(state.admin_access.is_empty());
        if !written {
            assert_eq!(accesses_in(&beta), (before, vec![]));
            assert!(accesses_in_platform(&state).is_empty());
            continue;
        }
        assert_eq!(accesses_in(&beta), (before + 1, vec![Allow]));
        assert_eq!(accesses_in_platform(&state), [Deny]);
        let tool = crate::tenancy::access::TOOL;
        let (allow, deny) = (records_of(&beta, tool), platform_records_of(&state, tool));
        assert!(allow[0].access.is_some());
        assert_eq!(deny[0].access, allow[0].access);
    }
}

/// When the tenant's chain does not take the follow-up `deny` of an access either, the platform
/// chain gets it: for a first record that may be in the tenant's chain, and for one that is
/// there when the platform's own surely was not written and the tenant was held meanwhile.
#[tokio::test]
async fn a_deny_the_tenants_chain_does_not_take_goes_in_the_platform_chain() {
    use attenuo_audit::CommitFault::{BusyLeftOpen, ErrorAfterCommit};
    use attenuo_core::Decision::{Allow, Deny};
    // Two commits in a row fail: the first record's, with its outcome open, and the `deny`'s.
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let beta = tenant(&state, "beta").await;
    let (before, _) = accesses_in(&beta);
    let s = Arc::clone(&state);
    crate::tenancy::access::hooks::on_tenant_append_failed(&state, "beta", move || {
        s.unscoped_audit().fail_next_commit(BusyLeftOpen, true);
    });
    state
        .unscoped_audit()
        .fail_next_commit(ErrorAfterCommit, true);
    let (status, body) = access(&app, "beta", &platform_op("admin")).await;
    assert_eq!(body["code"], "admin_action_not_audited", "{status} {body}");
    assert_eq!(accesses_in(&beta), (before + 1, vec![Allow]));
    assert_eq!(accesses_in_platform(&state), [Deny]);
    assert!(state.admin_access.is_empty());

    // The tenant is held after its record, and the platform's own is surely not written.
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let beta = tenant(&state, "beta").await;
    let (before, _) = accesses_in(&beta);
    let s = Arc::clone(&state);
    crate::tenancy::access::hooks::on_platform_append(&state, "beta", move || {
        hold(&s, "beta");
        s.unscoped_audit().fail_next_commit(BusyLeftOpen, true);
    });
    let (status, body) = access(&app, "beta", &platform_op("admin")).await;
    assert_eq!(body["code"], "admin_action_not_audited", "{status} {body}");
    assert_eq!(accesses_in(&beta), (before + 1, vec![Allow]));
    assert_eq!(accesses_in_platform(&state), [Deny]);
    let tool = crate::tenancy::access::TOOL;
    let (allow, deny) = (records_of(&beta, tool), platform_records_of(&state, tool));
    assert!(allow[0].access.is_some());
    assert_eq!(deny[0].access, allow[0].access);
    assert!(state.admin_access.is_empty());
}

/// Make `state`'s store refuse every `deny` of a platform access, in the chains `which` (a
/// condition on the new row) names.
fn refuse_denies(state: &AppState, which: &str) {
    let tool = crate::tenancy::access::TOOL;
    let sql = format!(
        "CREATE TRIGGER refuse_deny BEFORE INSERT ON tenant_audit \
         WHEN NEW.tool = '{tool}' AND NEW.decision = 'deny' AND {which} \
         BEGIN SELECT RAISE(ABORT, 'refused'); END;"
    );
    state
        .unscoped_audit()
        .with_connection(|c| c.execute_batch(&sql).map_err(Into::into))
        .unwrap();
}

/// Send the log of the thread that calls it to `logged` from now on: the appends of an access
/// run on a thread of the blocking pool.
fn log_this_thread(logged: &super::routes::routes_tests::proxy_tests::Logged) {
    thread_local! {
        static LOG: std::cell::RefCell<Option<tracing::subscriber::DefaultGuard>> =
            const { std::cell::RefCell::new(None) };
    }
    let guard = tracing::subscriber::set_default(logged.subscriber());
    LOG.with(|l| *l.borrow_mut() = Some(guard));
}

/// The lines of a platform access's own log with `level`.
fn access_lines(
    logged: &super::routes::routes_tests::proxy_tests::Logged,
    level: &str,
) -> Vec<String> {
    logged.lines(&format!("{level} attenuo_server::tenancy::access:"))
}

/// What the error says that a chain with a record of an access not granted took no `deny`.
const OWED: &str = "did not take the deny that says so";

/// What the error says that no chain took a `deny`.
const NEITHER: &str = "neither the tenant's chain nor the platform's took the deny";

/// An access whose two records were written and whose grant was refused, on a store that takes
/// no `deny` in the platform chain: the tenant's chain has its own, and one error names the
/// platform chain and its record, which shows an access that was not granted.
#[tokio::test]
async fn a_chain_that_does_not_take_the_deny_it_is_owed_is_an_error_in_the_log() {
    use attenuo_core::Decision::{Allow, Deny};
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let platform = attenuo_core::TenantId::platform();
    refuse_denies(&state, &format!("NEW.tenant = '{platform}'"));
    let beta = tenant(&state, "beta").await;
    let (before, _) = accesses_in(&beta);
    state
        .tenancy()
        .unwrap()
        .fail_access_grant
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let logged = super::routes::routes_tests::proxy_tests::Logged::default();
    let lines = logged.clone();
    crate::tenancy::access::hooks::on_platform_append(&state, "beta", move || {
        log_this_thread(&logged);
    });
    let (status, body) = access(&app, "beta", &platform_op("admin")).await;
    assert_eq!(body["code"], "not_leader", "{status} {body}");
    assert_eq!(accesses_in(&beta), (before + 2, vec![Allow, Deny]));
    assert_eq!(accesses_in_platform(&state), [Allow]);
    let record = platform_records_of(&state, crate::tenancy::access::TOOL)[0].id;
    let errors = access_lines(&lines, "ERROR");
    assert_eq!(errors.len(), 1, "{errors:?}");
    for part in [
        OWED,
        "tenant=beta",
        &format!("chain={platform}"),
        &format!("record={record}"),
    ] {
        assert!(errors[0].contains(part), "{part}: {errors:?}");
    }
    assert!(state.admin_access.is_empty());
}

/// A `deny` that is written with its header only, since the keys of its chain are out, names
/// neither the action nor the record it follows. So it does not tell that the access was not
/// granted: the platform's chain is tried as well, and when that one's says nothing either, the
/// error in the server's log names the access.
#[tokio::test]
async fn a_follow_up_with_its_header_only_does_not_tell_of_an_access() {
    follow_ups_without_keys(true).await;
}

/// With the platform's keys back for its `deny`, that one tells it.
#[tokio::test]
async fn a_whole_follow_up_in_the_platform_chain_tells_of_an_access() {
    follow_ups_without_keys(false).await;
}

/// An access to `beta` whose record the platform's chain takes none of for want of a key, and
/// whose tenant has no key either for the `deny` it is owed. The platform's key is out for its
/// own `deny` as well when `platform_too`.
async fn follow_ups_without_keys(platform_too: bool) {
    use attenuo_audit::record_seal::{testing, ChainKeyRecords};
    use attenuo_core::TenantId;
    let f = Fixture::new();
    let seen = std::rc::Rc::new(std::cell::RefCell::new(std::sync::Weak::new()));
    let of = seen.clone();
    crate::state::AUDIT_FOR_TESTS.set(Some(Box::new(move |audit| {
        *of.borrow_mut() = Arc::downgrade(audit);
    })));
    let (app, state) = enabled_server(&f, &f.config, None);
    let audit: Arc<attenuo_audit::SqliteAudit> = seen.borrow().upgrade().unwrap();
    let path = audit
        .with_connection(|c| {
            c.execute(
                "UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'",
                [],
            )?;
            Ok(c.path().unwrap_or_default().to_owned())
        })
        .unwrap();
    attenuo_audit::read_as_sealed_build_for_tests(&path);
    let (platform, beta_id) = (TenantId::platform(), "beta".parse::<TenantId>().unwrap());
    let log: Arc<dyn ChainKeyRecords> = audit.clone();
    let sealing = testing::TestRecordSealing::new(
        &[platform.clone(), beta_id.clone()],
        &attenuo_audit::SqliteLeaseStore::open(&path).unwrap(),
        Arc::downgrade(&log),
    );
    audit.set_record_sealing(sealing.clone()).unwrap();
    let sealers = [&platform, &beta_id].map(|t| sealing.sealer(t).clone());

    let beta = tenant(&state, "beta").await;
    let logged = super::routes::routes_tests::proxy_tests::Logged::default();
    let lines = logged.clone();
    crate::tenancy::access::hooks::on_platform_append(&state, "beta", move || {
        log_this_thread(&logged);
        let [of_platform, of_beta] = &sealers;
        of_beta.go_down(Some(attenuo_audit::SealingFault::Unavailable));
        match platform_too {
            true => of_platform.go_down(Some(attenuo_audit::SealingFault::Unavailable)),
            // The access's own record only: the platform's `deny` is a whole one.
            false => of_platform.fail_prepare(testing::unavailable()),
        }
    });
    let (status, body) = access(&app, "beta", &platform_op("admin")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(state.admin_access.is_empty());
    let last = |audit: &dyn attenuo_audit::AuditLog| {
        let all = audit.range(1, 10_000).unwrap();
        all.last().expect("an entry").is_header_only()
    };
    assert!(last(&*beta.stores.audit));
    let of_platform = state.stores_of(platform).audit;
    assert_eq!(last(&*of_platform), platform_too);
    let errors = access_lines(&lines, "ERROR");
    let neither = errors.iter().filter(|l| l.contains(NEITHER)).count();
    assert_eq!(neither, usize::from(platform_too), "{errors:?}");
    assert!(errors
        .iter()
        .any(|l| l.contains(OWED) && l.contains("chain=beta")));
}

/// When neither chain takes the `deny` of an access that was not granted, one error in the
/// server's log names the access. The tenant's chain, which may hold the first record, has an
/// error of its own; the platform's, which surely holds none, a warning.
#[tokio::test]
async fn an_access_no_chain_says_was_not_granted_is_one_error_in_the_log() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let tool = crate::tenancy::access::TOOL;
    refuse_denies(&state, "TRUE");
    let audit = state.unscoped_audit();
    let beta = tenant(&state, "beta").await;
    let logged = super::routes::routes_tests::proxy_tests::Logged::default();
    let lines = logged.clone();
    crate::tenancy::access::hooks::on_tenant_append_failed(&state, "beta", move || {
        log_this_thread(&logged);
    });
    audit.fail_next_commit(attenuo_audit::CommitFault::ErrorAfterCommit, true);
    let (status, body) = access(&app, "beta", &platform_op("admin")).await;
    assert_eq!(body["code"], "admin_action_not_audited", "{status} {body}");
    assert!(accesses_in_platform(&state).is_empty());
    let allowed = records_of(&beta, tool);
    assert_eq!(allowed.len(), 1);
    // The request's own refusal is logged beside it, by the routes.
    let errors = access_lines(&lines, "ERROR");
    let (record, access) = (allowed[0].id, allowed[0].access.as_ref().unwrap());
    let [owed, neither] = errors.as_slice() else {
        panic!("{errors:?}")
    };
    for part in [OWED, "chain=beta", &format!("record={record}")] {
        assert!(owed.contains(part), "{part}: {owed}");
    }
    for part in [
        NEITHER,
        "tenant=beta",
        &format!("tenant_record={record}"),
        &format!("platform_record={}", access.platform_record_id),
    ] {
        assert!(neither.contains(part), "{part}: {neither}");
    }
    let warnings = access_lines(&lines, "WARN");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].contains(&format!("chain={}", attenuo_core::TenantId::platform())),
        "{warnings:?}"
    );
    assert!(state.admin_access.is_empty());
}

/// The default tenant's keys reload refuses a key of the platform chain (D2 of the tenancy
/// design): the default tenant never signs with the platform's key. The refusal is the
/// default tenant's record.
#[tokio::test]
async fn the_default_keys_reload_refuses_the_platform_chains_key() {
    let f = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let platform_key = f
        .config
        .tenancy
        .as_ref()
        .unwrap()
        .keys_directory
        .clone()
        .unwrap()
        .join("platform/signing.pem");
    let path = platform_config_file(dir.path(), &platform_key, "");
    let (app, state) = enabled_server(&f, &f.config, Some(&path));
    assert!(platform_key.exists());
    let default = tenant(&state, "default").await;
    let before = default.keys().issuer.key_id();
    let flags =
        json!({"allow_mismatch": true, "allow_drop_current": true, "allow_drop_audit_key": true});
    let (status, body) = post(&app, "/admin/keys/reload", &legacy(), flags.clone()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "tenant_key_shared", "{body}");
    assert_eq!(
        tenant(&state, "default").await.keys().issuer.key_id(),
        before
    );
    let refused = records_of(&default, "admin.keys.reload");
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].decision, attenuo_core::Decision::Deny);
    assert!(platform_records_of(&state, "admin.keys.reload").is_empty());
    // Nor in the list for the audit log only, and a tenant's key no more than the platform's.
    let own = dir.path().join("own.pem");
    let (pem, kid) = new_key_pem(&f.config);
    std::fs::write(&own, pem).unwrap();
    let alphas = platform_key.with_file_name("../alpha/signing.pem");
    for theirs in [&platform_key, &alphas] {
        platform_config_file(dir.path(), &own, "");
        let text = std::fs::read_to_string(&path).unwrap();
        let list = format!("[issuer]\nprevious_audit_key_paths = [{theirs:?}]\n");
        std::fs::write(&path, text.replacen("[issuer]\n", &list, 1)).unwrap();
        let (status, body) = post(&app, "/admin/keys/reload", &legacy(), flags.clone()).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["code"], "tenant_key_shared", "{body}");
    }
    // A key of its own goes in, with its record in the default chain.
    platform_config_file(dir.path(), &own, "");
    let (status, body) = post(&app, "/admin/keys/reload", &legacy(), flags).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(tenant(&state, "default").await.keys().issuer.key_id(), kid);
    assert_eq!(records_of(&default, "admin.keys.reload").len(), 4);
}

/// D4 of the tenancy design: the drop flags of the default tenant's keys reload follow the
/// caller. The default tenant's own operator (`tenant = "default"`) gets a tenant's rule: a
/// reload sent with a drop flag is applied only with its record. A platform caller
/// (`[admin] token`) keeps the break-glass rule: the reload stands without its record.
#[tokio::test]
async fn a_default_tenant_drop_flag_needs_its_record_but_the_platforms_does_not() {
    let f = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("issuer.pem");
    let (pem, first) = new_key_pem(&f.config);
    std::fs::write(&key, pem).unwrap();
    let home = secret("home");
    let path = platform_config_file(
        dir.path(),
        &key,
        &format!(
            "[[admin.operators]]\nname = \"home\"\ntoken_sha256 = \"{}\"\nrole = \"admin\"\n\
             tenant = \"default\"\n[audit]\nsqlite_path = {:?}\n",
            sha256_hex(&home),
            dir.path().join("audit.db").display().to_string()
        ),
    );
    let mut config = Config::load(&path).unwrap();
    config.tenancy = f.config.tenancy.clone();
    let mut state = AppState::from_config_with_tenancy_for_tests(&config).unwrap();
    state.config_path = Some(path.clone());
    let state = Arc::new(state);
    let app = f.router(&state);
    let key_id = || state.tenants().default_tenant().keys().issuer.key_id();
    assert_eq!(key_id(), first);
    state
        .unscoped_audit()
        .with_connection(|c| {
            c.execute_batch(
                "CREATE TRIGGER refuse_keys BEFORE INSERT ON audit \
                 WHEN NEW.tool = 'admin.keys.reload' BEGIN SELECT RAISE(ABORT, 'refused'); END;",
            )
            .map_err(Into::into)
        })
        .unwrap();
    let (pem, next) = new_key_pem(&f.config);
    std::fs::write(&key, pem).unwrap();
    let flags = json!({"allow_drop_current": true, "allow_drop_audit_key": true});
    // The default tenant's operator: not applied without its record.
    let (status, body) = post(&app, "/admin/keys/reload", &home, flags.clone()).await;
    assert_eq!(body["code"], "admin_action_not_audited", "{status} {body}");
    assert_eq!(key_id(), first);
    // `[admin] token`, a platform caller: applied though its record fails.
    let (status, body) = post(&app, "/admin/keys/reload", &legacy(), flags).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(key_id(), next);
}

/// The guard of the change units (a takeover's promotion, a leader's reload): a platform tool
/// bound for any chain but the platform's is refused on an enabled store; another tool, or the
/// platform chain, passes.
#[tokio::test]
async fn a_change_unit_of_a_platform_tool_in_another_chain_is_refused() {
    let f = Fixture::new();
    let (_app, state) = enabled_server(&f, &f.config, None);
    let platform = attenuo_core::TenantId::platform();
    let beta = attenuo_core::TenantId::parse("beta").unwrap();
    let unit = |chain: Option<&attenuo_core::TenantId>, tool: &str| {
        crate::routes::refuse_platform_tool_in_unit(&state, chain, tool).is_ok()
    };
    for tool in ["admin.tenants.reload", attenuo_audit::PROMOTE_TOOL] {
        assert!(!unit(None, tool), "{tool} in the default chain");
        assert!(!unit(Some(&beta), tool), "{tool} in a tenant's chain");
        assert!(unit(Some(&platform), tool), "{tool} in the platform chain");
    }
    assert!(unit(None, "admin.keys.reload"));
}

/// The platform chain's handle is named in one choice point (`crate::routes::platform_audit`,
/// through `AppState::platform_record_chain`), by the promotion, and by the platform chain's
/// own platform routes (in `routes/platform_chain.rs`; its keys reload asks there whether
/// this node holds the chain): no other module of the server reaches it.
#[test]
fn only_the_choice_point_names_the_platform_chains_handle() {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&src, &mut files);
    let mut naming: Vec<String> = files
        .iter()
        .filter(|p| !p.to_string_lossy().ends_with("_tests.rs"))
        .filter(|p| {
            std::fs::read_to_string(p)
                .unwrap()
                .contains(".platform_records()")
        })
        .map(|p| p.strip_prefix(&src).unwrap().to_string_lossy().into_owned())
        .collect();
    naming.sort();
    assert_eq!(
        naming,
        ["cluster_status.rs", "routes/platform_chain.rs", "state.rs",]
    );
    let choosing: Vec<String> = files
        .iter()
        .filter(|p| !p.to_string_lossy().ends_with("_tests.rs"))
        .filter(|p| {
            std::fs::read_to_string(p)
                .unwrap()
                .contains(".platform_record_chain()")
        })
        .map(|p| p.strip_prefix(&src).unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(choosing, ["routes/mod.rs"]);
    // The handle built by hand: a scoped handle or the stores of the platform's id, however
    // the call is laid out.
    let by_hand: Vec<String> = files
        .iter()
        .filter(|p| !p.to_string_lossy().ends_with("_tests.rs"))
        .filter(|p| {
            let text: String = std::fs::read_to_string(p)
                .unwrap()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            ["TenantScoped::new(", "stores_of("].iter().any(|call| {
                ["TenantId::platform()", "attenuo_core::TenantId::platform()"]
                    .iter()
                    .any(|id| text.contains(&format!("{call}{id}")))
            })
        })
        .map(|p| p.strip_prefix(&src).unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(by_hand, ["state.rs"]);
}

/// Only the takeover attempt whose records are held gets the platform chain's handle on a
/// pending store, and a record is given back to be written in a takeover's scope only to the
/// attempt that runs now: a step of an attempt that ended (cut off at its time limit, still on
/// the blocking pool) gets neither, whether a newer attempt holds or no attempt does.
#[tokio::test]
async fn a_step_of_an_ended_takeover_attempt_gets_no_handle_and_writes_nothing() {
    use crate::cluster::Scope;
    let f = Fixture::new();
    let (_app, state) = enabled_server(&f, &f.config, None);
    state.platform_chain().unmark_for_tests();
    assert!(state.platform_records().is_none());
    let (term, epoch) = (state.leadership.state().term, 1);
    let in_attempt = |attempt: u64| {
        Some(Scope::Takeover {
            term,
            epoch,
            attempt,
        })
    };
    let record = || {
        crate::routes::admin_record(
            &crate::operators::AdminIdentity::legacy(),
            "admin.operators.reload",
            attenuo_core::Decision::Allow,
            crate::routes::REASON_ADMIN_ACTION,
            Vec::new(),
            json!({}),
            state.now(),
        )
    };
    let hold = |attempt: u64| {
        Scope::run(in_attempt(attempt), || {
            crate::cluster_status::hold(
                &state,
                record(),
                crate::cluster_status::Held::Strict {
                    arguments: json!({}),
                },
            )
            .is_some()
        })
    };
    let handle = |attempt: u64| {
        Scope::run(in_attempt(attempt), || {
            state.platform_record_chain().is_some()
        })
    };
    // Attempt 2 runs and holds its records.
    state
        .leadership
        .set_taking_over_for_tests(Some((term, epoch, 2)));
    *state.leadership.held_records.lock().unwrap() = Some((2, Vec::new()));
    assert!(handle(2), "the attempt that holds");
    assert!(!handle(1), "an ended attempt while another holds");
    assert!(!hold(1));
    assert!(!hold(2), "held, not given back");
    assert_eq!(
        state
            .leadership
            .held_records
            .lock()
            .unwrap()
            .as_ref()
            .map(|(_, l)| l.len()),
        Some(1),
        "only the holding attempt's record is kept"
    );
    // Attempt 2 handed its records over (its promotion): its own record is written, one of
    // attempt 1 is not, and neither gets the platform chain's handle any more.
    *state.leadership.held_records.lock().unwrap() = None;
    assert!(
        hold(2),
        "the running attempt writes its promotion's records"
    );
    assert!(!hold(1), "an ended attempt's step after the handover");
    assert!(!handle(1));
    assert!(!handle(2));
    // No attempt runs: nothing of any attempt is written.
    state.leadership.set_taking_over_for_tests(None);
    assert!(!hold(2));
    assert!(!hold(1));
    // Outside a takeover the record is written as always.
    assert!(crate::cluster_status::hold(
        &state,
        record(),
        crate::cluster_status::Held::Strict {
            arguments: json!({}),
        },
    )
    .is_some());
}

/// A node that runs the store's tenancy rules writes no platform record before its platform
/// chain is ready (a pending store, before the step that finishes it): the record is refused
/// and the default chain gets nothing, nor does an access grant anything.
#[tokio::test]
async fn a_pending_platform_record_is_refused_not_written_to_the_default_chain() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let default = tenant(&state, "default").await;
    state.platform_chain().unmark_for_tests();
    assert!(state.platform_records().is_none());
    let tool = "admin.tenants.reload";
    let refused = crate::routes::audit_platform(
        &state,
        &crate::operators::AdminIdentity::legacy(),
        tool,
        attenuo_core::Decision::Allow,
        crate::routes::REASON_ADMIN_ACTION,
        Vec::new(),
        json!({}),
        state.now(),
    )
    .unwrap_err();
    assert!(refused.status.is_server_error(), "{refused:?}");
    let (status, body) = post(&app, "/admin/tenants/reload", &legacy(), json!({})).await;
    assert!(status.is_server_error(), "{status} {body}");
    assert!(records_of(&default, tool).is_empty());
    assert!(platform_records_of(&state, tool).is_empty());
    let (status, body) = access(&app, "beta", &platform_op("admin")).await;
    assert!(status.is_server_error(), "{status} {body}");
    let (status, _) = get(&app, "/t/beta/admin/audit", &platform_op("admin")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(records_of(&default, crate::tenancy::access::TOOL).is_empty());
    // A writer that names the default tenant's handle for a platform record is refused in the
    // pending window too: the record would land in the default chain.
    let refused = crate::routes::audit_admin(
        &state,
        &default,
        &crate::operators::AdminIdentity::legacy(),
        tool,
        attenuo_core::Decision::Allow,
        crate::routes::REASON_ADMIN_ACTION,
        Vec::new(),
        json!({}),
        state.now(),
    )
    .unwrap_err();
    assert!(refused.status.is_server_error(), "{refused:?}");
    assert!(records_of(&default, tool).is_empty());
}

/// The guard of a taken action's append (`crate::routes::append_taken`): a platform record
/// sent through the default tenant's handle on an enabled store is not written there; the
/// action is counted as unaudited.
#[tokio::test]
async fn a_taken_platform_record_through_a_tenants_handle_is_not_written() {
    let f = Fixture::new();
    let (_app, state) = enabled_server(&f, &f.config, None);
    let default = tenant(&state, "default").await;
    let tool = "admin.tenants.reload";
    let written = crate::routes::audit_taken_action(
        &state,
        &default.stores.audit,
        &crate::operators::AdminIdentity::legacy(),
        tool,
        crate::routes::REASON_ADMIN_ACTION,
        Vec::new(),
        json!({}),
        state.now(),
        crate::routes::Slack::No,
    );
    assert_eq!(written, None);
    assert!(records_of(&default, tool).is_empty());
    assert!(platform_records_of(&state, tool).is_empty());
}

// ----- The platform chain's routes (step 13b-4 of the tenancy design, section 3.8) -----

/// Every platform chain route with its method, the paths' own parameters filled in.
fn platform_chain_routes(record_id: &str) -> Vec<(&'static str, String)> {
    vec![
        ("GET", "/admin/platform/audit".to_owned()),
        ("GET", "/admin/platform/audit/verify".to_owned()),
        ("GET", "/admin/platform/audit/entries/1".to_owned()),
        ("GET", format!("/admin/platform/audit/records/{record_id}")),
        ("GET", "/admin/platform/audit/checkpoints".to_owned()),
        ("GET", "/admin/platform/audit/checkpoint".to_owned()),
        ("GET", "/admin/platform/audit/export".to_owned()),
        ("GET", "/admin/platform/audit/keys".to_owned()),
        ("POST", "/admin/platform/keys/reload".to_owned()),
    ]
}

/// The body of `GET path` as text, with its status.
async fn get_text(app: &axum::Router, path: &str, token: &str) -> (StatusCode, String) {
    let req = Request::builder()
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 24)
        .await
        .unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

/// The platform chain's export, read with `token`, verified offline against the JWK Set of
/// `GET /admin/platform/audit/keys`, as the platform chain: what `attenuo audit verify
/// --platform` does. The parsed export and the report.
async fn platform_export(
    app: &axum::Router,
    token: &str,
) -> (attenuo_audit::Export, attenuo_audit::ExportReport) {
    let (status, jwks) = get(app, "/admin/platform/audit/keys", token).await;
    assert_eq!(status, StatusCode::OK, "{jwks}");
    let keys = attenuo_audit::CheckpointKeys::from_jwks(&jwks).unwrap();
    let (status, text) = get_text(app, "/admin/platform/audit/export", token).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let export = attenuo_audit::parse_export(&text).unwrap();
    let chain =
        attenuo_audit::chain_of_export(&export, Some(&attenuo_core::TenantId::platform())).unwrap();
    let report = attenuo_audit::verify_export_in(
        &chain,
        &export,
        &keys,
        attenuo_audit::VerifyOptions::default(),
    )
    .unwrap();
    (export, report)
}

/// A platform viewer reads the platform chain: its records (the first names the platform
/// key), its verify, its checkpoints, a signed checkpoint, and an export in format v3 whose
/// header names the platform chain and which verifies offline under the JWK Set the server
/// gives, as the platform chain only. The default tenant's reads show none of its records.
#[tokio::test]
async fn a_platform_viewer_reads_the_platform_chain() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let token = platform_op("viewer");
    let (status, body) = get(&app, "/admin/platform/audit", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let entries = body["entries"].as_array().unwrap();
    assert!(!entries.is_empty(), "{body}");
    let first_id = entries[0]["record"]["id"].as_str().unwrap().to_owned();
    let platform_kid = state
        .unscoped_audit()
        .chain_signer_kid(&attenuo_core::TenantId::platform())
        .unwrap();
    let (status, body) = get(&app, "/admin/platform/audit/entries/1", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["entry"]["record"]["id"], first_id.as_str(), "{body}");
    assert_eq!(body["lease_states"], json!([]), "{body}");
    let (status, body) = get(
        &app,
        &format!("/admin/platform/audit/records/{first_id}"),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The default tenant's chain does not hold it.
    let (status, body) = get(&app, &format!("/admin/audit/records/{first_id}"), &legacy()).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, body) = get(&app, "/admin/platform/audit/checkpoint", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["kid"], platform_kid.as_str(), "{body}");
    let (status, body) = get(&app, "/admin/platform/audit/checkpoints", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["checkpoints"].as_array().unwrap().len(), 1, "{body}");
    let (status, body) = get(&app, "/admin/platform/audit/verify", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true, "{body}");
    let (status, jwks) = get(&app, "/admin/platform/audit/keys", &token).await;
    assert_eq!(status, StatusCode::OK, "{jwks}");
    assert_eq!(jwks["keys"][0]["kid"], platform_kid.as_str(), "{jwks}");
    let (export, report) = platform_export(&app, &token).await;
    let header = export.header.as_ref().unwrap();
    assert_eq!(header.format, attenuo_audit::EXPORT_FORMAT_V3);
    let named = header.chain.as_ref().unwrap();
    assert_eq!(named.tenant, "platform");
    assert!(report.report.ok, "{report:?}");
    assert!(!report.truncated, "{report:?}");
    // Read as the default chain, or as a tenant's, the same export is refused.
    let jwks_keys = attenuo_audit::CheckpointKeys::from_jwks(&jwks).unwrap();
    assert!(attenuo_audit::verify_export(&export, &jwks_keys).is_err());
    let alpha = attenuo_core::TenantId::parse("alpha").unwrap();
    assert!(attenuo_audit::chain_of_export(&export, Some(&alpha)).is_err());
    assert!(attenuo_audit::chain_of_export(&export, None).is_err());
}

/// The platform chain's routes are platform routes, answered as the other platform routes
/// are: a tenant's operator of any role is not tried there, so its token is an unknown
/// credential (`401 invalid_token`); the default tenant's own operator gets the unknown
/// tenant's answer (`404 tenant_unknown`). Nothing is read or changed, and under a tenant's
/// prefix the routes do not exist.
#[tokio::test]
async fn a_tenants_operator_gets_the_unknown_answer_on_every_platform_route() {
    let f = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let home = secret("home");
    let key = dir.path().join("issuer.pem");
    let (pem, _) = new_key_pem(&f.config);
    std::fs::write(&key, pem).unwrap();
    let path = platform_config_file(
        dir.path(),
        &key,
        &format!(
            "[[admin.operators]]\nname = \"home\"\ntoken_sha256 = \"{}\"\nrole = \"admin\"\n\
             tenant = \"default\"\n",
            sha256_hex(&home)
        ),
    );
    let mut config = Config::load(&path).unwrap();
    config.tenancy = f.config.tenancy.clone();
    let (app, state) = enabled_server(&f, &config, Some(&path));
    tenant(&state, "alpha").await;
    let platform = attenuo_core::TenantId::platform();
    let head = || state.stores_of(platform.clone()).audit.head().unwrap();
    let before = head();
    let checkpoints = || {
        state
            .stores_of(attenuo_core::TenantId::platform())
            .audit
            .checkpoints_before(u64::MAX, 100)
            .unwrap()
            .len()
    };
    let checkpoints_before = checkpoints();
    let (_, unknown) = get(&app, "/t/nobody/admin/whoami", &home).await;
    assert_eq!(unknown["code"], "tenant_unknown", "{unknown}");
    let mut tokens: Vec<(String, StatusCode, &str)> = ROLES
        .iter()
        .map(|r| {
            (
                tenant_op("alpha", r),
                StatusCode::UNAUTHORIZED,
                "invalid_token",
            )
        })
        .collect();
    tokens.push((home, StatusCode::NOT_FOUND, "tenant_unknown"));
    for (token, refused, code) in &tokens {
        for (method, route) in platform_chain_routes(&uuid::Uuid::new_v4().to_string()) {
            let (status, body) = send(&app, method, &route, Some(token), Some(json!({}))).await;
            assert_eq!(status, *refused, "{method} {route}: {body}");
            assert_eq!(body["code"], *code, "{method} {route}: {body}");
            if *refused == StatusCode::NOT_FOUND {
                assert_eq!(body, unknown, "{method} {route}");
            }
            // Not a tenant route either.
            let prefixed = format!("/t/alpha{route}");
            let (status, body) = send(&app, method, &prefixed, Some(token), None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {prefixed}: {body}");
        }
    }
    // A refused request signs no checkpoint and writes no record.
    assert_eq!(head(), before);
    assert_eq!(checkpoints(), checkpoints_before);
}

/// The roles: a platform viewer reads the platform chain but is refused its keys reload
/// (`403 admin_role_insufficient`), which changes nothing; the platform admin and
/// `[admin] token` reach both.
#[tokio::test]
async fn a_platform_viewer_cannot_reload_the_platform_key() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let platform = attenuo_core::TenantId::platform();
    let kid = || state.unscoped_audit().chain_signer_kid(&platform);
    let before = kid();
    let (status, body) = post(
        &app,
        "/admin/platform/keys/reload",
        &platform_op("viewer"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], "admin_role_insufficient", "{body}");
    assert!(platform_records_of(&state, crate::tenancy::platform_keys::TOOL).is_empty());
    for token in [platform_op("admin"), legacy()] {
        let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["changed"], false, "{body}");
        let (status, body) = get(&app, "/admin/platform/audit/keys", &token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    assert_eq!(kid(), before);
}

/// With tenancy on but the platform chain not ready on this node (a pending store, before the
/// step that finishes it), every platform chain route answers `503 temporarily_unavailable` with
/// `platform_chain_not_ready` and a `Retry-After`, and reads nothing from the default chain.
#[tokio::test]
async fn the_platform_routes_answer_not_ready_without_the_platform_chain() {
    let f = Fixture::new();
    let (app, state) = f.server();
    state.platform_chain().unmark_for_tests();
    assert!(state.platform_records().is_none());
    let checkpoints = || {
        state
            .unscoped_audit()
            .checkpoints_before(u64::MAX, 10)
            .unwrap()
            .len()
    };
    let before = checkpoints();
    for (method, route) in platform_chain_routes(&uuid::Uuid::new_v4().to_string()) {
        let req = Request::builder()
            .method(method)
            .uri(&route)
            .header("authorization", format!("Bearer {}", platform_op("admin")))
            .header("content-type", "application/json")
            .body(if method == "GET" {
                Body::empty()
            } else {
                Body::from("{}")
            })
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE, "{route}");
        assert_eq!(res.headers()["retry-after"], "1", "{route}");
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["code"], "platform_chain_not_ready", "{route}: {body}");
    }
    // The default tenant's chain got no checkpoint from the platform's checkpoint route.
    assert_eq!(checkpoints(), before);
}

/// With tenancy off no platform chain route is mounted: each answers `404` as an unknown
/// path, for `[admin] token` too.
#[tokio::test]
async fn the_platform_routes_do_not_exist_with_tenancy_off() {
    let f = Fixture::new();
    let mut plain = f.config.clone();
    plain.tenancy = None;
    plain.admin.operators.clear();
    let (app, state) = crate::build(&plain).unwrap();
    assert!(state.tenancy().is_none());
    for (method, route) in platform_chain_routes(&uuid::Uuid::new_v4().to_string()) {
        let (status, body) = send(&app, method, &route, Some(&legacy()), Some(json!({}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {route}: {body}");
        assert_ne!(body["code"], "tenant_unknown", "{method} {route}: {body}");
        assert_ne!(body["code"], "platform_chain_not_ready", "{method} {route}");
    }
}

/// The platform key's rotation: a new signing key with the old one moved to `previous/` is
/// put on the platform chain, with its record (`admin.platform.keys.reload`) in the platform
/// chain only; the old key still verifies what it signed, and the platform chain's export
/// verifies under the new JWK Set. Rows signed after the swap are signed with the new key.
#[tokio::test]
async fn a_platform_key_rotation_is_applied_and_recorded_in_the_platform_chain() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let platform = attenuo_core::TenantId::platform();
    let signing = f
        .config
        .tenancy
        .as_ref()
        .unwrap()
        .keys_directory
        .clone()
        .unwrap()
        .join("platform/signing.pem");
    let first = state.unscoped_audit().chain_signer_kid(&platform).unwrap();
    let token = platform_op("admin");
    // A checkpoint under the first key.
    let (status, body) = get(&app, "/admin/platform/audit/checkpoint", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let previous = signing.parent().unwrap().join("previous");
    std::fs::create_dir(&previous).unwrap();
    std::fs::rename(&signing, previous.join("1.pem")).unwrap();
    let (pem, second) = new_key_pem(&f.config);
    std::fs::write(&signing, pem).unwrap();
    let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed"], true, "{body}");
    assert_eq!(body["signing_kid"], second.as_str(), "{body}");
    assert_eq!(body["previous_signing_kid"], first.as_str(), "{body}");
    assert_eq!(body["added"], json!([second.clone()]), "{body}");
    assert_eq!(body["removed"], json!([]), "{body}");
    assert_eq!(
        state.unscoped_audit().chain_signer_kid(&platform),
        Some(second.clone())
    );
    let records = platform_records_of(&state, crate::tenancy::platform_keys::TOOL);
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].decision, attenuo_core::Decision::Allow);
    assert_eq!(body["audit_id"], records[0].id.to_string(), "{body}");
    let default = tenant(&state, "default").await;
    assert!(records_of(&default, crate::tenancy::platform_keys::TOOL).is_empty());
    // A checkpoint after the swap is signed with the new key.
    let (status, body) = get(&app, "/admin/platform/audit/checkpoint", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["kid"], second.as_str(), "{body}");
    let (status, jwks) = get(&app, "/admin/platform/audit/keys", &token).await;
    assert_eq!(status, StatusCode::OK);
    let kids: Vec<&str> = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap())
        .collect();
    assert_eq!(kids, [second.as_str(), first.as_str()], "{jwks}");
    let (_, report) = platform_export(&app, &token).await;
    assert!(report.report.ok, "{report:?}");
    let (status, body) = get(&app, "/admin/platform/audit/verify", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true, "{body}");
}

/// The platform keys reload never drops a key: a new signing key with the current one left
/// out (`keys_reload_drops_current`), and a retired key left out
/// (`keys_reload_drops_audit_key`), are refused, audited as a `deny` in the platform chain,
/// and change nothing. No body flag overrides either.
#[tokio::test]
async fn the_platform_keys_reload_refuses_to_drop_a_key() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let platform = attenuo_core::TenantId::platform();
    let signing = f
        .config
        .tenancy
        .as_ref()
        .unwrap()
        .keys_directory
        .clone()
        .unwrap()
        .join("platform/signing.pem");
    let first = state.unscoped_audit().chain_signer_kid(&platform).unwrap();
    let token = platform_op("admin");
    let original = std::fs::read(&signing).unwrap();
    // A new signing key, the current one left out.
    let (pem, _) = new_key_pem(&f.config);
    std::fs::write(&signing, pem).unwrap();
    let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "keys_reload_drops_current", "{body}");
    for flags in [
        json!({"allow_drop_current": true}),
        json!({"allow_drop_audit_key": true}),
    ] {
        let (status, body) = post(&app, "/admin/platform/keys/reload", &token, flags).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    assert_eq!(
        state.unscoped_audit().chain_signer_kid(&platform),
        Some(first.clone())
    );
    // A rotation that keeps the first key, then a reload that leaves it out of `previous/`.
    let previous = signing.parent().unwrap().join("previous");
    std::fs::create_dir(&previous).unwrap();
    std::fs::write(previous.join("1.pem"), &original).unwrap();
    let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let second = state.unscoped_audit().chain_signer_kid(&platform).unwrap();
    assert_ne!(second, first);
    std::fs::remove_file(previous.join("1.pem")).unwrap();
    let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "keys_reload_drops_audit_key", "{body}");
    let (_, jwks) = get(&app, "/admin/platform/audit/keys", &token).await;
    assert_eq!(jwks["keys"].as_array().unwrap().len(), 2, "{jwks}");
    let decisions: Vec<(attenuo_core::Decision, String)> =
        platform_records_of(&state, crate::tenancy::platform_keys::TOOL)
            .into_iter()
            .map(|r| (r.decision, r.reason))
            .collect();
    assert_eq!(
        decisions,
        [
            (
                attenuo_core::Decision::Deny,
                "keys_reload_drops_current".to_owned()
            ),
            (
                attenuo_core::Decision::Allow,
                crate::routes::REASON_ADMIN_ACTION.to_owned()
            ),
            (
                attenuo_core::Decision::Deny,
                "keys_reload_drops_audit_key".to_owned()
            ),
        ]
    );
}

/// The platform keys reload cannot take a key of another chain: a tenant's signing key, or
/// the default tenant's, put among the platform's keys is refused (`tenant_key_shared`),
/// audited as a `deny`, and the platform chain keeps its keys.
#[tokio::test]
async fn the_platform_key_reload_cannot_take_a_tenants_key() {
    let f = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let default_key = dir.path().join("issuer.pem");
    let (pem, default_kid) = new_key_pem(&f.config);
    std::fs::write(&default_key, pem).unwrap();
    let path = platform_config_file(dir.path(), &default_key, "");
    let mut config = Config::load(&path).unwrap();
    config.tenancy = f.config.tenancy.clone();
    let (app, state) = enabled_server(&f, &config, Some(&path));
    assert_eq!(
        state.tenants().default_tenant().keys().issuer.key_id(),
        default_kid
    );
    let alpha = tenant(&state, "alpha").await;
    let alpha_kid = alpha.keys().issuer.key_id();
    let keys_dir = f
        .config
        .tenancy
        .as_ref()
        .unwrap()
        .keys_directory
        .clone()
        .unwrap();
    let alpha_key = std::fs::read(keys_dir.join("alpha/signing.pem")).unwrap();
    let platform = attenuo_core::TenantId::platform();
    let first = state.unscoped_audit().chain_signer_kid(&platform).unwrap();
    let previous = keys_dir.join("platform/previous");
    std::fs::create_dir(&previous).unwrap();
    let token = platform_op("admin");
    for (taken, kid) in [
        (alpha_key, alpha_kid),
        (std::fs::read(&default_key).unwrap(), default_kid),
    ] {
        std::fs::write(previous.join("taken.pem"), &taken).unwrap();
        let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{kid}: {body}");
        assert_eq!(body["code"], "tenant_key_shared", "{kid}: {body}");
        assert_eq!(
            state.unscoped_audit().chain_signer_kid(&platform),
            Some(first.clone())
        );
        let (_, jwks) = get(&app, "/admin/platform/audit/keys", &token).await;
        assert_eq!(jwks["keys"].as_array().unwrap().len(), 1, "{jwks}");
    }
    let denies = platform_records_of(&state, crate::tenancy::platform_keys::TOOL);
    assert_eq!(denies.len(), 2);
    assert!(denies
        .iter()
        .all(|r| r.decision == attenuo_core::Decision::Deny && r.reason == "tenant_key_shared"));
}

/// A tenant's export is in format v3 and names its chain, native; the default tenant's
/// export stays in format v2 with no `chain` member, so its bytes are as before.
#[tokio::test]
async fn a_tenants_export_names_its_chain_and_the_defaults_does_not() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    tenant(&state, "alpha").await;
    let (status, text) = get_text(
        &app,
        "/t/alpha/admin/audit/export",
        &tenant_op("alpha", "viewer"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let export = attenuo_audit::parse_export(&text).unwrap();
    let header = export.header.as_ref().unwrap();
    assert_eq!(header.format, attenuo_audit::EXPORT_FORMAT_V3);
    let chain = header.chain.as_ref().unwrap();
    assert_eq!(
        (
            chain.tenant.as_str(),
            chain.genesis_version,
            chain.base_seq,
            chain.v2_from_seq
        ),
        ("alpha", 2, 0, 1)
    );
    let alpha = attenuo_core::TenantId::parse("alpha").unwrap();
    assert!(attenuo_audit::chain_of_export(&export, Some(&alpha)).is_ok());
    let (status, text) = get_text(&app, "/admin/audit/export", &legacy()).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let first_line = text.lines().next().unwrap();
    assert!(
        first_line.contains(&format!("\"format\":\"{}\"", attenuo_audit::EXPORT_FORMAT)),
        "{first_line}"
    );
    assert!(!first_line.contains("\"chain\""), "{first_line}");
}

/// A key row of id `id`, in the form a store takes.
pub(super) fn key_row(id: &str) -> attenuo_audit::KeyRow {
    attenuo_audit::KeyRow {
        id: id.into(),
        purpose: attenuo_audit::KeyRowPurpose::Dek,
        kek_backend: "file".into(),
        kek_ref: "/etc/attenuo/kek".into(),
        kek_version: 1,
        wrapped: vec![7; 60],
        commitment: "ab".repeat(32),
        state: attenuo_audit::KeyRowState::Active,
        claimed_by: None,
        claimed_epoch: None,
        created_at: time::OffsetDateTime::UNIX_EPOCH,
        retired_at: None,
    }
}

/// The key bundle of a tenant is its own rows under its own name, on its own path only: a
/// tenant with none is told so, and no operator of one tenant gets another's.
#[tokio::test]
async fn a_key_bundle_is_its_own_tenants() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    tenant(&state, "alpha").await;
    tenant(&state, "beta").await;
    let alpha = attenuo_core::TenantId::parse("alpha").unwrap();
    let platform = attenuo_core::TenantId::platform();
    let default = attenuo_core::TenantId::default_tenant();
    for (tenant, id) in [(&alpha, "of-alpha"), (&platform, "of-platform")] {
        let rows = state.unscoped_leases();
        assert!(rows.insert_key_row(tenant, &key_row(id)).unwrap());
    }

    let of_alpha = "/t/alpha/admin/encryption/keys";
    let of_beta = "/t/beta/admin/encryption/keys";
    let (status, body) = get(&app, of_alpha, &tenant_op("alpha", "viewer")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["tenant"], "alpha");
    assert_eq!(body["keys"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["keys"][0]["key_id"], "of-alpha");

    for (path, token) in [
        (of_beta, tenant_op("beta", "viewer")),
        ("/admin/encryption/keys", legacy()),
    ] {
        let (status, body) = get(&app, path, &token).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(body["code"], "no_encryption_keys", "{path}: {body}");
    }
    let platform_admin = platform_op("admin");
    for token in [
        tenant_op("beta", "admin"),
        platform_admin.clone(),
        platform_op("viewer"),
        legacy(),
    ] {
        let (status, body) = get(&app, of_alpha, &token).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "tenant_unknown", "{body}");
    }

    // One record, in the chain of the tenant whose keys they are, by the operator who took
    // them. The calls that gave nothing left none, in any chain.
    let tool = crate::routes::encryption_keys::TOOL;
    let subjects = |t: &TenantState| -> Vec<String> {
        let records = records_of(t, tool).into_iter();
        records.map(|r| r.originating_subject).collect()
    };
    let (in_alpha, in_beta, in_default) = (
        self::tenant(&state, "alpha").await,
        self::tenant(&state, "beta").await,
        self::tenant(&state, "default").await,
    );
    let viewer = subjects(&in_alpha);
    assert_eq!(viewer.len(), 1, "{viewer:?}");
    // A platform admin after an access: in the tenant's chain too, under its own name.
    let (status, body) = access(&app, "alpha", &platform_admin).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, of_alpha, &platform_admin).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let both = subjects(&in_alpha);
    assert_eq!(both.len(), 2, "{both:?}");
    assert_eq!(both[0], viewer[0]);
    assert_ne!(both[1], viewer[0]);
    let entered = records_of(&in_alpha, crate::tenancy::access::TOOL);
    assert_eq!(both[1], entered[0].originating_subject);
    assert!(subjects(&in_beta).is_empty() && subjects(&in_default).is_empty());
    assert!(platform_records_of(&state, tool).is_empty());

    // The default tenant's own, once it has one.
    let rows = state.unscoped_leases();
    assert!(rows
        .insert_key_row(&default, &key_row("of-default"))
        .unwrap());
    let (_, body) = get(&app, "/admin/encryption/keys", &legacy()).await;
    assert_eq!(body["tenant"], "default");
    assert_eq!(body["keys"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["keys"][0]["key_id"], "of-default");
    assert_eq!(
        (subjects(&in_alpha).len(), subjects(&in_default).len()),
        (2, 1)
    );
}

/// In a tenant's chain the record of a bundle is on disk before the bundle leaves, on a store at
/// `durability = "normal"`; the record of another admin action commits as the store is set. A
/// trigger of the log's own connection notes the level inside each transaction.
#[tokio::test]
async fn the_record_of_a_tenants_key_bundle_is_synced() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    tenant(&state, "alpha").await;
    let alpha = attenuo_core::TenantId::parse("alpha").unwrap();
    let rows = state.unscoped_leases();
    assert!(rows.insert_key_row(&alpha, &key_row("of-alpha")).unwrap());
    let log = (**state.unscoped_audit()).as_any();
    let log: &attenuo_audit::SqliteAudit = log.downcast_ref().unwrap();
    log.with_connection(|c| {
        Ok(c.execute_batch(
            "CREATE TEMP TABLE seen (tool TEXT, level INTEGER);
             CREATE TEMP TRIGGER on_insert AFTER INSERT ON main.tenant_audit
             WHEN NEW.tenant = 'alpha' BEGIN
                 INSERT INTO seen SELECT NEW.tool, synchronous FROM pragma_synchronous;
             END;",
        )?)
    })
    .unwrap();
    let admin = tenant_op("alpha", "admin");
    let reload = "/t/alpha/admin/policies/reload";
    let (status, body) = post(&app, reload, &admin, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, "/t/alpha/admin/encryption/keys", &admin).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let seen: Vec<(String, i64)> = log
        .with_connection(|c| {
            let mut read = c.prepare("SELECT tool, level FROM seen ORDER BY rowid")?;
            let rows = read.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<Result<_, _>>()?)
        })
        .unwrap();
    let (normal, full) = (1, 2);
    let want = [
        ("admin.policies.reload".to_owned(), normal),
        (crate::routes::encryption_keys::TOOL.to_owned(), full),
    ];
    assert_eq!(seen, want);
}

/// In a sealed chain the record of a bundle is sealed as every other. While its keys cannot be
/// had it cannot be written, so there is no bundle; the default chain and its keys play no part.
#[tokio::test]
async fn a_key_bundle_of_a_sealed_chain_needs_the_keys_for_its_record() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let in_alpha = tenant(&state, "alpha").await;
    let alpha = attenuo_core::TenantId::parse("alpha").unwrap();
    let sealing = seal_records(&f, &state, std::slice::from_ref(&alpha));
    let (path, viewer) = (
        "/t/alpha/admin/encryption/keys",
        tenant_op("alpha", "viewer"),
    );

    let away = attenuo_audit::record_seal::testing::unavailable;
    let sealer = sealing.sealer(&alpha);
    sealer.fail_prepare(away());
    let before = in_alpha.stores.audit.head().unwrap().map(|e| e.seq);
    let (status, body) = get(&app, path, &viewer).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "admin_action_not_audited", "{body}");
    assert!(body.get("keys").is_none(), "{body}");
    let head = in_alpha.stores.audit.head().unwrap();
    assert_eq!(head.map(|e| e.seq), before);

    let (status, body) = get(&app, path, &viewer).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["keys"].as_array().unwrap().len(), 2, "{body}");
    let entry = in_alpha.stores.audit.head().unwrap().unwrap();
    assert!(entry.is_sealed(), "{entry:?}");
    let record = in_alpha.stores.audit.open_entry(&entry).unwrap();
    assert_eq!(record.tool, crate::routes::encryption_keys::TOOL);
}

/// From here on the records of `tenants` are sealed on the server of [`enabled_server`], under
/// test keys, with no record of the keys themselves.
fn seal_records(
    f: &Fixture,
    state: &AppState,
    tenants: &[attenuo_core::TenantId],
) -> Arc<attenuo_audit::record_seal::testing::TestRecordSealing> {
    seal_records_with(f, state, tenants, |keys| keys)
}

/// [`seal_records`] with what `sealing` makes of the test keys.
fn seal_records_with(
    f: &Fixture,
    state: &AppState,
    tenants: &[attenuo_core::TenantId],
    sealing: impl FnOnce(
        Arc<attenuo_audit::record_seal::testing::TestRecordSealing>,
    ) -> Arc<dyn attenuo_audit::record_seal::RecordSealing>,
) -> Arc<attenuo_audit::record_seal::testing::TestRecordSealing> {
    let log = raise_gate(f, state);
    let rows = (**state.unscoped_leases()).as_any();
    let rows: &attenuo_audit::SqliteLeaseStore = rows.downcast_ref().unwrap();
    let none = std::sync::Weak::<attenuo_audit::SqliteAudit>::new();
    let keys = attenuo_audit::record_seal::testing::TestRecordSealing::new(tenants, rows, none);
    for t in tenants {
        let skip = &keys.sealer(t).skip_records;
        skip.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    log.set_record_sealing(sealing(keys.clone())).unwrap();
    keys
}

/// Let the store of the server of [`enabled_server`] hold sealed entries. Its audit log.
fn raise_gate<'a>(f: &Fixture, state: &'a AppState) -> &'a attenuo_audit::SqliteAudit {
    let db = std::fs::canonicalize(f._tmp.path().join("store/audit.db")).unwrap();
    attenuo_audit::read_as_sealed_build_for_tests(&db.to_string_lossy());
    let log = (**state.unscoped_audit()).as_any();
    let log: &attenuo_audit::SqliteAudit = log.downcast_ref().unwrap();
    let gate = "UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'";
    log.with_connection(|c| Ok(c.execute_batch(gate)?)).unwrap();
    log
}

/// The export of a chain is in format v4 when its range holds an entry stored sealed: the
/// default tenant's with no `chain` member still, another tenant's with it. The range decides,
/// not the filter, and a range with none stays as it was.
#[tokio::test]
async fn an_exports_format_says_whether_its_range_is_sealed() {
    use attenuo_audit::{EXPORT_FORMAT, EXPORT_FORMAT_V3, EXPORT_FORMAT_V4};

    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    tenant(&state, "alpha").await;
    let alpha = attenuo_core::TenantId::parse("alpha").unwrap();
    let default = attenuo_core::TenantId::default_tenant();
    let log = state.unscoped_audit();
    let append = |alphas: bool| {
        let mut r = attenuo_audit::sealed_log::header_only_denial(
            attenuo_core::RecordKind::Decision,
            None,
            Vec::new(),
            uuid::Uuid::new_v4(),
            time::OffsetDateTime::now_utc(),
        );
        r.tool = "send".into();
        let options = attenuo_audit::ChainOptions {
            synced: false,
            slack: false,
        };
        match alphas {
            true => log.chain_append(&alpha, r, options),
            false => log.append(r),
        }
        .unwrap()
    };
    let heads = [false, true].map(|alphas| append(alphas).seq);

    // From here on the records of both are sealed.
    seal_records(&f, &state, &[default, alpha.clone()]);
    for (alphas, head) in [false, true].into_iter().zip(heads) {
        let e = append(alphas);
        assert!(e.is_sealed() && e.seq == head + 1);
    }

    let chains = [
        ("/admin/audit/export", legacy(), EXPORT_FORMAT),
        (
            "/t/alpha/admin/audit/export",
            tenant_op("alpha", "viewer"),
            EXPORT_FORMAT_V3,
        ),
    ];
    for ((path, token, clear), head) in chains.into_iter().zip(heads) {
        for (query, format, lines) in [
            (String::new(), EXPORT_FORMAT_V4, None),
            (format!("?to={head}"), clear, None),
            (format!("?from={}", head + 1), EXPORT_FORMAT_V4, None),
            // Nothing matches; the range holds a sealed entry all the same.
            ("?chain_id=nobody".to_owned(), EXPORT_FORMAT_V4, Some(0)),
            (format!("?chain_id=nobody&to={head}"), clear, Some(0)),
        ] {
            let (status, text) = get_text(&app, &format!("{path}{query}"), &token).await;
            assert_eq!(status, StatusCode::OK, "{text}");
            let export = attenuo_audit::parse_export(&text).unwrap();
            let header = export.header.as_ref().unwrap();
            assert_eq!(header.format, format, "{path}{query}");
            assert_eq!(
                header.chain.is_some(),
                path.starts_with("/t/"),
                "{path}{query}"
            );
            assert_eq!(
                export.entries.iter().any(|e| e.is_sealed()),
                format == EXPORT_FORMAT_V4 && lines.is_none(),
                "{path}{query}"
            );
            if let Some(n) = lines {
                assert_eq!(export.entries.len(), n, "{path}{query}");
            }
        }
    }
}

/// A platform key rotation that passed its checks is applied even when its record cannot be
/// written, as every keys reload is (a failing signer is put right this way): the answer
/// carries no `audit_id`.
#[tokio::test]
async fn a_platform_key_rotation_whose_record_fails_is_still_applied() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let platform = attenuo_core::TenantId::platform();
    let signing = f
        .config
        .tenancy
        .as_ref()
        .unwrap()
        .keys_directory
        .clone()
        .unwrap()
        .join("platform/signing.pem");
    let tool = crate::tenancy::platform_keys::TOOL;
    state
        .unscoped_audit()
        .with_connection(|c| {
            c.execute_batch(&format!(
                "CREATE TRIGGER refuse_platform_keys BEFORE INSERT ON tenant_audit \
                 WHEN NEW.tool = '{tool}' BEGIN SELECT RAISE(ABORT, 'refused'); END;"
            ))
            .map_err(Into::into)
        })
        .unwrap();
    let previous = signing.parent().unwrap().join("previous");
    std::fs::create_dir(&previous).unwrap();
    std::fs::rename(&signing, previous.join("1.pem")).unwrap();
    let (pem, second) = new_key_pem(&f.config);
    std::fs::write(&signing, pem).unwrap();
    let (status, body) = post(
        &app,
        "/admin/platform/keys/reload",
        &platform_op("admin"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["audit_id"], Value::Null, "{body}");
    assert_eq!(
        state.unscoped_audit().chain_signer_kid(&platform),
        Some(second)
    );
    assert!(platform_records_of(&state, tool).is_empty());
}

/// The platform key's files with a rotation made: the first key moved to `previous/`, a new
/// signing key written. The new key's `kid`.
fn rotate_platform_key_files(f: &Fixture) -> String {
    let signing = f
        .config
        .tenancy
        .as_ref()
        .unwrap()
        .keys_directory
        .clone()
        .unwrap()
        .join("platform/signing.pem");
    let previous = signing.parent().unwrap().join("previous");
    std::fs::create_dir(&previous).unwrap();
    std::fs::rename(&signing, previous.join("1.pem")).unwrap();
    let (pem, second) = new_key_pem(&f.config);
    std::fs::write(&signing, pem).unwrap();
    second
}

/// A platform keys reload whose read hangs answers within its limit, as for a key file that
/// cannot be read: the platform chain's keys stay, its `deny` is in the platform chain, and its
/// lock is free. What the read gives later changes nothing and is not recorded; the next reload
/// reads the files again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_platform_keys_reload_ends_by_its_limit_when_its_read_hangs() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let platform = attenuo_core::TenantId::platform();
    let first = state.unscoped_audit().chain_signer_kid(&platform).unwrap();
    let second = rotate_platform_key_files(&f);
    let token = platform_op("admin");
    let short = std::time::Duration::from_millis(300);
    let hold = |reads| {
        crate::tenancy::key_reload::hold_reloaded_keys(
            &state,
            &[attenuo_core::tenant::PLATFORM],
            reads,
            short,
        )
    };
    let reload = || async {
        let sent = post(&app, "/admin/platform/keys/reload", &token, json!({}));
        let answer = tokio::time::timeout(std::time::Duration::from_secs(20), sent).await;
        answer.expect("a platform keys reload waits for a read that hangs")
    };
    let in_force = || {
        (
            crate::tenancy::key_reload::platform_kids_held(&state),
            state.unscoped_audit().chain_signer_kid(&platform),
            platform_records_of(&state, crate::tenancy::platform_keys::TOOL).len(),
        )
    };
    let release = hold(1);
    let (status, body) = reload().await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "key_file_unreadable", "{body}");
    let detail = body["detail"].as_str().unwrap();
    assert!(
        detail.contains("reading the key files in <keys>/platform: not done within 0.3 s")
            && detail.contains("verifying keys are unchanged"),
        "{detail}"
    );
    assert!(state.platform_chain().reload.try_lock().is_ok());
    let records = platform_records_of(&state, crate::tenancy::platform_keys::TOOL);
    let [deny] = records.as_slice() else {
        panic!("{records:?}");
    };
    assert_eq!(deny.decision, attenuo_core::Decision::Deny);
    assert_eq!(deny.reason, "key_file_unreadable");
    let after = in_force();
    assert_eq!(after.0.iter().collect::<Vec<_>>(), [&first]);
    assert_eq!(after.1.as_ref(), Some(&first));
    // The metric is of tenants' keys, and an alert on it names a tenant's.
    let metrics = state.metrics.render();
    assert!(metrics.contains("attenuo_tenant_key_reads_late_total 0\n"));

    // The read ends, with the new key in its hands.
    drop(release);
    state.reload_reads.all_ended().await;
    assert_eq!(in_force(), after, "a read nobody waited for did something");

    // It has the bound of one file on the reads that have not ended.
    let release = hold(usize::MAX);
    for _ in 0..crate::reload_reads::MAX_UNENDED {
        assert_eq!(reload().await.0, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let (_, body) = reload().await;
    let detail = body["detail"].as_str().unwrap();
    assert!(detail.contains("8 earlier reads have not ended"), "{body}");
    drop(release);
    state.reload_reads.all_ended().await;

    state.reload_reads.set_limits(&[]);
    let (status, body) = reload().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["signing_kid"], json!(second), "{body}");
    assert_eq!(
        state.unscoped_audit().chain_signer_kid(&platform),
        Some(second)
    );
}

/// A whole takeover that finds a tenant's keys reload of the term before under way, its read
/// hanging, waits for it no longer than the read's limit, and the node serves with the tenant's
/// keys in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_is_not_held_by_a_keys_reload_whose_read_hangs() {
    let f = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let (app, state, _) = f.takeover_server(dir.path(), &fixture_operators());
    state.leadership.ensure_ready().await;
    let kid = || {
        let entry = state.tenants().tenant_keys("alpha").unwrap();
        let keys = entry.keys().unwrap_or_else(|e| panic!("{e}"));
        keys.issuer.key_id()
    };
    let own = kid();
    let limit = std::time::Duration::from_secs(1);
    let release = crate::tenancy::key_reload::hold_reloaded_keys(&state, &["alpha"], 1, limit);
    let sent = {
        let app = app.clone();
        tokio::spawn(async move {
            let admin = tenant_op("alpha", "admin");
            post(&app, "/t/alpha/admin/keys/reload", &admin, json!({})).await
        })
    };
    let lock = Arc::clone(&state.tenants().tenant_keys("alpha").unwrap().reload);
    let in_time = std::time::Duration::from_secs(20);
    tokio::time::timeout(in_time, async {
        while lock.try_lock().is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the keys reload takes its lock");
    let took = tokio::time::timeout(in_time, take_over(&state)).await;
    assert!(took.expect("a takeover waits for a read that hangs"));
    let (status, body) = sent.await.unwrap();
    assert!(!status.is_success(), "{body}");
    assert_eq!(kid(), own);
    drop(release);
    state.reload_reads.all_ended().await;
    assert_eq!(kid(), own);
}

/// A takeover that finds a whole line of slow reloads of the term before it waits for the one
/// that reads, and for no other: each of those behind it asks for its term as soon as it has the
/// lock, answers `not_leader`, and reads nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_waits_for_one_reload_of_a_line_of_them() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const LINE: usize = 8;
    let slow = std::time::Duration::from_millis(400);
    let in_time = std::time::Duration::from_secs(60);
    let alpha = tenant_op("alpha", "admin");
    // Each reload, what its own first read is named, and how many of its reads one reload and
    // the takeover's own of it make at most.
    let reloads = [
        ("/t/alpha/admin/keys/reload", &alpha, "alpha", 2),
        (
            "/t/alpha/admin/policies/reload",
            &alpha,
            "the files of tenant `alpha`",
            7,
        ),
        (
            "/admin/tenants/reload",
            &legacy(),
            crate::tenancy::reads::DIRECTORY,
            2,
        ),
        ("/admin/guard/reload", &legacy(), "guard.cedar", 2),
    ];
    for (path, token, read, most) in reloads {
        let mut f = Fixture::new();
        let guard = f._tmp.path().join("guard.cedar");
        let rule = "forbid (principal, action, resource) when { false };";
        std::fs::write(&guard, rule).unwrap();
        f.config.tenancy.as_mut().unwrap().guard_policies = Some(guard);
        let dir = tempfile::tempdir().unwrap();
        let (app, state, _) = f.takeover_server(dir.path(), &fixture_operators());
        state.leadership.ensure_ready().await;
        let tenancy = state.tenancy().unwrap();
        let reads = Arc::new(AtomicUsize::new(0));
        let hook: crate::tenancy::TestHook = {
            let reads = Arc::clone(&reads);
            Arc::new(move |name: &str| {
                if name.contains(read) {
                    reads.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(slow);
                }
            })
        };
        let of_keys = path.ends_with("keys/reload");
        let entry = state.tenants().tenant_keys("alpha").unwrap();
        let hooks = if of_keys {
            &tenancy.before_key_read
        } else {
            &tenancy.before_files_read
        };
        // Each of the line holds the lock's `Arc` while it waits for it.
        let in_line = || {
            if of_keys {
                Arc::strong_count(&entry.reload)
            } else if path.starts_with("/t/alpha/") {
                tenancy.reload.users_of("alpha")
            } else {
                tenancy.reload.users()
            }
        };
        *hooks.lock().unwrap() = Some(hook);
        let held = in_line();
        let line: Vec<_> = (1..=LINE)
            .map(|_| {
                let (app, path, token) = (app.clone(), path.to_owned(), token.clone());
                tokio::spawn(async move { post(&app, &path, &token, json!({})).await })
            })
            .collect();
        tokio::time::timeout(in_time, async {
            while in_line() < held + LINE || reads.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the reloads stand in line");
        let took = tokio::time::timeout(in_time, take_over(&state)).await;
        assert!(
            took.expect("a takeover waits for a line of reloads"),
            "{path}"
        );
        for sent in line {
            let (status, body) = sent.await.unwrap();
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
            assert_eq!(body["code"], "not_leader", "{path}: {body}");
        }
        let reads = reads.load(Ordering::SeqCst);
        assert!(reads <= most, "{path}: {reads} slow reads");
    }
}

/// Every reload that takes the tenants reload's lock, whole or shared, runs beside the others
/// and beside requests, many times. Requests can race a change of tenant state. All finish,
/// both tenants answer afterwards and the policies in force are the ones on disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_reloads_and_requests_neither_deadlock_nor_lose_a_change() {
    const ROUNDS: usize = 15;
    let mut f = Fixture::new();
    f.config.limits.tenant_reloads_per_minute = 0;
    let guard = f._tmp.path().join("guard.cedar");
    let rule = "forbid (principal, action, resource) when { false };";
    std::fs::write(&guard, rule).unwrap();
    f.config.tenancy.as_mut().unwrap().guard_policies = Some(guard);
    let dir = tempfile::tempdir().unwrap();
    let config = operators_file(dir.path(), &fixture_operators());
    let (app, state) = f.server_with_config_file(&config);
    let mut all = Vec::new();
    for name in ["alpha", "beta"] {
        let file = f.tenants().join(name).join("policies.cedar");
        // Two of each tenant, one of which changes the file before each of its reloads.
        for changes in [true, false] {
            let (state, file) = (Arc::clone(&state), file.clone());
            all.push(tokio::spawn(async move {
                for round in 0..ROUNDS {
                    if changes {
                        // Put there whole: the other reload may read it now.
                        let next = file.with_extension("next");
                        std::fs::write(&next, format!("{}// {round}\n", policy(name))).unwrap();
                        std::fs::rename(&next, &file).unwrap();
                    }
                    // As its route runs it: a tenant whose routes are made while its file and
                    // the policies in force differ has none until a reload.
                    let who = crate::operators::AdminIdentity::legacy();
                    let answer =
                        crate::tenancy::policy_reload::reload_tenant_policies(&state, name, who);
                    // The other's change of the file while this one reads it is said so.
                    if let Err(e) = answer.await {
                        assert_eq!(e.stable_code(), "tenant_files_changed", "{}", e.detail);
                    }
                }
            }));
        }
        let (app, token) = (app.clone(), tenant_op(name, "admin"));
        all.push(tokio::spawn(async move {
            for _ in 0..ROUNDS {
                let path = format!("/t/{name}/admin/keys/reload");
                let keys = post(&app, &path, &token, json!({})).await;
                let path = format!("/t/{name}/admin/whoami");
                let whoami = get(&app, &path, &token).await;
                // Only the keys POST reads a body. A concurrent reload can replace its
                // tenant between authentication and the end of that read.
                let check = |route: &str, (status, body): (StatusCode, Value)| match status {
                    StatusCode::OK => {}
                    StatusCode::NOT_FOUND => {
                        assert_eq!(body["code"], "tenant_unknown", "{name} {route}: {body}")
                    }
                    _ => panic!("{name} {route}: {status} {body}"),
                };
                if keys.0 == StatusCode::SERVICE_UNAVAILABLE {
                    crate::tenancy::routes::routes_tests::in_force_tests::assert_replaced(
                        name, &keys,
                    );
                } else {
                    check("keys/reload", keys);
                }
                check("whoami", whoami);
            }
        }));
    }
    for path in [
        "/admin/tenants/reload",
        "/admin/guard/reload",
        "/admin/operators/reload",
        "/admin/platform/keys/reload",
        "/admin/policies/reload",
    ] {
        let app = app.clone();
        all.push(tokio::spawn(async move {
            for _ in 0..ROUNDS {
                let (status, body) = post(&app, path, &legacy(), json!({})).await;
                assert_eq!(status, StatusCode::OK, "{path}: {body}");
            }
        }));
    }
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        for one in all {
            one.await.unwrap();
        }
    })
    .await
    .expect("the reloads did not finish: deadlock?");
    let tenancy = state.tenancy().unwrap();
    assert!(tenancy.reload.is_free());
    for name in ["alpha", "beta"] {
        let who = crate::operators::AdminIdentity::legacy();
        crate::tenancy::policy_reload::reload_tenant_policies(&state, name, who)
            .await
            .unwrap();
        let path = format!("/t/{name}/admin/keys/reload");
        let (status, body) = post(&app, &path, &tenant_op(name, "admin"), json!({})).await;
        assert_eq!(status, StatusCode::OK, "{name}: {body}");
        let path = format!("/t/{name}/admin/whoami");
        let (status, body) = get(&app, &path, &tenant_op(name, "admin")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let id = attenuo_core::TenantId::parse(name).unwrap();
        let files = crate::tenancy::spec::file_digests(tenancy.directory(), &id).unwrap();
        let others = state.tenants().others();
        let spec = others.entries[name].spec.as_ref().unwrap();
        assert_eq!(spec.files, files, "{name}");
        assert!(spec.files.iter().any(|f| f.name == "policies.cedar"));
    }
}

/// An operators reload and a platform keys reload whose term ends while they stand in line for
/// their lock ask for it before they read: they answer `not_leader`, and read nothing.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_platform_reload_whose_term_ended_in_line_reads_nothing() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let in_time = std::time::Duration::from_secs(20);
    for path in ["/admin/operators/reload", "/admin/platform/keys/reload"] {
        let f = Fixture::new();
        let dir = tempfile::tempdir().unwrap();
        let (app, state, config) = f.takeover_server(dir.path(), &fixture_operators());
        state.leadership.ensure_ready().await;
        let tenancy = state.tenancy().unwrap();
        // A read of the key is counted, and one of the config file does not end.
        let keys_read = Arc::new(AtomicUsize::new(0));
        let hook: crate::tenancy::TestHook = {
            let keys_read = Arc::clone(&keys_read);
            Arc::new(move |_: &str| {
                keys_read.fetch_add(1, Ordering::SeqCst);
            })
        };
        *tenancy.before_key_read.lock().unwrap() = Some(hook);
        std::fs::remove_file(&config).unwrap();
        crate::test_mkfifo(&config);
        let file = config.display().to_string();
        let short = std::time::Duration::from_millis(100);
        state.reload_reads.set_limit(&file, short);

        let of_platform = Arc::clone(&state.platform_chain().reload);
        let of_operators = path.contains("operators");
        let before = if of_operators {
            (Some(tenancy.reload.whole().await), None)
        } else {
            (None, Some(Arc::clone(&of_platform).lock_owned().await))
        };
        // The one in line holds the lock's `Arc` while it waits for it.
        let in_line = || {
            if of_operators {
                tenancy.reload.users()
            } else {
                Arc::strong_count(&of_platform)
            }
        };
        let held = in_line();
        let sent = tokio::spawn({
            let app = app.clone();
            async move { post(&app, path, &legacy(), json!({})).await }
        });
        tokio::time::timeout(in_time, async {
            while in_line() == held {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the reload stands in line");
        state.leadership.set_serving(None);
        drop(before);
        let (status, body) = tokio::time::timeout(in_time, sent).await.unwrap().unwrap();
        let files_read = state.reload_reads.unended(&file);
        // Ends the read there may be, so that the test can end.
        crate::test_end_fifo_reads(&config);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
        assert_eq!(body["code"], "not_leader", "{path}: {body}");
        let read = (files_read, keys_read.load(Ordering::SeqCst));
        assert_eq!(read, (0, 0), "{path}: read the config file, read the key");
    }
}

/// A takeover that finds one tenant's files on a mount that does not answer ends, and the node
/// serves every tenant: that one from what it had in force, the others as their files say. An operators reload
/// after a policy reload that waited for such files goes on too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn files_of_one_tenant_that_hang_hold_neither_a_takeover_nor_an_operators_reload() {
    let f = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let (app, state, _) = f.takeover_server(dir.path(), &fixture_operators());
    state.leadership.ensure_ready().await;
    let spec = |tenant: &str| {
        let others = state.tenants().others();
        others.entries[tenant].spec.clone().unwrap()
    };
    let served = |name: &'static str| {
        let app = app.clone();
        async move {
            let path = format!("/t/{name}/admin/policies");
            let (status, body) = get(&app, &path, &tenant_op(name, "admin")).await;
            assert_eq!(status, StatusCode::OK, "{name}: {body}");
        }
    };
    served("alpha").await;
    let before = spec("alpha");
    let text = std::fs::read_to_string(f.tenant_file("beta")).unwrap();
    let named = format!("display_name = \"beta 2\"\n{text}");
    std::fs::write(f.tenant_file("beta"), named).unwrap();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = std::sync::Mutex::new(held);
    let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
        if name.contains("tenant `alpha`") {
            let _ = held.lock().unwrap().recv();
        }
    });
    *state.tenancy().unwrap().before_files_read.lock().unwrap() = Some(hook);
    let short = std::time::Duration::from_millis(300);
    let of_alpha = crate::reload_reads::of_tenant("alpha");
    state.reload_reads.set_limit(&of_alpha, short);
    let in_time = std::time::Duration::from_secs(20);

    let admin = tenant_op("alpha", "admin");
    let sent = post(&app, "/t/alpha/admin/policies/reload", &admin, json!({}));
    let answer = tokio::time::timeout(in_time, sent).await;
    let (status, body) = answer.expect("a policy reload waits for a read that hangs");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "tenant_files_not_read", "{body}");
    let legacy = legacy();
    let sent = post(&app, "/admin/operators/reload", &legacy, json!({}));
    let answer = tokio::time::timeout(in_time, sent).await;
    let (status, body) = answer.expect("the operators reload waits for a lock");
    assert_eq!(status, StatusCode::OK, "{body}");

    let took = tokio::time::timeout(in_time, take_over(&state)).await;
    assert!(took.expect("a takeover waits for a read that hangs"));
    assert_eq!(spec("alpha").files, before.files);
    let beta = spec("beta");
    assert_eq!(beta.file.display_name.as_deref(), Some("beta 2"));
    served("alpha").await;
    served("beta").await;
    drop(release);
    state.reload_reads.all_ended().await;
}

/// A store fault at the platform key's swap (after the new signer is
/// set, before the trust) leaves the platform chain with the signer it had, not with none,
/// and answers `500 platform_keys_swap_failed`, not a `422 tenant_key_shared` that says
/// nothing changed. Once the store is back, the same reload goes through.
#[tokio::test]
async fn a_store_fault_at_the_platform_key_swap_puts_the_signer_back() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let platform = attenuo_core::TenantId::platform();
    let first = state.unscoped_audit().chain_signer_kid(&platform).unwrap();
    let second = rotate_platform_key_files(&f);
    let token = platform_op("admin");
    let tenancy = state.tenancy().unwrap();
    tenancy
        .fail_platform_keys_trust
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["code"], "platform_keys_swap_failed", "{body}");
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("were put back"),
        "{body}"
    );
    assert_eq!(
        state.unscoped_audit().chain_signer_kid(&platform),
        Some(first.clone())
    );
    assert_eq!(
        state.platform_chain().signer().map(|s| s.kid()),
        Some(first.clone())
    );
    // The platform chain still signs: a checkpoint under the first key.
    let (status, body) = get(&app, "/admin/platform/audit/checkpoint", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["kid"], first.as_str(), "{body}");
    tenancy
        .fail_platform_keys_trust
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        state.unscoped_audit().chain_signer_kid(&platform),
        Some(second)
    );
}

/// A platform key reload whose swap the store failed after the reload's `allow` record (which
/// says `changed: true`) is followed by a `deny` with the reason `platform_keys_swap_failed`
/// and the record's arguments, so the chain does not read as if the rotation were in force.
#[tokio::test]
async fn a_failed_platform_key_swap_is_audited_as_a_deny() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    rotate_platform_key_files(&f);
    let tenancy = state.tenancy().unwrap();
    tenancy
        .fail_platform_keys_trust
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = post(
        &app,
        "/admin/platform/keys/reload",
        &platform_op("admin"),
        json!({}),
    )
    .await;
    tenancy
        .fail_platform_keys_trust
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let records = platform_records_of(&state, crate::tenancy::platform_keys::TOOL);
    let [allow, deny] = records.as_slice() else {
        panic!("{records:?}");
    };
    assert_eq!(allow.decision, attenuo_core::Decision::Allow);
    assert_eq!(deny.decision, attenuo_core::Decision::Deny);
    assert_eq!(deny.reason, "platform_keys_swap_failed");
    assert_eq!(deny.arguments_digest, allow.arguments_digest);
}

/// After a swap whose trust could not be put back, the store trusts the platform chain's
/// signing key alone, while the platform key this node installed still holds the retired one.
/// A reload that leaves the retired key out is refused all the same (judged against the
/// store's keys and the installed ones together), and a reload of the same keys is not taken
/// as "nothing changed": it puts the trust back.
#[tokio::test]
async fn a_reload_after_a_trust_left_with_the_signer_alone_still_keeps_every_key() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let platform = attenuo_core::TenantId::platform();
    let first = state.unscoped_audit().chain_signer_kid(&platform).unwrap();
    let second = rotate_platform_key_files(&f);
    let token = platform_op("admin");
    let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // As a failed swap whose trust step could not be put back leaves the store.
    attenuo_audit::AuditChainsIn::chain_apply_trust(
        &**state.unscoped_audit(),
        &platform,
        attenuo_audit::CheckpointTrust::default(),
    )
    .unwrap();
    let on_store = crate::tenancy::key_reload::platform_chain_kids(&state);
    assert_eq!(
        on_store,
        std::collections::BTreeSet::from([second.clone()]),
        "the store still trusts the retired key"
    );
    let previous = f
        .config
        .tenancy
        .as_ref()
        .unwrap()
        .keys_directory
        .clone()
        .unwrap()
        .join("platform/previous/1.pem");
    let retired = std::fs::read(&previous).unwrap();
    std::fs::remove_file(&previous).unwrap();
    let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "keys_reload_drops_audit_key", "{body}");
    assert!(
        body["detail"].as_str().unwrap_or_default().contains(&first),
        "{body}"
    );
    // The same keys again: the trust is put back.
    std::fs::write(&previous, retired).unwrap();
    let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed"], true, "{body}");
    assert_eq!(
        crate::tenancy::key_reload::platform_chain_kids(&state),
        std::collections::BTreeSet::from([first, second])
    );
}

/// A checkpoint the new key signed between the swap's steps stays in the platform chain after
/// a failed swap, and only the new key verifies it: the platform chain does not verify until
/// a reload with the new key kept succeeds. The `500` says to keep the new key.
#[tokio::test]
async fn a_checkpoint_signed_during_a_failed_swap_verifies_once_a_reload_keeps_the_new_key() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let platform = attenuo_core::TenantId::platform();
    let first = state.unscoped_audit().chain_signer_kid(&platform).unwrap();
    let second = rotate_platform_key_files(&f);
    let token = platform_op("admin");
    let tenancy = Arc::clone(state.tenancy().unwrap());
    let meanwhile = Arc::clone(&state);
    let signed: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
    let seen = Arc::clone(&signed);
    *tenancy.during_platform_keys_swap.lock().unwrap() = Some(Arc::new(move |_: &str| {
        let cp = attenuo_audit::AuditChainsIn::chain_checkpoint_signed(
            &**meanwhile.unscoped_audit(),
            &attenuo_core::TenantId::platform(),
            meanwhile.now(),
        )
        .unwrap();
        *seen.lock().unwrap() = Some(cp.kid);
    }));
    tenancy
        .fail_platform_keys_trust
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
    *tenancy.during_platform_keys_swap.lock().unwrap() = None;
    tenancy
        .fail_platform_keys_trust
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["code"], "platform_keys_swap_failed", "{body}");
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("keep the new key in the platform key's files"),
        "{body}"
    );
    assert_eq!(signed.lock().unwrap().as_deref(), Some(second.as_str()));
    assert_eq!(
        state.unscoped_audit().chain_signer_kid(&platform),
        Some(first)
    );
    let (status, body) = get(&app, "/admin/platform/audit/verify", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], false, "{body}");
    // As the answer says: the new key kept, the reload again.
    let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, "/admin/platform/audit/verify", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true, "{body}");
}

/// A failed swap puts the signer and the trust back under the lock every change of what the
/// node enforces holds, the one a takeover's own changes take before it installs the platform
/// key: so no takeover's install can land between the failure and the put back.
#[tokio::test]
async fn a_failed_swap_puts_the_keys_back_under_the_lock_a_takeovers_changes_take() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    rotate_platform_key_files(&f);
    let tenancy = Arc::clone(state.tenancy().unwrap());
    let meanwhile = Arc::clone(&state);
    let held: Arc<std::sync::Mutex<Option<bool>>> = Arc::default();
    let seen = Arc::clone(&held);
    *tenancy.before_platform_keys_put_back.lock().unwrap() = Some(Arc::new(move |_: &str| {
        *seen.lock().unwrap() = Some(meanwhile.leadership.changing_is_held_for_tests());
    }));
    tenancy
        .fail_platform_keys_trust
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = post(
        &app,
        "/admin/platform/keys/reload",
        &platform_op("admin"),
        json!({}),
    )
    .await;
    *tenancy.before_platform_keys_put_back.lock().unwrap() = None;
    tenancy
        .fail_platform_keys_trust
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(
        *held.lock().unwrap(),
        Some(true),
        "the put back ran outside the lock"
    );
    // Outside a change, the lock is free.
    assert!(!state.leadership.changing_is_held_for_tests());
}

/// A refusal decided under the keyring lock is audited with the
/// arguments of the keys read there: its `deny` names the signing key in force then, which a
/// takeover put on the platform chain after the handler's first read, not the first read's.
#[tokio::test]
async fn a_refusal_under_the_keyring_lock_is_audited_with_the_keys_read_there() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    rotate_platform_key_files(&f);
    let tenancy = Arc::clone(state.tenancy().unwrap());
    let (third_pem, third) = new_key_pem(&f.config);
    let meanwhile = Arc::clone(&state);
    let config = f.config.clone();
    *tenancy.before_platform_keys_lock.lock().unwrap() = Some(Arc::new(move |_: &str| {
        let issuer = attenuo_token::Issuer::from_pem(
            crate::state::issuer_config(&config).unwrap(),
            &third_pem,
        )
        .unwrap();
        let keys = crate::issuer_keys::IssuerKeys::new(issuer).unwrap();
        crate::tenancy::platform::install(&**meanwhile.unscoped_audit(), &keys).unwrap();
        meanwhile.platform_chain().installed(&keys);
    }));
    let (status, body) = post(
        &app,
        "/admin/platform/keys/reload",
        &platform_op("admin"),
        json!({}),
    )
    .await;
    *tenancy.before_platform_keys_lock.lock().unwrap() = None;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "keys_reload_drops_current", "{body}");
    let new = crate::tenancy::platform::read_key(
        tenancy.key_source(),
        tenancy.platform(),
        &state.metrics,
    )
    .unwrap()
    .unwrap();
    let args = json!({
        "signing_kid": new.issuer.key_id(),
        "previous_signing_kid": third,
        "verifying_kids": new.all_kids(),
    });
    let records = platform_records_of(&state, crate::tenancy::platform_keys::TOOL);
    let [deny] = records.as_slice() else {
        panic!("{records:?}");
    };
    assert_eq!(deny.decision, attenuo_core::Decision::Deny);
    assert_eq!(deny.reason, "keys_reload_drops_current");
    assert_eq!(
        deny.arguments_digest,
        attenuo_core::ToolCall::new(
            crate::routes::AUDIT_SERVER,
            crate::tenancy::platform_keys::TOOL,
            args
        )
        .arguments_digest()
    );
}

/// `GET /admin/platform/audit/verify` that took the platform chain's
/// keys while a reload had put the new signer on the store but not yet its keys on this node
/// (the generation is still the one it took) sees the store's signer missing from its keys,
/// waits for the reload to end and verifies again with the keys it installed: the answer is
/// ok, not a failed checkpoint.
#[tokio::test]
async fn the_platform_verify_waits_for_a_reload_that_swapped_the_store_first() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    rotate_platform_key_files(&f);
    let meanwhile = Arc::clone(&state);
    *state.platform_chain().after_verify_keys.lock().unwrap() = Some(Box::new(move || {
        let s = Arc::clone(&meanwhile);
        // As the reload: its lock held, the new signer on the store, a checkpoint signed
        // with it; the keys go on this node only later.
        let reloading = Arc::clone(&s.platform_chain().reload)
            .try_lock_owned()
            .unwrap();
        let t = s.tenancy().unwrap();
        let keys = crate::tenancy::platform::read_key(t.key_source(), t.platform(), &s.metrics)
            .unwrap()
            .unwrap();
        crate::tenancy::platform::install(&**s.unscoped_audit(), &keys).unwrap();
        crate::routes::audit_platform(
            &s,
            &crate::operators::AdminIdentity::legacy(),
            "admin.tenants.reload",
            attenuo_core::Decision::Allow,
            crate::routes::REASON_ADMIN_ACTION,
            Vec::new(),
            json!({}),
            s.now(),
        )
        .unwrap();
        attenuo_audit::AuditChainsIn::chain_checkpoint_signed(
            &**s.unscoped_audit(),
            &attenuo_core::TenantId::platform(),
            s.now(),
        )
        .unwrap();
        let ending = Arc::clone(&s);
        *s.platform_chain().before_settled_keys.lock().unwrap() = Some(Box::new(move || {
            // The reload ends on its own thread: the keys on this node, then its lock.
            std::thread::spawn(move || {
                ending.platform_chain().installed(&keys);
                drop(reloading);
            });
        }));
    }));
    let (status, body) = get(&app, "/admin/platform/audit/verify", &platform_op("admin")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true, "{body}");
    assert!(state
        .platform_chain()
        .before_settled_keys
        .lock()
        .unwrap()
        .is_none());
}

/// A tenant's verify that fails never waits for the platform keys reload nor takes the
/// platform's keys: only the platform chain's verify does, when its store's signer is missing
/// from the keys it holds. Here alpha's chain is signed by a key alpha does not list.
#[tokio::test]
async fn a_tenants_failed_verify_never_takes_the_platform_chains_keys() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let alpha = tenant(&state, "alpha").await;
    let alpha_id = attenuo_core::TenantId::parse("alpha").unwrap();
    let (pem, _) = new_key_pem(&f.config);
    let stranger =
        attenuo_token::Issuer::from_pem(crate::state::issuer_config(&f.config).unwrap(), &pem)
            .unwrap();
    attenuo_audit::AuditChainsIn::chain_set_signer(
        &**state.unscoped_audit(),
        &alpha_id,
        Some(stranger.detached_signer()),
    )
    .unwrap();
    attenuo_audit::AuditSink::append(
        &*alpha.stores.audit,
        crate::routes::admin_record(
            &crate::operators::AdminIdentity::legacy(),
            "admin.policies.reload",
            attenuo_core::Decision::Allow,
            crate::routes::REASON_ADMIN_ACTION,
            Vec::new(),
            json!({}),
            state.now(),
        ),
    )
    .unwrap();
    attenuo_audit::AuditChainsIn::chain_checkpoint_signed(
        &**state.unscoped_audit(),
        &alpha_id,
        state.now(),
    )
    .unwrap();
    *state.platform_chain().before_settled_keys.lock().unwrap() = Some(Box::new(|| {}));
    let (status, body) = get(
        &app,
        "/t/alpha/admin/audit/verify",
        &tenant_op("alpha", "viewer"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], false, "{body}");
    assert!(
        state
            .platform_chain()
            .before_settled_keys
            .lock()
            .unwrap()
            .take()
            .is_some(),
        "a tenant's verify waited for the platform keys reload"
    );
}

/// Whether the reload changes anything, and what it answers, come
/// from the keys the platform chain holds under the keyring lock. A takeover that put the new
/// keys on the chain between the handler's first read and the lock leaves nothing to change.
#[tokio::test]
async fn a_platform_key_reload_decides_from_the_keys_under_the_lock() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let platform = attenuo_core::TenantId::platform();
    let first = state.unscoped_audit().chain_signer_kid(&platform).unwrap();
    let second = rotate_platform_key_files(&f);
    let tenancy = Arc::clone(state.tenancy().unwrap());
    let meanwhile = Arc::clone(&state);
    *tenancy.before_platform_keys_lock.lock().unwrap() = Some(Arc::new(move |_: &str| {
        let t = meanwhile.tenancy().unwrap();
        let keys =
            crate::tenancy::platform::read_key(t.key_source(), t.platform(), &meanwhile.metrics)
                .unwrap()
                .unwrap();
        crate::tenancy::platform::install(&**meanwhile.unscoped_audit(), &keys).unwrap();
        meanwhile.platform_chain().installed(&keys);
    }));
    let token = platform_op("admin");
    let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
    *tenancy.before_platform_keys_lock.lock().unwrap() = None;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changed"], false, "{body}");
    assert_eq!(body["previous_signing_kid"], second.as_str(), "{body}");
    assert_eq!(body["added"], json!([]), "{body}");
    assert_ne!(first, second);
    assert_eq!(
        state.unscoped_audit().chain_signer_kid(&platform),
        Some(second)
    );
}

/// A node whose store is enabled for tenancy but that holds no
/// platform key answers every platform chain route `platform_chain_not_ready`, the reads as
/// much as the keys and the reload.
#[tokio::test]
async fn the_platform_routes_answer_not_ready_without_a_platform_key() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    assert!(state.platform_records().is_some());
    state.platform_chain().forget_key();
    // A platform record no checkpoint covers yet, which a read that signs would cover.
    crate::routes::audit_platform(
        &state,
        &crate::operators::AdminIdentity::legacy(),
        "admin.tenants.reload",
        attenuo_core::Decision::Allow,
        crate::routes::REASON_ADMIN_ACTION,
        Vec::new(),
        json!({}),
        state.now(),
    )
    .unwrap();
    let checkpoints = || {
        state
            .stores_of(attenuo_core::TenantId::platform())
            .audit
            .checkpoints_before(u64::MAX, 10)
            .unwrap()
            .len()
    };
    let before = checkpoints();
    for (method, route) in platform_chain_routes(&uuid::Uuid::new_v4().to_string()) {
        let (status, body) = send(
            &app,
            method,
            &route,
            Some(&platform_op("admin")),
            (method != "GET").then(|| json!({})),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {route}: {body}"
        );
        assert_eq!(
            body["code"], "platform_chain_not_ready",
            "{method} {route}: {body}"
        );
    }
    assert_eq!(checkpoints(), before);
}

/// The console listener serves the platform chain's reads, and not its keys reload, even
/// with `allow_write`: the reload is a platform write the console does not mount.
#[tokio::test]
async fn the_console_serves_the_platform_reads_and_not_the_keys_reload() {
    let f = Fixture::new();
    let (_, state) = enabled_server(&f, &f.config, None);
    let mut config = f.config.clone();
    config.admin_ui.allow_write = true;
    let console = crate::admin_ui::router(Arc::clone(&state), &config);
    let token = platform_op("admin");
    let (status, body) = get(&console, "/admin/platform/audit/verify", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true, "{body}");
    let (status, body) = get(&console, "/admin/platform/audit/keys", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let platform = attenuo_core::TenantId::platform();
    let first = state.unscoped_audit().chain_signer_kid(&platform);
    rotate_platform_key_files(&f);
    let (status, body) = post(&console, "/admin/platform/keys/reload", &token, json!({})).await;
    assert!(
        status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED,
        "{status} {body}"
    );
    assert_eq!(state.unscoped_audit().chain_signer_kid(&platform), first);
    // A tenant's operator reaches none of the platform reads on the console either: its token
    // is no credential off its tenant's path. Nothing is signed or written.
    tenant(&state, "alpha").await;
    let head = || state.stores_of(platform.clone()).audit.head().unwrap();
    let checkpoints = || {
        state
            .stores_of(platform.clone())
            .audit
            .checkpoints_before(u64::MAX, 100)
            .unwrap()
            .len()
    };
    let (head_before, checkpoints_before) = (head(), checkpoints());
    for role in ROLES {
        let token = tenant_op("alpha", role);
        // The same token is a credential on its tenant's own path here.
        let (status, body) = get(&console, "/t/alpha/admin/whoami", &token).await;
        assert_eq!(status, StatusCode::OK, "{role}: {body}");
        for (method, route) in platform_chain_routes(&uuid::Uuid::new_v4().to_string()) {
            if method != "GET" {
                continue;
            }
            let (status, body) = get(&console, &route, &token).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{role} {route}: {body}");
            assert_eq!(body["code"], "invalid_token", "{role} {route}: {body}");
        }
    }
    assert_eq!(head(), head_before);
    assert_eq!(checkpoints(), checkpoints_before);
}

/// The checks under the keyring lock see what a takeover put on the platform chain after
/// the handler's first read: keys that would drop the signing key in force now are refused
/// (`keys_reload_drops_current`) though they dropped nothing at the first read.
#[tokio::test]
async fn the_checks_under_the_keyring_lock_see_the_keys_in_force_now() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let platform = attenuo_core::TenantId::platform();
    rotate_platform_key_files(&f);
    let token = platform_op("admin");
    let tenancy = Arc::clone(state.tenancy().unwrap());
    let set_hook = |h: Option<crate::tenancy::TestHook>| {
        *tenancy.before_platform_keys_lock.lock().unwrap() = h;
    };
    // A takeover puts a third key on the platform chain meanwhile.
    let (third_pem, third) = new_key_pem(&f.config);
    let meanwhile = Arc::clone(&state);
    let config = f.config.clone();
    set_hook(Some(Arc::new(move |_: &str| {
        let issuer = attenuo_token::Issuer::from_pem(
            crate::state::issuer_config(&config).unwrap(),
            &third_pem,
        )
        .unwrap();
        let keys = crate::issuer_keys::IssuerKeys::new(issuer).unwrap();
        crate::tenancy::platform::install(&**meanwhile.unscoped_audit(), &keys).unwrap();
        meanwhile.platform_chain().installed(&keys);
    })));
    let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
    set_hook(None);
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "keys_reload_drops_current", "{body}");
    assert_eq!(
        state.unscoped_audit().chain_signer_kid(&platform),
        Some(third)
    );
}

/// The second half of the checks under the keyring lock: a new key that became the store's
/// own chain's meanwhile is refused (`tenant_key_shared`) before any record or swap.
#[tokio::test]
async fn the_keys_of_other_chains_are_checked_again_under_the_keyring_lock() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let platform = attenuo_core::TenantId::platform();
    let first = state.unscoped_audit().chain_signer_kid(&platform).unwrap();
    let second = rotate_platform_key_files(&f);
    let token = platform_op("admin");
    let tenancy = Arc::clone(state.tenancy().unwrap());
    let set_hook = |h: Option<crate::tenancy::TestHook>| {
        *tenancy.before_platform_keys_lock.lock().unwrap() = h;
    };
    // The new key becomes the store's own chain's signer meanwhile.
    let meanwhile = Arc::clone(&state);
    set_hook(Some(Arc::new(move |_: &str| {
        let t = meanwhile.tenancy().unwrap();
        let keys =
            crate::tenancy::platform::read_key(t.key_source(), t.platform(), &meanwhile.metrics)
                .unwrap()
                .unwrap();
        meanwhile
            .unscoped_audit()
            .set_checkpoint_signer(keys.issuer.detached_signer())
            .unwrap();
    })));
    let before = platform_records_of(&state, crate::tenancy::platform_keys::TOOL).len();
    let (status, body) = post(&app, "/admin/platform/keys/reload", &token, json!({})).await;
    set_hook(None);
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["code"], "tenant_key_shared", "{body}");
    assert!(
        body["detail"]
            .as_str()
            .unwrap_or_default()
            .contains(&second),
        "{body}"
    );
    // Refused before the record: the only new record is the `deny`.
    let records = platform_records_of(&state, crate::tenancy::platform_keys::TOOL);
    assert_eq!(records.len(), before + 1, "{records:?}");
    assert_eq!(
        records.last().unwrap().decision,
        attenuo_core::Decision::Deny
    );
    assert_eq!(
        state.unscoped_audit().chain_signer_kid(&platform),
        Some(first)
    );
}

/// `GET /admin/platform/audit/keys` answers only on a node that holds the platform chain: a
/// platform key in memory on a store that is still pending is not served.
#[tokio::test]
async fn the_platform_keys_route_needs_the_platform_chain() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let (status, body) = get(&app, "/admin/platform/audit/keys", &platform_op("admin")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    state.platform_chain().unmark_for_tests();
    assert!(state.platform_records().is_none());
    assert!(state.platform_chain().signer().is_some());
    let (status, body) = get(&app, "/admin/platform/audit/keys", &platform_op("admin")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "platform_chain_not_ready", "{body}");
}

/// `GET /admin/platform/audit/verify` that took the platform chain's keys just before a
/// rotation put a checkpoint of the new key in the chain verifies again with the keys in
/// force, as a tenant's verify does: the answer is ok.
#[tokio::test]
async fn the_platform_verify_checks_again_with_the_keys_after_a_rotation() {
    let f = Fixture::new();
    let (app, state) = enabled_server(&f, &f.config, None);
    let platform = attenuo_core::TenantId::platform();
    let second = rotate_platform_key_files(&f);
    let meanwhile = Arc::clone(&state);
    *state.platform_chain().after_verify_keys.lock().unwrap() = Some(Box::new(move || {
        let s = &*meanwhile;
        let t = s.tenancy().unwrap();
        let keys = crate::tenancy::platform::read_key(t.key_source(), t.platform(), &s.metrics)
            .unwrap()
            .unwrap();
        crate::tenancy::platform::install(&**s.unscoped_audit(), &keys).unwrap();
        s.platform_chain().installed(&keys);
        crate::routes::audit_platform(
            s,
            &crate::operators::AdminIdentity::legacy(),
            "admin.tenants.reload",
            attenuo_core::Decision::Allow,
            crate::routes::REASON_ADMIN_ACTION,
            Vec::new(),
            json!({}),
            s.now(),
        )
        .unwrap();
        attenuo_audit::AuditChainsIn::chain_checkpoint_signed(
            &**s.unscoped_audit(),
            &attenuo_core::TenantId::platform(),
            s.now(),
        )
        .unwrap();
    }));
    let (status, body) = get(&app, "/admin/platform/audit/verify", &platform_op("admin")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(
        state.unscoped_audit().chain_signer_kid(&platform),
        Some(second)
    );
    assert!(state
        .platform_chain()
        .after_verify_keys
        .lock()
        .unwrap()
        .is_none());
}

/// A tenant's own reloads are counted for the tenant (`[limits] tenant_reloads_per_minute`),
/// the keys reload and the policy reload each apart, one count for the main listener,
/// `[admin] listen` and the console together. Only a request let in as an admin of the tenant
/// uses the count up, a platform admin with a live access among them; the next one is `429`
/// with `Retry-After` and is not recorded. The other route, another tenant, the default
/// tenant's reloads and the platform's are not limited by it.
#[tokio::test]
async fn a_tenants_own_reloads_have_a_limit_that_only_its_admins_use_up() {
    let keys = ("/admin/keys/reload", "admin.keys.reload");
    let policies = ("/admin/policies/reload", "admin.policies.reload");
    for ((route, tool), (other_route, _)) in [(keys, policies), (policies, keys)] {
        let mut f = Fixture::new();
        f.config.limits.tenant_reloads_per_minute = 4;
        let (app, state) = f.server();
        let mut config = f.config.clone();
        config.admin_ui.allow_write = true;
        let console = crate::admin_ui::router(Arc::clone(&state), &config);
        let admin_listener = crate::admin_router(Arc::clone(&state));
        let listeners = [&app, &admin_listener, &console];
        let alpha = tenant(&state, "alpha").await;
        let path = format!("/t/alpha{route}");
        let path = path.as_str();
        let admin = tenant_op("alpha", "admin");

        // Not let in: more than the limit of each, on every listener.
        let operator = tenant_op("alpha", "operator");
        let other = tenant_op("beta", "admin");
        for listener in listeners {
            for _ in 0..5 {
                for (token, status) in [
                    (None, StatusCode::UNAUTHORIZED),
                    (Some("wrong"), StatusCode::NOT_FOUND),
                    (Some(operator.as_str()), StatusCode::FORBIDDEN),
                    (Some(other.as_str()), StatusCode::NOT_FOUND),
                ] {
                    let (got, body) = send(listener, "POST", path, token, Some(json!({}))).await;
                    assert_eq!(got, status, "{token:?}: {body}");
                }
            }
        }
        let platform = platform_op("admin");
        let (status, body) = access(&app, "alpha", &platform).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        for (listener, token) in listeners
            .into_iter()
            .zip([&admin; 3])
            .chain([(&app, &platform)])
        {
            let (status, body) = post(listener, path, token, json!({})).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let recorded = records_of(&alpha, tool).len();
        assert_eq!(recorded, 4);
        // Refused before any lock is waited for: the answer comes while others hold them.
        let tenancy = state.tenancy().unwrap();
        let tenants_lock = tenancy.reload.whole().await;
        let own = Arc::clone(&state.tenants().tenant_keys("alpha").unwrap().reload);
        let own_lock = own.lock_owned().await;
        for (listener, token) in listeners.into_iter().zip([&admin, &platform, &admin]) {
            let request = Request::post(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap();
            let sent = listener.clone().oneshot(request);
            let answer = tokio::time::timeout(std::time::Duration::from_secs(20), sent).await;
            let answer = answer.expect("the 429 waits for a lock").unwrap();
            assert_eq!(answer.status(), StatusCode::TOO_MANY_REQUESTS);
            let retry = answer.headers()["retry-after"].to_str().unwrap().to_owned();
            assert!((1..=60).contains(&retry.parse::<u64>().unwrap()), "{retry}");
            let body = axum::body::to_bytes(answer.into_body(), 1 << 20).await;
            let body: Value = serde_json::from_slice(&body.unwrap()).unwrap();
            assert_eq!(body["code"], "rate_limited", "{body}");
        }
        drop((tenants_lock, own_lock));
        assert_eq!(records_of(&alpha, tool).len(), recorded);

        let (status, body) = post(&app, &format!("/t/beta{route}"), &other, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        for _ in 0..4 {
            let path = format!("/t/alpha{other_route}");
            let (status, body) = post(&app, &path, &admin, json!({})).await;
            assert_eq!(status, StatusCode::OK, "the other route: {body}");
        }
        for _ in 0..6 {
            let (status, body) = post(&app, "/admin/tenants/reload", &legacy(), json!({})).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let (status, body) = post(&app, "/admin/policies/reload", &legacy(), json!({})).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            // There is no config file to reload keys from, which the reload says itself.
            let (status, body) = post(&app, "/admin/keys/reload", &legacy(), json!({})).await;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert_eq!(body["code"], "reload_unavailable", "{body}");
        }
        // A tenants reload gives the tenant no new count.
        let (status, _) = post(&app, path, &admin, json!({})).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }
}

/// The three listeners of a server with tenancy on: the main one, `[admin] listen` and the
/// console with its writes. With `private`, `[admin] listen` is set, so the main one serves no
/// admin route.
fn three_listeners(f: &mut Fixture, private: bool) -> ([axum::Router; 3], Arc<AppState>) {
    f.config.admin.listen = private.then(|| "127.0.0.1:0".parse().unwrap());
    f.config.admin.serve_on_main_listener = !private;
    f.config.admin_ui.allow_write = true;
    let (app, state) = f.server();
    let admin = crate::admin_router(Arc::clone(&state));
    let console = crate::admin_ui::router(Arc::clone(&state), &f.config);
    ([app, admin, console], state)
}

/// `n` keys reloads of alpha sent to `listener`, which take their places and then wait for the
/// lock the test holds.
fn that_wait(
    listener: &axum::Router,
    n: usize,
) -> impl Iterator<Item = tokio::task::JoinHandle<(StatusCode, Value)>> + '_ {
    (0..n).map(|_| {
        let app = listener.clone();
        tokio::spawn(async move {
            let token = tenant_op("alpha", "admin");
            post(&app, "/t/alpha/admin/keys/reload", &token, json!({})).await
        })
    })
}

/// Wait until `n` places of alpha's admin share are in use.
async fn in_use(state: &AppState, n: usize) {
    let wait = async {
        while state.limits.admin_share_of("alpha").unwrap().0 != n {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), wait)
        .await
        .unwrap_or_else(|_| panic!("{n} places never in use"));
}

/// A tenant's admin calls on `[admin] listen` and on the console take places of one share, the
/// one of the main listener where that serves them. Over it each listener answers `503
/// overloaded`, but to a revoke, which has places of its own. The platform's routes on those
/// listeners, another tenant and the same tenant's other routes go on.
#[tokio::test]
async fn a_tenants_admin_calls_have_one_share_on_every_listener() {
    for private in [true, false] {
        let mut f = Fixture::new();
        f.config.limits.tenant_reloads_per_minute = 0;
        f.config.tenancy.as_mut().unwrap().max_in_flight = Some(32);
        let ([main, admin, console], state) = three_listeners(&mut f, private);
        assert_eq!(state.limits.admin_share_of("alpha"), Some((0, 4)));
        // Where alpha's admin routes are served.
        let serving = if private {
            vec![("admin", &admin), ("console", &console)]
        } else {
            vec![("main", &main), ("admin", &admin), ("console", &console)]
        };
        let own = Arc::clone(&state.tenants().tenant_keys("alpha").unwrap().reload);
        let own_lock = own.lock_owned().await;
        // Three on one listener, and the last place on another.
        let mut waiting: Vec<_> = that_wait(&admin, 3).collect();
        in_use(&state, 3).await;
        let other = if private { &console } else { &main };
        for (at, listener) in &serving {
            let token = tenant_op("alpha", "viewer");
            let (status, body) = get(listener, "/t/alpha/admin/whoami", &token).await;
            assert_eq!(status, StatusCode::OK, "{at}: {body}");
        }
        waiting.extend(that_wait(other, 1));
        in_use(&state, 4).await;

        let sheds = |line: &str| {
            let text = state.metrics.render();
            let of = text.lines().find_map(|l| l.strip_prefix(line)).unwrap();
            of.trim().parse::<u64>().unwrap()
        };
        let all = "attenuo_requests_shed_total ";
        let of_alpha = "attenuo_tenant_requests_shed_total{tenant=\"alpha\"} ";
        let before = (sheds(all), sheds(of_alpha));
        for (at, listener) in &serving {
            for (method, path) in [
                ("GET", "/t/alpha/admin/whoami"),
                ("POST", "/t/alpha/admin/keys/reload"),
            ] {
                let request = Request::builder()
                    .method(method)
                    .uri(path)
                    .header("authorization", format!("Bearer {}", legacy()))
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap();
                let answer = (*listener).clone().oneshot(request).await.unwrap();
                assert_eq!(
                    answer.status(),
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{at} {path}"
                );
                assert_eq!(answer.headers()["retry-after"], "1", "{at} {path}");
                let body = axum::body::to_bytes(answer.into_body(), 1 << 20).await;
                let body: Value = serde_json::from_slice(&body.unwrap()).unwrap();
                assert_eq!(body["code"], "overloaded", "{at} {path}: {body}");
            }
            // A revoke has places of its own, and the gate answers one it does not let in.
            let revoke = "/t/alpha/admin/leases/revoke";
            let selector = json!({ "session": "one", "reason": "test" });
            let (status, body) = post(listener, revoke, &legacy(), selector.clone()).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{at} {revoke}: {body}");
            assert_eq!(body["code"], "tenant_unknown", "{at} {revoke}: {body}");
            let token = tenant_op("alpha", "operator");
            let (status, body) = post(listener, revoke, &token, selector).await;
            assert_eq!(status, StatusCode::OK, "{at} {revoke}: {body}");
            let token = tenant_op("beta", "viewer");
            let (status, body) = get(listener, "/t/beta/admin/whoami", &token).await;
            assert_eq!(status, StatusCode::OK, "{at}: another tenant: {body}");
            for path in ["/admin/whoami", "/admin/tenants", "/admin/audit/verify"] {
                let (status, body) = get(listener, path, &legacy()).await;
                assert_eq!(status, StatusCode::OK, "{at}: {path}: {body}");
            }
            let selector = json!({ "session": "one", "reason": "test" });
            let (status, body) = post(listener, "/admin/leases/revoke", &legacy(), selector).await;
            assert_eq!(
                status,
                StatusCode::OK,
                "{at}: the platform's revoke: {body}"
            );
        }
        let refused = 2 * serving.len() as u64;
        assert_eq!(
            (sheds(all), sheds(of_alpha)),
            (before.0 + refused, before.1 + refused)
        );
        // Its other routes have places of their own.
        let jwks = "/t/alpha/.well-known/jwks.json";
        let (status, body) = send(&main, "GET", jwks, None, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        if private {
            // No admin route here: an unknown path, which takes no place of the admins'.
            let (status, _) = get(&main, "/t/alpha/admin/whoami", &legacy()).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }

        drop(own_lock);
        for one in waiting {
            let (status, body) = one.await.unwrap();
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        assert_eq!(state.limits.admin_share_of("alpha"), Some((0, 4)));
        for (at, listener) in &serving {
            let token = tenant_op("alpha", "viewer");
            let (status, body) = get(listener, "/t/alpha/admin/whoami", &token).await;
            assert_eq!(status, StatusCode::OK, "{at}: {body}");
        }
    }
}

/// Each of a tenant's admin routes takes a place of its admin share, on every listener that serves
/// it: with the share in use none of them is served. A revoke has places of its own.
#[tokio::test]
async fn every_admin_route_of_a_tenant_takes_a_place_of_its_share() {
    for private in [true, false] {
        let mut f = Fixture::new();
        let ([main, admin, console], state) = three_listeners(&mut f, private);
        let held = state.limits.take_admin_share_of("alpha");
        assert!(!held.is_empty());
        let mut serving = vec![("admin", &admin), ("console", &console)];
        if !private {
            serving.push(("main", &main));
        }
        for (at_listener, listener) in serving {
            for (method, route) in TENANT_ROUTES {
                let body = (*method == "POST").then(|| json!({}));
                let path = at("alpha", route);
                let (status, body) = send(listener, method, &path, Some(&legacy()), body).await;
                let refused = body["code"] == "overloaded";
                assert_eq!(
                    refused,
                    !route.ends_with("/revoke"),
                    "{at_listener} {method} {route}: {status} {body}"
                );
            }
        }
    }
}

/// What runs on the main listener refuses no operator of a tenant on `[admin] listen` or on the
/// console: neither the tenant's own calls there, nor the tenants' total in use, nor the global
/// cap in use. Each is in use alone at first, so a listener that takes only one of them is seen.
#[tokio::test]
async fn a_busy_main_listener_leaves_a_tenants_admins_their_share_elsewhere() {
    let mut f = Fixture::new();
    f.config.tenancy.as_mut().unwrap().max_in_flight = Some(32);
    let ([main, admin, console], state) = three_listeners(&mut f, true);
    let token = tenant_op("alpha", "viewer");
    let held = state.limits.take_all_of("alpha");
    assert_eq!(held.len(), 32);
    // A path of an admin route counts there as any other path of the tenant.
    let (status, body) = get(&main, "/t/alpha/admin/whoami", &token).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let served = |what: &'static str| {
        let (listeners, token) = ([admin.clone(), console.clone()], token.clone());
        async move {
            for listener in &listeners {
                let (status, body) = get(listener, "/t/alpha/admin/whoami", &token).await;
                assert_eq!(status, StatusCode::OK, "{what}: {body}");
            }
        }
    };
    served("the tenant's main share").await;
    drop(held);

    let total = state.limits.take_tenants_total();
    assert_eq!(total.len(), state.limits.tenants_in_flight_total());
    // The main listener has no place for any tenant.
    let jwks = "/t/beta/.well-known/jwks.json";
    let (status, body) = send(&main, "GET", jwks, None, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    served("the tenants' total").await;
    drop(total);

    let cap = state.limits.take_global_cap();
    let (status, body) = send(&main, "GET", jwks, None, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    served("the global cap").await;

    // And all of them at once.
    drop(cap);
    let held = state.limits.take_all_of("alpha");
    let total = state.limits.take_tenants_total();
    let cap = state.limits.take_global_cap();
    served("all three").await;
    drop((held, total, cap));
    let (status, body) = send(&main, "GET", jwks, None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Without tenancy no listener has a share, and `[admin] listen` and the console have no cap:
/// with the global cap in use the main listener alone refuses, and a tenant's path is an unknown
/// path on every one of them, with the very answer of a path that no route has: a tenant's route
/// that is mounted answers `404` too, but says that it knows no such tenant.
#[tokio::test]
async fn without_tenancy_no_listener_has_an_admin_share() {
    for private in [true, false] {
        let mut f = Fixture::new();
        f.config.tenancy = None;
        f.config.admin.operators.clear();
        f.config.admin.listen = private.then(|| "127.0.0.1:0".parse().unwrap());
        f.config.admin.serve_on_main_listener = !private;
        let state = Arc::new(AppState::from_config(&f.config).unwrap());
        let main = f.router(&state);
        let admin = crate::admin_router(Arc::clone(&state));
        let console = crate::admin_ui::router(Arc::clone(&state), &f.config);
        let ask = |app: &axum::Router| {
            let app = app.clone();
            async move {
                let mut got = Vec::new();
                for path in [
                    "/admin/whoami",
                    "/admin/audit/verify",
                    "/t/alpha/admin/whoami",
                ] {
                    got.push(get(&app, path, &legacy()).await.0.as_u16());
                }
                got
            }
        };
        for (at, listener) in [("main", &main), ("admin", &admin), ("console", &console)] {
            let token = legacy();
            for (method, body) in [("GET", None), ("POST", Some(json!({})))] {
                let unknown = "/no/such/path";
                let unknown = send(listener, method, unknown, Some(&token), body.clone()).await;
                assert_eq!(unknown.0, StatusCode::NOT_FOUND, "{at}: {}", unknown.1);
                for path in [
                    "/t/alpha/admin/whoami",
                    "/t/alpha/admin/leases/revoke",
                    "/t/alpha/admin/policies/reload",
                    "/t/default/admin/whoami",
                ] {
                    let answer = send(listener, method, path, Some(&token), body.clone()).await;
                    assert_eq!(answer, unknown, "{at}: {method} {path}");
                }
            }
        }
        let on_main = if private { [404; 3] } else { [200, 200, 404] };
        assert_eq!(ask(&main).await, on_main);
        let cap = state.limits.take_global_cap();
        assert_eq!(ask(&main).await, [503; 3]);
        for listener in [&admin, &console] {
            assert_eq!(ask(listener).await, [200, 200, 404]);
        }
        drop(cap);
        assert_eq!(ask(&main).await, on_main);
        assert!(state.limits.tenants_with_shares().is_empty());
    }
}

/// A reload is counted before its body is parsed: one whose body is refused uses the count up
/// too, and past the limit the answer is `429` whatever the body holds.
#[tokio::test]
async fn a_reload_with_a_body_that_is_refused_is_counted() {
    let mut f = Fixture::new();
    f.config.limits.tenant_reloads_per_minute = 2;
    let (app, _state) = f.server();
    let admin = tenant_op("alpha", "admin");
    let path = "/t/alpha/admin/keys/reload";
    let unknown = json!({"allow_everything": true});
    for _ in 0..2 {
        let (status, body) = post(&app, path, &admin, unknown.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    for sent in [unknown, json!({})] {
        let (status, body) = post(&app, path, &admin, sent).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(body["code"], "rate_limited", "{body}");
    }
}

/// A takeover reads every tenant's files and keys again also when the tenant used its own
/// reloads up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_is_not_limited_by_a_tenants_reloads() {
    let f = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let (app, state, _) = f.takeover_server(dir.path(), &fixture_operators());
    state.leadership.ensure_ready().await;
    let admin = tenant_op("alpha", "admin");
    for route in ["keys", "policies"] {
        let path = format!("/t/alpha/admin/{route}/reload");
        for _ in 0..crate::config::DEFAULT_TENANT_RELOADS_PER_MINUTE {
            let (status, body) = post(&app, &path, &admin, json!({})).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        let (status, _) = post(&app, &path, &admin, json!({})).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }
    let entry = state.tenants().tenant_keys("alpha").unwrap();
    assert!(take_over(&state).await);
    let again = state.tenants().tenant_keys("alpha").unwrap();
    assert!(again.keys().is_ok());
    assert!(!Arc::ptr_eq(&entry, &again), "its keys were not read again");
}

/// `[dev] allow_root_mint` with tenancy on: the route mints for the default tenant alone. The
/// token names no other tenant, its lease and its record are the default tenant's, and it
/// opens nothing of a tenant. No tenant's path has the route, whoever asks, and a tenant's
/// operator is an unknown credential on the platform's path.
#[tokio::test]
async fn root_mint_is_the_default_tenants_only() {
    const MINT: &str = "/admin/root-token";
    let mut f = Fixture::new();
    f.config.dev.allow_root_mint = true;
    f.config.dev.allow_root_mint_off_loopback = true;
    let (app, state) = f.server();
    let body = json!({
        "subject": "user-1",
        "issuer": "https://idp.example",
        "agent": "coder",
        "capabilities": ["github:list_issues"],
    });
    for (who, token) in [
        ("[admin] token", legacy()),
        ("a platform admin", platform_op("admin")),
        ("a tenant's admin", tenant_op("alpha", "admin")),
    ] {
        for name in ["alpha", "beta", "default"] {
            let path = format!("/t/{name}{MINT}");
            let (status, out) = post(&app, &path, &token, body.clone()).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{who} {path}: {out}");
            assert!(out.get("access_token").is_none(), "{who} {path}: {out}");
        }
    }
    for name in ["alpha", "beta"] {
        for role in ROLES {
            let (status, out) = post(&app, MINT, &tenant_op(name, role), body.clone()).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{name} {role}: {out}");
        }
    }
    let mints =
        |t: &TenantState| ["token.root", "admin.root_token"].map(|tool| records_of(t, tool).len());
    let head = |t: &TenantState| t.stores.audit.head().unwrap().map(|h| h.seq);
    let default = tenant(&state, "default").await;
    let others = [tenant(&state, "alpha").await, tenant(&state, "beta").await];
    assert_eq!(mints(&default), [0, 0]);
    let heads = others.each_ref().map(|t| head(t));

    let (status, out) = post(&app, MINT, &legacy(), body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    let token = out["access_token"].as_str().expect("a token");
    default
        .keys()
        .verifier
        .verify(token, state.now())
        .expect("the default tenant's own keys signed it");
    for t in &others {
        assert!(t.keys().verifier.verify(token, state.now()).is_err());
    }
    // Its records are in the default tenant's chain; no other tenant's chain moved.
    assert_eq!(mints(&default), [1, 1]);
    assert_eq!(others.each_ref().map(|t| head(t)), heads);
}

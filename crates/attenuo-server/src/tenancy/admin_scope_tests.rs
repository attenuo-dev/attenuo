//! The admin scopes on the server (ADR-0039 section 4; plan PR 10): a tenant's operators act
//! in their tenant only, and answer `404 tenant_unknown` on any other tenant's path; a platform
//! operator acts on the platform routes, and on a tenant only as its admin, after
//! `POST /admin/tenants/{tenant}/access` and for one hour, with a record in the tenant's chain
//! and in the platform's. Every secret is made at run time.

use std::sync::Arc;

use attenuo_audit::AuditSink as _;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt as _;

use crate::config::{AdminOperator, Config, TenancySection};
use crate::operators::AdminRole;
use crate::state::AppState;
use crate::tenant::TenantState;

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
             [admin]\ntoken = \"{}\"\n{}",
            legacy(),
            sections("default", &default_policy.display().to_string(), false)
        ))
        .unwrap();
        config.admin.operators = vec![
            platform_operator("viewer", AdminRole::Viewer),
            platform_operator("admin", AdminRole::Admin),
        ];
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
        let mut base = self.config.clone();
        base.tenancy = None;
        let state = AppState::from_config_with_leadership(
            &base,
            attenuo_core::clock::system_clock(),
            crate::cluster::Leadership::manual(Some(1)),
        )
        .unwrap()
        .with_tenancy_for_tests(&self.config)
        .unwrap();
        let state = Arc::new(state);
        (self.router(&state), state)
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
        let mut base = self.config.clone();
        base.tenancy = None;
        let state = AppState::from_config_with_clock(&base, clock)
            .unwrap()
            .with_tenancy_for_tests(&self.config)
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
const TENANT_ROUTES: &[(&str, &str)] = &[
    ("GET", "/admin/whoami"),
    ("POST", "/admin/leases/revoke"),
    ("GET", "/admin/leases/{lease_id}"),
    ("POST", "/admin/leases/{lease_id}/revoke"),
    ("GET", "/admin/leases/{lease_id}/tree"),
    ("POST", "/admin/budgets/refund"),
    ("GET", "/admin/audit"),
    ("GET", "/admin/audit/verify"),
    ("GET", "/admin/audit/entries/{seq}"),
    ("GET", "/admin/audit/records/{id}"),
    ("GET", "/admin/audit/checkpoints"),
    ("GET", "/admin/audit/checkpoint"),
    ("GET", "/admin/audit/export"),
    ("GET", "/admin/audit/export/sinks"),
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
/// B's path, the very answer of a tenant that does not exist; the default tenant's routes (no
/// prefix) and the platform routes answer them the same.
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
            // The default tenant's route, with no prefix.
            if *route != "/admin/whoami" {
                let path = at("x", route).trim_start_matches("/t/x").to_owned();
                let (status, body) = send(&app, method, &path, Some(&token), Some(json!({}))).await;
                assert_eq!(
                    status,
                    StatusCode::NOT_FOUND,
                    "{role} {method} {path}: {body}"
                );
                assert_eq!(body, unknown, "{role} {method} {path}");
            }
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
                StatusCode::NOT_FOUND,
                "{role} {method} {path}: {body}"
            );
            assert_eq!(body, unknown, "{role} {method} {path}");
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
/// which writes `platform.access` in the tenant's chain and in the platform's (the default
/// chain until the platform chain exists); the access covers that tenant only, and ends after
/// its hour.
#[tokio::test]
async fn the_platform_admin_gets_in_after_an_access_for_one_hour() {
    let f = Fixture::new();
    let clock = attenuo_core::clock::ManualClock::new();
    let (app, state) = f.server_on(clock.clone() as Arc<dyn attenuo_core::Clock>);
    let beta = tenant(&state, "beta").await;
    let default = tenant(&state, "default").await;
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
    let in_platform = records_of(&default, crate::tenancy::access::TOOL);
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
    assert_eq!(records_of(&default, crate::tenancy::access::TOOL).len(), 2);
    let (status, _) = get(&app, "/t/beta/admin/audit", &token).await;
    assert_eq!(status, StatusCode::OK);
}

/// `[admin] token` with tenancy on is a platform admin that also administers the default
/// tenant: it reaches the default tenant's routes, and another tenant only after an access.
/// An access to the default tenant writes one record.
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
    assert_eq!(body["audit_id"], body["platform_audit_id"]);
    let default = tenant(&state, "default").await;
    assert_eq!(records_of(&default, crate::tenancy::access::TOOL).len(), 1);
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
    // The default chain (the platform's, until the platform chain exists) refuses the record.
    state
        .unscoped_audit()
        .with_connection(|c| {
            c.execute_batch(&format!(
                "CREATE TRIGGER refuse_access BEFORE INSERT ON audit \
                 WHEN NEW.tool = '{tool}' BEGIN SELECT RAISE(ABORT, 'refused'); END;"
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

/// Assert that `reason` names why and never shows a token or its digest.
fn refused_for(reason: &str, why: &str, tokens: &[String]) {
    assert!(reason.contains(why), "{reason}");
    for t in tokens {
        assert!(!reason.contains(t.as_str()), "{reason}");
        assert!(!reason.contains(&sha256_hex(t)), "{reason}");
    }
}

/// At start, a tenant whose operator has the token of `[admin] token`, of a platform operator
/// or of another tenant's operator is refused (two tenants that share one are both refused,
/// neither held it before); `[admin] token` and the platform operators keep working, and the
/// other tenants load.
#[tokio::test]
async fn a_tenant_operator_with_a_taken_token_is_refused_at_start() {
    let f = Fixture::new();
    f.add_tenant("gamma", &operator_entry("thief", &legacy()));
    f.add_tenant("delta", &operator_entry("thief", &platform_op("admin")));
    f.add_tenant("eps", &operator_entry("twin", &secret("twin")));
    f.add_tenant("zeta", &operator_entry("twin", &secret("twin")));
    let (app, state) = f.server();
    let tokens = [legacy(), platform_op("admin"), secret("twin")];
    let others = state.tenants().others();
    for (name, why) in [
        (
            "gamma",
            "[[operators]] `thief` has the token of a platform credential",
        ),
        (
            "delta",
            "[[operators]] `thief` has the token of a platform credential",
        ),
        (
            "eps",
            "[[operators]] `twin` has the token of another tenant's operator",
        ),
        (
            "zeta",
            "[[operators]] `twin` has the token of another tenant's operator",
        ),
    ] {
        let entry = &others.entries[name];
        assert!(entry.spec.is_none(), "{name}");
        refused_for(entry.last_error.as_deref().unwrap(), why, &tokens);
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
    let (status, _) = get(&app, "/admin/whoami", &secret("twin")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // The tenants that share nothing load.
    let (status, body) = get(&app, "/t/alpha/admin/whoami", &tenant_op("alpha", "admin")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// At a tenants reload, a tenant that now names a token another credential holds is refused
/// and keeps what it had: the tenant that held the token keeps it, `[admin] token` and the
/// platform operators keep theirs, and the answer shows no token or digest. Once the entry is
/// gone, the tenant loads.
#[tokio::test]
async fn a_tenants_reload_refuses_a_tenant_operator_with_a_taken_token() {
    let f = Fixture::new();
    let (app, state) = f.server();
    // Built before their files change on disk, as a tenant that serves is.
    tenant(&state, "alpha").await;
    tenant(&state, "beta").await;
    let tokens = [legacy(), platform_op("admin"), tenant_op("alpha", "admin")];
    // Beta names alpha's admin token: alpha held it, so beta is refused.
    let beta_before = std::fs::read_to_string(f.tenant_file("beta")).unwrap();
    f.append(
        "beta",
        &operator_entry("copy", &tenant_op("alpha", "admin")),
    );
    let (status, body) = post(&app, "/admin/tenants/reload", &legacy(), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["complete"], false, "{body}");
    let refused = &body["changes"]["refused"];
    assert_eq!(refused.as_array().unwrap().len(), 1, "{body}");
    assert_eq!(refused[0]["name"], "beta");
    assert_eq!(refused[0]["kept_previous"], true);
    refused_for(
        refused[0]["reason"].as_str().unwrap(),
        "[[operators]] `copy` has the token of another tenant's operator",
        &tokens,
    );
    for t in &tokens {
        assert!(!body.to_string().contains(&sha256_hex(t)));
    }
    let (status, body) = get(&app, "/t/alpha/admin/whoami", &tenant_op("alpha", "admin")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["scope"]["tenant"], "alpha");
    let (status, body) = get(&app, "/t/beta/admin/whoami", &tenant_op("beta", "admin")).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Alpha names `[admin] token`, then a platform operator's: refused, keeps what it had.
    std::fs::write(f.tenant_file("beta"), &beta_before).unwrap();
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
        let (status, body) = get(&app, "/admin/whoami", &taken).await;
        assert_eq!(status, StatusCode::OK, "{what}: {body}");
        assert_eq!(body["scope"]["platform"], true, "{what}: {body}");
        let (status, body) = get(&app, "/t/alpha/admin/whoami", &tenant_op("alpha", "admin")).await;
        assert_eq!(status, StatusCode::OK, "{what}: {body}");
        std::fs::write(f.tenant_file("alpha"), alpha_before).unwrap();
    }
    let (status, body) = post(&app, "/admin/tenants/reload", &legacy(), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["complete"], true, "{body}");
}

/// An operators reload that gives a platform credential the token of a tenant's operator is
/// applied: the token is the platform's from then on, the tenant's operator is dropped (it no
/// longer reaches its tenant), the tenant's other operators and `[admin] token` keep working,
/// and the next tenants reload refuses the tenant's files, which keep what they had.
#[tokio::test]
async fn an_operators_reload_that_takes_a_tenant_operators_token_drops_the_tenant_operator() {
    let f = Fixture::new();
    let dir = tempfile::tempdir().unwrap();
    let mut ops = fixture_operators();
    let path = operators_file(dir.path(), &ops);
    let (app, state) = f.server_with_config_file(&path);
    tenant(&state, "alpha").await;
    let taken = tenant_op("alpha", "admin");
    let (status, body) = get(&app, "/t/alpha/admin/audit", &taken).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    ops.push(("taker", taken.clone(), "viewer"));
    operators_file(dir.path(), &ops);
    let (status, body) = post(&app, "/admin/operators/reload", &legacy(), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, "/admin/whoami", &taken).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "taker");
    assert_eq!(body["scope"], json!({"platform": true, "tenant": null}));
    let (status, body) = get(&app, "/t/alpha/admin/audit", &taken).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "tenant_unknown");
    let (status, body) = get(
        &app,
        "/t/alpha/admin/audit",
        &tenant_op("alpha", "operator"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = get(&app, "/admin/audit", &legacy()).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let (status, body) = post(&app, "/admin/tenants/reload", &legacy(), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let refused = &body["changes"]["refused"];
    assert_eq!(refused[0]["name"], "alpha", "{body}");
    assert_eq!(refused[0]["kept_previous"], true);
    refused_for(
        refused[0]["reason"].as_str().unwrap(),
        "[[operators]] `admin-op` has the token of a platform credential",
        std::slice::from_ref(&taken),
    );
    // The platform's credential stays the platform's.
    let (status, body) = get(&app, "/admin/whoami", &taken).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "taker");
}

/// An operator of the default tenant (`tenant = "default"`) administers the default tenant's
/// own routes, the agents reload included, but none of the platform's material: not the
/// default chain's keys (`POST /admin/keys/reload`), not a prune of its records, not a platform
/// route, and not another tenant. `[admin] token` keeps reaching all of them.
#[tokio::test]
async fn a_default_tenant_operator_reaches_the_default_tenant_but_not_the_platforms_material() {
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
    // Its own routes.
    for (method, path) in [
        ("GET", "/admin/audit"),
        ("GET", "/admin/audit/prune/plan?through=1"),
        ("GET", "/admin/audit/anchors"),
        ("GET", "/admin/policies"),
        ("POST", "/admin/policies/reload"),
        ("POST", "/admin/agents/reload"),
    ] {
        let (status, body) = send(&app, method, path, Some(&home), Some(json!({}))).await;
        assert_ne!(status, StatusCode::NOT_FOUND, "{method} {path}: {body}");
        assert_ne!(body["code"], "tenant_unknown", "{method} {path}");
        assert_ne!(status, StatusCode::FORBIDDEN, "{method} {path}: {body}");
    }
    // The platform's material and routes, and another tenant: as if they were not there.
    let (_, unknown) = get(&app, "/t/nobody/admin/whoami", &home).await;
    for (method, path) in [
        ("POST", "/admin/keys/reload"),
        ("POST", "/admin/audit/prune"),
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
    // `[admin] token` reaches the platform's material.
    for (method, path) in [
        ("POST", "/admin/keys/reload"),
        ("POST", "/admin/audit/prune"),
    ] {
        let (status, body) = send(&app, method, path, Some(&legacy()), Some(json!({}))).await;
        assert_ne!(
            body["code"], "tenant_unknown",
            "{method} {path}: {status} {body}"
        );
        assert_ne!(status, StatusCode::FORBIDDEN, "{method} {path}: {body}");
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
/// comes back with none), and when its policies reload replaces its spec; the grants of the
/// other tenants stay.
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

    // Alpha's policies reloaded with other policies, by its own admin.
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
    assert_eq!(reach("alpha").await, StatusCode::NOT_FOUND);
    assert_eq!(reach("beta").await, StatusCode::OK);
    assert_eq!(state.admin_access.len(), 1);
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
    let default = tenant(&state, "default").await;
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
        ("default", records_of(&default, tool)),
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

/// The reason of an access refuses the characters that change how text reads without
/// showing: bidirectional controls and isolates, zero-width characters, the byte order mark.
#[test]
fn an_access_reason_refuses_invisible_formatting() {
    use crate::tenancy::access::reason_problem;
    assert_eq!(
        reason_problem("support case 12, ticket \u{e9}t\u{e9}"),
        None
    );
    for c in [
        '\u{202E}', '\u{2066}', '\u{200B}', '\u{200D}', '\u{FEFF}', '\u{00AD}', '\u{2060}',
    ] {
        assert_eq!(
            reason_problem(&format!("case{c}12")),
            Some("holds an invisible formatting character"),
            "{:?}",
            c
        );
    }
    assert_eq!(reason_problem("a\u{7}b"), Some("holds a control character"));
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
        reason.contains("[[operators]] holds 33 entries; a tenant may have at most 32"),
        "{reason}"
    );
}

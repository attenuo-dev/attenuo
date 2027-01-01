//! The tenant routes on the main listener (plan PR 8): one cross-tenant test per route, the
//! answer for a tenant that has no routes, and the URLs a tenant names. Every tenant here has
//! the same agent id, PEP id, user, IdP issuer and upstream name as the others, so a key
//! collision would show: one in a token, a credential, an approval or a chain in the
//! cross-tenant tests, and one in the token rate limit's per-agent bucket in
//! `the_token_rate_limit_is_kept_per_tenant_and_agent`. Then how a tenant's state is built:
//! from the bytes the tenants reload checked, with holds that outlive it, once per failure
//! wait. Every secret is made at run time.

use std::sync::Arc;

use attenuo_core::{AgentId, Capability, CapabilitySet, LeaseId, OriginatingUser, ToolCall};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt as _;

use crate::config::{Config, TenancySection};
use crate::state::AppState;
use crate::tenant::TenantState;

/// Shared with the integration tests, where its function is `pub`.
#[path = "../../tests/common/signed_chain.rs"]
#[allow(unreachable_pub)]
mod signed_chain;

const PUBLIC: &str = "https://attenuo.example";

/// The policy of every tenant and of the default: a permit only for the tenant named in it, and
/// an approval in front of `delete_repo`.
fn policy(for_tenant: &str) -> String {
    format!(
        "@id(\"tenant-check\")\n\
         permit (principal, action, resource) when {{ context.attenuo_tenant == \"{for_tenant}\" }};\n\
         @id(\"ask\")\n@obligation(\"approval\")\n\
         forbid (principal, action, resource) when {{ resource.name == \"delete_repo\" && \
         !context.approval.present }};\n"
    )
}

fn sha256_hex(s: &str) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(s.as_bytes()))
}

/// The secret of the client `id` of `tenant` (each tenant's differs).
fn secret(tenant: &str, id: &str) -> String {
    format!("{tenant}-{id}-pass")
}

/// The sections every tenant and the default share but for their secrets and policy text. The
/// policies ask for approvals, and the tests decide them with ID tokens for the agent's own
/// client.
fn sections(tenant: &str, policy_path: &str) -> String {
    format!(
        "[approvals]\nallow_unset_client_id = true\n\
         [policy]\npolicies_path = \"{policy_path}\"\nunknown_tools = \"allow\"\n\
         [[agents]]\nid = \"coder\"\nsecret_sha256 = \"{}\"\n\
         [[agents]]\nid = \"signer\"\njwks = '{}'\n\
         [[peps]]\nid = \"gate\"\nsecret_sha256 = \"{}\"\n\
         [[idps]]\nissuer = \"https://idp.example\"\njwks_url = \"https://idp.example/jwks\"\n\
         [[upstreams]]\nname = \"github\"\nurl = \"https://mcp.example.com/github\"\n",
        sha256_hex(&secret(tenant, "coder")),
        signer_jwks(),
        sha256_hex(&secret(tenant, "gate")),
    )
}

/// The key of the agent `signer`, which authenticates with `private_key_jwt` in every tenant.
fn signer_key() -> &'static attenuo_token::dpop::DpopKey {
    static KEY: std::sync::OnceLock<attenuo_token::dpop::DpopKey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| attenuo_token::dpop::DpopKey::generate().unwrap())
}

/// `signer`'s JWK Set, as `[[agents]] jwks` takes it.
fn signer_jwks() -> String {
    let mut jwk = signer_key().public_jwk().clone();
    jwk["kid"] = json!("signer-1");
    json!({ "keys": [jwk] }).to_string()
}

struct Fixture {
    _tmp: tempfile::TempDir,
    config: Config,
}

impl Fixture {
    /// Tenants `alpha` and `beta` (enabled, with keys), `off` (disabled) and `nokey` (enabled,
    /// whose key cannot be read).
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
             [audit]\ncheckpoint_every = 4\n\
             [token]\ndpop = \"optional\"\n\
             [authzen]\nallow_unsigned_chain = true\n{}",
            sections("default", &default_policy.display().to_string())
        ))
        .unwrap();
        // Reachable from another host by its `public_url`, so the start wants a strong token
        // and `serve_on_main_listener`.
        config.admin.token = Some("0123456789abcdef0123456789abcdef".into());
        config.admin.serve_on_main_listener = true;
        config.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(tenants.clone()),
            egress_allow: vec!["mcp.example.com".into(), "idp.example".into()],
            keys_directory: Some(keys.clone()),
            ..TenancySection::default()
        });
        for name in ["alpha", "beta", "off", "nokey"] {
            let dir = tenants.join(name);
            std::fs::create_dir(&dir).unwrap();
            // The same text in every tenant: it permits only in `alpha`.
            std::fs::write(dir.join("policies.cedar"), policy("alpha")).unwrap();
            let enabled = if name == "off" {
                "enabled = false\n"
            } else {
                ""
            };
            std::fs::write(
                dir.join(crate::tenancy::spec::TENANT_FILE),
                format!("{enabled}{}", sections(name, "policies.cedar")),
            )
            .unwrap();
        }
        // A directory where the signing key should be: unreadable, so `nokey` has no keys.
        std::fs::create_dir_all(keys.join("nokey").join("signing.pem")).unwrap();
        Self { _tmp: tmp, config }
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

    /// The directory of the tenant `name`.
    fn tenant_dir(&self, name: &str) -> std::path::PathBuf {
        let tenancy = self.config.tenancy.as_ref().unwrap();
        tenancy.directory.clone().unwrap().join(name)
    }

    /// Rewrite the tenant file of `name` with `f`.
    fn edit_tenant(&self, name: &str, f: impl FnOnce(String) -> String) {
        let file = self
            .tenant_dir(name)
            .join(crate::tenancy::spec::TENANT_FILE);
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, f(text)).unwrap();
    }

    fn router(&self, state: &Arc<AppState>) -> axum::Router {
        let mut plain = self.config.clone();
        plain.tenancy = None;
        crate::router(Arc::clone(state), plain.upstreams.clone(), &plain)
    }
}

/// The state of a tenant's routes, as its first request builds it.
async fn tenant(state: &Arc<AppState>, name: &str) -> Arc<TenantState> {
    if name == "default" {
        return Arc::clone(state.tenants().default_tenant());
    }
    let id = attenuo_core::TenantId::parse(name).unwrap();
    super::resolve(state, &id)
        .await
        .unwrap_or_else(|| panic!("`{name}` has routes"))
}

/// A root token of `t` for `alice` (agent `planner`, every tool of `github`), registered in
/// the tenant's store as `POST /admin/root-token` registers one.
pub(crate) fn mint_root(state: &AppState, t: &TenantState) -> (String, LeaseId) {
    mint_bound_root(state, t, None)
}

/// [`mint_root`], bound to `cnf` when given.
fn mint_bound_root(
    state: &AppState,
    t: &TenantState,
    cnf: Option<attenuo_token::dpop::Confirmation>,
) -> (String, LeaseId) {
    mint_root_of(state, t, cnf, "https://idp.example")
}

/// [`mint_bound_root`], for `alice` of the IdP `user_issuer`.
fn mint_root_of(
    state: &AppState,
    t: &TenantState,
    cnf: Option<attenuo_token::dpop::Confirmation>,
    user_issuer: &str,
) -> (String, LeaseId) {
    let every_tool = CapabilitySet::from_iter([Capability::new("github", "*")]);
    mint_root_with(state, t, cnf, user_issuer, every_tool)
}

/// [`mint_root_of`], with the capabilities `caps`.
fn mint_root_with(
    state: &AppState,
    t: &TenantState,
    cnf: Option<attenuo_token::dpop::Confirmation>,
    user_issuer: &str,
    caps: CapabilitySet,
) -> (String, LeaseId) {
    let user = OriginatingUser {
        subject: "alice".into(),
        issuer: user_issuer.into(),
        authenticated_at: state.now(),
        attributes: Default::default(),
    };
    mint_root_for(state, t, cnf, user, caps)
}

/// [`mint_root_with`], for `user`.
fn mint_root_for(
    state: &AppState,
    t: &TenantState,
    cnf: Option<attenuo_token::dpop::Confirmation>,
    user: OriginatingUser,
    caps: CapabilitySet,
) -> (String, LeaseId) {
    let now = state.now();
    let keys = t.keys();
    let binding = crate::cert_binding::Binding::of(cnf.as_ref());
    let options = attenuo_token::IssueOptions {
        cnf,
        ..Default::default()
    };
    let issued = keys
        .issuer
        .issue_root_with(user, AgentId::new("planner"), caps, None, now, &options)
        .unwrap();
    let unit = attenuo_audit::RecordedChanges::begin_change(&*t.stores.recorded);
    crate::routes::register_issued(
        t,
        &*unit,
        &keys.verifier,
        &issued.token,
        &issued.lease,
        None,
        issued.expires_at,
        now,
    )
    .map_err(|_| "register")
    .unwrap();
    let record =
        crate::routes::issuance_record("token.root", &issued.chain, json!({}), binding, None, now);
    crate::routes::commit_issuance(
        state,
        t,
        unit,
        vec![record],
        &issued.lease,
        issued.expires_at,
        now,
    )
    .unwrap();
    (issued.token, issued.lease)
}

struct Answer {
    status: StatusCode,
    bytes: Vec<u8>,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.bytes).unwrap_or(Value::Null)
    }

    fn code(&self) -> String {
        self.json()["code"].as_str().unwrap_or_default().to_owned()
    }
}

async fn send(
    app: &axum::Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Answer {
    let mut req = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        req = req.header(*k, *v);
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
        .unwrap()
        .to_vec();
    Answer { status, bytes }
}

/// `POST path` with `Authorization: Bearer <token>` over a connection that showed the
/// certificate `der`.
async fn renew_with_cert(app: &axum::Router, path: &str, token: &str, der: &[u8]) -> Answer {
    let mut req = Request::builder()
        .method("POST")
        .uri(path)
        .header("authorization", bearer(token))
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(crate::client_cert::ClientCertificate::new(
            rustls::pki_types::CertificateDer::from(der.to_vec()),
        ));
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 22)
        .await
        .unwrap()
        .to_vec();
    Answer { status, bytes }
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

/// An exchange of `subject` for a token of `coder`, authenticated with `client_secret`.
fn exchange_body(subject: &str, client_secret: &str) -> Value {
    json!({
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": subject,
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
        "actor": "coder",
        "authorization_details": [{
            "type": "attenuo_capabilities",
            "capabilities": [{"server": "github", "tool": "read_file"}],
        }],
        "client_id": "coder",
        "client_secret": client_secret,
    })
}

fn authzen_body(tool: &str) -> Value {
    json!({
        "subject": {"type": "agent", "id": ""},
        "action": {"name": tool},
        "resource": {"type": "tool", "id": format!("github/{tool}"),
                     "properties": {"server": "github"}},
        "context": {"input": {"repo": "alice/site"}},
    })
}

/// Every path a request could take to a tenant that has no routes, each answered the same.
fn no_route_paths(name: &str) -> Vec<String> {
    vec![
        format!("/t/{name}/token"),
        format!("/t/{name}/token/renew"),
        format!("/t/{name}/access/v1/evaluation"),
        format!("/t/{name}/access/v1/evaluations"),
        format!("/t/{name}/access/v1/search/action"),
        format!("/t/{name}/approvals/some-id"),
        format!("/t/{name}/.well-known/jwks.json"),
        format!("/t/{name}/.well-known/attenuo-key-certificates.json"),
        format!("/t/{name}/.well-known/attenuo-audit-keys.json"),
        format!("/.well-known/authzen-configuration/t/{name}"),
        format!("/.well-known/oauth-protected-resource/t/{name}"),
        format!("/.well-known/oauth-protected-resource/t/{name}/mcp/github"),
        format!("/.well-known/oauth-authorization-server/t/{name}"),
        format!("/t/{name}/mcp/github"),
        format!("/t/{name}/ext-authz/v1/mcp/github"),
        format!("/t/{name}/anything/else"),
    ]
}

/// The method each path of [`no_route_paths`] is served with.
fn method_of(path: &str) -> &'static str {
    if path.contains("/.well-known/") || path.contains("/approvals/") {
        "GET"
    } else {
        "POST"
    }
}

/// An unknown tenant, a disabled one, one with no keys, `default`, and segments that are not
/// tenant names all answer `404 tenant_unknown` with the same bytes, on every route, before any
/// credential is read: a garbage bearer, a valid token of another tenant and none give the same
/// answer. Nothing is built for them.
#[tokio::test]
async fn a_tenant_without_routes_is_tenant_unknown_on_every_route_with_the_same_answer() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let (alpha_token, _) = mint_root(&state, &alpha);
    let long = "a".repeat(41);
    let names = [
        "zzz",
        "off",
        "nokey",
        "default",
        "Alpha",
        "ALPHA",
        "a.b",
        "a%2Fb",
        "alpha%2Ftoken",
        "..",
        ".",
        // (An empty segment, `/t//token`, matches no route at all: it is an unknown path, the
        // plain `404` of `with_tenancy_off_the_tenant_paths_are_unknown_paths`.)
        "-alpha",
        "attenuo-x",
        "platform",
        long.as_str(),
    ];
    let mut reference: Option<Vec<u8>> = None;
    for name in names {
        for path in no_route_paths(name) {
            for auth in [
                None,
                Some("Bearer not-a-token".to_owned()),
                Some(bearer(&alpha_token)),
            ] {
                let headers: Vec<(&str, &str)> = auth
                    .as_deref()
                    .map(|a| vec![("authorization", a)])
                    .unwrap_or_default();
                let body = (method_of(&path) == "POST").then(|| json!({"not": "read"}));
                let a = send(&app, method_of(&path), &path, &headers, body).await;
                assert_eq!(a.status, StatusCode::NOT_FOUND, "{path}");
                assert_eq!(a.code(), "tenant_unknown", "{path}");
                match &reference {
                    None => reference = Some(a.bytes.clone()),
                    Some(r) => assert_eq!(&a.bytes, r, "{path}: the same bytes for every one"),
                }
            }
        }
    }
    let body = String::from_utf8(reference.unwrap()).unwrap();
    for named in ["zzz", "off", "nokey", "alpha", "beta", PUBLIC] {
        assert!(!body.contains(named), "{body} names {named}");
    }
    // A method a route does not serve is `405` from the router, before the dispatch: the same
    // status, `Allow` and bytes for every segment, a tenant with routes among them.
    for (method, rest) in [
        ("DELETE", "token"),
        ("GET", "access/v1/evaluation"),
        ("PUT", "approvals/some-id"),
        ("POST", ".well-known/jwks.json"),
        ("PUT", "anything/else"),
        ("PUT", "mcp/github"),
        ("PATCH", "ext-authz/v1/mcp/github"),
        ("PATCH", ""),
    ] {
        let mut reference: Option<(StatusCode, Option<String>, Vec<u8>)> = None;
        for name in names.iter().copied().chain(["alpha", "beta"]) {
            let path = format!("/t/{name}/{rest}");
            let path = path.trim_end_matches('/');
            let req = Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap();
            let res = app.clone().oneshot(req).await.unwrap();
            let allow = res
                .headers()
                .get("allow")
                .map(|v| v.to_str().unwrap().to_owned());
            let got = (
                res.status(),
                allow,
                axum::body::to_bytes(res.into_body(), 1 << 20)
                    .await
                    .unwrap()
                    .to_vec(),
            );
            assert_eq!(got.0, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
            match &reference {
                None => reference = Some(got),
                Some(r) => assert_eq!(&got, r, "{method} {path}: the same for every segment"),
            }
        }
    }
    // Nothing was built or locked for any of them: only `alpha`, built for the token above.
    assert_eq!(state.tenants().built_names(), vec!["alpha".to_owned()]);
    for name in ["off", "nokey"] {
        let id = attenuo_core::TenantId::parse(name).unwrap();
        assert!(state.tenants().routable(&id).is_none(), "{name}");
    }
}

/// With tenancy off the tenant paths do not exist: each answers as any unknown path does.
#[tokio::test]
async fn with_tenancy_off_the_tenant_paths_are_unknown_paths() {
    let f = Fixture::new();
    let mut plain = f.config.clone();
    plain.tenancy = None;
    let state = Arc::new(AppState::from_config(&plain).unwrap());
    let app = crate::router(Arc::clone(&state), plain.upstreams.clone(), &plain);
    let unknown = send(&app, "GET", "/no/such/path", &[], None).await;
    for path in no_route_paths("alpha") {
        let a = send(&app, method_of(&path), &path, &[], None).await;
        assert_eq!(a.status, unknown.status, "{path}");
        assert_eq!(a.bytes, unknown.bytes, "{path}");
        assert_ne!(a.code(), "tenant_unknown", "{path}");
    }
}

/// `POST /t/{tenant}/token`: A's agent credentials at B's are `401`; A's token as B's subject
/// token is `401`; the default tenant's token at A and A's token at the default are `401`. At
/// A, with A's own, the token is issued by A's issuer.
#[tokio::test]
async fn token_a_credential_or_token_of_one_tenant_is_refused_at_another() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let (alpha, beta, default) = (
        tenant(&state, "alpha").await,
        tenant(&state, "beta").await,
        tenant(&state, "default").await,
    );
    let (a_root, _) = mint_root(&state, &alpha);
    let (b_root, _) = mint_root(&state, &beta);
    let (d_root, _) = mint_root(&state, &default);
    let (a_secret, b_secret, d_secret) = (
        secret("alpha", "coder"),
        secret("beta", "coder"),
        secret("default", "coder"),
    );

    // A's own, at A: issued, by A's issuer and key.
    let ok = send(
        &app,
        "POST",
        "/t/alpha/token",
        &[],
        Some(exchange_body(&a_root, &a_secret)),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{:?}", ok.json());
    let child = ok.json()["access_token"].as_str().unwrap().to_owned();
    let v = alpha.keys().verifier.verify(&child, state.now()).unwrap();
    assert_eq!(v.claims.iss, format!("{PUBLIC}/t/alpha"));
    assert!(beta.keys().verifier.verify(&child, state.now()).is_err());
    assert!(default.keys().verifier.verify(&child, state.now()).is_err());

    // A credential of another tenant is `401 client_authentication_failed`; a subject token of another
    // tenant, with the right credential, is `400 invalid_grant` (its key id is unknown here).
    let client = (StatusCode::UNAUTHORIZED, "client_authentication_failed");
    let grant = (StatusCode::BAD_REQUEST, "invalid_grant");
    for (what, path, subject, client_secret, (status, code)) in [
        (
            "A's agent secret at B",
            "/t/beta/token",
            &b_root,
            &a_secret,
            client,
        ),
        ("A's token at B", "/t/beta/token", &a_root, &b_secret, grant),
        (
            "the default's token at A",
            "/t/alpha/token",
            &d_root,
            &a_secret,
            grant,
        ),
        (
            "the default's secret at A",
            "/t/alpha/token",
            &a_root,
            &d_secret,
            client,
        ),
        (
            "A's token at the default",
            "/token",
            &a_root,
            &d_secret,
            grant,
        ),
        (
            "A's secret at the default",
            "/token",
            &d_root,
            &a_secret,
            client,
        ),
    ] {
        let a = send(
            &app,
            "POST",
            path,
            &[],
            Some(exchange_body(subject, client_secret)),
        )
        .await;
        assert_eq!(a.status, status, "{what}: {:?}", a.json());
        assert_eq!(a.code(), code, "{what}");
    }
    // And the default still issues with its own, unprefixed.
    let ok = send(
        &app,
        "POST",
        "/token",
        &[],
        Some(exchange_body(&d_root, &d_secret)),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{:?}", ok.json());
}

/// `POST /t/{tenant}/token/renew`: A's token at B's and at the default's is `401`; the
/// default's at A's is `401`; each renews at its own.
#[tokio::test]
async fn renew_a_token_of_one_tenant_is_refused_at_another() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let default = tenant(&state, "default").await;
    let (a_root, _) = mint_root(&state, &alpha);
    let (d_root, _) = mint_root(&state, &default);
    for (path, token, want) in [
        ("/t/beta/token/renew", &a_root, StatusCode::UNAUTHORIZED),
        ("/token/renew", &a_root, StatusCode::UNAUTHORIZED),
        ("/t/alpha/token/renew", &d_root, StatusCode::UNAUTHORIZED),
        ("/t/alpha/token/renew", &a_root, StatusCode::OK),
        ("/token/renew", &d_root, StatusCode::OK),
    ] {
        let a = send(
            &app,
            "POST",
            path,
            &[("authorization", &bearer(token))],
            None,
        )
        .await;
        assert_eq!(a.status, want, "{path}: {:?}", a.json());
    }
}

/// The tenants' routes hold a token's chain to the chain its lease was issued for, by the
/// tenant's own store, as the default's do: a chain of another user on a live lease of the
/// tenant, signed with the tenant's own key, is `chain_not_issued` on every route that takes a
/// token. The tenant's own token passes.
#[tokio::test]
async fn a_signed_chain_its_lease_was_not_issued_for_is_refused_on_a_tenants_routes() {
    let f = Fixture::new();
    let (app, state) = f.server();
    for (name, prefix) in [("alpha", "/t/alpha"), ("default", "")] {
        let t = tenant(&state, name).await;
        let (root, _) = mint_root(&state, &t);
        let keys = t.keys();
        let mut chain = keys.verifier.verify(&root, state.now()).unwrap().chain;
        assert_eq!(
            attenuo_audit::LeaseRegistry::binding(&*t.stores.leases, &chain.hops[0].lease).unwrap(),
            Some(chain.digest())
        );
        let evaluation = format!("{prefix}/access/v1/evaluation");
        let asked = send(
            &app,
            "POST",
            &evaluation,
            &[("authorization", &bearer(&root))],
            Some(authzen_body("delete_repo")),
        )
        .await;
        let id = asked.json()["context"]["approval_id"].clone();
        let id = id.as_str().unwrap_or_else(|| panic!("{:?}", asked.json()));

        chain.originating_user.subject = "mallory".into();
        let token = signed_chain::sign_chain(&keys.issuer, &root, &chain);
        assert!(keys.verifier.verify(&token, state.now()).is_ok());
        let auth = bearer(&token);
        let auth: &[(&str, &str)] = &[("authorization", &auth)];

        let a = send(
            &app,
            "POST",
            &evaluation,
            auth,
            Some(authzen_body("read_file")),
        )
        .await;
        let v = a.json();
        assert_eq!(v["decision"], false, "{name}: {v}");
        assert_eq!(v["context"]["reason"], "chain_not_issued", "{name}: {v}");
        let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
        let headers = [auth[0], ("accept", "application/json, text/event-stream")];
        let a = send(
            &app,
            "POST",
            &format!("{prefix}/mcp/github"),
            &headers,
            Some(list),
        )
        .await;
        let v = a.json();
        assert_eq!(
            v["error"]["data"]["reason"], "chain_not_issued",
            "{name}: {} {v}",
            a.status
        );
        let a = send(&app, "POST", &format!("{prefix}/token/renew"), auth, None).await;
        assert_eq!(
            (a.status, a.code().as_str()),
            (StatusCode::BAD_REQUEST, "chain_not_issued"),
            "{name}: {:?}",
            a.json()
        );
        let a = send(
            &app,
            "POST",
            &format!("{prefix}/token"),
            &[],
            Some(exchange_body(&token, &secret(name, "coder"))),
        )
        .await;
        assert_eq!(
            (a.status, a.code().as_str()),
            (StatusCode::BAD_REQUEST, "chain_not_issued"),
            "{name}: {:?}",
            a.json()
        );
        let poll = format!("{prefix}/approvals/{id}");
        let a = send(&app, "GET", &poll, auth, None).await;
        assert_eq!(a.status, StatusCode::NOT_FOUND, "{name}: {:?}", a.json());

        // The tenant's own token, on the same lease.
        let own = bearer(&root);
        let own: &[(&str, &str)] = &[("authorization", &own)];
        let a = send(&app, "GET", &poll, own, None).await;
        assert_eq!(a.status, StatusCode::OK, "{name}: {:?}", a.json());
        let a = send(&app, "POST", &format!("{prefix}/token/renew"), own, None).await;
        assert_eq!(a.status, StatusCode::OK, "{name}: {:?}", a.json());
        let a = send(
            &app,
            "POST",
            &format!("{prefix}/token"),
            &[],
            Some(exchange_body(&root, &secret(name, "coder"))),
        )
        .await;
        assert_eq!(a.status, StatusCode::OK, "{name}: {:?}", a.json());
    }
}

/// A token of A bound to a TLS client certificate is refused at B's renewal (and at the
/// default's) over a connection that shows that certificate; at A it is served with the
/// certificate and refused without it.
#[tokio::test]
async fn a_certificate_bound_token_of_one_tenant_is_refused_at_another() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["client".to_owned()]).unwrap();
    let der = params.self_signed(&key).unwrap().der().to_vec();
    let thumbprint = crate::client_cert::ClientCertificate::new(
        rustls::pki_types::CertificateDer::from(der.clone()),
    )
    .x5t_s256();
    let cnf = attenuo_token::dpop::Confirmation::x5t_s256(thumbprint);
    let (a_root, _) = mint_bound_root(&state, &alpha, Some(cnf));
    for path in ["/t/beta/token/renew", "/token/renew"] {
        let a = renew_with_cert(&app, path, &a_root, &der).await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{path}: {:?}", a.json());
        assert!(
            !String::from_utf8_lossy(&a.bytes).contains("alpha"),
            "{path}"
        );
    }
    let without = send(
        &app,
        "POST",
        "/t/alpha/token/renew",
        &[("authorization", &bearer(&a_root))],
        None,
    )
    .await;
    assert_eq!(
        without.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        without.json()
    );
    let ok = renew_with_cert(&app, "/t/alpha/token/renew", &a_root, &der).await;
    assert_eq!(ok.status, StatusCode::OK, "{:?}", ok.json());
}

/// A client that authenticates with an assertion has its DPoP proof checked before its
/// assertion is used (SR-108): there too, a proof made for A's URL (or the default's) is refused
/// at B's, and one for B's own URL is served.
#[tokio::test]
async fn an_assertion_clients_dpop_proof_is_checked_against_the_tenants_url() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let beta = tenant(&state, "beta").await;
    let (b_root, _) = mint_root(&state, &beta);
    let key = attenuo_token::dpop::DpopKey::generate().unwrap();
    let now = state.now();
    let body = || {
        let assertion = attenuo_token::client_assertion::sign(
            signer_key(),
            Some("signer-1"),
            "signer",
            &format!("{PUBLIC}/t/beta"),
            attenuo_token::client_assertion::DEFAULT_LIFETIME,
            now,
        );
        let mut b = exchange_body(&b_root, "unused");
        let o = b.as_object_mut().unwrap();
        o.remove("client_secret");
        o.insert("client_id".into(), json!("signer"));
        o.insert("actor".into(), json!("signer"));
        o.insert(
            "client_assertion_type".into(),
            json!(attenuo_token::client_assertion::CLIENT_ASSERTION_TYPE),
        );
        o.insert("client_assertion".into(), json!(assertion));
        b
    };
    for url in [format!("{PUBLIC}/t/alpha/token"), format!("{PUBLIC}/token")] {
        let proof = key.proof("POST", &url, None, now);
        let a = send(
            &app,
            "POST",
            "/t/beta/token",
            &[("dpop", &proof)],
            Some(body()),
        )
        .await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{url}: {:?}", a.json());
        assert_eq!(a.code(), "invalid_dpop_proof", "{url}");
    }
    let proof = key.proof("POST", &format!("{PUBLIC}/t/beta/token"), None, now);
    let ok = send(
        &app,
        "POST",
        "/t/beta/token",
        &[("dpop", &proof)],
        Some(body()),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{:?}", ok.json());
    assert_eq!(ok.json()["token_type"], "DPoP");
}

/// An assertion of `signer` with the `jti` given, for the issuer URL `aud`.
fn assertion_with_jti(aud: &str, jti: &str, now: time::OffsetDateTime) -> String {
    let iat = now.unix_timestamp();
    let claims = json!({
        "iss": "signer", "sub": "signer", "aud": aud, "jti": jti, "iat": iat, "exp": iat + 60,
    });
    let header = json!({"alg": signer_key().alg(), "typ": "JWT", "kid": "signer-1"});
    signer_key().sign_jws(&header, &claims)
}

/// Clients with the same id in two tenants and in the default tenant send the same `jti`, as
/// an agent at the token endpoint and as a PEP at the AuthZEN endpoint: each is accepted once,
/// and refused as a replay the second time at its own tenant. An assertion made for one
/// tenant is refused at the others for its `aud`, before and after it was used.
#[tokio::test]
async fn an_assertions_jti_is_used_once_in_each_tenant() {
    const JTI: &str = "the-same-jti";
    let mut f = Fixture::new();
    // The store is a file, as in a deployment.
    f.config.audit.sqlite_path = f._tmp.path().join("attenuo.sqlite").display().to_string();
    let pep = format!("[[peps]]\nid = \"signer\"\njwks = '{}'\n", signer_jwks());
    for name in ["alpha", "beta"] {
        f.edit_tenant(name, |t| format!("{t}{pep}"));
    }
    f.config.peps.push(crate::config::AgentConfig::with_jwks(
        "signer",
        signer_jwks(),
    ));
    let (app, state) = f.server();
    let now = state.now();
    let tenants = [("alpha", "/t/alpha"), ("beta", "/t/beta"), ("default", "")];
    let assertion = |prefix: &str| assertion_with_jti(&format!("{PUBLIC}{prefix}"), JTI, now);
    let with_assertion = |mut body: Value, assertion: String| {
        let o = body.as_object_mut().unwrap();
        o.insert(
            "client_assertion_type".into(),
            json!(attenuo_token::client_assertion::CLIENT_ASSERTION_TYPE),
        );
        o.insert("client_assertion".into(), json!(assertion));
        body
    };
    let exchange = async |name: &str, prefix: &str, assertion: String| {
        // A new root each time: a parent token delegates to one agent once.
        let (root, _) = mint_root(&state, &*tenant(&state, name).await);
        let mut body = exchange_body(&root, "unused");
        let o = body.as_object_mut().unwrap();
        o.remove("client_secret");
        o.insert("client_id".into(), json!("signer"));
        o.insert("actor".into(), json!("signer"));
        let body = with_assertion(body, assertion);
        send(&app, "POST", &format!("{prefix}/token"), &[], Some(body)).await
    };
    let evaluate = async |name: &str, prefix: &str, assertion: String| {
        let (root, _) = mint_root(&state, &*tenant(&state, name).await);
        let body = with_assertion(authzen_body("read_file"), assertion);
        let path = format!("{prefix}/access/v1/evaluation");
        send(
            &app,
            "POST",
            &path,
            &[("authorization", &bearer(&root))],
            Some(body),
        )
        .await
    };
    let refused = |a: &Answer, description: &str, at: &str| {
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{at}: {:?}", a.json());
        assert_eq!(a.json()["error_description"], description, "{at}");
    };
    for round in ["first", "second"] {
        for (name, prefix) in tenants {
            for (_, other) in tenants.iter().filter(|(n, _)| *n != name) {
                let at = format!("{round}, made for {prefix:?}, at {other:?}");
                let a = exchange(name, other, assertion(prefix)).await;
                refused(&a, "client_assertion_audience_mismatch", &at);
            }
            let at = format!("{round}, {name}");
            let a = exchange(name, prefix, assertion(prefix)).await;
            let p = evaluate(name, prefix, assertion(prefix)).await;
            if round == "first" {
                assert_eq!(a.status, StatusCode::OK, "{at}: {:?}", a.json());
                assert_eq!(p.status, StatusCode::OK, "{at}: {:?}", p.json());
            } else {
                refused(&a, "client_assertion_replayed", &at);
                refused(&p, "client_assertion_replayed", &at);
            }
        }
    }
}

/// A DPoP proof made for A's URL (or the default's) is refused at B's: at the token endpoint
/// and at the renewal. The same request with a proof for B's own URL is served.
#[tokio::test]
async fn a_dpop_proof_made_for_one_tenants_url_is_refused_at_another() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let beta = tenant(&state, "beta").await;
    let (b_root, _) = mint_root(&state, &beta);
    let key = attenuo_token::dpop::DpopKey::generate().unwrap();
    let now = state.now();
    let body = exchange_body(&b_root, &secret("beta", "coder"));
    for url in [format!("{PUBLIC}/t/alpha/token"), format!("{PUBLIC}/token")] {
        let proof = key.proof("POST", &url, None, now);
        let a = send(
            &app,
            "POST",
            "/t/beta/token",
            &[("dpop", &proof)],
            Some(body.clone()),
        )
        .await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{url}: {:?}", a.json());
        assert_eq!(a.code(), "invalid_dpop_proof", "{url}");
    }
    let proof = key.proof("POST", &format!("{PUBLIC}/t/beta/token"), None, now);
    let ok = send(
        &app,
        "POST",
        "/t/beta/token",
        &[("dpop", &proof)],
        Some(body),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{:?}", ok.json());
    let bound = ok.json()["access_token"].as_str().unwrap().to_owned();
    assert_eq!(ok.json()["token_type"], "DPoP");

    let auth = format!("DPoP {bound}");
    for url in [
        format!("{PUBLIC}/t/alpha/token/renew"),
        format!("{PUBLIC}/token/renew"),
    ] {
        let proof = key.proof("POST", &url, Some(&bound), now);
        let a = send(
            &app,
            "POST",
            "/t/beta/token/renew",
            &[("authorization", &auth), ("dpop", &proof)],
            None,
        )
        .await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{url}: {:?}", a.json());
    }
    let proof = key.proof(
        "POST",
        &format!("{PUBLIC}/t/beta/token/renew"),
        Some(&bound),
        now,
    );
    let ok = send(
        &app,
        "POST",
        "/t/beta/token/renew",
        &[("authorization", &auth), ("dpop", &proof)],
        None,
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{:?}", ok.json());
}

/// RFC 8707: a tenant's MCP endpoints have their canonical URLs under its prefix. A's URL asked
/// for at B's token endpoint, or the default's at A's, is `400 resource_unknown`; A's at A's is
/// granted.
#[tokio::test]
async fn resource_indicators_are_the_tenants_own_canonical_urls() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let (alpha, beta) = (tenant(&state, "alpha").await, tenant(&state, "beta").await);
    let (a_root, _) = mint_root(&state, &alpha);
    let (b_root, _) = mint_root(&state, &beta);
    let with = |subject: &str, tenant: &str, resource: String| {
        let mut b = exchange_body(subject, &secret(tenant, "coder"));
        b["resource"] = json!(resource);
        b
    };
    let a_url = format!("{PUBLIC}/t/alpha/mcp/github");
    for (path, body) in [
        ("/t/beta/token", with(&b_root, "beta", a_url.clone())),
        (
            "/t/alpha/token",
            with(&a_root, "alpha", format!("{PUBLIC}/mcp/github")),
        ),
    ] {
        let a = send(&app, "POST", path, &[], Some(body)).await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST, "{path}: {:?}", a.json());
        assert_eq!(a.code(), "resource_unknown", "{path}");
        assert!(
            !String::from_utf8_lossy(&a.bytes).contains("/t/beta"),
            "{path}"
        );
    }
    let ok = send(
        &app,
        "POST",
        "/t/alpha/token",
        &[],
        Some(with(&a_root, "alpha", a_url.clone())),
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK, "{:?}", ok.json());
    let child = ok.json()["access_token"].as_str().unwrap().to_owned();
    let v = alpha
        .keys()
        .verifier
        .verify_ignoring_resources(&child, state.now())
        .unwrap();
    assert_eq!(v.claims.resources, vec![a_url.clone()]);
}

/// AuthZEN: A's token at B's is `401`. A's chain sent unsigned by A's PEP at B's is `401` (its
/// credentials are A's), and by B's PEP is refused as a chain B never issued. At A, A's token is
/// decided by A's policy, which sees `context.attenuo_tenant = "alpha"`; the same policy text
/// in B denies B's own token, since B's context names B.
#[tokio::test]
async fn authzen_a_token_or_chain_of_one_tenant_is_unknown_at_another() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let (alpha, beta) = (tenant(&state, "alpha").await, tenant(&state, "beta").await);
    let (a_root, _) = mint_root(&state, &alpha);
    let (b_root, _) = mint_root(&state, &beta);

    let a = send(
        &app,
        "POST",
        "/t/alpha/access/v1/evaluation",
        &[("authorization", &bearer(&a_root))],
        Some(authzen_body("read_file")),
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    assert_eq!(a.json()["decision"], true, "{:?}", a.json());
    let b = send(
        &app,
        "POST",
        "/t/beta/access/v1/evaluation",
        &[("authorization", &bearer(&b_root))],
        Some(authzen_body("read_file")),
    )
    .await;
    assert_eq!(b.status, StatusCode::OK, "{:?}", b.json());
    assert_eq!(b.json()["decision"], false, "beta's context names beta");

    for path in [
        "/t/beta/access/v1/evaluation",
        "/t/beta/access/v1/search/action",
        "/access/v1/evaluation",
    ] {
        let body = if path.ends_with("action") {
            json!({"subject": {"type": "agent", "id": ""},
                   "resource": {"type": "mcp_server", "id": "github"}})
        } else {
            authzen_body("read_file")
        };
        let x = send(
            &app,
            "POST",
            path,
            &[("authorization", &bearer(&a_root))],
            Some(body),
        )
        .await;
        assert_eq!(x.status, StatusCode::UNAUTHORIZED, "{path}: {:?}", x.json());
    }
    let x = send(
        &app,
        "POST",
        "/t/beta/access/v1/evaluations",
        &[("authorization", &bearer(&a_root))],
        Some(json!({"evaluations": [authzen_body("read_file")]})),
    )
    .await;
    assert_eq!(x.status, StatusCode::UNAUTHORIZED, "{:?}", x.json());

    // A's chain, unsigned.
    let chain = alpha
        .keys()
        .verifier
        .verify(&a_root, state.now())
        .unwrap()
        .chain;
    let call = ToolCall::new("github", "read_file", json!({"repo": "alice/site"}));
    let unsigned = |pep_tenant: &str| {
        let mut body =
            serde_json::to_value(attenuo_policy::authzen::to_request(&chain, &call)).unwrap();
        body["pep_id"] = json!("gate");
        body["pep_secret"] = json!(secret(pep_tenant, "gate"));
        body
    };
    let at_a = send(
        &app,
        "POST",
        "/t/alpha/access/v1/evaluation",
        &[],
        Some(unsigned("alpha")),
    )
    .await;
    assert_eq!(at_a.status, StatusCode::OK, "{:?}", at_a.json());
    assert_eq!(at_a.json()["decision"], true);
    let a_pep_at_b = send(
        &app,
        "POST",
        "/t/beta/access/v1/evaluation",
        &[],
        Some(unsigned("alpha")),
    )
    .await;
    assert_eq!(
        a_pep_at_b.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        a_pep_at_b.json()
    );
    let b_pep_at_b = send(
        &app,
        "POST",
        "/t/beta/access/v1/evaluation",
        &[],
        Some(unsigned("beta")),
    )
    .await;
    assert_eq!(
        b_pep_at_b.status,
        StatusCode::FORBIDDEN,
        "{:?}",
        b_pep_at_b.json()
    );
    assert_eq!(b_pep_at_b.json()["error"], "chain_not_issued");
    let at_default = send(
        &app,
        "POST",
        "/access/v1/evaluation",
        &[],
        Some(unsigned("default")),
    )
    .await;
    assert_eq!(
        at_default.status,
        StatusCode::FORBIDDEN,
        "{:?}",
        at_default.json()
    );
}

/// `/t/{tenant}/approvals/{id}`: A's approval, made by A's policy, is `404` at B's, with A's
/// token and with B's own; at A, A's token reads it.
#[tokio::test]
async fn approvals_an_approval_of_one_tenant_is_unknown_at_another() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let (alpha, beta) = (tenant(&state, "alpha").await, tenant(&state, "beta").await);
    let (a_root, _) = mint_root(&state, &alpha);
    let (b_root, _) = mint_root(&state, &beta);
    let asked = send(
        &app,
        "POST",
        "/t/alpha/access/v1/evaluation",
        &[("authorization", &bearer(&a_root))],
        Some(authzen_body("delete_repo")),
    )
    .await;
    assert_eq!(asked.status, StatusCode::OK, "{:?}", asked.json());
    let id = asked.json()["context"]["approval_id"]
        .as_str()
        .unwrap_or_else(|| panic!("an approval: {:?}", asked.json()))
        .to_owned();
    let mine = send(
        &app,
        "GET",
        &format!("/t/alpha/approvals/{id}"),
        &[("authorization", &bearer(&a_root))],
        None,
    )
    .await;
    assert_eq!(mine.status, StatusCode::OK, "{:?}", mine.json());
    for (path, token) in [
        (format!("/t/beta/approvals/{id}"), &a_root),
        (format!("/t/beta/approvals/{id}"), &b_root),
        (format!("/approvals/{id}"), &a_root),
    ] {
        let auth = [("authorization", bearer(token))];
        let auth: Vec<(&str, &str)> = auth.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let x = send(&app, "GET", &path, &auth, None).await;
        assert_eq!(
            x.status,
            StatusCode::NOT_FOUND,
            "GET {path}: {:?}",
            x.json()
        );
        assert!(
            !String::from_utf8_lossy(&x.bytes).contains("alpha"),
            "{path}"
        );
        // A decision there is refused (a delegation token never decides) and names nothing of
        // A's; the approval stays pending at A.
        let body = Some(json!({"decision": "decline"}));
        let x = send(&app, "POST", &path, &auth, body).await;
        assert!(x.status.is_client_error(), "POST {path}: {:?}", x.json());
        assert!(
            !String::from_utf8_lossy(&x.bytes).contains("alpha"),
            "{path}"
        );
    }
    let again = send(
        &app,
        "GET",
        &format!("/t/alpha/approvals/{id}"),
        &[("authorization", &bearer(&a_root))],
        None,
    )
    .await;
    assert_eq!(again.json(), mine.json(), "still pending, unchanged");
}

/// A token of A bound to a DPoP key needs a proof for A's own URL on A's AuthZEN and approval
/// routes: a proof made for the unprefixed URL (the default tenant's) is refused there.
#[tokio::test]
async fn a_dpop_bound_token_needs_a_proof_for_the_tenants_url_on_authzen_and_approvals() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let key = attenuo_token::dpop::DpopKey::generate().unwrap();
    let cnf = attenuo_token::dpop::Confirmation::jkt(key.thumbprint());
    let (bound, _) = mint_bound_root(&state, &alpha, Some(cnf));
    let now = state.now();
    let auth = format!("DPoP {bound}");
    let eval = "/access/v1/evaluation";
    let wrong = key.proof("POST", &format!("{PUBLIC}{eval}"), Some(&bound), now);
    let a = send(
        &app,
        "POST",
        &format!("/t/alpha{eval}"),
        &[("authorization", &auth), ("dpop", &wrong)],
        Some(authzen_body("delete_repo")),
    )
    .await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{:?}", a.json());
    let right = key.proof(
        "POST",
        &format!("{PUBLIC}/t/alpha{eval}"),
        Some(&bound),
        now,
    );
    let asked = send(
        &app,
        "POST",
        &format!("/t/alpha{eval}"),
        &[("authorization", &auth), ("dpop", &right)],
        Some(authzen_body("delete_repo")),
    )
    .await;
    assert_eq!(asked.status, StatusCode::OK, "{:?}", asked.json());
    let id = asked.json()["context"]["approval_id"]
        .as_str()
        .unwrap_or_else(|| panic!("an approval: {:?}", asked.json()))
        .to_owned();
    let path = format!("/approvals/{id}");
    let wrong = key.proof("GET", &format!("{PUBLIC}{path}"), Some(&bound), now);
    let a = send(
        &app,
        "GET",
        &format!("/t/alpha{path}"),
        &[("authorization", &auth), ("dpop", &wrong)],
        None,
    )
    .await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{:?}", a.json());
    let right = key.proof("GET", &format!("{PUBLIC}/t/alpha{path}"), Some(&bound), now);
    let a = send(
        &app,
        "GET",
        &format!("/t/alpha{path}"),
        &[("authorization", &auth), ("dpop", &right)],
        None,
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
}

/// Every string in `v` that is a URL.
fn urls(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) if s.starts_with("http") => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| urls(x, out)),
        Value::Object(o) => o.values().for_each(|x| urls(x, out)),
        _ => {}
    }
}

/// A's JWKS holds A's keys only; A's discovery documents (RFC 8414, RFC 9728, AuthZEN) are
/// served at the well-known path with A's path after it, and every URL in them is A's: none is
/// B's or the default's.
#[tokio::test]
async fn jwks_and_discovery_of_a_tenant_name_only_its_own_urls_and_keys() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let beta = tenant(&state, "beta").await;
    let jwks = send(&app, "GET", "/t/alpha/.well-known/jwks.json", &[], None).await;
    assert_eq!(jwks.status, StatusCode::OK);
    assert_eq!(jwks.json(), alpha.keys().audit_jwks);
    let kids = |v: &Value| -> Vec<String> {
        v["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap().to_owned())
            .collect()
    };
    let default_jwks = send(&app, "GET", "/.well-known/jwks.json", &[], None).await;
    for kid in kids(&jwks.json()) {
        assert!(!kids(&beta.keys().audit_jwks).contains(&kid));
        assert!(!kids(&default_jwks.json()).contains(&kid));
    }
    // No delegated key signs a token, for the tenant or the default one.
    for prefix in ["/t/alpha", ""] {
        let path = format!("{prefix}/.well-known/attenuo-key-certificates.json");
        let answer = send(&app, "GET", &path, &[], None).await;
        assert_eq!(answer.status, StatusCode::OK, "{path}");
        assert_eq!(
            answer.json(),
            json!({ "format": "attenuo-key-certificates-v1", "certificates": [] })
        );
        // The keys of the audit log are those of the tokens, each tenant's its own.
        let jwks = format!("{prefix}/.well-known/jwks.json");
        let set = send(&app, "GET", &jwks, &[], None).await;
        let path = format!("{prefix}/.well-known/attenuo-audit-keys.json");
        let answer = send(&app, "GET", &path, &[], None).await;
        assert_eq!(answer.status, StatusCode::OK, "{path}");
        assert_eq!(
            answer.json(),
            json!({
                "format": "attenuo-audit-keys-v1",
                "keys": set.json()["keys"],
                "authorities": [],
            })
        );
    }

    let mine = format!("{PUBLIC}/t/alpha");
    let docs = [
        "/.well-known/oauth-authorization-server/t/alpha",
        "/.well-known/oauth-protected-resource/t/alpha",
        "/.well-known/oauth-protected-resource/t/alpha/mcp/github",
        "/.well-known/authzen-configuration/t/alpha",
    ];
    for path in docs {
        let a = send(&app, "GET", path, &[], None).await;
        assert_eq!(a.status, StatusCode::OK, "{path}");
        let mut found = Vec::new();
        urls(&a.json(), &mut found);
        assert!(!found.is_empty(), "{path}");
        for url in &found {
            assert!(
                url == &mine || url.starts_with(&format!("{mine}/")),
                "{path}: {url} is not under {mine}"
            );
            assert!(!url.contains("/t/beta"), "{path}: {url}");
        }
    }
    let asm = send(&app, "GET", docs[0], &[], None).await.json();
    assert_eq!(asm["issuer"], mine);
    assert_eq!(asm["token_endpoint"], format!("{mine}/token"));
    assert_eq!(asm["jwks_uri"], format!("{mine}/.well-known/jwks.json"));
    let prm = send(&app, "GET", docs[2], &[], None).await.json();
    assert_eq!(prm["resource"], format!("{mine}/mcp/github"));
    assert_eq!(prm["authorization_servers"], json!([mine]));
    let pdp = send(&app, "GET", docs[3], &[], None).await.json();
    assert_eq!(pdp["policy_decision_point"], mine);
    // An upstream the tenant does not have is a plain unknown path.
    let other = send(
        &app,
        "GET",
        "/.well-known/oauth-protected-resource/t/alpha/mcp/nothere",
        &[],
        None,
    )
    .await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
    assert!(other.bytes.is_empty());

    // The default's documents are as before: no prefix, its own issuer.
    let d = send(
        &app,
        "GET",
        "/.well-known/oauth-authorization-server",
        &[],
        None,
    )
    .await
    .json();
    assert_eq!(d["issuer"], PUBLIC);
    assert_eq!(d["token_endpoint"], format!("{PUBLIC}/token"));
    let d = send(&app, "GET", "/.well-known/authzen-configuration", &[], None)
        .await
        .json();
    assert_eq!(d["policy_decision_point"], PUBLIC);
}

/// The error bodies of A's routes name no URL of B or of the default.
#[tokio::test]
async fn the_error_bodies_of_a_tenant_name_no_other_tenant() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let beta = tenant(&state, "beta").await;
    let (b_root, _) = mint_root(&state, &beta);
    let key = attenuo_token::dpop::DpopKey::generate().unwrap();
    let proof = key.proof("POST", &format!("{PUBLIC}/t/beta/token"), None, state.now());
    for (path, headers, body) in [
        ("/t/alpha/token", vec![], json!({})),
        (
            "/t/alpha/token",
            vec![("dpop", proof.as_str())],
            exchange_body(&b_root, &secret("beta", "coder")),
        ),
        ("/t/alpha/token/renew", vec![], json!({})),
        (
            "/t/alpha/access/v1/evaluation",
            vec![],
            authzen_body("read_file"),
        ),
    ] {
        let auth = bearer(&b_root);
        let mut h = headers.clone();
        h.push(("authorization", auth.as_str()));
        let a = send(&app, "POST", path, &h, Some(body)).await;
        assert!(a.status.is_client_error(), "{path}: {}", a.status);
        let text = String::from_utf8_lossy(&a.bytes);
        assert!(!text.contains("beta"), "{path}: {text}");
        assert!(!text.contains(PUBLIC), "{path}: {text}");
    }
}

/// A tenant's state is built once, and again after its files changed (a tenants reload) or its
/// keys entry was made anew; a disabled tenant's routes answer `tenant_unknown` at once.
#[tokio::test]
async fn a_tenants_state_follows_its_spec_and_keys() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let first = tenant(&state, "alpha").await;
    let again = tenant(&state, "alpha").await;
    assert!(Arc::ptr_eq(&first, &again), "built once");

    // Disable alpha by a tenants reload.
    let dir = f
        .config
        .tenancy
        .as_ref()
        .unwrap()
        .directory
        .clone()
        .unwrap()
        .join("alpha");
    let file = dir.join(crate::tenancy::spec::TENANT_FILE);
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, format!("enabled = false\n{text}")).unwrap();
    reload(&state).await;
    let a = send(&app, "GET", "/t/alpha/.well-known/jwks.json", &[], None).await;
    assert_eq!(a.code(), "tenant_unknown");

    // Enabled again with other files: a new state (and, as PR 7 does, its keys read anew).
    std::fs::write(&file, format!("display_name = \"Alpha\"\n{text}")).unwrap();
    reload(&state).await;
    let after = tenant(&state, "alpha").await;
    assert!(!Arc::ptr_eq(&first, &after));
    let a = send(&app, "GET", "/t/alpha/.well-known/jwks.json", &[], None).await;
    assert_eq!(a.status, StatusCode::OK);
    assert_eq!(a.json(), after.keys().audit_jwks);
}

/// `POST /admin/tenants/reload`, as the platform admin.
async fn reload(state: &Arc<AppState>) {
    let _changed = crate::tenancy::admin::reload_tenants(
        axum::extract::State(state.clone()),
        axum::Extension(crate::takeover::who()),
    )
    .await
    .unwrap();
}

/// A handler that takes the tenant from its context, mounted under a tenant's prefix without
/// the tenants' dispatch, refuses with `404 tenant_unknown`: it is never served as the default
/// tenant. Unprefixed, it is the default tenant's.
#[tokio::test]
async fn a_tenant_path_that_skipped_the_dispatch_is_never_the_default_tenants() {
    let f = Fixture::new();
    let (_, state) = f.server();
    async fn probe(tenant: crate::tenant::TenantCtx) -> String {
        tenant.id().as_str().to_owned()
    }
    let app: axum::Router = axum::Router::new()
        .route("/t/{tenant}/probe", axum::routing::get(probe))
        .route(
            "/.well-known/authzen-configuration/t/{tenant}",
            axum::routing::get(probe),
        )
        .route("/probe", axum::routing::get(probe))
        .with_state(state.clone());
    for path in [
        "/t/alpha/probe",
        "/.well-known/authzen-configuration/t/alpha",
    ] {
        let a = send(&app, "GET", path, &[], None).await;
        assert_eq!(a.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(a.code(), "tenant_unknown", "{path}");
    }
    let a = send(&app, "GET", "/probe", &[], None).await;
    assert_eq!(a.status, StatusCode::OK);
    assert_eq!(a.bytes, b"default");
}

/// Set the hook every build of a tenant's state calls ([`crate::tenant::TenantRegistry::build_hook`]).
fn set_hook(state: &AppState, hook: impl Fn(&str) + Send + Sync + 'static) {
    *state.tenants().build_hook.lock().unwrap() = Some(Arc::new(hook));
}

/// How many builds of a tenant's state started.
fn builds(state: &AppState) -> usize {
    state
        .tenants()
        .builds
        .load(std::sync::atomic::Ordering::SeqCst)
}

/// The decision of an AuthZEN evaluation of `tool` at `tenant` with `token`.
async fn decide(app: &axum::Router, tenant: &str, token: &str, tool: &str) -> Value {
    let a = send(
        app,
        "POST",
        &format!("/t/{tenant}/access/v1/evaluation"),
        &[("authorization", &bearer(token))],
        Some(authzen_body(tool)),
    )
    .await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    a.json()
}

/// A tenant's holds (a lease and an approval held after an undo that failed) outlive a rebuild
/// of its state: after a change of its tenant file and a tenants reload, the new state still
/// refuses both over HTTP, and `/readyz` says the undo failed without naming the tenant.
#[tokio::test]
async fn the_holds_of_a_tenant_outlive_a_rebuild_of_its_state() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let first = tenant(&state, "alpha").await;
    let (held, lease) = mint_root(&state, &first);
    let (asker, _) = mint_root(&state, &first);
    let ask = |app: axum::Router, token: String| async move {
        decide(&app, "alpha", &token, "delete_repo").await["context"]["approval_id"]
            .as_str()
            .map(str::to_owned)
    };
    let id = ask(app.clone(), asker.clone()).await.expect("an approval");
    assert_eq!(
        ask(app.clone(), asker.clone()).await.as_deref(),
        Some(id.as_str()),
        "a second call joins the pending approval"
    );
    let ready = || async {
        let a = send(&app, "GET", "/readyz", &[], None).await;
        (a.json(), String::from_utf8(a.bytes).unwrap())
    };
    assert!(ready().await.0["checks"].get("undo").is_none());

    let now = state.now();
    let until = now + time::Duration::hours(1);
    first
        .pipeline
        .quarantine()
        .hold_unrevoked(&lease, until, now);
    first
        .pipeline
        .quarantine()
        .hold_approval(&id, until, true, now);

    f.edit_tenant("alpha", |t| format!("display_name = \"Alpha\"\n{t}"));
    reload(&state).await;
    let after = tenant(&state, "alpha").await;
    assert!(!Arc::ptr_eq(&first, &after), "a new state");
    let q = after.pipeline.quarantine();
    assert!(q.lease_held(&lease, state.now()));
    assert!(q.approval_held(&id, state.now()));

    // Over HTTP, at the new state: the held lease is refused, an unheld one of the same tenant
    // is served, and the held approval is not joined.
    assert_eq!(
        decide(&app, "alpha", &held, "read_file").await["decision"],
        false
    );
    assert_eq!(
        decide(&app, "alpha", &asker, "read_file").await["decision"],
        true
    );
    assert_eq!(ask(app.clone(), asker.clone()).await, None);

    let (body, text) = ready().await;
    assert_eq!(body["degraded"], true, "{text}");
    assert_eq!(body["checks"]["undo"], "failed", "{text}");
    for named in ["alpha", "Alpha", &id, lease.0.as_str()] {
        assert!(!text.contains(named), "{text} names {named}");
    }
}

/// A file of a tenant changed after the tenants reload checked it is never built from: the
/// policy file overwritten with a permit-all, or the catalog changed, leaves the tenant at
/// `tenant_unknown` (logged and counted), never served from the unchecked bytes. A tenants
/// reload checks the new files and puts them in force.
#[tokio::test]
async fn a_file_changed_after_the_reload_checked_it_is_never_built_from() {
    let f = Fixture::new();
    std::fs::write(
        f.tenant_dir("alpha").join("catalog.json"),
        r#"{"github": {}}"#,
    )
    .unwrap();
    f.edit_tenant("alpha", |t| {
        t.replacen(
            "[policy]\n",
            "[policy]\ncatalog_path = \"catalog.json\"\n",
            1,
        )
    });
    let (app, state) = f.server();
    reload(&state).await;

    // beta's policy permits nothing at beta; written over with a permit-all.
    std::fs::write(
        f.tenant_dir("beta").join("policies.cedar"),
        "permit (principal, action, resource);\n",
    )
    .unwrap();
    std::fs::write(
        f.tenant_dir("alpha").join("catalog.json"),
        r#"{"github": {"read_file": {}}}"#,
    )
    .unwrap();
    for name in ["beta", "alpha"] {
        let a = send(
            &app,
            "POST",
            &format!("/t/{name}/access/v1/evaluation"),
            &[("authorization", "Bearer x")],
            Some(authzen_body("read_file")),
        )
        .await;
        assert_eq!(a.status, StatusCode::NOT_FOUND, "{name}: {:?}", a.json());
        assert_eq!(a.code(), "tenant_unknown", "{name}");
    }
    assert_eq!(state.metrics.tenant_builds_failed(), 2);
    assert!(state.tenants().built_names().contains(&"beta".to_owned()));

    // A tenants reload checks them: now in force, the permit-all decides.
    reload(&state).await;
    let beta = tenant(&state, "beta").await;
    let (root, _) = mint_root(&state, &beta);
    assert_eq!(
        decide(&app, "beta", &root, "read_file").await["decision"],
        true
    );
    let _alpha = tenant(&state, "alpha").await;
}

/// A build reads each file once and builds from those bytes only: a policy file written over
/// with a permit-all right after the build checked it is not what the state decides by.
#[tokio::test]
async fn a_build_uses_only_the_bytes_it_checked() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let file = f.tenant_dir("beta").join("policies.cedar");
    set_hook(&state, move |at| {
        if at == "checked:beta" {
            std::fs::write(&file, "permit (principal, action, resource);\n").unwrap();
        }
    });
    let beta = tenant(&state, "beta").await;
    let on_disk = std::fs::read_to_string(f.tenant_dir("beta").join("policies.cedar")).unwrap();
    assert!(on_disk.starts_with("permit (principal"), "the hook ran");
    let (root, _) = mint_root(&state, &beta);
    assert_eq!(
        decide(&app, "beta", &root, "read_file").await["decision"],
        false
    );
}

/// A failed build is kept for a wait on the server's clock: 5 s, doubling up to 60 s. Inside
/// the wait no request builds again, whatever their number or how many at once; once it has
/// run out the next request does. A tenants reload or a keys reload, with nothing changed,
/// ends the wait at once.
#[tokio::test]
async fn a_failed_build_is_tried_again_after_a_wait_that_doubles() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    let f = Fixture::new();
    let clock = attenuo_core::clock::ManualClock::new();
    let (app, state) = f.server_on(clock.clone() as Arc<dyn attenuo_core::Clock>);
    let fail = Arc::new(AtomicBool::new(true));
    let failing = Arc::clone(&fail);
    set_hook(&state, move |at| {
        if at == "checked:alpha" && failing.load(Ordering::SeqCst) {
            panic!("a build that fails");
        }
    });
    let get = || send(&app, "GET", "/t/alpha/.well-known/jwks.json", &[], None);
    let unknown = |a: Answer| assert_eq!(a.code(), "tenant_unknown");

    // Many requests at once, then one after another: one build.
    for a in futures_util::future::join_all((0..16).map(|_| get())).await {
        unknown(a);
    }
    for _ in 0..16 {
        unknown(get().await);
    }
    assert_eq!(builds(&state), 1);

    // The waits: 5, 10, 20, 40, 60, 60 s.
    let mut expected = 1;
    for wait in [5, 10, 20, 40, 60, 60] {
        clock.advance(Duration::from_secs(wait - 1));
        unknown(get().await);
        assert_eq!(builds(&state), expected, "before {wait} s");
        clock.advance(Duration::from_secs(1));
        unknown(get().await);
        unknown(get().await);
        expected += 1;
        assert_eq!(builds(&state), expected, "after {wait} s");
    }

    // A tenants reload, with nothing changed: tried again at once (and the wait starts at 5 s).
    reload(&state).await;
    unknown(get().await);
    expected += 1;
    assert_eq!(builds(&state), expected, "after a tenants reload");
    clock.advance(Duration::from_secs(5));
    unknown(get().await);
    expected += 1;
    assert_eq!(builds(&state), expected, "the wait started again at 5 s");

    // A keys reload of the tenant, with the same keys: tried again at once.
    crate::tenancy::key_reload::reload_tenant_keys(
        &state,
        "alpha",
        crate::operators::AdminIdentity::legacy(),
        Default::default(),
    )
    .await
    .unwrap();
    fail.store(false, Ordering::SeqCst);
    let a = get().await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    assert_eq!(builds(&state), expected + 1, "after a keys reload");
    assert_eq!(state.metrics.tenant_builds_failed(), expected as u64);
}

/// The build runs in a task of its own: a first request that goes away mid-build neither
/// cancels nor repeats it, and the next request gets its result. The build keeps the place of the
/// request that started it.
#[tokio::test]
async fn a_build_whose_requester_goes_away_runs_once() {
    let f = Fixture::new();
    let (_, state) = f.server();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let go_rx = std::sync::Mutex::new(go_rx);
    set_hook(&state, move |at| {
        if at == "alpha" {
            let _ = entered_tx.send(());
            // Until the test lets it go: the sender dropped.
            let _ = go_rx.lock().unwrap().recv();
        }
    });
    let id = attenuo_core::TenantId::parse("alpha").unwrap();
    let place = Arc::new(());
    let first = {
        let (state, id) = (Arc::clone(&state), id.clone());
        let place = Arc::clone(&place);
        let request = async move { super::resolve(&state, &id).await };
        tokio::spawn(crate::place::holding(place, request))
    };
    tokio::task::spawn_blocking(move || entered_rx.recv().unwrap())
        .await
        .unwrap();
    first.abort();
    assert!(first.await.is_err_and(|e| e.is_cancelled()));
    assert_eq!(Arc::strong_count(&place), 2);
    drop(go_tx);
    assert!(super::resolve(&state, &id).await.is_some());
    // The task ends right after its result is there.
    let given_back = async {
        while Arc::strong_count(&place) > 1 {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    };
    let in_time = std::time::Duration::from_secs(20);
    tokio::time::timeout(in_time, given_back).await.unwrap();
    assert_eq!(builds(&state), 1);
    assert_eq!(state.tenants().built_names(), vec!["alpha".to_owned()]);
}

/// A build that panics is a failed build: the tenant answers `tenant_unknown`, the failure is
/// counted, and the next requests inside the wait build nothing. Other tenants are served.
#[tokio::test]
async fn a_build_that_panics_is_a_failed_build() {
    let f = Fixture::new();
    let (app, state) = f.server();
    set_hook(&state, |at| {
        if at == "alpha" {
            panic!("a build that panics");
        }
    });
    for _ in 0..5 {
        let a = send(&app, "GET", "/t/alpha/.well-known/jwks.json", &[], None).await;
        assert_eq!(a.status, StatusCode::NOT_FOUND);
        assert_eq!(a.code(), "tenant_unknown");
    }
    assert_eq!(builds(&state), 1);
    assert_eq!(state.metrics.tenant_builds_failed(), 1);
    let b = send(&app, "GET", "/t/beta/.well-known/jwks.json", &[], None).await;
    assert_eq!(b.status, StatusCode::OK);
}

/// The per-agent token rate limit is kept per tenant and agent: with one request a minute,
/// `coder` of `alpha`, of `beta` and of the default each get theirs, and only `alpha`'s second
/// is refused.
#[tokio::test]
async fn the_token_rate_limit_is_kept_per_tenant_and_agent() {
    let mut f = Fixture::new();
    f.config.limits.token_requests_per_minute = 1;
    let (app, state) = f.server();
    let mut roots = Vec::new();
    for name in ["alpha", "beta", "default"] {
        let t = tenant(&state, name).await;
        roots.push((name, mint_root(&state, &t).0));
    }
    let exchange = |name: &'static str, root: String| {
        let path = if name == "default" {
            "/token".to_owned()
        } else {
            format!("/t/{name}/token")
        };
        let app = app.clone();
        async move {
            send(
                &app,
                "POST",
                &path,
                &[],
                Some(exchange_body(&root, &secret(name, "coder"))),
            )
            .await
        }
    };
    for (name, root) in &roots {
        let a = exchange(name, root.clone()).await;
        assert_eq!(a.status, StatusCode::OK, "{name}: {:?}", a.json());
    }
    let again = exchange("alpha", roots[0].1.clone()).await;
    assert_eq!(
        again.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{:?}",
        again.json()
    );
}

/// A tenant that holds its share of replay markers (its `[limits] replay_capacity`) is refused
/// alone: its next exchange is `503` `replay_cache_full`, the answer a full store gives, which
/// names no tenant and no count; `beta` and the default tenant still exchange. The refusal is
/// counted under `alpha`'s label only.
#[tokio::test]
async fn a_tenant_at_its_replay_share_is_refused_alone() {
    let f = Fixture::new();
    f.edit_tenant("alpha", |t| format!("{t}[limits]\nreplay_capacity = 2\n"));
    let (app, state) = f.server();
    let exchange = |name: &'static str, root: String| {
        let path = if name == "default" {
            "/token".to_owned()
        } else {
            format!("/t/{name}/token")
        };
        let app = app.clone();
        async move {
            send(
                &app,
                "POST",
                &path,
                &[],
                Some(exchange_body(&root, &secret(name, "coder"))),
            )
            .await
        }
    };
    let alpha = tenant(&state, "alpha").await;
    for _ in 0..2 {
        let a = exchange("alpha", mint_root(&state, &alpha).0).await;
        assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    }
    assert_eq!(state.replay.share_held("alpha", state.now()), Some(2));
    let full = exchange("alpha", mint_root(&state, &alpha).0).await;
    assert_eq!(
        full.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{:?}",
        full.json()
    );
    let body = full.json();
    assert_eq!(body["error"], "temporarily_unavailable");
    assert_eq!(body["error_description"], "replay_cache_full");
    let text = String::from_utf8_lossy(&full.bytes);
    assert!(!text.contains("alpha") && !text.contains('2'), "{text}");
    assert_eq!(state.replay.share_held("alpha", state.now()), Some(2));
    for name in ["beta", "default"] {
        let t = tenant(&state, name).await;
        let a = exchange(name, mint_root(&state, &t).0).await;
        assert_eq!(a.status, StatusCode::OK, "{name}: {:?}", a.json());
    }
    let m = state.metrics.render();
    assert!(
        m.contains("attenuo_tenant_replay_refused_total{tenant=\"alpha\"} 1\n"),
        "{m}"
    );
    assert!(
        m.contains("attenuo_tenant_replay_refused_total{tenant=\"beta\"} 0\n"),
        "{m}"
    );
}

/// A path under a tenant's prefix that is not one of its routes is a plain `404` with an empty
/// body, as any unknown path, even where the handlers' router has a route for the rest of it:
/// `/t/alpha/.well-known/oauth-authorization-server` is not the tenant's metadata, and a path
/// below a tenant's MCP endpoint is not its MCP endpoint.
#[tokio::test]
async fn a_catch_all_path_of_a_tenant_serves_nothing() {
    let f = Fixture::new();
    let (app, _state) = f.server();
    let unknown = send(&app, "GET", "/no/such/path", &[], None).await;
    for path in [
        "/t/alpha/.well-known/oauth-authorization-server",
        "/t/alpha/.well-known/oauth-protected-resource",
        "/t/alpha/.well-known/oauth-protected-resource/mcp/github",
        "/t/alpha/.well-known/authzen-configuration",
        // The MCP proxy serves `/t/alpha/mcp/{server}` only, as the default tenant's serves
        // `/mcp/{server}` only.
        "/t/alpha/mcp",
        "/t/alpha/mcp/github/more",
        "/t/alpha/ext-authz/v1/mcp",
        "/t/alpha/ext-authz/v1/mcp/github/more",
        "/t/alpha",
        "/t/alpha/",
        "/t/alpha/anything/else",
    ] {
        let a = send(&app, "GET", path, &[], None).await;
        assert_eq!(a.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(a.bytes, unknown.bytes, "{path}: {:?}", a.json());
        assert!(a.bytes.is_empty(), "{path}");
    }
    let a = send(
        &app,
        "POST",
        "/t/alpha/approvals",
        &[],
        Some(json!({"decision": "approve"})),
    )
    .await;
    assert_eq!(a.status, StatusCode::NOT_FOUND);
    assert!(a.bytes.is_empty());
}

/// A change of a tenant's file alone (it stays enabled, its keys entry the same) builds a new
/// state at the next request after the tenants reload.
#[tokio::test]
async fn a_change_of_the_tenant_file_alone_builds_a_new_state() {
    let f = Fixture::new();
    let (app, state) = f.server();
    let id = attenuo_core::TenantId::parse("alpha").unwrap();
    let first = tenant(&state, "alpha").await;
    let (_, keys_before) = state.tenants().routable(&id).unwrap();
    f.edit_tenant("alpha", |t| format!("display_name = \"Alpha\"\n{t}"));
    reload(&state).await;
    let (_, keys_after) = state.tenants().routable(&id).unwrap();
    assert!(
        Arc::ptr_eq(&keys_before, &keys_after),
        "the same keys entry"
    );
    let after = tenant(&state, "alpha").await;
    assert!(!Arc::ptr_eq(&first, &after), "a new state for the new spec");
    let a = send(&app, "GET", "/t/alpha/.well-known/jwks.json", &[], None).await;
    assert_eq!(a.status, StatusCode::OK);
}

/// A tenant's IdP key fetch reaches only what `[tenancy] egress_allow` allows, at the route:
/// the discovery document is on an allowed loopback address and names a `jwks_uri` on another
/// one outside the list; an ID token presented at the tenant's token endpoint is refused, and
/// the key server never sees a request.
#[tokio::test]
async fn a_tenants_idp_key_fetch_reaches_only_what_egress_allows() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    if !attenuo_proxy::testing::second_loopback_available([127, 0, 0, 2].into()) {
        return;
    }
    let keys_hits = Arc::new(AtomicUsize::new(0));
    let hits = Arc::clone(&keys_hits);
    let keys_listener = tokio::net::TcpListener::bind("127.0.0.2:0").await.unwrap();
    let keys_base = format!("http://{}", keys_listener.local_addr().unwrap());
    let keys_app = axum::Router::new().fallback(move || {
        hits.fetch_add(1, Ordering::SeqCst);
        async { axum::Json(json!({"keys": []})) }
    });
    tokio::spawn(async move { axum::serve(keys_listener, keys_app).await });

    let disc_hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&disc_hits);
    let disc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", disc_listener.local_addr().unwrap());
    let doc = json!({"issuer": issuer, "jwks_uri": format!("{keys_base}/jwks")});
    let disc_app = axum::Router::new().route(
        "/.well-known/openid-configuration",
        axum::routing::get(move || {
            seen.fetch_add(1, Ordering::SeqCst);
            let doc = doc.clone();
            async move { axum::Json(doc) }
        }),
    );
    tokio::spawn(async move { axum::serve(disc_listener, disc_app).await });

    let mut f = Fixture::new();
    if let Some(t) = f.config.tenancy.as_mut() {
        t.egress_allow.push("127.0.0.1/32".into());
    }
    f.edit_tenant("alpha", |t| {
        t.replace(
            "[[idps]]\nissuer = \"https://idp.example\"\njwks_url = \"https://idp.example/jwks\"\n",
            &format!("[[idps]]\nissuer = \"{issuer}\"\nallowed_algs = [\"EdDSA\", \"ES256\"]\n"),
        )
    });
    let (app, state) = f.server();
    let _alpha = tenant(&state, "alpha").await;

    let key = attenuo_token::dpop::DpopKey::generate().unwrap();
    let now = state.now().unix_timestamp();
    let id_token = key.sign_jws(
        &json!({"alg": key.alg(), "typ": "JWT", "kid": "k1"}),
        &json!({"iss": issuer, "sub": "alice", "aud": "coder",
                "iat": now, "exp": now + 300}),
    );
    let mut body = exchange_body(&id_token, &secret("alpha", "coder"));
    body["subject_token_type"] = json!("urn:ietf:params:oauth:token-type:id_token");
    let a = send(&app, "POST", "/t/alpha/token", &[], Some(body)).await;
    assert_eq!(a.code(), "jwks_unavailable", "{}: {:?}", a.status, a.json());
    assert!(
        disc_hits.load(Ordering::SeqCst) > 0,
        "the discovery document was fetched"
    );
    assert_eq!(
        keys_hits.load(Ordering::SeqCst),
        0,
        "the key server was reached"
    );
}

/// A tenant's entry takes the header `typ` values of its own `token_types`, not those another
/// tenant lists for the same issuer, and a tenants reload changes them.
#[tokio::test]
async fn a_tenants_actor_tokens_have_the_types_its_own_entry_lists() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const WORKLOAD: &str = "https://workload.test";
    let key = attenuo_token::dpop::DpopKey::generate().unwrap();
    let mut jwk = key.public_jwk().clone();
    jwk["kid"] = json!("k1");
    let fetches = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&fetches);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let jwks_url = format!("http://{}/jwks", listener.local_addr().unwrap());
    let keys = axum::Router::new().fallback(move || {
        seen.fetch_add(1, Ordering::SeqCst);
        let keys = json!({ "keys": [jwk] });
        async { axum::Json(keys) }
    });
    tokio::spawn(async move { axum::serve(listener, keys).await });

    let mut f = Fixture::new();
    if let Some(t) = f.config.tenancy.as_mut() {
        t.egress_allow.push("127.0.0.1/32".into());
    }
    let entry = format!(
        "[[actor_trust]]\nissuer = \"{WORKLOAD}\"\njwks_url = \"{jwks_url}\"\n\
         audience = \"attenuo\"\nallowed_algs = [\"EdDSA\", \"ES256\"]\n"
    );
    let listed = "token_types = [\"vendor+jwt\"]\n";
    f.edit_tenant("alpha", |t| format!("{t}{entry}{listed}"));
    f.edit_tenant("beta", |t| format!("{t}{entry}"));
    let (app, state) = f.server();
    // The code of an exchange at `name` with an actor token of the type `typ`; empty when it
    // is accepted.
    let code = |name: &'static str, typ: &'static str| {
        let (app, state, key) = (&app, &state, &key);
        async move {
            let (root, _) = mint_root(state, &*tenant(state, name).await);
            let now = state.now().unix_timestamp();
            let token = key.sign_jws(
                &json!({"alg": key.alg(), "typ": typ, "kid": "k1"}),
                &json!({"iss": WORKLOAD, "sub": "coder", "aud": "attenuo",
                        "jti": uuid::Uuid::new_v4().to_string(), "iat": now, "exp": now + 300}),
            );
            let mut body = exchange_body(&root, "");
            let fields = body.as_object_mut().unwrap();
            fields.remove("client_id");
            fields.remove("client_secret");
            fields.insert("actor_token".into(), token.into());
            fields.insert(
                "actor_token_type".into(),
                fields["subject_token_type"].clone(),
            );
            let a = send(app, "POST", &format!("/t/{name}/token"), &[], Some(body)).await;
            if a.status == StatusCode::OK {
                String::new()
            } else {
                a.code()
            }
        }
    };
    let mismatch = "actor_token_typ_mismatch";
    assert_eq!(code("beta", "vendor+jwt").await, mismatch);
    assert_eq!(code("alpha", "logout+jwt").await, mismatch);
    assert_eq!(fetches.load(Ordering::SeqCst), 0, "a key was fetched");
    assert_eq!(code("alpha", "vendor+jwt").await, "");
    assert_eq!(code("beta", "JWT").await, "");

    f.edit_tenant("alpha", |t| t.replace(listed, ""));
    f.edit_tenant("beta", |t| format!("{t}{listed}"));
    reload(&state).await;
    assert_eq!(code("alpha", "vendor+jwt").await, mismatch);
    assert_eq!(code("beta", "vendor+jwt").await, "");
}

/// A tenant whose file names no policy file denies every call (no policy is loaded), even one
/// the other tenants' policy would permit there.
#[tokio::test]
async fn a_tenant_without_policies_denies_every_call() {
    let f = Fixture::new();
    f.edit_tenant("alpha", |t| {
        t.replace("policies_path = \"policies.cedar\"\n", "")
    });
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let (root, _) = mint_root(&state, &alpha);
    for tool in ["read_file", "delete_repo", "anything"] {
        let d = decide(&app, "alpha", &root, tool).await;
        assert_eq!(d["decision"], false, "{tool}: {d:?}");
        assert!(d["context"]["approval_id"].is_null(), "{tool}: {d:?}");
    }
    // (With its policy file, `read_file` with the same token is permitted at `alpha`:
    // `authzen_a_token_or_chain_of_one_tenant_is_unknown_at_another`.)
}

/// The build's task acts as the request that started it was admitted to: it runs under that
/// request's `Scope`, so on Postgres its store calls are fenced to that term.
#[tokio::test]
async fn a_build_runs_under_the_scope_of_the_request_that_started_it() {
    let f = Fixture::new();
    let (_, state) = f.server();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let saw = Arc::clone(&seen);
    set_hook(&state, move |at| {
        saw.lock()
            .unwrap()
            .push((at.to_owned(), crate::cluster::Scope::current()));
    });
    let scope = crate::cluster::Scope::Term { term: 7, epoch: 3 };
    let id = attenuo_core::TenantId::parse("alpha").unwrap();
    let built = crate::cluster::scoped(Some(scope), super::resolve(&state, &id)).await;
    assert!(built.is_some());
    let seen = seen.lock().unwrap().clone();
    // `alpha`, `checked:alpha` and `engine:alpha`.
    assert_eq!(seen.len(), 3, "{seen:?}");
    for (at, s) in seen {
        assert_eq!(s, Some(scope), "{at}");
    }
}

/// A failed build that overlaps a reload does not keep its wait: the failure is stamped with
/// the reloads as the build began, so the next request builds again at once.
#[tokio::test]
async fn a_build_that_fails_while_a_reload_is_made_is_tried_again_at_once() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let f = Fixture::new();
    let clock = attenuo_core::clock::ManualClock::new();
    let (app, state) = f.server_on(clock as Arc<dyn attenuo_core::Clock>);
    let weak = Arc::downgrade(&state);
    let first = AtomicBool::new(true);
    set_hook(&state, move |at| {
        if at == "checked:alpha" && first.swap(false, Ordering::SeqCst) {
            // A reload lands while this build runs, and the build fails.
            weak.upgrade().unwrap().tenants().note_reload();
            panic!("a build that fails during a reload");
        }
    });
    let get = || send(&app, "GET", "/t/alpha/.well-known/jwks.json", &[], None);
    assert_eq!(get().await.code(), "tenant_unknown");
    assert_eq!(builds(&state), 1);
    // No time passes: the reload made during the build lets this request build.
    let a = get().await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    assert_eq!(builds(&state), 2);
}

/// A wall clock that can be stepped back: its monotonic reading is the system's.
#[derive(Debug, Default)]
struct SteppingClock {
    offset_secs: std::sync::Mutex<i64>,
}

impl SteppingClock {
    fn step(&self, secs: i64) {
        *self.offset_secs.lock().unwrap() += secs;
    }
}

impl attenuo_core::Clock for SteppingClock {
    fn now_utc(&self) -> time::OffsetDateTime {
        time::OffsetDateTime::now_utc() + time::Duration::seconds(*self.offset_secs.lock().unwrap())
    }

    fn now(&self) -> std::time::Instant {
        std::time::Instant::now()
    }
}

/// A step back of the clock does not stretch a failed build's wait: a time before the failure
/// ends the wait, so 5 s after a step back of an hour the build is tried again.
#[tokio::test]
async fn a_step_back_of_the_clock_does_not_stretch_the_wait() {
    let f = Fixture::new();
    let clock = Arc::new(SteppingClock::default());
    let (app, state) = f.server_on(clock.clone() as Arc<dyn attenuo_core::Clock>);
    set_hook(&state, |at| {
        if at == "checked:alpha" {
            panic!("a build that fails");
        }
    });
    let get = || send(&app, "GET", "/t/alpha/.well-known/jwks.json", &[], None);
    assert_eq!(get().await.code(), "tenant_unknown");
    assert_eq!(builds(&state), 1);
    get().await;
    assert_eq!(builds(&state), 1, "inside the wait");
    clock.step(-3600);
    clock.step(5);
    assert_eq!(get().await.code(), "tenant_unknown");
    assert_eq!(builds(&state), 2, "the step back ended the wait");
}

/// A self-signed CA (valid since yesterday) for the per-site test: its params, key, PEM and DER.
pub(crate) struct SiteCa {
    params: rcgen::CertificateParams,
    key: rcgen::KeyPair,
    pub(crate) pem: String,
    der: Vec<u8>,
}

impl SiteCa {
    pub(crate) fn new(name: &str, issuer: Option<&SiteCa>) -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(30);
        let cert = match issuer {
            None => params.self_signed(&key).unwrap(),
            Some(i) => params
                .signed_by(&key, &rcgen::Issuer::from_params(&i.params, &i.key))
                .unwrap(),
        };
        Self {
            pem: cert.pem(),
            der: cert.der().to_vec(),
            params,
            key,
        }
    }

    /// An empty CRL of this CA, current now, as PEM.
    pub(crate) fn crl(&self) -> String {
        let now = time::OffsetDateTime::now_utc();
        let der = rcgen::CertificateRevocationListParams {
            this_update: now - time::Duration::hours(1),
            next_update: now + time::Duration::days(1),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: Vec::new(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&rcgen::Issuer::from_params(&self.params, &self.key))
        .unwrap()
        .der()
        .to_vec();
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        format!("-----BEGIN X509 CRL-----\n{b64}\n-----END X509 CRL-----\n")
    }
}

/// Every place a build reads a tenant file takes the bytes the tenants reload checked: with a
/// tenant that sets every file field a build reads (schema, policies, catalog, an IdP's CA, an
/// actor trust entry's CA, an agent's key-fetch CA, a SPIFFE bundle endpoint's CA and a
/// bootstrap bundle, a client CA, a CRL and its issuers, an upstream secret), the hook writes
/// over every one of them right after the build checked them: the files that parse with
/// something that does not, the secret with another secret. The build succeeds, and its state
/// holds what was checked (the policy digest, the CRL set, the credential). A site that read
/// the disk instead would fail the build or hold the other secret.
#[tokio::test]
async fn every_file_a_build_reads_is_the_checked_one() {
    use sha2::Digest as _;
    let mut f = Fixture::new();
    let dir = f.tenant_dir("alpha");
    let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();

    listener_with_client_certificates(&mut f.config, f._tmp.path());
    if let Some(t) = f.config.tenancy.as_mut() {
        t.egress_allow.push("spire.example.org".into());
    }

    let (client_ca, idp_ca, actor_ca, agent_ca, bundle_ca, root) = (
        SiteCa::new("client", None),
        SiteCa::new("idp", None),
        SiteCa::new("actor", None),
        SiteCa::new("agent keys", None),
        SiteCa::new("bundle endpoint", None),
        SiteCa::new("example.org root", None),
    );
    let crl_issuer = SiteCa::new("crl issuer", Some(&client_ca));
    let policy_text = policy("alpha");
    let secret_text = "upstream-secret-value";
    use base64::Engine as _;
    let bundle = json!({
        "keys": [{"use": "x509-svid", "kty": "EC",
                  "x5c": [base64::engine::general_purpose::STANDARD.encode(&root.der)]}],
        "spiffe_sequence": 1,
    });
    let files: Vec<(&str, String)> = vec![
        (
            "schema.cedarschema",
            attenuo_policy::DEFAULT_SCHEMA.to_owned(),
        ),
        (
            "catalog.json",
            r#"{"github": {"read_file": {}}}"#.to_owned(),
        ),
        ("idp-ca.pem", idp_ca.pem.clone()),
        ("actor-ca.pem", actor_ca.pem.clone()),
        ("agent-ca.pem", agent_ca.pem.clone()),
        ("bundle-ca.pem", bundle_ca.pem.clone()),
        ("bootstrap.json", bundle.to_string()),
        ("client-ca.pem", client_ca.pem.clone()),
        ("client.crl", client_ca.crl()),
        ("crl-issuer.pem", crl_issuer.pem.clone()),
    ];
    for (name, text) in &files {
        write(name, text);
    }
    write("upstream.secret", secret_text);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            dir.join("upstream.secret"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    f.edit_tenant("alpha", |t| {
        let t = t
            .replacen(
                "[policy]\n",
                "[policy]\nschema_path = \"schema.cedarschema\"\ncatalog_path = \"catalog.json\"\n",
                1,
            )
            .replacen(
                "jwks_url = \"https://idp.example/jwks\"\n",
                "jwks_url = \"https://idp.example/jwks\"\nca_pem_path = \"idp-ca.pem\"\n",
                1,
            );
        format!(
            "{t}[upstreams.credential]\nkind = \"bearer\"\nsecret_path = \"upstream.secret\"\n\
             [[agents]]\nid = \"keyed\"\njwks_url = \"https://idp.example/agent-keys\"\n\
             ca_pem_path = \"agent-ca.pem\"\n\
             [[agents]]\nid = \"mtls\"\ntls_client_ca_pem_path = \"client-ca.pem\"\n\
             tls_client_auth_san_dns = \"mtls.agents\"\ntls_client_crl_paths = [\"client.crl\"]\n\
             tls_client_crl_issuer_pem_path = \"crl-issuer.pem\"\n\
             [[agents]]\nid = \"web\"\n\
             tls_client_spiffe_bundle_url = \"https://spire.example.org/web\"\n\
             tls_client_auth_san_uri = \"spiffe://example.org/ns/agents/sa/web\"\n\
             tls_client_spiffe_bundle_ca_pem_path = \"bundle-ca.pem\"\n\
             [[agents]]\nid = \"spiffe\"\n\
             tls_client_spiffe_bundle_url = \"https://spire.example.org/spiffe\"\n\
             tls_client_auth_san_uri = \"spiffe://example.org/ns/agents/sa/spiffe\"\n\
             tls_client_spiffe_bundle_profile = \"https_spiffe\"\n\
             tls_client_spiffe_bundle_endpoint_spiffe_id = \"spiffe://example.org/spire/server\"\n\
             tls_client_spiffe_bundle_bootstrap_path = \"bootstrap.json\"\n\
             tls_client_spiffe_bundle_state_path = \"state.json\"\n\
             [[actor_trust]]\nissuer = \"https://idp.example\"\n\
             jwks_url = \"https://idp.example/actor-keys\"\naudience = \"attenuo\"\n\
             ca_pem_path = \"actor-ca.pem\"\n"
        )
    });
    let (app, state) = f.server();
    let spec_files = {
        let id = attenuo_core::TenantId::parse("alpha").unwrap();
        let (spec, _) = state
            .tenants()
            .routable(&id)
            .expect("alpha loaded with every file field");
        spec.files.clone()
    };
    for name in files
        .iter()
        .map(|(n, _)| *n)
        .chain(["upstream.secret", "policies.cedar"])
    {
        assert!(
            spec_files.iter().any(|f| f.name == name),
            "{name} is digested"
        );
    }

    // What is made of the files reads no disk at all, the state file of the bundle endpoint and
    // its directory included: with the tenant's directory gone after the read, or another one in
    // its place whose state file is no state, it loads and its state is built.
    for another in [false, true] {
        let id = attenuo_core::TenantId::parse("alpha").unwrap();
        let (spec, keys) = state.tenants().routable(&id).unwrap();
        let t = state.tenancy().unwrap();
        let cx = t.load_context(state.now(), None);
        let read = crate::tenancy::spec::read(t.directory(), &id, &cx).unwrap();
        let checked = crate::tenancy::runtime::read(&state, &spec).unwrap();
        let away = f._tmp.path().join("away");
        std::fs::rename(&dir, &away).unwrap();
        if another {
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("state.json"), "no state").unwrap();
        }
        let loaded = read.check(&cx).map(|l| l.spec.files);
        let built = crate::tenancy::runtime::build(&state, &spec, &keys, checked).map(drop);
        if another {
            std::fs::remove_dir_all(&dir).unwrap();
        }
        std::fs::rename(&away, &dir).unwrap();
        assert_eq!(loaded.unwrap(), spec.files);
        built.unwrap();
    }

    // Right after the build checked them, every file is written over.
    let over = dir.clone();
    let names: Vec<String> = files.iter().map(|(n, _)| (*n).to_owned()).collect();
    set_hook(&state, move |at| {
        if at == "checked:alpha" {
            for name in names.iter().map(String::as_str).chain(["policies.cedar"]) {
                std::fs::write(over.join(name), "not what was checked\n").unwrap();
            }
            std::fs::write(over.join("upstream.secret"), "another-secret").unwrap();
        }
    });
    let alpha = tenant(&state, "alpha").await;
    assert_eq!(
        std::fs::read_to_string(dir.join("upstream.secret")).unwrap(),
        "another-secret",
        "the hook ran"
    );
    assert_eq!(
        alpha.loaded_policies.snapshot().sha256.as_deref(),
        Some(hex::encode(sha2::Sha256::digest(policy_text.as_bytes())).as_str())
    );
    assert_eq!(alpha.clients.snapshot().crl_sets().count(), 1);
    // Every key source of the state fetches under the tenant's egress rule: the IdP, the
    // actor issuer, the `jwks_url` agent and both SPIFFE bundle sources.
    let clients = alpha.clients.snapshot();
    let sources: Vec<Option<&str>> = alpha
        .idps
        .bound_to()
        .into_iter()
        .chain(alpha.actor_trust.bound_to())
        .chain(clients.bound_to())
        .collect();
    assert_eq!(sources, vec![Some("alpha"); 5]);
    let credential = alpha
        .upstream_credentials
        .get("github")
        .expect("a credential");
    assert!(credential.appears_in(secret_text.as_bytes()));
    assert!(!credential.appears_in(b"another-secret"));
    // (No request here: with `[server.tls]` set the router refuses with `500` a request that
    // did not come over its TLS listener, as one made in a test does not.)
    drop(app);
}

/// A listener of the platform that takes client certificates, as client CA and SPIFFE entries
/// need.
pub(crate) fn listener_with_client_certificates(config: &mut Config, dir: &std::path::Path) {
    let server_ca = SiteCa::new("server", None);
    let server_key = rcgen::KeyPair::generate().unwrap();
    let server_cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(
            &server_key,
            &rcgen::Issuer::from_params(&server_ca.params, &server_ca.key),
        )
        .unwrap();
    let tls_dir = dir.join("tls");
    std::fs::create_dir(&tls_dir).unwrap();
    std::fs::write(tls_dir.join("cert.pem"), server_cert.pem()).unwrap();
    std::fs::write(tls_dir.join("key.pem"), server_key.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            tls_dir.join("key.pem"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    config.server.tls = Some(crate::config::ServerTlsSection {
        cert_pem_path: tls_dir.join("cert.pem"),
        key_pem_path: tls_dir.join("key.pem"),
        client_certificates: crate::config::ClientCertificates::Optional,
        key_exchange: crate::config::KeyExchange::default(),
    });
}

/// `alpha` with a SPIFFE bundle source that is checked by a bundle of its own, and a state file
/// that is not used: it was written with another bootstrap file. With the tenant's directory.
fn with_a_stale_state_file() -> (Fixture, std::path::PathBuf) {
    use base64::Engine as _;
    let mut f = Fixture::new();
    if let Some(t) = f.config.tenancy.as_mut() {
        t.egress_allow.push("spire.example.org".into());
    }
    listener_with_client_certificates(&mut f.config, f._tmp.path());
    let root = SiteCa::new("example.org root", None);
    let x5c = base64::engine::general_purpose::STANDARD.encode(&root.der);
    let bundle = json!({
        "keys": [{"use": "x509-svid", "kty": "EC", "x5c": [x5c]}],
        "spiffe_sequence": 1,
    });
    let dir = f.tenant_dir("alpha");
    std::fs::write(dir.join("bootstrap.json"), bundle.to_string()).unwrap();
    let (url, server) = (
        "https://spire.example.org/spiffe",
        "spiffe://example.org/spire/server",
    );
    // Written with another bootstrap file than the one in place.
    let stale = crate::client_spiffe_endpoint::state_document(
        &crate::clientauth::normalised_url(url),
        "example.org",
        server,
        &"0".repeat(64),
        1,
        &[rustls::pki_types::CertificateDer::from(root.der.clone())],
        Some(5),
    );
    let _ = crate::client_spiffe_endpoint::write_state(&dir.join("state.json"), &stale).unwrap();
    f.edit_tenant("alpha", |t| {
        format!(
            "{t}[[agents]]\nid = \"spiffe\"\n\
             tls_client_spiffe_bundle_url = \"{url}\"\n\
             tls_client_auth_san_uri = \"spiffe://example.org/ns/agents/sa/spiffe\"\n\
             tls_client_spiffe_bundle_profile = \"https_spiffe\"\n\
             tls_client_spiffe_bundle_endpoint_spiffe_id = \"{server}\"\n\
             tls_client_spiffe_bundle_bootstrap_path = \"bootstrap.json\"\n\
             tls_client_spiffe_bundle_state_path = \"state.json\"\n"
        )
    });
    (f, dir)
}

/// What the check of a SPIFFE bundle source logs (what is held, and a state file that is not
/// used) is logged at a start and at a tenants reload, and not at the tenant's own policy reload.
#[tokio::test]
async fn a_tenants_policy_reload_logs_nothing_of_its_bundle_sources() {
    let (f, dir) = with_a_stale_state_file();
    let logged = proxy_tests::Logged::default();
    let _guard = tracing::subscriber::set_default(logged.subscriber());
    let lines = || {
        [
            logged.lines("SPIFFE state file not used").len(),
            logged.lines("SPIFFE bundle held").len(),
        ]
    };
    let (_, state) = f.server();
    assert_eq!(lines(), [1, 1], "a start");
    for changed in [false, true] {
        if changed {
            let text = format!("{}// changed\n", policy("alpha"));
            std::fs::write(dir.join("policies.cedar"), text).unwrap();
        }
        let who = crate::operators::AdminIdentity::legacy();
        let reload = crate::tenancy::policy_reload::reload_tenant_policies(&state, "alpha", who);
        assert_eq!(reload.await.unwrap()["changed"], changed);
        assert_eq!(lines(), [1, 1], "the tenant's own reload");
    }
    reload(&state).await;
    assert_eq!(lines(), [2, 2], "a tenants reload");
}

/// A state file that is not used any more is set aside within the limit of a tenant's read: when
/// its disk does not answer the tenant is built without it, and the file is set aside at a
/// build later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_state_file_that_hangs_holds_no_build() {
    let (f, dir) = with_a_stale_state_file();
    let (at, aside) = (dir.join("state.json"), dir.join("state.json.stale"));
    let (_, state) = f.server();
    let (release, held) = std::sync::mpsc::channel::<()>();
    let held = std::sync::Mutex::new(held);
    let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
        if name == "the state files of `alpha`" {
            let _ = held.lock().unwrap().recv();
        }
    });
    *state.tenancy().unwrap().before_files_read.lock().unwrap() = Some(hook);
    let limit = std::time::Duration::from_millis(500);
    state.reload_reads.set_limit("routes of `alpha`", limit);
    let in_time = std::time::Duration::from_secs(20);
    let built = tokio::time::timeout(in_time, tenant(&state, "alpha")).await;
    built.expect("a build waits for a state file");
    assert!(at.exists() && !aside.exists());
    drop(release);
    state.reload_reads.all_ended().await;
    assert!(!at.exists() && aside.exists());
}

#[path = "proxy_tests.rs"]
pub(crate) mod proxy_tests;

#[path = "in_force_tests.rs"]
pub(crate) mod in_force_tests;

#[path = "single_use_tests.rs"]
mod single_use_tests;

#[path = "workers_tests.rs"]
mod workers_tests;

#[cfg(unix)]
#[path = "moved_tests.rs"]
mod moved_tests;

/// A tenant at its `max_live_leases` is refused alone: its next token is `429`
/// `tenant_quota_exceeded`, with nothing written, and the refused exchange is a `deny`
/// record of its chain (reason `tenant_quota_exceeded`) whose id the answer carries; `beta`
/// and the default tenant still get theirs. The exchange was refused before its parent's
/// delegation to the actor was spent: once a revocation (with the leases under it) frees
/// places, the same subject token and actor get their token.
#[tokio::test]
async fn a_tenant_at_its_live_lease_quota_is_refused_alone() {
    let f = Fixture::new();
    f.edit_tenant("alpha", |t| format!("{t}[limits]\nmax_live_leases = 3\n"));
    let (app, state) = f.server();
    let exchange = |name: &'static str, root: String| {
        let path = if name == "default" {
            "/token".to_owned()
        } else {
            format!("/t/{name}/token")
        };
        let app = app.clone();
        async move {
            send(
                &app,
                "POST",
                &path,
                &[],
                Some(exchange_body(&root, &secret(name, "coder"))),
            )
            .await
        }
    };
    let alpha = tenant(&state, "alpha").await;
    // A root and its exchange: two live leases; a second root: three.
    let (first, first_lease) = mint_root(&state, &alpha);
    let a = exchange("alpha", first.clone()).await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    let (second, _) = mint_root(&state, &alpha);
    let full = exchange("alpha", second.clone()).await;
    assert_eq!(
        full.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{:?}",
        full.json()
    );
    assert_eq!(
        full.code(),
        crate::error::TENANT_QUOTA_EXCEEDED,
        "{:?}",
        full.json()
    );
    let decision = full.json()["decision_id"]
        .as_str()
        .unwrap_or_else(|| panic!("a decision id: {:?}", full.json()))
        .to_owned();
    let denied: Vec<_> = records_of(&alpha, "token.exchange")
        .into_iter()
        .filter(|r| r.id.to_string() == decision)
        .collect();
    assert_eq!(denied.len(), 1, "{denied:?}");
    assert_eq!(denied[0].decision, attenuo_core::Decision::Deny);
    assert_eq!(denied[0].reason, crate::error::REASON_TENANT_QUOTA_EXCEEDED);
    // A replay at the full quota is answered and recorded as a replay, not as the quota.
    let replay = exchange("alpha", first).await;
    assert_eq!(
        replay.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        replay.json()
    );
    assert_eq!(replay.code(), "replayed", "{:?}", replay.json());
    let decision = replay.json()["decision_id"]
        .as_str()
        .unwrap_or_else(|| panic!("a decision id: {:?}", replay.json()))
        .to_owned();
    let replayed: Vec<_> = records_of(&alpha, "token.exchange")
        .into_iter()
        .filter(|r| r.id.to_string() == decision)
        .collect();
    assert_eq!(replayed.len(), 1, "{replayed:?}");
    assert_eq!(
        replayed[0].reason,
        crate::routes::token::REASON_EXCHANGE_REPLAYED
    );
    for name in ["beta", "default"] {
        let t = tenant(&state, name).await;
        for _ in 0..2 {
            let a = exchange(name, mint_root(&state, &t).0).await;
            assert_eq!(a.status, StatusCode::OK, "{name}: {:?}", a.json());
        }
    }
    // The first run revoked: its two leases free their places.
    let now = state.now();
    assert_eq!(
        attenuo_audit::LeaseRegistry::revoke(&*alpha.stores.leases, &first_lease, "r", now)
            .unwrap(),
        2
    );
    let a = exchange("alpha", second).await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
}

/// A tenant at its `max_live_leases` is refused an IdP credential (`429
/// tenant_quota_exceeded`) before the credential is spent: once a place is free, the same ID
/// token gets its root token, where a spent one would be `replayed`; at the full quota again,
/// the same ID token is answered as the replay it is.
#[tokio::test]
async fn an_idp_credential_refused_by_the_quota_is_not_spent() {
    let key = attenuo_token::dpop::DpopKey::generate().unwrap();
    let mut jwk = key.public_jwk().clone();
    jwk["kid"] = json!("k1");
    let keys = json!({ "keys": [jwk] });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let doc = json!({"issuer": issuer, "jwks_uri": format!("{issuer}/jwks")});
    let idp = axum::Router::new()
        .route(
            "/.well-known/openid-configuration",
            axum::routing::get(move || {
                let doc = doc.clone();
                async move { axum::Json(doc) }
            }),
        )
        .route(
            "/jwks",
            axum::routing::get(move || {
                let keys = keys.clone();
                async move { axum::Json(keys) }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, idp).await });

    let mut f = Fixture::new();
    if let Some(t) = f.config.tenancy.as_mut() {
        t.egress_allow.push("127.0.0.1/32".into());
    }
    f.edit_tenant("alpha", |t| {
        let t = t.replace(
            "[[idps]]\nissuer = \"https://idp.example\"\njwks_url = \"https://idp.example/jwks\"\n",
            &format!("[[idps]]\nissuer = \"{issuer}\"\nallowed_algs = [\"EdDSA\", \"ES256\"]\n"),
        );
        format!(
            "{t}[[root_grants]]\nissuer = \"{issuer}\"\nagent = \"coder\"\n\
             capabilities = [\"github:*\"]\n[limits]\nmax_live_leases = 1\n"
        )
    });
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let (_, held) = mint_root(&state, &alpha);
    let now = state.now().unix_timestamp();
    let id_token = key.sign_jws(
        &json!({"alg": key.alg(), "typ": "JWT", "kid": "k1"}),
        &json!({"iss": issuer, "sub": "alice", "aud": "coder", "jti": "id-1",
                "iat": now, "exp": now + 300}),
    );
    let mut body = exchange_body(&id_token, &secret("alpha", "coder"));
    body["subject_token_type"] = json!("urn:ietf:params:oauth:token-type:id_token");
    let full = send(&app, "POST", "/t/alpha/token", &[], Some(body.clone())).await;
    assert_eq!(
        full.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{:?}",
        full.json()
    );
    assert_eq!(full.code(), crate::error::TENANT_QUOTA_EXCEEDED);
    attenuo_audit::LeaseRegistry::revoke(&*alpha.stores.leases, &held, "r", state.now()).unwrap();
    let a = send(&app, "POST", "/t/alpha/token", &[], Some(body.clone())).await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
    // The quota is full again: the same ID token sent once more is a replay, not the quota.
    let replay = send(&app, "POST", "/t/alpha/token", &[], Some(body)).await;
    assert_eq!(
        replay.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        replay.json()
    );
    assert_eq!(replay.code(), "replayed", "{:?}", replay.json());
}

/// An exchange that passed the check of the quota and spent its credentials, then lost the
/// last place to another issuance before its lease was written, is refused by the count in
/// the lease's transaction: `429 tenant_quota_exceeded`, a `deny` record of the tenant's chain
/// (reason `tenant_quota_exceeded`) whose id the answer carries, and nothing written. Its
/// credentials stay spent (the known limit of this race): the same exchange later is a
/// replay.
#[tokio::test]
async fn an_exchange_that_loses_the_last_place_is_refused_and_audited() {
    let f = Fixture::new();
    f.edit_tenant("alpha", |t| format!("{t}[limits]\nmax_live_leases = 2\n"));
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let (root, root_lease) = mint_root(&state, &alpha);
    let (s, t) = (Arc::clone(&state), Arc::clone(&alpha));
    let taken = Arc::new(std::sync::Mutex::new(None));
    let lease = Arc::clone(&taken);
    crate::routes::token::AFTER_SPENT.lock().unwrap().push((
        root_lease.0.clone(),
        Box::new(move || {
            *lease.lock().unwrap() = Some(mint_root(&s, &t).1);
        }),
    ));
    let exchange = || {
        let app = app.clone();
        let body = exchange_body(&root, &secret("alpha", "coder"));
        async move { send(&app, "POST", "/t/alpha/token", &[], Some(body)).await }
    };
    let lost = exchange().await;
    assert_eq!(
        lost.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{:?}",
        lost.json()
    );
    assert_eq!(lost.code(), crate::error::TENANT_QUOTA_EXCEEDED);
    let decision = lost.json()["decision_id"]
        .as_str()
        .unwrap_or_else(|| panic!("a decision id: {:?}", lost.json()))
        .to_owned();
    let denied: Vec<_> = records_of(&alpha, "token.exchange")
        .into_iter()
        .filter(|r| r.id.to_string() == decision)
        .collect();
    assert_eq!(denied.len(), 1, "{denied:?}");
    assert_eq!(denied[0].reason, crate::error::REASON_TENANT_QUOTA_EXCEEDED);
    let other = taken.lock().unwrap().take().expect("the hook ran");
    attenuo_audit::LeaseRegistry::revoke(&*alpha.stores.leases, &other, "r", state.now()).unwrap();
    let again = exchange().await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST, "{:?}", again.json());
    assert_eq!(again.code(), "replayed", "{:?}", again.json());
}

/// The records of `t`'s own chain for `tool`.
fn records_of(t: &TenantState, tool: &str) -> Vec<attenuo_core::DecisionRecord> {
    attenuo_audit::AuditSink::range(t.stores.audit.as_ref(), 1, 10_000)
        .unwrap()
        .into_iter()
        .map(|e| e.record)
        .filter(|r| r.tool == tool)
        .collect()
}

/// A renewal that would make a tenant's lapsed lease live again while the tenant holds its
/// `max_live_leases` is `429 tenant_quota_exceeded`, a `deny` record of its chain (tool
/// `lease.renew`, reason `tenant_quota_exceeded`) whose id the answer carries, and changes
/// nothing; once a place is free, the same renewal goes through.
#[tokio::test]
async fn a_renewal_past_the_live_lease_quota_is_refused_and_audited() {
    let f = Fixture::new();
    f.edit_tenant("alpha", |t| {
        format!("{t}[issuer]\nlease_interval_seconds = 60\n[limits]\nmax_live_leases = 1\n")
    });
    let clock = attenuo_core::clock::ManualClock::new();
    let (app, state) = f.server_on(clock.clone() as Arc<dyn attenuo_core::Clock>);
    let alpha = tenant(&state, "alpha").await;
    let (lapsed, lapsed_lease) = mint_root(&state, &alpha);
    clock.advance(std::time::Duration::from_secs(120));
    let (_, live_lease) = mint_root(&state, &alpha);
    let renew = || {
        let app = app.clone();
        let token = lapsed.clone();
        async move {
            send(
                &app,
                "POST",
                "/t/alpha/token/renew",
                &[("authorization", &bearer(&token))],
                None,
            )
            .await
        }
    };
    let refused = renew().await;
    assert_eq!(
        refused.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{:?}",
        refused.json()
    );
    assert_eq!(refused.code(), crate::error::TENANT_QUOTA_EXCEEDED);
    let decision = refused.json()["decision_id"]
        .as_str()
        .unwrap_or_else(|| panic!("a decision id: {:?}", refused.json()))
        .to_owned();
    let denied: Vec<_> = records_of(&alpha, "lease.renew")
        .into_iter()
        .filter(|r| r.id.to_string() == decision)
        .collect();
    assert_eq!(denied.len(), 1, "{denied:?}");
    assert_eq!(denied[0].decision, attenuo_core::Decision::Deny);
    assert_eq!(denied[0].reason, crate::error::REASON_TENANT_QUOTA_EXCEEDED);
    let now = state.now();
    assert!(
        !attenuo_audit::LeaseRegistry::is_active(&*alpha.stores.leases, &lapsed_lease, now)
            .unwrap()
    );
    attenuo_audit::LeaseRegistry::revoke(&*alpha.stores.leases, &live_lease, "r", now).unwrap();
    let a = renew().await;
    assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
}

/// A tenant at its `max_pending_approvals`: a call that would open one more is denied
/// `approval_required` with no approval and the diagnostic `tenant_quota_exceeded`; the same
/// call again joins its approval; a decision frees the place.
#[tokio::test]
async fn a_tenant_at_its_approval_quota_opens_no_new_approval() {
    let mut f = Fixture::new();
    f.config.authzen.diagnostics = crate::config::AuthzenDiagnostics::Always;
    f.edit_tenant("alpha", |t| {
        format!("{t}[limits]\nmax_pending_approvals = 1\n")
    });
    f.edit_tenant("beta", |t| {
        format!("{t}[limits]\nmax_pending_approvals = 1\n")
    });
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let (asker, _) = mint_root(&state, &alpha);
    let (other, _) = mint_root(&state, &alpha);
    let first = decide(&app, "alpha", &asker, "delete_repo").await;
    let id = first["context"]["approval_id"]
        .as_str()
        .unwrap_or_else(|| panic!("an approval: {first}"))
        .to_owned();
    let again = decide(&app, "alpha", &asker, "delete_repo").await;
    assert_eq!(again["context"]["approval_id"].as_str(), Some(id.as_str()));
    let refused = decide(&app, "alpha", &other, "delete_repo").await;
    assert_eq!(refused["decision"], false, "{refused}");
    assert_eq!(
        refused["context"]["reason"], "approval_required",
        "{refused}"
    );
    assert!(refused["context"].get("approval_id").is_none(), "{refused}");
    assert_eq!(
        refused["context"]["diagnostics"],
        json!([crate::authz::DIAG_TENANT_QUOTA_EXCEEDED]),
        "{refused}"
    );
    // A decision frees the place: the refused call now opens its approval.
    let approver = attenuo_audit::Approver {
        subject: "alice".into(),
        method: attenuo_audit::ApprovalMethod::IdToken,
    };
    attenuo_audit::ApprovalStore::decide_approval(
        &*alpha.stores.leases,
        &id,
        false,
        &approver,
        state.now(),
    )
    .unwrap();
    let now_open = decide(&app, "alpha", &other, "delete_repo").await;
    assert!(
        now_open["context"]["approval_id"].as_str().is_some(),
        "{now_open}"
    );
}

/// Each tenant's count of replay markers is restored when the server starts again on the same
/// file: the markers its exchanges recorded and that have not expired, and none of another
/// tenant's.
#[tokio::test]
async fn a_restart_restores_each_tenants_replay_count() {
    let mut f = Fixture::new();
    let file = f._tmp.path().join("attenuo.sqlite");
    f.config.audit.sqlite_path = file.display().to_string();
    {
        let (app, state) = f.server();
        let alpha = tenant(&state, "alpha").await;
        for _ in 0..2 {
            let root = mint_root(&state, &alpha).0;
            let a = send(
                &app,
                "POST",
                "/t/alpha/token",
                &[],
                Some(exchange_body(&root, &secret("alpha", "coder"))),
            )
            .await;
            assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
        }
        assert_eq!(state.replay.share_held("alpha", state.now()), Some(2));
    }
    let (_app, state) = f.server();
    assert_eq!(state.replay.share_held("alpha", state.now()), Some(2));
    assert_eq!(state.replay.share_held("beta", state.now()), Some(0));
}

/// A tenant state whose key sources are not bound to its egress rule is not built: the build
/// fails, naming how many, and the tenant does not get a state. Shown by making the sources
/// of one build on its thread as if they were made outside `with_egress`.
#[tokio::test]
async fn a_build_with_a_key_source_not_bound_to_the_tenant_is_refused() {
    let f = Fixture::new();
    let (_app, state) = f.server();
    let id = attenuo_core::TenantId::parse("alpha").unwrap();
    let (spec, keys) = state.tenants().routable(&id).expect("alpha has routes");
    let (s, k) = (Arc::clone(&spec), Arc::clone(&keys));
    let e = state
        .blocking(move |app| {
            crate::idp::jwks::UNBOUND_FOR_TESTS.with(|u| u.set(true));
            let r = crate::tenancy::runtime::read_and_build(app, &s, &k);
            crate::idp::jwks::UNBOUND_FOR_TESTS.with(|u| u.set(false));
            r.map(drop)
        })
        .await
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("not bound to its egress rule"),
        "{e:#}"
    );
    // The same build, bound: it is built.
    state
        .blocking(move |app| crate::tenancy::runtime::read_and_build(app, &spec, &keys).map(drop))
        .await
        .unwrap();
}

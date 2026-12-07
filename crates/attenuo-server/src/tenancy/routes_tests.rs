//! The tenant routes on the main listener (plan PR 8): one cross-tenant test per route, the
//! answer for a tenant that has no routes, and the URLs a tenant names. Every tenant here has
//! the same agent id, PEP id, user, IdP issuer and upstream name as the others, so a key
//! collision would show. Every secret is made at run time.

use std::sync::Arc;

use attenuo_core::{AgentId, Capability, CapabilitySet, LeaseId, OriginatingUser, ToolCall};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt as _;

use crate::config::{Config, TenancySection};
use crate::state::AppState;
use crate::tenant::TenantState;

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

/// The sections every tenant and the default share but for their secrets and policy text.
fn sections(tenant: &str, policy_path: &str) -> String {
    format!(
        "[policy]\npolicies_path = \"{policy_path}\"\nunknown_tools = \"allow\"\n\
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
fn mint_root(state: &AppState, t: &TenantState) -> (String, LeaseId) {
    mint_bound_root(state, t, None)
}

/// [`mint_root`], bound to `cnf` when given.
fn mint_bound_root(
    state: &AppState,
    t: &TenantState,
    cnf: Option<attenuo_token::dpop::Confirmation>,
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
        .issue_root_with(
            OriginatingUser {
                subject: "alice".into(),
                issuer: "https://idp.example".into(),
                authenticated_at: now,
                attributes: Default::default(),
            },
            AgentId::new("planner"),
            CapabilitySet::from_iter([Capability::new("github", "*")]),
            None,
            now,
            &options,
        )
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
        format!("/.well-known/authzen-configuration/t/{name}"),
        format!("/.well-known/oauth-protected-resource/t/{name}"),
        format!("/.well-known/oauth-protected-resource/t/{name}/mcp/github"),
        format!("/.well-known/oauth-authorization-server/t/{name}"),
        format!("/t/{name}/mcp/github"),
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
    assert_eq!(jwks.json(), alpha.keys().jwks);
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
        assert!(!kids(&beta.keys().jwks).contains(&kid));
        assert!(!kids(&default_jwks.json()).contains(&kid));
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
    assert_eq!(a.json(), after.keys().jwks);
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

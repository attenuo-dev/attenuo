//! Console sign-in end to end: a test identity provider on a loopback port (discovery, an
//! authorization step the test plays as the browser, a token endpoint that checks the client
//! secret, the code's single use, the redirect URI and PKCE, and a JWKS with an Ed25519 key
//! made at run time), and the console, main and admin listeners of one server.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use attenuo_core::ManualClock;
use attenuo_proxy::testing::{spawn_router, spawn_router_on, Spawned};
use axum::extract::State as AxState;
use axum::http::{header, HeaderMap as AxHeaders, StatusCode as AxStatus};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use reqwest::StatusCode;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::config::{Config, ConsoleOidcSection};
use crate::state::AppState;

const ADMIN: &str = "admin";
const CLIENT_ID: &str = "attenuo-console";
const ADMINS: &str = "attenuo-admins";
const VIEWERS: &str = "attenuo-viewers";

// ---------------------------------------------------------------------------------------------
// The test identity provider.
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct IdpKey {
    encoding: EncodingKey,
    x: String,
}

impl IdpKey {
    fn generate() -> Self {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        Self {
            encoding: EncodingKey::from_ed_der(pkcs8.as_ref()),
            x: URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
        }
    }
}

type ClaimsTweak = Arc<dyn Fn(&mut Map<String, Value>) + Send + Sync>;

/// What the test provider does differently, set per test.
#[derive(Clone, Default)]
struct Knobs {
    /// The `issuer` its discovery document names, in place of its own.
    discovery_issuer: Option<String>,
    /// Advertise an `end_session_endpoint`.
    end_session: bool,
    /// The token endpoint answers 400 `server_error` to everything.
    token_error: bool,
    /// Sign the ID token with a key that is not in the JWKS (same `kid`).
    other_key: bool,
    /// Sign the ID token with HS256 (an algorithm the allow-list refuses).
    hs256: bool,
    /// Change the ID token's claims.
    claims: Option<ClaimsTweak>,
}

/// One authorization the test granted as the provider: what the token endpoint checks.
#[derive(Clone)]
struct Grant {
    nonce: String,
    challenge: String,
    redirect_uri: String,
    client_id: String,
    used: bool,
}

#[derive(Clone)]
struct IdpShared {
    issuer: Arc<Mutex<String>>,
    secret: String,
    key: IdpKey,
    other: IdpKey,
    knobs: Arc<Mutex<Knobs>>,
    grants: Arc<Mutex<HashMap<String, Grant>>>,
    clock: Arc<ManualClock>,
    /// Token endpoint calls.
    token_calls: Arc<Mutex<u32>>,
}

struct Idp {
    shared: IdpShared,
    issuer: String,
    _task: Spawned,
}

impl IdpShared {
    fn now(&self) -> i64 {
        attenuo_core::Clock::now_utc(self.clock.as_ref()).unix_timestamp()
    }

    fn id_token(&self, nonce: &str) -> String {
        let knobs = self.knobs.lock().unwrap().clone();
        let now = self.now();
        let issuer = self.issuer.lock().unwrap().clone();
        let mut claims = json!({
            "iss": issuer, "aud": CLIENT_ID, "sub": "alice-0001",
            "iat": now, "exp": now + 300, "auth_time": now - 5, "acr": "urn:test:mfa",
            "nonce": nonce, "name": "Alice Example", "groups": ["staff", ADMINS],
        })
        .as_object()
        .unwrap()
        .clone();
        if let Some(t) = &knobs.claims {
            t(&mut claims);
        }
        if knobs.hs256 {
            let mut h = Header::new(Algorithm::HS256);
            h.kid = Some("k1".into());
            return jsonwebtoken::encode(&h, &claims, &EncodingKey::from_secret(b"public"))
                .unwrap();
        }
        let mut h = Header::new(Algorithm::EdDSA);
        h.kid = Some("k1".into());
        let key = if knobs.other_key {
            &self.other
        } else {
            &self.key
        };
        jsonwebtoken::encode(&h, &claims, &key.encoding).unwrap()
    }
}

async fn discovery(AxState(s): AxState<IdpShared>) -> Json<Value> {
    let knobs = s.knobs.lock().unwrap().clone();
    let issuer = s.issuer.lock().unwrap().clone();
    let mut d = json!({
        "issuer": knobs.discovery_issuer.clone().unwrap_or_else(|| issuer.clone()),
        "authorization_endpoint": format!("{issuer}/authorize?tenant=t1"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
    });
    if knobs.end_session {
        d["end_session_endpoint"] = format!("{issuer}/logout").into();
    }
    Json(d)
}

async fn jwks(AxState(s): AxState<IdpShared>) -> Json<Value> {
    Json(
        json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
                          "kid": "k1", "x": s.key.x}]}),
    )
}

async fn token(
    AxState(s): AxState<IdpShared>,
    headers: AxHeaders,
    body: String,
) -> axum::response::Response {
    *s.token_calls.lock().unwrap() += 1;
    let bad = |e: &str| (AxStatus::BAD_REQUEST, Json(json!({"error": e}))).into_response();
    if s.knobs.lock().unwrap().token_error {
        return bad("server_error");
    }
    let want = format!(
        "Basic {}",
        STANDARD.encode(format!("{CLIENT_ID}:{}", s.secret))
    );
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some(want.as_str())
    {
        return (
            AxStatus::UNAUTHORIZED,
            Json(json!({"error": "invalid_client"})),
        )
            .into_response();
    }
    let form: HashMap<String, String> = form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect();
    if form.get("grant_type").map(String::as_str) != Some("authorization_code") {
        return bad("unsupported_grant_type");
    }
    let code = form.get("code").cloned().unwrap_or_default();
    let mut grants = s.grants.lock().unwrap();
    let Some(g) = grants.get_mut(&code) else {
        return bad("invalid_grant");
    };
    if g.used {
        return bad("invalid_grant");
    }
    g.used = true;
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    if challenge != g.challenge
        || form.get("redirect_uri") != Some(&g.redirect_uri)
        || g.client_id != CLIENT_ID
    {
        return bad("invalid_grant");
    }
    let nonce = g.nonce.clone();
    drop(grants);
    Json(json!({"access_token": "opaque", "token_type": "Bearer", "id_token": s.id_token(&nonce)}))
        .into_response()
}

impl Idp {
    async fn start(clock: Arc<ManualClock>, secret: &str) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let shared = IdpShared {
            issuer: Arc::new(Mutex::new(issuer.clone())),
            secret: secret.to_owned(),
            key: IdpKey::generate(),
            other: IdpKey::generate(),
            knobs: Arc::default(),
            grants: Arc::default(),
            clock,
            token_calls: Arc::default(),
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .with_state(shared.clone());
        Self {
            shared,
            issuer,
            _task: spawn_router_on(listener, app).await.unwrap(),
        }
    }

    fn knobs(&self, f: impl FnOnce(&mut Knobs)) {
        f(&mut self.shared.knobs.lock().unwrap());
    }

    fn claims(&self, f: impl Fn(&mut Map<String, Value>) + Send + Sync + 'static) {
        self.knobs(|k| k.claims = Some(Arc::new(f)));
    }

    /// The provider's side of the authorization request at `location`: the user signs in, and
    /// the provider answers a fresh code, keeping what the token endpoint will check.
    fn authorize(&self, location: &str) -> String {
        let url = reqwest::Url::parse(location).unwrap();
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        let code = URL_SAFE_NO_PAD.encode(super::random32());
        self.shared.grants.lock().unwrap().insert(
            code.clone(),
            Grant {
                nonce: q["nonce"].clone(),
                challenge: q["code_challenge"].clone(),
                redirect_uri: q["redirect_uri"].clone(),
                client_id: q["client_id"].clone(),
                used: false,
            },
        );
        code
    }

    fn token_calls(&self) -> u32 {
        *self.shared.token_calls.lock().unwrap()
    }
}

// ---------------------------------------------------------------------------------------------
// The server.
// ---------------------------------------------------------------------------------------------

struct H {
    idp: Idp,
    state: Arc<AppState>,
    oidc: Arc<super::ConsoleOidc>,
    clock: Arc<ManualClock>,
    console: Spawned,
    main: Spawned,
    admin: Spawned,
    origin: String,
    _dir: tempfile::TempDir,
}

/// A sign-in in progress, as the browser holds it.
struct Started {
    location: String,
    state: String,
    login_cookie: String,
    set_cookies: Vec<String>,
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

fn set_cookies(h: &reqwest::header::HeaderMap) -> Vec<String> {
    h.get_all(reqwest::header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

/// The value `name` is set to by one of `cookies`.
fn cookie_value(cookies: &[String], name: &str) -> Option<String> {
    cookies.iter().find_map(|c| {
        let (k, rest) = c.split_once('=')?;
        (k == name).then(|| rest.split(';').next().unwrap().to_owned())
    })
}

/// A config with a console on loopback whose sign-in is `[admin_ui.oidc]` for `idp`.
fn config(
    dir: &std::path::Path,
    console: std::net::SocketAddr,
    issuer: &str,
    secret: &str,
) -> Config {
    let secret_path = dir.join("console-oidc-secret");
    std::fs::write(&secret_path, format!("{secret}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut cfg = Config::default();
    cfg.audit.sqlite_path = dir.join("audit.sqlite").to_string_lossy().into_owned();
    cfg.admin.token = Some(ADMIN.into());
    cfg.dev.allow_root_mint = true;
    cfg.admin_ui.enabled = true;
    cfg.admin_ui.allow_write = true;
    cfg.admin_ui.listen = console;
    let oidc: ConsoleOidcSection = serde_json::from_value(json!({
        "issuer": issuer,
        "client_id": CLIENT_ID,
        "client_secret_file": secret_path,
        "redirect_uri": format!("http://localhost:{}/admin/ui/callback", console.port()),
        "scopes": ["openid", "profile", "groups"],
        "roles": [
            {"claim": "groups", "value": VIEWERS, "role": "viewer"},
            {"claim": "groups", "value": ADMINS, "scope": "platform", "role": "admin"},
        ],
    }))
    .unwrap();
    cfg.admin_ui.oidc = Some(oidc);
    cfg
}

impl H {
    async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    async fn start_with(tweak: impl FnOnce(&mut ConsoleOidcSection)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::new();
        // Built at run time: no secret-shaped text in the source.
        let secret = format!("s{}", hex::encode(super::random32()));
        let idp = Idp::start(clock.clone(), &secret).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut cfg = config(dir.path(), addr, &idp.issuer, &secret);
        tweak(cfg.admin_ui.oidc.as_mut().unwrap());
        // The state from the config without the section, as a real start would refuse it.
        let mut base = cfg.clone();
        base.admin_ui.oidc = None;
        let state = Arc::new(AppState::from_config_with_clock(&base, clock.clone()).unwrap());
        let (router, oidc) =
            crate::admin_ui::router_with_oidc_for_tests(state.clone(), &cfg).unwrap();
        let console = spawn_router_on(listener, router).await.unwrap();
        let main = spawn_router(crate::router(state.clone(), Vec::new(), &base))
            .await
            .unwrap();
        let admin = spawn_router(crate::admin_router(state.clone()))
            .await
            .unwrap();
        Self {
            idp,
            state,
            oidc,
            clock,
            console,
            main,
            admin,
            origin: format!("http://localhost:{}", addr.port()),
            _dir: dir,
        }
    }

    fn url(&self, path: &str) -> String {
        self.console.url(path)
    }

    async fn start_login(&self) -> Started {
        let r = client()
            .get(self.url("/admin/ui/login"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::SEE_OTHER, "{:?}", r.text().await);
        let location = r.headers()["location"].to_str().unwrap().to_owned();
        let set_cookies = set_cookies(r.headers());
        let login_cookie = cookie_value(&set_cookies, super::LOGIN_COOKIE).unwrap();
        let url = reqwest::Url::parse(&location).unwrap();
        let state = url
            .query_pairs()
            .find(|(k, _)| k == "state")
            .unwrap()
            .1
            .into_owned();
        Started {
            location,
            state,
            login_cookie,
            set_cookies,
        }
    }

    /// The browser comes back to the callback with `query`, carrying `login_cookie`.
    async fn callback(
        &self,
        query: &[(&str, &str)],
        login_cookie: Option<&str>,
    ) -> reqwest::Response {
        let mut req = client().get(self.url("/admin/ui/callback")).query(query);
        if let Some(c) = login_cookie {
            req = req.header("cookie", format!("{}={c}", super::LOGIN_COOKIE));
        }
        req.send().await.unwrap()
    }

    /// A whole sign-in; the session cookie's value.
    async fn sign_in(&self) -> String {
        let s = self.start_login().await;
        let code = self.idp.authorize(&s.location);
        let r = self
            .callback(
                &[("code", &code), ("state", &s.state)],
                Some(&s.login_cookie),
            )
            .await;
        assert_eq!(r.status(), StatusCode::SEE_OTHER, "{:?}", r.text().await);
        cookie_value(&set_cookies(r.headers()), super::SESSION_COOKIE).unwrap()
    }

    /// A refused callback: its status and code, and that it set no session cookie.
    async fn refused(
        &self,
        query: &[(&str, &str)],
        login_cookie: Option<&str>,
    ) -> (StatusCode, String, String) {
        let r = self.callback(query, login_cookie).await;
        let status = r.status();
        let cookies = set_cookies(r.headers());
        assert!(
            cookie_value(&cookies, super::SESSION_COOKIE).is_none(),
            "a refused sign-in set a session cookie: {cookies:?}"
        );
        assert_eq!(
            cookie_value(&cookies, super::LOGIN_COOKIE).as_deref(),
            Some(""),
            "every callback clears the login cookie"
        );
        let text = r.text().await.unwrap();
        let body: Value = serde_json::from_str(&text).unwrap();
        (status, body["code"].as_str().unwrap().to_owned(), text)
    }

    /// A sign-in that the callback refuses after a code was granted: status, code, body.
    async fn sign_in_refused(&self) -> (StatusCode, String, String) {
        let s = self.start_login().await;
        let code = self.idp.authorize(&s.location);
        self.refused(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await
    }

    fn session_req(
        &self,
        method: reqwest::Method,
        path: &str,
        session: &str,
    ) -> reqwest::RequestBuilder {
        client()
            .request(method, self.url(path))
            .header("cookie", format!("{}={session}", super::SESSION_COOKIE))
    }

    async fn whoami(&self, session: &str) -> (StatusCode, Value) {
        let r = self
            .session_req(reqwest::Method::GET, "/admin/whoami", session)
            .send()
            .await
            .unwrap();
        let status = r.status();
        (status, r.json().await.unwrap_or(Value::Null))
    }

    async fn csrf(&self, session: &str) -> String {
        let (status, who) = self.whoami(session).await;
        assert_eq!(status, StatusCode::OK, "{who}");
        who["csrf_token"].as_str().unwrap().to_owned()
    }

    /// A lease to revoke, from the dev mint on the main listener.
    async fn mint_lease(&self) -> String {
        let v: Value = client()
            .post(self.main.url("/admin/root-token"))
            .bearer_auth(ADMIN)
            .json(&json!({"subject": "bob", "issuer": "https://idp.example",
                          "agent": "planner", "capabilities": ["github:*"]}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        v["lease"].as_str().unwrap().to_owned()
    }

    async fn lease_active(&self, lease: &str) -> bool {
        let v: Value = client()
            .get(self.admin.url(&format!("/admin/leases/{lease}")))
            .bearer_auth(ADMIN)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        v["active"].as_bool().unwrap()
    }

    fn records(&self) -> Vec<attenuo_core::DecisionRecord> {
        self.state
            .unscoped_audit()
            .range(1, 10_000)
            .unwrap()
            .into_iter()
            .map(|e| e.record)
            .collect()
    }

    fn live(&self) -> usize {
        let now = self.state.now().unix_timestamp();
        self.oidc.sessions().live(now).unwrap()
    }
}

/// The attributes of a `Set-Cookie`, after its `name=value`, as a sorted list.
fn attributes(set_cookie: &str) -> Vec<String> {
    let mut a: Vec<String> = set_cookie
        .split(';')
        .skip(1)
        .map(|s| s.trim().to_owned())
        .collect();
    a.sort();
    a
}

fn assert_cookie_flags(cookies: &[String]) {
    for c in cookies {
        let a = attributes(c);
        let mut want: Vec<String> = if c.starts_with(super::LOGIN_COOKIE) {
            vec!["HttpOnly", "Secure", "SameSite=Lax", "Path=/"]
        } else if c.starts_with(super::SESSION_COOKIE) {
            vec!["HttpOnly", "Secure", "SameSite=Strict", "Path=/"]
        } else {
            panic!("an unexpected cookie: {c}");
        }
        .into_iter()
        .map(str::to_owned)
        .collect();
        if c.split(';').next().unwrap().ends_with('=') {
            want.push("Max-Age=0".into());
        }
        want.sort();
        assert_eq!(a, want, "{c}");
    }
}

// ---------------------------------------------------------------------------------------------
// The tests.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn sign_in_end_to_end_then_a_write_with_csrf() {
    let h = H::start().await;
    let s = h.start_login().await;
    // The authorization request: code flow with PKCE (S256), the configured client, its
    // redirect URI and scopes, and fresh 32-byte state and nonce.
    let url = reqwest::Url::parse(&s.location).unwrap();
    assert!(s
        .location
        .starts_with(&format!("{}/authorize?tenant=t1&", h.idp.issuer)));
    let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["client_id"], CLIENT_ID);
    assert_eq!(q["redirect_uri"], format!("{}/admin/ui/callback", h.origin));
    assert_eq!(q["scope"], "openid profile groups");
    for k in ["state", "nonce", "code_challenge"] {
        assert_eq!(URL_SAFE_NO_PAD.decode(&q[k]).unwrap().len(), 32, "{k}");
    }
    assert_ne!(q["state"], q["nonce"]);
    assert_ne!(
        s.login_cookie, q["state"],
        "the login cookie is not the state"
    );

    let code = h.idp.authorize(&s.location);
    let r = h
        .callback(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers()["location"], "/admin/ui/");
    let cookies = set_cookies(r.headers());
    assert_cookie_flags(&cookies);
    assert_eq!(
        cookie_value(&cookies, super::LOGIN_COOKIE).as_deref(),
        Some("")
    );
    let session = cookie_value(&cookies, super::SESSION_COOKIE).unwrap();
    assert_eq!(URL_SAFE_NO_PAD.decode(&session).unwrap().len(), 32);
    assert_eq!(h.live(), 1);

    // whoami: the identity, its role and the CSRF token.
    let (status, who) = h.whoami(&session).await;
    assert_eq!(status, StatusCode::OK, "{who}");
    assert_eq!(who["name"], "Alice Example");
    assert_eq!(who["role"], "admin");
    assert_eq!(who["auth"], "session");
    assert_eq!(who["sso"]["issuer"], h.idp.issuer);
    assert_eq!(who["sso"]["sub"], "alice-0001");
    assert_eq!(who["sso"]["acr"], "urn:test:mfa");
    assert!(who["sso"]["auth_time"].is_i64());
    assert_eq!(who["console"]["sso"]["allow_token_login"], true);
    let csrf = who["csrf_token"].as_str().unwrap().to_owned();
    assert_eq!(
        csrf,
        super::csrf_token_of(
            &URL_SAFE_NO_PAD
                .decode(&session)
                .unwrap()
                .try_into()
                .unwrap()
        )
    );

    // The sign-in is audited under the SSO subject.
    let subject = format!(
        "urn:attenuo:admin:oidc:{}",
        crate::operators::SsoOperator::digest(&h.idp.issuer, "alice-0001")
    );
    let login = h
        .records()
        .into_iter()
        .find(|r| r.tool == "admin.console.login")
        .unwrap();
    assert_eq!(login.originating_subject, subject);
    assert_eq!(login.decision, attenuo_core::Decision::Allow);

    // A write with the cookie, the console's Origin, the CSRF token and JSON.
    let lease = h.mint_lease().await;
    let r = h
        .session_req(
            reqwest::Method::POST,
            &format!("/admin/leases/{lease}/revoke"),
            &session,
        )
        .header("origin", &h.origin)
        .header(super::CSRF_HEADER, &csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "{:?}", r.text().await);
    assert!(!h.lease_active(&lease).await);
    let revoke = h
        .records()
        .into_iter()
        .rev()
        .find(|r| r.tool == "admin.lease.revoke")
        .unwrap();
    assert_eq!(revoke.originating_subject, subject);
}

#[tokio::test]
async fn the_callback_refuses_a_bad_or_foreign_state() {
    let h = H::start().await;
    // No state, an unknown one.
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let (st, c, _) = h.refused(&[("code", &code)], Some(&s.login_cookie)).await;
    assert_eq!(
        (st, c.as_str()),
        (StatusCode::BAD_REQUEST, "console_login_state_invalid")
    );
    let (_, c, _) = h
        .refused(
            &[("code", &code), ("state", "not-a-state")],
            Some(&s.login_cookie),
        )
        .await;
    assert_eq!(c, "console_login_state_invalid");

    // No login cookie, then a wrong one: and the sign-in is used up by the attempt.
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let (_, c, _) = h
        .refused(&[("code", &code), ("state", &s.state)], None)
        .await;
    assert_eq!(c, "console_login_state_invalid");
    let (_, c, _) = h
        .refused(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await;
    assert_eq!(c, "console_login_state_invalid", "a state is used once");

    // Login CSRF: the state of one browser with the login cookie of another.
    let mine = h.start_login().await;
    let theirs = h.start_login().await;
    let code = h.idp.authorize(&theirs.location);
    let (_, c, _) = h
        .refused(
            &[("code", &code), ("state", &theirs.state)],
            Some(&mine.login_cookie),
        )
        .await;
    assert_eq!(c, "console_login_state_invalid");
    // A planted second copy of the cookie reads as none.
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let r = client()
        .get(h.url("/admin/ui/callback"))
        .query(&[("code", &code), ("state", &s.state)])
        .header(
            "cookie",
            format!("{0}={1}; {0}={1}", super::LOGIN_COOKIE, s.login_cookie),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // An expired sign-in.
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    h.clock.advance(Duration::from_secs(601));
    let (_, c, _) = h
        .refused(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await;
    assert_eq!(c, "console_login_state_invalid");
    // None of these reached the token endpoint, and none made a session.
    assert_eq!(h.idp.token_calls(), 0);
    assert_eq!(h.live(), 0);
}

#[tokio::test]
async fn a_reused_state_or_code_is_refused() {
    let h = H::start().await;
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let q = [("code", code.as_str()), ("state", s.state.as_str())];
    let r = h.callback(&q, Some(&s.login_cookie)).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    // The same callback again: the state is used.
    let (_, c, _) = h.refused(&q, Some(&s.login_cookie)).await;
    assert_eq!(c, "console_login_state_invalid");
    // The used code with a fresh sign-in: the provider refuses it.
    let s2 = h.start_login().await;
    let (st, c, _) = h
        .refused(
            &[("code", &code), ("state", &s2.state)],
            Some(&s2.login_cookie),
        )
        .await;
    assert_eq!(
        (st, c.as_str()),
        (StatusCode::BAD_REQUEST, "console_login_code_refused")
    );
    assert_eq!(h.live(), 1);
}

#[tokio::test]
async fn each_bad_id_token_is_refused() {
    let h = H::start().await;
    type Tweak = Box<dyn Fn(&H)>;
    let cases: Vec<(&str, Tweak, &str)> = vec![
        (
            "wrong nonce",
            Box::new(|h| {
                h.idp.claims(|c| {
                    c.insert("nonce".into(), "other".into());
                })
            }),
            "nonce_mismatch",
        ),
        (
            "no nonce",
            Box::new(|h| {
                h.idp.claims(|c| {
                    c.remove("nonce");
                })
            }),
            "nonce_mismatch",
        ),
        (
            "wrong aud",
            Box::new(|h| {
                h.idp.claims(|c| {
                    c.insert("aud".into(), "other-client".into());
                })
            }),
            "credential_audience_mismatch",
        ),
        (
            "aud list without azp",
            Box::new(|h| {
                h.idp.claims(|c| {
                    c.insert("aud".into(), json!([CLIENT_ID, "other"]));
                })
            }),
            "credential_audience_mismatch",
        ),
        (
            "wrong azp",
            Box::new(|h| {
                h.idp.claims(|c| {
                    c.insert("azp".into(), "other-client".into());
                })
            }),
            "credential_audience_mismatch",
        ),
        (
            "wrong iss",
            Box::new(|h| {
                h.idp.claims(|c| {
                    c.insert("iss".into(), "https://evil.example".into());
                })
            }),
            "untrusted_issuer",
        ),
        (
            "expired",
            Box::new(|h| {
                let now = h.state.now().unix_timestamp();
                h.idp.claims(move |c| {
                    c.insert("exp".into(), (now - 61).into());
                    c.insert("iat".into(), (now - 400).into());
                });
            }),
            "expired",
        ),
        (
            "iat in the future",
            Box::new(|h| {
                let now = h.state.now().unix_timestamp();
                h.idp.claims(move |c| {
                    c.insert("iat".into(), (now + 120).into());
                });
            }),
            "not_yet_valid",
        ),
        (
            "bad signature",
            Box::new(|h| h.idp.knobs(|k| k.other_key = true)),
            "bad_signature",
        ),
        (
            "alg not allowed",
            Box::new(|h| h.idp.knobs(|k| k.hs256 = true)),
            "unsupported_alg",
        ),
    ];
    for (name, tweak, sub) in cases {
        h.idp.knobs(|k| *k = Knobs::default());
        tweak(&h);
        let (st, c, body) = h.sign_in_refused().await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{name}: {body}");
        assert_eq!(c, "console_login_id_token_invalid", "{name}: {body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["detail"], sub, "{name}");
    }
    // An `azp` equal to the client is fine, with a list `aud` too.
    h.idp.knobs(|k| *k = Knobs::default());
    h.idp.claims(|c| {
        c.insert("aud".into(), json!([CLIENT_ID, "other"]));
        c.insert("azp".into(), CLIENT_ID.into());
    });
    h.sign_in().await;
    assert_eq!(h.live(), 1);
}

#[tokio::test]
async fn provider_failures_and_its_error_answer() {
    let h = H::start().await;
    // The token endpoint refuses.
    h.idp.knobs(|k| k.token_error = true);
    let (st, c, _) = h.sign_in_refused().await;
    assert_eq!(
        (st, c.as_str()),
        (StatusCode::BAD_REQUEST, "console_login_code_refused")
    );
    h.idp.knobs(|k| k.token_error = false);

    // An `error` from the provider, with script in it: a fixed answer, nothing reflected.
    let s = h.start_login().await;
    let script = "<script>alert(1)</script>";
    let (st, c, body) = h
        .refused(
            &[
                ("error", script),
                ("error_description", script),
                ("state", &s.state),
            ],
            Some(&s.login_cookie),
        )
        .await;
    assert_eq!(
        (st, c.as_str()),
        (StatusCode::BAD_REQUEST, "console_login_idp_error")
    );
    assert!(
        !body.contains("script") && !body.contains("alert"),
        "{body}"
    );
    // The sign-in was used up by the error answer.
    let code = h.idp.authorize(&s.location);
    let (_, c, _) = h
        .refused(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await;
    assert_eq!(c, "console_login_state_invalid");
    // RFC 9207: an `iss` that is not the issuer.
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let (_, c, _) = h
        .refused(
            &[
                ("code", &code),
                ("state", &s.state),
                ("iss", "https://evil.example"),
            ],
            Some(&s.login_cookie),
        )
        .await;
    assert_eq!(c, "console_login_idp_error");
    assert_eq!(h.live(), 0);
}

#[tokio::test]
async fn a_discovery_document_for_another_issuer_is_refused() {
    let h = H::start().await;
    h.idp
        .knobs(|k| k.discovery_issuer = Some("https://evil.example".into()));
    let r = client().get(h.url("/admin/ui/login")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(set_cookies(r.headers()).is_empty());
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["code"], "console_idp_unavailable");
}

#[tokio::test]
async fn no_mapped_role_is_403_with_no_session() {
    let h = H::start().await;
    h.idp.claims(|c| {
        c.insert("groups".into(), json!(["staff", "attenuo-admins-not"]));
    });
    let (st, c, _) = h.sign_in_refused().await;
    assert_eq!(
        (st, c.as_str()),
        (StatusCode::FORBIDDEN, "console_login_no_role")
    );
    assert_eq!(h.live(), 0);
    let refusal = h
        .records()
        .into_iter()
        .find(|r| r.tool == "admin.console.login")
        .unwrap();
    assert_eq!(refusal.decision, attenuo_core::Decision::Deny);
    assert_eq!(refusal.reason, "console_login_no_role");
    // A viewer mapping gives the viewer role, and the highest mapping wins.
    h.idp.claims(|c| {
        c.insert("groups".into(), json!([VIEWERS]));
    });
    let session = h.sign_in().await;
    assert_eq!(h.whoami(&session).await.1["role"], "viewer");
    h.idp.claims(|c| {
        c.insert("groups".into(), json!([VIEWERS, ADMINS]));
    });
    let session = h.sign_in().await;
    assert_eq!(h.whoami(&session).await.1["role"], "admin");
}

#[tokio::test]
async fn every_set_cookie_has_the_exact_flags() {
    let h = H::start().await;
    let mut all = h.start_login().await.set_cookies;
    let s = h.start_login().await;
    all.extend(s.set_cookies.clone());
    let code = h.idp.authorize(&s.location);
    let r = h
        .callback(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await;
    all.extend(set_cookies(r.headers()));
    let session = cookie_value(&all, super::SESSION_COOKIE).unwrap();
    let r = h.callback(&[("state", "x")], None).await;
    all.extend(set_cookies(r.headers()));
    let csrf = h.csrf(&session).await;
    let r = h
        .session_req(reqwest::Method::POST, "/admin/ui/logout", &session)
        .header("origin", &h.origin)
        .header(super::CSRF_HEADER, &csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    all.extend(set_cookies(r.headers()));
    let r = h
        .session_req(reqwest::Method::GET, "/admin/whoami", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    all.extend(set_cookies(r.headers()));
    assert!(all.len() >= 7, "{all:?}");
    assert_cookie_flags(&all);
}

/// A write with the session cookie that lacks one of the CSRF conditions is refused, and the
/// lease it would revoke stays active.
#[tokio::test]
#[allow(clippy::type_complexity)]
async fn csrf_rules_on_cookie_writes() {
    let h = H::start().await;
    let session = h.sign_in().await;
    let csrf = h.csrf(&session).await;
    let lease = h.mint_lease().await;
    let path = format!("/admin/leases/{lease}/revoke");
    let main_origin = format!("http://localhost:{}", h.main.addr.port());
    let cases: [(&str, Option<&str>, Option<&str>, &str, StatusCode, &str); 7] = [
        (
            "no CSRF header",
            Some(&h.origin),
            None,
            "application/json",
            StatusCode::FORBIDDEN,
            "console_csrf_mismatch",
        ),
        (
            "wrong CSRF header",
            Some(&h.origin),
            Some("wrong"),
            "application/json",
            StatusCode::FORBIDDEN,
            "console_csrf_mismatch",
        ),
        (
            "another session's token",
            Some(&h.origin),
            Some(&super::csrf_token_of(&[7; 32])),
            "application/json",
            StatusCode::FORBIDDEN,
            "console_csrf_mismatch",
        ),
        (
            "wrong Origin",
            Some("https://evil.example"),
            Some(&csrf),
            "application/json",
            StatusCode::FORBIDDEN,
            "console_origin_mismatch",
        ),
        (
            "no Origin",
            None,
            Some(&csrf),
            "application/json",
            StatusCode::FORBIDDEN,
            "console_origin_mismatch",
        ),
        (
            "the main listener's origin",
            Some(&main_origin),
            Some(&csrf),
            "application/json",
            StatusCode::FORBIDDEN,
            "console_origin_mismatch",
        ),
        (
            "text/plain",
            Some(&h.origin),
            Some(&csrf),
            "text/plain",
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
        ),
    ];
    for (name, origin, token, ctype, status, code) in cases {
        let mut req = h
            .session_req(reqwest::Method::POST, &path, &session)
            .header("content-type", ctype)
            .body("{}");
        if let Some(o) = origin {
            req = req.header("origin", o);
        }
        if let Some(t) = token {
            req = req.header(super::CSRF_HEADER, t);
        }
        let r = req.send().await.unwrap();
        assert_eq!(r.status(), status, "{name}");
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["code"], code, "{name}");
        assert!(
            h.lease_active(&lease).await,
            "{name}: the lease was revoked"
        );
    }
    // A read with the cookie needs the token too; whoami alone does not.
    let r = h
        .session_req(reqwest::Method::GET, "/admin/audit?limit=1", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = h
        .session_req(reqwest::Method::GET, "/admin/audit?limit=1", &session)
        .header(super::CSRF_HEADER, &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    // And the write with all three goes through.
    let r = h
        .session_req(reqwest::Method::POST, &path, &session)
        .header("origin", &h.origin)
        .header(super::CSRF_HEADER, &csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(!h.lease_active(&lease).await);
}

#[tokio::test]
async fn the_main_and_admin_listeners_ignore_the_session_cookie() {
    let h = H::start().await;
    let session = h.sign_in().await;
    let csrf = h.csrf(&session).await;
    let lease = h.mint_lease().await;
    for base in [&h.main, &h.admin] {
        let r = client()
            .get(base.url("/admin/whoami"))
            .header("cookie", format!("{}={session}", super::SESSION_COOKIE))
            .header(super::CSRF_HEADER, &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert!(set_cookies(r.headers()).is_empty());
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["code"], "missing_token");
        let r = client()
            .post(base.url(&format!("/admin/leases/{lease}/revoke")))
            .header("cookie", format!("{}={session}", super::SESSION_COOKIE))
            .header("origin", &h.origin)
            .header(super::CSRF_HEADER, &csrf)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    assert!(h.lease_active(&lease).await);
}

#[tokio::test]
async fn idle_and_absolute_timeouts_end_a_session() {
    let h = H::start().await;
    // Idle: 15 minutes without a request.
    let session = h.sign_in().await;
    h.clock.advance(Duration::from_secs(14 * 60));
    assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
    h.clock.advance(Duration::from_secs(15 * 60));
    let (st, v) = h.whoami(&session).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(v["code"], "console_session_invalid");
    // Absolute: 8 hours, used every 10 minutes.
    let session = h.sign_in().await;
    for _ in 0..47 {
        h.clock.advance(Duration::from_secs(600));
        assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
    }
    h.clock.advance(Duration::from_secs(600));
    assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.live(), 0);
}

#[tokio::test]
async fn logout_deletes_the_session_and_names_the_providers_logout() {
    let h = H::start().await;
    h.idp.knobs(|k| k.end_session = true);
    let session = h.sign_in().await;
    let csrf = h.csrf(&session).await;
    // The CSRF rules apply: without the token nothing is deleted.
    let r = h
        .session_req(reqwest::Method::POST, "/admin/ui/logout", &session)
        .header("origin", &h.origin)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = h
        .session_req(reqwest::Method::POST, "/admin/ui/logout", &session)
        .header("origin", "https://evil.example")
        .header(super::CSRF_HEADER, &csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(h.live(), 1);
    let r = h
        .session_req(reqwest::Method::POST, "/admin/ui/logout", &session)
        .header("origin", &h.origin)
        .header(super::CSRF_HEADER, &csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        cookie_value(&set_cookies(r.headers()), super::SESSION_COOKIE).as_deref(),
        Some("")
    );
    let v: Value = r.json().await.unwrap();
    let end = reqwest::Url::parse(v["end_session_url"].as_str().unwrap()).unwrap();
    assert!(end
        .as_str()
        .starts_with(&format!("{}/logout?", h.idp.issuer)));
    let q: HashMap<String, String> = end.query_pairs().into_owned().collect();
    assert_eq!(q["client_id"], CLIENT_ID);
    assert_eq!(
        q["post_logout_redirect_uri"],
        format!("{}/admin/ui/", h.origin)
    );
    assert_eq!(h.live(), 0);
    // The old cookie is refused from now on.
    let (st, v) = h.whoami(&session).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(v["code"], "console_session_invalid");
    assert!(h.records().iter().any(|r| r.tool == "admin.console.logout"));
    // Without an end_session_endpoint the answer says so.
    h.idp.knobs(|k| k.end_session = false);
    let h2 = H::start().await;
    let session = h2.sign_in().await;
    let csrf = h2.csrf(&session).await;
    let v: Value = h2
        .session_req(reqwest::Method::POST, "/admin/ui/logout", &session)
        .header("origin", &h2.origin)
        .header(super::CSRF_HEADER, &csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["end_session_url"], Value::Null);
}

#[tokio::test]
async fn sessions_and_sign_ins_are_capped() {
    let h = H::start().await;
    let first = h.sign_in().await;
    h.clock.advance(Duration::from_secs(61));
    for _ in 0..super::MAX_SESSIONS_PER_SUBJECT {
        h.sign_in().await;
    }
    assert_eq!(h.live(), super::MAX_SESSIONS_PER_SUBJECT);
    assert_eq!(
        h.whoami(&first).await.0,
        StatusCode::UNAUTHORIZED,
        "the oldest one ended"
    );
    // Sign-ins in progress: one past the cap is refused with its own code.
    let pending = super::MAX_PENDING_LOGINS;
    let mut started = 0;
    loop {
        let r = client().get(h.url("/admin/ui/login")).send().await.unwrap();
        if r.status() != StatusCode::SEE_OTHER {
            assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(set_cookies(r.headers()).is_empty());
            let v: Value = r.json().await.unwrap();
            assert_eq!(v["code"], "console_login_busy");
            break;
        }
        started += 1;
        assert!(started <= pending, "no cap");
    }
    // `MAX_SESSIONS_PER_SUBJECT + 1` sign-ins completed above.
    assert_eq!(started, pending);
    // They expire after ten minutes and free their places.
    h.clock.advance(Duration::from_secs(601));
    h.start_login().await;
}

#[tokio::test]
async fn token_login_is_counted_or_refused() {
    let h = H::start().await;
    let r = client()
        .get(h.url("/admin/whoami"))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["auth"], "token");
    assert!(v.get("csrf_token").is_none(), "{v}");
    assert!(h
        .state
        .metrics
        .render()
        .contains("attenuo_console_token_logins_total 1\n"));
    // A bearer next to a session cookie is a bearer: no CSRF token for it.
    let session = h.sign_in().await;
    let v: Value = h
        .session_req(reqwest::Method::GET, "/admin/whoami", &session)
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["auth"], "token");
    assert!(v.get("csrf_token").is_none(), "{v}");

    let h = H::start_with(|o| o.allow_token_login = false).await;
    let r = client()
        .get(h.url("/admin/whoami"))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["code"], "console_token_login_disabled");
    // The admin listener is not affected.
    let r = client()
        .get(h.admin.url("/admin/whoami"))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let session = h.sign_in().await;
    let (st, v) = h.whoami(&session).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["console"]["sso"]["allow_token_login"], false);
}

/// With sign-in on, the page served without any credential carries the sign-in signal with
/// `allow_token_login`, and nothing from the provider or the section's strings; its `ETag` is
/// that of the bytes served, so a browser that cached the page without sign-in fetches it again.
/// The scripts are unchanged.
#[tokio::test]
async fn the_page_says_sign_in_is_on_and_nothing_else() {
    use crate::admin_ui::{
        ASSETS, SIGN_IN_META, SIGN_IN_TOKEN_LOGIN_ALLOWED, SIGN_IN_TOKEN_LOGIN_OFF,
    };
    let index = ASSETS.iter().find(|a| a.path == "index.html").unwrap();
    let plain_etag = format!("\"{}\"", hex::encode(Sha256::digest(index.bytes)));
    for (allow, value) in [
        (true, SIGN_IN_TOKEN_LOGIN_ALLOWED),
        (false, SIGN_IN_TOKEN_LOGIN_OFF),
    ] {
        let h = H::start_with(|o| o.allow_token_login = allow).await;
        for path in ["/admin/ui/", "/admin/ui/index.html"] {
            let r = client().get(h.url(path)).send().await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert!(r.headers().get("set-cookie").is_none());
            let etag = r.headers()["etag"].to_str().unwrap().to_owned();
            let body = r.text().await.unwrap();
            let meta = format!("<meta name=\"{SIGN_IN_META}\" content=\"{value}\">");
            assert_eq!(body.matches(SIGN_IN_META).count(), 1, "{body}");
            assert!(body.contains(&meta), "{body}");
            assert_eq!(
                etag,
                format!("\"{}\"", hex::encode(Sha256::digest(body.as_bytes())))
            );
            assert_ne!(etag, plain_etag);
            // The signal is all that differs from the page as compiled in: nothing from the
            // provider, the section's strings or the request is in the page.
            assert_eq!(
                body.replacen(&format!("{meta}\n"), "", 1).as_bytes(),
                index.bytes
            );
            assert!(!body.contains(&h.idp.issuer) && !body.contains(ADMINS));
            let again = client()
                .get(h.url(path))
                .header("if-none-match", &etag)
                .send()
                .await
                .unwrap();
            assert_eq!(again.status(), StatusCode::NOT_MODIFIED);
        }
        for a in ASSETS.iter().filter(|a| a.path != "index.html") {
            let r = client()
                .get(h.url(&format!("/admin/ui/{}", a.path)))
                .send()
                .await
                .unwrap();
            assert_eq!(&r.bytes().await.unwrap()[..], a.bytes, "{}", a.path);
        }
    }
}

#[tokio::test]
async fn no_cors_headers_even_on_options() {
    let h = H::start().await;
    let session = h.sign_in().await;
    for (method, path) in [
        (reqwest::Method::OPTIONS, "/admin/whoami"),
        (reqwest::Method::OPTIONS, "/admin/ui/logout"),
        (reqwest::Method::OPTIONS, "/admin/leases/x/revoke"),
        (reqwest::Method::GET, "/admin/whoami"),
        (reqwest::Method::GET, "/admin/ui/login"),
    ] {
        let r = h
            .session_req(method.clone(), path, &session)
            .header("origin", format!("http://localhost:{}", h.main.addr.port()))
            .header("access-control-request-method", "POST")
            .header(
                "access-control-request-headers",
                "x-attenuo-csrf, content-type",
            )
            .send()
            .await
            .unwrap();
        let cors: Vec<_> = r
            .headers()
            .keys()
            .filter(|k| k.as_str().starts_with("access-control-"))
            .collect();
        assert!(cors.is_empty(), "{method} {path}: {cors:?}");
        assert_eq!(r.headers()["content-security-policy"], crate::admin_ui::CSP);
    }
}

#[test]
fn the_section_in_a_real_config_refuses_start_and_its_checks_apply() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(
        dir.path(),
        "127.0.0.1:9101".parse().unwrap(),
        "https://idp.example",
        "x",
    );
    let e = AppState::from_config(&cfg).err().unwrap().to_string();
    assert!(e.contains("[admin_ui.oidc] is not accepted yet"), "{e}");
    let metrics = crate::metrics::Metrics::new();
    // The constructor's own checks: the console listener must be on, the transport rule, the
    // secret file's mode.
    let mut off = cfg.clone();
    off.admin_ui.enabled = false;
    let e = super::ConsoleOidc::from_config(&off, metrics.clone())
        .err()
        .unwrap()
        .to_string();
    assert!(e.contains("needs the console listener"), "{e}");
    let mut public = cfg.clone();
    public.admin_ui.listen = "0.0.0.0:9101".parse().unwrap();
    let e = super::ConsoleOidc::from_config(&public, metrics.clone())
        .err()
        .unwrap()
        .to_string();
    assert!(e.contains("redirect_uri is http://"), "{e}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = cfg
            .admin_ui
            .oidc
            .as_ref()
            .unwrap()
            .client_secret_file
            .clone()
            .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = super::ConsoleOidc::from_config(&cfg, metrics.clone())
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("client_secret_file"), "{e}");
        assert!(!e.contains("\nx"), "{e}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(!metrics.render().contains("console_token_logins_total"));
    super::ConsoleOidc::from_config(&cfg, metrics.clone())
        .unwrap()
        .unwrap();
    assert!(metrics
        .render()
        .contains("attenuo_console_token_logins_total 0\n"));
}

#[test]
fn each_refusal_answers_its_own_code() {
    use super::Refusal;
    for r in [
        Refusal::StateInvalid,
        Refusal::IdpError,
        Refusal::CodeRefused,
        Refusal::IdTokenInvalid("bad_signature"),
        Refusal::NoRole,
        Refusal::LoginsFull,
        Refusal::SessionsFull,
        Refusal::IdpUnavailable,
        Refusal::Store,
    ] {
        assert_eq!(r.code(), r.into_api().stable_code(), "{r:?}");
    }
}

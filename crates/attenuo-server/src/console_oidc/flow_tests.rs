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
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::config::{Config, ConsoleOidcSection};
use crate::state::AppState;

const ADMIN: &str = "console-flow-admin-0123456789abcdef";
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
    /// Its `kid` and its private key, for an issuer that signs other kinds of token with it.
    kid: String,
    pem: String,
}

impl IdpKey {
    fn generate() -> Self {
        let issuer = attenuo_token::Issuer::generate(second_issuer(""));
        let pem = issuer.private_key_pem();
        Self {
            encoding: EncodingKey::from_ed_pem(pem.as_bytes()).unwrap(),
            x: URL_SAFE_NO_PAD.encode(issuer.detached_signer().public_key()),
            kid: issuer.key_id(),
            pem,
        }
    }
}

/// A second issuer, whose tokens name `issuer` and are for the console's client.
fn second_issuer(issuer: &str) -> attenuo_token::IssuerConfig {
    attenuo_token::IssuerConfig {
        issuer: issuer.into(),
        audience: CLIENT_ID.into(),
        max_depth: 4,
        default_ttl: time::Duration::seconds(300),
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
    /// The token endpoint answers 307 with this `Location` to everything.
    token_redirect: Option<String>,
    /// The status of an answer with an ID token, in place of 200.
    token_status: Option<AxStatus>,
    /// Sign the ID token with a key that is not in the JWKS (same `kid`).
    other_key: bool,
    /// Sign the ID token with HS256 (an algorithm the allow-list refuses).
    hs256: bool,
    /// Put `crit` in the ID token's header (RFC 7515 section 4.1.11).
    crit: bool,
    /// Answer this in place of an ID token.
    raw: Option<String>,
    /// Change the ID token's claims.
    claims: Option<ClaimsTweak>,
    /// Hold the token endpoint: it says it was reached, then waits to be released.
    hold_token: Option<Arc<Hold>>,
}

/// A token request held at the provider, after the callback took its sign-in.
#[derive(Default)]
struct Hold {
    /// Notified when a token request arrives.
    entered: tokio::sync::Notify,
    /// Notified by the test to let it go on.
    release: tokio::sync::Notify,
}

/// One authorization the test granted as the provider: what the token endpoint checks.
#[derive(Clone)]
struct Grant {
    nonce: String,
    challenge: String,
    redirect_uri: String,
    client_id: String,
    used: bool,
    /// The request asked for a new sign-in (`prompt=login`): `auth_time` is now.
    fresh: bool,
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

    fn id_token(&self, nonce: &str, fresh: bool) -> String {
        let knobs = self.knobs.lock().unwrap().clone();
        if let Some(token) = knobs.raw {
            return token;
        }
        let now = self.now();
        let issuer = self.issuer.lock().unwrap().clone();
        let auth_time = if fresh { now } else { now - 5 };
        let mut claims = json!({
            "iss": issuer, "aud": CLIENT_ID, "sub": "alice-0001",
            "iat": now, "exp": now + 300, "auth_time": auth_time, "acr": "urn:test:mfa",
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
            h.kid = Some(self.key.kid.clone());
            return jsonwebtoken::encode(
                &h,
                &claims,
                &EncodingKey::from_secret(b"public").unwrap(),
            )
            .unwrap();
        }
        if knobs.crit {
            // The `crit` check comes before the signature's, so the signature is not made.
            let enc = |v: Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(&v).unwrap());
            return format!(
                "{}.{}.{}",
                enc(json!({"alg": "EdDSA", "kid": self.key.kid, "crit": ["exp"]})),
                enc(Value::Object(claims)),
                URL_SAFE_NO_PAD.encode(b"unsigned"),
            );
        }
        let mut h = Header::new(Algorithm::EdDSA);
        h.kid = Some(self.key.kid.clone());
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
                          "kid": s.key.kid, "x": s.key.x}]}),
    )
}

async fn token(
    AxState(s): AxState<IdpShared>,
    headers: AxHeaders,
    body: String,
) -> axum::response::Response {
    *s.token_calls.lock().unwrap() += 1;
    let hold = s.knobs.lock().unwrap().hold_token.clone();
    if let Some(hold) = hold {
        hold.entered.notify_one();
        hold.release.notified().await;
    }
    let bad = |e: &str| (AxStatus::BAD_REQUEST, Json(json!({"error": e}))).into_response();
    if s.knobs.lock().unwrap().token_error {
        return bad("server_error");
    }
    if let Some(to) = s.knobs.lock().unwrap().token_redirect.clone() {
        return (AxStatus::TEMPORARY_REDIRECT, [(header::LOCATION, to)]).into_response();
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
    let (nonce, fresh) = (g.nonce.clone(), g.fresh);
    drop(grants);
    let status = s.knobs.lock().unwrap().token_status;
    let id_token = s.id_token(&nonce, fresh);
    (
        status.unwrap_or(AxStatus::OK),
        Json(json!({"access_token": "opaque", "token_type": "Bearer", "id_token": id_token})),
    )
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
                fresh: q.get("prompt").is_some_and(|p| p == "login"),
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
    cfg: Config,
    dir: tempfile::TempDir,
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
        // The browser's side reaches the test's servers directly.
        .no_proxy()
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

/// The sign-in a `303` from `GET /admin/ui/login` started, from its headers.
fn started(headers: &reqwest::header::HeaderMap) -> Started {
    let location = headers["location"].to_str().unwrap().to_owned();
    let set_cookies = set_cookies(headers);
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
        Self::start_config(|cfg, _| tweak(cfg.admin_ui.oidc.as_mut().unwrap())).await
    }

    /// A server from the whole config, as a real start builds it: [`AppState::from_config`]
    /// takes the section, and the console router is the one `serve` mounts.
    async fn start_config(tweak: impl FnOnce(&mut Config, &std::path::Path)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::new();
        // Built at run time: no secret-shaped text in the source.
        let secret = format!("s{}", hex::encode(super::random32()));
        let idp = Idp::start(clock.clone(), &secret).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut cfg = config(dir.path(), addr, &idp.issuer, &secret);
        tweak(&mut cfg, dir.path());
        Self::serve(idp, clock, cfg, dir, listener).await
    }

    async fn serve(
        idp: Idp,
        clock: Arc<ManualClock>,
        cfg: Config,
        dir: tempfile::TempDir,
        listener: tokio::net::TcpListener,
    ) -> Self {
        let state = Arc::new(AppState::from_config_with_clock(&cfg, clock.clone()).unwrap());
        let oidc = state.console_oidc().expect("sign-in is on").clone();
        let console = spawn_router_on(listener, crate::admin_ui::router(state.clone(), &cfg))
            .await
            .unwrap();
        let main = spawn_router(crate::router(state.clone(), Vec::new(), &cfg))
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
            // The configured origin (`redirect_uri`), whichever port serves after a restart.
            origin: format!("http://localhost:{}", cfg.admin_ui.listen.port()),
            cfg,
            dir,
        }
    }

    /// Stop the server, wait until it let go of its store, and start it again from the same
    /// config and database file, as a restart does.
    async fn restart(self) -> Self {
        let H {
            idp,
            state,
            oidc,
            clock,
            console,
            main,
            admin,
            cfg,
            dir,
            ..
        } = self;
        let released = state.released();
        drop((oidc, state, console, main, admin));
        tokio::time::timeout(Duration::from_secs(30), released)
            .await
            .expect("the server let go of its store");
        let listener = match tokio::net::TcpListener::bind(cfg.admin_ui.listen).await {
            Ok(l) => l,
            Err(_) => tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
        };
        Self::serve(idp, clock, cfg, dir, listener).await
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
        started(r.headers())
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

    /// The address keys of the sign-ins in progress, taken or not, as the store holds them.
    fn sign_ins(&self) -> Vec<String> {
        rusqlite::Connection::open(&self.cfg.audit.sqlite_path)
            .unwrap()
            .prepare("SELECT client FROM console_logins ORDER BY client")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// Wait until no sign-in is in progress.
    async fn no_sign_ins(&self) {
        for _ in 0..1_000 {
            if self.sign_ins().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("still in progress: {:?}", self.sign_ins());
    }

    async fn live(&self) -> usize {
        let now = self.state.now().unix_timestamp();
        self.oidc.sessions().live(now).await.unwrap()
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
    assert_eq!(h.live().await, 1);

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

    // No login cookie, then a wrong one.
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    for cookie in [None, Some("not-the-cookie")] {
        let (_, c, _) = h
            .refused(&[("code", &code), ("state", &s.state)], cookie)
            .await;
        assert_eq!(c, "console_login_state_invalid", "{cookie:?}");
    }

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
    assert_eq!(h.live().await, 0);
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
    assert_eq!(h.live().await, 1);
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
    assert_eq!(h.live().await, 1);
}

/// An approval token or a delegation token of a second issuer does not sign an operator in, nor
/// does any other type attenuo signs: the provider's key signs it, and its `iss`, `aud`, `sub`
/// and `exp` fit. The same claims as an ID token pass that check and fail the next one, for
/// they have no `nonce`.
#[tokio::test]
async fn no_type_attenuo_signs_is_a_console_id_token() {
    use attenuo_core::{AgentId, Capability, CapabilitySet, Clock, OriginatingUser};
    use attenuo_token::jose::SIGNED_TYPES;
    let h = H::start().await;
    let key = h.idp.shared.key.clone();
    let now = h.clock.now_utc();
    let second = attenuo_token::Issuer::from_pem(second_issuer(&h.idp.issuer), &key.pem).unwrap();
    let approval = second
        .issue_approval(&attenuo_token::ApprovalGrant {
            approval_id: "a1",
            approver: "alice-0001",
            by: "user",
            chain_id: "lease-0",
            lease: "lease-1",
            call_hash: "ch",
            granted_at: now,
            expires_at: now + time::Duration::seconds(300),
            jkt: None,
            x5t_s256: None,
        })
        .unwrap();
    let user = OriginatingUser {
        subject: "alice-0001".into(),
        issuer: "https://idp.second.test".into(),
        authenticated_at: now,
        attributes: Default::default(),
    };
    let caps = CapabilitySet::from_iter([Capability::new("github", "read_file")]);
    let delegation = second
        .issue_root(user, AgentId::new("planner"), caps, None, now)
        .unwrap()
        .token;
    for real in [approval, delegation] {
        let payload = real.split('.').nth(1).unwrap();
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        let retyped = |typ: &str| {
            let mut header = Header::new(Algorithm::EdDSA);
            header.typ = Some(typ.into());
            header.kid = Some(key.kid.clone());
            jsonwebtoken::encode(&header, &claims, &key.encoding).unwrap()
        };
        let mut refused = vec![real.clone()];
        for typ in SIGNED_TYPES {
            refused.push(retyped(typ));
            refused.push(retyped(&typ.to_ascii_uppercase()));
            refused.push(retyped(&format!("application/{typ}")));
        }
        for token in refused {
            h.idp.knobs(|k| k.raw = Some(token));
            let (st, c, body) = h.sign_in_refused().await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(c, "console_login_id_token_invalid", "{body}");
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["detail"], "typ_mismatch", "{body}");
        }
        h.idp.knobs(|k| k.raw = Some(retyped("JWT")));
        let (_, c, body) = h.sign_in_refused().await;
        assert_eq!(c, "console_login_id_token_invalid", "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["detail"], "nonce_mismatch", "{body}");
    }
}

/// An ID token whose `sub` this server cannot use, or whose header has `crit`, is refused, and
/// the refusal is logged at WARN once per issuer and reason a minute: every sign-in through
/// that provider fails the same way until it is fixed there. Another refusal (a bad signature)
/// is not.
#[tokio::test]
async fn an_unusable_id_token_is_refused_and_logged_once() {
    let h = H::start().await;
    let issuer = h.oidc.section.issuer.clone();
    let logged = |reason: &str| {
        // A line was written within the minute exactly when the window is taken now.
        super::REFUSED_ID_TOKEN_LOG
            .allow(&format!("{issuer}\u{0}{reason}"))
            .is_none()
    };
    h.idp.knobs(|k| k.other_key = true);
    let (_, _, body) = h.sign_in_refused().await;
    assert!(body.contains("bad_signature"), "{body}");
    assert!(!logged("bad_signature"));

    h.idp.knobs(|k| *k = Knobs::default());
    h.idp.claims(|c| {
        c.insert("sub".into(), " alice-0001".into());
    });
    let (st, c, body) = h.sign_in_refused().await;
    assert_eq!(
        (st, c.as_str()),
        (StatusCode::BAD_REQUEST, "console_login_id_token_invalid"),
        "{body}"
    );
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["detail"], "invalid_subject");
    assert!(logged("invalid_subject"));

    h.idp.knobs(|k| *k = Knobs::default());
    h.idp.knobs(|k| k.crit = true);
    let (st, c, body) = h.sign_in_refused().await;
    assert_eq!(
        (st, c.as_str()),
        (StatusCode::BAD_REQUEST, "console_login_id_token_invalid"),
        "{body}"
    );
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["detail"], "malformed_token");
    assert!(logged("crit_header"));
}

/// The WARN line names the reason, the rule and the issuer, never the token or the `sub`, and
/// is written once per issuer and reason within the window.
#[test]
fn the_unusable_id_token_warning_is_bounded_and_names_no_subject() {
    use crate::idp::IntakeError;
    use attenuo_core::log_limit::LogLimit;
    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf::default();
    let w = buf.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .finish();
    // A dispatcher that lives as long as the process keeps tracing's cached interest in this
    // test's events (as in the idp tests).
    static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
    let limit = LogLimit::new(Duration::from_secs(60));
    let issuer = "https://idp.example";
    let written = tracing::subscriber::with_default(sub, || {
        [
            IntakeError::SubjectInvalid("holds a control character"),
            IntakeError::SubjectInvalid("holds a control character"),
            IntakeError::CritHeader("the header's `crit` is not a non-empty list of names"),
            IntakeError::CritHeader("the header's `crit` is not a non-empty list of names"),
            IntakeError::BadSignature("no".into()),
            IntakeError::Malformed("not base64".into()),
        ]
        .iter()
        .map(|e| super::warn_unusable_id_token(&limit, issuer, e))
        .collect::<Vec<_>>()
    });
    assert_eq!(written, [true, false, true, false, false, false]);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    for (line, reason) in lines.iter().zip(["invalid_subject", "crit_header"]) {
        assert!(
            line.contains(" WARN ")
                && line.contains(issuer)
                && line.contains(&format!("reason=\"{reason}\"")),
            "{line}"
        );
    }
    // Another issuer has a window of its own.
    assert!(super::warn_unusable_id_token(
        &limit,
        "https://other.example",
        &IntakeError::SubjectInvalid("empty"),
    ));
}

/// A whole sign-in at a provider on loopback, with a proxy named by the environment: the
/// discovery document, the code with the client secret, and the key set reach the provider and
/// nothing reaches the proxy. A redirect of the token endpoint is not followed.
#[tokio::test]
async fn a_provider_on_loopback_is_reached_directly() {
    use crate::idp::fetch_proxy_tests::{alone, proxy};
    if !alone(module_path!(), "a_provider_on_loopback_is_reached_directly") {
        return;
    }
    let proxy = proxy().await;
    let h = H::start().await;
    let session = h.sign_in().await;
    assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
    assert_eq!(h.idp.token_calls(), 1);
    assert_eq!(proxy.seen(), [""; 0]);

    for to in ["http://other.test/token", "https://other.test/token"] {
        h.idp.knobs(|k| k.token_redirect = Some(to.into()));
        let (_, code, _) = h.sign_in_refused().await;
        assert_eq!(code, "console_idp_unavailable", "{to}");
        assert_eq!(proxy.seen(), [""; 0], "{to}");
    }
    assert_eq!(h.idp.token_calls(), 3);
}

/// The answer of the token endpoint counts with the status 200 only, whatever its body says. (A
/// 204 has no body on the wire, so its ID token does not arrive either.)
#[tokio::test]
async fn a_token_answer_with_another_status_than_200_signs_nobody_in() {
    let h = H::start().await;
    for status in [
        AxStatus::CREATED,
        AxStatus::ACCEPTED,
        AxStatus::NO_CONTENT,
        AxStatus::PARTIAL_CONTENT,
    ] {
        h.idp.knobs(|k| k.token_status = Some(status));
        let (st, c, _) = h.sign_in_refused().await;
        assert_eq!(
            (st, c.as_str()),
            (StatusCode::BAD_REQUEST, "console_login_code_refused"),
            "{status}"
        );
    }
    // A redirect is not followed, and says nothing of the code.
    h.idp.knobs(|k| k.token_status = Some(AxStatus::FOUND));
    let (st, c, _) = h.sign_in_refused().await;
    assert_eq!(
        (st, c.as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, "console_idp_unavailable")
    );
    assert_eq!(h.live().await, 0);
    h.idp.knobs(|k| k.token_status = Some(AxStatus::OK));
    h.sign_in().await;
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
    assert_eq!(h.live().await, 0);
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
    assert_eq!(h.live().await, 0);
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
    assert_eq!(h.live().await, 0);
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
    assert_eq!(h.live().await, 1);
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
    assert_eq!(h.live().await, 0);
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
async fn sessions_are_capped_per_account() {
    let h = H::start().await;
    let first = h.sign_in().await;
    h.clock.advance(Duration::from_secs(61));
    for _ in 0..super::MAX_SESSIONS_PER_SUBJECT {
        h.sign_in().await;
    }
    assert_eq!(h.live().await, super::MAX_SESSIONS_PER_SUBJECT);
    assert_eq!(
        h.whoami(&first).await.0,
        StatusCode::UNAUTHORIZED,
        "the least recently used one ended"
    );
}

/// Sign-ins in progress are bounded per TCP peer address (an IPv6 /64 counts as one): past
/// the bound the address's own oldest sign-in gives way, so a flood from one address never
/// refuses anyone and never ends another address's sign-in. Headers play no part.
#[tokio::test]
async fn sign_ins_in_progress_are_bounded_per_address() {
    use tower::ServiceExt;
    let h = H::start().await;
    let app = crate::admin_ui::router(h.state.clone(), &h.cfg);
    let start = |peer: &str, forwarded: String| {
        let app = app.clone();
        let peer: std::net::SocketAddr = peer.parse().unwrap();
        async move {
            let mut req = axum::http::Request::builder()
                .uri("/admin/ui/login")
                .header("x-forwarded-for", forwarded)
                .body(axum::body::Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo(peer));
            let r = app.oneshot(req).await.unwrap();
            assert_eq!(r.status(), axum::http::StatusCode::SEE_OTHER);
            started(r.headers())
        }
    };
    let per = super::MAX_PENDING_LOGINS_PER_ADDRESS;
    let victim = start("192.0.2.1:40000", "192.0.2.1".into()).await;
    // One address, many ports and a different forwarded address each time.
    let mut flood = Vec::new();
    // A second apart: the oldest first (sign-ins of one second give way in an order of
    // their own).
    for i in 0..per + 4 {
        h.clock.advance(Duration::from_secs(1));
        let peer = format!("198.51.100.7:{}", 41000 + i);
        flood.push(start(&peer, format!("203.0.113.{i}")).await);
    }
    // The victim's sign-in still completes.
    let code = h.idp.authorize(&victim.location);
    let r = h
        .callback(
            &[("code", &code), ("state", &victim.state)],
            Some(&victim.login_cookie),
        )
        .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER, "{:?}", r.text().await);
    // The flooder's oldest four gave way; its newest `per` are still there.
    for (i, s) in flood.iter().enumerate() {
        let code = h.idp.authorize(&s.location);
        let q = [("code", code.as_str()), ("state", s.state.as_str())];
        if i < 4 {
            let (_, c, _) = h.refused(&q, Some(&s.login_cookie)).await;
            assert_eq!(c, "console_login_state_invalid", "sign-in {i}");
        } else {
            let r = h.callback(&q, Some(&s.login_cookie)).await;
            assert_eq!(r.status(), StatusCode::SEE_OTHER, "sign-in {i}");
        }
    }
    // Two addresses of one IPv6 /64 share the bound.
    let first = start("[2001:db8:1:2::a]:40000", String::new()).await;
    for _ in 1..per {
        h.clock.advance(Duration::from_secs(1));
        start("[2001:db8:1:2::a]:40001", String::new()).await;
    }
    h.clock.advance(Duration::from_secs(1));
    start("[2001:db8:1:2::b]:40000", String::new()).await;
    let code = h.idp.authorize(&first.location);
    let (_, c, _) = h
        .refused(
            &[("code", &code), ("state", &first.state)],
            Some(&first.login_cookie),
        )
        .await;
    assert_eq!(c, "console_login_state_invalid");
}

/// A callback without the login cookie of its `state` changes nothing, whatever else it carries:
/// the browser that has the cookie still completes the sign-in.
#[tokio::test]
async fn a_callback_without_the_login_cookie_changes_nothing() {
    let h = H::start().await;
    let other = h.start_login().await;
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    // This listener gives no peer address, so every request here counts for one: `unknown`.
    let before = h.sign_ins();
    assert_eq!(before, ["unknown", "unknown"]);
    for cookie in [None, Some("x"), Some(other.login_cookie.as_str())] {
        let (_, c, _) = h
            .refused(&[("code", &code), ("state", &s.state)], cookie)
            .await;
        assert_eq!(c, "console_login_state_invalid", "{cookie:?}");
        let (_, c, _) = h
            .refused(&[("error", "access_denied"), ("state", &s.state)], cookie)
            .await;
        assert_eq!(c, "console_login_idp_error", "{cookie:?}");
        assert_eq!(h.sign_ins(), before, "{cookie:?}");
    }
    assert_eq!(h.idp.token_calls(), 0);
    let r = h
        .callback(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER, "{:?}", r.text().await);
    assert_eq!(h.sign_ins(), ["unknown"], "the other one is still there");
}

/// A callback that is refused after it took its sign-in leaves none behind, whichever check
/// refused it.
#[tokio::test]
async fn a_refused_callback_leaves_no_sign_in() {
    let h = H::start().await;
    let issuer = h.idp.issuer.clone();
    for (query, want) in [
        (vec![("error", "access_denied")], "console_login_idp_error"),
        (
            vec![("code", "c"), ("iss", "https://other.example")],
            "console_login_idp_error",
        ),
        (
            vec![("iss", issuer.as_str())],
            "console_login_state_invalid",
        ),
        (vec![("code", "")], "console_login_state_invalid"),
        (vec![("code", "unknown")], "console_login_code_refused"),
    ] {
        let s = h.start_login().await;
        let mut q = query.clone();
        q.push(("state", &s.state));
        let (_, c, _) = h.refused(&q, Some(&s.login_cookie)).await;
        assert_eq!(c, want, "{query:?}");
        assert!(h.sign_ins().is_empty(), "{query:?}: {:?}", h.sign_ins());
    }
    // After the ID token verified: a wrong nonce, and no role.
    for (claim, value, want) in [
        ("nonce", json!("other"), "console_login_id_token_invalid"),
        ("groups", json!(["staff"]), "console_login_no_role"),
    ] {
        h.idp.claims(move |c| {
            c.insert(claim.into(), value.clone());
        });
        let (_, c, _) = h.sign_in_refused().await;
        assert_eq!(c, want);
        assert!(h.sign_ins().is_empty(), "{want}: {:?}", h.sign_ins());
    }
    assert_eq!(h.live().await, 0);
}

/// One address holds at most its share of the sign-ins in progress, those whose callback is
/// under way included, so it never uses up the room of the others. Its callbacks go on when
/// their clients go away, and leave nothing behind.
#[tokio::test]
async fn one_address_cannot_use_up_the_sign_ins() {
    use tower::ServiceExt;
    let h = H::start().await;
    let per = super::MAX_PENDING_LOGINS_PER_ADDRESS;
    let hold = Arc::new(Hold::default());
    h.idp.knobs(|k| k.hold_token = Some(hold.clone()));
    let mut held = Vec::new();
    for _ in 0..per {
        let s = h.start_login().await;
        let url = h.url("/admin/ui/callback");
        held.push(tokio::spawn(async move {
            client()
                .get(url)
                .query(&[("code", "unknown"), ("state", s.state.as_str())])
                .header(
                    "cookie",
                    format!("{}={}", super::LOGIN_COOKIE, s.login_cookie),
                )
                .send()
                .await
        }));
        hold.entered.notified().await;
    }
    let all = h.sign_ins();
    // This listener gives no peer address, so every request to it counts for one: `unknown`.
    assert_eq!(all, vec!["(taken) unknown"; per]);
    // The address has no room for one more, and nothing of it gives way.
    for _ in 0..3 {
        let r = client().get(h.url("/admin/ui/login")).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(set_cookies(r.headers()).is_empty());
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["code"], "console_sign_ins_full", "{v}");
    }
    assert_eq!(h.sign_ins(), all);
    // Any other address starts one.
    let mut req = axum::http::Request::builder()
        .uri("/admin/ui/login")
        .body(axum::body::Body::empty())
        .unwrap();
    let peer: std::net::SocketAddr = "192.0.2.1:40000".parse().unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(peer));
    let r = crate::admin_ui::router(h.state.clone(), &h.cfg)
        .oneshot(req)
        .await
        .unwrap();
    assert_eq!(r.status(), axum::http::StatusCode::SEE_OTHER);
    let theirs = started(r.headers());
    assert_eq!(h.sign_ins().len(), per + 1);

    // Every client goes away while the provider still has the request.
    for t in held {
        t.abort();
        assert!(t.await.is_err());
    }
    h.idp.knobs(|k| k.hold_token = None);
    for _ in 0..per {
        hold.release.notify_one();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The sign-in of the other address is all that is left, and it completes.
    for _ in 0..1_000 {
        if h.sign_ins().len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(h.sign_ins(), ["192.0.2.1"]);
    let code = h.idp.authorize(&theirs.location);
    let r = h
        .callback(
            &[("code", &code), ("state", &theirs.state)],
            Some(&theirs.login_cookie),
        )
        .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER, "{:?}", r.text().await);
    h.no_sign_ins().await;
    h.sign_in().await;
}

/// A session id is chosen by the server at each sign-in: a cookie planted before the sign-in
/// (session fixation) is neither adopted nor kept, and never names a session.
#[tokio::test]
async fn a_planted_session_cookie_is_never_adopted() {
    let h = H::start().await;
    let planted = URL_SAFE_NO_PAD.encode([9u8; 32]);
    assert_eq!(h.whoami(&planted).await.0, StatusCode::UNAUTHORIZED);
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let r = client()
        .get(h.url("/admin/ui/callback"))
        .query(&[("code", &code), ("state", &s.state)])
        .header(
            "cookie",
            format!(
                "{}={planted}; {}={}",
                super::SESSION_COOKIE,
                super::LOGIN_COOKIE,
                s.login_cookie
            ),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let session = cookie_value(&set_cookies(r.headers()), super::SESSION_COOKIE).unwrap();
    assert_ne!(session, planted);
    assert_eq!(h.whoami(&planted).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
    // A second sign-in of the same account has its own id.
    assert_ne!(h.sign_in().await, session);
}

/// What a copy of the database holds of sign-in: SHA-256 digests. No session cookie, CSRF
/// token, login cookie, `state`, nonce or PKCE verifier is in any of its files, so a stolen
/// backup does not let anyone act as an operator or finish a sign-in in progress.
#[tokio::test]
async fn the_database_holds_no_secret_of_a_sign_in() {
    let h = H::start().await;
    let session = h.sign_in().await;
    let csrf = h.csrf(&session).await;
    let pending = h.start_login().await;
    let q: HashMap<String, String> = reqwest::Url::parse(&pending.location)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    let (nonce, verifier) = super::derived(&pending.login_cookie);
    assert_eq!(q["nonce"], nonce);
    assert_eq!(
        q["code_challenge"],
        URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
    );
    let id = URL_SAFE_NO_PAD.decode(&session).unwrap();
    let mut files = Vec::new();
    for e in std::fs::read_dir(h.dir.path()).unwrap() {
        let p = e.unwrap().path();
        if p.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("audit.sqlite")
        {
            files.push((p.clone(), std::fs::read(&p).unwrap()));
        }
    }
    let has = |needle: &[u8]| {
        files
            .iter()
            .any(|(_, b)| b.windows(needle.len()).any(|w| w == needle))
    };
    // The scan sees the rows: their digests are there.
    assert!(
        has(&Sha256::digest(&id)),
        "the session row is not in the files"
    );
    assert!(has(&Sha256::digest(pending.state.as_bytes())));
    assert!(has(&Sha256::digest(pending.login_cookie.as_bytes())));
    for (name, secret) in [
        ("session cookie", session.as_bytes()),
        ("session id", &id[..]),
        ("CSRF token", csrf.as_bytes()),
        ("login cookie", pending.login_cookie.as_bytes()),
        ("state", pending.state.as_bytes()),
        ("nonce", nonce.as_bytes()),
        ("PKCE verifier", verifier.as_bytes()),
    ] {
        assert!(!has(secret), "the {name} is in the database files");
    }
}

/// A session names the client id it was signed in with, and no account while accounts are not
/// configured.
#[tokio::test]
async fn a_session_keeps_the_client_id_of_its_sign_in() {
    use attenuo_audit::ConsoleSessionStore;
    let h = H::start().await;
    let session = h.sign_in().await;
    let id: [u8; 32] = Sha256::digest(URL_SAFE_NO_PAD.decode(&session).unwrap()).into();
    let limits = attenuo_audit::ConsoleLimits {
        idle_seconds: 900,
        touch_every_seconds: 60,
        clock_step_seconds: 60,
        max_sessions: 10,
        max_sessions_per_subject: 5,
        max_pending_logins: 10,
        max_pending_logins_per_client: 5,
    };
    let store = attenuo_audit::SqliteLeaseStore::open(h.dir.path().join("audit.sqlite")).unwrap();
    let row = store
        .console_peek_session(&id, &limits, h.state.now().unix_timestamp())
        .unwrap()
        .expect("the session is stored");
    assert_eq!(row.client_id.as_deref(), Some(CLIENT_ID));
    assert_eq!(row.external_id, None);
}

/// A session made with another issuer or client id than the configured one ends at its next
/// request, whatever its claims map to. One from before the client id was kept is judged by its
/// issuer alone.
#[tokio::test]
async fn a_session_of_another_issuer_or_client_id_ends() {
    let h = H::start().await;
    let row = |session: &str, set: &str| {
        let id = Sha256::digest(URL_SAFE_NO_PAD.decode(session).unwrap());
        rusqlite::Connection::open(&h.cfg.audit.sqlite_path)
            .unwrap()
            .execute(
                &format!("UPDATE console_sessions SET {set} WHERE id_sha256 = ?1"),
                [id.as_slice()],
            )
            .unwrap()
    };
    for (set, stays) in [
        ("issuer = issuer", true),
        ("client_id = NULL", true),
        ("issuer = 'https://other.example'", false),
        ("client_id = 'another-client'", false),
        ("issuer = 'https://other.example', client_id = NULL", false),
    ] {
        let session = h.sign_in().await;
        assert_eq!(h.whoami(&session).await.0, StatusCode::OK, "{set}");
        let live = h.live().await;
        assert_eq!(row(&session, set), 1, "{set}");
        let (st, v) = h.whoami(&session).await;
        if stays {
            assert_eq!(st, StatusCode::OK, "{set}: {v}");
            assert_eq!(h.live().await, live, "{set}");
        } else {
            assert_eq!(st, StatusCode::UNAUTHORIZED, "{set}: {v}");
            assert_eq!(v["code"], "console_session_invalid", "{set}: {v}");
            assert_eq!(h.live().await, live - 1, "{set}: it is deleted");
        }
    }
}

/// After a restart with another client id, a session of the one before ends at its next request,
/// also with no `[admin_ui.scim]`.
#[tokio::test]
async fn a_new_client_id_ends_the_sessions_of_the_old_one() {
    let mut h = H::start().await;
    let session = h.sign_in().await;
    h.cfg.admin_ui.oidc.as_mut().unwrap().client_id = "another-client".into();
    let h = h.restart().await;
    assert_eq!(h.live().await, 1, "the start itself ends nothing");
    let (st, v) = h.whoami(&session).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{v}");
    assert_eq!(v["code"], "console_session_invalid", "{v}");
    assert_eq!(h.live().await, 0);
}

/// Sessions and sign-ins survive a restart on the same database file: a signed-in browser
/// stays signed in, and a sign-in started before the restart completes after it.
#[tokio::test]
async fn sessions_and_sign_ins_survive_a_restart() {
    let h = H::start().await;
    let session = h.sign_in().await;
    let gone = h.sign_in().await;
    let csrf = h.csrf(&gone).await;
    let r = h
        .session_req(reqwest::Method::POST, "/admin/ui/logout", &gone)
        .header("origin", &h.origin)
        .header(super::CSRF_HEADER, &csrf)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let h = h.restart().await;
    let (st, who) = h.whoami(&session).await;
    assert_eq!(st, StatusCode::OK, "{who}");
    assert_eq!(who["role"], "admin");
    assert_eq!(h.whoami(&gone).await.0, StatusCode::UNAUTHORIZED);
    let r = h
        .callback(
            &[("code", &code), ("state", &s.state)],
            Some(&s.login_cookie),
        )
        .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER, "{:?}", r.text().await);
    assert_eq!(h.live().await, 2);
}

/// The maintenance pass deletes sign-ins and sessions that ended.
#[tokio::test]
async fn the_maintenance_pass_prunes_what_ended() {
    let h = H::start().await;
    h.sign_in().await;
    h.start_login().await;
    assert_eq!(crate::prune_console_sessions(&h.state).await, 0);
    h.clock.advance(Duration::from_secs(16 * 60));
    assert_eq!(h.live().await, 0);
    assert_eq!(crate::prune_console_sessions(&h.state).await, 2);
    assert_eq!(crate::prune_console_sessions(&h.state).await, 0);
}

/// The `[admin_ui.oidc]` of a config file with `roles`, for a reload; an `admin` mapping has
/// `scope = "platform"`, as in [`config`].
fn roles_file(h: &H, roles: &[(&str, &str)]) -> String {
    let mut t = format!(
        "[admin_ui.oidc]\nissuer = \"{}\"\nclient_id = \"{CLIENT_ID}\"\nroles = [\n",
        h.idp.issuer
    );
    for (value, role) in roles {
        let scope = if *role == "admin" {
            "scope = \"platform\", "
        } else {
            ""
        };
        t.push_str(&format!(
            "  {{ claim = \"groups\", value = \"{value}\", {scope}role = \"{role}\" }},\n"
        ));
    }
    t.push_str("]\n");
    t
}

impl H {
    async fn reload(&self, text: &str) -> (StatusCode, Value) {
        std::fs::write(self.cfg.source_path.as_ref().unwrap(), text).unwrap();
        let r = client()
            .post(self.admin.url("/admin/operators/reload"))
            .bearer_auth(ADMIN)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        let status = r.status();
        (status, r.json().await.unwrap())
    }
}

/// `POST /admin/operators/reload` re-reads the role mappings, and every live session's role is
/// worked out again with them (plan test 7): a narrowed mapping lowers the role at the next
/// request, and a session whose claims map to no role any more ends. A mapping with a scope
/// other than the platform is refused (the part of plan test 6 there is without tenancy).
#[tokio::test]
async fn a_reload_recomputes_every_sessions_role() {
    let h = H::start_config(|cfg, dir| {
        let path = dir.join("attenuo.toml");
        std::fs::write(&path, "").unwrap();
        cfg.source_path = Some(path);
    })
    .await;
    let admin = h.sign_in().await;
    h.idp.claims(|c| {
        c.insert("groups".into(), json!([VIEWERS]));
    });
    let viewer = h.sign_in().await;
    assert_eq!(h.whoami(&admin).await.1["role"], "admin");
    assert_eq!(h.whoami(&viewer).await.1["role"], "viewer");

    // The same mappings: unchanged.
    let same = roles_file(&h, &[(VIEWERS, "viewer"), (ADMINS, "admin")]);
    let (st, v) = h.reload(&same).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["console_roles"], "unchanged");

    // Narrowed: the admins' group now maps to viewer.
    let narrowed = roles_file(&h, &[(VIEWERS, "viewer"), (ADMINS, "viewer")]);
    let (st, v) = h.reload(&narrowed).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["console_roles"], "changed");
    let (st, who) = h.whoami(&admin).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(who["role"], "viewer");
    let lease = h.mint_lease().await;
    let r = h
        .session_req(
            reqwest::Method::POST,
            &format!("/admin/leases/{lease}/revoke"),
            &admin,
        )
        .header("origin", &h.origin)
        .header(super::CSRF_HEADER, who["csrf_token"].as_str().unwrap())
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN, "{:?}", r.text().await);
    assert!(h.lease_active(&lease).await);

    // Removed: no mapping for the admins' group: that session ends, the viewer's stays.
    let removed = roles_file(&h, &[(VIEWERS, "viewer")]);
    let (st, v) = h.reload(&removed).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["console_roles"], "changed");
    let (st, v) = h.whoami(&admin).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(v["code"], "console_session_invalid");
    assert_eq!(h.whoami(&viewer).await.1["role"], "viewer");
    assert_eq!(h.live().await, 1, "the ended session was deleted");

    // Mappings that break a start rule are refused, and the ones in force stay.
    let bad = format!(
        "[admin_ui.oidc]\nroles = [{{ claim = \"groups\", value = \"{VIEWERS}\", \
         scope = \"tenant-a\", role = \"admin\" }}]\n"
    );
    let (st, v) = h.reload(&bad).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["code"], "operators_invalid");
    let (st, v) = h.reload("[admin_ui.oidc]\nroles = []\n").await;
    assert_eq!(
        (st, v["code"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("operators_invalid"))
    );
    assert_eq!(h.whoami(&viewer).await.1["role"], "viewer");

    // A file without the section: sign-in stays on with the mappings in force.
    let (st, v) = h.reload("").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["console_roles"], "restart_needed");
    assert_eq!(h.whoami(&viewer).await.1["role"], "viewer");
    let reloads: Vec<_> = h
        .records()
        .into_iter()
        .filter(|r| r.tool == "admin.operators.reload")
        .collect();
    assert!(reloads.len() >= 6, "{}", reloads.len());
}

/// The role mappings are a set of the cluster's digests (`console_roles`), so a node whose
/// mappings differ shows drift and a takeover compares them: the operators reload that puts
/// new mappings in force changes the digest in memory. The digest is of the mappings as a
/// set: the highest role any matching mapping gives wins, so their order and a repeated
/// mapping decide nothing and change nothing. A file without the section keeps the mappings
/// in force, and their digest. The digest holds no claim value in clear. (The digest of the
/// files on disk, and the drift and the refused takeover it makes, are in
/// `tests/cluster_postgres.rs`, `a_standby_with_older_console_roles_does_not_take_over`.)
#[tokio::test]
async fn the_console_roles_are_a_digest_set_that_a_reload_updates() {
    let h = H::start_config(|cfg, dir| {
        let path = dir.join("attenuo.toml");
        std::fs::write(&path, "").unwrap();
        cfg.source_path = Some(path);
    })
    .await;
    let set = "console_roles";
    let in_memory = |h: &H| {
        crate::cluster_status::in_memory(&h.state)
            .0
            .get(set)
            .cloned()
            .expect("a console_roles digest with sign-in on")
    };
    let start = in_memory(&h);
    assert_eq!(start.len(), 64, "{start}");
    for value in [VIEWERS, ADMINS, "groups"] {
        assert!(!start.contains(value));
    }

    // Another order, one mapping twice: the same set, the same digest.
    let same = roles_file(
        &h,
        &[(ADMINS, "admin"), (VIEWERS, "viewer"), (ADMINS, "admin")],
    );
    let (st, v) = h.reload(&same).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(in_memory(&h), start);

    // Other mappings: the digest in force is theirs from the reload on.
    let narrowed = roles_file(&h, &[(VIEWERS, "viewer"), (ADMINS, "viewer")]);
    let want = crate::cluster_status::console_roles_digest(
        &crate::config::roles_from_toml(&narrowed).unwrap().unwrap(),
        &h.oidc.digest_settings(),
    );
    assert_ne!(want, start);
    let (st, v) = h.reload(&narrowed).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["console_roles"], "changed");
    assert_eq!(in_memory(&h), want);

    // No section: the mappings in force stay, and so does their digest.
    let (st, v) = h.reload("").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(v["console_roles"], "restart_needed");
    assert_eq!(in_memory(&h), want);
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
fn the_section_in_a_real_config_is_accepted_and_its_checks_apply() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(
        dir.path(),
        "127.0.0.1:9101".parse().unwrap(),
        "https://idp.example",
        "x",
    );
    // A real start takes the section: the state has sign-in on.
    let state = AppState::from_config(&cfg).unwrap();
    assert!(state.console_oidc().is_some());
    drop(state);
    let metrics = crate::metrics::Metrics::new();
    let store: Arc<dyn attenuo_audit::ConsoleSessionStore> =
        Arc::new(attenuo_audit::MemoryLeaseStore::new());
    // The constructor's own checks: the console listener must be on, the transport rule, the
    // secret file's mode.
    let mut off = cfg.clone();
    off.admin_ui.enabled = false;
    let e = super::ConsoleOidc::from_config(&off, metrics.clone(), store.clone())
        .err()
        .unwrap()
        .to_string();
    assert!(e.contains("needs the console listener"), "{e}");
    let mut public = cfg.clone();
    public.admin_ui.listen = "0.0.0.0:9101".parse().unwrap();
    let e = super::ConsoleOidc::from_config(&public, metrics.clone(), store.clone())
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
        let e = super::ConsoleOidc::from_config(&cfg, metrics.clone(), store.clone())
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("client_secret_file"), "{e}");
        assert!(!e.contains("\nx"), "{e}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(!metrics.render().contains("console_token_logins_total"));
    assert!(!metrics.render().contains("console_session_lookups_total"));
    let on = super::ConsoleOidc::from_config(&cfg, metrics.clone(), store.clone())
        .unwrap()
        .unwrap();
    assert_eq!(on.sessions().lookups().free().0, 16);
    // On Postgres the turns of the session look-ups follow the pool.
    let mut pooled = cfg.clone();
    pooled.store.backend = crate::config::StoreBackend::Postgres;
    pooled.store.pool_size = 4;
    let on = super::ConsoleOidc::from_config(&pooled, metrics.clone(), store.clone())
        .unwrap()
        .unwrap();
    assert_eq!(on.sessions().lookups().free().0, 1);
    assert!(metrics
        .render()
        .contains("attenuo_console_token_logins_total 0\n"));
}

/// What a route writes to its end keeps the place of its request when the client goes away.
#[tokio::test]
async fn work_that_goes_to_its_end_keeps_the_place_of_its_request() {
    let place = Arc::new(());
    let (began, begins) = tokio::sync::oneshot::channel::<()>();
    let (go, wait) = tokio::sync::oneshot::channel::<()>();
    let work = super::to_the_end(async move {
        began.send(()).unwrap();
        let _ = wait.await;
    });
    let request = tokio::spawn(crate::place::holding(Arc::clone(&place), work));
    begins.await.unwrap();
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    assert_eq!(Arc::strong_count(&place), 2);
    go.send(()).unwrap();
    let given_back = async {
        while Arc::strong_count(&place) > 1 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let in_time = Duration::from_secs(20);
    tokio::time::timeout(in_time, given_back).await.unwrap();
}

mod email_tests;
mod lookup_tests;
mod scim_tests;
mod step_up_tests;
mod tenant_views_tests;

/// The console's gate checks the admin scope with tenancy on (ADR-0039 section 4), for a
/// bearer and for a sign-in session as the admin API's gate does: a tenant's operator reaches
/// none of the default tenant's routes on the console and answers as for an unknown tenant;
/// `[admin] token` reaches them; a sign-in session whose claims map to the platform's role
/// only (`scope = "platform"`) reaches `whoami`, which shows that, and none of the default
/// tenant's routes.
#[tokio::test]
async fn the_console_checks_the_admin_scope_with_tenancy_on() {
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::new();
    let secret = format!("s{}", hex::encode(super::random32()));
    let idp = Idp::start(clock.clone(), &secret).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = config(dir.path(), addr, &idp.issuer, &secret);
    // One tenant, `alpha`, with one operator of role admin.
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let (tenants, keys) = (root.join("tenants"), root.join("keys"));
    std::fs::create_dir_all(tenants.join("alpha")).unwrap();
    std::fs::create_dir(&keys).unwrap();
    let alpha_token = format!("alpha-op-{}", hex::encode(super::random32()));
    std::fs::write(
        tenants
            .join("alpha")
            .join(crate::tenancy::spec::TENANT_FILE),
        format!(
            "display_name = \"alpha\"\n[[operators]]\nname = \"ann\"\ntoken_sha256 = \"{}\"\n\
             role = \"admin\"\n",
            crate::operators::token_sha256_hex(&alpha_token)
        ),
    )
    .unwrap();
    let mut with = cfg.clone();
    with.server.public_url = Some("https://attenuo.example".into());
    with.tenancy = Some(crate::config::TenancySection {
        enabled: true,
        directory: Some(tenants),
        keys_directory: Some(keys),
        egress_allow: vec!["mcp.example.com".into()],
        ..crate::config::TenancySection::default()
    });
    let state = Arc::new(
        AppState::on_enabled_store_for_tests(
            &with,
            clock.clone(),
            crate::state::Storage::Sqlite(None),
            None,
        )
        .unwrap(),
    );
    let oidc = state.console_oidc().expect("sign-in is on").clone();
    let console = spawn_router_on(listener, crate::admin_ui::router(state.clone(), &cfg))
        .await
        .unwrap();
    let main = spawn_router(crate::router(state.clone(), Vec::new(), &cfg))
        .await
        .unwrap();
    let admin = spawn_router(crate::admin_router(state.clone()))
        .await
        .unwrap();
    let h = H {
        idp,
        state,
        oidc,
        clock,
        console,
        main,
        admin,
        origin: format!("http://localhost:{}", cfg.admin_ui.listen.port()),
        cfg,
        dir,
    };
    let bearer = |path: &str, token: &str| client().get(h.url(path)).bearer_auth(token).send();
    // `[admin] token`: the default tenant's routes, as the platform's admin.
    let r = bearer("/admin/audit", ADMIN).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = bearer("/admin/whoami", ADMIN).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let who: Value = r.json().await.unwrap();
    assert_eq!(who["scope"], json!({"platform": true, "tenant": "default"}));
    // Alpha's operator: the console tries the platform's credentials only, so its token is an
    // unknown credential there, whoami included.
    for path in ["/admin/whoami", "/admin/audit", "/admin/policies"] {
        let r = bearer(path, &alpha_token).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{path}");
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["code"], "invalid_token", "{path}");
    }
    // A sign-in session with the platform's role only: `whoami` names it and no tenant.
    let session = h.sign_in().await;
    let (st, who) = h.whoami(&session).await;
    assert_eq!(st, StatusCode::OK, "{who}");
    assert_eq!(who["roles"], json!({"platform": "admin", "tenants": []}));
    let csrf = super::csrf_token_of(&super::cookie_bytes(&session).unwrap());
    for path in ["/admin/audit", "/admin/policies"] {
        let r = h
            .session_req(reqwest::Method::GET, path, &session)
            .header(super::CSRF_HEADER, &csrf)
            .send()
            .await
            .unwrap();
        let status = r.status();
        let v: Value = r.json().await.unwrap();
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {v}");
        assert_eq!(v["code"], "tenant_unknown", "{path}");
    }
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
        Refusal::SessionsFull,
        Refusal::TenantSessionsFull,
        Refusal::IdpUnavailable,
        Refusal::KeysUnavailable,
        Refusal::Overloaded,
        Refusal::Store,
        Refusal::StepUpAuthTimeMissing,
        Refusal::StepUpNotFresh,
        Refusal::StepUpAcrMismatch,
        Refusal::StepUpSubjectMismatch,
        Refusal::StepUpSessionGone,
    ] {
        assert_eq!(r.code(), r.into_api().stable_code(), "{r:?}");
    }
}

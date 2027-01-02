//! The connect pages (ADR-0046 section 8) through a whole server: the default tenant, `alpha` and
//! `beta` have the same two identity providers and the same sign-in entries, `company` at the
//! first and `partner` at the second. The test is the browser, with the cookies a browser would
//! hold, and the user at the provider.
//!
//! No released path accepts `[connect]`; the config here is made to accept it
//! ([`Config::accepting_user_connections_for_tests`]).

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use attenuo_core::clock::ManualClock;
use axum::extract::State as Shared;
use axum::http::header;
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use jsonwebtoken::{Algorithm, EncodingKey};
use sha2::Digest as _;
use tokio::sync::Semaphore;

use super::*;

const TENANTS: [&str; 3] = ["default", "alpha", "beta"];
const ENTRIES: [&str; 2] = ["company", "partner"];
const CLIENT: &str = "attenuo-connect";

// --- the identity provider --------------------------------------------------------------------

/// What a user did at the provider: what the code stands for.
#[derive(Clone)]
struct Grant {
    challenge: String,
    redirect_uri: String,
    claims: Value,
}

#[derive(Clone, Default)]
struct Knobs {
    /// More fields of the discovery document.
    discovery: Value,
    /// Requests for a token wait for a permit.
    hold: Option<Arc<Semaphore>>,
    /// Requests for the discovery document do.
    hold_discovery: Option<Arc<Semaphore>>,
    /// The token endpoint answers `503`.
    down: bool,
    /// What the token endpoint answers, whatever the code: a status and a `Retry-After`.
    answers: Option<(u16, Option<&'static str>)>,
}

struct Provider {
    issuer: String,
    key: EncodingKey,
    x: String,
    knobs: Mutex<Knobs>,
    /// By the code. A code is taken once.
    grants: Mutex<HashMap<String, Grant>>,
    /// The code and the secret of each request for a token.
    asked: Mutex<Vec<(String, String)>>,
    /// The ID tokens given.
    given: Mutex<Vec<String>>,
    /// The requests for the discovery document.
    discovered: std::sync::atomic::AtomicUsize,
    clock: Arc<ManualClock>,
}

async fn discovery(Shared(p): Shared<Arc<Provider>>) -> axum::Json<Value> {
    p.discovered
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let hold = p.knobs.lock().unwrap().hold_discovery.clone();
    if let Some(hold) = hold {
        hold.acquire().await.unwrap().forget();
    }
    let at = &p.issuer;
    let mut doc = json!({
        "issuer": at, "authorization_endpoint": format!("{at}/authorize"),
        "token_endpoint": format!("{at}/token"), "jwks_uri": format!("{at}/jwks"),
        "subject_types_supported": ["public"],
    });
    if let Value::Object(more) = &p.knobs.lock().unwrap().discovery {
        doc.as_object_mut().unwrap().extend(more.clone());
    }
    axum::Json(doc)
}

async fn keys(Shared(p): Shared<Arc<Provider>>) -> axum::Json<Value> {
    axum::Json(
        json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
        "kid": "idp-1", "x": p.x}]}),
    )
}

async fn token(Shared(p): Shared<Arc<Provider>>, headers: HeaderMap, body: String) -> Response {
    let form: HashMap<String, String> = serde_urlencoded::from_str(&body).unwrap();
    let basic = headers["authorization"].to_str().unwrap();
    let basic = STANDARD.decode(basic.strip_prefix("Basic ").unwrap());
    let basic = String::from_utf8(basic.unwrap()).unwrap();
    let asked = (form["code"].clone(), basic);
    p.asked.lock().unwrap().push(asked);
    let knobs = p.knobs.lock().unwrap().clone();
    if let Some(hold) = knobs.hold {
        hold.acquire().await.unwrap().forget();
    }
    if knobs.down {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    if let Some((status, retry_after)) = knobs.answers {
        let mut answer = StatusCode::from_u16(status).unwrap().into_response();
        if let Some(seconds) = retry_after {
            let seconds = axum::http::HeaderValue::from_static(seconds);
            answer.headers_mut().insert(header::RETRY_AFTER, seconds);
        }
        return answer;
    }
    let grant = p.grants.lock().unwrap().remove(&form["code"]);
    let verifier = sha2::Sha256::digest(form["code_verifier"].as_bytes());
    let good = grant.filter(|g| {
        g.challenge == URL_SAFE_NO_PAD.encode(verifier) && g.redirect_uri == form["redirect_uri"]
    });
    let Some(mut grant) = good else {
        let error = json!({"error": "invalid_grant"});
        return (StatusCode::BAD_REQUEST, axum::Json(error)).into_response();
    };
    let now = attenuo_core::Clock::now_utc(p.clock.as_ref()).unix_timestamp();
    let claims = grant.claims.as_object_mut().unwrap();
    for (name, at) in [("iat", now), ("exp", now + 300)] {
        claims.entry(name).or_insert(json!(at));
    }
    let mut head = jsonwebtoken::Header::new(Algorithm::EdDSA);
    head.kid = Some("idp-1".into());
    let id_token = jsonwebtoken::encode(&head, &grant.claims, &p.key).unwrap();
    p.given.lock().unwrap().push(id_token.clone());
    axum::Json(json!({"access_token": "x", "token_type": "Bearer", "id_token": id_token}))
        .into_response()
}

/// A user's answer at the provider: where the browser is sent back to.
struct Back {
    path: String,
    state: String,
    code: String,
}

impl Provider {
    async fn spawn(clock: &Arc<ManualClock>) -> (Arc<Self>, Spawned) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let made = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: issuer.clone(),
            audience: CLIENT.into(),
            max_depth: 4,
            default_ttl: time::Duration::seconds(300),
        });
        let provider = Arc::new(Self {
            issuer,
            key: EncodingKey::from_ed_pem(made.private_key_pem().as_bytes()).unwrap(),
            x: URL_SAFE_NO_PAD.encode(made.detached_signer().public_key()),
            knobs: Mutex::default(),
            grants: Mutex::default(),
            asked: Mutex::default(),
            given: Mutex::default(),
            discovered: Default::default(),
            clock: clock.clone(),
        });
        let app = axum::Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(keys))
            .route("/token", post(token))
            .with_state(provider.clone());
        let spawned = attenuo_proxy::testing::spawn_router_on(listener, app).await;
        (provider, spawned.unwrap())
    }

    /// The user signs in at the address `to`, and the ID token will have the claims `more` beside
    /// the usual ones.
    fn sign_in(&self, to: &str, more: Value) -> Back {
        let url = reqwest::Url::parse(to).unwrap();
        assert!(
            to.starts_with(&format!("{}/authorize?", self.issuer)),
            "{to}"
        );
        let asked: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(asked["code_challenge_method"], "S256");
        assert_eq!(asked["client_id"], CLIENT);
        let mut claims = json!({
            "iss": self.issuer, "aud": CLIENT, "sub": "1001", "name": "Alice Example",
            "nonce": asked["nonce"],
        });
        let all = claims.as_object_mut().unwrap();
        for (name, value) in more.as_object().unwrap() {
            all.insert(name.clone(), value.clone());
        }
        all.retain(|_, value| !value.is_null());
        let code = format!("code-{}", uuid::Uuid::new_v4().simple());
        let grant = Grant {
            challenge: asked["code_challenge"].clone(),
            redirect_uri: asked["redirect_uri"].clone(),
            claims,
        };
        self.grants.lock().unwrap().insert(code.clone(), grant);
        Back {
            path: asked["redirect_uri"].strip_prefix(PUBLIC).unwrap().into(),
            state: asked["state"].clone(),
            code,
        }
    }

    fn asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }

    fn set(&self, change: impl FnOnce(&mut Knobs)) {
        change(&mut self.knobs.lock().unwrap());
    }
}

impl Back {
    fn url(&self) -> String {
        format!("{}?code={}&state={}", self.path, self.code, self.state)
    }

    fn url_with(&self, more: &str) -> String {
        format!("{}&{more}", self.url())
    }
}

fn iss(issuer: &str) -> String {
    let enc: String = form_urlencoded::byte_serialize(issuer.as_bytes()).collect();
    format!("iss={enc}")
}

// --- the browser ------------------------------------------------------------------------------

struct Page {
    status: StatusCode,
    headers: HeaderMap,
    text: String,
}

impl Page {
    fn to(&self) -> &str {
        assert_eq!(self.status, StatusCode::SEE_OTHER, "{}", self.text);
        self.headers["location"].to_str().unwrap()
    }

    fn set_cookies(&self) -> Vec<&str> {
        let all = self.headers.get_all(header::SET_COOKIE).iter();
        all.map(|v| v.to_str().unwrap()).collect()
    }

    /// The token in the form of the page.
    fn form_token(&self) -> String {
        let (_, rest) = self.text.split_once("name=\"csrf\" value=\"").unwrap();
        rest.split_once('"').unwrap().0.to_owned()
    }
}

#[derive(Clone, Default)]
struct Browser {
    cookies: BTreeMap<String, String>,
    /// The address its requests come from.
    address: Option<std::net::SocketAddr>,
}

impl Browser {
    fn cookie_header(&self) -> String {
        let all = self.cookies.iter().map(|(n, v)| format!("{n}={v}"));
        all.collect::<Vec<_>>().join("; ")
    }

    async fn send(
        &mut self,
        app: &axum::Router,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: String,
    ) -> Page {
        let mut req = Request::builder().method(method).uri(path);
        if !self.cookies.is_empty() {
            req = req.header(header::COOKIE, self.cookie_header());
        }
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let mut req = req.body(Body::from(body)).unwrap();
        if let Some(address) = self.address {
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo(address));
        }
        let answer = app.clone().oneshot(req).await.unwrap();
        let (parts, body) = answer.into_parts();
        let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
        let page = Page {
            status: parts.status,
            headers: parts.headers,
            text: String::from_utf8(body.to_vec()).unwrap(),
        };
        for set in page.set_cookies() {
            let (pair, how) = set.split_once("; ").unwrap();
            let (name, value) = pair.split_once('=').unwrap();
            // What a browser asks of a `__Host-` cookie.
            assert!(name.starts_with("__Host-attenuo-connect"), "{name}");
            let how = how.strip_prefix("HttpOnly; Secure; SameSite=Lax; Path=/");
            match how.unwrap() {
                "" => self.cookies.insert(name.into(), value.into()),
                "; Max-Age=0" => self.cookies.remove(name),
                other => panic!("{other}"),
            };
        }
        page
    }

    async fn get(&mut self, app: &axum::Router, path: &str) -> Page {
        self.send(app, "GET", path, &[], String::new()).await
    }

    /// The form of a sign-out, as a browser sends it.
    async fn sign_out(&mut self, app: &axum::Router, tenant: &str, token: &str) -> Page {
        let headers = [
            ("origin", PUBLIC),
            ("sec-fetch-site", "same-origin"),
            ("content-type", "application/x-www-form-urlencoded"),
        ];
        let path = format!("{}/connect/sign-out", start(tenant));
        self.send(app, "POST", &path, &headers, format!("csrf={token}"))
            .await
    }
}

fn session_cookie(tenant: &str) -> String {
    format!("__Host-attenuo-connect.{tenant}")
}

fn start(tenant: &str) -> String {
    match tenant {
        "default" => String::new(),
        _ => format!("/t/{tenant}"),
    }
}

// --- the server -------------------------------------------------------------------------------

fn write_secret(path: &std::path::Path, value: &str) {
    std::fs::write(path, value).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn idp_secret(tenant: &str, entry: &str) -> String {
    format!("{tenant}-at-{entry}-{}", "s".repeat(12))
}

/// The providers, the sign-ins and a tool, with the secrets under `dir`.
fn connect_sections(idps: [&str; 2], dir: &str) -> String {
    let mut text = String::new();
    for idp in idps {
        text += &format!("[[idps]]\nissuer = \"{idp}\"\njwks_url = \"{idp}/jwks\"\n");
    }
    text += "[connect]\nenabled = true\n";
    for (name, idp) in ENTRIES.iter().zip(idps) {
        text += &format!(
            "[[connect.sign_in]]\nname = \"{name}\"\nidp = \"{idp}\"\nclient_id = \"{CLIENT}\"\n\
             client_secret_path = \"{dir}{name}.secret\"\n"
        );
    }
    text += &format!(
        "[[upstream_providers]]\nname = \"tracker\"\nclient_id = \"attenuo-at-tracker\"\n\
         client_secret_path = \"{dir}tracker.secret\"\n\
         authorize_url = \"https://auth.tracker.test/authorize\"\n\
         token_url = \"https://auth.tracker.test/token\"\n\
         issuer = \"https://auth.tracker.test\"\n\
         [[upstreams]]\nname = \"github\"\nurl = \"https://mcp.example.com/github\"\n\
         [upstreams.credential]\nkind = \"user_connection\"\nprovider = \"tracker\"\n"
    );
    text
}

fn fixture(idps: [&str; 2]) -> Fixture {
    let mut f = fixture_at("https://mcp.example.com/github");
    let tenancy = f.config.tenancy.as_mut().unwrap();
    tenancy.egress_allow.push("auth.tracker.test".into());
    let platform = format!("{}/", f._tmp.path().canonicalize().unwrap().display());
    for (tenant, dir) in [
        ("default", std::path::PathBuf::from(&platform)),
        ("alpha", f.tenant_dir("alpha")),
        ("beta", f.tenant_dir("beta")),
    ] {
        for name in ["company", "partner", "tracker"] {
            let path = dir.join(format!("{name}.secret"));
            write_secret(&path, &idp_secret(tenant, name));
        }
    }
    let own = Config::from_toml(&format!(
        "[server]\npublic_url = \"{PUBLIC}\"\n[issuer]\nissuer = \"{PUBLIC}\"\n{}",
        connect_sections(idps, &platform)
    ))
    .unwrap();
    f.config.idps = own.idps;
    f.config.connect = own.connect;
    f.config.upstream_providers = own.upstream_providers;
    f.config.upstreams = own.upstreams;
    f.config = f.config.accepting_user_connections_for_tests();
    for tenant in ["alpha", "beta"] {
        f.edit_tenant(tenant, |t| {
            let (before, _) = t.split_once("[[idps]]").unwrap();
            format!("{before}{}", connect_sections(idps, ""))
        });
    }
    f
}

struct Bed {
    f: Fixture,
    app: axum::Router,
    state: Arc<AppState>,
    clock: Arc<ManualClock>,
    /// The keys the connections are sealed with.
    deployment: crate::encryption::store_tests::Deployment,
    /// The providers of the entries, in their order.
    idps: [Arc<Provider>; 2],
    _spawned: [Spawned; 2],
}

impl Bed {
    async fn new() -> Self {
        Self::with(|_| {}).await
    }

    async fn with(edit: impl FnOnce(&mut Fixture)) -> Self {
        let clock = ManualClock::new();
        let (first, one) = Provider::spawn(&clock).await;
        let (second, two) = Provider::spawn(&clock).await;
        let mut f = fixture([&first.issuer, &second.issuer]);
        edit(&mut f);
        // The connections of the users are kept sealed or not at all.
        let deployment = crate::encryption::store_tests::Deployment::default();
        deployment.seal_the_next_store();
        let (app, state) = match f.config.tenancy {
            Some(_) => f.server_on(clock.clone()),
            // The store of such a server is not enabled for tenancy.
            None => crate::build_with_clock(&f.config, clock.clone()).unwrap(),
        };
        Self {
            f,
            app,
            state,
            clock,
            deployment,
            idps: [first, second],
            _spawned: [one, two],
        }
    }

    fn idp(&self, entry: &str) -> &Provider {
        let at = ENTRIES.iter().position(|e| *e == entry).unwrap();
        &self.idps[at]
    }

    /// `browser` begins a sign-in: where it is sent.
    async fn begin(&self, browser: &mut Browser, tenant: &str, entry: &str) -> String {
        let path = format!("{}/connect/sign-in?with={entry}", start(tenant));
        browser.get(&self.app, &path).await.to().to_owned()
    }

    /// A whole sign-in of the user with the claims `more`: the answer to the callback.
    async fn come_back(
        &self,
        browser: &mut Browser,
        tenant: &str,
        entry: &str,
        more: Value,
    ) -> Page {
        let to = self.begin(browser, tenant, entry).await;
        let back = self.idp(entry).sign_in(&to, more);
        browser.get(&self.app, &back.url()).await
    }

    async fn sign_in(&self, browser: &mut Browser, tenant: &str, entry: &str, more: Value) {
        let page = self.come_back(browser, tenant, entry, more).await;
        assert_eq!(page.to(), format!("{}/connect", start(tenant)));
        assert!(self.is_in(browser, tenant).await, "{tenant} {entry}");
    }

    async fn home(&self, browser: &mut Browser, tenant: &str) -> Page {
        browser
            .get(&self.app, &format!("{}/connect", start(tenant)))
            .await
    }

    /// Whether the browser is signed in. A copy of it asks, so it keeps its cookies.
    async fn is_in(&self, browser: &Browser, tenant: &str) -> bool {
        let page = self.home(&mut browser.clone(), tenant).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        let is_in = page.text.contains("You are signed in as");
        assert_eq!(!is_in, page.text.contains("Sign in with company"));
        is_in
    }

    /// The lane for the codes of the entry `entry` of `tenant`.
    fn lane(&self, tenant: &str, entry: &str) -> Arc<crate::oidc_client::places::Lane> {
        let connect = self.state.connect.as_ref().unwrap();
        connect.sessions.lane_of(tenant, entry)
    }

    fn sessions(&self, tenant: &str) -> usize {
        let counts = self.state.connect.as_ref().unwrap().sessions.counts();
        counts.get(tenant).copied().unwrap_or_default()
    }

    async fn reload(&self) {
        reload(&self.state).await;
        for (name, entry) in &self.state.tenants().others().entries {
            assert_eq!(entry.last_error, None, "{name}");
        }
    }
}

/// `page` refuses with this status and says `what`, and nobody was signed in.
fn assert_refused(page: &Page, status: StatusCode, what: &str) {
    assert_eq!(page.status, status, "{what}: {}", page.text);
    assert!(page.text.contains(what), "{what}: {}", page.text);
    let kept = |c: &&str| !c.contains("Max-Age=0");
    assert_eq!(page.set_cookies().into_iter().find(kept), None);
}

// --- the sign-in ------------------------------------------------------------------------------

/// A user signs in through each entry of each tenant, sees their name and the tool, and signs out.
/// The provider is asked with the tenant's own secret, and gets the tenant's own address.
#[tokio::test]
async fn a_user_signs_in_and_out() {
    let bed = Bed::new().await;
    for tenant in TENANTS {
        for entry in ENTRIES {
            let mut browser = Browser::default();
            assert!(!bed.is_in(&browser, tenant).await);
            let to = bed.begin(&mut browser, tenant, entry).await;
            assert!(!to.contains("prompt="));
            let back = bed.idp(entry).sign_in(&to, json!({}));
            assert_eq!(
                back.path,
                format!("{}/connect/signed-in/{entry}", start(tenant))
            );
            let page = browser.get(&bed.app, &back.url()).await;
            assert_eq!(page.to(), format!("{}/connect", start(tenant)));
            let asked = bed.idp(entry).asked.lock().unwrap().pop().unwrap();
            assert_eq!(asked.1, format!("{CLIENT}:{}", idp_secret(tenant, entry)));

            // The cookie of the sign-in went, and that of the session is there.
            let names: Vec<&String> = browser.cookies.keys().collect();
            assert_eq!(names, [&session_cookie(tenant)]);
            let page = bed.home(&mut browser, tenant).await;
            assert_eq!(page.status, StatusCode::OK, "{}", page.text);
            for shown in [
                "Alice Example",
                "1001",
                entry,
                "tracker",
                "github",
                "not connected",
            ] {
                assert!(page.text.contains(shown), "{shown}: {}", page.text);
            }
            let page = browser.sign_out(&bed.app, tenant, &page.form_token()).await;
            assert_eq!(page.to(), format!("{}/connect", start(tenant)));
            assert!(browser.cookies.is_empty());
            assert_eq!(bed.sessions(tenant), 0);
        }
    }
}

/// Only "Sign in as someone else" asks the provider to show its sign-in again.
#[tokio::test]
async fn someone_else_is_asked_for_a_new_sign_in() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    let page = bed.home(&mut browser, "alpha").await;
    let link = "/t/alpha/connect/sign-in?with=company&amp;again=1";
    assert!(page.text.contains(link), "{}", page.text);
    let page = browser.get(&bed.app, &link.replace("&amp;", "&")).await;
    assert!(page.to().contains("&prompt=login"), "{}", page.to());
    // The session of the first user is there until the second one signed in.
    assert!(bed.is_in(&browser, "alpha").await);
    let first = browser.clone();
    let back = bed
        .idp("company")
        .sign_in(page.to(), json!({"sub": "1002"}));
    browser.get(&bed.app, &back.url()).await.to();
    let page = bed.home(&mut browser, "alpha").await;
    assert!(page.text.contains("1002") && !page.text.contains("1001"));
    assert!(!bed.is_in(&first, "alpha").await);
}

/// A sign-in makes a new session, and the id of the one before it is refused from then on, also
/// one that somebody put into the browser.
#[tokio::test]
async fn the_session_id_of_before_a_sign_in_is_refused_after_it() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    let cookie = session_cookie("default");
    let planted = URL_SAFE_NO_PAD.encode([9; 32]);
    browser.cookies.insert(cookie.clone(), planted.clone());
    bed.sign_in(&mut browser, "default", "company", json!({}))
        .await;
    assert_ne!(browser.cookies[&cookie], planted);
    let before = browser.clone();
    bed.sign_in(&mut browser, "default", "company", json!({}))
        .await;
    assert_ne!(browser.cookies[&cookie], before.cookies[&cookie]);
    assert!(!bed.is_in(&before, "default").await);
    assert_eq!(bed.sessions("default"), 1);
}

/// After the sign-in the browser goes to the link the user came with, and a link of another form
/// is refused before anything begins.
#[tokio::test]
async fn a_sign_in_goes_on_to_the_link() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    let e = "e".repeat(76);
    let path = format!("/t/alpha/connect/sign-in?with=company&to=tracker&e={e}");
    let page = browser.get(&bed.app, &path).await;
    let back = bed.idp("company").sign_in(page.to(), json!({}));
    let page = browser.get(&bed.app, &back.url()).await;
    assert_eq!(page.to(), format!("/t/alpha/connect/to/tracker?e={e}"));
    for link in [
        "to=tracker".to_owned(),
        format!("e={e}"),
        format!("to=%2F%2Felsewhere.test&e={e}"),
        "to=tracker&e=short".to_owned(),
        format!("to=tracker&to=wiki&e={e}"),
    ] {
        let path = format!("/connect/sign-in?with=company&{link}");
        let page = Browser::default().get(&bed.app, &path).await;
        assert_refused(&page, StatusCode::BAD_REQUEST, "not complete");
    }
    for with in ["", "with=nobody", "with=company&with=partner"] {
        let path = format!("/connect/sign-in?{with}");
        let page = Browser::default().get(&bed.app, &path).await;
        assert_refused(&page, StatusCode::NOT_FOUND, "no sign-in of this name");
    }
}

/// Two sign-ins in two tabs both end well, in either order.
#[tokio::test]
async fn two_tabs_sign_in() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    let first = bed.begin(&mut browser, "alpha", "company").await;
    let second = bed.begin(&mut browser, "alpha", "company").await;
    assert_eq!(browser.cookies.len(), 2);
    let first = bed.idp("company").sign_in(&first, json!({}));
    let second = bed.idp("company").sign_in(&second, json!({}));
    for back in [second, first] {
        browser.get(&bed.app, &back.url()).await.to();
        assert!(bed.is_in(&browser, "alpha").await);
    }
    assert_eq!(browser.cookies.len(), 1);
    assert_eq!(bed.sessions("alpha"), 1);
}

/// A fifth sign-in in one browser ends the first of the four that were under way.
#[tokio::test]
async fn a_browser_has_four_sign_ins_under_way() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    let mut under_way = Vec::new();
    for _ in 0..5 {
        let to = bed.begin(&mut browser, "default", "company").await;
        under_way.push(bed.idp("company").sign_in(&to, json!({})));
        bed.clock.advance(Duration::from_secs(1));
    }
    assert_eq!(browser.cookies.len(), 4);
    let page = browser.get(&bed.app, &under_way[0].url()).await;
    assert_refused(&page, StatusCode::BAD_REQUEST, "This sign-in is over");
    browser.get(&bed.app, &under_way[1].url()).await.to();
    assert!(bed.is_in(&browser, "default").await);
}

/// A callback that is sent twice signs in once: the cookie went with the first, and a browser that
/// kept it is refused by the provider, which takes a code once.
#[tokio::test]
async fn a_callback_works_once() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    let to = bed.begin(&mut browser, "default", "company").await;
    let back = bed.idp("company").sign_in(&to, json!({}));
    let mut kept = browser.clone();
    browser.get(&bed.app, &back.url()).await.to();
    let page = browser.get(&bed.app, &back.url()).await;
    assert_refused(&page, StatusCode::BAD_REQUEST, "This sign-in is over");
    assert!(bed.is_in(&browser, "default").await, "the session stays");
    let page = kept.get(&bed.app, &back.url()).await;
    assert_refused(&page, StatusCode::BAD_REQUEST, "did not confirm");
    assert_eq!(bed.sessions("default"), 1);
}

/// The cookie of a sign-in is refused with one byte changed, in another tenant, with the `state`
/// of another sign-in, after its time and after a restart. The provider is not asked.
#[tokio::test]
async fn a_cookie_of_a_sign_in_is_good_for_one_sign_in() {
    let bed = Bed::new().await;
    let idp = bed.idp("company");
    let over = "This sign-in is over";
    let refused = |page: &Page| {
        assert_refused(page, StatusCode::BAD_REQUEST, over);
        assert_eq!(idp.asked(), 0);
    };
    let mut browser = Browser::default();
    let to = bed.begin(&mut browser, "alpha", "company").await;
    let back = idp.sign_in(&to, json!({}));
    let (name, value) = browser.cookies.first_key_value().unwrap();
    let (name, value) = (name.clone(), value.clone());

    let bytes = URL_SAFE_NO_PAD.decode(&value).unwrap();
    for i in (0..bytes.len()).step_by(7) {
        let mut changed = bytes.clone();
        changed[i] ^= 1;
        let mut browser = browser.clone();
        let changed = URL_SAFE_NO_PAD.encode(changed);
        browser.cookies.insert(name.clone(), changed);
        refused(&browser.get(&bed.app, &back.url()).await);
    }

    // At another tenant, under the name it would have there.
    for tenant in ["beta", "default"] {
        let mut other = Browser::default();
        let theirs = name.replace(".alpha.", &format!(".{tenant}."));
        other.cookies.insert(theirs, value.clone());
        let url = back.url().replace("/t/alpha", &start(tenant));
        refused(&other.get(&bed.app, &url).await);
        // And with the name of this tenant.
        refused(&browser.clone().get(&bed.app, &url).await);
    }

    // The cookie of one sign-in under the name of another's.
    let mut two = browser.clone();
    let to = bed.begin(&mut two, "alpha", "company").await;
    let second = idp.sign_in(&to, json!({}));
    let theirs = two.cookies.keys().find(|n| **n != name).unwrap().clone();
    two.cookies.insert(theirs, value.clone());
    refused(&two.get(&bed.app, &second.url()).await);

    // Somebody else's browser.
    refused(&Browser::default().get(&bed.app, &back.url()).await);

    // Another process, with the same files.
    let (app, _state) = bed.f.server_on(bed.clock.clone());
    refused(&browser.clone().get(&app, &back.url()).await);

    // The clock runs on by itself too.
    bed.clock.advance(Duration::from_secs(540));
    let page = browser.clone().get(&bed.app, &back.url()).await;
    assert_eq!(page.to(), "/t/alpha/connect");
    bed.clock.advance(Duration::from_secs(60));
    let page = browser.get(&bed.app, &back.url()).await;
    assert_refused(&page, StatusCode::BAD_REQUEST, over);
    assert_eq!(idp.asked(), 1);
}

/// An answer that comes to the address of another entry, or that names another provider, signs
/// nobody in, and no provider gets the code of another one.
#[tokio::test]
async fn an_answer_of_another_provider_is_refused() {
    let bed = Bed::new().await;
    let [company, partner] = &bed.idps;
    let other = "did not come from the provider";
    let mut browser = Browser::default();
    let to = bed.begin(&mut browser, "alpha", "company").await;
    let back = company.sign_in(&to, json!({}));
    let at_partner = |url: String| url.replace("signed-in/company", "signed-in/partner");
    for url in [
        at_partner(back.url()),
        at_partner(back.url_with(&iss(&company.issuer))),
        at_partner(back.url_with(&iss(&partner.issuer))),
        // The metadata does not say that the provider names itself.
        back.url_with(&iss(&partner.issuer)),
        back.url_with("iss="),
        // Another text, though it may look like the same address.
        back.url_with(&iss(&format!("{}/", company.issuer))),
    ] {
        let page = browser.clone().get(&bed.app, &url).await;
        assert_refused(&page, StatusCode::BAD_REQUEST, other);
        assert_eq!((company.asked(), partner.asked()), (0, 0), "{url}");
    }
    let page = browser
        .get(&bed.app, &back.url_with(&iss(&company.issuer)))
        .await;
    assert_eq!(page.to(), "/t/alpha/connect");

    // A provider that says it names itself, and does not.
    partner.set(|k| k.discovery = json!({"authorization_response_iss_parameter_supported": true}));
    let to = bed.begin(&mut browser, "alpha", "partner").await;
    let back = partner.sign_in(&to, json!({}));
    let page = browser.clone().get(&bed.app, &back.url()).await;
    assert_refused(&page, StatusCode::BAD_REQUEST, other);
    assert_eq!(partner.asked(), 0);
    let page = browser
        .get(&bed.app, &back.url_with(&iss(&partner.issuer)))
        .await;
    assert_eq!(page.to(), "/t/alpha/connect");
}

/// What an ID token has to hold: this sign-in's nonce, the client as the `aud`, the provider as
/// the `iss`, and a time that is not over.
#[tokio::test]
async fn an_id_token_is_checked() {
    let bed = Bed::new().await;
    let partner = bed.idp("partner").issuer.clone();
    for more in [
        json!({"nonce": "another"}),
        json!({"nonce": null}),
        json!({"aud": "attenuo-console"}),
        json!({"iss": partner}),
        json!({"exp": 1_000}),
    ] {
        let mut browser = Browser::default();
        let page = bed
            .come_back(&mut browser, "default", "company", more.clone())
            .await;
        assert_refused(&page, StatusCode::BAD_REQUEST, "could not be checked");
        assert_eq!(bed.sessions("default"), 0, "{more}");
    }
}

/// A provider that is down, one that answers with an error and one that refuses the code each
/// have a page, and the sign-in is over.
#[tokio::test]
async fn a_provider_that_fails_has_a_page() {
    let bed = Bed::new().await;
    let idp = bed.idp("company");
    let mut browser = Browser::default();
    let to = bed.begin(&mut browser, "default", "company").await;
    let back = idp.sign_in(&to, json!({}));
    let url = format!("{}?state={}&error=access_denied", back.path, back.state);
    let page = browser.clone().get(&bed.app, &url).await;
    assert_refused(&page, StatusCode::BAD_REQUEST, "with an error");
    let url = back.url().replace(&back.code, "another");
    let page = browser.clone().get(&bed.app, &url).await;
    assert_refused(&page, StatusCode::BAD_REQUEST, "did not confirm");
    let long = back.url().replace(&back.code, &"c".repeat(4 * 1024 + 1));
    let page = browser.clone().get(&bed.app, &long).await;
    assert_refused(&page, StatusCode::BAD_REQUEST, "too long");
    let long = back.url_with(&format!("x={}", "x".repeat(8 * 1024)));
    let page = browser.clone().get(&bed.app, &long).await;
    assert_refused(&page, StatusCode::BAD_REQUEST, "too long");
    idp.set(|k| k.discovery = json!({"issuer": "https://elsewhere.test"}));
    let (app, _state) = bed.f.server_on(bed.clock.clone());
    let page = Browser::default()
        .get(&app, "/connect/sign-in?with=company")
        .await;
    assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, "cannot be reached");
    assert_eq!(page.headers["retry-after"], "5");
}

/// A provider that is slow with sixteen codes of one tenant takes one of another tenant, and one of
/// another entry. The seventeenth of the tenant waits for its time and is then refused. Its code was not
/// sent, so the same address signs the user in later.
#[tokio::test]
async fn a_slow_provider_holds_up_one_tenant() {
    let bed = Arc::new(Bed::new().await);
    let mut ready = Vec::new();
    for n in 0..17 {
        let mut browser = Browser::default();
        let to = bed.begin(&mut browser, "alpha", "company").await;
        let sub = json!({"sub": format!("user-{n}")});
        ready.push((browser, bed.idp("company").sign_in(&to, sub).url()));
    }
    let mut other = Browser::default();
    let to = bed.begin(&mut other, "beta", "company").await;
    let of_beta = bed.idp("company").sign_in(&to, json!({})).url();

    let hold = Arc::new(Semaphore::new(0));
    bed.idp("company").set(|k| k.hold = Some(hold.clone()));
    // Less than the ten seconds after which the requests to the provider end by themselves.
    bed.lane("alpha", "company")
        .wait_for(Duration::from_secs(2));
    let (mut last, last_url) = ready.pop().unwrap();
    let mut waiting = Vec::new();
    for (mut browser, url) in ready {
        let app = bed.app.clone();
        waiting.push(tokio::spawn(
            async move { browser.get(&app, &url).await.status },
        ));
    }
    while bed.idp("company").asked() < 16 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let began = std::time::Instant::now();
    let page = last.get(&bed.app, &last_url).await;
    assert_refused(&page, StatusCode::SERVICE_UNAVAILABLE, "Too many people");
    let waited = began.elapsed().as_secs();
    assert!((2..9).contains(&waited), "{waited}");
    assert_eq!(bed.idp("company").asked(), 16);
    bed.sign_in(&mut Browser::default(), "alpha", "partner", json!({}))
        .await;

    let app = bed.app.clone();
    let beta = tokio::spawn(async move { other.get(&app, &of_beta).await.status });
    while bed.idp("company").asked() < 17 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    hold.add_permits(100);
    assert_eq!(beta.await.unwrap(), StatusCode::SEE_OTHER);
    for done in waiting {
        assert_eq!(done.await.unwrap(), StatusCode::SEE_OTHER);
    }
    last.get(&bed.app, &last_url).await.to();
    assert!(bed.is_in(&last, "alpha").await);
}

// --- who the user is --------------------------------------------------------------------------

/// The provider's tenant of an `[[idps]]` entry: an ID token with another one, or with none,
/// signs nobody in.
#[tokio::test]
async fn an_id_token_of_another_tenant_of_the_provider_is_refused() {
    let bed = Bed::with(|f| f.config.idps[0].tenant = Some("acme".into())).await;
    for more in [json!({}), json!({"tenant": "globex"}), json!({"tenant": 1})] {
        let page = bed
            .come_back(&mut Browser::default(), "default", "company", more)
            .await;
        assert_refused(&page, StatusCode::FORBIDDEN, "of another company");
    }
    let acme = json!({"tenant": "acme"});
    bed.sign_in(&mut Browser::default(), "default", "company", acme)
        .await;
}

/// With `user_key_claim = "oid"` the user is the `oid`, and an ID token without one signs nobody
/// in. The record of that names the user by the `sub`.
#[tokio::test]
async fn the_user_is_told_apart_by_the_claim_of_the_setting() {
    use attenuo_audit::AuditSink as _;
    let oid = |f: &mut Fixture| {
        f.config.idps[0].user_key_claim = Some(attenuo_token::UserKeyClaim::Oid);
        f.config.idps[0].attribute_claims.push("oid".into());
    };
    let bed = Bed::with(oid).await;
    let page = bed
        .come_back(&mut Browser::default(), "default", "company", json!({}))
        .await;
    assert_refused(&page, StatusCode::FORBIDDEN, "does not name you");
    let records = || {
        let all = bed
            .state
            .tenants()
            .default_tenant()
            .stores
            .audit
            .range(1, 10_000);
        let records = all.unwrap().into_iter().map(|e| e.record);
        let pages = records.filter(|r| r.tool.starts_with("connect."));
        pages.collect::<Vec<_>>()
    };
    let refused = records();
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].tool, "connect.refused");
    assert_eq!(refused[0].reason, "no_user_key");
    assert_eq!(refused[0].decision, attenuo_core::Decision::Deny);
    assert_eq!(refused[0].originating_subject, "1001");
    let mut browser = Browser::default();
    bed.sign_in(
        &mut browser,
        "default",
        "company",
        json!({"oid": "object-7"}),
    )
    .await;
    let page = bed.home(&mut browser, "default").await;
    assert!(page.text.contains("object-7") && !page.text.contains("1001"));
    assert_eq!(records().len(), 1);
}

/// A provider with another `sub` for each of its clients cannot be used with `sub`.
#[tokio::test]
async fn a_provider_with_pairwise_subjects_only_is_refused() {
    let bed = Bed::new().await;
    let kinds = |types: Value| {
        bed.idp("company")
            .set(|k| k.discovery = json!({"subject_types_supported": types}));
    };
    kinds(json!(["pairwise"]));
    let path = "/connect/sign-in?with=company";
    let page = Browser::default().get(&bed.app, path).await;
    assert_refused(&page, StatusCode::FORBIDDEN, "does not name you");
    kinds(json!(["pairwise", "public"]));
    let path = "/t/alpha/connect/sign-in?with=company";
    Browser::default().get(&bed.app, path).await.to();
}

/// The connections shown are those of the user: of one tenant, one provider and one key. Users of
/// two providers with the same `sub` are two.
#[tokio::test]
async fn a_user_sees_their_own_connections() {
    use attenuo_audit::{ConnectionCredential, ConnectionUser, NewConnectionId};
    let bed = Bed::new().await;
    let kind = attenuo_audit::user_connections::CredentialKind::RefreshToken;
    let value = zeroize::Zeroizing::new("refresh-value".to_owned());
    let credential = ConnectionCredential::new(kind, value, serde_json::Map::new()).unwrap();
    let alice = ConnectionUser::new(bed.idp("company").issuer.as_str(), "1001").unwrap();
    let alpha = attenuo_core::TenantId::parse("alpha").unwrap();
    let at = bed.state.now();
    let _ = bed
        .state
        .unscoped_leases()
        .put_user_connection(
            &alpha,
            NewConnectionId::random().unwrap(),
            "tracker",
            &alice,
            &credential,
            at,
        )
        .unwrap();
    for (tenant, entry, sub, connected) in [
        ("alpha", "company", "1001", true),
        ("alpha", "company", "1002", false),
        ("alpha", "partner", "1001", false),
        ("beta", "company", "1001", false),
        ("default", "company", "1001", false),
    ] {
        let mut browser = Browser::default();
        bed.sign_in(&mut browser, tenant, entry, json!({"sub": sub}))
            .await;
        let page = bed.home(&mut browser, tenant).await;
        let shows = page.text.contains("<td>connected</td>");
        assert_eq!(shows, connected, "{tenant} {entry} {sub}: {}", page.text);
    }
}

// --- the end of a session ---------------------------------------------------------------------

/// A session ends after 15 minutes without use and after an hour in all.
#[tokio::test]
async fn a_session_ends_by_the_clock() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    for _ in 0..4 {
        bed.clock.advance(Duration::from_secs(870));
        assert!(bed.is_in(&browser, "alpha").await);
    }
    bed.clock.advance(Duration::from_secs(120));
    assert!(!bed.is_in(&browser, "alpha").await, "an hour in all");
    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    bed.clock.advance(Duration::from_secs(900));
    assert!(!bed.is_in(&browser, "alpha").await, "not used");
}

/// A sign-in entry that changes, or the claim or the tenant of its provider, ends the sessions
/// that came through it and the sign-ins under way. Another entry and another tenant keep theirs.
#[tokio::test]
async fn changed_settings_end_sessions_and_sign_ins() {
    for (from, to) in [
        (
            "name = \"company\"\n",
            "name = \"company\"\nscopes = [\"openid\"]\n",
        ),
        (
            "[[idps]]\n",
            "[[idps]]\nuser_key_claim = \"oid\"\nattribute_claims = [\"oid\"]\n",
        ),
        ("[[idps]]\n", "[[idps]]\ntenant = \"acme\"\n"),
    ] {
        let bed = Bed::new().await;
        // Good before the change and after it.
        let more = json!({"tenant": "acme", "oid": "object-7"});
        let mut browsers = Vec::new();
        for (tenant, entry) in [
            ("alpha", "company"),
            ("alpha", "partner"),
            ("beta", "company"),
        ] {
            let mut browser = Browser::default();
            bed.sign_in(&mut browser, tenant, entry, more.clone()).await;
            browsers.push((browser, tenant));
        }
        let mut late = Browser::default();
        let at = bed.begin(&mut late, "alpha", "company").await;
        let back = bed.idp("company").sign_in(&at, more.clone());
        let mut at_partner = Browser::default();
        let at = bed.begin(&mut at_partner, "alpha", "partner").await;
        let of_partner = bed.idp("partner").sign_in(&at, more.clone());

        bed.f.edit_tenant("alpha", |t| {
            assert!(t.contains(from), "{from}");
            t.replacen(from, to, 1)
        });
        bed.reload().await;
        assert_eq!(bed.sessions("alpha"), 1, "{to}: dropped at the reload");
        let mut there = Vec::new();
        for (browser, tenant) in &browsers {
            there.push(bed.is_in(browser, tenant).await);
        }
        assert_eq!(there, [false, true, true], "{to}");
        let asked = bed.idp("company").asked();
        let page = late.get(&bed.app, &back.url()).await;
        assert_refused(&page, StatusCode::BAD_REQUEST, "This sign-in is over");
        assert_eq!(bed.idp("company").asked(), asked);
        at_partner.get(&bed.app, &of_partner.url()).await.to();
        assert!(bed.is_in(&at_partner, "alpha").await, "{to}");
        bed.sign_in(&mut late, "alpha", "company", more).await;
    }
}

/// A reload that changes nothing of the sign-in keeps the sessions and the sign-ins under way,
/// although the tenant's state is built again. So do the default tenant and one that did not change.
#[tokio::test]
async fn a_rebuilt_tenant_keeps_its_sessions() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    let mut others = Vec::new();
    for tenant in TENANTS {
        let mut browser = Browser::default();
        bed.sign_in(&mut browser, tenant, "partner", json!({}))
            .await;
        let mut late = Browser::default();
        let to = bed.begin(&mut late, tenant, "company").await;
        let back = bed.idp("company").sign_in(&to, json!({}));
        others.push((tenant, browser, late, back.url()));
    }
    let before = super::super::tenant(&bed.state, "alpha").await;
    bed.f.edit_tenant("alpha", |t| {
        t.replacen(
            "[[agents]]\nid = \"coder\"",
            "[[agents]]\nid = \"writer\"",
            1,
        )
    });
    bed.reload().await;
    let after = super::super::tenant(&bed.state, "alpha").await;
    assert!(!Arc::ptr_eq(&before, &after));
    assert!(bed.is_in(&browser, "alpha").await);
    for (tenant, browser, mut late, url) in others {
        assert!(bed.is_in(&browser, tenant).await, "{tenant}");
        late.get(&bed.app, &url).await.to();
        assert!(bed.is_in(&late, tenant).await, "{tenant}");
    }
}

/// A tenant that is disabled has no pages and no sessions, also not from a sign-in that was at the
/// provider meanwhile, and none of the old ones when it is served again. Its state is let go.
#[tokio::test]
async fn a_disabled_tenant_ends_its_sessions() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    let mut of_beta = Browser::default();
    bed.sign_in(&mut of_beta, "beta", "company", json!({}))
        .await;
    let state = Arc::downgrade(&super::super::tenant(&bed.state, "alpha").await);

    let hold = Arc::new(Semaphore::new(0));
    let mut late = Browser::default();
    let to = bed.begin(&mut late, "alpha", "company").await;
    let url = bed.idp("company").sign_in(&to, json!({})).url();
    bed.idp("company").set(|k| k.hold = Some(hold.clone()));
    let asked = bed.idp("company").asked();
    let app = bed.app.clone();
    let waiting = tokio::spawn(async move {
        let page = late.get(&app, &url).await;
        (page, late)
    });
    while bed.idp("company").asked() == asked {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    bed.f
        .edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    bed.reload().await;
    let counts = bed.state.connect.as_ref().unwrap().sessions.counts();
    assert_eq!(counts, [("beta".into(), 1), ("default".into(), 0)].into());
    let page = bed.home(&mut browser.clone(), "alpha").await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    assert!(page.text.contains("tenant_unknown"), "{}", page.text);

    bed.f
        .edit_tenant("alpha", |t| t.replacen("enabled = false\n", "", 1));
    bed.reload().await;
    assert!(!bed.is_in(&browser, "alpha").await);
    hold.add_permits(100);
    let (page, late) = waiting.await.unwrap();
    assert_refused(&page, StatusCode::BAD_REQUEST, "This sign-in is over");
    assert!(!bed.is_in(&late, "alpha").await);
    assert!(bed.is_in(&of_beta, "beta").await);
    assert_eq!(bed.sessions("alpha"), 0);
    for _ in 0..200 {
        if state.strong_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(state.strong_count(), 0, "the old state is let go");
}

/// The tenants from before are put back, as when a takeover fails, while a state of theirs is being
/// built. Its place among the sessions was closed meanwhile, so it is not kept: a user can sign in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_state_whose_place_was_closed_is_built_again() {
    let bed = Bed::new().await;
    let (here, is_here) = std::sync::mpsc::channel();
    let (go, may_go) = std::sync::mpsc::channel::<()>();
    let once = Mutex::new(Some((here, may_go)));
    let hook = move |now: &str| {
        let first = (now == "keep:alpha").then(|| once.lock().unwrap().take());
        if let Some((here, may_go)) = first.flatten() {
            let _ = here.send(());
            let _ = may_go.recv();
        }
    };
    *bed.state.tenants().taken_out_hook.lock().unwrap() = Some(Arc::new(hook));
    let app = bed.app.clone();
    let asks = tokio::spawn(async move {
        let mut browser = Browser::default();
        browser.get(&app, "/t/alpha/connect").await.status
    });
    tokio::task::spawn_blocking(move || is_here.recv().unwrap())
        .await
        .unwrap();
    let before = bed.state.tenants().others();
    let mut without = (*before).clone();
    without.entries.remove("alpha");
    bed.state
        .leadership
        .change_memory(|c| drop(bed.state.tenants().replace_others(c, without)))
        .unwrap();
    crate::tenancy::forget_unserved(&bed.state);
    bed.state
        .leadership
        .change_memory(|c| bed.state.tenants().put_back_others(c, before.clone()))
        .unwrap();
    crate::tenancy::forget_unserved(&bed.state);
    drop(go);
    assert_eq!(asks.await.unwrap(), StatusCode::OK);
    bed.sign_in(&mut Browser::default(), "alpha", "company", json!({}))
        .await;
}

/// A node that does not lead serves none of the pages, and one that leads again has no session and
/// no sign-in of before.
#[tokio::test]
async fn a_node_that_does_not_lead_serves_no_page() {
    let clock = ManualClock::new();
    let (idp, _one) = Provider::spawn(&clock).await;
    let (second, _two) = Provider::spawn(&clock).await;
    let f = fixture([&idp.issuer, &second.issuer]);
    crate::encryption::store_tests::Deployment::default().seal_the_next_store();
    let lead = crate::cluster::Leadership::manual(Some(1));
    let state = AppState::on_enabled_store_for_tests(
        &f.config,
        clock.clone(),
        crate::state::Storage::Sqlite(Some(Box::new(lead))),
        None,
    );
    let state = Arc::new(state.unwrap());
    let app = f.router(&state);
    let mut browser = Browser::default();
    let begin = "/t/alpha/connect/sign-in?with=company";
    let to = browser.get(&app, begin).await.to().to_owned();
    let url = idp.sign_in(&to, json!({})).url();
    browser.get(&app, &url).await.to();
    let to = browser.get(&app, begin).await.to().to_owned();
    let late = idp.sign_in(&to, json!({})).url();
    let home = |page: Page| page.text.contains("You are signed in as");
    assert!(home(browser.clone().get(&app, "/t/alpha/connect").await));

    state.leadership.set_serving(None);
    for start in ["", "/t/alpha"] {
        for path in PATHS {
            let is_button = path.ends_with("sign-out") || path.contains("/disconnect/");
            let method = if is_button { "POST" } else { "GET" };
            let path = format!("{start}{path}");
            let page = browser.send(&app, method, &path, &[], String::new()).await;
            assert_eq!(page.status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
            assert!(page.text.contains("not_leader"), "{path}: {}", page.text);
            assert_headers(&page, &path);
        }
    }
    state.leadership.set_serving(Some(2));
    assert!(!home(browser.clone().get(&app, "/t/alpha/connect").await));
    let page = browser.get(&app, &late).await;
    assert_refused(&page, StatusCode::BAD_REQUEST, "This sign-in is over");
}

// --- the pages --------------------------------------------------------------------------------

/// The paths of the pages.
const PATHS: [&str; 8] = [
    "/connect",
    "/connect/sign-in",
    "/connect/signed-in/company",
    "/connect/callback/tracker",
    "/connect/to/tracker",
    "/connect/disconnect/tracker",
    "/connect/sign-out",
    "/connect/style.css",
];

/// Every header of the plan, once.
fn assert_headers(page: &Page, what: &str) {
    let csp = "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; \
               base-uri 'none'";
    for (name, value) in [
        ("content-security-policy", csp),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "same-origin"),
        ("x-content-type-options", "nosniff"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cache-control", "no-store"),
    ] {
        let all: Vec<_> = page.headers.get_all(name).iter().collect();
        assert_eq!(all, [value], "{what}: {name}");
    }
    assert!(!page.text.contains("<script"), "{what}");
}

/// Every answer under the pages' paths has every header: the pages, the refusals, a path or a
/// method that is not served, and a tenant that does not exist. Other paths have none of them.
#[tokio::test]
async fn every_answer_has_the_headers() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    let mut seen = std::collections::BTreeSet::new();
    for start in ["", "/t/alpha", "/t/nobody", "/t/NOT-a-name"] {
        let more = [
            "/connect/",
            "/connect/else",
            "/connect/signed-in/x?state=s&code=c",
        ];
        for path in PATHS.iter().chain(&more) {
            for method in ["GET", "POST", "PUT", "HEAD"] {
                let path = format!("{start}{path}");
                let mut browser = browser.clone();
                let page = browser
                    .send(&bed.app, method, &path, &[], String::new())
                    .await;
                assert_headers(&page, &format!("{method} {path}"));
                seen.insert(page.status.as_u16());
            }
        }
    }
    // The redirects: to the provider, back from it, and after a sign-out.
    let mut browser = Browser::default();
    let to = "/t/alpha/connect/sign-in?with=company";
    let page = browser.get(&bed.app, to).await;
    assert_headers(&page, "to the provider");
    let back = bed.idp("company").sign_in(page.to(), json!({}));
    let page = browser.get(&bed.app, &back.url()).await;
    assert_headers(&page, "back from the provider");
    page.to();
    let token = bed.home(&mut browser, "alpha").await.form_token();
    let page = browser.sign_out(&bed.app, "alpha", &token).await;
    assert_headers(&page, "after a sign-out");
    page.to();
    assert_eq!(seen, [200, 400, 403, 404, 405].into());
    for path in ["/connections", "/healthz", "/t/alpha/token", "/t/connect"] {
        let page = Browser::default().get(&bed.app, path).await;
        assert!(
            !page.headers.contains_key("content-security-policy"),
            "{path}"
        );
    }
}

/// The rules of a form: the origin of the pages, a form as the content type, at most 4 KiB, and
/// the token of the session. A form that breaks one ends nothing.
#[tokio::test]
async fn a_form_from_elsewhere_is_refused() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    let token = bed.home(&mut browser, "alpha").await.form_token();
    let mut other = Browser::default();
    bed.sign_in(&mut other, "alpha", "company", json!({})).await;
    let theirs = bed.home(&mut other, "alpha").await.form_token();
    assert_ne!(token, theirs);

    let origin = ("origin", PUBLIC);
    let form = ("content-type", "application/x-www-form-urlencoded");
    let good = format!("csrf={token}");
    let not_ours = "was not sent from a page of this server";
    let forbidden = StatusCode::FORBIDDEN;
    let long = format!("{good}&x={}", "x".repeat(4096));
    let path = "/t/alpha/connect/sign-out";
    type Case<'a> = (&'a [(&'a str, &'a str)], String, StatusCode, &'a str);
    let cases: [Case<'_>; 14] = [
        (&[form], good.clone(), forbidden, not_ours),
        (
            &[form, ("origin", "null")],
            good.clone(),
            forbidden,
            not_ours,
        ),
        (
            &[form, ("origin", "https://attenuo.example.evil.test")],
            good.clone(),
            forbidden,
            not_ours,
        ),
        (
            &[form, ("origin", "http://attenuo.example")],
            good.clone(),
            forbidden,
            not_ours,
        ),
        (&[form, origin, origin], good.clone(), forbidden, not_ours),
        (
            &[form, origin, ("sec-fetch-site", "same-site")],
            good.clone(),
            forbidden,
            not_ours,
        ),
        (
            &[form, origin, ("sec-fetch-site", "cross-site")],
            good.clone(),
            forbidden,
            not_ours,
        ),
        (
            &[form, origin, ("sec-fetch-site", "none")],
            good.clone(),
            forbidden,
            not_ours,
        ),
        (&[form, origin], String::new(), forbidden, not_ours),
        (&[form, origin], "csrf=".into(), forbidden, not_ours),
        (
            &[form, origin],
            format!("csrf={theirs}"),
            forbidden,
            not_ours,
        ),
        (
            &[form, origin],
            format!("{good}&{good}"),
            forbidden,
            not_ours,
        ),
        (
            &[("content-type", "text/plain"), origin],
            good.clone(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Only a form",
        ),
        (
            &[form, origin],
            long,
            StatusCode::PAYLOAD_TOO_LARGE,
            "too large",
        ),
    ];
    for (n, (headers, body, status, what)) in cases.into_iter().enumerate() {
        let page = browser.send(&bed.app, "POST", path, headers, body).await;
        assert_refused(&page, status, what);
        assert!(bed.is_in(&browser, "alpha").await, "case {n}");
    }
    // Without a session.
    let page = Browser::default().sign_out(&bed.app, "alpha", &token).await;
    assert_refused(&page, forbidden, "not signed in any more");
    // A browser that does not send `Sec-Fetch-Site`.
    let page = browser
        .send(&bed.app, "POST", path, &[form, origin], good)
        .await;
    assert_eq!(page.to(), "/t/alpha/connect");
    assert!(!bed.is_in(&browser, "alpha").await);
    assert!(bed.is_in(&other, "alpha").await);
}

/// A name that is full of HTML is text on the page.
#[tokio::test]
async fn a_name_cannot_be_markup() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    let name = "\"><script>alert(1)</script><b a='&amp;";
    let more = json!({"name": name, "sub": "<i>1001</i>"});
    bed.sign_in(&mut browser, "default", "company", more).await;
    let page = bed.home(&mut browser, "default").await;
    assert!(!page.text.contains("<script") && !page.text.contains("<i>"));
    let shown = "&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;&lt;b a=&#39;&amp;amp;";
    assert!(page.text.contains(shown), "{}", page.text);
    assert!(page.text.contains("&lt;i&gt;1001&lt;/i&gt;"));
}

/// A session is of one tenant: its cookie does nothing at another, under either name.
#[tokio::test]
async fn a_session_of_one_tenant_is_none_at_another() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    let value = browser.cookies[&session_cookie("alpha")].clone();
    for tenant in ["beta", "default"] {
        browser
            .cookies
            .insert(session_cookie(tenant), value.clone());
        assert!(!bed.is_in(&browser, tenant).await, "{tenant}");
    }
    assert!(bed.is_in(&browser, "alpha").await);
}

/// The cookie of a session is nothing to the other routes, and a bearer token is nothing to the
/// pages.
#[tokio::test]
async fn cookies_and_bearer_tokens_stay_apart() {
    let bed = Bed::new().await;
    let mut browser = Browser::default();
    bed.sign_in(&mut browser, "alpha", "company", json!({}))
        .await;
    bed.sign_in(&mut browser, "default", "company", json!({}))
        .await;
    let json_type = ("content-type", "application/json");
    for path in [
        "/mcp/github",
        "/token",
        "/admin/runs",
        "/t/alpha/mcp/github",
        "/t/alpha/token",
    ] {
        let method = if path == "/admin/runs" { "GET" } else { "POST" };
        let answer = |cookies: Browser| {
            let (app, mut cookies) = (bed.app.clone(), cookies);
            async move {
                let body = initialize().to_string();
                let page = cookies.send(&app, method, path, &[json_type], body).await;
                (page.status, page.set_cookies().len())
            }
        };
        let with = answer(browser.clone()).await;
        assert_eq!(with, answer(Browser::default()).await, "{path}");
        assert!(with.0.is_client_error(), "{path}: {}", with.0);
    }
    for tenant in ["alpha", "default"] {
        let t = super::super::tenant(&bed.state, tenant).await;
        let run = bearer(&mint_root(&bed.state, &t).0);
        let path = format!("{}/connect", start(tenant));
        let headers = [("authorization", run.as_str())];
        let page = Browser::default()
            .send(&bed.app, "GET", &path, &headers, String::new())
            .await;
        assert!(page.text.contains("Sign in with company"), "{}", page.text);
    }
}

/// Without the setting no page is there, whatever the path, and no answer changes.
#[tokio::test]
async fn a_tenant_without_the_pages_has_none() {
    let bed = Bed::with(|f| {
        f.config.connect = None;
        f.config.upstream_providers.clear();
        f.config.upstreams[0].credential = None;
        f.edit_tenant("beta", |t| {
            let (before, _) = t.split_once("[upstreams.credential]").unwrap();
            before.replace("[connect]\nenabled = true", "[connect]\nenabled = false")
        });
    })
    .await;
    for start in ["", "/t/beta"] {
        for path in PATHS {
            let is_button = path.ends_with("sign-out") || path.contains("/disconnect/");
            let method = if is_button { "POST" } else { "GET" };
            let path = format!("{start}{path}");
            let page = Browser::default()
                .send(&bed.app, method, &path, &[], String::new())
                .await;
            assert_eq!(page.status, StatusCode::NOT_FOUND, "{path}");
            assert_eq!(page.text, "", "{path}");
        }
        for path in &PATHS[1..4] {
            let path = format!("{start}{path}");
            let page = Browser::default()
                .send(&bed.app, "HEAD", &path, &[], String::new())
                .await;
            assert_eq!(page.status, StatusCode::NOT_FOUND, "HEAD {path}");
            assert!(!page.headers.contains_key(header::ALLOW), "HEAD {path}");
        }
    }
    bed.sign_in(&mut Browser::default(), "alpha", "company", json!({}))
        .await;
    // A server that does not accept `[connect]`, as every released one. It answers these paths as
    // any other that it does not know.
    let f = Fixture::new();
    let (app, _state) = f.server();
    for start in ["", "/t/alpha"] {
        for method in ["GET", "HEAD", "POST", "DELETE"] {
            let unknown = format!("{start}/no-such-page");
            let of = |path: String| {
                let app = app.clone();
                async move {
                    let headers = [("x-request-id", "one")];
                    let mut browser = Browser::default();
                    let page = browser
                        .send(&app, method, &path, &headers, String::new())
                        .await;
                    let headers: BTreeMap<_, _> = page
                        .headers
                        .iter()
                        .map(|(n, v)| (n.to_string(), v.clone()))
                        .collect();
                    (page.status, page.text, headers)
                }
            };
            let expected = of(unknown).await;
            if method == "GET" {
                assert_eq!(expected.0, StatusCode::NOT_FOUND);
            }
            for path in PATHS {
                let path = format!("{start}{path}");
                assert_eq!(of(path.clone()).await, expected, "{method} {path}");
            }
        }
    }
    for path in ["/connect", "/t/alpha/connect"] {
        let page = Browser::default().get(&app, path).await;
        assert_eq!(
            (page.status, page.text.as_str()),
            (StatusCode::NOT_FOUND, "")
        );
        assert!(!page.headers.contains_key("content-security-policy"));
    }
}

/// No log line at any level holds an ID token, a code, the id of a session, the token of a form,
/// what a sign-in is made of, a client secret or the note of a link: not those of the pages, of a
/// refusal or of the line for each request.
#[tokio::test]
async fn no_secret_is_logged() {
    let logged = Logged::default();
    let writer = logged.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::FULL)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    // Keeps the cached interest of the callsites alive whatever other tests drop.
    let _kept = Logged::default().subscriber();
    let _guard = tracing::subscriber::set_default(subscriber);
    let bed = Bed::new().await;
    let idp = bed.idp("company");
    let mut secrets = vec![idp_secret("alpha", "company"), "Alice Example".to_owned()];
    let e = "Ee0-_".repeat(16)[..76].to_owned();
    secrets.push(e.clone());
    let mut browser = Browser::default();
    let begin = format!("/t/alpha/connect/sign-in?with=company&to=tracker&e={e}");
    for outcome in ["good", "nonce", "down", "other"] {
        let to = browser.get(&bed.app, &begin).await.to().to_owned();
        secrets.extend(browser.cookies.values().cloned());
        let url = reqwest::Url::parse(&to).unwrap();
        for (name, value) in url.query_pairs() {
            if ["state", "nonce", "code_challenge"].contains(&&*name) {
                secrets.push(value.into_owned());
            }
        }
        let more = match outcome {
            "nonce" => json!({"nonce": "another"}),
            _ => json!({}),
        };
        let back = idp.sign_in(&to, more);
        idp.set(|k| k.down = outcome == "down");
        secrets.push(back.code.clone());
        let more = iss(if outcome == "other" {
            "https://elsewhere.test"
        } else {
            &idp.issuer
        });
        let page = browser.get(&bed.app, &back.url_with(&more)).await;
        assert_eq!(page.status.is_redirection(), outcome == "good", "{outcome}");
        // Nor on the page of a refusal.
        for secret in &secrets {
            assert!(!page.text.contains(secret.as_str()), "{outcome}");
        }
    }
    let page = bed.home(&mut browser, "alpha").await;
    secrets.push(page.form_token());
    secrets.extend(browser.cookies.values().cloned());
    browser.sign_out(&bed.app, "alpha", "wrong-token").await;
    browser
        .sign_out(&bed.app, "alpha", &page.form_token())
        .await
        .to();
    secrets.extend(idp.given.lock().unwrap().iter().cloned());

    // The lines are there: that of a request with `state` in its query, and those of refusals.
    assert!(!logged
        .lines("/t/{tenant}/connect/signed-in/{name}")
        .is_empty());
    for reason in ["other_provider", "id_token_refused", "wrong_form_token"] {
        assert!(!logged.lines(reason).is_empty(), "{reason}");
    }
    assert!(secrets.len() > 20);
    for secret in secrets {
        assert!(secret.len() > 8, "{secret}");
        assert_eq!(logged.lines(&secret), Vec::<String>::new());
    }
}

#[path = "connect_rules_tests.rs"]
mod connect_rules_tests;

#[path = "connect_flow_tests.rs"]
mod connect_flow_tests;

/// What the bound of a tenant's clients counts for the pages
/// (`a_tenant_has_a_bounded_number_of_clients_with_their_own_roots`).
#[test]
fn the_pages_make_a_client_for_each_ca_file_and_one_for_each_entry() {
    let ca = rcgen::generate_simple_self_signed(["ca.test".to_owned()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str| dir.path().join(name).display().to_string();
    for name in ["ca0.pem", "ca1.pem"] {
        std::fs::write(file(name), ca.cert.pem()).unwrap();
    }
    write_secret(
        &dir.path().join("s.secret"),
        "a-long-enough-secret-for-a-client",
    );
    let idp =
        |i: usize, ca: &str| format!("[[idps]]\nissuer = \"https://idp{i}.example.com\"\n{ca}");
    let with_ca = |i: usize| {
        idp(
            i,
            &format!("ca_pem_path = \"{}\"\n", file(&format!("ca{i}.pem"))),
        )
    };
    // The tools by their lines. Each is used by an upstream.
    let made = |sign_ins: &[usize], tools: &[&str]| {
        let mut text = format!(
            "[server]\npublic_url = \"{PUBLIC}\"\n[issuer]\nissuer = \"{PUBLIC}\"\n{}{}{}\
             [connect]\nenabled = true\n",
            with_ca(0),
            with_ca(1),
            idp(2, "")
        );
        for (n, i) in sign_ins.iter().enumerate() {
            text += &format!(
                "[[connect.sign_in]]\nname = \"e{n}\"\nidp = \"https://idp{i}.example.com\"\n\
                 client_id = \"pages-{n}\"\nclient_secret_path = \"{}\"\n",
                file("s.secret")
            );
        }
        for (n, lines) in tools.iter().enumerate() {
            text += &format!(
                "[[upstream_providers]]\nname = \"tool{n}\"\nclient_id = \"tool-{n}\"\n\
                 client_secret_path = \"{}\"\nscopes = [\"read\"]\n{lines}\
                 [[upstreams]]\nname = \"up{n}\"\nurl = \"https://mcp{n}.example.com/mcp\"\n\
                 [upstreams.credential]\nkind = \"user_connection\"\nprovider = \"tool{n}\"\n",
                file("s.secret")
            );
        }
        let config = Config::from_toml(&text)
            .unwrap()
            .accepting_user_connections_for_tests();
        let count = || crate::idp::jwks::CA_CLIENTS_MADE.with(std::cell::Cell::get);
        let leads = Arc::new(crate::cluster::Leadership::single());
        let (shared, before) = (Arc::new(crate::connect::Connect::new(&leads)), count());
        let tenant = attenuo_core::TenantId::default_tenant();
        let logins = crate::user_connection::Settings::of(&config, |_| None).unwrap();
        let logins = Arc::new(logins);
        let pages = crate::connect::Pages::from_config(&config, &tenant, "", &shared, logins);
        assert!(pages.unwrap().is_some());
        count() - before
    };
    assert_eq!(made(&[0], &[]), 1 + 1);
    assert_eq!(made(&[0, 0, 0], &[]), 1 + 3);
    assert_eq!(made(&[0, 1, 0], &[]), 2 + 3);
    // A provider without a CA file needs none of its own.
    assert_eq!(made(&[2, 2], &[]), 0);
    assert_eq!(made(&[2, 1], &[]), 1 + 1);
    // A tool has one for its token address and its revoke address together. Two tools share none.
    let ca = format!("ca_pem_path = \"{}\"\n", file("ca0.pem"));
    let at = |host: &str| {
        format!(
            "kind = \"oauth\"\nauthorize_url = \"https://{host}/authorize\"\n\
             token_url = \"https://{host}/token\"\nissuer = \"https://{host}\"\n"
        )
    };
    let ends = at("a.example.com") + "revoke_url = \"https://end.example.com/revoke\"\n";
    let with_end = ends.clone() + &ca;
    let without_end = at("b.example.com") + &ca;
    let github = format!("kind = \"github\"\nbase_url = \"https://ghe.example.com\"\n{ca}");
    for one in [&with_end, &without_end, &github] {
        assert_eq!(made(&[2], &[one]), 1, "{one}");
    }
    assert_eq!(made(&[2], &[&with_end, &without_end, &github]), 3);
    assert_eq!(made(&[2], &[&ends]), 0);
    assert_eq!(made(&[0], &[&with_end, &ends]), 1 + 1 + 1);
}

//! The users' own tokens of the tenants (ADR-0046), through a whole server: the default tenant,
//! `alpha` and `beta` have the same provider, the same users and agents, the same upstream names
//! and URLs, and brokers of the same names at the same URLs. One fake broker and one fake
//! upstream serve them all, so whatever is told apart here is told apart by the server.
//!
//! What was sent is read at the upstream, and for whom a token was made is read from the
//! statement at the broker. Whether an answer is searched for a token is seen by an answer that
//! has it: it is withheld.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use axum::body::Bytes;
use axum::response::IntoResponse as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use super::*;

const IDP: &str = "https://idp.example";
/// Another provider, for a tenant that changes to it.
const OTHER_IDP: &str = "https://other-idp.example";
/// The default tenant and two others.
const TENANTS: [&str; 3] = ["default", "alpha", "beta"];
/// `github` and `wiki` have the broker `corp`, `crm` has `second`.
const UPSTREAMS: [&str; 3] = ["github", "wiki", "crm"];

// --- the broker and the upstream --------------------------------------------------------------

/// One request to the broker.
#[derive(Debug, Clone)]
struct Asked {
    path: String,
    secret: String,
    statement: String,
    claims: Value,
    scope: String,
    /// The token it was given.
    token: String,
}

impl Asked {
    fn iss(&self) -> &str {
        self.claims["iss"].as_str().unwrap()
    }

    /// The agents, the last one first.
    fn agents(&self) -> Vec<String> {
        let mut agents = Vec::new();
        let mut act = &self.claims["act"];
        while let Some(agent) = act["sub"].as_str() {
            agents.push(agent.to_owned());
            act = &act["act"];
        }
        agents
    }
}

/// The token endpoint of every tenant, at any path, and the upstream of every tenant, at the
/// path of its name.
#[derive(Default)]
struct World {
    asked: Mutex<Vec<Asked>>,
    /// Requests of these issuers wait for a permit.
    held: Mutex<BTreeMap<String, Arc<Semaphore>>>,
    /// The path and the bearer token of each request to an upstream.
    sent: Mutex<Vec<(String, String)>>,
    /// A text for the next answer of an upstream to hold.
    echo: Mutex<Option<String>>,
    /// The next answer of an upstream is an event stream of these messages, which ends when the
    /// sender goes.
    stream: Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<Value>>>,
}

impl World {
    async fn give_token(&self, path: String, headers: HeaderMap, body: Bytes) -> Value {
        let form: HashMap<String, String> = serde_urlencoded::from_bytes(&body).unwrap();
        let basic = headers["authorization"].to_str().unwrap();
        let basic = STANDARD
            .decode(basic.strip_prefix("Basic ").unwrap())
            .unwrap();
        let basic = String::from_utf8(basic).unwrap();
        let statement = form["assertion"].clone();
        let asked = Asked {
            path,
            secret: basic.strip_prefix("attenuo-proxy:").unwrap().to_owned(),
            claims: part(&statement, 1),
            statement,
            scope: form["scope"].clone(),
            token: format!("user-token-{}", uuid::Uuid::new_v4().simple()),
        };
        self.asked.lock().unwrap().push(asked.clone());
        let gate = self.held.lock().unwrap().get(asked.iss()).cloned();
        if let Some(gate) = gate {
            gate.acquire().await.unwrap().forget();
        }
        json!({"access_token": asked.token, "token_type": "Bearer", "expires_in": 3000})
    }

    fn answer_call(&self, path: String, headers: &HeaderMap, body: &[u8]) -> Value {
        let bearer = headers["authorization"].to_str().unwrap();
        let bearer = bearer.strip_prefix("Bearer ").unwrap().to_owned();
        self.sent.lock().unwrap().push((path, bearer));
        let body: Value = serde_json::from_slice(body).unwrap();
        let text = self.echo.lock().unwrap().take().unwrap_or_default();
        json!({"jsonrpc": "2.0", "id": body["id"], "result": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "serverInfo": {"name": "fake", "version": text},
        }})
    }

    async fn spawn(self: &Arc<Self>) -> Spawned {
        let world = self.clone();
        let handler = move |uri: axum::http::Uri, headers: HeaderMap, body: Bytes| {
            let world = world.clone();
            async move {
                let path = uri.path().to_owned();
                if path.starts_with("/token/") {
                    return axum::Json(world.give_token(path, headers, body).await).into_response();
                }
                let answer = world.answer_call(path, &headers, &body);
                let Some(events) = world.stream.lock().unwrap().take() else {
                    return axum::Json(answer).into_response();
                };
                let events = futures_util::stream::unfold(events, |mut events| async move {
                    let event = format!("data: {}\n\n", events.recv().await?);
                    Some((Ok::<_, std::io::Error>(event), events))
                });
                let headers = [("content-type", "text/event-stream")];
                (headers, axum::body::Body::from_stream(events)).into_response()
            }
        };
        let router = axum::Router::new().fallback(axum::routing::post(handler));
        attenuo_proxy::testing::spawn_router(router).await.unwrap()
    }

    fn asked(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }

    /// The requests that were made in the name of `tenant`.
    fn asked_by(&self, tenant: &str) -> Vec<Asked> {
        let mut asked = self.asked();
        asked.retain(|a| a.iss() == issuer(tenant));
        asked
    }

    /// The token of the last request to an upstream.
    fn last_sent(&self) -> String {
        self.sent.lock().unwrap().last().unwrap().1.clone()
    }

    /// From now on each request of `tenant` waits for a permit of the answer.
    fn hold(&self, tenant: &str) -> Arc<Semaphore> {
        let gate = Arc::new(Semaphore::new(0));
        let mut held = self.held.lock().unwrap();
        held.insert(issuer(tenant), gate.clone());
        gate
    }

    fn let_go(&self, tenant: &str) {
        let gate = self.held.lock().unwrap().remove(&issuer(tenant));
        gate.unwrap().add_permits(1000);
    }
}

fn part(token: &str, i: usize) -> Value {
    let part = token.split('.').nth(i).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

/// The issuer of `tenant`, which is that of its statements.
fn issuer(tenant: &str) -> String {
    match tenant {
        "default" => PUBLIC.to_owned(),
        _ => format!("{PUBLIC}/t/{tenant}"),
    }
}

// --- the server -------------------------------------------------------------------------------

/// The client secret of `tenant` at `broker`.
fn broker_secret(tenant: &str, broker: &str) -> String {
    format!("{tenant}-at-{broker}-{}", "s".repeat(12))
}

fn write_secret(path: &std::path::Path, value: &str) {
    std::fs::write(path, value).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// The brokers, with their secrets under `dir`, and the upstreams, all at `at`.
fn exchange_sections(at: &str, dir: &str) -> String {
    let mut text = String::new();
    for broker in ["corp", "second"] {
        text += &format!(
            "[[token_brokers]]\nname = \"{broker}\"\ntoken_url = \"{at}/token/{broker}\"\n\
             grant = \"jwt_bearer\"\nassertion_audience = \"https://sso.example/{broker}\"\n\
             idp = \"{IDP}\"\nclient_id = \"attenuo-proxy\"\n\
             client_auth = \"client_secret_basic\"\nclient_secret_path = \"{dir}{broker}.secret\"\n"
        );
    }
    for (name, broker) in [("github", "corp"), ("wiki", "corp"), ("crm", "second")] {
        text += &format!(
            "[[upstreams]]\nname = \"{name}\"\nurl = \"{at}/{name}\"\n\
             [upstreams.credential]\nkind = \"user_exchange\"\nbroker = \"{broker}\"\n\
             scope = \"{name}.read\"\n"
        );
    }
    text
}

/// The three tenants with the sections of [`exchange_sections`].
fn fixture(at: &str) -> Fixture {
    let mut f = fixture_at("https://mcp.example.com/github");
    let platform = format!("{}/", f._tmp.path().canonicalize().unwrap().display());
    for (tenant, dir) in [
        ("default", std::path::PathBuf::from(&platform)),
        ("alpha", f.tenant_dir("alpha")),
        ("beta", f.tenant_dir("beta")),
    ] {
        for broker in ["corp", "second"] {
            write_secret(
                &dir.join(format!("{broker}.secret")),
                &broker_secret(tenant, broker),
            );
        }
    }
    let own: Config = Config::from_toml(&format!(
        "[server]\npublic_url = \"{PUBLIC}\"\n[issuer]\nissuer = \"{PUBLIC}\"\n\
         [[idps]]\nissuer = \"{IDP}\"\n{}",
        exchange_sections(at, &platform)
    ))
    .unwrap();
    f.config.token_brokers = own.token_brokers;
    f.config.upstreams = own.upstreams;
    for tenant in ["alpha", "beta"] {
        f.edit_tenant(tenant, |t| {
            let (before, _) = t.split_once("[[upstreams]]").unwrap();
            format!("{before}{}", exchange_sections(at, ""))
        });
    }
    f
}

struct Bed {
    f: Fixture,
    world: Arc<World>,
    app: axum::Router,
    state: Arc<AppState>,
    _spawned: Spawned,
}

impl Bed {
    async fn new() -> Self {
        Self::with(|_, _| {}).await
    }

    /// With the files as `edit` leaves them. It is given where the broker and the upstream are.
    async fn with(edit: impl FnOnce(&mut Fixture, &str)) -> Self {
        let world = Arc::new(World::default());
        let spawned = world.spawn().await;
        let at = spawned.url("").trim_end_matches('/').to_owned();
        let mut f = fixture(&at);
        edit(&mut f, &at);
        let (app, state) = f.server();
        Self {
            f,
            world,
            app,
            state,
            _spawned: spawned,
        }
    }

    /// The token of a run of `user` at `tenant` with one agent, `planner`.
    async fn run_of(&self, tenant: &str, user: &str) -> String {
        self.run_from(IDP, tenant, user).await
    }

    /// [`run_of`](Self::run_of) for a user who signed in at `idp`.
    async fn run_from(&self, idp: &str, tenant: &str, user: &str) -> String {
        let t = super::super::tenant(&self.state, tenant).await;
        let user = attenuo_core::OriginatingUser {
            subject: user.to_owned(),
            issuer: idp.to_owned(),
            authenticated_at: self.state.now(),
            attributes: [("oid".to_owned(), json!(format!("oid-of-{user}")))].into(),
        };
        let caps = CapabilitySet::from_iter([Capability::new("*", "*")]);
        mint_root_for(&self.state, &t, None, user, caps).0
    }

    async fn run(&self, tenant: &str) -> String {
        self.run_of(tenant, "alice").await
    }

    /// `run` handed on to the agent `coder`.
    async fn hand_on(&self, tenant: &str, run: &str) -> String {
        let path = match tenant {
            "default" => "/token".to_owned(),
            _ => format!("/t/{tenant}/token"),
        };
        let body = exchange_body(run, &secret(tenant, "coder"));
        let a = send(&self.app, "POST", &path, &[], Some(body)).await;
        assert_eq!(a.status, StatusCode::OK, "{:?}", a.json());
        a.json()["access_token"].as_str().unwrap().to_owned()
    }

    async fn call(&self, tenant: &str, upstream: &str, run: &str) -> Mcp {
        call_at(&self.app, tenant, upstream, run).await
    }

    /// The user's token that a call of `run` was sent with.
    async fn sends(&self, tenant: &str, upstream: &str, run: &str) -> String {
        let before = self.world.sent.lock().unwrap().len();
        let r = self.call(tenant, upstream, run).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "{tenant} {upstream}: {:?}",
            r.body
        );
        assert_eq!(self.world.sent.lock().unwrap().len(), before + 1);
        self.world.last_sent()
    }

    /// Whether an answer to `run` with `text` in it is withheld.
    async fn finds(&self, tenant: &str, upstream: &str, run: &str, text: &str) -> bool {
        *self.world.echo.lock().unwrap() = Some(text.to_owned());
        let r = self.call(tenant, upstream, run).await;
        assert!(self.world.echo.lock().unwrap().is_none(), "{:?}", r.body);
        if r.status == StatusCode::OK {
            let shown = &r.body["result"]["serverInfo"]["version"];
            assert_eq!(shown.as_str(), Some(text));
            return false;
        }
        assert_eq!(r.status, StatusCode::BAD_GATEWAY);
        assert_eq!(r.code(), "upstream_invalid_response", "{:?}", r.body);
        assert!(!r.body.to_string().contains(text));
        true
    }

    /// A tenants reload that refuses nothing.
    async fn reload(&self) {
        reload(&self.state).await;
        let others = self.state.tenants().others();
        for (name, entry) in &others.entries {
            assert_eq!(entry.last_error, None, "{name}");
        }
    }

    /// `tenant.toml` of `tenant` with `from` replaced once, and a tenants reload.
    async fn change(&self, tenant: &str, from: &str, to: &str) {
        self.f.edit_tenant(tenant, |t| {
            assert!(t.contains(from), "{from}");
            t.replacen(from, to, 1)
        });
        self.reload().await;
    }

    async fn disable(&self, tenant: &str) {
        self.f
            .edit_tenant(tenant, |t| format!("enabled = false\n{t}"));
        self.reload().await;
    }

    async fn enable(&self, tenant: &str) {
        self.change(tenant, "enabled = false\n", "").await;
    }

    /// The counts of `tenant` in `/metrics`, by upstream and outcome, without those at 0.
    fn counts(&self, tenant: &str) -> BTreeMap<String, u64> {
        let label = match tenant {
            "default" => "\"}".to_owned(),
            _ => format!("\",tenant=\"{tenant}\"}}"),
        };
        let text = self.state.metrics.render();
        text.lines()
            .filter_map(|l| l.strip_prefix("attenuo_upstream_user_tokens_total{upstream=\""))
            .filter(|l| (tenant == "default") != l.contains("tenant="))
            .filter_map(|l| l.split_once(&label))
            .filter(|(_, n)| *n != " 0")
            .map(|(l, n)| (l.replace("\",outcome=\"", " "), n.trim().parse().unwrap()))
            .collect()
    }

    /// How many series `tenant` has there.
    fn series(&self, tenant: &str) -> usize {
        let text = self.state.metrics.render();
        let label = format!("tenant=\"{tenant}\"");
        let ours = |l: &&str| l.starts_with("attenuo_upstream_user_tokens_total{");
        text.lines()
            .filter(ours)
            .filter(|l| l.contains(&label))
            .count()
    }
}

async fn call_at(app: &axum::Router, tenant: &str, upstream: &str, run: &str) -> Mcp {
    let path = match tenant {
        "default" => format!("/mcp/{upstream}"),
        _ => format!("/t/{tenant}/mcp/{upstream}"),
    };
    mcp(app, "POST", &path, Some(run), None, &[], Some(initialize())).await
}

/// A call in a task of its own.
fn in_a_task(bed: &Bed, tenant: &str, upstream: &str, run: &str) -> JoinHandle<Mcp> {
    let (app, tenant) = (bed.app.clone(), tenant.to_owned());
    let (upstream, run) = (upstream.to_owned(), run.to_owned());
    tokio::spawn(async move { call_at(&app, &tenant, &upstream, &run).await })
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..3000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("not in time: {what}");
}

/// The key that the source of `t` keeps the token of `run` under.
fn key_of(bed: &Bed, t: &TenantState, upstream: &str, run: &str) -> attenuo_proxy::CredentialKey {
    let chain = t.keys().verifier.verify(run, bed.state.now()).unwrap();
    let source = t.user_exchange.as_deref().unwrap();
    let url = bed._spawned.url(&format!("/{upstream}"));
    attenuo_proxy::CredentialKey::of(source, upstream, &url, &chain.chain).unwrap()
}

/// Whether the source of `t` has a token to send for `run`, without asking for one.
fn would_send(bed: &Bed, t: &TenantState, upstream: &str, run: &str) -> bool {
    use attenuo_proxy::UserCredentialSource as _;
    let source = t.user_exchange.as_deref().unwrap();
    source.newest(&key_of(bed, t, upstream, run)).is_some()
}

// --- whose token ------------------------------------------------------------------------------

/// Each tenant's calls carry the token that its own statement got, signed with its own key and
/// with its own issuer, with its own client secret. An answer to one tenant is searched for its
/// own tokens and not for those of another. The runs have one issuer, one user and the same
/// agents everywhere.
#[tokio::test]
async fn each_tenant_sends_and_searches_for_its_own_tokens() {
    let bed = Bed::new().await;
    let mut tokens = Vec::new();
    for tenant in TENANTS {
        let first = bed.run(tenant).await;
        let second = bed.hand_on(tenant, &first).await;
        for (run, agents) in [(&first, &["planner"][..]), (&second, &["coder", "planner"])] {
            let token = bed.sends(tenant, "github", run).await;
            let asked = bed.world.asked().pop().unwrap();
            assert_eq!(asked.token, token);
            assert_eq!(asked.iss(), issuer(tenant));
            assert_eq!(asked.claims["sub"], "alice");
            assert_eq!(asked.agents(), agents);
            assert_eq!(asked.secret, broker_secret(tenant, "corp"));
            assert_eq!(
                (asked.path.as_str(), asked.scope.as_str()),
                ("/token/corp", "github.read")
            );
            // The next call finds it in memory.
            assert_eq!(bed.sends(tenant, "github", run).await, token);
            tokens.push((tenant, agents, token));
        }
    }
    assert_eq!(bed.world.asked().len(), 6);

    // The key of a statement is that of its tenant and of no other.
    for asked in bed.world.asked() {
        for tenant in TENANTS {
            let t = super::super::tenant(&bed.state, tenant).await;
            let jwks: jsonwebtoken::jwk::JwkSet =
                serde_json::from_value(t.keys().jwks(bed.state.now()).unwrap()).unwrap();
            let kid = part(&asked.statement, 0)["kid"]
                .as_str()
                .unwrap()
                .to_owned();
            let mut rules = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::EdDSA);
            rules.validate_exp = false;
            rules.validate_aud = false;
            let signed = jwks.find(&kid).is_some_and(|jwk| {
                let key = jsonwebtoken::DecodingKey::from_jwk(jwk).unwrap();
                jsonwebtoken::decode::<Value>(&asked.statement, &key, &rules).is_ok()
            });
            assert_eq!(signed, asked.iss() == issuer(tenant), "{tenant}");
        }
    }

    for tenant in TENANTS {
        let run = bed.run(tenant).await;
        for (of, agents, token) in &tokens {
            let found = bed.finds(tenant, "github", &run, token).await;
            assert_eq!(found, *of == tenant, "{tenant}: {of} {agents:?}");
        }
        let counts = [("github fetched".to_owned(), 2)];
        assert_eq!(bed.counts(tenant), BTreeMap::from(counts), "{tenant}");
    }
    // For each of the three upstreams, and none for a tenant without one.
    assert_eq!((bed.series("alpha"), bed.series("beta")), (36, 36));
    assert_eq!((bed.series("off"), bed.series("nokey")), (0, 0));
}

/// Two hundred calls of five users at three tenants at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_of_the_same_users_at_once_do_not_mix_the_tenants_up() {
    let bed = Bed::new().await;
    let mut calls = Vec::new();
    for user in 0..5 {
        for tenant in TENANTS {
            let run = bed.run_of(tenant, &format!("user-{user}")).await;
            for i in 0..15 {
                let upstream = UPSTREAMS[i % 3];
                calls.push(in_a_task(&bed, tenant, upstream, &run));
            }
        }
    }
    for call in calls {
        let r = call.await.unwrap();
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    }
    // One for each tenant, user and upstream, and every one was sent.
    let asked = bed.world.asked();
    assert_eq!(asked.len(), 45);
    let sent = bed.world.sent.lock().unwrap().clone();
    for a in &asked {
        let of_token = sent.iter().filter(|(_, token)| *token == a.token);
        let paths: Vec<_> = of_token.map(|(path, _)| path.as_str()).collect();
        let upstream = a.scope.strip_suffix(".read").unwrap();
        assert_eq!(paths, vec![format!("/{upstream}"); 5]);
    }
    for tenant in TENANTS {
        assert_eq!(bed.world.asked_by(tenant).len(), 15);
    }
}

/// One tenant's broker that hangs takes the places of that tenant only, and one that cannot be
/// reached is paused for that tenant only, though the others have a broker of that name.
#[tokio::test]
async fn one_tenants_broker_holds_up_no_other_tenant() {
    let bed = Bed::with(|f, at| {
        // The broker `second` of beta: nobody listens there.
        let url = format!("{at}/token/second");
        f.edit_tenant("beta", |t| t.replace(&url, "http://127.0.0.1:9/token"));
    })
    .await;
    let _gate = bed.world.hold("alpha");
    let mut hang = Vec::new();
    for i in 0..70 {
        let run = bed.run_of("alpha", &format!("user-{i}")).await;
        hang.push(in_a_task(&bed, "alpha", "github", &run));
    }
    until("64 places", || bed.world.asked_by("alpha").len() == 64).await;
    for tenant in ["default", "beta"] {
        for user in ["user-1", "user-69", "alice"] {
            let run = bed.run_of(tenant, user).await;
            bed.sends(tenant, "github", &run).await;
        }
    }
    // Every place of alpha is still taken.
    assert_eq!(bed.world.asked_by("alpha").len(), 64);
    // And its other broker has places of its own.
    let run = bed.run("alpha").await;
    let other = in_a_task(&bed, "alpha", "crm", &run);
    until("the other broker", || {
        bed.world
            .asked_by("alpha")
            .iter()
            .any(|a| a.path == "/token/second")
    })
    .await;
    bed.world.let_go("alpha");
    assert_eq!(other.await.unwrap().status, StatusCode::OK);
    for call in hang {
        call.await.unwrap();
    }

    for user in ["alice", "bob"] {
        let run = bed.run_of("beta", user).await;
        let r = bed.call("beta", "crm", &run).await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{:?}", r.body);
    }
    let counts = bed.counts("beta");
    assert_eq!(counts["crm no_answer"], 1);
    assert_eq!(counts["crm broker_paused"], 1);
    for tenant in ["default", "alpha"] {
        let run = bed.run_of(tenant, "bob").await;
        bed.sends(tenant, "crm", &run).await;
        assert!(!bed.counts(tenant).contains_key("crm broker_paused"));
    }
}

// --- where a secret may go ----------------------------------------------------------------------

/// A name server that a test can change.
#[derive(Default)]
struct Names(Mutex<HashMap<String, IpAddr>>);

impl Names {
    fn point(&self, name: &str, to: [u8; 4]) {
        self.0.lock().unwrap().insert(name.to_owned(), to.into());
    }
}

impl reqwest::dns::Resolve for Names {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let found = self.0.lock().unwrap().get(name.as_str()).copied();
        let addrs: Vec<_> = found.map(|ip| SocketAddr::new(ip, 0)).into_iter().collect();
        Box::pin(std::future::ready(Ok(
            Box::new(addrs.into_iter()) as reqwest::dns::Addrs
        )))
    }
}

/// How many connections came to a port of `ip`, and that port. None is answered.
async fn silent(ip: [u8; 4], port: u16) -> (u16, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind(SocketAddr::from((ip, port)))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let came = Arc::new(AtomicUsize::new(0));
    let count = came.clone();
    tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    (port, came)
}

/// A broker whose name leads to an address that `egress_allow` does not list, or to a listener
/// of the server, when the tenant connects: no connection is made, so nothing is sent. The name
/// may have led elsewhere when the file was loaded.
#[tokio::test]
async fn a_broker_whose_name_turns_to_another_address_is_sent_nothing() {
    let (port, listed) = silent([127, 0, 0, 1], 0).await;
    // macOS has only one loopback address. There the log lines below say what happened.
    let elsewhere = match cfg!(target_os = "macos") {
        true => Arc::default(),
        false => silent([127, 0, 0, 2], port).await.1,
    };
    let (own_port, own) = silent([127, 0, 0, 1], 0).await;
    let names = Arc::new(Names::default());
    for name in ["sso.test", "own.test"] {
        names.point(name, [127, 0, 0, 1]);
    }
    let world = Arc::new(World::default());
    let spawned = world.spawn().await;
    let at = spawned.url("").trim_end_matches('/').to_owned();
    let mut f = fixture(&at);
    f.config.server.listen = SocketAddr::from(([127, 0, 0, 1], own_port));
    let tenancy = f.config.tenancy.as_mut().unwrap();
    tenancy.egress_allow.push("sso.test".into());
    tenancy.egress_allow.push("own.test".into());
    for tenant in ["alpha", "beta"] {
        f.edit_tenant(tenant, |t| {
            t.replace(
                &format!("{at}/token/corp"),
                &format!("https://sso.test:{port}/token"),
            )
            .replace(
                &format!("{at}/token/second"),
                &format!("https://own.test:{own_port}/token"),
            )
        });
    }
    let state = AppState::on_enabled_store_for_tests(
        &f.config,
        attenuo_core::clock::system_clock(),
        crate::state::Storage::Sqlite(None),
        Some(names.clone()),
    )
    .unwrap();
    let state = Arc::new(state);
    let bed = Bed {
        app: f.router(&state),
        f,
        world,
        state,
        _spawned: spawned,
    };
    let log = Logged::default();
    let _guard = tracing::subscriber::set_default(log.subscriber());

    // The address that is listed gets a connection, so the listeners here would see one.
    let run = bed.run("alpha").await;
    let r = bed.call("alpha", "github", &run).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{:?}", r.body);
    assert_eq!(listed.load(Ordering::SeqCst), 1);

    names.point("sso.test", [127, 0, 0, 2]);
    let run = bed.run("beta").await;
    for (upstream, port) in [("github", port), ("crm", own_port)] {
        let r = bed.call("beta", upstream, &run).await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{:?}", r.body);
        assert_eq!(
            bed.counts("beta")[&format!("{upstream} no_answer")],
            1,
            "{port}"
        );
    }
    assert_eq!(listed.load(Ordering::SeqCst), 1);
    assert_eq!(elsewhere.load(Ordering::SeqCst), 0);
    assert_eq!(own.load(Ordering::SeqCst), 0);
    assert!(bed.world.sent.lock().unwrap().is_empty());
    // Each line says whose broker it is.
    let lines = log.lines("no connection to the token broker");
    assert_eq!(lines.len(), 3, "{lines:?}");
    for (line, part) in lines.iter().zip([
        "tenant=\"alpha\" broker=\"corp\"",
        "tenant=\"beta\" broker=\"corp\"",
        "tenant=\"beta\" broker=\"second\"",
    ]) {
        assert!(line.contains(part), "{line}");
    }
    let refused = |line: &&String| line.contains("refused by the egress rule");
    assert_eq!(lines.iter().filter(refused).count(), 2, "{lines:?}");
    // The state of the server's own tenant asks its broker, which is on this machine.
    let run = bed.run("default").await;
    bed.sends("default", "github", &run).await;
}

/// A tenant's broker at an address of the server itself, or at a private one, does not load.
#[tokio::test]
async fn a_broker_at_an_address_that_is_not_allowed_does_not_load() {
    let (own_port, _) = silent([127, 0, 0, 1], 0).await;
    for host in [
        format!("127.0.0.1:{own_port}"),
        "127.0.0.2:9".to_owned(),
        "[::1]:9".to_owned(),
    ] {
        let url = format!("http://{host}/token");
        let bed = Bed::with(|f, at| {
            f.config.server.listen = SocketAddr::from(([127, 0, 0, 1], own_port));
            f.edit_tenant("alpha", |t| t.replace(&format!("{at}/token/corp"), &url));
        })
        .await;
        let entry = &bed.state.tenants().others().entries["alpha"];
        let why = entry.last_error.clone().unwrap_or_default();
        assert!(entry.spec.is_none(), "{host}");
        assert!(
            why.contains("[[token_brokers]] `corp` token_url: the URL is refused"),
            "{host}: {why}"
        );
        let run = bed.run("beta").await;
        bed.sends("beta", "github", &run).await;
    }
}

/// A tenant writes its own file, so the limits of a file hold for it as for the server's.
#[tokio::test]
async fn a_tenants_file_has_at_most_32_brokers_and_128_upstreams() {
    // It has 2 brokers and 3 upstreams already.
    for (brokers, upstreams, refused) in [
        (30, 125, None),
        (
            31,
            0,
            Some("[[token_brokers]] has 33 entries; at most 32 are allowed"),
        ),
        (0, 126, Some("129 entries have a credential of kind")),
    ] {
        let bed = Bed::with(|f, at| {
            f.edit_tenant("alpha", |mut t| {
                for i in 0..brokers {
                    t += &format!(
                        "[[token_brokers]]\nname = \"b{i}\"\ntoken_url = \"{at}/token/b{i}\"\n\
                         grant = \"jwt_bearer\"\nassertion_audience = \"https://sso.example/b{i}\"\n\
                         idp = \"{IDP}\"\nclient_id = \"attenuo-proxy\"\n\
                         client_auth = \"client_secret_basic\"\n\
                         client_secret_path = \"corp.secret\"\n"
                    );
                }
                for i in 0..upstreams {
                    t += &format!(
                        "[[upstreams]]\nname = \"u{i}\"\nurl = \"{at}/u{i}\"\n\
                         [upstreams.credential]\nkind = \"user_exchange\"\nbroker = \"corp\"\n\
                         scope = \"u{i}.read\"\n"
                    );
                }
                t
            });
        })
        .await;
        let entry = &bed.state.tenants().others().entries["alpha"];
        let why = entry.last_error.clone().unwrap_or_default();
        assert_eq!(entry.spec.is_some(), refused.is_none(), "{why}");
        assert!(why.contains(refused.unwrap_or_default()), "{why}");
        for tenant in ["alpha", "beta"] {
            if tenant == "beta" || refused.is_none() {
                let run = bed.run(tenant).await;
                bed.sends(tenant, "github", &run).await;
            }
        }
    }
}

/// A state whose brokers are not bound to the tenant's egress rule is not built.
#[tokio::test]
async fn a_build_with_a_broker_not_bound_to_the_tenant_is_refused() {
    let bed = Bed::with(|f, _| {
        // Without upstreams of this kind, to compare with.
        f.edit_tenant("beta", |t| {
            t.split_once("[[token_brokers]]").unwrap().0.to_owned()
        });
    })
    .await;
    let mut unbound = Vec::new();
    for tenant in ["alpha", "beta"] {
        let id = attenuo_core::TenantId::parse(tenant).unwrap();
        let (spec, keys) = bed.state.tenants().routable(&id).unwrap();
        let build = move |app: &AppState| {
            crate::idp::jwks::UNBOUND_FOR_TESTS.with(|u| u.set(true));
            let r = crate::tenancy::runtime::read_and_build(app, &spec, &keys);
            crate::idp::jwks::UNBOUND_FOR_TESTS.with(|u| u.set(false));
            r.map(drop)
        };
        let e = bed.state.blocking(build).await.unwrap_err().to_string();
        assert!(
            e.contains("token broker(s) of the tenant are not bound"),
            "{e}"
        );
        unbound.push(e.split_once(' ').unwrap().0.parse::<usize>().unwrap());
    }
    assert_eq!(unbound[0], unbound[1] + 2);
}

/// The client secret is a file of the tenant's directory, itself and not a link that leads out
/// of it, and the one that is used is the one that the tenants reload read.
#[tokio::test]
async fn the_secret_is_the_file_of_the_tenant_that_was_checked() {
    #[cfg(unix)]
    {
        let bed = Bed::with(|f, _| {
            let link = f.tenant_dir("alpha").join("corp.secret");
            std::fs::remove_file(&link).unwrap();
            let target = f.tenant_dir("beta").join("corp.secret");
            std::os::unix::fs::symlink(target, link).unwrap();
        })
        .await;
        let entry = &bed.state.tenants().others().entries["alpha"];
        let why = entry.last_error.clone().unwrap_or_default();
        assert!(entry.spec.is_none(), "a link to another tenant's file");
        assert!(
            why.contains("[[token_brokers]] `corp` client_secret_path"),
            "{why}"
        );
        assert!(!why.contains(&broker_secret("beta", "corp")), "{why}");
    }

    // Changed after the check and before the build: nothing is built from it.
    let bed = Bed::new().await;
    let path = bed.f.tenant_dir("alpha").join("corp.secret");
    write_secret(&path, &broker_secret("other", "corp"));
    let id = attenuo_core::TenantId::parse("alpha").unwrap();
    assert!(super::super::super::resolve(&bed.state, &id)
        .await
        .is_none());
    // Changed while it is built, after it was read: the one that was checked is used.
    write_secret(&path, &broker_secret("alpha", "corp"));
    bed.reload().await;
    let written = Mutex::new(Some(path));
    set_hook(&bed.state, move |at| {
        if at == "checked:alpha" {
            if let Some(path) = written.lock().unwrap().take() {
                write_secret(&path, &broker_secret("other", "corp"));
            }
        }
    });
    let run = bed.run("alpha").await;
    bed.sends("alpha", "github", &run).await;
    let asked = bed.world.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].secret, broker_secret("alpha", "corp"));
}

// --- a tenants reload ---------------------------------------------------------------------------

/// What a change of alpha does to its tokens at `github`, `wiki` and `crm`.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Tokens {
    /// The same one is sent.
    Kept,
    /// It is not sent any more, and a new one is got. An answer is still searched for it.
    Gone,
    /// It is not sent any more, and an answer is not searched for it either: the upstream does
    /// not take a token of the user any more, or the list goes by another name of the upstream or
    /// of the user now.
    Forgotten,
}

/// What each change of a tenant does to its tokens, from the reload on and not from the next
/// request. An answer is still searched for the tokens from before after every change but four:
/// another claim or another provider for the user, and another name or another kind of credential
/// for the upstream. When one of those is taken back, the search goes on where it was. The other
/// tenants keep theirs.
#[tokio::test]
async fn a_reload_ends_the_tokens_of_what_changed_and_of_nothing_else() {
    use Tokens::{Forgotten, Gone, Kept};
    type Change = Box<dyn Fn(&Fixture, &str)>;
    let edit = |from: &'static str, to: &'static str| -> Change {
        Box::new(move |f, at| {
            f.edit_tenant("alpha", |t| {
                let from = from.replace("AT", at);
                assert!(t.contains(&from), "{from}");
                t.replacen(&from, &to.replace("AT", at), 1)
            });
        })
    };
    let nothing = || -> Change { Box::new(|_, _| {}) };
    let cases: Vec<(&str, Change, [Tokens; 3])> = vec![
        ("nothing", nothing(), [Kept; 3]),
        (
            "the policy",
            Box::new(|f, _| {
                let policy = format!("{}\n// other\n", policy("alpha"));
                std::fs::write(f.tenant_dir("alpha").join("policies.cedar"), policy).unwrap();
            }),
            [Kept; 3],
        ),
        ("the guard", nothing(), [Kept; 3]),
        ("the tenant's keys", nothing(), [Kept; 3]),
        (
            "another agent",
            edit("[[peps]]", "[[agents]]\nid = \"new\"\nsecret_sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n[[peps]]"),
            [Kept; 3],
        ),
        (
            "the secret of corp",
            Box::new(|f, _| {
                let path = f.tenant_dir("alpha").join("corp.secret");
                write_secret(&path, &broker_secret("rotated", "corp"));
            }),
            [Gone, Gone, Kept],
        ),
        (
            "the token_url of corp",
            edit("AT/token/corp", "AT/token/moved"),
            [Gone, Gone, Kept],
        ),
        (
            "the CA of second",
            Box::new(|f, _| {
                let ca = rcgen::generate_simple_self_signed(["ca.test".to_owned()]).unwrap();
                let path = f.tenant_dir("alpha").join("ca.pem");
                std::fs::write(path, ca.cert.pem()).unwrap();
                f.edit_tenant("alpha", |t| {
                    let at = "client_secret_path = \"second.secret\"\n";
                    t.replacen(at, &format!("{at}ca_pem_path = \"ca.pem\"\n"), 1)
                });
            }),
            [Kept, Kept, Gone],
        ),
        (
            "the scope of github",
            edit("github.read", "github.write"),
            [Gone, Kept, Kept],
        ),
        (
            "the URL of github",
            edit("url = \"AT/github\"", "url = \"AT/moved\""),
            [Gone, Kept, Kept],
        ),
        (
            "a resource of wiki",
            edit("scope = \"wiki.read\"", "scope = \"wiki.read\"\nresource = \"https://wiki.test\""),
            [Kept, Gone, Kept],
        ),
        (
            "the broker of wiki",
            edit(
                "broker = \"corp\"\nscope = \"wiki.read\"",
                "broker = \"second\"\nscope = \"wiki.read\"",
            ),
            [Kept, Gone, Kept],
        ),
        (
            "the claim that names the user",
            edit(
                "[[idps]]\nissuer = \"https://idp.example\"\n",
                "[[idps]]\nissuer = \"https://idp.example\"\n\
                 attribute_claims = [\"oid\"]\nuser_key_claim = \"oid\"\n",
            ),
            [Forgotten; 3],
        ),
        (
            "the provider of corp's users",
            Box::new(|f, _| {
                f.edit_tenant("alpha", |t| {
                    let entry = "[[idps]]\nissuer = \"https://idp.example\"\n";
                    let other = format!("[[idps]]\nissuer = \"{OTHER_IDP}\"\n{entry}");
                    let idp = "\"https://sso.example/corp\"\nidp = \"";
                    let from = format!("{idp}{IDP}\"");
                    assert!(t.contains(entry) && t.contains(&from));
                    t.replacen(entry, &other, 1)
                        .replacen(&from, &format!("{idp}{OTHER_IDP}\""), 1)
                });
            }),
            [Forgotten, Forgotten, Kept],
        ),
        (
            "the name of github",
            edit(
                "[[upstreams]]\nname = \"github\"",
                "[[upstreams]]\nname = \"hub\"",
            ),
            [Forgotten, Kept, Kept],
        ),
        (
            "the kind of github's credential",
            Box::new(|f, _| {
                let path = f.tenant_dir("alpha").join("shared.secret");
                write_secret(&path, &broker_secret("shared", "github"));
                f.edit_tenant("alpha", |t| {
                    let from = "kind = \"user_exchange\"\nbroker = \"corp\"\n\
                                scope = \"github.read\"\n";
                    assert!(t.contains(from));
                    t.replacen(from, "kind = \"bearer\"\nsecret_path = \"shared.secret\"\n", 1)
                });
            }),
            [Forgotten, Kept, Kept],
        ),
    ];
    for (what, change, expected) in cases {
        let bed = Bed::with(|f, _| {
            let guard = f._tmp.path().canonicalize().unwrap().join("guard.cedar");
            std::fs::write(
                &guard,
                "@id(\"no-push\")\nforbid (principal, action, resource) when { resource.name == \"push\" };\n",
            )
            .unwrap();
            let tenancy = f.config.tenancy.as_mut().unwrap();
            tenancy.guard_policies = Some(guard);
            tenancy.egress_allow.push("other-idp.example".into());
        })
        .await;
        let at = bed._spawned.url("").trim_end_matches('/').to_owned();
        let runs = [
            bed.run("default").await,
            bed.run("alpha").await,
            bed.run("beta").await,
        ];
        let mut before = Vec::new();
        for (tenant, run) in TENANTS.iter().zip(&runs) {
            for upstream in UPSTREAMS {
                before.push(bed.sends(tenant, upstream, run).await);
            }
        }
        let old = super::super::tenant(&bed.state, "alpha").await;
        let kid = old.keys().issuer.key_id().to_owned();
        let file = bed.f.tenant_dir("alpha").join("tenant.toml");
        let text = std::fs::read_to_string(&file).unwrap();
        change(&bed.f, &at);
        bed.reload().await;
        match what {
            "the guard" => {
                let guard = bed
                    .f
                    .config
                    .tenancy
                    .as_ref()
                    .unwrap()
                    .guard_policies
                    .clone();
                std::fs::write(
                    guard.unwrap(),
                    "@id(\"no-pull\")\nforbid (principal, action, resource) when { resource.name == \"pull\" };\n",
                )
                .unwrap();
                let _in_force = crate::tenancy::guard::reload_guard(
                    axum::extract::State(bed.state.clone()),
                    axum::Extension(crate::operators::AdminIdentity::legacy()),
                    crate::routes::extract::Body(Bytes::new()),
                )
                .await
                .unwrap();
            }
            "the tenant's keys" => {
                let keys = bed
                    .f
                    .config
                    .tenancy
                    .as_ref()
                    .unwrap()
                    .keys_directory
                    .clone();
                let dir = keys.unwrap().join("alpha");
                std::fs::create_dir_all(dir.join("previous")).unwrap();
                let pem = dir.join("signing.pem");
                std::fs::rename(&pem, dir.join("previous").join("old.pem")).unwrap();
                write_secret(&pem, &new_key());
                crate::tenancy::key_reload::reload_tenant_keys(
                    &bed.state,
                    "alpha",
                    crate::operators::AdminIdentity::legacy(),
                    Default::default(),
                )
                .await
                .unwrap();
            }
            _ => {}
        }
        // At once, before any request: the source of the old state gives none.
        for (upstream, expected) in UPSTREAMS.iter().zip(expected) {
            let sends = would_send(&bed, &old, upstream, &runs[1]);
            assert_eq!(sends, expected == Kept, "{what}: {upstream}");
        }
        let new = super::super::tenant(&bed.state, "alpha").await;
        let same_state = ["nothing", "the tenant's keys"].contains(&what);
        assert_eq!(Arc::ptr_eq(&old, &new), same_state, "{what}");

        let shared = what == "the kind of github's credential";
        let renamed = what == "the name of github";
        let provider = what == "the provider of corp's users";
        // What the upstream is called now, and whether its broker has users of the other provider.
        let name = |tenant: &str, upstream: &'static str| match (tenant, upstream) {
            ("alpha", "github") if renamed => "hub",
            _ => upstream,
        };
        let moved =
            |tenant: &str, upstream: &str| provider && tenant == "alpha" && upstream != "crm";
        let of_other_idp = bed.run_from(OTHER_IDP, "alpha", "alice").await;
        for (t, (tenant, run)) in TENANTS.iter().zip(&runs).enumerate() {
            let asked = bed.world.asked().len();
            let mut gone = 0;
            for (u, upstream) in UPSTREAMS.iter().enumerate() {
                let token = &before[t * 3 + u];
                let kept = *tenant != "alpha" || expected[u] == Kept;
                let run = match moved(tenant, upstream) {
                    true => &of_other_idp,
                    false => run,
                };
                let upstream = name(tenant, upstream);
                let sent = bed.sends(tenant, upstream, run).await;
                assert_eq!(sent == *token, kept, "{what}: {tenant} {upstream}");
                assert_eq!(
                    bed.finds(tenant, upstream, run, token).await,
                    *tenant != "alpha" || expected[u] != Forgotten,
                    "{what}: {upstream}"
                );
                assert!(
                    bed.finds(tenant, upstream, run, &sent).await,
                    "{what}: {upstream}"
                );
                if shared && !kept {
                    assert_eq!(sent, broker_secret("shared", "github"));
                } else {
                    gone += usize::from(!kept);
                }
            }
            assert_eq!(bed.world.asked().len(), asked + gone, "{what}");
        }
        // What is asked for now is what the file says now.
        for upstream in UPSTREAMS {
            let idp = [IDP, OTHER_IDP][usize::from(moved("alpha", upstream))];
            let bob = bed.run_from(idp, "alpha", "bob").await;
            bed.sends("alpha", name("alpha", upstream), &bob).await;
        }
        let asked = bed.world.asked_by("alpha");
        let last = |upstream: &str| asked.iter().rfind(|a| a.scope.starts_with(upstream));
        let (github, crm) = (last("github").unwrap(), last("crm").unwrap());
        let by_oid = what == "the claim that names the user";
        let bob = ["bob", "oid-of-bob"][usize::from(by_oid)];
        assert_eq!(crm.claims["sub"], bob, "{what}");
        let secret = ["alpha", "rotated"][usize::from(what == "the secret of corp")];
        assert_eq!(github.secret, broker_secret(secret, "corp"), "{what}");
        assert_eq!(crm.secret, broker_secret("alpha", "second"), "{what}");
        let path = ["/token/corp", "/token/moved"][usize::from(what.contains("token_url"))];
        assert_eq!(github.path, path, "{what}");
        let scope = ["github.read", "github.write"][usize::from(what.contains("scope"))];
        assert_eq!(github.scope, scope, "{what}");
        let now = part(&github.statement, 0)["kid"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(now != kid, what == "the tenant's keys", "{what}");
        // The counts go on: three users' tokens and one more for each that is gone.
        for (u, upstream) in UPSTREAMS.iter().enumerate() {
            let n = bed.counts("alpha").remove(&format!("{upstream} fetched"));
            let has_series = !((shared || renamed) && *upstream == "github");
            let expected = has_series.then_some(2 + u64::from(expected[u] != Kept));
            assert_eq!(n, expected, "{what}: {upstream}");
        }
        if expected.contains(&Forgotten) {
            // With the file from before the search goes on where it was.
            std::fs::write(&file, text).unwrap();
            bed.reload().await;
            for (u, upstream) in UPSTREAMS.iter().enumerate() {
                let (token, run) = (&before[3 + u], &runs[1]);
                let sent = bed.sends("alpha", upstream, run).await;
                assert_eq!(sent == *token, expected[u] == Kept, "{what}: {upstream}");
                let found = bed.finds("alpha", upstream, run, token).await;
                assert!(found, "{what}: {upstream}");
            }
        }
    }
}

/// A new private key, as PEM.
fn new_key() -> String {
    rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)
        .unwrap()
        .serialize_pem()
}

/// A fetch that began before a reload and ends after it: its token is never sent and an answer
/// is searched for it. A request with the new settings does not wait for it.
#[tokio::test]
async fn a_token_that_arrives_after_a_reload_is_only_searched_for() {
    let bed = Bed::new().await;
    let run = bed.run("alpha").await;
    let gate = bed.world.hold("alpha");
    let before = in_a_task(&bed, "alpha", "github", &run);
    until("the first request", || bed.world.asked().len() == 1).await;
    let path = bed.f.tenant_dir("alpha").join("corp.secret");
    write_secret(&path, &broker_secret("rotated", "corp"));
    bed.reload().await;
    let after = in_a_task(&bed, "alpha", "github", &run);
    until("a request of its own", || bed.world.asked().len() == 2).await;
    gate.add_permits(1);
    let r = before.await.unwrap();
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{:?}", r.body);
    assert!(bed.world.sent.lock().unwrap().is_empty());
    gate.add_permits(1);
    assert_eq!(after.await.unwrap().status, StatusCode::OK);
    let [old, new] = <[Asked; 2]>::try_from(bed.world.asked()).unwrap();
    assert_eq!(bed.world.last_sent(), new.token);
    assert_eq!(new.secret, broker_secret("rotated", "corp"));
    assert!(bed.finds("alpha", "github", &run, &old.token).await);
    assert_eq!(bed.sends("alpha", "github", &run).await, new.token);
}

/// Other bytes in the CA file, under the same name, are another setting of the broker.
#[tokio::test]
async fn other_bytes_in_a_ca_file_end_the_tokens() {
    let ca = |f: &Fixture| {
        let ca = rcgen::generate_simple_self_signed(["ca.test".to_owned()]).unwrap();
        std::fs::write(f.tenant_dir("alpha").join("ca.pem"), ca.cert.pem()).unwrap();
    };
    let bed = Bed::with(|f, _| {
        ca(f);
        f.edit_tenant("alpha", |t| {
            let at = "client_secret_path = \"corp.secret\"\n";
            t.replacen(at, &format!("{at}ca_pem_path = \"ca.pem\"\n"), 1)
        });
    })
    .await;
    let run = bed.run("alpha").await;
    let mut before = Vec::new();
    for upstream in UPSTREAMS {
        before.push(bed.sends("alpha", upstream, &run).await);
    }
    bed.reload().await;
    assert_eq!(bed.sends("alpha", "github", &run).await, before[0]);
    ca(&bed.f);
    bed.reload().await;
    for (upstream, token) in UPSTREAMS.iter().zip(&before) {
        let same = bed.sends("alpha", upstream, &run).await == *token;
        assert_eq!(same, *upstream == "crm", "{upstream}");
    }
}

/// Two brokers whose secrets are files of one name in two directories have secrets of their own: a
/// new one of the second ends the tokens of the second.
#[tokio::test]
async fn files_of_one_name_in_two_directories_are_told_apart() {
    let write = |f: &Fixture, broker: &str, of: &str| {
        let dir = f.tenant_dir("alpha").join(broker);
        std::fs::create_dir_all(&dir).unwrap();
        write_secret(&dir.join("secret"), &broker_secret(of, broker));
    };
    let bed = Bed::with(|f, _| {
        for broker in ["corp", "second"] {
            write(f, broker, "alpha");
            let from = format!("\"{broker}.secret\"");
            f.edit_tenant("alpha", |t| {
                assert!(t.contains(&from));
                t.replace(&from, &format!("\"{broker}/secret\""))
            });
        }
    })
    .await;
    let run = bed.run("alpha").await;
    let mut before = Vec::new();
    for upstream in UPSTREAMS {
        before.push(bed.sends("alpha", upstream, &run).await);
    }
    write(&bed.f, "second", "rotated");
    bed.reload().await;
    for (upstream, token) in UPSTREAMS.iter().zip(&before) {
        let same = bed.sends("alpha", upstream, &run).await == *token;
        assert_eq!(same, *upstream != "crm", "{upstream}");
    }
    let asked = bed.world.asked().pop().unwrap();
    assert_eq!(asked.secret, broker_secret("rotated", "second"));
}

/// The places to sign in are the tenant's and not those of one build of its state, so a reload
/// gives no more of them. A call that waits for one when its settings change, or when its tenant
/// is disabled, sends the broker nothing.
#[tokio::test]
async fn a_call_that_waits_for_a_place_to_sign_through_a_reload_is_not_made() {
    for disabled in [false, true] {
        let bed = Bed::new().await;
        let run = bed.run("alpha").await;
        let tokens = bed.state.tenants().user_tokens_of("alpha").unwrap().tokens;
        let mut places = Vec::new();
        for _ in 0..16 {
            places.push(tokens.place_to_sign().await.unwrap());
        }
        bed.change("alpha", "github.read", "github.other").await;
        let waiting = in_a_task(&bed, "alpha", "github", &run);
        let started = || tokens.calls_running_for_tests() == 1;
        until("the call", started).await;
        // With places of its own it would ask the broker at once.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(bed.world.asked().is_empty() && !waiting.is_finished());
        if disabled {
            bed.disable("alpha").await;
        } else {
            let path = bed.f.tenant_dir("alpha").join("corp.secret");
            write_secret(&path, &broker_secret("rotated", "corp"));
            bed.reload().await;
        }
        drop(places);
        let r = waiting.await.unwrap();
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{:?}", r.body);
        assert!(bed.world.asked().is_empty());
        if disabled {
            bed.enable("alpha").await;
        } else {
            assert_eq!(bed.counts("alpha")["github settings_changed"], 1);
        }
        bed.sends("alpha", "github", &run).await;
        assert_eq!(bed.world.asked().len(), 1);
    }
}

/// What a session that is open at the reload still sends: attenuo's own answer to a request of
/// the upstream has the token that the session was opened with, and goes where that went. A call
/// that comes after the reload gets a token of its own.
#[tokio::test]
async fn an_answer_in_an_open_session_has_the_token_of_the_session() {
    for disabled in [false, true] {
        // The stream is not looked at again while the test runs.
        let bed = Bed::with(|f, _| f.config.proxy.stream_recheck_seconds = 600).await;
        let run = bed.run("alpha").await;
        let (events, stream) = tokio::sync::mpsc::unbounded_channel();
        *bed.world.stream.lock().unwrap() = Some(stream);
        let open = in_a_task(&bed, "alpha", "github", &run);
        let sent = || bed.world.sent.lock().unwrap().clone();
        until("the call", || sent().len() == 1).await;
        // A first event, so that the answer has begun.
        let note = json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {}});
        events.send(note).unwrap();
        if disabled {
            bed.disable("alpha").await;
        } else {
            bed.change("alpha", "github.read", "github.other").await;
        }
        let request = json!({"jsonrpc": "2.0", "id": "s1", "method": "sampling/createMessage",
            "params": {"messages": [], "maxTokens": 1}});
        events.send(request).unwrap();
        until("the answer to the upstream", || sent().len() == 2).await;
        let [call, own] = <[_; 2]>::try_from(sent()).unwrap();
        assert_eq!(own, call);
        assert_eq!(call.0, "/github");
        drop(events);
        open.await.unwrap();
        if disabled {
            bed.enable("alpha").await;
        }
        assert_ne!(bed.sends("alpha", "github", &run).await, call.1);
    }
}

/// The start says for which tenant a call with the user's own token is experimental, and which
/// tenant has a broker that no upstream uses.
#[tokio::test]
async fn the_log_of_a_start_names_the_tenant() {
    let log = Logged::default();
    let _guard = tracing::subscriber::set_default(log.subscriber());
    let _bed = Bed::with(|f, _| {
        f.edit_tenant("alpha", |t| {
            let crm = "[[upstreams]]\nname = \"crm\"";
            t.split_once(crm).unwrap().0.to_owned()
        });
    })
    .await;
    let unused = log.lines("no upstream uses this entry");
    assert!(!unused.is_empty());
    for line in unused {
        assert!(line.contains("tenant=\"alpha\" broker=second"), "{line}");
    }
    let experimental = log.lines("the user's own token is experimental");
    for tenant in ["alpha", "beta"] {
        let named = format!("tenant={tenant}");
        let of_tenant = experimental.iter().filter(|l| l.contains(&named));
        assert_eq!(of_tenant.count(), 1, "{tenant}: {experimental:?}");
    }
}

/// A reload that refuses a tenant's files changes nothing about its tokens.
#[tokio::test]
async fn a_refused_reload_keeps_the_tokens() {
    let bed = Bed::new().await;
    let run = bed.run("alpha").await;
    let token = bed.sends("alpha", "github", &run).await;
    let path = bed.f.tenant_dir("alpha").join("corp.secret");
    write_secret(&path, &broker_secret("rotated", "corp"));
    bed.f.edit_tenant("alpha", |t| {
        t.replace("https://sso.example/corp", &issuer("alpha"))
    });
    reload(&bed.state).await;
    let entry = &bed.state.tenants().others().entries["alpha"];
    let why = entry.last_error.clone().unwrap();
    assert!(
        why.contains("assertion_audience is [issuer] issuer"),
        "{why}"
    );
    assert_eq!(bed.sends("alpha", "github", &run).await, token);
    // And a user who comes now is served with the settings from before.
    let bob = bed.run_of("alpha", "bob").await;
    bed.sends("alpha", "github", &bob).await;
    let asked = bed.world.asked().pop().unwrap();
    assert_eq!(asked.secret, broker_secret("alpha", "corp"));
}

/// An upstream or a tenant that has none of this kind any more keeps its list to search for, and
/// its series go.
#[tokio::test]
async fn an_upstream_that_is_gone_has_no_series() {
    let bed = Bed::new().await;
    let run = bed.run("alpha").await;
    let token = bed.sends("alpha", "crm", &run).await;
    bed.sends("alpha", "github", &run).await;
    let crm = "[[upstreams]]\nname = \"crm\"";
    bed.f
        .edit_tenant("alpha", |t| t.split_once(crm).unwrap().0.to_owned());
    bed.reload().await;
    assert_eq!(bed.series("alpha"), 24);
    let left = BTreeMap::from([("github fetched".to_owned(), 1)]);
    assert_eq!(bed.counts("alpha"), left);
    let at = bed._spawned.url("");
    let back = exchange_sections(at.trim_end_matches('/'), "");
    let back = &back[back.find(crm).unwrap()..];
    bed.f.edit_tenant("alpha", |t| format!("{t}{back}"));
    bed.reload().await;
    assert_ne!(bed.sends("alpha", "crm", &run).await, token);
    assert!(bed.finds("alpha", "crm", &run, &token).await);
    assert_eq!(bed.counts("alpha")["crm fetched"], 1);

    // All of them, and the brokers.
    let old = super::super::tenant(&bed.state, "alpha").await;
    let token = bed.sends("alpha", "crm", &run).await;
    let mut sections = String::new();
    bed.f.edit_tenant("alpha", |t| {
        let (rest, of_this_kind) = t.split_at(t.find("[[token_brokers]]").unwrap());
        sections = of_this_kind.to_owned();
        rest.to_owned()
    });
    bed.reload().await;
    assert!(!would_send(&bed, &old, "crm", &run));
    assert_eq!(bed.series("alpha"), 0);
    bed.f.edit_tenant("alpha", |t| format!("{t}{sections}"));
    bed.reload().await;
    assert_ne!(bed.sends("alpha", "crm", &run).await, token);
    assert!(bed.finds("alpha", "crm", &run, &token).await);
}

// --- a tenant that is not served ------------------------------------------------------------------

/// A tenant that was disabled starts with nothing when it is served again: no token to send,
/// none to search for, no count. A fetch from before brings nothing back.
#[tokio::test]
async fn a_disabled_tenant_leaves_nothing_behind() {
    let bed = Bed::new().await;
    let (alpha, beta) = (bed.run("alpha").await, bed.run("beta").await);
    let token = bed.sends("alpha", "github", &alpha).await;
    let of_beta = bed.sends("beta", "github", &beta).await;
    let old = super::super::tenant(&bed.state, "alpha").await;
    bed.world.hold("alpha");
    let running = in_a_task(&bed, "alpha", "wiki", &alpha);
    until("the request", || bed.world.asked().len() == 3).await;

    let of_alpha = bed.state.tenants().user_tokens_of("alpha").unwrap().tokens;
    assert_eq!(of_alpha.kept_for_tests(), 2);
    bed.disable("alpha").await;
    assert!(bed.state.tenants().user_tokens_of("alpha").is_none());
    // The state from before still has them, and nothing is in them.
    assert_eq!(of_alpha.kept_for_tests(), 0);
    assert_eq!((bed.series("alpha"), bed.series("beta")), (0, 36));
    let searched = |t: &TenantState, upstream| {
        use attenuo_proxy::UserCredentialSource as _;
        let key = key_of(&bed, t, upstream, &alpha);
        t.user_exchange
            .as_deref()
            .unwrap()
            .to_search_for(key.user())
            .len()
    };
    assert!(!would_send(&bed, &old, "github", &alpha));
    assert_eq!(searched(&old, "github"), 0);

    bed.enable("alpha").await;
    bed.world.let_go("alpha");
    let r = running.await.unwrap();
    assert_ne!(r.status, StatusCode::OK, "{:?}", r.body);
    let late = bed.world.asked()[2].token.clone();
    for (upstream, token) in [("github", &token), ("wiki", &late)] {
        assert_ne!(bed.sends("alpha", upstream, &alpha).await, *token);
        assert!(
            !bed.finds("alpha", upstream, &alpha, token).await,
            "{upstream}"
        );
    }
    assert_eq!(searched(&old, "wiki"), 0);
    let counts = BTreeMap::from(["github", "wiki"].map(|u| (format!("{u} fetched"), 1)));
    assert_eq!(bed.counts("alpha"), counts);
    // The same tenant next door went on.
    assert_eq!(bed.sends("beta", "github", &beta).await, of_beta);
}

/// Take the keys of `tenant` away, as every path that holds a tenant does.
pub(super) async fn hold(state: &Arc<AppState>, tenant: &'static str) {
    state
        .blocking(move |s| {
            {
                let _keyring = s.tenants().lock_keyring();
                let why = crate::tenancy::keys::KeyLoadError::Shared("for this test".into());
                crate::tenancy::hold_one(s, tenant, why);
            }
            crate::tenancy::forget_unserved(s);
        })
        .await;
}

/// A tenant that is held with no keys has no routes, and so no tokens of its users in memory. Once
/// it has keys again it starts with none.
#[tokio::test]
async fn a_held_tenant_leaves_no_tokens_behind() {
    let bed = Bed::new().await;
    let (alpha, beta) = (bed.run("alpha").await, bed.run("beta").await);
    let token = bed.sends("alpha", "github", &alpha).await;
    let of_beta = bed.sends("beta", "github", &beta).await;
    let old = super::super::tenant(&bed.state, "alpha").await;
    let of_alpha = bed.state.tenants().user_tokens_of("alpha").unwrap().tokens;
    assert_eq!(of_alpha.kept_for_tests(), 2);

    hold(&bed.state, "alpha").await;
    assert!(bed.state.tenants().user_tokens_of("alpha").is_none());
    assert!(of_alpha.is_closed());
    assert_eq!(of_alpha.kept_for_tests(), 0);
    assert_eq!((bed.series("alpha"), bed.series("beta")), (0, 36));
    assert!(!would_send(&bed, &old, "github", &alpha));

    bed.reload().await;
    assert_ne!(bed.sends("alpha", "github", &alpha).await, token);
    assert!(!bed.finds("alpha", "github", &alpha, &token).await);
    // The tenant next door was served all the time.
    assert_eq!(bed.sends("beta", "github", &beta).await, of_beta);
    assert!(bed.finds("beta", "github", &beta, &of_beta).await);
}

/// At a start a tenant whose key cannot be read has no place for tokens, and gets one with its
/// keys. One that is served from the start has it at once.
#[tokio::test]
async fn a_tenant_whose_keys_come_after_the_start_has_its_tokens_then() {
    let mut signing = None;
    let bed = Bed::with(|f, _| {
        let keys = f.config.tenancy.as_ref().unwrap().keys_directory.clone();
        let dir = keys.unwrap().join("alpha");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(crate::tenancy::keys::SIGNING_FILE);
        write_secret(&file, "no key");
        signing = Some(file);
    })
    .await;
    let place = |tenant: &str| bed.state.tenants().user_tokens_of(tenant).map(|p| p.tokens);
    let of_beta = place("beta").expect("beta is served");
    assert!(place("alpha").is_none());
    let beta = bed.run("beta").await;
    let token = bed.sends("beta", "github", &beta).await;

    let key = attenuo_token::Issuer::generate(crate::state::issuer_config(&bed.f.config).unwrap());
    write_secret(&signing.unwrap(), &key.private_key_pem());
    bed.reload().await;
    assert!(place("alpha").is_some());
    let alpha = bed.run("alpha").await;
    let of_alpha = bed.sends("alpha", "github", &alpha).await;
    assert_eq!(bed.sends("alpha", "github", &alpha).await, of_alpha);
    assert!(Arc::ptr_eq(&of_beta, &place("beta").unwrap()));
    assert_eq!(bed.sends("beta", "github", &beta).await, token);
}

/// The keys of every tenant read again and put in force, each in an entry made anew, as at a
/// takeover. `between` runs when no tenant has keys, before the last step.
pub(super) fn give_new_entries(
    s: &AppState,
    between: impl FnOnce(&AppState) + 'static,
) -> Result<(), crate::error::ApiError> {
    use crate::tenancy::keys;
    let tenancy = s.tenancy().unwrap();
    let _keyring = s.tenants().lock_keyring();
    let before = s.tenants().keyring();
    let others = s.tenants().others();
    let mut next = keys::Keyring::new();
    for (name, entry) in before.iter() {
        let spec = others.entries[name].spec.as_ref().unwrap();
        let missing = keys::Missing::Make;
        let read = keys::read_key(&tenancy.keys, &tenancy.platform, spec, &s.metrics, missing);
        next.insert(name.clone(), Arc::new(entry.replaced(read.0, read.1)));
    }
    crate::tenancy::before_keys_in_force(Box::new(move |s| {
        for tenant in ["alpha", "beta"] {
            let tenant = attenuo_core::TenantId::parse(tenant).unwrap();
            assert!(s.tenants().routable(&tenant).is_none());
        }
        between(s);
    }));
    crate::tenancy::put_keyring_in_force(s, &before, next, |_| {}, || {})
}

/// A takeover makes the keys entry of every tenant anew, and for a moment none has keys. The
/// tokens stay, also when the look of another change falls in that moment.
#[tokio::test]
async fn the_tokens_outlive_the_new_keys_of_a_takeover() {
    let bed = Bed::new().await;
    let run = bed.run("alpha").await;
    let token = bed.sends("alpha", "github", &run).await;
    let place = || bed.state.tenants().user_tokens_of("alpha").unwrap().tokens;
    let before = place();
    for real in [false, true] {
        if real {
            crate::tenancy::key_reload::reread_for_takeover(&bed.state)
                .await
                .unwrap();
        } else {
            let give = |s: &AppState| {
                give_new_entries(s, crate::tenancy::forget_unserved).unwrap();
                crate::tenancy::forget_unserved(s);
            };
            bed.state.blocking(give).await;
        }
        assert!(Arc::ptr_eq(&before, &place()), "real: {real}");
        assert_eq!(bed.sends("alpha", "github", &run).await, token);
        assert!(bed.finds("alpha", "github", &run, &token).await);
    }
    // And a hold that comes after it is seen.
    hold(&bed.state, "alpha").await;
    assert!(before.is_closed());
}

/// A look reads the keyring while no tenant has keys, and the rest once the tenants have them again:
/// it takes no part of the one for the other, and the tokens stay.
#[tokio::test]
async fn a_look_that_new_keys_overtake_closes_nothing() {
    use std::sync::mpsc;
    let bed = Bed::new().await;
    let place = bed.state.tenants().user_tokens_of("alpha").unwrap().tokens;
    let state = bed.state.clone();
    let give = move |s: &AppState| {
        let (read, is_read) = mpsc::channel();
        let (given, are_given) = mpsc::channel::<()>();
        let soon = Duration::from_secs(20);
        let look = std::thread::spawn(move || {
            crate::tenancy::user_tokens::after_reading_the_keyring(Box::new(move || {
                read.send(()).unwrap();
                are_given.recv_timeout(soon).unwrap();
            }));
            drop(state.tenants().follow_user_tokens(&state.metrics));
        });
        give_new_entries(s, move |_| is_read.recv_timeout(soon).unwrap()).unwrap();
        given.send(()).unwrap();
        look.join().unwrap();
    };
    bed.state.blocking(give).await;
    assert!(!place.is_closed());
    assert!(bed.state.tenants().user_tokens_of("alpha").is_some());
}

/// A look begins before keys are given, and reads the keyring once no tenant has keys: it closes
/// nothing, since it reads after the keyring whether keys are being given.
#[tokio::test]
async fn a_look_that_began_before_new_keys_closes_nothing() {
    use std::sync::mpsc;
    let bed = Bed::new().await;
    let place = bed.state.tenants().user_tokens_of("alpha").unwrap().tokens;
    let state = bed.state.clone();
    let give = move |s: &AppState| {
        let (begun, has_begun) = mpsc::channel();
        let (taken, are_taken) = mpsc::channel::<()>();
        let soon = Duration::from_secs(20);
        let look = std::thread::spawn(move || {
            crate::tenancy::user_tokens::before_reading_the_keyring(Box::new(move || {
                begun.send(()).unwrap();
                are_taken.recv_timeout(soon).unwrap();
            }));
            drop(state.tenants().follow_user_tokens(&state.metrics));
        });
        has_begun.recv_timeout(soon).unwrap();
        // The whole look but its beginning falls between the two steps.
        give_new_entries(s, move |_| {
            taken.send(()).unwrap();
            look.join().unwrap();
        })
        .unwrap();
    };
    bed.state.blocking(give).await;
    assert!(!place.is_closed());
    assert!(bed.state.tenants().user_tokens_of("alpha").is_some());
}

/// The term ends before the last step: the tenants stay held, and the look that follows leaves no
/// tokens of them.
#[tokio::test]
async fn new_keys_that_do_not_come_in_force_leave_no_tokens() {
    let f = fixture("http://127.0.0.1:1");
    let (_app, state) = led_server(&f);
    state.leadership.ensure_ready().await;
    let (term, epoch) = state.leadership.serving().expect("it leads");
    let place = state.tenants().user_tokens_of("alpha").unwrap().tokens;
    let scope = crate::cluster::Scope::Term { term, epoch };
    let gives = state.blocking(|s| {
        let refused = give_new_entries(s, |s| {
            crate::tenancy::forget_unserved(s);
            s.leadership.set_serving(None);
        });
        assert_eq!(refused.unwrap_err().stable_code(), "not_leader");
        crate::tenancy::forget_unserved(s);
    });
    crate::cluster::scoped(Some(scope), gives).await;
    assert!(place.is_closed());
    assert!(state.tenants().user_tokens_of("alpha").is_none());
}

/// Stops the build of alpha's state at `at`: one receiver hears when it is there, and it goes on
/// when the sender is dropped.
fn stop_build_at(
    bed: &Bed,
    at: &'static str,
) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (here, is_here) = std::sync::mpsc::channel();
    let (go, may_go) = std::sync::mpsc::channel::<()>();
    let once = Mutex::new(Some((here, may_go)));
    set_hook(&bed.state, move |now| {
        if now == at {
            if let Some((here, may_go)) = once.lock().unwrap().take() {
                let _ = here.send(());
                let _ = may_go.recv();
            }
        }
    });
    (is_here, go)
}

/// A build that runs when its tenant is disabled brings nothing back, wherever it is, also when
/// the tenant is served again before the build ends.
#[tokio::test]
async fn a_build_that_a_reload_overtook_keeps_no_tokens() {
    for at in ["engine:alpha", "user_exchange:alpha"] {
        for again in [false, true] {
            let bed = Bed::new().await;
            // A run of alpha, made before it has a state.
            let run = bed.run("alpha").await;
            let token = bed.sends("alpha", "github", &run).await;
            bed.change("alpha", "github.read", "github.other").await;
            let (is_here, go) = stop_build_at(&bed, at);
            let first = in_a_task(&bed, "alpha", "github", &run);
            tokio::task::spawn_blocking(move || is_here.recv().unwrap())
                .await
                .unwrap();
            bed.disable("alpha").await;
            if again {
                bed.enable("alpha").await;
            }
            drop(go);
            let r = first.await.unwrap();
            if !again {
                assert_eq!(r.status, StatusCode::NOT_FOUND, "{at}: {:?}", r.body);
                assert!(
                    bed.state.tenants().user_tokens_of("alpha").is_none(),
                    "{at}"
                );
                assert_eq!(bed.series("alpha"), 0, "{at}");
                bed.enable("alpha").await;
            }
            assert_ne!(bed.sends("alpha", "github", &run).await, token, "{at}");
            assert!(!bed.finds("alpha", "github", &run, &token).await, "{at}");
        }
    }
}

/// The first state of a tenant can be built between the moment the tenants in force change and
/// the moment their tokens follow. It gets its tokens' place then, and keeps it.
#[tokio::test]
async fn a_build_right_after_the_tenants_changed_has_a_place_for_its_tokens() {
    let bed = Bed::new().await;
    let run = bed.run("alpha").await;
    let before = bed.state.tenants().others();
    let mut without = (*before).clone();
    without.entries.remove("alpha");
    bed.state
        .leadership
        .change_memory(|c| drop(bed.state.tenants().replace_others(c, without)))
        .unwrap();
    crate::tenancy::forget_unserved(&bed.state);
    assert!(bed.state.tenants().user_tokens_of("alpha").is_none());
    bed.state
        .leadership
        .change_memory(|c| bed.state.tenants().put_back_others(c, before.clone()))
        .unwrap();
    // Nothing followed yet.
    let token = bed.sends("alpha", "github", &run).await;
    crate::tenancy::forget_unserved(&bed.state);
    assert_eq!(bed.sends("alpha", "github", &run).await, token);
}

/// The build of a tenant that was disabled meanwhile ends before it has a source of tokens.
#[tokio::test]
async fn a_build_of_a_tenant_not_served_any_more_makes_no_source() {
    let bed = Bed::new().await;
    let run = bed.run("alpha").await;
    let _ = bed.sends("alpha", "github", &run).await;
    for disabled in [false, true] {
        bed.change("alpha", "github.read", "github.other").await;
        let (is_here, go) = stop_build_at(&bed, "engine:alpha");
        let first = in_a_task(&bed, "alpha", "github", &run);
        tokio::task::spawn_blocking(move || is_here.recv().unwrap())
            .await
            .unwrap();
        if disabled {
            bed.disable("alpha").await;
        }
        let made = Arc::new(Mutex::new(false));
        set_hook(&bed.state, {
            let made = made.clone();
            move |at| *made.lock().unwrap() |= at == "user_exchange:alpha"
        });
        drop(go);
        let r = first.await.unwrap();
        assert_eq!(r.status == StatusCode::OK, !disabled, "{:?}", r.body);
        assert_eq!(*made.lock().unwrap(), !disabled);
        bed.change("alpha", "github.other", "github.read").await;
    }
}

/// A build can be the first to look at the tenants after one went. Then it drops the tokens of
/// that one: the look of the reload that comes next has nothing left to do.
#[tokio::test]
async fn a_build_that_sees_another_tenant_go_drops_its_tokens() {
    let bed = Bed::new().await;
    let run = bed.run("alpha").await;
    bed.sends("alpha", "github", &run).await;
    let of_alpha = bed.state.tenants().user_tokens_of("alpha").unwrap().tokens;
    let mut without = (*bed.state.tenants().others()).clone();
    without.entries.remove("alpha");
    bed.state
        .leadership
        .change_memory(|c| drop(bed.state.tenants().replace_others(c, without)))
        .unwrap();
    assert!(of_alpha.kept_for_tests() > 0);
    // The first state of beta.
    let beta = bed.run("beta").await;
    bed.sends("beta", "github", &beta).await;
    assert!(of_alpha.is_closed());
    assert_eq!(of_alpha.kept_for_tests(), 0);
}

/// The tenants from before are put back, as when a takeover fails: the settings from before are
/// in force again, for a state that is built anew, and what the tenant knew of its tokens stays
/// unless it was disabled between.
#[tokio::test]
async fn the_tenants_from_before_can_be_put_back() {
    for disabled_between in [false, true] {
        let bed = Bed::new().await;
        let run = bed.run("alpha").await;
        let token = bed.sends("alpha", "github", &run).await;
        let before = bed.state.tenants().others();
        let old = super::super::tenant(&bed.state, "alpha").await;
        if disabled_between {
            let mut without = (*before).clone();
            without.entries.remove("alpha");
            bed.state
                .leadership
                .change_memory(|c| drop(bed.state.tenants().replace_others(c, without)))
                .unwrap();
            crate::tenancy::forget_unserved(&bed.state);
        } else {
            bed.change("alpha", "github.read", "github.other").await;
            bed.f
                .edit_tenant("alpha", |t| t.replace("github.other", "github.read"));
        }
        assert!(!would_send(&bed, &old, "github", &run));
        bed.state
            .leadership
            .change_memory(|c| bed.state.tenants().put_back_others(c, before.clone()))
            .unwrap();
        crate::tenancy::forget_unserved(&bed.state);
        let sent = bed.sends("alpha", "github", &run).await;
        assert_ne!(sent, token);
        assert_eq!(bed.world.asked().pop().unwrap().scope, "github.read");
        // What was dropped with the tenant is gone, and otherwise the list stays.
        let found = bed.finds("alpha", "github", &run, &token).await;
        assert_eq!(found, !disabled_between);
        // A state that was taken out of force does not come back.
        let new = super::super::tenant(&bed.state, "alpha").await;
        assert!(!Arc::ptr_eq(&old, &new));
        let again = super::super::tenant(&bed.state, "alpha").await;
        assert!(Arc::ptr_eq(&new, &again));
    }
}

/// The same while a build of the tenant from before runs. Its state has no place for tokens any
/// more, so it is not kept, and the request that waits for it gets one that has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_build_that_began_before_a_put_back_is_made_again() {
    let bed = Bed::new().await;
    let run = bed.run("alpha").await;
    bed.sends("alpha", "github", &run).await;
    bed.change("alpha", "github.read", "github.other").await;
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
    let asks = in_a_task(&bed, "alpha", "github", &run);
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
    let builds = super::super::builds(&bed.state);
    drop(go);
    let r = asks.await.unwrap();
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(super::super::builds(&bed.state), builds + 1);
}

// --- the locks that all tenants share ---------------------------------------------------------------

/// Holds the lock of the tokens of `tenant`, as a long change of them does, until what it gives
/// back is dropped.
fn busy(bed: &Bed, tenant: &str) -> std::sync::mpsc::Sender<()> {
    let tokens = bed.state.tenants().user_tokens_of(tenant).unwrap().tokens;
    let (let_go, wait) = std::sync::mpsc::channel::<()>();
    let (held, is_held) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokens.while_locked_for_tests(|| {
            held.send(()).unwrap();
            let _ = wait.recv();
        });
    });
    is_held.recv().unwrap();
    let_go
}

/// `what` ends though the tokens of another tenant are busy. The limit is only there so that a
/// test that would wait for ever fails.
async fn not_held<T>(what: impl std::future::Future<Output = T>) -> T {
    let limit = Duration::from_secs(30);
    let ended = tokio::time::timeout(limit, what).await;
    ended.expect("it waits for the tokens of another tenant")
}

/// While the tokens of a tenant with many of them are changed or dropped, the requests of the
/// others go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tenant_whose_tokens_are_changed_or_dropped_holds_up_no_other() {
    for disabled in [false, true] {
        let bed = Bed::new().await;
        let (alpha, beta) = (bed.run("alpha").await, bed.run("beta").await);
        bed.sends("alpha", "github", &alpha).await;
        let token = bed.sends("beta", "github", &beta).await;
        let of_alpha = bed.state.tenants().user_tokens_of("alpha").unwrap().tokens;

        let let_go = busy(&bed, "alpha");
        bed.f.edit_tenant("alpha", |t| match disabled {
            true => format!("enabled = false\n{t}"),
            false => t.replacen("github.read", "github.other", 1),
        });
        let state = bed.state.clone();
        let reload = tokio::spawn(async move { reload(&state).await });
        // The reload is where it needs the tokens of alpha.
        let there = || match disabled {
            true => of_alpha.is_closed(),
            false => bed.state.tenants().user_tokens_locked(),
        };
        until("the reload", there).await;
        assert_eq!(
            not_held(bed.sends("beta", "github", &beta)).await,
            token,
            "disabled: {disabled}"
        );
        if disabled {
            // The lock of all tenants is free too, so another tenant can be built, and another
            // change of the tenants can be followed.
            let state = bed.state.clone();
            not_held(state.blocking(|s| {
                assert!(s.tenants().user_tokens_of("alpha").is_none());
                crate::tenancy::forget_unserved(s);
            }))
            .await;
        }
        assert!(!reload.is_finished());
        drop(let_go);
        reload.await.unwrap();
        assert_eq!(bed.sends("beta", "github", &beta).await, token);
    }
}

/// The tokens of a tenant that goes end with the look at the tenants, and not only when they are
/// dropped, which is after the locks were let go.
#[tokio::test]
async fn the_tokens_of_a_tenant_end_before_they_are_dropped() {
    let bed = Bed::new().await;
    let run = bed.run("alpha").await;
    bed.sends("alpha", "github", &run).await;
    let old = super::super::tenant(&bed.state, "alpha").await;
    let tokens = bed.state.tenants().user_tokens_of("alpha").unwrap().tokens;
    let mut without = (*bed.state.tenants().others()).clone();
    without.entries.remove("alpha");
    bed.state
        .leadership
        .change_memory(|c| drop(bed.state.tenants().replace_others(c, without)))
        .unwrap();
    let closed = bed.state.tenants().follow_user_tokens(&bed.state.metrics);
    assert!(tokens.is_closed() && tokens.kept_for_tests() > 0);
    assert!(!would_send(&bed, &old, "github", &run));
    drop(closed);
    assert_eq!(tokens.kept_for_tests(), 0);
}

/// The tenants that were followed last are not followed again: a build of each of a thousand
/// tenants would go over all of them.
#[tokio::test]
async fn the_same_tenants_are_followed_once() {
    let bed = Bed::new().await;
    let let_go = busy(&bed, "alpha");
    let follow = |s: &AppState| drop(s.tenants().follow_user_tokens(&s.metrics));
    not_held(bed.state.clone().blocking(follow)).await;
    // Another set of the same tenants is looked at.
    let others = (*bed.state.tenants().others()).clone();
    bed.state
        .leadership
        .change_memory(|c| drop(bed.state.tenants().replace_others(c, others)))
        .unwrap();
    let state = bed.state.clone();
    let looks = tokio::spawn(async move { state.blocking(follow).await });
    until("the look", || bed.state.tenants().user_tokens_locked()).await;
    assert!(!looks.is_finished());
    drop(let_go);
    looks.await.unwrap();
}

/// The tenants in force are read under the lock, so a call that was overtaken does not apply the
/// set from before.
#[tokio::test]
async fn a_look_that_was_overtaken_applies_no_older_tenants() {
    let bed = Bed::new().await;
    let run = bed.run("alpha").await;
    bed.sends("alpha", "github", &run).await;
    let old = super::super::tenant(&bed.state, "alpha").await;
    let with = bed.state.tenants().others();
    let put = |state: &AppState, others: crate::tenancy::Tenants| {
        state
            .leadership
            .change_memory(|c| drop(state.tenants().replace_others(c, others)))
            .unwrap();
    };
    // Another allocation of the same tenants, which is looked at.
    put(&bed.state, (*with).clone());
    let overtakes = Arc::new(Mutex::new(None));
    crate::tenancy::user_tokens::after_reading(Box::new({
        let (state, overtakes) = (bed.state.clone(), overtakes.clone());
        move || {
            let mut without = (*state.tenants().others()).clone();
            without.entries.remove("alpha");
            put(&state, without);
            let other = state.clone();
            let thread = std::thread::spawn(move || {
                drop(other.tenants().follow_user_tokens(&other.metrics));
            });
            // Under the lock it has to wait. Without the lock it is let through first.
            if state.tenants().user_tokens_locked() {
                *overtakes.lock().unwrap() = Some(thread);
            } else {
                thread.join().unwrap();
            }
        }
    }));
    drop(bed.state.tenants().follow_user_tokens(&bed.state.metrics));
    if let Some(thread) = overtakes.lock().unwrap().take() {
        thread.join().unwrap();
    }
    assert!(bed.state.tenants().user_tokens_of("alpha").is_none());
    assert!(!would_send(&bed, &old, "github", &run));
}

/// A look that a panic ended leaves nothing noted as applied: the next one is made in full, also
/// when it finds the very tenants that were applied last.
#[tokio::test]
async fn a_look_after_one_that_a_panic_ended_is_made_in_full() {
    let bed = Bed::new().await;
    let metrics = crate::metrics::Metrics::new();
    let tokens = crate::tenancy::user_tokens::UserTokens::default();
    let with = bed.state.tenants().others();
    let mut others = (*with).clone();
    others.entries.remove("alpha");
    let without = Arc::new(others);
    let now = |tenants: &Arc<crate::tenancy::Tenants>| {
        let tenants = Arc::clone(tenants);
        let keyring = bed.state.tenants().keyring();
        move || crate::tenancy::user_tokens::Now {
            tenants,
            keyring,
            giving_keys: false,
        }
    };

    drop(tokens.follow(now(&with), &metrics));
    let old = tokens.of("alpha").expect("alpha is followed");
    crate::tenancy::user_tokens::half_applied(Box::new(|| panic!("on purpose")));
    let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        drop(tokens.follow(now(&without), &metrics));
    }));
    assert!(ended.is_err());
    assert!(old.tokens.is_closed() && tokens.of("alpha").is_none());

    drop(tokens.follow(now(&with), &metrics));
    let new = tokens.of("alpha").expect("alpha is followed again");
    assert!(!new.tokens.is_closed());
}

//! A source whose users have to sign in first (ADR-0046 section 8), and the site the tests of
//! it run on.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use attenuo_core::{Capability, DelegationChain, ManualClock};
use attenuo_proxy::proxy::router_with_clock;
use attenuo_proxy::records::DEFAULT_RECORD_WINDOW;
use attenuo_proxy::testing::{spawn_router, test_chain, Spawned, StaticAuthorizer};
use attenuo_proxy::{
    Authorizer, CredentialKey, CredentialUser, Obtained, ProxyConfig, SearchList, SignIn,
    UpstreamConfig, UserCredential, UserCredentialError, UserCredentialSource,
};
use axum::http::StatusCode;
use serde_json::{json, Value};
use tokio::sync::watch;

use super::{MemorySource, Upstream};

pub const ISSUER: &str = "https://idp.test";
pub const SERVER: &str = "tracker";
/// A second upstream, with the same source and the same server behind it.
pub const OTHER_SERVER: &str = "wiki";
/// The bearer of a second run of Alice.
pub const ALICE_AGAIN: &str = "alice-again";
pub const TEXT: &str = "Sign in to the tracker, so that your agents can use it.";

/// Where a user without a sign-in is noticed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Noticed {
    /// By the question before the decision.
    First,
    /// By the question, and by the credential when the question let the request go on.
    Both,
    /// The question cannot tell, and the credential cannot be had.
    WithTheCredential,
    /// The question and the credential know nothing of it, and the upstream refuses it.
    ByTheUpstream,
}

/// [`MemorySource`], for users who signed in.
pub struct SignInSource {
    pub memory: Arc<MemorySource>,
    state: Mutex<State>,
    questions: watch::Sender<usize>,
    held: watch::Sender<bool>,
    credentials: watch::Sender<usize>,
    credential_held: watch::Sender<bool>,
}

struct State {
    signed_in: HashSet<String>,
    noticed: Noticed,
    has_page: bool,
    /// The `elicitationId` of every link made, and the user it was made for.
    links: HashMap<String, String>,
}

impl SignInSource {
    /// Nobody has signed in.
    pub fn new(noticed: Noticed) -> Arc<Self> {
        Arc::new(Self {
            memory: MemorySource::new(ISSUER),
            state: Mutex::new(State {
                signed_in: HashSet::new(),
                noticed,
                has_page: true,
                links: HashMap::new(),
            }),
            questions: watch::Sender::new(0),
            held: watch::Sender::new(false),
            credentials: watch::Sender::new(0),
            credential_held: watch::Sender::new(false),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    pub fn notice(&self, noticed: Noticed) {
        self.state().noticed = noticed;
    }

    pub fn sign_in(&self, user: &str) {
        self.state().signed_in.insert(user.to_owned());
    }

    pub fn end_sign_in(&self, user: &str) {
        self.state().signed_in.remove(user);
    }

    /// Answer with no page to open from now on.
    pub fn without_page(&self) {
        self.state().has_page = false;
    }

    /// The user the link with this `elicitationId` was made for.
    pub fn link_of(&self, id: &str) -> Option<String> {
        self.state().links.get(id).cloned()
    }

    /// Every `elicitationId` made.
    pub fn link_ids(&self) -> Vec<String> {
        self.state().links.keys().cloned().collect()
    }

    /// How often the question before the decision was asked.
    pub fn questions(&self) -> usize {
        *self.questions.borrow()
    }

    /// Wait until the question was asked `n` times, ever; fail when that takes a minute.
    pub async fn asked(&self, n: usize) {
        reached(&self.questions, n).await;
    }

    /// Wait until a credential was asked for `n` times, ever; fail when that takes a minute.
    pub async fn credential_asked(&self, n: usize) {
        reached(&self.credentials, n).await;
    }

    /// Hold every credential back, or the answer in its place, until it is called with `false`.
    pub fn hold_credential(&self, held: bool) {
        self.credential_held.send_replace(held);
    }

    /// Hold every question back until it is called with `false`.
    pub fn hold(&self, held: bool) {
        self.held.send_replace(held);
    }

    /// The sign-in `user` needs, when there is one and it is noticed at `noticed`.
    fn needed(&self, user: &CredentialUser, noticed: Noticed) -> Option<SignIn> {
        let mut state = self.state();
        let here = match state.noticed {
            Noticed::Both => noticed != Noticed::ByTheUpstream,
            only => only == noticed,
        };
        if state.signed_in.contains(user.user_key()) || !here {
            return None;
        }
        let sign_in = SignIn::new(user, TEXT).unwrap();
        if !state.has_page {
            return Some(sign_in);
        }
        let id = format!("note-{}", uuid::Uuid::new_v4().simple());
        state.links.insert(id.clone(), user.user_key().to_owned());
        Some(sign_in.with_page(&page_of(&id), &id).unwrap())
    }
}

async fn reached(count: &watch::Sender<usize>, n: usize) {
    let mut count = count.subscribe();
    let limit = std::time::Duration::from_secs(60);
    let reached = tokio::time::timeout(limit, count.wait_for(|got| *got >= n)).await;
    reached.expect("the source was not asked").unwrap();
}

/// The address of the link with `id`.
pub fn page_of(id: &str) -> String {
    format!("https://attenuo.example/connect/to/{SERVER}?e={id}")
}

#[async_trait::async_trait]
impl UserCredentialSource for SignInSource {
    fn record_value(&self) -> &'static str {
        self.memory.record_value()
    }
    fn user_key<'c>(&self, upstream: &str, chain: &'c DelegationChain) -> Option<&'c str> {
        self.memory.user_key(upstream, chain)
    }
    fn has_sign_in(&self) -> bool {
        true
    }
    async fn sign_in_needed(&self, key: &CredentialKey) -> Option<SignIn> {
        self.questions.send_modify(|n| *n += 1);
        let mut held = self.held.subscribe();
        held.wait_for(|held| !held).await.unwrap();
        self.needed(key.user(), Noticed::First)
    }
    async fn credential(&self, key: &CredentialKey) -> Result<Obtained, UserCredentialError> {
        self.credentials.send_modify(|n| *n += 1);
        let mut held = self.credential_held.subscribe();
        held.wait_for(|held| !held).await.unwrap();
        match self.needed(key.user(), Noticed::WithTheCredential) {
            Some(sign_in) => Err(UserCredentialError::SignInRequired(sign_in)),
            None => self.memory.credential(key).await,
        }
    }
    fn newest(&self, key: &CredentialKey) -> Option<UserCredential> {
        self.memory.newest(key)
    }
    fn to_search_for(&self, user: &CredentialUser) -> SearchList {
        self.memory.to_search_for(user)
    }
    fn refused(&self, credential: &UserCredential) -> Option<SignIn> {
        self.memory.refused(credential);
        self.needed(credential.key().user(), Noticed::ByTheUpstream)
    }
}

/// A [`SignInSource`] that does not say that it has sign-ins.
struct Silent(Arc<SignInSource>);

#[async_trait::async_trait]
impl UserCredentialSource for Silent {
    fn record_value(&self) -> &'static str {
        self.0.record_value()
    }
    fn user_key<'c>(&self, upstream: &str, chain: &'c DelegationChain) -> Option<&'c str> {
        self.0.user_key(upstream, chain)
    }
    async fn sign_in_needed(&self, key: &CredentialKey) -> Option<SignIn> {
        self.0.sign_in_needed(key).await
    }
    async fn credential(&self, key: &CredentialKey) -> Result<Obtained, UserCredentialError> {
        self.0.credential(key).await
    }
    fn newest(&self, key: &CredentialKey) -> Option<UserCredential> {
        self.0.newest(key)
    }
    fn to_search_for(&self, user: &CredentialUser) -> SearchList {
        self.0.to_search_for(user)
    }
    fn refused(&self, credential: &UserCredential) -> Option<SignIn> {
        self.0.refused(credential)
    }
}

/// `user` through the agent `planner`: may call every `read_*` tool at every server. The bearer
/// is the user's name, or that of a run.
pub fn people() -> StaticAuthorizer {
    let mut authorizer = StaticAuthorizer::new().with_rechecks_after_append();
    for (bearer, user) in [("alice", "alice"), ("bob", "bob"), (ALICE_AGAIN, "alice")] {
        let mut chain = test_chain(user, "planner", [Capability::new("*", "read_*")]);
        chain.hops[0].lease = attenuo_core::LeaseId::new(format!("lease-{bearer}"));
        authorizer.insert(bearer, chain);
    }
    authorizer
}

/// A proxy in front of one scripted upstream that takes the credentials of a [`SignInSource`].
pub struct Site<A> {
    pub source: Arc<SignInSource>,
    pub upstream: Upstream,
    pub authorizer: Arc<A>,
    pub proxy: Spawned,
    pub client: reqwest::Client,
    /// The time of the proxy. It stands still.
    pub clock: Arc<ManualClock>,
    _upstream_task: Spawned,
}

impl<A: Authorizer + 'static> Site<A> {
    pub async fn new(noticed: Noticed, authorizer: A, allow_elicitation: bool) -> Self {
        let source = SignInSource::new(noticed);
        Self::with(source.clone(), source, authorizer, allow_elicitation).await
    }

    /// With a source that does not say that it has sign-ins.
    pub async fn silent(noticed: Noticed, authorizer: A) -> Self {
        let source = SignInSource::new(noticed);
        let silent = Arc::new(Silent(source.clone()));
        Self::with(source, silent, authorizer, false).await
    }

    async fn with(
        source: Arc<SignInSource>,
        given: Arc<dyn UserCredentialSource>,
        authorizer: A,
        allow_elicitation: bool,
    ) -> Self {
        let upstream = Upstream::default();
        let upstream_task = upstream.spawn().await;
        let entry = |name| {
            UpstreamConfig::new(name, upstream_task.url("/mcp"))
                .with_allow_elicitation(allow_elicitation)
        };
        let entries = vec![entry(SERVER), entry(OTHER_SERVER)];
        let config = ProxyConfig::new("127.0.0.1:0".parse().unwrap(), entries)
            .with_user_credential_source(SERVER, given.clone())
            .and_then(|config| config.with_user_credential_source(OTHER_SERVER, given))
            .unwrap();
        let authorizer = Arc::new(authorizer);
        let clock = ManualClock::new();
        let app = router_with_clock(config, authorizer.clone(), clock.clone());
        Self {
            source,
            upstream,
            authorizer,
            proxy: spawn_router(app).await.unwrap(),
            client: reqwest::Client::new(),
            clock,
            _upstream_task: upstream_task,
        }
    }

    /// Go on until the record windows of now are over.
    pub fn next_window(&self) {
        self.clock.advance(DEFAULT_RECORD_WINDOW);
    }

    /// A request of Alice.
    pub async fn send(
        &self,
        method: reqwest::Method,
        session: Option<&str>,
        body: Option<&Value>,
    ) -> Answer {
        self.send_as("alice", method, session, body).await
    }

    pub async fn send_as(
        &self,
        user: &str,
        method: reqwest::Method,
        session: Option<&str>,
        body: Option<&Value>,
    ) -> Answer {
        self.send_to(SERVER, user, method, session, body).await
    }

    pub async fn send_to(
        &self,
        server: &str,
        user: &str,
        method: reqwest::Method,
        session: Option<&str>,
        body: Option<&Value>,
    ) -> Answer {
        let url = self.proxy.url(&format!("/mcp/{server}"));
        let mut request = self
            .client
            .request(method, url)
            .bearer_auth(user)
            // A stream that opened where an error was due has no end.
            .timeout(std::time::Duration::from_secs(60))
            .header("accept", "application/json, text/event-stream");
        if let Some(session) = session {
            request = request.header("mcp-session-id", session);
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.unwrap();
        let header = |name: &str| {
            let value = response.headers().get(name)?;
            Some(value.to_str().unwrap().to_owned())
        };
        Answer {
            status: response.status(),
            decision_ids: header("x-attenuo-decision-id"),
            session: header("mcp-session-id"),
            body: serde_json::from_str(&response.text().await.unwrap()).unwrap_or_default(),
        }
    }

    pub async fn post(&self, session: Option<&str>, body: &Value) -> Answer {
        self.send(reqwest::Method::POST, session, Some(body)).await
    }
}

#[derive(Debug)]
pub struct Answer {
    pub status: StatusCode,
    pub decision_ids: Option<String>,
    pub session: Option<String>,
    pub body: Value,
}

pub fn call(id: impl Into<Value>, tool: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id.into(), "method": "tools/call",
           "params": {"name": tool, "arguments": {}}})
}

/// An `initialize` request of a client with these capabilities.
pub fn initialize(capabilities: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": "init", "method": "initialize",
           "params": {"protocolVersion": "2025-11-25", "capabilities": capabilities}})
}

/// The capabilities of a client that opens URLs.
pub fn opens_urls() -> Value {
    json!({"elicitation": {"form": {}, "url": {}}})
}

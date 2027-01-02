//! An in-memory [`UserCredentialSource`] and a scripted MCP server, for the tests of per-user
//! upstream credentials (ADR-0046). The source remembers whom each token was made for, so a
//! test can say of any request the upstream got whose token it carried.

// Each test binary uses its own part of this module.
#![allow(dead_code)]

pub mod sign_in;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use attenuo_core::DelegationChain;
use attenuo_proxy::testing::{spawn_router, Spawned};
use attenuo_proxy::{
    CredentialKey, CredentialUser, Obtained, SearchList, SignIn, UserCredential,
    UserCredentialError, UserCredentialSource,
};
use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use futures_util::StreamExt;
use serde_json::{json, Value};
use time::OffsetDateTime;
use tokio::sync::{mpsc, watch};

/// The record value of [`MemorySource`].
pub const RECORD_VALUE: &str = "user_exchange";

/// Serves the users of one issuer, known by their `subject`. Makes a random token per fetch,
/// one fetch at a time for one key. The hooks: [`hold`](Self::hold) stops every fetch until
/// [`release`](Self::release), and [`fetching`](Self::fetching) and
/// [`queued`](Self::queued) say when callers got that far.
pub struct MemorySource {
    issuer: String,
    state: Mutex<State>,
    one_at_a_time: Mutex<HashMap<CredentialKey, Arc<tokio::sync::Mutex<()>>>>,
    held: watch::Sender<bool>,
    fetching: watch::Sender<usize>,
    queued: watch::Sender<usize>,
    refusals: watch::Sender<usize>,
}

#[derive(Default)]
struct State {
    /// The tokens to send.
    to_send: HashMap<CredentialKey, UserCredential>,
    /// The tokens to search for.
    got: HashMap<CredentialUser, Vec<UserCredential>>,
    /// Every token ever made, and its credential.
    made: Vec<(String, UserCredential)>,
    asked: Vec<CredentialKey>,
    refused: Vec<UserCredential>,
    withdrawn: Vec<UserCredential>,
    fail: Option<UserCredentialError>,
    stream_end: Option<OffsetDateTime>,
    /// Drop the token to send after this many answers.
    churn: Option<usize>,
}

impl MemorySource {
    pub fn new(issuer: &str) -> Arc<Self> {
        Arc::new(Self {
            issuer: issuer.to_owned(),
            state: Mutex::default(),
            one_at_a_time: Mutex::default(),
            held: watch::Sender::new(false),
            fetching: watch::Sender::new(0),
            queued: watch::Sender::new(0),
            refusals: watch::Sender::new(0),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Fail every fetch from now on, or none.
    pub fn fail(&self, error: Option<UserCredentialError>) {
        self.state().fail = error;
    }

    /// The stream end of the tokens made from now on.
    pub fn set_stream_end(&self, at: Option<OffsetDateTime>) {
        self.state().stream_end = at;
    }

    /// Withdraw `token` before its time. It is still searched for.
    pub fn withdraw(&self, token: &str) {
        let mut state = self.state();
        let made = state.made.iter().find(|(t, _)| t == token);
        let credential = made.expect("a token of this source").1.clone();
        state.to_send.retain(|_, c| *c != credential);
        state.withdrawn.push(credential);
    }

    /// Forget the token to send after every `n` answers, so that many fetches happen.
    pub fn churn(&self, n: usize) {
        self.state().churn = Some(n);
    }

    /// Forget every token to send. They are still searched for.
    pub fn expire_all(&self) {
        self.state().to_send.clear();
    }

    /// Forget every token, also those to search for.
    pub fn forget_all(&self) {
        let mut state = self.state();
        state.to_send.clear();
        state.got.clear();
    }

    /// Make a new token for `key`, as a fetch does, and return it.
    pub fn renew(&self, key: &CredentialKey) -> String {
        self.make(key).0
    }

    fn make(&self, key: &CredentialKey) -> (String, UserCredential) {
        let mut state = self.state();
        // With `/`, which JSON may write as `\/`.
        let token = format!("user/{}", uuid::Uuid::new_v4().simple());
        let credential = UserCredential::new(key, &token, state.stream_end).unwrap();
        state.to_send.insert(key.clone(), credential.clone());
        state
            .got
            .entry(key.user().clone())
            .or_default()
            .push(credential.clone());
        state.made.push((token.clone(), credential.clone()));
        (token, credential)
    }

    /// Stop every fetch until [`release`](Self::release).
    pub fn hold(&self) {
        self.held.send_replace(true);
    }

    pub fn release(&self) {
        self.held.send_replace(false);
    }

    /// Wait until `n` fetches started, ever.
    pub async fn fetching(&self, n: usize) {
        let mut fetching = self.fetching.subscribe();
        fetching.wait_for(|got| *got >= n).await.unwrap();
    }

    /// Wait until `n` callers began to wait for the fetch of another, ever.
    pub async fn queued(&self, n: usize) {
        let mut queued = self.queued.subscribe();
        queued.wait_for(|got| *got >= n).await.unwrap();
    }

    /// How many fetches started.
    pub fn fetches(&self) -> usize {
        *self.fetching.borrow()
    }

    /// The key of every question for a credential, in order.
    pub fn asked(&self) -> Vec<CredentialKey> {
        self.state().asked.clone()
    }

    /// Every token made, in order.
    pub fn tokens(&self) -> Vec<String> {
        self.state().made.iter().map(|(t, _)| t.clone()).collect()
    }

    /// Whom `token` was made for.
    pub fn made_for(&self, token: &str) -> Option<CredentialKey> {
        let state = self.state();
        let made = state.made.iter().find(|(t, _)| t == token);
        made.map(|(_, c)| c.key().clone())
    }

    /// The tokens the proxy said the upstream refused, in order.
    pub fn refused_tokens(&self) -> Vec<String> {
        let state = self.state();
        let token_of = |r: &UserCredential| {
            let made = state.made.iter().find(|(_, c)| c == r);
            made.expect("a token of this source").0.clone()
        };
        state.refused.iter().map(token_of).collect()
    }

    /// Wait until the proxy reported `n` refused tokens, ever, and return them.
    pub async fn wait_refused(&self, n: usize) -> Vec<String> {
        let mut refusals = self.refusals.subscribe();
        refusals.wait_for(|got| *got >= n).await.unwrap();
        self.refused_tokens()
    }

    fn in_memory(&self, key: &CredentialKey) -> Option<UserCredential> {
        self.state().to_send.get(key).cloned()
    }
}

#[async_trait::async_trait]
impl UserCredentialSource for MemorySource {
    fn record_value(&self) -> &'static str {
        RECORD_VALUE
    }

    fn user_key<'c>(&self, _upstream: &str, chain: &'c DelegationChain) -> Option<&'c str> {
        let user = &chain.originating_user;
        (user.issuer == self.issuer).then_some(user.subject.as_str())
    }

    async fn credential(&self, key: &CredentialKey) -> Result<Obtained, UserCredentialError> {
        {
            let mut state = self.state();
            state.asked.push(key.clone());
            if state
                .churn
                .is_some_and(|n| state.asked.len().is_multiple_of(n))
            {
                state.to_send.clear();
            }
        }
        if let Some(credential) = self.in_memory(key) {
            return Ok(Obtained::at_once(credential));
        }
        let turn = {
            let mut turns = self.one_at_a_time.lock().unwrap();
            turns.entry(key.clone()).or_default().clone()
        };
        let _turn = match turn.try_lock() {
            Ok(turn) => turn,
            Err(_) => {
                self.queued.send_modify(|n| *n += 1);
                let turn = turn.lock().await;
                if let Some(credential) = self.in_memory(key) {
                    return Ok(Obtained::after_waiting(credential));
                }
                turn
            }
        };
        self.fetching.send_modify(|n| *n += 1);
        let mut held = self.held.subscribe();
        held.wait_for(|held| !held).await.unwrap();
        tokio::task::yield_now().await;
        if let Some(error) = self.state().fail.clone() {
            return Err(error);
        }
        Ok(Obtained::after_waiting(self.make(key).1))
    }

    fn newest(&self, key: &CredentialKey) -> Option<UserCredential> {
        self.in_memory(key)
    }

    fn to_search_for(&self, user: &CredentialUser) -> SearchList {
        let state = self.state();
        state.got.get(user).into_iter().flatten().cloned().collect()
    }

    fn is_still_good(&self, credential: &UserCredential) -> bool {
        !self.state().withdrawn.contains(credential)
    }

    fn refused(&self, credential: &UserCredential) -> Option<SignIn> {
        let mut state = self.state();
        state.refused.push(credential.clone());
        state.to_send.retain(|_, c| c != credential);
        drop(state);
        self.refusals.send_modify(|n| *n += 1);
        None
    }
}

/// One request the upstream got.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    /// The value of `Authorization` after `Bearer `.
    pub token: Option<String>,
    pub session: Option<String>,
    /// The JSON body, or `null`.
    pub body: Value,
}

impl Seen {
    pub fn token(&self) -> &str {
        self.token.as_deref().expect("a request with a credential")
    }
}

type Script = dyn Fn(&Seen) -> Option<Response> + Send + Sync;

/// A scripted MCP server. It records every request. It answers a `POST` with an empty result
/// per request in it, `initialize` with a session id, `GET` with an event stream that sends
/// what [`event`](Self::event) gives it, and `DELETE` with `200`, unless the
/// [`script`](Self::script) answers.
#[derive(Clone, Default)]
pub struct Upstream(Arc<Inner>);

#[derive(Default)]
struct Inner {
    seen: Mutex<Vec<Seen>>,
    arrived: watch::Sender<usize>,
    script: Mutex<Option<Arc<Script>>>,
    streams: Mutex<Vec<mpsc::UnboundedSender<Bytes>>>,
}

pub const SESSION: &str = "upstream-session-1";

impl Upstream {
    pub async fn spawn(&self) -> Spawned {
        let upstream = self.clone();
        let handle = move |request: Request| {
            let upstream = upstream.clone();
            async move { upstream.answer(request).await }
        };
        spawn_router(Router::new().route("/mcp", axum::routing::any(handle)))
            .await
            .unwrap()
    }

    /// Answer with what `script` returns, when it returns something.
    pub fn script(&self, script: impl Fn(&Seen) -> Option<Response> + Send + Sync + 'static) {
        *self.0.script.lock().unwrap() = Some(Arc::new(script));
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.0.seen.lock().unwrap().clone()
    }

    /// Wait until `n` requests came, ever, and return them.
    pub async fn wait_for(&self, n: usize) -> Vec<Seen> {
        let mut arrived = self.0.arrived.subscribe();
        arrived.wait_for(|got| *got >= n).await.unwrap();
        self.seen()
    }

    /// Send `message` as one event on every open stream.
    pub fn event(&self, message: &Value) {
        let event = Bytes::from(format!("event: message\ndata: {message}\n\n"));
        for stream in self.0.streams.lock().unwrap().iter() {
            let _ = stream.send(event.clone());
        }
    }

    /// An event stream that stays open and sends what [`event`](Self::event) gives it.
    pub fn stream(&self) -> Response {
        let (tx, rx) = mpsc::unbounded_channel::<Bytes>();
        self.0.streams.lock().unwrap().push(tx);
        let body = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|b| (Ok::<_, std::io::Error>(b), rx))
        });
        (
            [(header::CONTENT_TYPE, "text/event-stream")],
            Body::from_stream(body),
        )
            .into_response()
    }

    async fn answer(&self, request: Request) -> Response {
        let (parts, body) = request.into_parts();
        let text = |name: &str| {
            let value = parts.headers.get(name)?;
            Some(value.to_str().unwrap().to_owned())
        };
        let token = text("authorization").map(|v| v.strip_prefix("Bearer ").unwrap().to_owned());
        let session = text("mcp-session-id");
        let method = parts.method.to_string();
        let mut bytes = Vec::new();
        let mut body = body.into_data_stream();
        while let Some(chunk) = body.next().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        let seen = Seen {
            method,
            token,
            session,
            body: serde_json::from_slice(&bytes).unwrap_or_default(),
        };
        self.0.seen.lock().unwrap().push(seen.clone());
        self.0.arrived.send_modify(|n| *n += 1);
        let script = self.0.script.lock().unwrap().clone();
        if let Some(response) = script.and_then(|s| s(&seen)) {
            return response;
        }
        match seen.method.as_str() {
            "GET" => self.stream(),
            "POST" => results(&seen.body),
            _ => StatusCode::OK.into_response(),
        }
    }
}

/// An empty result for `request`, or for each request of a batch.
pub fn results(request: &Value) -> Response {
    let one = |m: &Value| {
        let id = m.get("id").filter(|_| m.get("method").is_some())?;
        Some(json!({"jsonrpc": "2.0", "id": id, "result": {}}))
    };
    let answer = match request {
        Value::Array(items) => Some(Value::Array(items.iter().filter_map(one).collect())),
        single => one(single),
    };
    let Some(answer) = answer else {
        return StatusCode::ACCEPTED.into_response();
    };
    let mut response = json_answer(&answer.to_string());
    if request["method"] == "initialize" {
        let session = HeaderValue::from_static(SESSION);
        response.headers_mut().insert("mcp-session-id", session);
    }
    response
}

/// `200` with `body` as JSON, as it is.
pub fn json_answer(body: &str) -> Response {
    (
        [(header::CONTENT_TYPE, "application/json")],
        body.to_owned(),
    )
        .into_response()
}

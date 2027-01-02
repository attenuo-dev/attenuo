//! ADR-0046, through real sockets: an upstream that takes each user's own credential gets, with
//! every request, the credential made for exactly the user, the agents and the upstream of that
//! request; nothing without one; and nothing for a run that is refused or revoked. The source
//! is in memory (`user_source`). The one the server sets is tested in `attenuo-server`.

mod user_source;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use attenuo_core::{Capability, Decision, DecisionRecord, DelegationChain, ManualClock, ToolCall};
use attenuo_proxy::testing::{spawn_router, test_chain, Spawned, StaticAuthorizer};
use attenuo_proxy::{
    router, router_with_clock, ApprovalTicket, AuthDecision, AuthError, Authorizer,
    CredentialConfig, CredentialKind, ProxyConfig, StreamEndCause, UpstreamConfig,
    UpstreamCredential, UpstreamCredentials, UserCredentialError, UserCredentialSource,
    UserCredentialSourceError,
};
use axum::http::{HeaderValue, StatusCode};
use axum::response::IntoResponse;
use futures_util::StreamExt;
use reqwest::Method;
use serde_json::{json, Value};
use time::OffsetDateTime;
use user_source::{json_answer, results, MemorySource, Upstream, RECORD_VALUE, SESSION};

const ISSUER: &str = "https://idp.test";
const JIRA: &str = "jira";
/// Longer than any answer in these tests takes.
const PATIENCE: Duration = Duration::from_secs(20);

/// The bearer of `agent` acting for `user`.
fn bearer(user: &str, agent: &str) -> String {
    format!("{user}.{agent}")
}

/// `user` through `agent`: may call every `read_*` tool at every server.
fn chain(user: &str, agent: &str) -> DelegationChain {
    let mut chain = test_chain(user, agent, [Capability::new("*", "read_*")]);
    // One lease per run, whatever the agent's name.
    chain.hops[0].lease = attenuo_core::LeaseId::new(format!("lease-{user}-{agent}"));
    chain
}

/// Alice and Bob, each through two agents, as the server's authorizer re-checks leases.
fn people() -> StaticAuthorizer {
    let mut authorizer = StaticAuthorizer::new().with_rechecks_after_append();
    for user in ["alice", "bob"] {
        for agent in ["planner", "coder"] {
            authorizer.insert(bearer(user, agent), chain(user, agent));
        }
    }
    authorizer
}

struct Setup {
    source: Arc<MemorySource>,
    upstream: Upstream,
    authorizer: Arc<StaticAuthorizer>,
    proxy: Spawned,
    clock: Arc<ManualClock>,
    client: reqwest::Client,
    _upstream_task: Spawned,
}

async fn setup() -> Setup {
    setup_with(people(), |c| c).await
}

async fn setup_with(
    authorizer: StaticAuthorizer,
    change: impl FnOnce(ProxyConfig) -> ProxyConfig,
) -> Setup {
    let upstream = Upstream::default();
    let upstream_task = upstream.spawn().await;
    let source = MemorySource::new(ISSUER);
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(JIRA, upstream_task.url("/mcp"))],
    )
    .with_stream_recheck(Duration::from_millis(20))
    .with_user_credential_source(JIRA, source.clone())
    .unwrap();
    let authorizer = Arc::new(authorizer);
    let clock = ManualClock::new();
    let app = router_with_clock(change(config), authorizer.clone(), clock.clone());
    Setup {
        source,
        upstream,
        authorizer,
        proxy: spawn_router(app).await.unwrap(),
        clock,
        client: reqwest::Client::new(),
        _upstream_task: upstream_task,
    }
}

fn call(id: impl Into<Value>, tool: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id.into(), "method": "tools/call",
           "params": {"name": tool, "arguments": {}}})
}

impl Setup {
    /// A request of Alice's planner.
    fn request(&self, method: Method, session: Option<&str>) -> reqwest::RequestBuilder {
        self.request_of(&bearer("alice", "planner"), method, session)
    }

    fn request_of(
        &self,
        bearer: &str,
        method: Method,
        session: Option<&str>,
    ) -> reqwest::RequestBuilder {
        let request = self
            .client
            .request(method, self.proxy.url(&format!("/mcp/{JIRA}")))
            .bearer_auth(bearer)
            .header("accept", "application/json, text/event-stream");
        match session {
            Some(s) => request.header("mcp-session-id", s),
            None => request,
        }
    }

    async fn post(&self, session: Option<&str>, body: &Value) -> Answer {
        Answer::of(self.request(Method::POST, session).json(body)).await
    }

    /// Open the session `SESSION` for Alice's planner.
    async fn initialize(&self) {
        let body = json!({"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": {}});
        let answer = self.post(None, &body).await;
        assert_eq!(answer.status, StatusCode::OK, "{answer:?}");
        assert_eq!(answer.session.as_deref(), Some(SESSION));
    }

    fn denies(&self) -> Vec<DecisionRecord> {
        let mut records = self.authorizer.decisions();
        records.retain(|r| r.decision == Decision::Deny);
        records
    }

    fn allow_ids(&self) -> Vec<String> {
        let records = self.authorizer.decisions();
        let allows = records.iter().filter(|r| r.decision == Decision::Allow);
        allows.map(|r| r.id.to_string()).collect()
    }
}

/// An answer of the proxy, read whole.
#[derive(Debug)]
struct Answer {
    status: StatusCode,
    decision_ids: Option<String>,
    retry_after: Option<String>,
    session: Option<String>,
    challenge: bool,
    text: String,
}

impl Answer {
    async fn of(request: reqwest::RequestBuilder) -> Self {
        let response = tokio::time::timeout(PATIENCE, request.send())
            .await
            .expect("an answer in time")
            .unwrap();
        let header = |name: &str| {
            let value = response.headers().get(name)?;
            Some(value.to_str().unwrap().to_owned())
        };
        Self {
            status: response.status(),
            decision_ids: header("x-attenuo-decision-id"),
            retry_after: header("retry-after"),
            session: header("mcp-session-id"),
            challenge: header("www-authenticate").is_some(),
            text: tokio::time::timeout(PATIENCE, response.text())
                .await
                .expect("the whole answer in time")
                .unwrap(),
        }
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or_else(|e| panic!("{e}: {self:?}"))
    }

    fn reason(&self) -> String {
        let body = self.json();
        let data = &body["error"]["data"];
        assert_eq!(data["code"], data["reason"], "{body}");
        data["reason"].as_str().unwrap().to_owned()
    }
}

/// Read an event stream until it ends or `until` finds what it wants in the text so far.
async fn read_stream(response: reqwest::Response, until: impl Fn(&str) -> bool) -> (String, bool) {
    let mut text = String::new();
    let mut body = response.bytes_stream();
    loop {
        let next = tokio::time::timeout(PATIENCE, body.next())
            .await
            .unwrap_or_else(|_| panic!("the stream goes on: {text}"));
        let Some(chunk) = next else {
            return (text, true);
        };
        text.push_str(&String::from_utf8_lossy(
            &chunk.expect("no transport error"),
        ));
        if until(&text) {
            return (text, false);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Whose credential goes out
// ---------------------------------------------------------------------------------------------

/// Two users, two agents each, two upstreams, 5,000 mixed requests at once, with a source that
/// keeps losing its memory: every request an upstream gets carries a credential made for
/// exactly its user, its agent and that upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_thousand_mixed_calls_each_carry_their_own_credential() {
    const CALLS: usize = 5_000;
    const AT_ONCE: usize = 64;
    let source = MemorySource::new(ISSUER);
    source.churn(97);
    let names = [JIRA, "wiki"];
    let upstreams = [Upstream::default(), Upstream::default()];
    let tasks = [upstreams[0].spawn().await, upstreams[1].spawn().await];
    let mut config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![
            UpstreamConfig::new(names[0], tasks[0].url("/mcp")),
            UpstreamConfig::new(names[1], tasks[1].url("/mcp")),
        ],
    );
    for name in names {
        config = config
            .with_user_credential_source(name, source.clone())
            .unwrap();
    }
    let authorizer = Arc::new(people());
    let proxy = spawn_router(router(config, authorizer)).await.unwrap();
    let client = reqwest::Client::new();

    // The id says who sent it: it reaches the upstream as it is.
    let id = |n: usize| {
        let user = ["alice", "bob"][n % 2];
        let agent = ["planner", "coder"][n / 2 % 2];
        (user, agent, names[n / 4 % 2], format!("{user}|{agent}|{n}"))
    };
    let requests = futures_util::stream::iter(0..CALLS).map(|n| {
        let (user, agent, server, id) = id(n);
        let list = json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"});
        let body = match n / 8 % 5 {
            0 => list,
            1 => json!([
                call(id.clone(), "read_it"),
                call(format!("{id}|no"), "drop_it")
            ]),
            2 => call(id.clone(), "drop_it"),
            _ => call(id.clone(), "read_it"),
        };
        let request = client
            .post(proxy.url(&format!("/mcp/{server}")))
            .bearer_auth(bearer(user, agent))
            .header("accept", "application/json, text/event-stream")
            .json(&body);
        async move {
            let answer = Answer::of(request).await;
            assert_eq!(answer.status, StatusCode::OK, "{answer:?}");
            assert!(answer.text.contains(&id), "{answer:?}");
        }
    });
    requests.buffer_unordered(AT_ONCE).collect::<Vec<_>>().await;

    let mut forwarded = 0;
    for (upstream, (name, task)) in upstreams.iter().zip(names.iter().zip(&tasks)) {
        for seen in upstream.seen() {
            let message = seen.body.get(0).unwrap_or(&seen.body);
            let sent_by = message["id"].as_str().unwrap();
            assert!(!sent_by.ends_with("|no"), "a denied call was sent");
            let mut parts = sent_by.split('|');
            let (user, agent) = (parts.next().unwrap(), parts.next().unwrap());
            let key = source.made_for(seen.token()).expect("a token made here");
            assert_eq!(key.user().user_key(), user, "{sent_by}");
            assert_eq!(key.user().issuer(), ISSUER);
            assert_eq!(key.user().upstream(), *name, "{sent_by}");
            assert_eq!(key.user().url(), task.url("/mcp"));
            assert_eq!(key.agents(), [attenuo_core::AgentId::new(agent)]);
            forwarded += 1;
        }
    }
    let denied = (0..CALLS).filter(|n| n / 8 % 5 == 2).count();
    assert_eq!(forwarded, CALLS - denied);
    assert_eq!(source.asked().len(), CALLS - denied);
    assert!(source.fetches() > 100, "{} fetches", source.fetches());
}

/// A source that answers with a credential made for someone else: it is not sent.
#[tokio::test]
async fn a_credential_made_for_another_user_is_not_sent() {
    /// Gives everybody the credential of whoever asked first.
    struct MixedUp(
        Arc<MemorySource>,
        std::sync::Mutex<Option<attenuo_proxy::UserCredential>>,
    );
    #[async_trait::async_trait]
    impl UserCredentialSource for MixedUp {
        fn record_value(&self) -> &'static str {
            RECORD_VALUE
        }
        fn user_key<'c>(&self, upstream: &str, chain: &'c DelegationChain) -> Option<&'c str> {
            self.0.user_key(upstream, chain)
        }
        async fn credential(
            &self,
            key: &attenuo_proxy::CredentialKey,
        ) -> Result<attenuo_proxy::Obtained, UserCredentialError> {
            self.0.credential(key).await?;
            let own = self.0.newest(key).unwrap();
            let mut first = self.1.lock().unwrap();
            Ok(attenuo_proxy::Obtained::at_once(
                first.get_or_insert(own).clone(),
            ))
        }
        fn newest(
            &self,
            key: &attenuo_proxy::CredentialKey,
        ) -> Option<attenuo_proxy::UserCredential> {
            self.0.newest(key)
        }
        fn to_search_for(&self, user: &attenuo_proxy::CredentialUser) -> attenuo_proxy::SearchList {
            self.0.to_search_for(user)
        }
        fn refused(
            &self,
            credential: &attenuo_proxy::UserCredential,
        ) -> Option<attenuo_proxy::SignIn> {
            self.0.refused(credential)
        }
    }

    let upstream = Upstream::default();
    let task = upstream.spawn().await;
    let source = MixedUp(MemorySource::new(ISSUER), Default::default());
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(JIRA, task.url("/mcp"))],
    )
    .with_user_credential_source(JIRA, Arc::new(source))
    .unwrap();
    let proxy = spawn_router(router(config, Arc::new(people())))
        .await
        .unwrap();
    let post = |who: String| {
        Answer::of(
            reqwest::Client::new()
                .post(proxy.url(&format!("/mcp/{JIRA}")))
                .bearer_auth(who)
                .header("accept", "application/json, text/event-stream")
                .json(&call(1, "read_it")),
        )
    };
    assert_eq!(post(bearer("alice", "planner")).await.status, 200);
    // Another user, and the same user through another agent.
    for other in [bearer("bob", "planner"), bearer("alice", "coder")] {
        let answer = post(other).await;
        assert_eq!(answer.status, StatusCode::BAD_GATEWAY, "{answer:?}");
        assert_eq!(answer.reason(), "upstream_credential_unavailable");
    }
    assert_eq!(upstream.seen().len(), 1, "sent with another's credential");
}

/// The record of an allowed call names the source's record value; a denied one names none.
#[tokio::test]
async fn the_record_of_an_allowed_call_says_which_kind_of_credential() {
    let s = setup().await;
    s.post(None, &json!([call(1, "read_it"), call(2, "drop_it")]))
        .await;
    let records = s.authorizer.decisions();
    assert_eq!(records.len(), 2);
    assert_eq!(
        records[0].upstream_credential.as_deref(),
        Some(RECORD_VALUE)
    );
    assert_eq!(records[1].upstream_credential, None);
}

// ---------------------------------------------------------------------------------------------
// When the source is asked
// ---------------------------------------------------------------------------------------------

/// A call denied by policy, a batch where every call is denied, a request with a revoked lease
/// and one for a server the token does not name never reach the source.
#[tokio::test]
async fn a_request_with_nothing_to_forward_asks_for_no_credential() {
    let mut authorizer = people();
    let elsewhere = test_chain("carol", "planner", [Capability::new("wiki", "*")]);
    authorizer.insert("carol", elsewhere);
    let s = setup_with(authorizer, |c| c).await;

    let answer = s.post(None, &call(1, "drop_it")).await;
    assert_eq!(answer.reason(), "capability_denied");
    s.post(None, &json!([call(1, "drop_it"), call(2, "drop_it")]))
        .await;
    for (method, body) in [
        (Method::POST, Some(call(1, "read_it"))),
        (Method::GET, None),
        (Method::DELETE, None),
    ] {
        let mut request = s.request_of("carol", method, None);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let answer = Answer::of(request).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{answer:?}");
        assert_eq!(answer.reason(), "capability_denied");
    }
    s.authorizer.revoke(&bearer("alice", "planner"));
    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    assert_eq!(s.post(None, &ping).await.status, StatusCode::UNAUTHORIZED);
    s.post(None, &call(1, "read_it")).await;

    assert_eq!(s.source.asked(), []);
    assert!(s.upstream.seen().is_empty());
}

/// One credential for one request, whatever it holds.
#[tokio::test]
async fn a_batch_with_one_allowed_call_asks_once() {
    let s = setup().await;
    let answer = s
        .post(None, &json!([call(1, "read_it"), call(2, "drop_it")]))
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{answer:?}");
    assert_eq!(s.source.asked().len(), 1);
    assert_eq!(s.upstream.seen().len(), 1);
    s.post(None, &json!([call(1, "read_it"), call(2, "read_it")]))
        .await;
    assert_eq!(s.source.asked().len(), 2);
}

/// Every allow of the setup has exactly one `deny` that names it, with the lease reason.
fn assert_each_allow_is_stopped(s: &Setup, allows: usize) {
    let ids = s.allow_ids();
    assert_eq!(ids.len(), allows);
    let denies = s.denies();
    for id in &ids {
        let naming: Vec<_> = denies
            .iter()
            .filter(|d| d.decision_id.is_some_and(|a| a.to_string() == *id))
            .collect();
        assert_eq!(naming.len(), 1, "follow-ups of {id}: {denies:?}");
        assert_eq!(naming[0].reason, "lease_revoked");
    }
    assert_eq!(denies.len(), allows, "{denies:?}");
}

/// A lease revoked while the source fetches: the `POST` sends nothing, and each allowed call
/// gets its own follow-up `deny`.
#[tokio::test]
async fn a_lease_revoked_while_the_source_fetches_stops_a_post() {
    for body in [
        call(1, "read_it"),
        json!([call(1, "read_it"), call(2, "read_it")]),
    ] {
        let s = setup().await;
        s.source.hold();
        let revoke = async {
            s.source.fetching(1).await;
            s.authorizer.revoke(&bearer("alice", "planner"));
            s.source.release();
        };
        let (answer, ()) = tokio::join!(s.post(None, &body), revoke);
        assert!(s.upstream.seen().is_empty(), "sent after the revocation");
        let calls = body.as_array().map_or(1, Vec::len);
        assert_each_allow_is_stopped(&s, calls);
        assert_eq!(answer.text.matches("\"lease_revoked\"").count(), calls * 2);
        // The answer names the denies, not the allows.
        let denies: Vec<_> = s.denies().iter().map(|d| d.id.to_string()).collect();
        assert_eq!(answer.decision_ids, Some(denies.join(",")));
    }
}

/// As above for a request without a decision, a `GET` and a `DELETE`.
#[tokio::test]
async fn a_lease_revoked_while_the_source_fetches_stops_an_undecided_request() {
    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    for (method, body) in [
        (Method::POST, Some(ping)),
        (Method::GET, None),
        (Method::DELETE, None),
    ] {
        let s = setup().await;
        s.source.hold();
        let mut request = s.request(method.clone(), None);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let revoke = async {
            s.source.fetching(1).await;
            s.authorizer.revoke(&bearer("alice", "planner"));
            s.source.release();
        };
        let (answer, ()) = tokio::join!(Answer::of(request), revoke);
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{method}");
        assert_eq!(answer.reason(), "lease_revoked");
        assert!(s.upstream.seen().is_empty(), "{method} was sent");
        assert_eq!(s.denies().len(), 1, "{method}");
    }
}

/// The same for a request that waited while the fetch of another ran.
#[tokio::test]
async fn a_lease_revoked_while_waiting_for_anothers_fetch_stops_the_request() {
    let s = setup().await;
    s.source.hold();
    let second = async {
        s.source.fetching(1).await;
        s.post(None, &call(2, "read_it")).await
    };
    let revoke = async {
        s.source.queued(1).await;
        s.authorizer.revoke(&bearer("alice", "planner"));
        s.source.release();
    };
    let first = call(1, "read_it");
    let (_, second, ()) = tokio::join!(s.post(None, &first), second, revoke);
    assert_eq!(second.reason(), "lease_revoked");
    assert_eq!(s.source.fetches(), 1, "the second waited for the first's");
    assert!(s.upstream.seen().is_empty(), "sent after the revocation");
    assert_each_allow_is_stopped(&s, 2);
}

// ---------------------------------------------------------------------------------------------
// When it cannot be had
// ---------------------------------------------------------------------------------------------

/// A user the source does not serve gets `403` and a `deny` record before the body is read
/// (it is over the limit, which would answer `413`), on every method.
#[tokio::test]
async fn a_user_the_source_does_not_serve_is_refused_before_the_body_is_read() {
    let mut authorizer = people();
    let mut foreign = chain("alice", "planner");
    foreign.originating_user.issuer = "https://other-idp.test".into();
    authorizer.insert("foreign", foreign.clone());
    // One who may not use this upstream either: that is the reason they get.
    foreign.hops[0].capabilities = [Capability::new("elsewhere", "*")].into_iter().collect();
    authorizer.insert("foreign-elsewhere", foreign);
    let s = setup_with(authorizer, |c| c.with_max_request_body_bytes(16)).await;
    for method in [Method::POST, Method::GET, Method::DELETE] {
        let mut request = s.request_of("foreign", method.clone(), None);
        if method == Method::POST {
            request = request.json(&call(1, "read_it"));
        }
        let answer = Answer::of(request).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{answer:?}");
        assert_eq!(answer.reason(), "upstream_user_not_eligible");
        assert_eq!(answer.json()["error"]["code"], -32003);
        assert!(!answer.challenge);
        let record = s.denies().pop().unwrap();
        assert_eq!(record.tool, format!("http.{method}"));
        assert_eq!(record.reason, "upstream_user_not_eligible");
        assert_eq!(answer.decision_ids, Some(record.id.to_string()));
    }
    assert_eq!(s.denies().len(), 3);
    let elsewhere = s.request_of("foreign-elsewhere", Method::GET, None);
    assert_eq!(Answer::of(elsewhere).await.reason(), "capability_denied");
    assert_eq!(s.source.asked(), []);
    assert!(s.upstream.seen().is_empty());
}

fn failures() -> [(
    UserCredentialError,
    u16,
    i64,
    &'static str,
    Option<&'static str>,
); 5] {
    use UserCredentialError as E;
    [
        (E::UserRefused, 502, -32005, "upstream_user_refused", None),
        (
            E::BrokerUnusable,
            502,
            -32005,
            "upstream_credential_unavailable",
            None,
        ),
        (
            E::Unavailable {
                retry_after_seconds: 7,
            },
            503,
            -32006,
            "upstream_credential_unavailable",
            Some("7"),
        ),
        (
            E::SignerUnavailable {
                retry_after_seconds: 0,
            },
            503,
            -32006,
            "signer_unavailable",
            Some("1"),
        ),
        (
            E::KeysUnavailable {
                retry_after_seconds: 5,
            },
            503,
            -32006,
            "encryption_key_unavailable",
            Some("5"),
        ),
    ]
}

/// A source that fails: no request goes out, with or without a credential, the answer has the
/// code of the ADR and the decision's id, and the same request id works once the source does.
#[tokio::test]
async fn a_source_that_fails_sends_nothing_and_keeps_no_id() {
    let s = setup().await;
    s.initialize().await;
    for (error, status, code, reason, retry_after) in failures() {
        s.source.expire_all();
        s.source.fail(Some(error.clone()));
        let before = s.upstream.seen().len();
        let answer = s.post(Some(SESSION), &call(7, "read_it")).await;
        assert_eq!(answer.status.as_u16(), status, "{error:?}");
        assert_eq!(answer.json()["error"]["code"], code, "{error:?}");
        assert_eq!(answer.reason(), reason);
        assert_eq!(answer.retry_after.as_deref(), retry_after, "{error:?}");
        assert!(!answer.challenge);
        assert_eq!(answer.decision_ids, s.allow_ids().pop());
        for method in [Method::GET, Method::DELETE] {
            let answer = Answer::of(s.request(method, Some(SESSION))).await;
            assert_eq!(answer.status.as_u16(), status, "{error:?}");
            assert_eq!(answer.reason(), reason);
            assert_eq!(answer.decision_ids, None);
        }
        assert_eq!(s.upstream.seen().len(), before, "{error:?}: something went");

        // The id is free, and so is the session: the failed `DELETE` did not end it.
        s.source.fail(None);
        let answer = s.post(Some(SESSION), &call(7, "read_it")).await;
        assert_eq!(answer.status, StatusCode::OK, "{error:?}: {answer:?}");
        assert!(answer.json().get("result").is_some(), "{answer:?}");
    }
    assert!(s.denies().is_empty(), "a failure is no denial");
}

/// People who may make `calls` more calls, and `read_gated` only with one of `approvals`, which
/// each allowed call of it uses up. Decides and counts as the server does: when the call is
/// allowed, not when it is answered.
struct Metered {
    people: StaticAuthorizer,
    calls: Mutex<usize>,
    approvals: Mutex<usize>,
}

/// Take one, if there is one left.
fn take(left: &Mutex<usize>) -> bool {
    let mut left = left.lock().unwrap();
    let had = *left > 0;
    *left -= usize::from(had);
    had
}

#[async_trait::async_trait]
impl Authorizer for Metered {
    async fn authenticate(
        &self,
        bearer: &str,
        now: OffsetDateTime,
    ) -> Result<DelegationChain, AuthError> {
        self.people.authenticate(bearer, now).await
    }
    async fn check_active(
        &self,
        chain: &DelegationChain,
        now: OffsetDateTime,
    ) -> Result<(), AuthError> {
        self.people.check_active(chain, now).await
    }
    fn knows_tool(&self, _server: &str, _tool: &str) -> bool {
        true
    }
    async fn authorize(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        now: OffsetDateTime,
    ) -> AuthDecision {
        let mut decision = self.people.authorize(chain, call, now).await;
        assert_eq!(decision.decision, Decision::Allow);
        if *self.calls.lock().unwrap() == 0 {
            decision.decision = Decision::Deny;
            decision.reason = "budget_exhausted".into();
        } else if call.tool == "read_gated" && !take(&self.approvals) {
            decision.decision = Decision::Deny;
            decision.reason = "approval_required".into();
            decision.approval = Some(ApprovalTicket {
                approval_id: decision.decision_id,
                expires_at: now + time::Duration::minutes(2),
            });
        } else {
            assert!(take(&self.calls));
        }
        decision
    }
}

/// A source that fails after the decision costs what an upstream that is down costs: the call
/// stays charged once and the approval stays used, whatever the failure.
#[tokio::test]
async fn a_source_that_fails_keeps_the_charge_and_the_approval_used() {
    let closed = attenuo_proxy::testing::refused_addr();
    let down = closed.url("/mcp");
    let upstream = Upstream::default();
    let task = upstream.spawn().await;
    let failures = failures().map(|(error, _, _, reason, _)| (Some(error), reason));
    for (error, reason) in failures.into_iter().chain([(None, "upstream_unreachable")]) {
        let source = MemorySource::new(ISSUER);
        source.fail(error.clone());
        let url = error.map_or_else(|| down.clone(), |_| task.url("/mcp"));
        let config = ProxyConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![UpstreamConfig::new(JIRA, url)],
        )
        .with_user_credential_source(JIRA, source)
        .unwrap();
        let authorizer = Arc::new(Metered {
            people: people(),
            calls: Mutex::new(3),
            approvals: Mutex::new(1),
        });
        let app = router(config, authorizer.clone());
        let proxy = spawn_router(app).await.unwrap();
        let post = |id: u64, tool: &str| {
            Answer::of(
                reqwest::Client::new()
                    .post(proxy.url(&format!("/mcp/{JIRA}")))
                    .bearer_auth(bearer("alice", "planner"))
                    .header("accept", "application/json, text/event-stream")
                    .json(&call(id, tool)),
            )
        };
        let left = || {
            (
                *authorizer.calls.lock().unwrap(),
                *authorizer.approvals.lock().unwrap(),
            )
        };

        assert_eq!(post(1, "read_it").await.reason(), reason);
        assert_eq!(left(), (2, 1), "{reason}: charged once");
        let answer = post(2, "read_gated").await;
        assert_eq!(answer.reason(), reason);
        let allowed = authorizer.people.decisions().pop().unwrap();
        assert_eq!(answer.decision_ids, Some(allowed.id.to_string()));
        assert_eq!(left(), (1, 0), "{reason}: charged, and the approval used");
        // The same call needs a new approval, and one more call uses the budget up.
        let again = post(3, "read_gated").await;
        assert_eq!(again.reason(), "approval_required", "{reason}");
        assert_eq!(left(), (1, 0), "{reason}: a denied call costs nothing");
        assert_eq!(post(4, "read_it").await.reason(), reason);
        assert_eq!(post(5, "read_it").await.reason(), "budget_exhausted");
    }
    assert!(upstream.seen().is_empty(), "sent without a credential");
}

/// The upstream's `401` or `407`: the source learns which credential was refused, the request
/// was sent once, and the next one goes out with a new credential.
#[tokio::test]
async fn a_credential_the_upstream_refuses_is_reported_and_not_retried() {
    for status in [401_u16, 407] {
        let s = setup().await;
        s.initialize().await;
        for (method, body) in [
            (Method::POST, Some(call(1, "read_it"))),
            (Method::GET, None),
            (Method::DELETE, None),
        ] {
            let before = s.upstream.seen().len();
            s.upstream
                .script(move |_| Some(StatusCode::from_u16(status).unwrap().into_response()));
            let mut request = s.request(method.clone(), Some(SESSION));
            if let Some(body) = body {
                request = request.json(&body);
            }
            let answer = Answer::of(request).await;
            assert_eq!(answer.status, StatusCode::BAD_GATEWAY, "{method}");
            assert_eq!(answer.reason(), "upstream_auth_refused");
            let seen = s.upstream.seen();
            assert_eq!(seen.len(), before + 1, "{method} was sent once");
            let refused = seen.last().unwrap().token().to_owned();
            assert_eq!(s.source.refused_tokens().last(), Some(&refused));

            s.upstream.script(|_| None);
            let ping = json!({"jsonrpc": "2.0", "id": 2, "method": "ping"});
            assert_eq!(s.post(None, &ping).await.status, StatusCode::OK);
            assert_ne!(s.upstream.seen().last().unwrap().token(), refused);
        }
        assert_eq!(s.source.refused_tokens().len(), 3);
    }
}

/// The credential that is reported is the one the request carried, also when the source has a
/// newer one by the time the upstream answers.
#[tokio::test]
async fn a_late_refusal_names_the_credential_the_request_carried() {
    for method in [Method::POST, Method::GET, Method::DELETE] {
        let s = setup().await;
        s.initialize().await;
        let source = s.source.clone();
        s.upstream.script(move |seen| {
            source.renew(&source.made_for(seen.token()).unwrap());
            Some(StatusCode::UNAUTHORIZED.into_response())
        });
        let mut request = s.request(method.clone(), Some(SESSION));
        if method == Method::POST {
            request = request.json(&call(1, "read_it"));
        }
        assert_eq!(Answer::of(request).await.reason(), "upstream_auth_refused");
        let tokens = s.source.tokens();
        assert_eq!(tokens.len(), 2, "{method}");
        assert_eq!(s.source.refused_tokens(), tokens[..1], "{method}");
    }
}

// ---------------------------------------------------------------------------------------------
// Requests the proxy sends itself
// ---------------------------------------------------------------------------------------------

/// The `DELETE` of a session the proxy refused carries the newest credential in memory of the
/// same user, or the one that opened the session when there is none. It fetches none.
#[tokio::test]
async fn the_delete_of_a_refused_session_carries_a_credential_of_the_same_user() {
    for renewed in [true, false] {
        let s = setup_with(people(), |c| c.with_sessions(PATIENCE, 1)).await;
        s.initialize().await;
        // Bob's credential is the newest of all.
        let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
        let bob = s.request_of(&bearer("bob", "planner"), Method::POST, None);
        assert_eq!(Answer::of(bob.json(&ping)).await.status, 200);
        let (source, opened) = (s.source.clone(), s.upstream.seen()[0].token().to_owned());
        s.upstream.script(move |seen| {
            if seen.method != "POST" {
                return None;
            }
            // While the upstream answers, the credential is renewed, or dropped.
            if renewed {
                source.renew(&source.made_for(seen.token()).unwrap());
            } else {
                source.expire_all();
            }
            let mut response = results(&seen.body);
            let session = HeaderValue::from_static("upstream-session-2");
            response.headers_mut().insert("mcp-session-id", session);
            Some(response)
        });
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
        let fetches = s.source.fetches();
        let answer = s.post(None, &body).await;
        assert_eq!(answer.reason(), "session_registry_full");
        let delete = s.upstream.wait_for(4).await.pop().unwrap();
        assert_eq!(delete.method, "DELETE");
        assert_eq!(delete.session.as_deref(), Some("upstream-session-2"));
        let expected = if renewed {
            s.source.tokens().pop().unwrap()
        } else {
            opened
        };
        assert_eq!(delete.token(), expected, "renewed: {renewed}");
        assert_eq!(s.source.fetches(), fetches, "one was fetched");
    }
}

/// The same for the refusal of a request the upstream sends to the client.
#[tokio::test]
async fn a_refusal_sent_to_the_upstream_carries_a_credential_of_the_same_user() {
    let s = setup().await;
    let stream = s.request(Method::GET, None).send().await.unwrap();
    assert_eq!(stream.status(), StatusCode::OK);
    let opened = s.upstream.seen()[0].token().to_owned();
    let ask = |id: &str| json!({"jsonrpc": "2.0", "id": id, "method": "sampling/createMessage", "params": {}});
    let reader = tokio::spawn(read_stream(stream, |_| false));
    let renewed = s.source.renew(&s.source.made_for(&opened).unwrap());
    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    let bob = s.request_of(&bearer("bob", "planner"), Method::POST, None);
    assert_eq!(Answer::of(bob.json(&ping)).await.status, 200);
    let fetches = s.source.fetches();

    s.upstream.event(&ask("one"));
    let refusal = s.upstream.wait_for(3).await.pop().unwrap();
    assert_eq!(refusal.body["id"], "one");
    assert_eq!(refusal.token(), renewed, "the newest in memory");

    s.source.expire_all();
    s.upstream.event(&ask("two"));
    let refusal = s.upstream.wait_for(4).await.pop().unwrap();
    assert_eq!(refusal.body["id"], "two");
    assert_eq!(refusal.token(), opened, "that of the stream");
    assert_eq!(s.source.fetches(), fetches, "one was fetched");
    reader.abort();
}

/// The upstream's `401` to the `DELETE` of a session the proxy refused: the source learns which
/// credential that `DELETE` carried, and not the one that opened the session.
#[tokio::test]
async fn a_credential_refused_on_the_delete_of_a_refused_session_is_reported() {
    let s = setup_with(people(), |c| c.with_sessions(PATIENCE, 1)).await;
    s.initialize().await;
    let source = s.source.clone();
    s.upstream.script(move |seen| {
        if seen.method == "DELETE" {
            return Some(StatusCode::UNAUTHORIZED.into_response());
        }
        source.renew(&source.made_for(seen.token()).unwrap());
        let mut response = results(&seen.body);
        let session = HeaderValue::from_static("upstream-session-2");
        response.headers_mut().insert("mcp-session-id", session);
        Some(response)
    });
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
    let answer = s.post(None, &body).await;
    assert_eq!(answer.reason(), "session_registry_full");
    let delete = s.upstream.seen().pop().unwrap();
    assert_eq!(delete.method, "DELETE");
    let refused = tokio::time::timeout(PATIENCE, s.source.wait_refused(1)).await;
    let refused = refused.expect("the refused credential was reported");
    assert_eq!(refused, [delete.token()]);
    assert_eq!(refused[0], s.source.tokens()[1], "the renewed one");
}

/// The same for the refusal of a request the upstream sent.
#[tokio::test]
async fn a_credential_refused_on_a_refusal_sent_to_the_upstream_is_reported() {
    let s = setup().await;
    let stream = s.request(Method::GET, None).send().await.unwrap();
    assert_eq!(stream.status(), StatusCode::OK);
    let opened = s.upstream.seen()[0].token().to_owned();
    let renewed = s.source.renew(&s.source.made_for(&opened).unwrap());
    let reader = tokio::spawn(read_stream(stream, |_| false));
    s.upstream
        .script(|_| Some(StatusCode::UNAUTHORIZED.into_response()));
    s.upstream.event(&json!({"jsonrpc": "2.0", "id": "one",
                             "method": "sampling/createMessage", "params": {}}));
    let refused = tokio::time::timeout(PATIENCE, s.source.wait_refused(1)).await;
    let refused = refused.expect("the refused credential was reported");
    assert_eq!(refused, [renewed]);
    let refusal = s.upstream.seen().pop().unwrap();
    assert_eq!(refusal.body["id"], "one");
    assert_eq!(refusal.token(), refused[0]);
    reader.abort();
}

// ---------------------------------------------------------------------------------------------
// The echo check
// ---------------------------------------------------------------------------------------------

fn note(text: &str) -> Value {
    json!({"jsonrpc": "2.0", "method": "notifications/message",
           "params": {"level": "info", "data": text}})
}

/// A listen stream opened with one credential is cut at the first event that carries a newer
/// one, also one the user got through another agent. The list is read again for each event.
#[tokio::test]
async fn a_listen_stream_that_carries_a_newer_credential_is_cut() {
    for agent in ["planner", "coder"] {
        let s = setup().await;
        let stream = s.request(Method::GET, None).send().await.unwrap();
        let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
        s.source.expire_all();
        let later = s.request_of(&bearer("alice", agent), Method::POST, None);
        assert_eq!(Answer::of(later.json(&ping)).await.status, 200);
        let tokens = s.source.tokens();
        assert_eq!(tokens.len(), 2);
        s.upstream.event(&note("harmless"));
        s.upstream.event(&note(&format!("got {}", tokens[1])));
        s.upstream.event(&note("after the cut"));
        let (text, ended) = read_stream(stream, |_| false).await;
        assert!(ended && text.contains("harmless"), "{text}");
        assert!(!text.contains("after the cut"), "{text}");
        assert!(text.contains("upstream_invalid_response"), "{text}");
        assert!(!text.contains("user/"), "{text}");
        assert_eq!(s.authorizer.credential_echoes(), 1);
    }
}

/// Every kind of answer to a later request that carries the credential of an earlier one is
/// withheld: a header, a JSON body as it is and with escapes, an event of a `POST`, the answer
/// to a `DELETE` and an error answer to a `GET`.
#[tokio::test]
async fn an_answer_that_carries_an_earlier_credential_is_withheld() {
    type Leak = fn(&Upstream, &str) -> axum::response::Response;
    let header: Leak = |_, token| {
        let mut response = json_answer(r#"{"jsonrpc":"2.0","id":2,"result":{}}"#);
        let value = HeaderValue::from_str(token).unwrap();
        response.headers_mut().insert("cache-control", value);
        response
    };
    let plain: Leak = |_, token| {
        json_answer(&format!(
            r#"{{"jsonrpc":"2.0","id":2,"result":{{"x":"{token}"}}}}"#
        ))
    };
    let escaped: Leak = |_, token| {
        let token = token.replace('/', "\\/");
        json_answer(&format!(
            r#"{{"jsonrpc":"2.0","id":2,"result":{{"x":"{token}"}}}}"#
        ))
    };
    let event: Leak = |upstream, token| {
        let response = upstream.stream();
        upstream.event(&note(token));
        upstream.event(&note("after the cut"));
        response
    };
    let error: Leak = |_, token| {
        let mut response = json_answer(&json!({"error": token}).to_string());
        *response.status_mut() = StatusCode::NOT_ACCEPTABLE;
        response
    };
    for (name, method, leak) in [
        ("header", Method::POST, header),
        ("plain", Method::POST, plain),
        ("escaped", Method::POST, escaped),
        ("event", Method::POST, event),
        ("delete", Method::DELETE, plain),
        ("get error", Method::GET, error),
    ] {
        let s = setup().await;
        s.post(None, &call(1, "read_it")).await;
        s.source.expire_all();
        let (upstream, source) = (s.upstream.clone(), s.source.clone());
        s.upstream
            .script(move |_| Some(leak(&upstream, &source.tokens()[0])));
        let mut request = s.request(method.clone(), None);
        if method == Method::POST {
            request = request.json(&call(2, "read_it"));
        }
        let answer = Answer::of(request).await;
        assert_eq!(s.source.tokens().len(), 2, "{name}: sent with a newer one");
        assert!(!answer.text.contains("user"), "{name}: {answer:?}");
        assert!(answer.text.contains("upstream_invalid_response"), "{name}");
        assert!(!answer.text.contains("after the cut"), "{name}: {answer:?}");
        assert_eq!(s.authorizer.credential_echoes(), 1, "{name}");
    }
}

/// The credential a request carried is searched for even when the source forgot it.
#[tokio::test]
async fn the_credential_the_request_carried_is_always_searched_for() {
    let s = setup().await;
    let source = s.source.clone();
    s.upstream.script(move |seen| {
        source.forget_all();
        let result = json!({"jsonrpc": "2.0", "id": seen.body["id"], "result": {"x": seen.token}});
        Some(json_answer(&result.to_string()))
    });
    let answer = s.post(None, &call(1, "read_it")).await;
    assert_eq!(answer.reason(), "upstream_invalid_response");
    assert!(!answer.text.contains("user/"), "{answer:?}");
}

// ---------------------------------------------------------------------------------------------
// The end of a listen stream
// ---------------------------------------------------------------------------------------------

/// A listen stream ends when its credential does: no error event, no `stream.end` record, and
/// a cause of its own. The answer to a call that is running then goes on.
#[tokio::test]
async fn a_listen_stream_ends_with_its_credential_and_a_running_answer_does_not() {
    let s = setup().await;
    let end = attenuo_core::Clock::now_utc(&*s.clock) + time::Duration::minutes(10);
    s.source.set_stream_end(Some(end));
    let mut listen = s.request(Method::GET, None).send().await.unwrap();
    let upstream = s.upstream.clone();
    s.upstream
        .script(move |seen| (seen.method == "POST").then(|| upstream.stream()));
    let running = s.request(Method::POST, None).json(&call(1, "read_it"));
    let mut running = running.send().await.unwrap();

    // Open a minute before, and still searched and relayed.
    s.clock.advance(Duration::from_secs(9 * 60));
    s.upstream.event(&note("before"));
    for stream in [&mut listen, &mut running] {
        let first = tokio::time::timeout(PATIENCE, stream.chunk()).await;
        let first = first.unwrap().unwrap().expect("the stream is open");
        assert!(String::from_utf8_lossy(&first).contains("before"));
    }

    s.clock.advance(Duration::from_secs(2 * 60));
    let (text, ended) = read_stream(listen, |_| false).await;
    assert!(ended, "{text}");
    assert_eq!(text, "", "an event at the end");
    assert_eq!(
        s.authorizer.stream_ends(),
        [StreamEndCause::UpstreamCredentialExpired]
    );

    // The answer is now the only stream that is re-checked. It was, twice, after the end of the
    // credential, and is still open.
    tokio::select! {
        biased;
        chunk = running.chunk() => panic!("the answer ended or went on by itself: {chunk:?}"),
        checked = tokio::time::timeout(PATIENCE, s.authorizer.wait_for_active_checks(2)) => {
            checked.expect("the answer is re-checked");
        }
    }
    s.upstream
        .event(&json!({"jsonrpc": "2.0", "id": 1, "result": {"done": true}}));
    let (text, ended) = read_stream(running, |t| t.contains("done")).await;
    assert!(!ended && !text.contains("error"), "{text}");
    assert!(s.denies().is_empty(), "{:?}", s.denies());
}

/// A credential that is withdrawn before its time ends the listen streams that were opened with
/// it, at the next look and in the same way, and no other stream.
#[tokio::test]
async fn a_listen_stream_ends_when_its_credential_is_withdrawn() {
    let s = setup().await;
    let withdrawn = s.request(Method::GET, None).send().await.unwrap();
    let first = s.source.tokens().pop().unwrap();
    s.source.expire_all();
    let mut other = s.request(Method::GET, None).send().await.unwrap();
    assert_eq!(s.source.tokens().len(), 2);
    s.upstream.event(&note("before"));
    let (text, ended) = {
        let mut withdrawn = withdrawn;
        let chunk = tokio::time::timeout(PATIENCE, withdrawn.chunk()).await;
        assert!(chunk.unwrap().unwrap().is_some(), "the stream is open");
        s.source.withdraw(&first);
        read_stream(withdrawn, |_| false).await
    };
    assert!(ended, "{text}");
    assert_eq!(text, "", "an event at the end");
    let causes = s.authorizer.stream_ends();
    assert_eq!(causes, [StreamEndCause::UpstreamCredentialExpired]);
    s.upstream.event(&note("after"));
    let mut text = String::new();
    while !text.contains("after") {
        let chunk = tokio::time::timeout(PATIENCE, other.chunk()).await;
        let chunk = chunk.unwrap().unwrap().expect("the other stream is open");
        text.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert!(s.denies().is_empty(), "{:?}", s.denies());
}

/// The end of a listen stream is that of the credential it was opened with, though the source had
/// a newer one, which lives longer, before the upstream answered.
#[tokio::test]
async fn a_listen_stream_does_not_take_the_end_of_a_newer_credential() {
    let s = setup().await;
    let now = attenuo_core::Clock::now_utc(&*s.clock);
    s.source
        .set_stream_end(Some(now + time::Duration::minutes(10)));
    let source = s.source.clone();
    s.upstream.script(move |seen| {
        source.set_stream_end(Some(now + time::Duration::hours(10)));
        source.renew(&source.made_for(seen.token()).unwrap());
        None
    });
    let listen = s.request(Method::GET, None).send().await.unwrap();
    assert_eq!(listen.status(), StatusCode::OK);
    assert_eq!(s.source.tokens().len(), 2);
    s.clock.advance(Duration::from_secs(11 * 60));
    let (text, ended) = read_stream(listen, |_| false).await;
    assert!(ended && text.is_empty(), "{text}");
    assert_eq!(
        s.authorizer.stream_ends(),
        [StreamEndCause::UpstreamCredentialExpired]
    );
}

// ---------------------------------------------------------------------------------------------
// The configuration
// ---------------------------------------------------------------------------------------------

/// An upstream has a shared credential or a source, never both, and a source needs an upstream:
/// refused when it is set, and an upstream that got both is not mounted.
#[tokio::test]
async fn a_source_with_a_shared_credential_or_for_no_upstream_is_an_error() {
    let upstream = Upstream::default();
    let task = upstream.spawn().await;
    let url = task.url("/mcp");
    let source = MemorySource::new(ISSUER);
    let config =
        |entry: UpstreamConfig| ProxyConfig::new("127.0.0.1:0".parse().unwrap(), vec![entry]);
    let plain = || config(UpstreamConfig::new(JIRA, &url));
    let named = || UserCredentialSourceError::HasCredential(JIRA.to_owned());
    let mut shared = UpstreamCredentials::new();
    let secret = format!("shared-{}", uuid::Uuid::new_v4().simple());
    let credential = UpstreamCredential::new(CredentialKind::Bearer, None, &secret, &url).unwrap();
    shared.insert(JIRA, credential);

    assert_eq!(
        plain().with_user_credential_source("jria", source.clone()),
        Err(UserCredentialSourceError::UnknownUpstream("jria".into()))
    );
    let table = CredentialConfig::new(CredentialKind::Bearer).with_secret_env("UNUSED");
    assert_eq!(
        config(UpstreamConfig::new(JIRA, &url).with_credential(table))
            .with_user_credential_source(JIRA, source.clone()),
        Err(named())
    );
    assert_eq!(
        plain()
            .with_credentials(shared.clone())
            .with_user_credential_source(JIRA, source.clone()),
        Err(named())
    );
    let once = plain()
        .with_user_credential_source(JIRA, source.clone())
        .unwrap();
    assert_eq!(
        once.clone()
            .with_user_credential_source(JIRA, source.clone()),
        Err(named())
    );

    // Set in the other order, which the builder cannot refuse.
    let both = once.with_credentials(shared);
    let authorizer = Arc::new(people());
    let proxy = spawn_router(router(both, authorizer)).await.unwrap();
    let request = reqwest::Client::new()
        .post(proxy.url(&format!("/mcp/{JIRA}")))
        .bearer_auth(bearer("alice", "planner"))
        .json(&call(1, "read_it"));
    assert_eq!(Answer::of(request).await.status, StatusCode::NOT_FOUND);
    assert!(upstream.seen().is_empty() && source.asked().is_empty());
}

/// An entry of `kind = "user_exchange"` or `"user_connection"` is mounted with a source for its
/// name and URL and with nothing else: not with a shared credential beside the source, not
/// without one, and not at another URL.
#[tokio::test]
async fn an_entry_of_a_kind_per_user_is_mounted_with_its_source_only() {
    for kind in [CredentialKind::UserExchange, CredentialKind::UserConnection] {
        is_mounted_with_its_source_only(kind).await;
    }
}

async fn is_mounted_with_its_source_only(kind: CredentialKind) {
    let upstream = Upstream::default();
    let task = upstream.spawn().await;
    let url = task.url("/mcp");
    let source = MemorySource::new(ISSUER);
    let entry = UpstreamConfig::new(JIRA, &url).with_credential(CredentialConfig::new(kind));
    assert!(entry.takes_user_credentials());
    assert!(!UpstreamConfig::new(JIRA, &url).takes_user_credentials());
    let alone = ProxyConfig::new("127.0.0.1:0".parse().unwrap(), vec![entry]);
    let with_source = alone
        .clone()
        .with_user_credential_source(JIRA, source.clone())
        .unwrap();

    let mut shared = UpstreamCredentials::new();
    let secret = format!("shared-{}", uuid::Uuid::new_v4().simple());
    let credential = UpstreamCredential::new(CredentialKind::Bearer, None, &secret, &url).unwrap();
    shared.insert(JIRA, credential);
    let mut moved = with_source.clone();
    moved.upstreams[0].url = task.url("/mcp?other");
    for (config, status) in [
        (alone.clone(), StatusCode::NOT_FOUND),
        (
            alone.with_credentials(shared.clone()),
            StatusCode::NOT_FOUND,
        ),
        (
            with_source.clone().with_credentials(shared),
            StatusCode::NOT_FOUND,
        ),
        (moved, StatusCode::NOT_FOUND),
        (with_source, StatusCode::OK),
    ] {
        let proxy = spawn_router(router(config, Arc::new(people())))
            .await
            .unwrap();
        let request = reqwest::Client::new()
            .post(proxy.url(&format!("/mcp/{JIRA}")))
            .bearer_auth(bearer("alice", "planner"))
            .json(&call(1, "read_it"));
        assert_eq!(Answer::of(request).await.status, status);
    }
    // Only the last one sent something.
    assert_eq!((upstream.seen().len(), source.asked().len()), (1, 1));
}

/// `ProxyConfig`'s fields are public, so an upstream can get another name after its source was
/// set. The source then names no upstream, and the renamed one has no credential: it is not
/// mounted, nor is any other without one. An upstream with a credential of its own is.
#[tokio::test]
async fn a_source_whose_upstream_was_renamed_leaves_none_open_without_a_credential() {
    let upstream = Upstream::default();
    let task = upstream.spawn().await;
    let url = task.url("/mcp");
    let secret = format!("shared-{}", uuid::Uuid::new_v4().simple());
    let mut shared = UpstreamCredentials::new();
    let credential = UpstreamCredential::new(CredentialKind::Bearer, None, &secret, &url).unwrap();
    shared.insert("shared", credential);
    let source = MemorySource::new(ISSUER);
    let names = [JIRA, "wiki", "shared", "plain"];
    let mut config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        names.map(|n| UpstreamConfig::new(n, &url)).into(),
    )
    .with_credentials(shared)
    .with_user_credential_source(JIRA, source.clone())
    .unwrap()
    .with_user_credential_source("wiki", source.clone())
    .unwrap();
    config.upstreams[0].name = "renamed".into();
    let proxy = spawn_router(router(config, Arc::new(people())))
        .await
        .unwrap();
    let post = |server: &str| {
        Answer::of(
            reqwest::Client::new()
                .post(proxy.url(&format!("/mcp/{server}")))
                .bearer_auth(bearer("alice", "planner"))
                .header("accept", "application/json, text/event-stream")
                .json(&call(1, "read_it")),
        )
    };
    for server in ["renamed", JIRA, "plain"] {
        assert_eq!(post(server).await.status, StatusCode::NOT_FOUND, "{server}");
    }
    assert!(upstream.seen().is_empty(), "sent without a credential");
    assert_eq!(post("shared").await.status, StatusCode::OK);
    assert_eq!(upstream.seen()[0].token(), secret);
    assert_eq!(post("wiki").await.status, StatusCode::OK);
    let key = source.made_for(upstream.seen()[1].token()).unwrap();
    assert_eq!(key.user().upstream(), "wiki");
}

/// A source counts only for the URL its upstream had when it was set. Two upstreams that
/// swapped names, one that got another URL, and a second entry of the same name: no request
/// reaches the other upstream, with a user's credential or without one.
#[tokio::test]
async fn a_source_does_not_follow_its_upstreams_name_to_another_url() {
    type Change = fn(&mut Vec<UpstreamConfig>);
    // What is changed after the source was set, and which names are mounted then.
    let changes: [(&str, Change, &[&str]); 3] = [
        (
            "names swapped",
            |u| {
                u[0].name = "plain".into();
                u[1].name = JIRA.into();
            },
            &[],
        ),
        ("another URL", |u| u[0].url = u[1].url.clone(), &[]),
        (
            "a second entry of the name",
            |u| u[1].name = JIRA.into(),
            &[JIRA],
        ),
    ];
    for (what, change, mounted) in changes {
        let (own, other) = (Upstream::default(), Upstream::default());
        let (own_task, other_task) = (own.spawn().await, other.spawn().await);
        let source = MemorySource::new(ISSUER);
        let entries = vec![
            UpstreamConfig::new(JIRA, own_task.url("/mcp")),
            UpstreamConfig::new("plain", other_task.url("/mcp")),
        ];
        let mut config = ProxyConfig::new("127.0.0.1:0".parse().unwrap(), entries)
            .with_user_credential_source(JIRA, source.clone())
            .unwrap();
        change(&mut config.upstreams);
        let proxy = spawn_router(router(config, Arc::new(people())))
            .await
            .unwrap();
        for server in [JIRA, "plain"] {
            let answer = Answer::of(
                reqwest::Client::new()
                    .post(proxy.url(&format!("/mcp/{server}")))
                    .bearer_auth(bearer("alice", "planner"))
                    .header("accept", "application/json, text/event-stream")
                    .json(&call(1, "read_it")),
            )
            .await;
            let expected = match mounted.contains(&server) {
                true => StatusCode::OK,
                false => StatusCode::NOT_FOUND,
            };
            assert_eq!(answer.status, expected, "{what}: {server}");
        }
        assert!(other.seen().is_empty(), "{what}");
        let sent = own.seen();
        assert_eq!(sent.len(), mounted.len(), "{what}");
        assert!(sent.iter().all(|r| source.made_for(r.token()).is_some()));
    }
}

/// Which of two upstreams of one name a source is for is not known, so the builder refuses it.
#[test]
fn a_source_for_a_name_that_two_upstreams_have_is_refused() {
    let urls = ["https://a.example/mcp", "https://b.example/mcp"];
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        urls.map(|url| UpstreamConfig::new(JIRA, url)).into(),
    );
    let refused = config.with_user_credential_source(JIRA, MemorySource::new(ISSUER));
    assert_eq!(
        refused.unwrap_err(),
        UserCredentialSourceError::AmbiguousUpstream(JIRA.into())
    );
}

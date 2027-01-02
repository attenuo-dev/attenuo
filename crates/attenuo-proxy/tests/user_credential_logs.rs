//! ADR-0046: no log line, answer or `Debug` output holds a user's credential, at the most
//! verbose level of every crate. In its own test binary: a subscriber set for one test does not
//! see the events of callsites that tests on other threads registered first.
//!
//! The same test reads the error lines of a faulty source: one per upstream and minute for a
//! credential made for another user, and one that says why an upstream was not mounted.

mod user_source;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use attenuo_core::{Capability, DelegationChain, ManualClock};
use attenuo_proxy::testing::{spawn_router, test_chain, StaticAuthorizer};
use attenuo_proxy::{
    router, router_with_clock, CredentialKey, CredentialUser, Obtained, ProxyConfig, SearchList,
    SignIn, UpstreamConfig, UserCredential, UserCredentialError, UserCredentialSource,
};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde_json::{json, Value};
use user_source::{json_answer, MemorySource, Upstream, RECORD_VALUE, SESSION};

const SERVER: &str = "jira";
const MIXED: &str = "mixed";

fn call(id: u64, tool: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": tool, "arguments": {}}})
}

/// A `MakeWriter` that appends every log line to a shared buffer.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Answers every question with one credential, whoever it was made for.
struct Mixed(UserCredential);

#[async_trait::async_trait]
impl UserCredentialSource for Mixed {
    fn record_value(&self) -> &'static str {
        RECORD_VALUE
    }
    fn user_key<'c>(&self, _upstream: &str, chain: &'c DelegationChain) -> Option<&'c str> {
        Some(&chain.originating_user.subject)
    }
    async fn credential(&self, _key: &CredentialKey) -> Result<Obtained, UserCredentialError> {
        Ok(Obtained::at_once(self.0.clone()))
    }
    fn newest(&self, _key: &CredentialKey) -> Option<UserCredential> {
        Some(self.0.clone())
    }
    fn to_search_for(&self, _user: &CredentialUser) -> SearchList {
        SearchList::default()
    }
    fn refused(&self, _credential: &UserCredential) -> Option<SignIn> {
        None
    }
}

// One thread, so the proxy, the upstream and the client log where the subscriber is set.
#[tokio::test(flavor = "current_thread")]
async fn no_log_line_holds_a_users_credential_and_a_faulty_source_logs_once() {
    let logs = LogBuf::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let upstream = Upstream::default();
    let task = upstream.spawn().await;
    let url = task.url("/mcp");
    let source = MemorySource::new("https://idp.test");
    let proxy_config = |config: ProxyConfig| {
        config
            .with_user_credential_source(SERVER, source.clone())
            .unwrap()
    };
    let config = |names: &[&str]| {
        let upstreams = names.iter().map(|n| UpstreamConfig::new(*n, &url));
        ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstreams.collect())
    };
    let mut authorizer = StaticAuthorizer::new().with_rechecks_after_append();
    for user in ["alice", "bob"] {
        let chain = test_chain(user, "planner", [Capability::new("*", "read_*")]);
        authorizer.insert(user, chain);
    }
    let authorizer = Arc::new(authorizer);
    let first = router(proxy_config(config(&[SERVER])), authorizer.clone());
    let proxy = spawn_router(first).await.unwrap();
    let client = reqwest::Client::new();
    let post = |url: String, body: Value| {
        client
            .post(url)
            .header("accept", "application/json, text/event-stream")
            .bearer_auth("alice")
            .json(&body)
            .send()
    };
    let mut answers = Vec::new();
    let mut ask = async |url: String, body: Value| {
        let answer = post(url, body).await.unwrap();
        let status = answer.status();
        answers.push(format!("{:?}", answer.headers()));
        answers.push(answer.text().await.unwrap());
        status
    };
    let jira = proxy.url(&format!("/mcp/{SERVER}"));

    // Allowed, denied, and a session that is opened and closed.
    let open = json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}});
    assert_eq!(ask(jira.clone(), open).await, StatusCode::OK);
    assert_eq!(ask(jira.clone(), call(1, "read_it")).await, StatusCode::OK);
    assert_eq!(ask(jira.clone(), call(2, "drop_it")).await, StatusCode::OK);
    let closed = client.delete(&jira).bearer_auth("alice");
    let closed = closed.header("mcp-session-id", SESSION).send().await;
    assert_eq!(closed.unwrap().status(), StatusCode::OK);
    // The upstream sends the credential back, and then refuses it.
    upstream.script(|seen| {
        let text = seen.token.clone()?;
        let id = &seen.body["id"];
        let body = json!({"jsonrpc": "2.0", "id": id, "result": {"text": text}});
        Some(json_answer(&body.to_string()))
    });
    let echoed = ask(jira.clone(), call(3, "read_it")).await;
    assert_eq!(echoed, StatusCode::BAD_GATEWAY);
    upstream.script(|_| Some(StatusCode::UNAUTHORIZED.into_response()));
    let refused = ask(jira.clone(), call(4, "read_it")).await;
    assert_eq!(refused, StatusCode::BAD_GATEWAY);
    assert_eq!(source.refused_tokens().len(), 1);
    // The source fails.
    source.fail(Some(UserCredentialError::UserRefused));
    let failed = ask(jira.clone(), call(5, "read_it")).await;
    assert_eq!(failed, StatusCode::BAD_GATEWAY);
    // A source that answers with a credential of another user.
    let bobs = source.asked()[0].clone();
    let foreign = source.renew(&bobs);
    let foreign_credential = source.newest(&bobs).unwrap();
    let mixed = config(&[MIXED])
        .with_user_credential_source(MIXED, Arc::new(Mixed(foreign_credential.clone())))
        .unwrap();
    let clock = ManualClock::new();
    let mixed = router_with_clock(mixed, authorizer.clone(), clock.clone());
    let mixed = spawn_router(mixed).await.unwrap();
    let before = upstream.seen().len();
    // Three times in a minute, and once after it.
    for (id, later) in [(6, 0), (7, 0), (8, 0), (9, 60)] {
        clock.advance(Duration::from_secs(later));
        let answer = ask(mixed.url(&format!("/mcp/{MIXED}")), call(id, "read_it")).await;
        assert_eq!(answer, StatusCode::BAD_GATEWAY);
    }
    assert_eq!(upstream.seen().len(), before);
    // A source whose upstream got another name.
    let mut renamed = proxy_config(config(&[SERVER]));
    renamed.upstreams[0].name = "renamed".into();
    let _ = router(renamed, authorizer);

    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let lines = |level: &str, needle: &str| -> Vec<&str> {
        let lines = text.lines();
        lines
            .filter(|l| l.contains(level) && l.contains(needle))
            .collect()
    };
    let foreign_lines = lines("ERROR", "a credential made for another user");
    assert_eq!(foreign_lines.len(), 2, "{foreign_lines:?}");
    assert!(foreign_lines[0].contains("suppressed=0"));
    assert!(foreign_lines[1].contains("suppressed=2"));
    assert_eq!(
        lines("DEBUG", "a credential made for another user").len(),
        2
    );
    let orphan = lines(
        "ERROR",
        "a user credential source was set for a name and URL that no upstream has; ",
    );
    assert!(
        orphan.len() == 1 && orphan[0].contains(SERVER),
        "{orphan:?}"
    );
    let not_mounted = lines("ERROR", "it may be this one; not mounted");
    assert!(
        not_mounted.len() == 1 && not_mounted[0].contains("renamed"),
        "{not_mounted:?}"
    );
    assert!(text.contains("request authorized"), "{text}");
    let debug = format!(
        "{foreign_credential:?} {:?} {:?}",
        proxy_config(config(&[SERVER])),
        source.to_search_for(bobs.user()),
    );
    let tokens = source.tokens();
    assert!(tokens.contains(&foreign) && tokens.len() >= 2);
    for token in tokens {
        // Also without the part before the slash, which JSON may write in another way.
        let secret = token.rsplit('/').next().unwrap();
        assert!(!text.contains(secret), "in the log: {text}");
        assert!(!debug.contains(secret), "in Debug: {debug}");
        for answer in &answers {
            assert!(!answer.contains(secret), "in an answer: {answer}");
        }
    }
}

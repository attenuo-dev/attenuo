//! The client against a token endpoint on loopback. The clock of each test stands still and
//! moves only when the test says so ([`Clock`]).

use std::sync::{Arc, Mutex};

use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::time::Instant;

use super::*;
use crate::idp::jwks::with_egress;
use crate::tenancy::egress::{Egress, EgressAllow};

/// Holds the clock of tokio still. Without this a paused clock runs ahead whenever nothing is
/// left to do but wait for a socket.
struct Clock(Option<std::sync::mpsc::Sender<()>>);

impl Clock {
    fn stopped() -> Self {
        tokio::time::pause();
        let mut clock = Self(None);
        clock.stop();
        clock
    }

    fn stop(&mut self) {
        let (keep, wait) = std::sync::mpsc::channel::<()>();
        // The clock does not run ahead while a blocking task runs.
        tokio::task::spawn_blocking(move || {
            let _ = wait.recv();
        });
        self.0 = Some(keep);
    }

    /// From now on the clock goes at once to the next time anything waits for.
    fn run_ahead(&mut self) {
        self.0 = None;
    }
}

/// Everything the test logged, at every level, by every crate.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    fn start() -> (Self, tracing::subscriber::DefaultGuard) {
        // A subscriber that lives as long as the process keeps every line on, whichever thread
        // reaches it first.
        static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
        let logs = Self::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        (logs, tracing::subscriber::set_default(subscriber))
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    /// The lines this module wrote since the last call, warnings and errors only.
    fn lines(&self) -> Vec<String> {
        let text = std::mem::take(&mut *self.0.lock().unwrap());
        String::from_utf8(text)
            .unwrap()
            .lines()
            .filter(|l| l.contains("user_exchange") && (l.contains("WARN") || l.contains("ERROR")))
            .map(str::to_owned)
            .collect()
    }
}

/// What the endpoint got.
#[derive(Debug)]
struct Got {
    method: String,
    uri: String,
    headers: axum::http::HeaderMap,
    fields: Vec<(String, String)>,
}

impl Got {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|v| v.to_str().unwrap())
    }
}

/// A token endpoint that keeps what it got and gives the answer it was told to.
#[derive(Clone)]
struct Endpoint {
    url: String,
    got: Arc<Mutex<Vec<Got>>>,
    answer: Arc<Mutex<Answer>>,
}

type Answer = Box<dyn Fn() -> Response + Send>;

impl Endpoint {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let it = Self {
            url: format!("http://{}/token", listener.local_addr().unwrap()),
            got: Arc::default(),
            answer: Arc::new(Mutex::new(Box::new(|| token(&good())))),
        };
        let state = it.clone();
        let app = axum::Router::new().fallback(move |request: Request| async move {
            let (head, body) = request.into_parts();
            let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            state.got.lock().unwrap().push(Got {
                method: head.method.to_string(),
                uri: head.uri.to_string(),
                headers: head.headers,
                fields: form_urlencoded::parse(&body).into_owned().collect(),
            });
            let answer = state.answer.lock().unwrap();
            answer()
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        it
    }

    fn answers(&self, answer: impl Fn() -> Response + Send + 'static) {
        *self.answer.lock().unwrap() = Box::new(answer);
    }

    /// The one request since the last call.
    fn one(&self) -> Got {
        let mut got = std::mem::take(&mut *self.got.lock().unwrap());
        assert_eq!(got.len(), 1, "{got:?}");
        got.pop().unwrap()
    }

    fn requests(&self) -> usize {
        self.got.lock().unwrap().len()
    }
}

/// A server that reads one request from each connection, answers with `answer` byte for byte,
/// and then closes the connection, or keeps it open. The [`Notify`] says that it answered. A
/// connection that sends no whole request is dropped, and the server goes on: its port may have
/// been another test's a moment ago, and a late connect of that test must not end this one.
async fn raw(answer: &'static [u8], close: bool) -> (String, Arc<Notify>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/token", listener.local_addr().unwrap());
    let answered = Arc::new(Notify::new());
    let told = answered.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let told = told.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                while !request.ends_with(b"=jira.read") {
                    let mut chunk = [0; 4096];
                    match stream.read(&mut chunk).await {
                        Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                stream.write_all(answer).await.unwrap();
                told.notify_one();
                if !close {
                    std::future::pending::<()>().await;
                }
            });
        }
    });
    (url, answered)
}

// Made when the test runs, so that no text here looks like a secret.
fn secret() -> String {
    format!("p+/ %&=:~~~???{}", "Zq7".repeat(8))
}

fn token_text() -> String {
    "tok-".repeat(10)
}

fn signature() -> String {
    (0..86)
        .map(|i| char::from(b"AbCdEfGhIjKlMnOpQrStUvWxYz-_0123456789"[i * 7 % 38]))
        .collect()
}

fn statement() -> String {
    let part = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
    format!(
        "{}.{}.{}",
        part(json!({"alg": "EdDSA"})),
        part(json!({"sub": "1001"})),
        signature()
    )
}

fn good() -> Value {
    json!({
        "access_token": token_text(), "token_type": "Bearer", "expires_in": 3600,
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
    })
}

/// [`good`] with one member changed, or taken out with `None`.
fn with(member: &str, value: Option<Value>) -> Value {
    let mut answer = good();
    let members = answer.as_object_mut().unwrap();
    match value {
        Some(value) => members.insert(member.to_owned(), value),
        None => members.remove(member),
    };
    answer
}

fn token(answer: &Value) -> Response {
    body(200, answer.to_string())
}

fn body(status: u16, text: String) -> Response {
    (StatusCode::from_u16(status).unwrap(), text).into_response()
}

fn entry(url: &str, grant: &str, auth: &str) -> TokenBroker {
    serde_json::from_value(json!({
        "name": "corp", "token_url": url, "grant": grant,
        "assertion_audience": "https://sso.test", "idp": "https://idp.test",
        "client_id": "attenuo proxy:1", "client_auth": auth, "client_secret_path": "unused",
    }))
    .unwrap()
}

fn client_of(broker: &TokenBroker) -> BrokerClient {
    BrokerClient::new(broker, Zeroizing::new(secret())).unwrap()
}

fn client(url: &str, grant: &str) -> BrokerClient {
    client_of(&entry(url, grant, "client_secret_basic"))
}

/// What `make` makes, on the server's own account and for a tenant that may connect to this
/// machine.
fn for_both<T>(make: impl Fn() -> T) -> [T; 2] {
    let allow = ["127.0.0.0/8".to_owned(), "localhost".to_owned()];
    let egress = Egress::new(EgressAllow::parse(&allow).unwrap());
    [make(), with_egress(&egress, "acme", &make)]
}

fn target(scope: Option<&str>) -> Target {
    Target {
        upstream: "jira".to_owned(),
        audience: None,
        resource: None,
        scope: scope.map(str::to_owned),
    }
}

async fn ask(client: &BrokerClient) -> Result<Fetched, FetchError> {
    client.fetch(&statement(), &target(Some("jira.read"))).await
}

/// Every field, for both grants and both ways to authenticate, and that there is no other.
#[tokio::test]
async fn a_request_has_the_fields_of_its_grant_and_no_others() {
    let _clock = Clock::stopped();
    let endpoint = Endpoint::start().await;
    let all = Target {
        upstream: "jira".to_owned(),
        audience: Some("https://jira.test/a?b=c&d".to_owned()),
        resource: Some("https://jira.test/mcp".to_owned()),
        scope: Some("jira.read jira.write".to_owned()),
    };
    let no_audience = Target {
        audience: None,
        ..all.clone()
    };
    let scope_only = target(Some("jira.read"));
    let statement = statement();
    let exchange = |kind: &'static str| {
        vec![
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", statement.as_str()),
            ("subject_token_type", kind),
            (
                "requested_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
        ]
    };
    let bearer = vec![
        ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
        ("assertion", statement.as_str()),
    ];
    let jwt = "urn:ietf:params:oauth:token-type:jwt";
    let own = "https://corp.test/token-types/user";
    for (grant, kind, target, first) in [
        ("token_exchange", None, &all, exchange(jwt)),
        ("token_exchange", Some(own), &all, exchange(own)),
        ("token_exchange", None, &scope_only, exchange(jwt)),
        ("jwt_bearer", None, &no_audience, bearer.clone()),
        ("jwt_bearer", None, &scope_only, bearer),
    ] {
        for auth in ["client_secret_basic", "client_secret_post"] {
            let mut entry = entry(&endpoint.url, grant, auth);
            entry.subject_token_type = kind.map(str::to_owned);
            let client = client_of(&entry);
            client.fetch(&statement, target).await.unwrap();

            let got = endpoint.one();
            assert_eq!((got.method.as_str(), got.uri.as_str()), ("POST", "/token"));
            assert_eq!(got.header("accept"), Some("application/json"));
            assert_eq!(
                got.header("content-type"),
                Some("application/x-www-form-urlencoded")
            );
            let secret = secret();
            let mut want = first.clone();
            for (name, value) in [
                ("audience", &target.audience),
                ("resource", &target.resource),
                ("scope", &target.scope),
            ] {
                want.extend(value.as_deref().map(|v| (name, v)));
            }
            if auth == "client_secret_post" {
                assert_eq!(got.header("authorization"), None);
                want.push(("client_id", "attenuo proxy:1"));
                want.push(("client_secret", secret.as_str()));
            } else {
                // Both parts form-encoded, so that the `:` between them is the only one.
                let encoded = format!("p%2B%2F+%25%26%3D%3A%7E%7E%7E%3F%3F%3F{}", "Zq7".repeat(8));
                let basic = STANDARD.encode(format!("attenuo+proxy%3A1:{encoded}"));
                assert_eq!(
                    got.header("authorization"),
                    Some(format!("Basic {basic}").as_str())
                );
                assert!(client.authorization.as_ref().unwrap().is_sensitive());
            }
            let want: Vec<(String, String)> = want
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
            assert_eq!(got.fields, want, "{grant} {auth}");
        }
    }
}

/// The target is what the upstream's entry says, and an `audience` that the grant cannot carry
/// is not dropped in silence.
#[tokio::test]
async fn a_target_is_that_of_the_entry_and_is_asked_for_whole() {
    let _clock = Clock::stopped();
    let credential: CredentialConfig = serde_json::from_value(json!({
        "kind": "user_exchange", "broker": "corp", "scope": "s", "resource": "https://r.test",
        "audience": "a",
    }))
    .unwrap();
    let all = Target::of("jira", &credential);
    assert_eq!(all.upstream, "jira");
    assert_eq!(all.scope.as_deref(), Some("s"));
    assert_eq!(all.resource.as_deref(), Some("https://r.test"));
    assert_eq!(all.audience.as_deref(), Some("a"));

    let (logs, _guard) = Logs::start();
    let endpoint = Endpoint::start().await;
    let client = client(&endpoint.url, "jwt_bearer");
    let refused = client.fetch("s.t.u", &all).await;
    assert_eq!(refused.unwrap_err(), FetchError::Unusable);
    assert_eq!(endpoint.requests(), 0);
    assert!(logs.lines()[0].contains("has no field for the entry's audience"));
}

/// Every rule of the ADR about a `200` answer: which one passes, and by which rule it is
/// refused, in one log line that has no part of the answer.
#[tokio::test]
async fn an_answer_is_read_strictly_and_the_log_names_the_rule() {
    let _clock = Clock::stopped();
    let (logs, _guard) = Logs::start();
    let endpoint = Endpoint::start().await;
    let long = |n: usize| json!("t".repeat(n));
    let raw = |text: &str| text.to_owned();
    let twice = |member: &str, value: &str| {
        let answer = good().to_string();
        format!("{},{member}:{value}}}", answer.strip_suffix('}').unwrap())
    };
    let hour = Some(3600);

    for (text, life) in [
        (good().to_string(), hour),
        (with("token_type", Some(json!("bEARER"))).to_string(), hour),
        (with("access_token", Some(long(16_384))).to_string(), hour),
        (with("access_token", Some(long(16))).to_string(), hour),
        (
            with("access_token", Some(json!("aZ09-._~+/tok-tok=="))).to_string(),
            hour,
        ),
        (with("expires_in", None).to_string(), None),
        (with("expires_in", Some(json!(30))).to_string(), Some(30)),
        (with("expires_in", Some(json!(90.0))).to_string(), Some(90)),
        (good().to_string().replace("3600", "3.6e3"), hour),
        // More than a year is a year.
        (
            with("expires_in", Some(json!(u64::MAX))).to_string(),
            Some(31_536_000),
        ),
        (
            good().to_string().replace("3600", "1e300"),
            Some(31_536_000),
        ),
        (format!("\n {}\n", good()), hour),
        // Members that do not count, in any number and form.
        (twice("\"refresh_token\"", "null"), hour),
        (twice("\"x\"", "[1,{}],\"x\":2"), hour),
    ] {
        endpoint.answers(move || body(200, text.clone()));
        let fetched = ask(&client(&endpoint.url, "token_exchange")).await.unwrap();
        assert_eq!(fetched.expires_in.map(|d| d.as_secs()), life);
        assert_eq!(logs.lines(), Vec::<String>::new());
    }

    let visible = "access_token is not 16 to 16384 characters of a bearer token (letters, digits \
                   and -._~+/, with = only at the end)";
    let not_whole = "expires_in is not a whole number of seconds";
    let short = "expires_in is below 30 seconds";
    let not_json = "the answer is not JSON";
    let no_object = "the answer is not a JSON object";
    let double = "the answer has a member twice";
    let type_rule = "issued_token_type is not the type of an access token";
    let changed = |member: &str, value: Value| with(member, Some(value)).to_string();
    let without = |member: &str| with(member, None).to_string();
    for (text, rule) in [
        (raw(""), no_object),
        (raw("access_token=abcdefghijklmnopqrst"), no_object),
        (
            json!([token_text(), "Bearer", null, 3600]).to_string(),
            no_object,
        ),
        (format!("[{}]", good()), no_object),
        (good().to_string().replace("3600", "1e999"), not_json),
        (format!("{}x", good()), not_json),
        (good().to_string().replace('}', ""), not_json),
        (
            twice("\"access_token\"", "\"abcdefghijklmnopqrst\""),
            double,
        ),
        (
            twice("\"access\\u005ftoken\"", "\"abcdefghijklmnopqrst\""),
            double,
        ),
        (twice("\"token_type\"", "\"Bearer\""), double),
        (twice("\"issued_token_type\"", "null"), double),
        (twice("\"expires_in\"", "3600"), double),
        (twice("\"scope\"", "\"a\",\"scope\":\"a\""), double),
        (without("access_token"), "the answer has no access_token"),
        (
            changed("access_token", json!(null)),
            "access_token is not a string",
        ),
        (
            changed("access_token", json!([token_text()])),
            "access_token is not a string",
        ),
        (changed("access_token", long(15)), visible),
        (changed("access_token", long(16_385)), visible),
        (
            changed("access_token", json!("tok tok tok tok tok tok")),
            visible,
        ),
        (
            changed("access_token", json!("tok-tok-tok-tok-tok\n")),
            visible,
        ),
        (
            changed("access_token", json!("tok-tok\"tok-tok-tok")),
            visible,
        ),
        (
            changed("access_token", json!("tok-tok\\tok-tok-tok")),
            visible,
        ),
        (
            changed("access_token", json!("tok-tok=tok-tok-tok")),
            visible,
        ),
        (
            changed("access_token", json!("tok-tok-tok-tok-tok\u{e9}")),
            visible,
        ),
        (without("token_type"), "token_type is not Bearer"),
        (
            changed("token_type", json!("DPoP")),
            "token_type is not Bearer",
        ),
        (
            changed("token_type", json!("Bearer ")),
            "token_type is not Bearer",
        ),
        (
            changed("token_type", json!(["Bearer"])),
            "token_type is not Bearer",
        ),
        (without("issued_token_type"), type_rule),
        (
            changed(
                "issued_token_type",
                json!("urn:ietf:params:oauth:token-type:jwt"),
            ),
            type_rule,
        ),
        (changed("issued_token_type", json!(null)), type_rule),
        (changed("expires_in", json!(29)), short),
        (changed("expires_in", json!(0)), short),
        (changed("expires_in", json!(-1)), not_whole),
        (changed("expires_in", json!(-3600.0)), not_whole),
        (changed("expires_in", json!(3600.5)), not_whole),
        (changed("expires_in", json!("3600")), not_whole),
        (changed("expires_in", json!(null)), not_whole),
        (changed("expires_in", json!(true)), not_whole),
        (changed("expires_in", json!([3600])), not_whole),
        (
            changed("scope", json!(["jira.read"])),
            "scope is not a string",
        ),
        (changed("scope", json!(null)), "scope is not a string"),
    ] {
        let sent = text.clone();
        endpoint.answers(move || body(200, sent.clone()));
        let refused = ask(&client(&endpoint.url, "token_exchange")).await;
        assert_eq!(refused.unwrap_err(), FetchError::Unusable, "{text:.200}");
        let lines = logs.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        let end =
            format!("broker=\"corp\" upstream=\"jira\" status=200 rule=\"{rule}\" left_out=0");
        assert!(
            lines[0].contains("ERROR") && lines[0].ends_with(&end),
            "{}",
            lines[0]
        );
    }

    // Only the token exchange has an `issued_token_type`.
    for answer in [
        with("issued_token_type", None),
        with("issued_token_type", Some(json!("other"))),
    ] {
        endpoint.answers(move || token(&answer));
        ask(&client(&endpoint.url, "jwt_bearer")).await.unwrap();
    }
}

/// `200` and nothing else: not another success, and no redirect is followed, for a tenant
/// neither.
#[tokio::test]
async fn any_other_status_is_no_token_and_a_redirect_is_not_followed() {
    let _clock = Clock::stopped();
    let (logs, _guard) = Logs::start();
    let endpoint = Endpoint::start().await;
    for status in [201, 202, 203, 206] {
        endpoint.answers(move || body(status, good().to_string()));
        let refused = ask(&client(&endpoint.url, "token_exchange")).await;
        assert_eq!(refused.unwrap_err(), FetchError::Unusable, "{status}");
        endpoint.one();
        assert!(logs.lines()[0].contains("the status is not 200"));
    }
    for status in [300, 301, 302, 303, 307, 308] {
        let to = endpoint.url.replace("/token", "/other");
        endpoint.answers(move || {
            let mut answer = body(status, good().to_string());
            let to = HeaderValue::from_str(&to).unwrap();
            answer.headers_mut().insert(header::LOCATION, to);
            answer
        });
        for client in for_both(|| client(&endpoint.url, "token_exchange")) {
            let refused = ask(&client).await;
            assert_eq!(refused.unwrap_err(), FetchError::Unusable, "{status}");
            assert_eq!(endpoint.one().uri, "/token", "{:?}", client.bound_to());
            let line = logs.lines().remove(0);
            assert!(
                line.contains("a redirect") && !line.contains("/other"),
                "{line}"
            );
        }
    }
}

/// 64 KiB pass. One byte more is refused, and by the length the answer states before any of the
/// body is there.
#[tokio::test]
async fn an_answer_that_is_too_large_is_not_read() {
    let _clock = Clock::stopped();
    let (logs, _guard) = Logs::start();
    let endpoint = Endpoint::start().await;
    let filled = |to: usize| {
        let text = with("x", Some(json!(""))).to_string();
        let fill = "x".repeat(to - text.len());
        text.replace("\"x\":\"\"", &format!("\"x\":\"{fill}\""))
    };
    let full = filled(64 * 1024);
    assert_eq!(full.len(), 65_536);
    endpoint.answers(move || body(200, full.clone()));
    ask(&client(&endpoint.url, "token_exchange")).await.unwrap();

    for status in [200, 400] {
        // In pieces, with no length stated.
        let more = filled(64 * 1024 + 1);
        endpoint.answers(move || {
            let pieces: Vec<Result<String, std::io::Error>> = more
                .as_bytes()
                .chunks(1000)
                .map(|c| Ok(String::from_utf8(c.to_vec()).unwrap()))
                .collect();
            let stream = futures_util::stream::iter(pieces);
            let mut answer = axum::body::Body::from_stream(stream).into_response();
            *answer.status_mut() = StatusCode::from_u16(status).unwrap();
            answer
        });
        let refused = ask(&client(&endpoint.url, "token_exchange")).await;
        assert_eq!(refused.unwrap_err(), FetchError::Unusable);
        assert!(logs.lines()[0].contains("larger than 64 KiB"));
    }

    // The connection stays open and the clock stands still: waiting for the body has no end.
    let (url, _) = raw(b"HTTP/1.1 200 OK\r\ncontent-length: 65537\r\n\r\n{", false).await;
    let refused = ask(&client(&url, "token_exchange")).await;
    assert_eq!(refused.unwrap_err(), FetchError::Unusable);
    assert!(logs.lines()[0].contains("larger than 64 KiB"));
}

/// The table of ADR-0046 section 5, for both grants, with the answers a Keycloak gives.
#[tokio::test]
async fn each_refusal_of_the_broker_is_the_users_or_the_operators() {
    let _clock = Clock::stopped();
    let (logs, _guard) = Logs::start();
    let endpoint = Endpoint::start().await;
    for (status, error, exchange, bearer) in [
        (400, "invalid_grant", true, true),
        (401, "invalid_grant", true, true),
        (403, "access_denied", true, true),
        (400, "invalid_request", true, false),
        (401, "invalid_client", false, false),
        (401, "unauthorized_client", false, false),
        (400, "unsupported_grant_type", false, false),
        (400, "invalid_scope", false, false),
        (400, "invalid_target", false, false),
        (400, "server_error", false, false),
        (400, "Invalid_Grant", false, false),
        (400, "invalid_grant ", false, false),
        (400, "made_up", false, false),
    ] {
        for (grant, users) in [("token_exchange", exchange), ("jwt_bearer", bearer)] {
            let answer = json!({"error": error, "error_description": "why it is"});
            endpoint.answers(move || body(status, answer.to_string()));
            let refused = ask(&client(&endpoint.url, grant)).await.unwrap_err();
            let (want, level) = if users {
                (FetchError::UserRefused, "WARN")
            } else {
                (FetchError::Unusable, "ERROR")
            };
            assert_eq!(refused, want, "{grant} {status} {error}");
            let lines = logs.lines();
            assert_eq!(lines.len(), 1);
            for part in [
                level,
                error,
                &format!("status={status}"),
                "broker=\"corp\"",
                "description=\"why it is\"",
            ] {
                assert!(lines[0].contains(part), "{part}: {}", lines[0]);
            }
        }
    }
    // No code that can be read.
    for text in [
        "",
        "invalid_grant",
        "{}",
        "[\"invalid_grant\"]",
        r#"{"error":null}"#,
        r#"{"error":["invalid_grant"]}"#,
        r#"{"error":{"code":"invalid_grant"}}"#,
        r#"{"error":"invalid_grant","error":"invalid_grant"}"#,
    ] {
        for status in [400, 401, 403, 404] {
            endpoint.answers(move || body(status, text.to_owned()));
            let refused = ask(&client(&endpoint.url, "token_exchange")).await;
            assert_eq!(
                refused.unwrap_err(),
                FetchError::Unusable,
                "{status} {text}"
            );
            let line = logs.lines().remove(0);
            assert!(line.contains("ERROR") && line.contains("rule="), "{line}");
        }
    }
}

/// `429` and `5xx` say nothing about the user, whatever the body says, and `Retry-After` has a
/// limit.
#[tokio::test]
async fn a_busy_broker_is_no_refusal_and_its_retry_after_has_a_limit() {
    let _clock = Clock::stopped();
    let endpoint = Endpoint::start().await;
    let busy = |retry_after_seconds| FetchError::Busy {
        retry_after_seconds,
    };
    for status in [429, 500, 502, 503, 504, 599] {
        endpoint.answers(move || body(status, r#"{"error":"invalid_grant"}"#.to_owned()));
        let refused = ask(&client(&endpoint.url, "token_exchange")).await;
        assert_eq!(refused.unwrap_err(), busy(None), "{status}");
    }
    for (values, want) in [
        (vec!["7"], Some(7)),
        (vec![" 0 "], Some(0)),
        (vec!["60"], Some(60)),
        (vec!["61"], Some(60)),
        (vec!["99999999999999999999999"], Some(60)),
        (vec![""], None),
        (vec!["-1"], None),
        (vec!["+1"], None),
        (vec!["1.5"], None),
        (vec!["soon"], None),
        (vec!["Wed, 23 Dec 2026 10:00:00 GMT"], None),
        (vec!["7", "8"], None),
    ] {
        let shown = format!("{values:?}");
        endpoint.answers(move || {
            let mut answer = body(429, String::new());
            for value in &values {
                let value = HeaderValue::from_static(value);
                answer.headers_mut().append(header::RETRY_AFTER, value);
            }
            answer
        });
        let refused = ask(&client(&endpoint.url, "token_exchange")).await;
        assert_eq!(refused.unwrap_err(), busy(want), "{shown}");
    }
}

/// A broker that never answers, or never ends its answer, costs ten seconds from the call. One
/// that never finishes the TLS handshake costs five and is no connection.
#[tokio::test]
async fn a_broker_that_hangs_costs_ten_seconds_and_no_more() {
    let mut clock = Clock::stopped();
    let half: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 500\r\n\r\n{\"access_token\":";
    let mut urls = Vec::new();
    for answer in [&b""[..], half] {
        let (url, answered) = raw(answer, false).await;
        urls.push((url, answered, FetchError::TimedOut, 10));
    }
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/token", silent.local_addr().unwrap());
    let connected = Arc::new(Notify::new());
    let told = connected.clone();
    tokio::spawn(async move {
        let _open = silent.accept().await.unwrap();
        told.notify_one();
        std::future::pending::<()>().await;
    });
    urls.push((url, connected, FetchError::NoConnection, 5));

    for (url, waiting, want, seconds) in urls {
        clock.stop();
        let client = client(&url, "token_exchange");
        let start = Instant::now();
        let (failed, ()) = tokio::join!(ask(&client), async {
            waiting.notified().await;
            clock.run_ahead();
        });
        assert_eq!(failed.unwrap_err(), want, "{url}");
        let took = start.elapsed();
        assert!(
            took >= Duration::from_secs(seconds) && took < Duration::from_secs(seconds + 1),
            "{took:?}"
        );
    }
}

/// The ten seconds are for the whole answer, also when a part of it comes every three.
#[tokio::test]
async fn an_answer_in_small_pieces_has_no_more_time() {
    let mut clock = Clock::stopped();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/token", listener.local_addr().unwrap());
    let connected = Arc::new(Notify::new());
    let told = connected.clone();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        told.notify_one();
        let text = good().to_string();
        let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", text.len());
        for piece in (head + &text).as_bytes().chunks(40) {
            tokio::time::sleep(Duration::from_secs(3)).await;
            if stream.write_all(piece).await.is_err() {
                return;
            }
        }
        std::future::pending::<()>().await;
    });
    let client = client(&url, "token_exchange");
    let start = Instant::now();
    let (failed, ()) = tokio::join!(ask(&client), async {
        connected.notified().await;
        clock.run_ahead();
    });
    assert_eq!(failed.unwrap_err(), FetchError::TimedOut);
    assert_eq!(start.elapsed().as_secs(), 10);
}

/// No connection, a connection that ends before an answer, one that ends in the middle of it,
/// and an answer that is not HTTP.
#[tokio::test]
async fn an_answer_that_ends_early_is_one_and_a_closed_connection_is_none() {
    let _clock = Clock::stopped();
    let (logs, _guard) = Logs::start();
    let closed = attenuo_proxy::testing::refused_addr();
    let early = "the answer ends before its end";
    let ends = |text: &'static str| raw(text.as_bytes(), true);
    for (url, want, said) in [
        (closed.url("/token"), FetchError::NoConnection, "refused"),
        (
            ends("").await.0,
            FetchError::Closed,
            "closed the connection",
        ),
        (
            ends("HTTP/1.1 200 OK\r\ncontent-le").await.0,
            FetchError::Closed,
            "closed the connection",
        ),
        (
            ends("HTTP/1.1 200 OK\r\ncontent-length: 90\r\n\r\n{\"access")
                .await
                .0,
            FetchError::Unusable,
            early,
        ),
        (
            ends("HTTP/1.1 400 No\r\ncontent-length: 90\r\n\r\n{\"error")
                .await
                .0,
            FetchError::Unusable,
            early,
        ),
        (
            ends("HTTP/1.1 500 No\r\ncontent-length: 90\r\n\r\n{")
                .await
                .0,
            FetchError::Busy {
                retry_after_seconds: None,
            },
            "cannot answer now",
        ),
        (
            ends("SSH-2.0-corp\r\n\r\n").await.0,
            FetchError::Unusable,
            "not HTTP",
        ),
    ] {
        let failed = ask(&client(&url, "token_exchange")).await;
        assert_eq!(failed.unwrap_err(), want, "{said}");
        let lines = logs.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(said), "{said}: {}", lines[0]);
    }
}

/// The line about a broker that gave no answer names the entry and the cause. Of `token_url` it
/// has no more than the address, so nothing that an operator wrote behind it.
#[tokio::test]
async fn the_log_of_a_failed_connection_has_no_path_or_query() {
    let mut clock = Clock::stopped();
    let (logs, _guard) = Logs::start();
    let gone = attenuo_proxy::testing::refused_addr();
    let (closed, _) = raw(b"", true).await;
    let (hangs, answered) = raw(b"", false).await;
    for (url, want, said) in [
        (
            gone.url("/token"),
            FetchError::NoConnection,
            "no connection",
        ),
        (closed, FetchError::Closed, "closed the connection"),
        (hangs.clone(), FetchError::TimedOut, "no answer in time"),
    ] {
        let url = format!("{url}/marker-path?marker-query=1");
        let client = client(&url, "token_exchange");
        let (failed, ()) = tokio::join!(ask(&client), async {
            if url.starts_with(&hangs) {
                answered.notified().await;
                clock.run_ahead();
            }
        });
        assert_eq!(failed.unwrap_err(), want);
        let lines = logs.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(said) && lines[0].contains("broker=\"corp\""));
        assert!(!lines[0].contains("marker"), "{}", lines[0]);
    }
}

/// Each request has a connection of its own, which ends with its answer, though the broker would
/// keep it.
#[tokio::test]
async fn no_connection_is_kept_between_two_requests() {
    let _clock = Clock::stopped();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/token", listener.local_addr().unwrap());
    let accepted = Arc::new(Mutex::new(0));
    // How many requests came on each connection, told when the client closed it.
    let (over, mut connections) = tokio::sync::mpsc::unbounded_channel();
    let count = accepted.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            *count.lock().unwrap() += 1;
            let over = over.clone();
            tokio::spawn(async move {
                let mut requests = 0;
                let mut request = Vec::new();
                let mut chunk = [0; 4096];
                while let Ok(n @ 1..) = stream.read(&mut chunk).await {
                    request.extend_from_slice(&chunk[..n]);
                    if request.ends_with(b"=jira.read") {
                        requests += 1;
                        request.clear();
                        let text = good().to_string();
                        let answer = format!(
                            "HTTP/1.1 200 OK\r\nconnection: keep-alive\r\n\
                             content-length: {}\r\n\r\n{text}",
                            text.len()
                        );
                        stream.write_all(answer.as_bytes()).await.unwrap();
                    }
                }
                over.send(requests).unwrap();
            });
        }
    });
    let client = client(&url, "token_exchange");
    for n in 1..=3 {
        ask(&client).await.unwrap();
        assert_eq!(*accepted.lock().unwrap(), n);
    }
    // The client closes the last one too, without waiting for another request.
    for _ in 1..=3 {
        assert_eq!(connections.recv().await, Some(1));
    }
}

/// TLS: the CAs of the entry are trusted, and a certificate no root vouches for, or one for
/// another name, is no connection. The same for a tenant's broker.
#[tokio::test]
async fn the_ca_of_the_entry_is_trusted_and_no_other_certificate_is() {
    let _clock = Clock::stopped();
    let (logs, _guard) = Logs::start();
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let issuer = rcgen::Issuer::from_params(&ca, &ca_key);
    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&ca_file, ca_pem).unwrap();

    let serve = |name: &str| {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        let config =
            // Post-quantum only: whoever connects here has to offer it (ADR-0048).
            rustls::ServerConfig::builder_with_provider(attenuo_tls::provider(attenuo_tls::KeyExchange::RequirePostQuantum))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
                )
                .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        continue;
                    };
                    let mut request = Vec::new();
                    while !request.ends_with(b"=jira.read") {
                        let mut chunk = [0; 4096];
                        let n = tls.read(&mut chunk).await.unwrap();
                        assert!(n > 0);
                        request.extend_from_slice(&chunk[..n]);
                    }
                    let answer = good().to_string();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
                        answer.len()
                    );
                    tls.write_all((head + &answer).as_bytes()).await.unwrap();
                    let _ = tls.shutdown().await;
                }
            });
            format!("https://localhost:{port}/token")
        }
    };
    let right = serve("localhost").await;
    let other_name = serve("sso.test").await;
    let with_ca = |url: &str| {
        let mut entry = entry(url, "token_exchange", "client_secret_basic");
        entry.ca_pem_path = Some(ca_file.clone());
        client_of(&entry)
    };
    for trusted in for_both(|| with_ca(&right)) {
        ask(&trusted).await.unwrap();
        assert_eq!(logs.lines(), Vec::<String>::new());
        let counted = attenuo_tls::outgoing_key_exchanges()
            .any(|(to, group, n)| to == "token_broker" && group == "x25519mlkem768" && n > 0);
        assert!(counted);
    }
    for refused in for_both(|| [client(&right, "token_exchange"), with_ca(&other_name)])
        .into_iter()
        .flatten()
    {
        assert_eq!(ask(&refused).await.unwrap_err(), FetchError::NoConnection);
        assert!(logs.lines()[0].contains("certificate"));
    }

    std::fs::write(&ca_file, "no certificate").unwrap();
    let mut entry = entry(&right, "token_exchange", "client_secret_basic");
    entry.ca_pem_path = Some(ca_file.clone());
    let refused = BrokerClient::new(&entry, Zeroizing::new(secret())).unwrap_err();
    assert!(refused.starts_with("ca_pem_path "), "{refused}");
}

/// A resolver that knows no name.
struct Elsewhere;

impl reqwest::dns::Resolve for Elsewhere {
    fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async { Err("the resolver was asked".into()) })
    }
}

/// The URL rule of the key fetches, `localhost` on this machine whatever the resolver says, and
/// the egress rule of the tenant a client is made for.
#[tokio::test]
async fn a_request_goes_only_where_a_key_fetch_would() {
    let _clock = Clock::stopped();
    for url in [
        "http://sso.test/token",
        "http://10.0.0.1/token",
        "ftp://127.0.0.1/token",
        "token",
    ] {
        let entry = entry(url, "token_exchange", "client_secret_basic");
        let refused = BrokerClient::new(&entry, Zeroizing::new(secret())).unwrap_err();
        assert!(refused.starts_with("token_url: "), "{refused}");
    }

    let endpoint = Endpoint::start().await;
    let by_name = endpoint.url.replace("127.0.0.1", "localhost");
    let mut pinned = client(&by_name, "token_exchange");
    pinned.http = http_client(&by_name, None)
        .dns_resolver(Arc::new(Elsewhere))
        .build()
        .unwrap();
    ask(&pinned).await.unwrap();
    endpoint.one();
    assert_eq!(pinned.bound_to(), None);

    let of_tenant = |allow: &str| {
        let egress = Egress::new(EgressAllow::parse(&[allow.to_owned()]).unwrap());
        with_egress(&egress, "acme", || client(&endpoint.url, "token_exchange"))
    };
    let allowed = of_tenant("127.0.0.0/8");
    assert_eq!(allowed.bound_to(), Some("acme"));
    ask(&allowed).await.unwrap();
    endpoint.one();
    let refused = of_tenant("sso.test");
    assert_eq!(ask(&refused).await.unwrap_err(), FetchError::NoConnection);
    assert_eq!(endpoint.requests(), 0);
}

/// Set in the process that runs [`a_loopback_broker_is_never_behind_a_proxy`] itself.
const CHILD: &str = "ATTENUO_TEST_BROKER_PROXY_CHILD";

/// The proxy variables are those of the whole process, so the checks run in one of their own:
/// the test starts this test binary again for itself alone.
#[tokio::test]
async fn a_loopback_broker_is_never_behind_a_proxy() {
    if std::env::var_os(CHILD).is_none() {
        let module = module_path!();
        let module = module.split_once("::").map_or(module, |(_, rest)| rest);
        let name = format!("{module}::a_loopback_broker_is_never_behind_a_proxy");
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([&name, "--exact", "--test-threads=1", "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success() && text.contains("1 passed"), "{text}");
        return;
    }
    let endpoint = Endpoint::start().await;
    let proxy = Endpoint::start().await;
    for name in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        std::env::set_var(name, proxy.url.replace("/token", ""));
    }
    for name in ["NO_PROXY", "no_proxy", "REQUEST_METHOD"] {
        std::env::remove_var(name);
    }
    // The variables count: a client as reqwest makes it goes to the proxy.
    let plain = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
        .build()
        .unwrap();
    plain.post(&endpoint.url).body("").send().await.unwrap();
    assert_eq!((proxy.requests(), endpoint.requests()), (1, 0));
    for url in [
        endpoint.url.clone(),
        endpoint.url.replace("127.0.0.1", "localhost"),
    ] {
        for client in for_both(|| client(&url, "token_exchange")) {
            ask(&client).await.unwrap();
            endpoint.one();
        }
    }
    // A tenant's request goes through no proxy, wherever its broker is: a proxy would connect
    // where the tenant may not.
    let allow = EgressAllow::parse(&["sso.test".to_owned()]).unwrap();
    let egress = Egress::with_resolver(allow, Arc::new(Elsewhere));
    let away = || client("https://sso.test/token", "token_exchange");
    let of_tenant = with_egress(&egress, "acme", away);
    assert_eq!(ask(&of_tenant).await.unwrap_err(), FetchError::NoConnection);
    assert_eq!(proxy.requests(), 1);
}

/// A scope that was not asked for is one warning a minute for each upstream. The same scopes in
/// another order, fewer, or none at all are none.
#[tokio::test]
async fn a_wider_scope_is_a_warning_that_names_broker_and_upstream() {
    let _clock = Clock::stopped();
    let (logs, _guard) = Logs::start();
    let endpoint = Endpoint::start().await;
    for (asked, given, warned) in [
        (Some("a b"), Some("b a"), false),
        (Some("a b"), Some("b"), false),
        (Some("a b"), Some(""), false),
        (Some("a b"), None, false),
        (None, None, false),
        (Some("a b"), Some("a b c"), true),
        (Some("a b"), Some("c"), true),
        (Some("a b"), Some("A b"), true),
        (Some("ab"), Some("a"), true),
        (None, Some("a"), true),
    ] {
        let answer = match given {
            Some(given) => with("scope", Some(json!(given))),
            None => good(),
        };
        endpoint.answers(move || token(&answer));
        let client = client(&endpoint.url, "token_exchange");
        let mut wants = target(asked);
        wants.resource = Some("https://jira.test".to_owned());
        client.fetch(&statement(), &wants).await.unwrap();
        let lines = logs.lines();
        assert_eq!(lines.len(), usize::from(warned), "{asked:?} {given:?}");
        if !warned {
            continue;
        }
        for part in ["WARN", "broker=corp", "upstream=jira", "wider scope"] {
            assert!(lines[0].contains(part), "{}", lines[0]);
        }
        client.fetch(&statement(), &wants).await.unwrap();
        assert_eq!(logs.lines().len(), 0);
        let mut wiki = wants.clone();
        wiki.upstream = "wiki".to_owned();
        client.fetch(&statement(), &wiki).await.unwrap();
        assert!(logs.lines()[0].contains("upstream=wiki"));
    }
}

/// One line a minute for each kind, with the number of those left out. Each kind has its own
/// minute.
#[tokio::test]
async fn each_kind_of_failure_is_logged_once_a_minute() {
    let _clock = Clock::stopped();
    let (logs, _guard) = Logs::start();
    let endpoint = Endpoint::start().await;
    let client = client(&endpoint.url, "token_exchange");
    let kinds = [
        (400, r#"{"error":"invalid_grant"}"#, "refused a user"),
        (400, r#"{"error":"invalid_scope"}"#, "refused attenuo"),
        (503, "", "cannot answer now"),
    ];
    for (round, wait) in [(0, 59_999), (1, 1), (2, 60_000)] {
        for (status, text, said) in kinds {
            endpoint.answers(move || body(status, text.to_owned()));
            for _ in 0..3 {
                ask(&client).await.unwrap_err();
            }
            let lines = logs.lines();
            match round {
                0 => assert!(lines.len() == 1 && lines[0].contains(said), "{lines:?}"),
                1 => assert_eq!(lines.len(), 0),
                _ => assert!(
                    lines.len() == 1 && lines[0].contains("left_out=5"),
                    "{lines:?}"
                ),
            }
        }
        tokio::time::advance(Duration::from_millis(wait)).await;
    }
}

/// What the broker says is cut and escaped, and is not there at all when it repeats a secret,
/// also behind the cut.
#[tokio::test]
async fn what_the_broker_says_is_cut_escaped_and_never_a_secret() {
    let _clock = Clock::stopped();
    let (logs, _guard) = Logs::start();
    let endpoint = Endpoint::start().await;
    // The line for a refusal with these members, by a client whose minute is new.
    let line = async |code: &str, description: &str| -> String {
        let answer = json!({"error": code, "error_description": description});
        endpoint.answers(move || body(400, answer.to_string()));
        ask(&client(&endpoint.url, "token_exchange"))
            .await
            .unwrap_err();
        let mut lines = logs.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        lines.remove(0)
    };

    let two_hundred = "\u{e9}".repeat(200);
    let shown = line("invalid_grant", &two_hundred).await;
    assert!(
        shown.contains(&format!("description=\"{two_hundred}\" ")),
        "{shown}"
    );
    let shown = line("invalid_grant", &format!("{two_hundred}!")).await;
    assert!(
        shown.contains(&format!("description=\"{two_hundred}...\" ")),
        "{shown}"
    );
    let shown = line(
        "made up\n",
        "a\r\n\t\u{1b}[31m\u{202e}\u{200b}\u{3164}\u{a0}\u{7f}\"\\n",
    )
    .await;
    assert!(
        shown.contains(
            "error=\"made up\\u{a}\" description=\"a\\u{d}\\u{a}\\u{9}\\u{1b}[31m\\u{202e}\\u{200b}\
             \\u{3164}\\u{a0}\\u{7f}\\\"\\\\n\" "
        ),
        "{shown}"
    );
    let shown = line(&"c".repeat(65), "").await;
    assert!(
        shown.contains(&format!("error=\"{}...\" ", "c".repeat(64))),
        "{shown}"
    );

    let secret = secret();
    let id = "attenuo proxy:1";
    let encoded = form_encoded(&secret);
    let basic = format!("{}:{encoded}", form_encoded(id));
    let signature = signature();
    let url_safe = |text: &str| STANDARD.encode(text).replace('+', "-").replace('/', "_");
    let plain = format!("{id}:{secret}");
    for text in [&secret, &plain] {
        assert_ne!(url_safe(text), STANDARD.encode(text));
    }
    let repeats = [
        secret.clone(),
        encoded.clone(),
        encoded
            .to_lowercase()
            .replace(&"zq7".repeat(8), &"Zq7".repeat(8)),
        encoded.replace('+', "%20"),
        STANDARD.encode(&secret),
        url_safe(&secret),
        STANDARD.encode(&secret).trim_end_matches('=').to_owned(),
        form_encoded(&STANDARD.encode(&secret)),
        STANDARD.encode(&basic),
        STANDARD.encode(&plain),
        url_safe(&plain),
        statement(),
        signature[..16].to_owned(),
        signature[70..].to_owned(),
        format!("{}%2D", &signature[..15])
            .replace("%2D", &format!("%{:02x}", signature.as_bytes()[15])),
    ];
    let gone = "(left out: it repeats the client secret or the statement)";
    for text in &repeats {
        for before in [String::new(), "x".repeat(300)] {
            let text = format!("{before} saw <{text}> there");
            let shown = line("invalid_grant", &text).await;
            assert!(
                shown.contains(&format!("error=invalid_grant description={gone} ")),
                "{shown}"
            );
            let shown = line(&text, "fine").await;
            assert!(
                shown.contains(&format!("error={gone} description=\"fine\" ")),
                "{shown}"
            );
        }
    }
    // Fifteen characters of the signature are too few to be told from chance.
    let shown = line("invalid_grant", &signature[..15]).await;
    assert!(shown.contains(&signature[..15]), "{shown}");
}

/// A run through every kind of answer with both ways to authenticate. Nothing that was logged,
/// by any crate and at any level, nor any `Debug` output holds a secret, a statement or a token.
#[tokio::test]
async fn no_secret_statement_or_token_is_in_a_log_line_or_debug_output() {
    let _clock = Clock::stopped();
    let (logs, _guard) = Logs::start();
    let endpoint = Endpoint::start().await;
    let refresh = "ref-".repeat(9);
    let mut shown = String::new();
    for auth in ["client_secret_basic", "client_secret_post"] {
        for (status, answer) in [
            (200, with("refresh_token", Some(json!(refresh)))),
            (200, with("scope", Some(json!(token_text())))),
            (200, with("token_type", Some(json!(token_text())))),
            (200, with("expires_in", Some(json!(token_text())))),
            (
                200,
                with("access_token", Some(json!(format!("{} ", token_text())))),
            ),
            (
                400,
                json!({"error": "invalid_grant", "error_description": secret()}),
            ),
            (
                400,
                json!({"error": statement(), "error_description": statement()}),
            ),
            (500, json!({"error": statement()})),
        ] {
            endpoint.answers(move || body(status, answer.to_string()));
            let client = client_of(&entry(&endpoint.url, "token_exchange", auth));
            let result = ask(&client).await;
            shown.push_str(&format!("{client:?} {result:?} "));
        }
    }
    let (cut_short, _) = raw(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n{", true).await;
    let (none, _) = raw(b"", true).await;
    for url in [cut_short, none] {
        let result = ask(&client(&url, "token_exchange")).await;
        shown.push_str(&format!("{result:?} "));
    }
    let by_mistake = Target {
        resource: Some(format!("https://u:{}@jira.test/", token_text())),
        audience: Some(format!("https://jira.test/?key={}", token_text())),
        ..target(Some("jira.read"))
    };
    shown.push_str(&format!("{by_mistake:?}"));

    let text = format!("{}{shown}", logs.text());
    assert!(text.contains("redacted") && text.contains("refused a user"));
    let encoded = form_encoded(&secret());
    for secret in [
        &secret(),
        &encoded,
        &STANDARD.encode(secret()),
        &STANDARD.encode(format!("{}:{encoded}", form_encoded("attenuo proxy:1"))),
        &signature(),
        &token_text(),
        &refresh,
    ] {
        let at = text.find(secret.as_str());
        assert_eq!(at, None, "{}", &text[at.unwrap_or(0).saturating_sub(300)..]);
    }
}

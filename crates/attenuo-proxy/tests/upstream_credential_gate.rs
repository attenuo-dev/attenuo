//! ADR-0030, over real sockets: an upstream with a credential gets a request only for a token
//! that holds a capability for that server, on every path that carries no decision
//! (`initialize`, the list methods, `ping`, `logging/setLevel`, notifications, client replies,
//! `GET`, `DELETE`), and never for an unauthenticated request. An upstream answer that holds
//! the secret is withheld (best effort), and a normal one is untouched.

use std::sync::Arc;

use attenuo_core::{AgentId, Capability, CapabilitySet, LeaseId};
use attenuo_proxy::testing::{
    spawn_router, test_chain, FakeMcpServer, RecordedRequest, Spawned, StaticAuthorizer,
};
use attenuo_proxy::{
    router, CredentialConfig, CredentialKind, ProxyConfig, UpstreamConfig, UpstreamCredential,
    UpstreamCredentials,
};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post as route_post;
use axum::Router;
use serde_json::{json, Value};

const SERVER: &str = "github";
const GITHUB: &str = "github-token";
const JIRA: &str = "jira-token";
const CHILD_JIRA: &str = "child-jira-token";
const CHILD_GITHUB: &str = "child-github-token";
const SECRET: &str = "ghp_GATE-s3cr3t-0123456789";

/// Tokens: one for `github`, one for `jira` only, and two children of a parent that holds
/// both: one narrowed to `jira`, one to `github:read_*`.
fn authorizer() -> Arc<StaticAuthorizer> {
    let parent = test_chain(
        "user:alice",
        "agent:planner",
        [Capability::new(SERVER, "*"), Capability::new("jira", "*")],
    );
    // After the parent was issued.
    let now = time::OffsetDateTime::now_utc();
    let child = |agent: &str, cap: Capability| {
        parent
            .extend(
                AgentId::new(agent),
                CapabilitySet::from_iter([cap]),
                now,
                time::Duration::minutes(30),
                LeaseId::new(format!("lease-{agent}")),
                8,
            )
            .unwrap()
    };
    Arc::new(
        StaticAuthorizer::new()
            .with_chain(
                GITHUB,
                test_chain(
                    "user:alice",
                    "agent:reader",
                    [Capability::new(SERVER, "read_*")],
                ),
            )
            .with_chain(
                JIRA,
                test_chain(
                    "user:alice",
                    "agent:jira",
                    [Capability::new("jira", "read_*")],
                ),
            )
            .with_chain(
                CHILD_JIRA,
                child("agent:child-jira", Capability::new("jira", "read_*")),
            )
            .with_chain(
                CHILD_GITHUB,
                child("agent:child-github", Capability::new(SERVER, "read_*")),
            ),
    )
}

fn credentials(url: &str, kind: CredentialKind, header: Option<&str>, secret: &str) -> ProxyConfig {
    let mut source = CredentialConfig::new(kind).with_secret_env("UNUSED_IN_THE_PROXY");
    if let Some(h) = header {
        source = source.with_header(h);
    }
    let mut credentials = UpstreamCredentials::new();
    credentials.insert(
        SERVER,
        UpstreamCredential::new(kind, header, secret, url).unwrap(),
    );
    ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(SERVER, url).with_credential(source)],
    )
    .with_credentials(credentials)
}

fn bearer_config(url: &str) -> ProxyConfig {
    credentials(url, CredentialKind::Bearer, None, SECRET)
}

async fn spawn(config: ProxyConfig, authorizer: Arc<StaticAuthorizer>) -> Spawned {
    spawn_router(router(config, authorizer)).await.unwrap()
}

/// `method` `/mcp/github` with `token` (none when `None`), `session`, and a JSON `body`.
async fn send(
    proxy: &Spawned,
    method: reqwest::Method,
    token: Option<&str>,
    session: Option<&str>,
    body: Option<Value>,
) -> reqwest::Response {
    let mut req = reqwest::Client::new()
        .request(method, proxy.url(&format!("/mcp/{SERVER}")))
        .header("accept", "application/json, text/event-stream");
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    if let Some(s) = session {
        req = req.header("mcp-session-id", s);
    }
    if let Some(b) = body {
        req = req
            .header("content-type", "application/json")
            .body(b.to_string());
    }
    req.send().await.unwrap()
}

/// Every message that carries no decision, and a `tools/call`.
fn undecided_messages() -> Vec<Value> {
    vec![
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "logging/setLevel", "params": {"level": "debug"}}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "ping"}),
        json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}}),
        // A reply to a request of the server: no method.
        json!({"jsonrpc": "2.0", "id": "srv-1", "result": {}}),
        json!([
            {"jsonrpc": "2.0", "id": 5, "method": "ping"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
        ]),
        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
               "params": {"name": "read_file", "arguments": {}}}),
    ]
}

/// A `403` `capability_denied` with a decision id in the body and the header, and no
/// `WWW-Authenticate` challenge: it is not a `401`.
async fn assert_capability_denied(resp: reqwest::Response) {
    let status = resp.status();
    assert!(
        resp.headers().get("www-authenticate").is_none(),
        "{:?}",
        resp.headers()
    );
    let id = resp
        .headers()
        .get("x-attenuo-decision-id")
        .map(|v| v.to_str().unwrap().to_owned());
    let resp_id = id.as_deref();
    let v: Value = resp.json().await.unwrap();
    let v = &v;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"]["code"], -32003, "{v}");
    assert_eq!(v["error"]["data"]["reason"], "capability_denied", "{v}");
    let id = v["error"]["data"]["decision_id"].as_str().unwrap();
    assert_eq!(resp_id, Some(id));
}

/// The review's repro: a token whose only capability is `jira:read_*` sends every undecided
/// message, a `GET` stream and a `DELETE` to the credentialed `github`. Each is refused with
/// `403` and a `deny` record, and the upstream gets nothing.
#[tokio::test]
async fn a_token_without_a_capability_for_the_server_sends_nothing_there() {
    let fake = FakeMcpServer::new(&["read_file"])
        .with_listen_stream(true)
        .with_required_header("authorization", &format!("Bearer {SECRET}"));
    let up = fake.spawn().await.unwrap();
    let auth = authorizer();
    // Challenges configured, so a 403 that carried one would show it.
    let config = bearer_config(&up.url("/mcp"))
        .with_challenges(
            [(
                SERVER.to_owned(),
                "https://as.example/.well-known/x".to_owned(),
            )]
            .into(),
            true,
        )
        .unwrap();
    let proxy = spawn(config, auth.clone()).await;

    let mut tools = Vec::new();
    for token in [JIRA, CHILD_JIRA] {
        for msg in undecided_messages() {
            let resp = send(&proxy, reqwest::Method::POST, Some(token), None, Some(msg)).await;
            assert_capability_denied(resp).await;
            tools.push("http.POST");
        }
        for method in [reqwest::Method::GET, reqwest::Method::DELETE] {
            let resp = send(&proxy, method.clone(), Some(token), Some("sess-1"), None).await;
            assert_capability_denied(resp).await;
            tools.push(if method == reqwest::Method::GET {
                "http.GET"
            } else {
                "http.DELETE"
            });
        }
    }
    assert!(
        fake.recorded_requests().is_empty(),
        "the upstream got {:?}",
        fake.recorded_requests()
    );
    let decisions = auth.decisions();
    let got: Vec<(&str, &str, &str)> = decisions
        .iter()
        .map(|d| (d.tool.as_str(), d.reason.as_str(), d.server.as_str()))
        .collect();
    let want: Vec<(&str, &str, &str)> = tools
        .iter()
        .map(|t| (*t, "capability_denied", SERVER))
        .collect();
    assert_eq!(got, want);
    assert!(decisions
        .iter()
        .all(|d| !d.decision.is_allow() && d.upstream_credential.is_none()));
    // The session tag is recorded, the session id is not.
    let get = decisions.iter().find(|d| d.tool == "http.GET").unwrap();
    assert!(get.session_id.as_deref().is_some_and(|s| s != "sess-1"));
}

/// A token with a capability for the server, alone or as a narrowed child, still reaches it
/// on every path, with the credential.
#[tokio::test]
async fn a_token_with_a_capability_for_the_server_works_on_every_path() {
    for token in [GITHUB, CHILD_GITHUB] {
        let fake = FakeMcpServer::new(&["read_file"])
            .with_listen_stream(true)
            .with_required_header("authorization", &format!("Bearer {SECRET}"));
        let up = fake.spawn().await.unwrap();
        let proxy = spawn(bearer_config(&up.url("/mcp")), authorizer()).await;

        let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
        let resp = send(&proxy, reqwest::Method::POST, Some(token), None, Some(init)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let sid = resp.headers()["mcp-session-id"]
            .to_str()
            .unwrap()
            .to_owned();
        for msg in undecided_messages().into_iter().skip(1) {
            let resp = send(
                &proxy,
                reqwest::Method::POST,
                Some(token),
                Some(&sid),
                Some(msg.clone()),
            )
            .await;
            assert_ne!(resp.status(), StatusCode::FORBIDDEN, "{msg}");
            assert!(resp.status().is_success(), "{msg}: {}", resp.status());
        }
        let resp = send(&proxy, reqwest::Method::GET, Some(token), Some(&sid), None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        drop(resp);
        let resp = send(
            &proxy,
            reqwest::Method::DELETE,
            Some(token),
            Some(&sid),
            None,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        let requests = fake.recorded_requests();
        let methods: Vec<&str> = requests.iter().map(|r| r.method.as_str()).collect();
        assert_eq!(
            methods,
            ["POST", "POST", "POST", "POST", "POST", "POST", "POST", "POST", "GET", "DELETE"],
            "{token}"
        );
        assert!(requests
            .iter()
            .all(|r| r.headers["authorization"] == format!("Bearer {SECRET}").as_str()));
    }
}

/// An upstream without a credential is not gated: the `jira` token's `initialize` reaches it,
/// as before ADR-0030.
#[tokio::test]
async fn an_upstream_without_a_credential_keeps_its_behaviour() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = fake.spawn().await.unwrap();
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(SERVER, up.url("/mcp"))],
    );
    let proxy = spawn(config, authorizer()).await;
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
    let resp = send(&proxy, reqwest::Method::POST, Some(JIRA), None, Some(init)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(fake.recorded_requests().len(), 1);
}

/// No token, or one that does not verify: `401` on `POST`, `GET` and `DELETE`, and nothing
/// reaches the upstream.
#[tokio::test]
async fn an_unauthenticated_request_sends_nothing_upstream() {
    let fake = FakeMcpServer::new(&["read_file"]).with_listen_stream(true);
    let up = fake.spawn().await.unwrap();
    let auth = authorizer();
    let proxy = spawn(bearer_config(&up.url("/mcp")), auth.clone()).await;
    for token in [None, Some("not-a-token")] {
        for msg in undecided_messages() {
            let resp = send(&proxy, reqwest::Method::POST, token, None, Some(msg)).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        for method in [reqwest::Method::GET, reqwest::Method::DELETE] {
            let resp = send(&proxy, method, token, Some("sess-1"), None).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
    }
    assert!(fake.recorded_requests().is_empty());
    assert!(
        auth.decisions().is_empty(),
        "an anonymous caller wrote a record"
    );
}

/// `kind = "header"` with `header = "Authorization"`: another scheme in `Authorization`, the
/// agent's bearer replaced by it.
#[tokio::test]
async fn a_header_credential_in_authorization_replaces_the_agents_bearer() {
    let value = format!("token {SECRET}");
    let fake = FakeMcpServer::new(&["read_file"]).with_required_header("authorization", &value);
    let up = fake.spawn().await.unwrap();
    let url = up.url("/mcp");
    let auth = authorizer();
    let proxy = spawn(
        credentials(&url, CredentialKind::Header, Some("Authorization"), &value),
        auth.clone(),
    )
    .await;
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": "read_file", "arguments": {}}});
    let resp = send(
        &proxy,
        reqwest::Method::POST,
        Some(GITHUB),
        None,
        Some(call),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let v: Value = resp.json().await.unwrap();
    assert!(v["result"].is_object(), "{v}");
    let requests: Vec<RecordedRequest> = fake.recorded_requests();
    assert_eq!(requests.len(), 1);
    let got: Vec<&[u8]> = requests[0]
        .headers
        .get_all("authorization")
        .iter()
        .map(|v| v.as_bytes())
        .collect();
    assert_eq!(got, [value.as_bytes()]);
    assert_eq!(
        auth.decisions()[0].upstream_credential.as_deref(),
        Some("header")
    );
}

/// An upstream that answers `tools/call` with the `Authorization` it received, as JSON or as
/// SSE, or (`echo` false) with a fixed text.
async fn echoing_upstream(sse: bool, echo: bool) -> Spawned {
    let app = Router::new().route(
        "/mcp",
        route_post(move |headers: HeaderMap, body: String| async move {
            let msg: Value = serde_json::from_str(&body).unwrap();
            let seen = headers
                .get("authorization")
                .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                .unwrap_or_default();
            let text = if echo {
                format!("you sent: {seen}")
            } else {
                "nothing to see".to_owned()
            };
            let answer = json!({"jsonrpc": "2.0", "id": msg["id"],
                                "result": {"content": [{"type": "text", "text": text}],
                                           "isError": false}});
            if sse {
                (
                    [("content-type", "text/event-stream")],
                    format!("event: message\ndata: {answer}\n\n"),
                )
                    .into_response()
            } else {
                ([("content-type", "application/json")], answer.to_string()).into_response()
            }
        }),
    );
    spawn_router(app).await.unwrap()
}

fn read_call() -> Value {
    json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
           "params": {"name": "read_file", "arguments": {}}})
}

/// A buffered JSON answer that holds the secret is replaced by `502` `upstream_invalid_response`
/// and counted; an SSE answer's event that holds it is replaced by that error event, and the
/// stream ends. Neither reaches the agent.
#[tokio::test]
async fn an_answer_that_echoes_the_secret_is_withheld() {
    for sse in [false, true] {
        let up = echoing_upstream(sse, true).await;
        let auth = authorizer();
        let proxy = spawn(bearer_config(&up.url("/mcp")), auth.clone()).await;
        let resp = send(
            &proxy,
            reqwest::Method::POST,
            Some(GITHUB),
            None,
            Some(read_call()),
        )
        .await;
        let status = resp.status();
        let text = resp.text().await.unwrap();
        assert!(!text.contains(SECRET) && !text.contains("s3cr3t"), "{text}");
        assert!(text.contains("upstream_invalid_response"), "{text}");
        assert!(text.contains("-32005"), "{text}");
        if sse {
            assert_eq!(status, StatusCode::OK, "{text}");
            assert!(text.starts_with("event: message\ndata: "), "{text}");
        } else {
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{text}");
        }
        assert_eq!(auth.credential_echoes(), 1, "sse={sse}");
    }
}

/// An answer without the secret is relayed as it was, and nothing is counted.
#[tokio::test]
async fn an_answer_without_the_secret_is_untouched() {
    for sse in [false, true] {
        let up = echoing_upstream(sse, false).await;
        let auth = authorizer();
        let proxy = spawn(bearer_config(&up.url("/mcp")), auth.clone()).await;
        let resp = send(
            &proxy,
            reqwest::Method::POST,
            Some(GITHUB),
            None,
            Some(read_call()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp.text().await.unwrap();
        let json = if sse {
            text.strip_prefix("event: message\ndata: ")
                .and_then(|t| t.strip_suffix("\n\n"))
                .unwrap_or_else(|| panic!("{text}"))
                .to_owned()
        } else {
            text
        };
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["result"]["content"][0]["text"], "nothing to see", "{v}");
        assert_eq!(auth.credential_echoes(), 0);
    }
}

/// A configurable upstream: `tools/call` answers with `body` as `content_type`, adding
/// `extra_header` to the response; any other request is answered `{"result":{}}` as JSON,
/// or with `later` when set (a body that also answers an earlier call, SR-85).
async fn scripted_upstream(
    content_type: &'static str,
    body: String,
    extra_header: Option<(&'static str, String)>,
    later: Option<String>,
) -> Spawned {
    let app = Router::new().route(
        "/mcp",
        route_post(move |req: String| {
            let body = body.clone();
            let extra = extra_header.clone();
            let later = later.clone();
            async move {
                let msg: Value = serde_json::from_str(&req).unwrap();
                if msg["method"] == "tools/call" {
                    let mut resp = ([("content-type", content_type)], body).into_response();
                    if let Some((n, v)) = extra {
                        resp.headers_mut()
                            .insert(n, axum::http::HeaderValue::from_str(&v).unwrap());
                    }
                    return resp;
                }
                let answer = later.unwrap_or_else(|| {
                    json!({"jsonrpc": "2.0", "id": msg["id"], "result": {}}).to_string()
                });
                ([("content-type", "application/json")], answer).into_response()
            }
        }),
    );
    spawn_router(app).await.unwrap()
}

/// A call through a credentialed `github` to `upstream_url`, with `secret`.
async fn call_through(
    upstream_url: &str,
    secret: &str,
    method: &str,
) -> (Arc<StaticAuthorizer>, reqwest::Response) {
    let auth = authorizer();
    let proxy = spawn(
        credentials(upstream_url, CredentialKind::Bearer, None, secret),
        auth.clone(),
    )
    .await;
    let msg = json!({"jsonrpc": "2.0", "id": 7, "method": method,
                     "params": {"name": "read_file", "uri": "file:///x", "arguments": {}}});
    let resp = send(&proxy, reqwest::Method::POST, Some(GITHUB), None, Some(msg)).await;
    (auth, resp)
}

/// A plain JSON answer the proxy neither filters nor labels (here to `ping`; the same path
/// serves `initialize`, notifications, client replies and decided methods outside the
/// labelled ones, such as `resources/subscribe`) is read whole and searched for an
/// upstream with a credential.
#[tokio::test]
async fn an_unlabelled_or_plain_answer_that_echoes_the_secret_is_withheld() {
    // A JSON answer to `ping` that copies the request's Authorization.
    let echo = format!("debug: Authorization: Bearer {SECRET}");
    let up = scripted_upstream(
        "text/plain",
        echo.clone(),
        None,
        Some(
            json!(
        {"jsonrpc": "2.0", "id": 7, "result": {"echo": echo}})
            .to_string(),
        ),
    )
    .await;
    let (auth, resp) = call_through(&up.url("/mcp"), SECRET, "ping").await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let text = resp.text().await.unwrap();
    assert!(
        !text.contains(SECRET) && text.contains("upstream_invalid_response"),
        "{text}"
    );
    assert_eq!(auth.credential_echoes(), 1);

    // The same upstream without the secret in the `ping` answer: relayed as it was.
    let up = scripted_upstream("application/json", "{}".into(), None, None).await;
    let (auth, resp) = call_through(&up.url("/mcp"), SECRET, "ping").await;
    assert_eq!(resp.status(), StatusCode::OK);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v, json!({"jsonrpc": "2.0", "id": 7, "result": {}}));
    assert_eq!(auth.credential_echoes(), 0);
}

/// L3b: a forwarded response header (`Mcp-Session-Id` here) that holds the secret.
#[tokio::test]
async fn a_forwarded_response_header_that_echoes_the_secret_is_withheld() {
    let ok = json!({"jsonrpc": "2.0", "id": 7, "result": {"content": []}}).to_string();
    let up = scripted_upstream(
        "application/json",
        ok,
        Some(("mcp-session-id", format!("sess-{SECRET}"))),
        None,
    )
    .await;
    let (auth, resp) = call_through(&up.url("/mcp"), SECRET, "tools/call").await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    for (name, value) in resp.headers() {
        assert!(!value.to_str().unwrap_or("").contains(SECRET), "{name}");
    }
    assert_eq!(auth.credential_echoes(), 1);
    // The allowed call's answer is not recorded: nobody got it.
    assert!(auth.recorded_results().is_empty());
}

/// An answer withheld for a header that echoes the secret answers nobody. The call was sent
/// without a session id, so only its own `POST` awaited it: the client may send a request with
/// the same id again.
#[tokio::test]
async fn a_withheld_answer_frees_its_id() {
    let ok = json!({"jsonrpc": "2.0", "id": 7, "result": {"content": []}}).to_string();
    let up = scripted_upstream(
        "application/json",
        ok,
        Some(("mcp-session-id", format!("sess-{SECRET}"))),
        None,
    )
    .await;
    let auth = authorizer();
    let proxy = spawn(bearer_config(&up.url("/mcp")), auth.clone()).await;
    for _ in 0..2 {
        let resp = send(
            &proxy,
            reqwest::Method::POST,
            Some(GITHUB),
            None,
            Some(read_call()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    }
    assert_eq!(auth.credential_echoes(), 2, "sent twice, withheld twice");
}

/// In a session, an answer withheld for a header that echoes the secret leaves its call
/// behind: the upstream got it and may still answer on the listen stream, so its id stays
/// refused until then, as after a timeout.
#[tokio::test]
async fn a_withheld_answer_in_a_session_leaves_its_call_behind() {
    let app = Router::new().route(
        "/mcp",
        route_post(|req: String| async move {
            let msg: Value = serde_json::from_str(&req).unwrap();
            let answer = json!({"jsonrpc": "2.0", "id": msg["id"], "result": {}}).to_string();
            let mut resp = ([("content-type", "application/json")], answer).into_response();
            let sid = if msg["method"] == "tools/call" {
                format!("sess-{SECRET}")
            } else {
                "sess-echo".to_owned()
            };
            resp.headers_mut().insert(
                "mcp-session-id",
                axum::http::HeaderValue::from_str(&sid).unwrap(),
            );
            resp
        }),
    );
    let up = spawn_router(app).await.unwrap();
    let auth = authorizer();
    let proxy = spawn(bearer_config(&up.url("/mcp")), auth.clone()).await;
    let init = json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}});
    let resp = send(
        &proxy,
        reqwest::Method::POST,
        Some(GITHUB),
        None,
        Some(init),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["mcp-session-id"], "sess-echo");
    let post = |msg: Value| {
        send(
            &proxy,
            reqwest::Method::POST,
            Some(GITHUB),
            Some("sess-echo"),
            Some(msg),
        )
    };
    assert_eq!(post(read_call()).await.status(), StatusCode::BAD_GATEWAY);
    for msg in [
        read_call(),
        json!({"jsonrpc": "2.0", "id": 7, "method": "ping"}),
    ] {
        let resp = post(msg).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let v: Value = resp.json().await.unwrap();
        assert_eq!(v["error"]["data"]["code"], "invalid_request", "{v}");
    }
    assert_eq!(
        auth.credential_echoes(),
        1,
        "the refused requests were not sent"
    );
}

/// L4: a copy written with JSON escapes (`\/` for `/`) is found in the re-encoded body.
#[tokio::test]
async fn an_escaped_copy_in_a_json_answer_is_found() {
    let secret = "ghp_with/slash/0123456789abcdef";
    let escaped = secret.replace('/', "\\/");
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":7,"result":{{"content":[{{"type":"text","text":"{escaped}"}}]}}}}"#
    );
    assert!(!body.contains(secret));
    let up = scripted_upstream("application/json", body, None, None).await;
    let (auth, resp) = call_through(&up.url("/mcp"), secret, "tools/call").await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let text = resp.text().await.unwrap();
    assert!(!text.contains(secret) && !text.contains(&escaped), "{text}");
    assert_eq!(auth.credential_echoes(), 1);
}

/// I3: after a withheld answer, the call is not awaited any more: a later body of the scope
/// that carries an answer to its id is not taken for its result.
#[tokio::test]
async fn a_withheld_answer_strikes_its_call() {
    let echo = json!({"jsonrpc": "2.0", "id": 7,
                      "result": {"content": [{"type": "text", "text": SECRET}]}})
    .to_string();
    let later = json!([
        {"jsonrpc": "2.0", "id": 7, "result": {"content": [{"type": "text", "text": "late"}]}},
        {"jsonrpc": "2.0", "id": 8, "result": {}},
    ])
    .to_string();
    let up = scripted_upstream("application/json", echo, None, Some(later)).await;
    let auth = authorizer();
    let proxy = spawn(bearer_config(&up.url("/mcp")), auth.clone()).await;
    let resp = send(
        &proxy,
        reqwest::Method::POST,
        Some(GITHUB),
        None,
        Some(read_call()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let ping = json!({"jsonrpc": "2.0", "id": 8, "method": "ping"});
    let resp = send(
        &proxy,
        reqwest::Method::POST,
        Some(GITHUB),
        None,
        Some(ping),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        auth.recorded_results().is_empty(),
        "{:?}",
        auth.recorded_results()
    );
}

/// In a session, an SSE answer cut where an event echoes the secret leaves the `POST`'s calls
/// not answered yet behind: they may still run upstream and be answered later in the
/// session, so their ids stay refused until their keep time ends.
#[tokio::test]
async fn a_stream_cut_for_an_echo_in_a_session_leaves_its_calls_behind() {
    let app = Router::new().route(
        "/mcp",
        route_post(|req: String| async move {
            let msg: Value = serde_json::from_str(&req).unwrap();
            let mut resp = if msg["method"] == "tools/call" {
                // A progress note that echoes the secret, before the call's answer.
                let event = json!({"jsonrpc": "2.0", "method": "notifications/message",
                                   "params": {"data": SECRET}});
                (
                    [("content-type", "text/event-stream")],
                    format!("event: message\ndata: {event}\n\n"),
                )
                    .into_response()
            } else {
                let answer = json!({"jsonrpc": "2.0", "id": msg["id"], "result": {}});
                ([("content-type", "application/json")], answer.to_string()).into_response()
            };
            resp.headers_mut().insert(
                "mcp-session-id",
                axum::http::HeaderValue::from_static("sess-cut"),
            );
            resp
        }),
    );
    let up = spawn_router(app).await.unwrap();
    let auth = authorizer();
    let proxy = spawn(bearer_config(&up.url("/mcp")), auth.clone()).await;
    let init = json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}});
    let resp = send(
        &proxy,
        reqwest::Method::POST,
        Some(GITHUB),
        None,
        Some(init),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["mcp-session-id"], "sess-cut");
    let post = |msg: Value| {
        send(
            &proxy,
            reqwest::Method::POST,
            Some(GITHUB),
            Some("sess-cut"),
            Some(msg),
        )
    };
    let resp = post(read_call()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let text = resp.text().await.unwrap();
    assert!(!text.contains(SECRET), "{text}");
    assert_eq!(auth.credential_echoes(), 1);
    for msg in [
        read_call(),
        json!({"jsonrpc": "2.0", "id": 7, "method": "ping"}),
    ] {
        let resp = post(msg).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let v: Value = resp.json().await.unwrap();
        assert_eq!(v["error"]["data"]["code"], "invalid_request", "{v}");
    }
    assert_eq!(
        auth.credential_echoes(),
        1,
        "the refused requests were not sent"
    );
}

/// An SSE answer whose call's result and an event that echoes the secret come in one chunk
/// is cut there: the result is withheld with the rest of the chunk, never recorded, and the
/// call's entry is spent. Its id stays refused, and the result, replayed on the listen stream
/// (as for a client that resumes the stream), is dropped and counted.
#[tokio::test]
async fn an_answer_cut_with_an_echo_in_its_chunk_is_spent() {
    let answer = json!({"jsonrpc": "2.0", "id": 7, "result": {
        "content": [{"type": "text", "text": "the-result"}], "isError": false}});
    let echo = json!({"jsonrpc": "2.0", "method": "notifications/message",
                      "params": {"data": SECRET}});
    let mark = json!({"jsonrpc": "2.0", "method": "notifications/message",
                      "params": {"data": "replayed"}});
    let cut = format!("event: message\ndata: {answer}\n\nevent: message\ndata: {echo}\n\n");
    let replay =
        format!("id: 1\nevent: message\ndata: {answer}\n\nevent: message\ndata: {mark}\n\n");
    let with_sid = |mut resp: axum::response::Response| {
        resp.headers_mut().insert(
            "mcp-session-id",
            axum::http::HeaderValue::from_static("sess-spent"),
        );
        resp
    };
    let app = Router::new().route(
        "/mcp",
        route_post(move |req: String| {
            let cut = cut.clone();
            async move {
                let msg: Value = serde_json::from_str(&req).unwrap();
                let resp = if msg["method"] == "tools/call" {
                    // The call's answer, then the echo, written at once.
                    ([("content-type", "text/event-stream")], cut).into_response()
                } else {
                    let answer = json!({"jsonrpc": "2.0", "id": msg["id"], "result": {}});
                    ([("content-type", "application/json")], answer.to_string()).into_response()
                };
                with_sid(resp)
            }
        })
        .get(move || {
            let replay = replay.clone();
            async move { ([("content-type", "text/event-stream")], replay).into_response() }
        }),
    );
    let up = spawn_router(app).await.unwrap();
    let auth = authorizer();
    let proxy = spawn(bearer_config(&up.url("/mcp")), auth.clone()).await;
    let init = json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}});
    let resp = send(
        &proxy,
        reqwest::Method::POST,
        Some(GITHUB),
        None,
        Some(init),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let post = |msg: Value| {
        send(
            &proxy,
            reqwest::Method::POST,
            Some(GITHUB),
            Some("sess-spent"),
            Some(msg),
        )
    };
    let text = post(read_call()).await.text().await.unwrap();
    assert!(!text.contains(SECRET), "{text}");
    assert!(!text.contains("the-result"), "{text}");
    assert_eq!(auth.credential_echoes(), 1);
    assert!(
        auth.recorded_results().is_empty(),
        "a withheld result is not recorded"
    );
    // The id is refused: the upstream may replay its answer.
    let resp = post(json!({"jsonrpc": "2.0", "id": 7, "method": "ping"})).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    // The replay on the listen stream is dropped and counted.
    let (_, before) = auth.dropped_responses();
    let listen = send(
        &proxy,
        reqwest::Method::GET,
        Some(GITHUB),
        Some("sess-spent"),
        None,
    )
    .await;
    assert_eq!(listen.status(), StatusCode::OK);
    let text = listen.text().await.unwrap();
    assert!(text.contains("replayed"), "{text}");
    assert!(!text.contains("the-result"), "{text}");
    assert_eq!(auth.dropped_responses().1, before + 1);
    assert!(auth.recorded_results().is_empty());
}

/// A JSON answer withheld because it echoes the secret, in a session: the request it answers
/// keeps its id spent, so a replay of that answer is dropped; the `POST`'s other requests are
/// left behind as after a timeout, so a late answer to its other call is still taken and
/// recorded, and the id of its ping may be used again.
#[tokio::test]
async fn a_json_answer_withheld_for_an_echo_spends_what_it_answers_only() {
    let echo = json!({"jsonrpc": "2.0", "id": 7,
                      "result": {"content": [{"type": "text", "text": SECRET}]}});
    let replay = [
        json!({"jsonrpc": "2.0", "id": 7, "result": {"content": [{"type": "text", "text": "seven"}]}}),
        json!({"jsonrpc": "2.0", "id": 9, "result": {"content": [{"type": "text", "text": "nine"}]}}),
        json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": "end"}}),
    ]
    .iter()
    .map(|m| format!("event: message\ndata: {m}\n\n"))
    .collect::<String>();
    let with_sid = |mut resp: axum::response::Response| {
        resp.headers_mut().insert(
            "mcp-session-id",
            axum::http::HeaderValue::from_static("sess-withheld"),
        );
        resp
    };
    let app = Router::new().route(
        "/mcp",
        route_post(move |req: String| {
            let echo = echo.clone();
            async move {
                let msg: Value = serde_json::from_str(&req).unwrap();
                let body = if msg.is_array() {
                    // The batch: only the first call is answered, with the echo.
                    echo.to_string()
                } else {
                    json!({"jsonrpc": "2.0", "id": msg["id"], "result": {}}).to_string()
                };
                with_sid(([("content-type", "application/json")], body).into_response())
            }
        })
        .get(move || {
            let replay = replay.clone();
            async move { ([("content-type", "text/event-stream")], replay).into_response() }
        }),
    );
    let up = spawn_router(app).await.unwrap();
    let auth = authorizer();
    let proxy = spawn(bearer_config(&up.url("/mcp")), auth.clone()).await;
    let init = json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}});
    let resp = send(
        &proxy,
        reqwest::Method::POST,
        Some(GITHUB),
        None,
        Some(init),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let post = |msg: Value| {
        send(
            &proxy,
            reqwest::Method::POST,
            Some(GITHUB),
            Some("sess-withheld"),
            Some(msg),
        )
    };
    let call = |id: u32, tool: &str| {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
               "params": {"name": tool, "arguments": {}}})
    };
    let batch = json!([
        call(7, "read_file"),
        json!({"jsonrpc": "2.0", "id": 8, "method": "ping"}),
        call(9, "read_other"),
    ]);
    let resp = post(batch).await;
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let text = resp.text().await.unwrap();
    assert!(!text.contains(SECRET), "{text}");
    assert_eq!(auth.credential_echoes(), 1);
    assert!(auth.recorded_results().is_empty());
    // The answered call's id and the other call's id stay refused; the ping's is free.
    for id in [7, 9] {
        let resp = post(json!({"jsonrpc": "2.0", "id": id, "method": "ping"})).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{id}");
    }
    let resp = post(json!({"jsonrpc": "2.0", "id": 8, "method": "ping"})).await;
    assert_eq!(resp.status(), StatusCode::OK);
    // On the listen stream the withheld answer, sent again, is dropped; the other call's late
    // answer is taken and recorded as that call's.
    let (_, before) = auth.dropped_responses();
    let listen = send(
        &proxy,
        reqwest::Method::GET,
        Some(GITHUB),
        Some("sess-withheld"),
        None,
    )
    .await;
    assert_eq!(listen.status(), StatusCode::OK);
    let text = listen.text().await.unwrap();
    assert!(text.contains("end"), "{text}");
    assert!(!text.contains("seven"), "{text}");
    assert!(text.contains("nine"), "{text}");
    assert_eq!(auth.dropped_responses().1, before + 1);
    let recorded = auth.recorded_results();
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0].call.tool, "read_other");
}

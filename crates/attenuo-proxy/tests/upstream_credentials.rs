//! ADR-0030: the proxy adds an upstream's configured credential to every request it sends
//! there, over real sockets, against a fake upstream that records the headers it received.
//! The agent's own `Authorization` (its attenuo token) and any header of the agent with the
//! credential's name never reach the upstream; a denied call sends nothing; a redirect does
//! not carry the credential anywhere; and the secret is in no record or `Debug`. Logs:
//! `upstream_credential_logs.rs`.

use std::sync::{Arc, Mutex};

use attenuo_core::Capability;
use attenuo_proxy::testing::{
    spawn_router, test_chain, FakeMcpServer, RecordedRequest, Spawned, StaticAuthorizer,
};
use attenuo_proxy::{
    router, CredentialConfig, CredentialKind, ProxyConfig, UpstreamConfig, UpstreamCredential,
    UpstreamCredentials,
};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post as route_post;
use axum::Router;
use serde_json::{json, Value};

const SERVER: &str = "github";
const TOKEN: &str = "attenuo-agent-token-abc";
const SECRET: &str = "ghp_UPSTREAM-s3cr3t-0123456789";

fn authorizer() -> Arc<StaticAuthorizer> {
    Arc::new(StaticAuthorizer::new().with_chain(
        TOKEN,
        test_chain(
            "user:alice",
            "agent:reader",
            [Capability::new(SERVER, "read_*")],
        ),
    ))
}

/// A proxy for `upstream_url` whose upstream has the credential `kind` (with `header` for
/// [`CredentialKind::Header`]), resolved for `resolved_url`.
fn config(
    upstream_url: &str,
    kind: CredentialKind,
    header: Option<&str>,
    resolved_url: &str,
) -> ProxyConfig {
    let mut source = CredentialConfig::new(kind).with_secret_env("UNUSED_IN_THE_PROXY");
    if let Some(h) = header {
        source = source.with_header(h);
    }
    let mut credentials = UpstreamCredentials::new();
    credentials.insert(
        SERVER,
        UpstreamCredential::new(kind, header, SECRET, resolved_url).unwrap(),
    );
    ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(SERVER, upstream_url).with_credential(source)],
    )
    .with_credentials(credentials)
}

async fn spawn(config: ProxyConfig, authorizer: Arc<StaticAuthorizer>) -> Spawned {
    spawn_router(router(config, authorizer)).await.unwrap()
}

/// `POST /mcp/github` with the agent's token, and the agent's own `extra` headers.
async fn post(proxy: &Spawned, body: Value, extra: &[(&str, &str)]) -> reqwest::Response {
    let mut req = reqwest::Client::new()
        .post(proxy.url(&format!("/mcp/{SERVER}")))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .bearer_auth(TOKEN);
    for (name, value) in extra {
        req = req.header(*name, *value);
    }
    req.body(body.to_string()).send().await.unwrap()
}

fn call(id: u64, tool: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": tool, "arguments": {"path": "README.md"}}})
}

/// Every value of `name` across the recorded requests, as text.
fn values(requests: &[RecordedRequest], name: &str) -> Vec<String> {
    requests
        .iter()
        .flat_map(|r| r.headers.get_all(name).iter())
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .collect()
}

/// No header value of any recorded request holds the agent's token.
fn assert_no_agent_token(requests: &[RecordedRequest]) {
    for r in requests {
        for (name, value) in &r.headers {
            let text = String::from_utf8_lossy(value.as_bytes());
            assert!(
                !text.contains(TOKEN),
                "{} {name} carried the agent's token",
                r.method
            );
        }
    }
}

#[tokio::test]
async fn an_allowed_call_carries_the_bearer_and_never_the_agents_token() {
    let fake = FakeMcpServer::new(&["read_file"])
        .with_required_header("authorization", &format!("Bearer {SECRET}"));
    let up = fake.spawn().await.unwrap();
    let url = up.url("/mcp");
    let auth = authorizer();
    let proxy = spawn(
        config(&url, CredentialKind::Bearer, None, &url),
        auth.clone(),
    )
    .await;

    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
    assert_eq!(post(&proxy, init, &[]).await.status(), StatusCode::OK);
    let list = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"});
    let resp = post(&proxy, list, &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = post(&proxy, call(3, "read_file"), &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let v: Value = resp.json().await.unwrap();
    assert!(v["result"].is_object(), "{v}");

    let requests = fake.recorded_requests();
    assert_eq!(requests.len(), 3);
    // Exactly one Authorization per request, the configured one.
    assert_eq!(
        values(&requests, "authorization"),
        vec![format!("Bearer {SECRET}"); 3]
    );
    assert_no_agent_token(&requests);

    // The allowed call's record names the kind, never the value.
    let decisions = auth.decisions();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].upstream_credential.as_deref(), Some("bearer"));
    let json = serde_json::to_string(&decisions[0]).unwrap();
    assert!(json.contains(r#""upstream_credential":"bearer""#), "{json}");
    assert!(!json.contains(SECRET) && !json.contains("s3cr3t"), "{json}");
}

#[tokio::test]
async fn a_denied_call_sends_nothing_and_records_no_credential() {
    let fake = FakeMcpServer::new(&["read_file", "delete_repo"]);
    let up = fake.spawn().await.unwrap();
    let url = up.url("/mcp");
    let auth = authorizer();
    let proxy = spawn(
        config(&url, CredentialKind::Bearer, None, &url),
        auth.clone(),
    )
    .await;

    let resp = post(&proxy, call(1, "delete_repo"), &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["error"]["code"], -32003, "{v}");
    assert!(
        fake.recorded_requests().is_empty(),
        "a denied call reached the upstream"
    );
    let decisions = auth.decisions();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].upstream_credential, None);
    assert!(!serde_json::to_string(&decisions[0])
        .unwrap()
        .contains("upstream_credential"));
}

#[tokio::test]
async fn an_agents_header_of_the_same_name_does_not_win() {
    let fake = FakeMcpServer::new(&["read_file"]).with_required_header("x-api-key", SECRET);
    let up = fake.spawn().await.unwrap();
    let url = up.url("/mcp");
    let auth = authorizer();
    let proxy = spawn(
        config(&url, CredentialKind::Header, Some("X-Api-Key"), &url),
        auth.clone(),
    )
    .await;

    let resp = post(
        &proxy,
        call(1, "read_file"),
        &[
            ("x-api-key", "agent-chosen-key"),
            ("X-API-KEY", "agent-chosen-key-2"),
            ("x-other", "agent"),
        ],
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let requests = fake.recorded_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(values(&requests, "x-api-key"), vec![SECRET.to_owned()]);
    // Neither the agent's Authorization nor any other header of its own is forwarded.
    assert!(values(&requests, "authorization").is_empty());
    assert!(values(&requests, "x-other").is_empty());
    assert_no_agent_token(&requests);
    assert_eq!(
        auth.decisions()[0].upstream_credential.as_deref(),
        Some("header")
    );
}

/// Without a credential the agent's `Authorization` was never forwarded either: what the
/// proxy did before ADR-0030 and still does.
#[tokio::test]
async fn without_a_credential_no_authorization_reaches_the_upstream() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = fake.spawn().await.unwrap();
    let auth = authorizer();
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(SERVER, up.url("/mcp"))],
    );
    let proxy = spawn(config, auth.clone()).await;
    let resp = post(&proxy, call(1, "read_file"), &[("x-api-key", "agent")]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let requests = fake.recorded_requests();
    assert_eq!(requests.len(), 1);
    assert!(values(&requests, "authorization").is_empty());
    assert!(values(&requests, "x-api-key").is_empty());
    assert_no_agent_token(&requests);
    assert_eq!(auth.decisions()[0].upstream_credential, None);
}

/// The listen stream, the session `DELETE` and the `DELETE` the proxy sends itself for a
/// session it refused carry the credential too: the upstream would refuse them without it.
#[tokio::test]
async fn get_delete_and_the_proxys_own_delete_carry_it() {
    let fake = FakeMcpServer::new(&["read_file"])
        .with_listen_stream(true)
        .with_fresh_session_ids(true)
        .with_required_header("authorization", &format!("Bearer {SECRET}"));
    let up = fake.spawn().await.unwrap();
    let url = up.url("/mcp");
    let mut config = config(&url, CredentialKind::Bearer, None, &url);
    config.max_sessions_per_principal = 1;
    let proxy = spawn(config, authorizer()).await;

    let init = || json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
    let resp = post(&proxy, init(), &[]).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let sid = resp.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    // A second session is one too many: the proxy deletes it at the upstream itself.
    let resp = post(&proxy, init(), &[]).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

    let client = reqwest::Client::new();
    let resp = client
        .get(proxy.url(&format!("/mcp/{SERVER}")))
        .header("accept", "text/event-stream")
        .header("mcp-session-id", &sid)
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    drop(resp);
    let resp = client
        .delete(proxy.url(&format!("/mcp/{SERVER}")))
        .header("mcp-session-id", &sid)
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let requests = fake.recorded_requests();
    let methods: Vec<&str> = requests.iter().map(|r| r.method.as_str()).collect();
    assert_eq!(methods, ["POST", "POST", "DELETE", "GET", "DELETE"]);
    assert_eq!(
        values(&requests, "authorization"),
        vec![format!("Bearer {SECRET}"); 5]
    );
    assert_no_agent_token(&requests);
    assert_eq!(fake.deleted_sessions().len(), 2);
}

/// A redirect is not followed, so the credential reaches no other host; the redirect target
/// sees nothing at all.
#[tokio::test]
async fn a_redirect_does_not_carry_the_credential() {
    let target = FakeMcpServer::new(&["read_file"]);
    let target_up = target.spawn().await.unwrap();
    let location = target_up.url("/mcp");
    let seen: Arc<Mutex<Vec<Option<String>>>> = Arc::default();
    let seen_by_upstream = seen.clone();
    let redirecting = Router::new().route(
        "/mcp",
        route_post(move |headers: axum::http::HeaderMap| {
            let location = location.clone();
            let seen = seen_by_upstream.clone();
            async move {
                seen.lock().unwrap().push(
                    headers
                        .get("authorization")
                        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()),
                );
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(header::LOCATION, location)],
                    "",
                )
                    .into_response()
            }
        }),
    );
    let up = spawn_router(redirecting).await.unwrap();
    let url = up.url("/mcp");
    let proxy = spawn(
        config(&url, CredentialKind::Bearer, None, &url),
        authorizer(),
    )
    .await;

    let resp = post(&proxy, call(1, "read_file"), &[]).await;
    assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
    assert!(resp.headers().get(header::LOCATION).is_none());
    // The configured upstream got it once; the redirect target got no request.
    assert_eq!(
        *seen.lock().unwrap(),
        vec![Some(format!("Bearer {SECRET}"))]
    );
    assert!(target.recorded_requests().is_empty());
}

/// A credential resolved for another URL is not used: an upstream whose configuration names
/// a credential is then not mounted (fail closed), and one that names none gets none.
#[tokio::test]
async fn a_credential_resolved_for_another_url_is_never_sent() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = fake.spawn().await.unwrap();
    let url = up.url("/mcp");
    let elsewhere = "https://elsewhere.example/mcp";

    let proxy = spawn(
        config(&url, CredentialKind::Bearer, None, elsewhere),
        authorizer(),
    )
    .await;
    let resp = post(&proxy, call(1, "read_file"), &[]).await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let mut credentials = UpstreamCredentials::new();
    credentials.insert(
        SERVER,
        UpstreamCredential::new(CredentialKind::Bearer, None, SECRET, elsewhere).unwrap(),
    );
    let plain = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(SERVER, &url)],
    )
    .with_credentials(credentials);
    let proxy = spawn(plain, authorizer()).await;
    assert_eq!(
        post(&proxy, call(1, "read_file"), &[]).await.status(),
        StatusCode::OK
    );
    let requests = fake.recorded_requests();
    assert_eq!(requests.len(), 1);
    assert!(values(&requests, "authorization").is_empty());
}

/// An upstream that takes a user's own credential is not mounted, also when a shared one was
/// resolved for it: the shared one never stands in for the user's (ADR-0046).
#[tokio::test]
async fn a_shared_credential_never_stands_in_for_a_users_own() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = fake.spawn().await.unwrap();
    let url = up.url("/mcp");
    for resolved in [Some(url.as_str()), None] {
        let mut credentials = UpstreamCredentials::new();
        if let Some(url) = resolved {
            credentials.insert(
                SERVER,
                UpstreamCredential::new(CredentialKind::Bearer, None, SECRET, url).unwrap(),
            );
        }
        let credential = CredentialConfig::new(CredentialKind::UserExchange);
        let config = ProxyConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            vec![UpstreamConfig::new(SERVER, &url).with_credential(credential)],
        )
        .with_credentials(credentials);
        let proxy = spawn(config, authorizer()).await;
        let resp = post(&proxy, call(1, "read_file"), &[]).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
    assert!(fake.recorded_requests().is_empty());
}

#[test]
fn the_configs_debug_never_shows_the_secret() {
    let config = config(
        "https://u.example/mcp",
        CredentialKind::Bearer,
        None,
        "https://u.example/mcp",
    );
    let text = format!("{config:?} {config:#?}");
    assert!(!text.contains(SECRET) && !text.contains("s3cr3t"), "{text}");
    assert!(text.contains("[redacted]"), "{text}");
    // Serialized, the config holds a digest of what secret_env names, never the
    // name itself (it may be a mistyped secret) and never the secret.
    let json = serde_json::to_string(&config).unwrap();
    assert!(!json.contains(SECRET), "{json}");
    assert!(!json.contains("UNUSED_IN_THE_PROXY"), "{json}");
    assert!(json.contains("\"secret_env\":\"sha256:"), "{json}");
}

/// ADR-0039 section 9: a browser sends the console's session cookie to the main listener when
/// both are on one host (cookies are not scoped by port). The proxy forwards only the request
/// headers it lists, so no `Cookie` header of the agent, the console's or any other, reaches
/// the upstream: not on a call, not on the listen stream, not on a session's `DELETE`.
#[tokio::test]
async fn no_cookie_of_the_agent_reaches_the_upstream() {
    let fake = FakeMcpServer::new(&["read_file"]).with_listen_stream(true);
    let up = fake.spawn().await.unwrap();
    let url = up.url("/mcp");
    let proxy = spawn(
        config(&url, CredentialKind::Bearer, None, &url),
        authorizer(),
    )
    .await;
    let cookies = [
        (
            "cookie",
            "__Host-attenuo-session=c2Vzc2lvbg; __Host-attenuo-login=bG9naW4",
        ),
        ("cookie", "app=other"),
    ];
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
    let resp = post(&proxy, init, &cookies).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let sid = resp.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        post(&proxy, call(2, "read_file"), &cookies).await.status(),
        StatusCode::OK
    );
    let mut listen = reqwest::Client::new()
        .get(proxy.url(&format!("/mcp/{SERVER}")))
        .header("accept", "text/event-stream")
        .header("mcp-session-id", &sid)
        .bearer_auth(TOKEN);
    let mut delete = reqwest::Client::new()
        .delete(proxy.url(&format!("/mcp/{SERVER}")))
        .header("mcp-session-id", &sid)
        .bearer_auth(TOKEN);
    for (name, value) in cookies {
        listen = listen.header(name, value);
        delete = delete.header(name, value);
    }
    let resp = listen.send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    drop(resp);
    assert!(delete.send().await.unwrap().status().is_success());
    let requests = fake.recorded_requests();
    let methods: Vec<String> = requests.iter().map(|r| r.method.to_string()).collect();
    for m in ["POST", "GET", "DELETE"] {
        assert!(
            methods.iter().any(|x| x == m),
            "{m} not recorded: {methods:?}"
        );
    }
    assert!(values(&requests, "cookie").is_empty());
    for r in &requests {
        for (name, value) in &r.headers {
            let text = String::from_utf8_lossy(value.as_bytes());
            assert!(!text.contains("attenuo-session"), "{} {name}", r.method);
        }
    }
}

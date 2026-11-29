//! The agent's `Mcp-Protocol-Version` reaches the upstream, over real sockets, against a fake
//! upstream that records every header it receives: on `POST`, `GET` and `DELETE`, only as one
//! header whose value is `YYYY-MM-DD` in ASCII digits. Anything else is dropped (as every value
//! was before the proxy forwarded the header) and the request still goes through. The proxy's
//! own `DELETE` of a session it refused carries the version of the request that opened it. With
//! an upstream credential, the header goes next to the credential, and an answer whose
//! `Mcp-Protocol-Version` holds the secret is still withheld.

use std::sync::Arc;

use attenuo_core::Capability;
use attenuo_proxy::testing::{
    spawn_router, test_chain, FakeMcpServer, RecordedRequest, Spawned, StaticAuthorizer,
};
use attenuo_proxy::{
    router, CredentialConfig, CredentialKind, ProxyConfig, UpstreamConfig, UpstreamCredential,
    UpstreamCredentials,
};
use axum::http::{HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::any;
use axum::Router;
use reqwest::Method;
use serde_json::{json, Value};

const SERVER: &str = "github";
const ALICE: &str = "alice";
const VERSION: &str = "2025-06-18";

fn authorizer() -> Arc<StaticAuthorizer> {
    Arc::new(StaticAuthorizer::new().with_chain(
        ALICE,
        test_chain("user:alice", "agent:a", [Capability::new(SERVER, "*")]),
    ))
}

fn ping(id: u64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "ping"})
}

fn initialize() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
           "params": {"protocolVersion": VERSION, "capabilities": {},
                      "clientInfo": {"name": "t", "version": "0"}}})
}

/// A `method` request to the proxy's `/mcp/github` with `versions` as `Mcp-Protocol-Version`
/// headers, one field each, and a JSON-RPC `body` for a `POST`.
async fn send(
    proxy: &Spawned,
    method: Method,
    versions: &[HeaderValue],
    body: Option<&Value>,
) -> reqwest::Response {
    send_in(proxy, method, None, versions, body).await
}

/// [`send`] in the session `session`.
async fn send_in(
    proxy: &Spawned,
    method: Method,
    session: Option<&str>,
    versions: &[HeaderValue],
    body: Option<&Value>,
) -> reqwest::Response {
    let mut headers = reqwest::header::HeaderMap::new();
    for v in versions {
        headers.append("mcp-protocol-version", v.clone());
    }
    let mut req = reqwest::Client::new()
        .request(method, proxy.url(&format!("/mcp/{SERVER}")))
        .header("accept", "application/json, text/event-stream")
        .bearer_auth(ALICE)
        .headers(headers);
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

/// The request went through to the upstream and its answer was relayed: `200` for a `POST`;
/// the fake's `405` for a `GET` (it has no listen stream) and its `400` for a `DELETE` without
/// a session id.
fn assert_relayed(method: &Method, status: StatusCode, what: &str) {
    let want = match *method {
        Method::POST => StatusCode::OK,
        Method::GET => StatusCode::METHOD_NOT_ALLOWED,
        _ => StatusCode::BAD_REQUEST,
    };
    assert_eq!(status, want, "{method} {what}: not refused, relayed");
}

/// The `Mcp-Protocol-Version` values of `r`, as bytes.
fn versions_of(r: &RecordedRequest) -> Vec<Vec<u8>> {
    r.headers
        .get_all("mcp-protocol-version")
        .iter()
        .map(|v| v.as_bytes().to_vec())
        .collect()
}

async fn proxy_for(fake: &FakeMcpServer) -> (Spawned, Spawned) {
    let up = fake.spawn().await.unwrap();
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(SERVER, up.url("/mcp"))],
    );
    let proxy = spawn_router(router(config, authorizer())).await.unwrap();
    (proxy, up)
}

#[tokio::test]
async fn a_valid_version_reaches_the_upstream_on_post_get_and_delete() {
    let fake = FakeMcpServer::new(&["read_file"]).with_session_id("sess-1");
    let (proxy, _up) = proxy_for(&fake).await;
    let v = HeaderValue::from_static(VERSION);

    // A client sends the version after `initialize`; this one sends it there too.
    let resp = send(
        &proxy,
        Method::POST,
        std::slice::from_ref(&v),
        Some(&initialize()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let sid = Some("sess-1");
    let resp = send_in(
        &proxy,
        Method::POST,
        sid,
        std::slice::from_ref(&v),
        Some(&ping(1)),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    // The fake has no listen stream: its `405` is relayed.
    let resp = send_in(&proxy, Method::GET, sid, std::slice::from_ref(&v), None).await;
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    let resp = send_in(&proxy, Method::DELETE, sid, std::slice::from_ref(&v), None).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(fake.deleted_sessions(), ["sess-1"]);

    let requests = fake.recorded_requests();
    let methods: Vec<&str> = requests.iter().map(|r| r.method.as_str()).collect();
    assert_eq!(methods, ["POST", "POST", "GET", "DELETE"]);
    for r in &requests {
        assert_eq!(
            versions_of(r),
            vec![VERSION.as_bytes().to_vec()],
            "{}: exactly the one value",
            r.method
        );
    }

    // Without the header, none is invented.
    let resp = send(&proxy, Method::POST, &[], Some(&ping(2))).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let last = fake.recorded_requests().pop().unwrap();
    assert!(versions_of(&last).is_empty());
}

/// Values that are not `YYYY-MM-DD` in ASCII digits: dropped, and the request goes on.
#[tokio::test]
async fn a_malformed_or_oversized_version_is_dropped_and_the_request_still_goes_through() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let (proxy, _up) = proxy_for(&fake).await;
    let oversized = format!("{VERSION}{}", "0".repeat(8 * 1024));
    let bad: Vec<HeaderValue> = [
        "2025-6-18",
        "2025-06-1",
        "2025-06-188",
        "20250618",
        "2025/06/18",
        "2025-06-18,2025-03-26",
        "2025-06-18 2025",
        "abcd-ef-gh",
        "2025-0a-18",
        "-2025-06-18",
        "DRAFT-2026-v1",
        "latest",
        oversized.as_str(),
    ]
    .iter()
    .map(|s| HeaderValue::from_str(s).unwrap())
    .chain([
        // Not ASCII digits: full-width digits (UTF-8), and a byte above 0x7F.
        HeaderValue::from_bytes("２０２５-06-18".as_bytes()).unwrap(),
        HeaderValue::from_bytes(b"2025-06-1\xb8").unwrap(),
        HeaderValue::from_static(""),
    ])
    .collect();

    for (i, value) in bad.iter().enumerate() {
        for method in [Method::POST, Method::GET, Method::DELETE] {
            let body = (method == Method::POST).then(|| ping(i as u64));
            let resp = send(
                &proxy,
                method.clone(),
                std::slice::from_ref(value),
                body.as_ref(),
            )
            .await;
            assert_relayed(&method, resp.status(), &format!("{value:?}"));
            let last = fake.recorded_requests().pop().unwrap();
            assert_eq!(last.method, method.as_str());
            assert!(
                versions_of(&last).is_empty(),
                "{method} {value:?} reached the upstream"
            );
        }
    }
}

/// Two or more headers, equal or not, are dropped whole: no value is picked.
#[tokio::test]
async fn a_repeated_version_header_is_dropped_whole() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let (proxy, _up) = proxy_for(&fake).await;
    let a = HeaderValue::from_static(VERSION);
    let b = HeaderValue::from_static("2025-03-26");
    for set in [
        vec![a.clone(), a.clone()],
        vec![a.clone(), b.clone()],
        vec![b.clone(), a.clone()],
        vec![a.clone(), HeaderValue::from_static("junk")],
    ] {
        for method in [Method::POST, Method::GET, Method::DELETE] {
            let body = (method == Method::POST).then(|| ping(9));
            let resp = send(&proxy, method.clone(), &set, body.as_ref()).await;
            assert_relayed(&method, resp.status(), &format!("{set:?}"));
            let last = fake.recorded_requests().pop().unwrap();
            assert!(versions_of(&last).is_empty(), "{method} {set:?}");
        }
    }
}

/// The proxy's own `DELETE` of a session it refused to bind (SR-49) carries the version of
/// the request whose answer opened that session, and none when that request had none.
#[tokio::test]
async fn the_proxys_own_delete_carries_the_requests_version() {
    let fake = FakeMcpServer::new(&["read_file"])
        .with_session_id("up")
        .with_fresh_session_ids(true);
    let up = fake.spawn().await.unwrap();
    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(SERVER, up.url("/mcp"))],
    )
    .with_max_sessions_per_principal(1);
    let proxy = spawn_router(router(config, authorizer())).await.unwrap();

    // The first session is bound; the next two are refused and deleted at the upstream.
    let resp = send(&proxy, Method::POST, &[], Some(&initialize())).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let v = HeaderValue::from_static(VERSION);
    let resp = send(&proxy, Method::POST, &[v], Some(&initialize())).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let resp = send(&proxy, Method::POST, &[], Some(&initialize())).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

    let deletes: Vec<RecordedRequest> = fake
        .recorded_requests()
        .into_iter()
        .filter(|r| r.method == "DELETE")
        .collect();
    assert_eq!(deletes.len(), 2);
    assert_eq!(versions_of(&deletes[0]), vec![VERSION.as_bytes().to_vec()]);
    assert!(versions_of(&deletes[1]).is_empty());
}

/// A secret for the credential tests, built at run time.
fn secret() -> String {
    format!("proto-test-secret-{}", "q7".repeat(12))
}

fn credentialed(url: &str, secret: &str) -> ProxyConfig {
    let mut credentials = UpstreamCredentials::new();
    credentials.insert(
        SERVER,
        UpstreamCredential::new(CredentialKind::Bearer, None, secret, url).unwrap(),
    );
    ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        vec![UpstreamConfig::new(SERVER, url)
            .with_credential(CredentialConfig::new(CredentialKind::Bearer).with_secret_env("X"))],
    )
    .with_credentials(credentials)
}

/// With a credential the version goes next to it, and the credential is unchanged.
#[tokio::test]
async fn with_a_credential_the_version_goes_next_to_it() {
    let secret = secret();
    let bearer = format!("Bearer {secret}");
    let fake = FakeMcpServer::new(&["read_file"]).with_required_header("authorization", &bearer);
    let up = fake.spawn().await.unwrap();
    let url = up.url("/mcp");
    let proxy = spawn_router(router(credentialed(&url, &secret), authorizer()))
        .await
        .unwrap();
    let v = HeaderValue::from_static(VERSION);
    let resp = send(
        &proxy,
        Method::POST,
        std::slice::from_ref(&v),
        Some(&ping(1)),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    // The fake wants a session id on `DELETE`: its `400` is relayed.
    let resp = send(&proxy, Method::DELETE, &[v], None).await;
    assert_relayed(&Method::DELETE, resp.status(), "with a credential");
    let requests = fake.recorded_requests();
    assert_eq!(requests.len(), 2);
    for r in requests {
        assert_eq!(versions_of(&r), vec![VERSION.as_bytes().to_vec()]);
        let auth: Vec<_> = r.headers.get_all("authorization").iter().collect();
        assert_eq!(auth.len(), 1);
        assert_eq!(auth[0].as_bytes(), bearer.as_bytes());
    }
}

/// The echo guard still reads the `Mcp-Protocol-Version` an upstream answers with: one that
/// holds the secret is withheld, on `POST` and `GET`.
#[tokio::test]
async fn an_answer_version_holding_the_secret_is_still_withheld() {
    let secret = secret();
    let echoed = secret.clone();
    let upstream = Router::new().route(
        "/mcp",
        any(move || {
            let echoed = echoed.clone();
            async move {
                (
                    StatusCode::OK,
                    [
                        ("content-type", "application/json".to_owned()),
                        ("mcp-protocol-version", echoed),
                    ],
                    json!({"jsonrpc": "2.0", "id": 1, "result": {}}).to_string(),
                )
                    .into_response()
            }
        }),
    );
    let up = spawn_router(upstream).await.unwrap();
    let url = up.url("/mcp");
    let proxy = spawn_router(router(credentialed(&url, &secret), authorizer()))
        .await
        .unwrap();
    let v = HeaderValue::from_static(VERSION);
    for method in [Method::POST, Method::GET] {
        let body = (method == Method::POST).then(|| ping(1));
        let resp = send(
            &proxy,
            method.clone(),
            std::slice::from_ref(&v),
            body.as_ref(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY, "{method}");
        assert!(resp.headers().get("mcp-protocol-version").is_none());
        let body: Value = resp.json().await.unwrap();
        assert_eq!(
            body["error"]["data"]["reason"], "upstream_invalid_response",
            "{method}: {body}"
        );
        assert!(!body.to_string().contains(&secret));
    }
}

//! `[limits] max_body_values` and the room that long request bodies share, over real
//! connections: what is refused and when, that callers nobody knows take no room of those who
//! are known, and that the AuthZEN routes check the bearer before they read a body.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use attenuo_policy::{ArgType, ToolAttrs};
use attenuo_proxy::testing::{FakeMcpServer, Spawned};
use attenuo_proxy::UpstreamConfig;
use attenuo_server::{AppState, Config};
use reqwest::StatusCode;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use common::Running;

const ADMIN: &str = "test-admin-token";
const AUTHZEN: [&str; 3] = [
    "/access/v1/evaluation",
    "/access/v1/evaluations",
    "/access/v1/search/action",
];
/// A body of this many bytes is one of about 16,000 units. With `max_body_values` 1000 and the
/// proxy's limit at 2 MiB the largest body has 18,384, and a medium one at most 1,838: a run has
/// room for one large one, and so has an address.
const LONG: usize = 2 * 1024 * 1024 - 1;

struct Harness {
    _upstream: Spawned,
    running: Option<Running>,
    state: Arc<AppState>,
    client: reqwest::Client,
    _dir: tempfile::TempDir,
}

impl Harness {
    async fn start(tweak: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let upstream = FakeMcpServer::new(&["read_file"]).spawn().await.unwrap();
        let policy = dir.path().join("policies.cedar");
        std::fs::write(
            &policy,
            "@id(\"reads\")\npermit(principal, action == Action::\"github/read_file\", resource);",
        )
        .unwrap();
        let mut cfg = Config::default();
        cfg.issuer.issuer = "https://attenuo.test".into();
        cfg.issuer.audience = "attenuo-test".into();
        cfg.issuer.private_key_pem_path = Some(dir.path().join("keys/issuer.pem"));
        cfg.policy.policies_path = Some(policy);
        cfg.policy.catalog = BTreeMap::from([(
            "github".to_string(),
            BTreeMap::from([(
                "read_file".to_string(),
                ToolAttrs::new()
                    .with_input("repo", ArgType::String)
                    .readonly(true),
            )]),
        )]);
        cfg.audit.sqlite_path = ":memory:".into();
        cfg.upstreams = vec![UpstreamConfig::new("github", upstream.url("/mcp"))];
        cfg.admin.token = Some(ADMIN.into());
        cfg.dev.allow_root_mint = true;
        cfg.limits.max_body_values = 1_000;
        cfg.proxy.max_request_body_bytes = 2 * 1024 * 1024;
        tweak(&mut cfg);
        let (router, state) = attenuo_server::build(&cfg).unwrap();
        let running = Running::start(cfg, state.clone(), router).await;
        Self {
            _upstream: upstream,
            running: Some(running),
            state,
            client: reqwest::Client::new(),
            _dir: dir,
        }
    }

    fn url(&self, path: &str) -> String {
        self.running.as_ref().unwrap().url(path)
    }

    async fn stop(self) {
        let Self { running, state, .. } = self;
        running.unwrap().stop(state).await;
    }

    async fn root(&self, subject: &str) -> String {
        self.root_of("planner", subject).await
    }

    async fn root_of(&self, agent: &str, subject: &str) -> String {
        let body = json!({
            "subject": subject,
            "issuer": "https://idp.example",
            "agent": agent,
            "capabilities": ["github:read_file"],
        });
        let (status, v) = self
            .post("/admin/root-token", Some(ADMIN), body.to_string())
            .await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v["access_token"].as_str().unwrap().to_owned()
    }

    async fn post(&self, path: &str, bearer: Option<&str>, body: String) -> (StatusCode, Value) {
        let mut req = self
            .client
            .post(self.url(path))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream");
        if let Some(bearer) = bearer {
            req = req.bearer_auth(bearer);
        }
        let resp = common::answer_of(req.body(body)).await;
        let status = resp.status();
        if status == StatusCode::SERVICE_UNAVAILABLE {
            assert_eq!(resp.headers()["retry-after"], "1");
        }
        (status, resp.json().await.unwrap_or_default())
    }

    /// A request whose body of [`LONG`] bytes has begun to arrive, and no more of it comes.
    async fn stalled(&self, path: &str, bearer: Option<&str>) -> TcpStream {
        let host = self.url("").trim_start_matches("http://").to_owned();
        let mut conn = TcpStream::connect(&host).await.unwrap();
        let auth = bearer.map_or(String::new(), |b| format!("Authorization: Bearer {b}\r\n"));
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n\
             Content-Length: {LONG}\r\n{auth}\r\n{{"
        );
        conn.write_all(head.as_bytes()).await.unwrap();
        conn
    }

    /// A [`stalled`](Self::stalled) request that holds room, and the answer of a long one beside
    /// it. Whichever of the two comes first has the room, so a stalled one that was refused is
    /// sent again.
    async fn filled(
        &self,
        stalled: (&str, Option<&str>),
        path: &str,
        bearer: Option<&str>,
        body: &str,
    ) -> (TcpStream, Value) {
        let end = std::time::Instant::now() + Duration::from_secs(20);
        let mut conn = self.stalled(stalled.0, stalled.1).await;
        loop {
            let (status, v) = self.post(path, bearer, body.to_owned()).await;
            if status == StatusCode::SERVICE_UNAVAILABLE {
                return (conn, v);
            }
            assert!(std::time::Instant::now() < end, "{path}: {status} {v}");
            let answered = conn.try_read(&mut [0; 1]).is_ok();
            if answered {
                conn = self.stalled(stalled.0, stalled.1).await;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Ask until the answer is `want`, for what other requests take or give back.
    async fn until(&self, want: StatusCode, path: &str, bearer: Option<&str>, body: &str) -> Value {
        let end = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            let (status, v) = self.post(path, bearer, body.to_owned()).await;
            if status == want {
                return v;
            }
            assert!(std::time::Instant::now() < end, "{path}: {status} {v}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn shed(&self) -> u64 {
        let text = self.state.metrics.render();
        let line = text
            .lines()
            .find_map(|l| l.strip_prefix("attenuo_requests_shed_total "));
        line.unwrap().parse().unwrap()
    }
}

/// `text`, and blanks up to [`LONG`] bytes: as JSON the same.
fn long(text: &str) -> String {
    format!("{text}{}", " ".repeat(LONG - text.len()))
}

fn call(n: usize) -> String {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": "read_file", "arguments": {"repo": "a", "rows": vec![0; n]}}})
    .to_string()
}

fn evaluation() -> String {
    json!({"subject": {"type": "agent", "id": "planner"},
           "action": {"name": "read_file", "properties": {"server": "github"}},
           "resource": {"type": "mcp_server", "id": "github"}})
    .to_string()
}

/// A body with more values than `max_body_values` is `413` at the proxy, and nothing of it
/// reaches the upstream. One at the limit is served.
#[tokio::test]
async fn a_call_with_too_many_values_is_refused_before_it_is_parsed() {
    let h = Harness::start(|_| {}).await;
    let root = h.root("alice").await;
    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string();
    let (status, v) = h.post("/mcp/github", Some(&root), list).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // The call has 17 values beside its rows.
    let (status, v) = h.post("/mcp/github", Some(&root), call(1_000 - 17)).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(v.get("result").is_some(), "{v}");
    let (status, v) = h.post("/mcp/github", Some(&root), call(1_001 - 17)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{v}");
    assert_eq!(v["error"]["data"]["reason"], "request_too_large", "{v}");
    let text = v["error"]["message"].as_str().unwrap();
    assert!(text.contains("1000 JSON values"), "{v}");
    h.stop().await;
}

/// A run has room for one of the largest bodies. Another long one gets `503` `overloaded`; its
/// short calls and the long ones of another run are served, and the room comes back when a client
/// goes away.
#[tokio::test]
async fn a_run_at_its_room_leaves_the_room_of_others() {
    let h = Harness::start(|_| {}).await;
    let (alice, bob) = (h.root("alice").await, h.root("bob").await);
    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string();
    let mcp = ("/mcp/github", Some(alice.as_str()));
    let (stalled, v) = h.filled(mcp, mcp.0, mcp.1, &long(&list)).await;
    assert_eq!(v["error"]["code"], -32006, "{v}");
    assert_eq!(v["error"]["data"]["reason"], "overloaded", "{v}");
    assert!(h.shed() >= 1);
    for (who, body) in [(&alice, list.clone()), (&bob, long(&list))] {
        let (status, v) = h.post("/mcp/github", Some(who), body).await;
        assert_eq!(status, StatusCode::OK, "{v}");
    }
    // The run has one room, at the AuthZEN routes too.
    let (status, v) = h.post(AUTHZEN[0], Some(&alice), long(&evaluation())).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    assert_eq!(v["error_description"], "overloaded", "{v}");
    drop(stalled);
    h.until(StatusCode::OK, "/mcp/github", Some(&alice), &long(&list))
        .await;
    h.stop().await;
}

/// Callers without a credential fill at most the room of their own: long calls of runs and of
/// operators are served beside them, and so are short bodies everywhere.
#[tokio::test]
async fn callers_nobody_knows_take_no_room_of_those_who_are_known() {
    let h = Harness::start(|_| {}).await;
    let root = h.root("alice").await;
    let (stalled, v) = h
        .filled(("/token", None), "/token", None, &long("{}"))
        .await;
    assert_eq!(v["error"], "temporarily_unavailable", "{v}");
    assert_eq!(v["error_description"], "overloaded", "{v}");
    let (status, v) = h.post("/token", None, "{}".to_owned()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");

    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string();
    let (status, v) = h.post("/mcp/github", Some(&root), long(&list)).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, v) = h.post(AUTHZEN[0], Some(&root), long(&evaluation())).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let revoke = json!({"subject": "nobody", "issuer": "https://idp.example"}).to_string();
    let (status, v) = h
        .post("/admin/leases/revoke", Some(ADMIN), long(&revoke))
        .await;
    assert_ne!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
    drop(stalled);
    h.until(StatusCode::BAD_REQUEST, "/token", None, &long("{}"))
        .await;
    h.stop().await;
}

/// The AuthZEN routes answer a missing or bad bearer without reading the body: here it never
/// arrives, and no room is taken for it.
#[tokio::test]
async fn the_authzen_routes_check_the_bearer_before_they_read_a_body() {
    let h = Harness::start(|_| {}).await;
    for path in AUTHZEN {
        for bearer in [None, Some("x.y.z")] {
            let mut conn = h.stalled(path, bearer).await;
            let mut answer = Vec::new();
            let mut buf = [0; 1024];
            while !String::from_utf8_lossy(&answer).contains("\r\n\r\n") {
                let n = tokio::time::timeout(Duration::from_secs(10), conn.read(&mut buf))
                    .await
                    .expect("an answer before the body")
                    .unwrap();
                assert!(n > 0, "closed without an answer");
                answer.extend_from_slice(&buf[..n]);
            }
            let answer = String::from_utf8_lossy(&answer).to_lowercase();
            assert!(answer.starts_with("http/1.1 401"), "{path}: {answer}");
            assert!(answer.contains("www-authenticate:"), "{path}: {answer}");
        }
        // A body that is no JSON says so to a caller that is known only.
        let (status, v) = h.post(path, None, "{not json".to_owned()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {v}");
        let root = h.root("alice").await;
        let (status, v) = h.post(path, Some(&root), "{not json".to_owned()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {v}");
    }
    assert_eq!(h.shed(), 0);
    h.stop().await;
}

/// With `[authzen] allow_unsigned_chain` a PEP's credentials can be in the body, so it is read
/// first, as one of a caller not known yet.
#[tokio::test]
async fn an_unsigned_chain_is_read_as_an_unknown_callers() {
    let h = Harness::start(|c| {
        c.authzen.allow_unsigned_chain = true;
        c.peps = vec![attenuo_server::config::PepConfig::with_secret_sha256(
            "gateway",
            common::sha256_hex("pep-secret"),
        )];
    })
    .await;
    let root = h.root("alice").await;
    let (stalled, v) = h
        .filled((AUTHZEN[1], None), AUTHZEN[0], None, &long(&evaluation()))
        .await;
    assert_eq!(v["error_description"], "overloaded", "{v}");
    let (status, v) = h.post(AUTHZEN[0], Some(&root), long(&evaluation())).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    drop(stalled);
    h.stop().await;
}

/// The answer's head and the first bytes after it, as they come.
async fn answer_on(conn: &mut TcpStream) -> String {
    let mut answer = Vec::new();
    let mut buf = [0; 4_096];
    while !String::from_utf8_lossy(&answer).contains("\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(10), conn.read(&mut buf))
            .await
            .expect("an answer")
            .unwrap();
        assert!(n > 0, "closed without an answer");
        answer.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&answer).to_lowercase()
}

/// The runs of one agent have three quarters of the places, at the proxy and the AuthZEN routes
/// together, and the run of another agent finds room beside them.
#[tokio::test]
async fn the_runs_of_one_agent_leave_room_to_other_agents() {
    let h = Harness::start(|_| {}).await;
    let list = long(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string());
    // Three large places: two runs of the planner hold 32,768 of 55,152 units, and three would
    // hold more than three quarters.
    let mut held = Vec::new();
    for (subject, path) in [("alice", "/mcp/github"), ("bob", AUTHZEN[0])] {
        let root = h.root(subject).await;
        let (conn, _) = h
            .filled((path, Some(&root)), "/mcp/github", Some(&root), &list)
            .await;
        held.push(conn);
    }
    let same = h.root("carol").await;
    let other = h.root_of("reviewer", "carol").await;
    for (root, free) in [(&same, false), (&other, true)] {
        for (path, body) in [("/mcp/github", &list), (AUTHZEN[0], &long(&evaluation()))] {
            let (status, v) = h.post(path, Some(root), body.clone()).await;
            let refused = status == StatusCode::SERVICE_UNAVAILABLE;
            assert_eq!(refused, !free, "{path}: {status} {v}");
        }
    }
    drop(held);
    h.until(StatusCode::OK, "/mcp/github", Some(&same), &list)
        .await;
    h.stop().await;
}

/// A client that asks before it sends its body (`Expect: 100-continue`) is told that there is no
/// room for it, and not to go on.
#[tokio::test]
async fn a_body_without_room_is_refused_before_it_is_asked_for() {
    let h = Harness::start(|_| {}).await;
    let root = h.root("alice").await;
    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string();
    let mcp = ("/mcp/github", Some(root.as_str()));
    let (stalled, _) = h.filled(mcp, mcp.0, mcp.1, &long(&list)).await;
    let host = h.url("").trim_start_matches("http://").to_owned();
    for path in ["/mcp/github", AUTHZEN[0]] {
        for (len, want) in [(LONG, "http/1.1 503"), (200_000, "http/1.1 100")] {
            let mut conn = TcpStream::connect(&host).await.unwrap();
            let head = format!(
                "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n\
                 Accept: application/json, text/event-stream\r\nExpect: 100-continue\r\n\
                 Content-Length: {len}\r\nAuthorization: Bearer {root}\r\n\r\n"
            );
            conn.write_all(head.as_bytes()).await.unwrap();
            let answer = answer_on(&mut conn).await;
            assert!(answer.starts_with(want), "{path} {len}: {answer}");
        }
    }
    drop(stalled);
    h.stop().await;
}

/// Two tables that one run sends at the same moment are both read, and so is one beside a long
/// body of the run that is in progress: how large a table is shows only while it arrives, and
/// until then it must not need the medium place that another body of its run has.
#[tokio::test]
async fn a_table_is_read_beside_the_other_long_bodies_of_its_run() {
    // The largest body has 56,384 units and a medium one 5,638. A table of 19,000 rows has some
    // 19,400, and its first 4,000 rows some 4,100.
    let h = Harness::start(|c| c.limits.max_body_values = 20_000).await;
    let root = h.root("alice").await;
    let host = h.url("").trim_start_matches("http://").to_owned();
    let open = |declared: usize| {
        let head = format!(
            "POST /mcp/github HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n\
             Accept: application/json, text/event-stream\r\n\
             Content-Length: {declared}\r\nAuthorization: Bearer {root}\r\n\r\n"
        );
        let host = &host;
        async move {
            let mut conn = TcpStream::connect(host).await.unwrap();
            conn.write_all(head.as_bytes()).await.unwrap();
            conn
        }
    };
    let table = call(19_000);
    let (first, rest) = table.as_bytes().split_at(8_000);
    let mut tables = Vec::new();
    for _ in 0..2 {
        let mut conn = open(table.len()).await;
        conn.write_all(first).await.unwrap();
        tables.push(conn);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    for conn in &mut tables {
        conn.write_all(rest).await.unwrap();
        let answer = answer_on(conn).await;
        assert!(answer.starts_with("http/1.1 200"), "{answer}");
    }
    // A text of 600 KB has some 4,700 units from its declared length on.
    let held = open(600_000).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (status, v) = h.post("/mcp/github", Some(&root), table.clone()).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    drop(held);
    assert_eq!(h.shed(), 0);
    h.stop().await;
}

/// A body of no declared length that outgrows the medium place of its run, while the large one is
/// taken, is refused on its way. Its client has sent all of it by then, reads the answer, and
/// goes on with the same connection; what the body held is free.
#[tokio::test]
async fn a_body_that_loses_its_room_on_the_way_gets_an_answer() {
    let h = Harness::start(|_| {}).await;
    let root = h.root("alice").await;
    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string();
    let host = h.url("").trim_start_matches("http://").to_owned();
    let mcp = ("/mcp/github", Some(root.as_str()));
    let (stalled, _) = h.filled(mcp, mcp.0, mcp.1, &long(&list)).await;
    let mut conn = TcpStream::connect(&host).await.unwrap();
    for (size, want) in [
        (1_500_000, "http/1.1 503"),
        (200_000, "http/1.1 200"),
        (1_500_000, "http/1.1 503"),
    ] {
        let mut request = format!(
            "POST /mcp/github HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n\
             Accept: application/json, text/event-stream\r\n\
             Transfer-Encoding: chunked\r\nAuthorization: Bearer {root}\r\n\r\n"
        );
        let body = format!("{list}{}", " ".repeat(size - list.len()));
        for piece in body.as_bytes().chunks(10_000) {
            let piece = std::str::from_utf8(piece).unwrap();
            request.push_str(&format!("{:x}\r\n{piece}\r\n", piece.len()));
        }
        request.push_str("0\r\n\r\n");
        conn.write_all(request.as_bytes()).await.unwrap();
        let answer = answer_on(&mut conn).await;
        assert!(answer.starts_with(want), "{size}: {answer}");
        assert!(!answer.contains("connection: close"), "{size}: {answer}");
        assert_eq!(
            answer.contains("retry-after: 1\r\n"),
            want.ends_with("503"),
            "{answer}"
        );
        // The rest of the answer, which is short.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = conn.try_read(&mut [0; 65_536]);
    }
    drop(stalled);
    h.stop().await;
}

#[test]
fn nonsense_in_the_keys_of_long_bodies_refuses_to_start() {
    for (values, rooms, wrong) in [
        (999, 1, Some("max_body_values")),
        (1_000, 1, None),
        (1_000_000, 64, None),
        (1_000_001, 1, Some("max_body_values")),
        (1_000, 0, Some("long_body_rooms")),
        (1_000, 65, Some("long_body_rooms")),
    ] {
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = ":memory:".into();
        cfg.limits.max_body_values = values;
        cfg.limits.long_body_rooms = rooms;
        match (attenuo_server::build(&cfg), wrong) {
            (Ok(_), None) => {}
            (Err(e), Some(key)) => {
                let text = format!("{e:#}");
                let want = format!("[limits] {key} must be between");
                assert!(text.contains(&want), "{text}");
            }
            (built, _) => panic!("{values} {rooms}: {:?}", built.err()),
        }
    }
    let limits = Config::default().limits;
    assert_eq!(
        (limits.max_body_values, limits.long_body_rooms),
        (100_000, 1)
    );
}

//! The MCP proxy and the gateway check of the tenants (plan PR 8, second part): one proxy per
//! state of a tenant, with its own sessions, upstreams, credentials, listed tools, limits,
//! authorizer and egress-bound client. Every tenant here names the same server, `github`, and
//! most of the tests give every tenant the same upstream URL, so a table keyed by a server name
//! or a session id alone would show. Every secret is made at run time.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use attenuo_proxy::answer_room::TENANT;
use attenuo_proxy::testing::{FakeMcpServer, Spawned};
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use futures_util::StreamExt as _;
use serde_json::{json, Value};

use super::*;

/// The answer of an MCP request.
struct Mcp {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Mcp {
    /// The stable code of a JSON-RPC error (`error.data.code`), or `""`.
    fn code(&self) -> String {
        self.body["error"]["data"]["code"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    /// The `Mcp-Session-Id` the answer binds.
    fn session(&self) -> String {
        self.headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_else(|| panic!("a session id: {:?} {:?}", self.status, self.body))
            .to_owned()
    }
}

/// `method path` with `token` as a bearer (or `DPoP` with `proof`), the session id `session`,
/// `extra` headers and the JSON-RPC message `body`.
async fn mcp(
    app: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    session: Option<&str>,
    extra: &[(&str, &str)],
    body: Option<Value>,
) -> Mcp {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("accept", "application/json, text/event-stream");
    if let Some(t) = token {
        req = req.header("authorization", bearer(t));
    }
    if let Some(s) = session {
        req = req.header("mcp-session-id", s);
    }
    for (k, v) in extra {
        req = req.header(*k, *v);
    }
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 22)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Mcp {
        status,
        headers,
        body,
    }
}

/// An answer that has to end: a stream that opened instead fails the test and does not hang it.
async fn ends(answer: impl std::future::Future<Output = Mcp>) -> Mcp {
    let most = std::time::Duration::from_secs(20);
    let answer = tokio::time::timeout(most, answer).await;
    answer.expect("the answer is a stream that stays open")
}

fn initialize() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
           "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                      "clientInfo": {"name": "test", "version": "1"}}})
}

fn tools_list() -> Value {
    json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
}

fn call(tool: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
           "params": {"name": tool, "arguments": {"repo": "alice/site"}}})
}

/// The secret of `tenant`'s upstream credential.
fn upstream_secret(tenant: &str) -> String {
    format!("{tenant}-upstream-value")
}

/// The fixture of `routes_tests`, with the default tenant, `alpha` and `beta` all naming
/// `github` at `url`; `beta`'s policy permits in `beta` (its file names `beta`).
fn fixture_at(url: &str) -> Fixture {
    let mut f = Fixture::new();
    if let Some(t) = f.config.tenancy.as_mut() {
        t.egress_allow.push("127.0.0.1/32".into());
    }
    f.config.upstreams[0].url = url.to_owned();
    for name in ["alpha", "beta"] {
        f.edit_tenant(name, |t| t.replace("https://mcp.example.com/github", url));
    }
    std::fs::write(f.tenant_dir("beta").join("policies.cedar"), policy("beta")).unwrap();
    f
}

/// Give the `github` upstream of `name` a bearer credential read from its own directory.
fn with_credential(f: &Fixture, name: &str) {
    let path = f.tenant_dir(name).join("upstream.secret");
    std::fs::write(&path, upstream_secret(name)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    // The upstream table is the last one of the file.
    f.edit_tenant(name, |t| {
        format!("{t}[upstreams.credential]\nkind = \"bearer\"\nsecret_path = \"upstream.secret\"\n")
    });
}

/// A fake upstream with `tools`.
async fn upstream(fake: &FakeMcpServer) -> Spawned {
    fake.spawn().await.unwrap()
}

/// `/t/{tenant}/mcp/{server}`: A's token at B's MCP endpoint is `401`, and so are A's at the
/// default tenant's `/mcp/{server}` and the default tenant's at A's and B's, on every method;
/// the upstream (the same URL for all three) sees none of them. Each tenant's own token passes.
#[tokio::test]
async fn mcp_a_token_of_one_tenant_is_refused_at_another() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let (app, state) = f.server();
    let (alpha, beta) = (tenant(&state, "alpha").await, tenant(&state, "beta").await);
    let default = tenant(&state, "default").await;
    let (a, _) = mint_root(&state, &alpha);
    let (b, _) = mint_root(&state, &beta);
    let (d, _) = mint_root(&state, &default);
    for (path, token) in [
        ("/t/beta/mcp/github", &a),
        ("/mcp/github", &a),
        ("/t/alpha/mcp/github", &b),
        ("/t/alpha/mcp/github", &d),
        ("/t/beta/mcp/github", &d),
    ] {
        for (method, body) in [
            ("POST", Some(initialize())),
            ("GET", None),
            ("DELETE", None),
        ] {
            let r = mcp(&app, method, path, Some(token), None, &[], body).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{method} {path}");
            assert_eq!(r.code(), "invalid_token", "{method} {path}: {:?}", r.body);
        }
    }
    assert!(fake.recorded_requests().is_empty(), "the upstream saw none");
    for (path, token) in [
        ("/t/alpha/mcp/github", &a),
        ("/t/beta/mcp/github", &b),
        ("/mcp/github", &d),
    ] {
        let r = mcp(
            &app,
            "POST",
            path,
            Some(token),
            None,
            &[],
            Some(initialize()),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {:?}", r.body);
    }
    assert_eq!(fake.recorded_requests().len(), 3);
}

/// The tenants and the default tenant wait for policy work in one line, and the work of a
/// request that goes leaves it. Without tenancy there is no line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tenants_share_one_line_of_turns() {
    use crate::authz::turns::Asker;
    use attenuo_audit::AuditSink as _;
    let mut f = fixture_at("http://127.0.0.1:9/mcp");
    f.config.limits.max_decisions_at_once = Some(1);
    f.edit_tenant("alpha", |t| {
        let tool = "[policy.catalog.github.read_file]\nreadonly = true\n";
        t.replace(
            "unknown_tools = \"allow\"\n",
            &format!("unknown_tools = \"allow\"\n{tool}"),
        )
    });
    let (app, state) = f.server();
    let default = tenant(&state, "default").await;
    let turns = Arc::clone(default.pipeline.turns().expect("a line"));
    for name in ["alpha", "beta"] {
        let of = tenant(&state, name).await;
        assert!(Arc::ptr_eq(of.pipeline.turns().unwrap(), &turns), "{name}");
    }

    let first = attenuo_core::TenantId::default_tenant();
    let busy = turns.take(&first, None, &Asker::default()).unwrap();
    let (done, is_done) = std::sync::mpsc::channel();
    let asked = Arc::clone(&state);
    let request = tokio::spawn(async move {
        asked
            .blocking(move |s| {
                let of = s.tenants().default_tenant();
                done.send(of.pipeline.in_turn(None, || ()).is_some())
                    .unwrap();
            })
            .await;
    });
    let waits = async {
        while turns.waiting() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    };
    let end = std::time::Duration::from_secs(60);
    tokio::time::timeout(end, waits).await.expect("it waits");
    request.abort();
    let ran = tokio::task::spawn_blocking(move || is_done.recv()).await;
    assert!(!ran.unwrap().unwrap(), "the turn was still taken");
    drop(busy);

    // An action search whose request goes leaves no record of a search that nobody made.
    let of = tenant(&state, "alpha").await;
    let (root, _) = mint_root(&state, &of);
    let search = || {
        let (app, root) = (app.clone(), root.clone());
        async move {
            let body = json!({"subject": {"type": "agent", "id": ""},
                              "resource": {"type": "mcp_server", "id": "github"}});
            let path = "/t/alpha/access/v1/search/action";
            mcp(&app, "POST", path, Some(&root), None, &[], Some(body)).await
        }
    };
    let searches = || {
        let log = of.stores.audit.range(1, 1000).unwrap();
        let kind = attenuo_core::RecordKind::Search;
        log.iter().filter(|e| e.record.kind == kind).count()
    };
    let alpha = attenuo_core::TenantId::parse("alpha").unwrap();
    let busy = turns.take(&alpha, None, &Asker::default()).unwrap();
    let request = tokio::spawn(search());
    for (waiting, then) in [(1, "abort"), (0, "go on")] {
        let waits = async {
            while turns.waiting() != waiting {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(end, waits).await.expect(then);
        request.abort();
    }
    drop(busy);
    let answered = search().await;
    assert_eq!(answered.status, StatusCode::OK, "{:?}", answered.body);
    assert_eq!(searches(), 1);

    let off = Fixture::new();
    let mut plain = off.config.clone();
    plain.tenancy = None;
    plain.admin.operators.clear();
    let (_app, state) = crate::build(&plain).unwrap();
    assert!(state.tenants().default_tenant().pipeline.turns().is_none());
}

/// A's MCP session id is unknown at B and at the default tenant, and the default tenant's and
/// B's are unknown at A (`404 session_unknown`); A's token with A's session at the default
/// tenant's endpoint is `401`. At A, A's session goes on.
#[tokio::test]
async fn mcp_a_session_of_one_tenant_is_unknown_at_another() {
    let fake = FakeMcpServer::new(&["read_file"]).with_fresh_session_ids(true);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let (app, state) = f.server();
    let (alpha, beta) = (tenant(&state, "alpha").await, tenant(&state, "beta").await);
    let default = tenant(&state, "default").await;
    let (a, _) = mint_root(&state, &alpha);
    let (b, _) = mint_root(&state, &beta);
    let (d, _) = mint_root(&state, &default);
    let open = |path: &'static str, token: String| {
        let app = app.clone();
        async move {
            mcp(
                &app,
                "POST",
                path,
                Some(&token),
                None,
                &[],
                Some(initialize()),
            )
            .await
            .session()
        }
    };
    let sa = open("/t/alpha/mcp/github", a.clone()).await;
    let sb = open("/t/beta/mcp/github", b.clone()).await;
    let sd = open("/mcp/github", d.clone()).await;
    let seen = fake.recorded_requests().len();
    for (path, token, session) in [
        ("/t/beta/mcp/github", &b, &sa),
        ("/mcp/github", &d, &sa),
        ("/t/alpha/mcp/github", &a, &sb),
        ("/t/alpha/mcp/github", &a, &sd),
        ("/t/beta/mcp/github", &b, &sd),
    ] {
        let r = mcp(
            &app,
            "POST",
            path,
            Some(token),
            Some(session),
            &[],
            Some(tools_list()),
        )
        .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}: {:?}", r.body);
        assert_eq!(r.code(), "session_unknown", "{path}");
    }
    let r = mcp(
        &app,
        "POST",
        "/mcp/github",
        Some(&a),
        Some(&sa),
        &[],
        Some(tools_list()),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        fake.recorded_requests().len(),
        seen,
        "nothing went upstream"
    );
    let r = mcp(
        &app,
        "POST",
        "/t/alpha/mcp/github",
        Some(&a),
        Some(&sa),
        &[],
        Some(tools_list()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

/// Two tenants with the same server name and the same upstream URL, whose upstream gives every
/// session the same id, stay apart: each binds that id for its own principal (no
/// `session_mismatch`), each upstream request carries the tenant's own credential, and a tool
/// one tenant's upstream listed is not listed for the other (`tool_not_listed` there until it
/// lists it itself).
#[tokio::test]
async fn two_tenants_with_the_same_server_and_upstream_url_stay_apart() {
    let fake = FakeMcpServer::new(&["read_file", "write_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    with_credential(&f, "alpha");
    with_credential(&f, "beta");
    let (app, state) = f.server();
    let (alpha, beta) = (tenant(&state, "alpha").await, tenant(&state, "beta").await);
    let (a, _) = mint_root(&state, &alpha);
    let (b, _) = mint_root(&state, &beta);
    let (pa, pb) = ("/t/alpha/mcp/github", "/t/beta/mcp/github");

    let sa = mcp(&app, "POST", pa, Some(&a), None, &[], Some(initialize()))
        .await
        .session();
    let r = mcp(
        &app,
        "POST",
        pa,
        Some(&a),
        Some(&sa),
        &[],
        Some(tools_list()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let sb = mcp(&app, "POST", pb, Some(&b), None, &[], Some(initialize()))
        .await
        .session();
    assert_eq!(sa, sb, "the upstream gives the same id to both");
    // `write_file` was listed at alpha only.
    let r = mcp(
        &app,
        "POST",
        pb,
        Some(&b),
        Some(&sb),
        &[],
        Some(call("write_file")),
    )
    .await;
    assert_eq!(r.code(), "tool_not_listed", "{:?}", r.body);
    let r = mcp(
        &app,
        "POST",
        pa,
        Some(&a),
        Some(&sa),
        &[],
        Some(call("write_file")),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body["error"].is_null(), "{:?}", r.body);
    // Once beta lists it, beta's call passes too, in its own binding of the same id.
    let r = mcp(
        &app,
        "POST",
        pb,
        Some(&b),
        Some(&sb),
        &[],
        Some(tools_list()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = mcp(
        &app,
        "POST",
        pb,
        Some(&b),
        Some(&sb),
        &[],
        Some(call("write_file")),
    )
    .await;
    assert!(r.body["error"].is_null(), "{:?}", r.body);

    // Each request upstream carried its own tenant's credential, in order.
    let seen: Vec<String> = fake
        .recorded_requests()
        .iter()
        .map(|r| {
            r.headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned()
        })
        .collect();
    let (ca, cb) = (
        format!("Bearer {}", upstream_secret("alpha")),
        format!("Bearer {}", upstream_secret("beta")),
    );
    assert_eq!(seen, [&ca, &ca, &cb, &ca, &cb, &cb].map(String::clone));
}

/// `[limits] mcp_requests_per_minute` counts each run apart: a run of `alpha` that used up its
/// minute does not use up a run of `beta` or of the default tenant at the same server.
#[tokio::test]
async fn the_mcp_rate_limit_is_kept_per_run_of_each_tenant() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.limits.mcp_requests_per_minute = 1;
    let (app, state) = f.server();
    let (alpha, beta) = (tenant(&state, "alpha").await, tenant(&state, "beta").await);
    let default = tenant(&state, "default").await;
    let (a, _) = mint_root(&state, &alpha);
    let (b, _) = mint_root(&state, &beta);
    let (d, _) = mint_root(&state, &default);
    let first = mcp(
        &app,
        "POST",
        "/t/alpha/mcp/github",
        Some(&a),
        None,
        &[],
        Some(initialize()),
    )
    .await;
    assert_eq!(first.status, StatusCode::OK);
    let again = mcp(
        &app,
        "POST",
        "/t/alpha/mcp/github",
        Some(&a),
        None,
        &[],
        Some(initialize()),
    )
    .await;
    assert_eq!(again.status, StatusCode::TOO_MANY_REQUESTS);
    for (path, token) in [("/t/beta/mcp/github", &b), ("/mcp/github", &d)] {
        let r = mcp(
            &app,
            "POST",
            path,
            Some(token),
            None,
            &[],
            Some(initialize()),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {:?}", r.body);
    }
}

/// A resolver that answers from a table.
struct Table(HashMap<String, Vec<IpAddr>>);

impl reqwest::dns::Resolve for Table {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let addrs: Vec<SocketAddr> = self
            .0
            .get(name.as_str())
            .into_iter()
            .flatten()
            .map(|ip| SocketAddr::new(*ip, 0))
            .collect();
        Box::pin(std::future::ready(Ok(
            Box::new(addrs.into_iter()) as reqwest::dns::Addrs
        )))
    }
}

/// A tenant's upstream is reached only where `[tenancy] egress_allow` lets it: a listed name
/// that resolves to a loopback address outside every listed range (as a rebound name does) is
/// never contacted (`502`, the loopback server sees nothing); with the range listed it is.
/// A literal address outside the list never loads at all.
#[tokio::test]
async fn a_tenant_upstream_outside_egress_allow_is_never_contacted() {
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let fake = FakeMcpServer::new(&["read_file"]);
    let counted = fake.router().layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            seen.fetch_add(1, Ordering::SeqCst);
            next.run(req)
        },
    ));
    let _up = attenuo_proxy::testing::spawn_router_on(listener, counted)
        .await
        .unwrap();
    let resolver = Arc::new(Table(HashMap::from([(
        "up.test".to_owned(),
        vec![IpAddr::from([127, 0, 0, 1])],
    )])));
    let server = |ranges: &[&str], url: String| {
        let mut f = Fixture::new();
        if let Some(t) = f.config.tenancy.as_mut() {
            t.egress_allow.push("up.test".into());
            t.egress_allow
                .extend(ranges.iter().map(|r| (*r).to_owned()));
        }
        f.edit_tenant("alpha", |t| {
            t.replace("https://mcp.example.com/github", &url)
        });
        let state = AppState::on_enabled_store_for_tests(
            &f.config,
            attenuo_core::clock::system_clock(),
            crate::state::Storage::Sqlite(None),
            Some(resolver.clone()),
        )
        .unwrap();
        let state = Arc::new(state);
        (f.router(&state), state, f)
    };

    // Listed by name, resolving outside the ranges: refused before any connection.
    let (app, state, _f) = server(&[], format!("http://up.test:{port}/mcp"));
    let alpha = tenant(&state, "alpha").await;
    let (a, _) = mint_root(&state, &alpha);
    let r = mcp(
        &app,
        "POST",
        "/t/alpha/mcp/github",
        Some(&a),
        None,
        &[],
        Some(initialize()),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{:?}", r.body);
    assert_eq!(r.code(), "upstream_unreachable", "{:?}", r.body);
    assert_eq!(hits.load(Ordering::SeqCst), 0, "the upstream was reached");

    // A literal address outside the list: the tenant does not load, so it has no routes.
    let (app, _state, _f) = server(&[], format!("http://127.0.0.1:{port}/mcp"));
    let r = mcp(
        &app,
        "POST",
        "/t/alpha/mcp/github",
        Some(&a),
        None,
        &[],
        Some(initialize()),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(hits.load(Ordering::SeqCst), 0, "the upstream was reached");

    // With the range listed, the same name is reached, through the tenant's own client (the
    // name resolves only through the tenant's resolver).
    let (app, state, _f) = server(&["127.0.0.1/32"], format!("http://up.test:{port}/mcp"));
    let alpha = tenant(&state, "alpha").await;
    let (a, _) = mint_root(&state, &alpha);
    let r = mcp(
        &app,
        "POST",
        "/t/alpha/mcp/github",
        Some(&a),
        None,
        &[],
        Some(initialize()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

/// A `401` at `/t/{tenant}/mcp/{server}` names the tenant's protected-resource metadata in
/// `resource_metadata`, and that URL serves the document whose `resource` is the tenant's
/// endpoint; the default tenant's names its own.
#[tokio::test]
async fn the_challenge_names_the_tenants_own_resource_metadata() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let (app, _state) = f.server();
    for (path, prefix) in [("/t/alpha/mcp/github", "/t/alpha"), ("/mcp/github", "")] {
        let r = mcp(&app, "POST", path, None, None, &[], Some(initialize())).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        let challenges: Vec<String> = r
            .headers
            .get_all("www-authenticate")
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect();
        let metadata = format!("{PUBLIC}/.well-known/oauth-protected-resource{prefix}/mcp/github");
        assert!(!challenges.is_empty(), "{path}");
        for c in &challenges {
            assert!(
                c.contains(&format!("resource_metadata=\"{metadata}\"")),
                "{path}: {c}"
            );
        }
        let doc = send(
            &app,
            "GET",
            metadata.strip_prefix(PUBLIC).unwrap(),
            &[],
            None,
        )
        .await;
        assert_eq!(doc.status, StatusCode::OK, "{metadata}");
        assert_eq!(doc.json()["resource"], json!(format!("{PUBLIC}{path}")));
    }
}

/// A DPoP-bound token of A needs a proof for A's own MCP URL: a proof for the default
/// tenant's URL of the same server is refused there.
#[tokio::test]
async fn a_dpop_proof_at_a_tenants_mcp_endpoint_names_its_own_url() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let key = attenuo_token::dpop::DpopKey::generate().unwrap();
    let cnf = attenuo_token::dpop::Confirmation::jkt(key.thumbprint());
    let (bound, _) = mint_bound_root(&state, &alpha, Some(cnf));
    let now = state.now();
    let auth = format!("DPoP {bound}");
    let send_with = |proof: String| {
        let (app, auth) = (app.clone(), auth.clone());
        async move {
            let headers = [("authorization", auth.as_str()), ("dpop", proof.as_str())];
            mcp(
                &app,
                "POST",
                "/t/alpha/mcp/github",
                None,
                None,
                &headers,
                Some(initialize()),
            )
            .await
        }
    };
    let wrong = key.proof("POST", &format!("{PUBLIC}/mcp/github"), Some(&bound), now);
    let r = send_with(wrong).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{:?}", r.body);
    assert_eq!(r.code(), "invalid_dpop_proof");
    let right = key.proof(
        "POST",
        &format!("{PUBLIC}/t/alpha/mcp/github"),
        Some(&bound),
        now,
    );
    let r = send_with(right).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

/// Read `body` until it ends, at most 15 s: its text.
async fn read_to_end(body: Body) -> String {
    let mut stream = body.into_data_stream();
    let mut text = String::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        match tokio::time::timeout_at(deadline, stream.next()).await {
            Ok(Some(Ok(chunk))) => text.push_str(&String::from_utf8_lossy(&chunk)),
            Ok(Some(Err(_)) | None) => return text,
            Err(_) => panic!("the stream did not end: {text}"),
        }
    }
}

/// Open the `GET` listen stream of `session` at `alpha` with `token`, and read its first event.
async fn listen(app: &axum::Router, token: &str, session: &str) -> Body {
    let req = Request::builder()
        .method("GET")
        .uri("/t/alpha/mcp/github")
        .header("accept", "text/event-stream")
        .header("authorization", bearer(token))
        .header("mcp-session-id", session)
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let mut stream = res.into_body().into_data_stream();
    let first = tokio::time::timeout(std::time::Duration::from_secs(10), stream.next())
        .await
        .expect("a first event")
        .expect("a first event")
        .unwrap();
    assert!(String::from_utf8_lossy(&first).contains("notifications/message"));
    Body::from_stream(stream)
}

/// The sessions of a tenant end when its state is rebuilt (here a tenants reload that changed
/// its file, then one that disabled it): an open listen stream ends at its next re-check with
/// `tenant_changed`, and the old session id is unknown to the new state, where a new session
/// starts with every check a first one gets.
#[tokio::test]
async fn the_sessions_of_a_tenant_end_when_its_state_is_rebuilt() {
    let fake = FakeMcpServer::new(&["read_file"]).with_listen_stream(true);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.proxy.stream_recheck_seconds = 1;
    let (app, state) = f.server();
    let first = tenant(&state, "alpha").await;
    let (a, _) = mint_root(&state, &first);
    let p = "/t/alpha/mcp/github";
    let s = mcp(&app, "POST", p, Some(&a), None, &[], Some(initialize()))
        .await
        .session();
    let open = listen(&app, &a, &s).await;

    f.edit_tenant("alpha", |t| format!("display_name = \"Alpha\"\n{t}"));
    reload(&state).await;
    let ended = read_to_end(open).await;
    assert!(ended.contains("tenant_changed"), "{ended}");
    let r = mcp(&app, "POST", p, Some(&a), Some(&s), &[], Some(tools_list())).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{:?}", r.body);
    assert_eq!(r.code(), "session_unknown");
    let second = tenant(&state, "alpha").await;
    assert!(!Arc::ptr_eq(&first, &second), "a new state");
    // The old state's own proxy, now that the new state is built and in force: every request
    // through it is refused, its own session id included. The in-force check asks which state
    // is served, not only whether one was built.
    let old = first.proxy().expect("the old state has a proxy").clone();
    let r = mcp(
        &old,
        "POST",
        "/mcp/github",
        Some(&a),
        Some(&s),
        &[],
        Some(tools_list()),
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{:?}", r.body);
    assert_eq!(r.code(), "tenant_changed");
    drop(first);
    let s = mcp(&app, "POST", p, Some(&a), None, &[], Some(initialize()))
        .await
        .session();
    let open = listen(&app, &a, &s).await;

    // Disabled: the stream of the state that served it ends too.
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    reload(&state).await;
    let ended = read_to_end(open).await;
    assert!(ended.contains("tenant_changed"), "{ended}");
    let r = mcp(&app, "POST", p, Some(&a), Some(&s), &[], Some(tools_list())).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(
        serde_json::to_value(&r.body).unwrap()["code"],
        "tenant_unknown"
    );
}

/// A guard reload is seen by the next request of a session opened before it: the session's id
/// is unknown to the state built with the new guard (nothing goes upstream), the old state's
/// proxy refuses `tenant_changed`, a new session's call is denied by the new guard, and so is
/// the same call through the tenant's gateway route.
#[tokio::test]
async fn a_guard_reload_is_seen_by_the_next_request_on_an_open_session() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.proxy.require_listed_tools = false;
    let guard = f
        .tenant_dir("alpha")
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("guard.cedar");
    let forbid = |tool: &str| {
        format!(
            "@id(\"no-{tool}\")\nforbid (principal, action, resource) when {{ resource.name == \"{tool}\" }};\n"
        )
    };
    std::fs::write(&guard, forbid("push")).unwrap();
    f.config.tenancy.as_mut().unwrap().guard_policies = Some(guard.clone());
    let digest = sha256_hex(&gateway_secret("alpha"));
    f.edit_tenant("alpha", |t| {
        format!("{t}[[ext_authz]]\nserver = \"github\"\nsecret_sha256 = \"{digest}\"\n")
    });
    let (app, state) = f.server();
    let first = tenant(&state, "alpha").await;
    let (a, _) = mint_root(&state, &first);
    let p = "/t/alpha/mcp/github";
    let s = mcp(&app, "POST", p, Some(&a), None, &[], Some(initialize()))
        .await
        .session();
    let r = mcp(
        &app,
        "POST",
        p,
        Some(&a),
        Some(&s),
        &[],
        Some(call("read_file")),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert!(r.body["result"].is_object(), "{:?}", r.body);
    let gateway = || {
        let (app, a, secret) = (app.clone(), a.clone(), gateway_secret("alpha"));
        async move {
            let headers = [
                ("x-attenuo-gateway-secret", secret.as_str()),
                ("x-envoy-auth-partial-body", "false"),
            ];
            mcp(
                &app,
                "POST",
                "/t/alpha/ext-authz/v1/mcp/github",
                Some(&a),
                None,
                &headers,
                Some(call("read_file")),
            )
            .await
        }
    };
    assert_eq!(gateway().await.status, StatusCode::OK);
    let forwarded = fake.recorded_requests().len();

    // The guard now forbids `read_file`.
    std::fs::write(&guard, forbid("read_file")).unwrap();
    let _reloaded = crate::tenancy::guard::reload_guard(
        axum::extract::State(state.clone()),
        axum::Extension(crate::operators::AdminIdentity::legacy()),
        crate::routes::extract::Body(axum::body::Bytes::new()),
    )
    .await
    .unwrap();
    // The open session, at its next request: unknown to the state with the new guard.
    let r = mcp(
        &app,
        "POST",
        p,
        Some(&a),
        Some(&s),
        &[],
        Some(call("read_file")),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{:?}", r.body);
    assert_eq!(r.code(), "session_unknown");
    // The old state's own proxy is out of force.
    let old = first.proxy().expect("the old state has a proxy").clone();
    let r = mcp(
        &old,
        "POST",
        "/mcp/github",
        Some(&a),
        Some(&s),
        &[],
        Some(call("read_file")),
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{:?}", r.body);
    assert_eq!(r.code(), "tenant_changed");
    // A new session decides with the new guard.
    let second = tenant(&state, "alpha").await;
    assert!(
        !Arc::ptr_eq(&first, &second),
        "a state built with the new guard"
    );
    assert!(crate::tenant::same_guard(
        &second.pipeline.policy_snapshot(),
        &state.tenants().guard()
    ));
    let s = mcp(&app, "POST", p, Some(&a), None, &[], Some(initialize()))
        .await
        .session();
    let r = mcp(
        &app,
        "POST",
        p,
        Some(&a),
        Some(&s),
        &[],
        Some(call("read_file")),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["error"]["code"], -32003, "{:?}", r.body);
    // The gateway route too.
    let r = gateway().await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.body);
    assert_eq!(
        fake.recorded_requests().len(),
        forwarded + 1,
        "only the new session's initialize reached the upstream"
    );
}

/// The gateway secret of a tenant's `[[ext_authz]]` entry.
fn gateway_secret(tenant: &str) -> String {
    format!("{tenant}-gateway-value")
}

/// `/t/{tenant}/ext-authz/v1/mcp/{server}`: each tenant's entry for `github` takes its own
/// gateway secret and its own tokens and decides with its own policy; A's secret or A's token
/// at B is refused, and the default tenant, which has no entry, does not serve the route. A
/// tenant without an entry answers its route as an unknown path.
#[tokio::test]
async fn ext_authz_of_one_tenant_decides_for_that_tenant_only() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.proxy.require_listed_tools = false;
    for name in ["alpha", "beta"] {
        let digest = sha256_hex(&gateway_secret(name));
        f.edit_tenant(name, |t| {
            format!("{t}[[ext_authz]]\nserver = \"github\"\nsecret_sha256 = \"{digest}\"\n")
        });
    }
    let (app, state) = f.server();
    let (alpha, beta) = (tenant(&state, "alpha").await, tenant(&state, "beta").await);
    let default = tenant(&state, "default").await;
    let (a, _) = mint_root(&state, &alpha);
    let (b, _) = mint_root(&state, &beta);
    let (d, _) = mint_root(&state, &default);
    let check = |path: &'static str, secret: String, token: String| {
        let app = app.clone();
        async move {
            let headers = [
                ("x-attenuo-gateway-secret", secret.as_str()),
                ("x-envoy-auth-partial-body", "false"),
            ];
            mcp(
                &app,
                "POST",
                path,
                Some(&token),
                None,
                &headers,
                Some(call("read_file")),
            )
            .await
        }
    };
    let (ga, gb) = (gateway_secret("alpha"), gateway_secret("beta"));
    let (xa, xb) = (
        "/t/alpha/ext-authz/v1/mcp/github",
        "/t/beta/ext-authz/v1/mcp/github",
    );
    // At each tenant, with its own secret and token: its own policy decides.
    let r = check(xa, ga.clone(), a.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = check(xb, gb.clone(), b.clone()).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    // A's secret at B, whatever the token.
    for token in [&a, &b] {
        let r = check(xb, ga.clone(), token.clone()).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
        assert_eq!(r.code(), "ext_authz_unauthenticated");
    }
    // B's secret with A's or the default's token at B.
    for token in [&a, &d] {
        let r = check(xb, gb.clone(), token.clone()).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{:?}", r.body);
        assert_eq!(r.code(), "invalid_token");
    }
    // The default tenant has no entry: its route is an unknown path.
    let unknown = send(&app, "POST", "/no/such/path", &[], None).await;
    let r = send(&app, "POST", "/ext-authz/v1/mcp/github", &[], None).await;
    assert_eq!((r.status, &r.bytes), (unknown.status, &unknown.bytes));
    // Nor has a tenant whose file names none: the same answer.
    f.edit_tenant("beta", |t| t[..t.find("[[ext_authz]]").unwrap()].to_owned());
    reload(&state).await;
    let r = send(&app, "POST", xb, &[], None).await;
    assert_eq!((r.status, &r.bytes), (unknown.status, &unknown.bytes));
    assert!(
        fake.recorded_requests().is_empty(),
        "the gateway route calls no upstream"
    );
}

/// The DPoP replay part of a proof is its tenant's, whatever URL the proof names: `alpha`'s
/// gateway entry names a `dpop_url` outside the public URL (the default tenant's place) or under
/// `/t/beta/`, and `alpha` filling its part (`dpop_replay_capacity = 2`) through its gateway
/// route refuses no proof of the default tenant or of `beta`.
#[tokio::test]
async fn a_full_dpop_replay_part_of_one_tenant_refuses_no_other_tenant() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let beta_url = format!("{PUBLIC}/t/beta/mcp/github");
    for (dpop_url, victim, victim_url) in [
        (
            "https://gw.example/mcp/s".to_owned(),
            "default",
            format!("{PUBLIC}/mcp/github"),
        ),
        (beta_url.clone(), "beta", beta_url.clone()),
    ] {
        let mut f = fixture_at(&up.url("/mcp"));
        f.config.proxy.require_listed_tools = false;
        f.config.token.dpop_replay_capacity = 2;
        let digest = sha256_hex(&gateway_secret("alpha"));
        f.edit_tenant("alpha", |t| {
            format!(
                "{t}[[ext_authz]]\nserver = \"github\"\nsecret_sha256 = \"{digest}\"\n\
                 dpop_url = \"{dpop_url}\"\n"
            )
        });
        let (app, state) = f.server();
        let alpha = tenant(&state, "alpha").await;
        let key = attenuo_token::dpop::DpopKey::generate().unwrap();
        let cnf = || Some(attenuo_token::dpop::Confirmation::jkt(key.thumbprint()));
        let (a, _) = mint_bound_root(&state, &alpha, cnf());
        let secret = gateway_secret("alpha");
        let gateway = |n: usize| {
            let proof = key.proof("POST", &dpop_url, Some(&a), state.now());
            let (app, auth, secret) = (app.clone(), format!("DPoP {a}"), secret.clone());
            async move {
                let headers = [
                    ("authorization", auth.as_str()),
                    ("dpop", proof.as_str()),
                    ("x-attenuo-gateway-secret", secret.as_str()),
                    ("x-envoy-auth-partial-body", "false"),
                ];
                let r = mcp(
                    &app,
                    "POST",
                    "/t/alpha/ext-authz/v1/mcp/github",
                    None,
                    None,
                    &headers,
                    Some(call("read_file")),
                )
                .await;
                (n, r)
            }
        };
        for n in 0..2 {
            let (n, r) = gateway(n).await;
            assert_eq!(
                r.status,
                StatusCode::OK,
                "{dpop_url} proof {n}: {:?}",
                r.body
            );
        }
        // `alpha`'s part is full: its own next proof is refused.
        let (_, r) = gateway(2).await;
        assert_eq!(
            r.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{dpop_url}: {:?}",
            r.body
        );
        // The other tenant's proof, at its own MCP route, is not.
        let other = tenant(&state, victim).await;
        let (v, _) = mint_bound_root(&state, &other, cnf());
        let proof = key.proof("POST", &victim_url, Some(&v), state.now());
        let auth = format!("DPoP {v}");
        let path = victim_url.strip_prefix(PUBLIC).unwrap();
        let headers = [("authorization", auth.as_str()), ("dpop", proof.as_str())];
        let r = mcp(&app, "POST", path, None, None, &headers, Some(initialize())).await;
        assert_eq!(r.status, StatusCode::OK, "{dpop_url}: {:?}", r.body);
    }
}

/// A tenants reload drops the rate tables of a tenant it disables or removes at once, and its
/// DPoP replay part once none of its proofs is live; it keeps those of a tenant it rebuilds (a
/// changed file) and of the default tenant. The same holds for the shares of the in-flight
/// cap, the replay markers and the audit writer, and for the tenant's metric series: a tenant
/// no longer served has none (the default tenant never has one). `nokey`, served throughout,
/// keeps its own.
#[tokio::test]
async fn a_tenants_reload_drops_the_tables_and_replay_parts_of_tenants_no_longer_served() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.token.dpop_max_age_seconds = 60;
    let clock = attenuo_core::clock::ManualClock::new();
    let (app, state) = f.server_on(clock.clone() as Arc<dyn attenuo_core::Clock>);
    let key = attenuo_token::dpop::DpopKey::generate().unwrap();
    let initialize_at = |name: &'static str| {
        let (app, state, key) = (app.clone(), Arc::clone(&state), &key);
        async move {
            let t = tenant(&state, name).await;
            let cnf = attenuo_token::dpop::Confirmation::jkt(key.thumbprint());
            let (token, _) = mint_bound_root(&state, &t, Some(cnf));
            let path = if name == "default" {
                "/mcp/github".to_owned()
            } else {
                format!("/t/{name}/mcp/github")
            };
            let proof = key.proof(
                "POST",
                &format!("{PUBLIC}{path}"),
                Some(&token),
                state.now(),
            );
            let auth = format!("DPoP {token}");
            let headers = [("authorization", auth.as_str()), ("dpop", proof.as_str())];
            let r = mcp(
                &app,
                "POST",
                &path,
                None,
                None,
                &headers,
                Some(initialize()),
            )
            .await;
            assert_eq!(r.status, StatusCode::OK, "{name}: {:?}", r.body);
        }
    };
    for name in ["default", "alpha", "beta"] {
        initialize_at(name).await;
    }
    let names = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let default = attenuo_core::tenant::DEFAULT_TENANT;
    let shares = |v: &[&str]| {
        let want = names(v);
        assert_eq!(state.limits.tenants_with_shares(), want, "in-flight shares");
        assert_eq!(state.replay.tenants_with_shares(), want, "replay shares");
        assert_eq!(state.tenants_with_writer_shares(), want, "writer shares");
        let text = state.metrics.render();
        let labelled: std::collections::BTreeSet<String> = text
            .lines()
            .filter(|l| l.starts_with("attenuo_tenant_requests_shed_total{"))
            .map(|l| l.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(labelled.into_iter().collect::<Vec<_>>(), want, "series");
    };
    shares(&["alpha", "beta", "nokey"]);
    assert_eq!(
        state.limits.tenants_with_tables(),
        names(&["alpha", "beta"])
    );
    assert_eq!(
        state.dpop.replay_parts(),
        names(&["alpha", "beta", default])
    );
    // `alpha` rebuilt (a changed file), `beta` disabled: `beta`'s tables go at once, its part
    // once its proof has expired (the next proof checked after that).
    f.edit_tenant("alpha", |t| format!("display_name = \"Alpha\"\n{t}"));
    f.edit_tenant("beta", |t| format!("enabled = false\n{t}"));
    reload(&state).await;
    assert_eq!(state.limits.tenants_with_tables(), names(&["alpha"]));
    shares(&["alpha", "nokey"]);
    assert_eq!(
        state.dpop.replay_parts(),
        names(&["alpha", "beta", default])
    );
    clock.advance(std::time::Duration::from_secs(120));
    state.beat_dpop_liveness().unwrap();
    initialize_at("alpha").await;
    assert_eq!(state.limits.tenants_with_tables(), names(&["alpha"]));
    assert_eq!(state.dpop.replay_parts(), names(&["alpha", default]));
    // `alpha` removed, its proof expired: both go at the reload.
    clock.advance(std::time::Duration::from_secs(120));
    state.beat_dpop_liveness().unwrap();
    std::fs::remove_dir_all(f.tenant_dir("alpha")).unwrap();
    reload(&state).await;
    assert!(state.limits.tenants_with_tables().is_empty());
    shares(&["nokey"]);
    assert_eq!(state.dpop.replay_parts(), names(&[default]));
}

/// The server's tables and replay cache ask the tenants in force: after a reload removed a
/// tenant, a request of it still in flight (past the tenant lookup) leaves no tables and no
/// replay part behind once its proof has expired.
#[tokio::test]
async fn a_request_in_flight_for_a_removed_tenant_leaves_no_tables_or_replay_part() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.token.dpop = crate::config::DpopMode::Optional;
    f.config.token.dpop_max_age_seconds = 60;
    let clock = attenuo_core::clock::ManualClock::new();
    let (_app, state) = f.server_on(clock.clone() as Arc<dyn attenuo_core::Clock>);
    let alpha = attenuo_core::TenantId::parse("alpha").unwrap();
    let default = attenuo_core::TenantId::default_tenant();
    let key = attenuo_token::dpop::DpopKey::generate().unwrap();
    let url = format!("{PUBLIC}/t/alpha/token");
    std::fs::remove_dir_all(f.tenant_dir("alpha")).unwrap();
    reload(&state).await;
    let proof = key.proof("POST", &url, None, state.now());
    state
        .dpop
        .bind_new(Some(&proof), "POST", &url, &alpha, state.now())
        .unwrap();
    assert!(state.limits.tables_of(&alpha).is_none());
    assert!(state.limits.tenants_with_tables().is_empty());
    clock.advance(std::time::Duration::from_secs(120));
    state.beat_dpop_liveness().unwrap();
    let url = format!("{PUBLIC}/token");
    let proof = key.proof("POST", &url, None, state.now());
    state
        .dpop
        .bind_new(Some(&proof), "POST", &url, &default, state.now())
        .unwrap();
    assert_eq!(
        state.dpop.replay_parts(),
        [attenuo_core::tenant::DEFAULT_TENANT]
    );
}

/// A state of a tenant whose build was under way when a reload disabled it gets no proxy:
/// the mount finds the tenant no longer served, makes it no rate tables, and fails, so the
/// tenant answers as one not served and no proxy counts its requests in tables nothing keeps.
#[tokio::test]
async fn a_proxy_mounted_after_its_tenant_was_disabled_is_refused() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let (_app, state) = f.server();
    let id = attenuo_core::TenantId::parse("alpha").unwrap();
    let (spec, keys) = state.tenants().routable(&id).expect("alpha has routes");
    let built = state
        .blocking(move |app| crate::tenancy::runtime::read_and_build(app, &spec, &keys))
        .await
        .map(Arc::new)
        .unwrap();
    f.edit_tenant("alpha", |t| format!("enabled = false\n{t}"));
    reload(&state).await;
    let weak = Arc::downgrade(&state);
    let (b, s) = (Arc::clone(&built), state.tenants().others());
    let spec = s.entries["alpha"].spec.clone().unwrap();
    let e = state
        .blocking(move |app| crate::tenancy::proxy::mount(weak, app, &b, &spec))
        .await
        .unwrap_err();
    assert!(e.to_string().contains("no longer served"), "{e}");
    assert!(built.proxy().is_none());
    assert!(state.limits.tenants_with_tables().is_empty());
}

/// AuthZEN decides on the tenant's state only while it is in force: an evaluation whose
/// tenant is disabled while it is decided (after the append) is answered `decision: false`
/// with `tenant_changed`, its allow followed by a deny naming it; in a batch, an entry allowed
/// before the tenant was disabled during a later entry is answered with its stop too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authzen_a_tenant_out_of_force_during_the_decision_answers_no_true() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let (app, state) = f.server();
    let file = f
        .tenant_dir("alpha")
        .join(crate::tenancy::spec::TENANT_FILE);
    let enabled = std::fs::read_to_string(&file).unwrap();
    let disabled = format!("enabled = false\n{enabled}");
    let records = |t: &crate::tenant::TenantState| -> Vec<attenuo_core::DecisionRecord> {
        attenuo_audit::AuditSink::range(t.stores.audit.as_ref(), 1, 10_000)
            .unwrap()
            .into_iter()
            .map(|e| e.record)
            .filter(|r| r.kind == attenuo_core::RecordKind::Decision)
            .collect()
    };
    // Disable `alpha` in the decision number `at` (counted from 1) of its pipeline.
    let disable_at = |alpha: &crate::tenant::TenantState, at: usize| {
        let seen = Arc::new(AtomicUsize::new(0));
        let weak = Arc::downgrade(&state);
        let (file, text) = (file.clone(), disabled.clone());
        alpha.pipeline.set_after_append_hook(move |_| {
            if seen.fetch_add(1, Ordering::SeqCst) + 1 != at {
                return;
            }
            let state = weak.upgrade().unwrap();
            std::fs::write(&file, &text).unwrap();
            tokio::runtime::Handle::current().block_on(reload(&state));
        });
    };

    // One evaluation.
    let alpha = tenant(&state, "alpha").await;
    let (token, _) = mint_root(&state, &alpha);
    disable_at(&alpha, 1);
    let r = send(
        &app,
        "POST",
        "/t/alpha/access/v1/evaluation",
        &[("authorization", &bearer(&token))],
        Some(authzen_body("read_file")),
    )
    .await;
    let body = r.json();
    assert_eq!(r.status, StatusCode::OK, "{body}");
    assert_eq!(body["decision"], false, "{body}");
    assert_eq!(body["context"]["reason"], "tenant_changed", "{body}");
    let written = records(&alpha);
    let allow = written
        .iter()
        .find(|r| r.decision.is_allow())
        .expect("the allow is recorded");
    let follow = written
        .iter()
        .find(|r| r.id.to_string() == body["context"]["decision_id"].as_str().unwrap())
        .expect("the follow-up is recorded");
    assert_eq!(follow.reason, "tenant_changed");
    assert_eq!(follow.decision_id, Some(allow.id));

    // A batch of two: the tenant is disabled while the second entry is decided.
    std::fs::write(&file, &enabled).unwrap();
    reload(&state).await;
    let alpha = tenant(&state, "alpha").await;
    let (token, _) = mint_root(&state, &alpha);
    disable_at(&alpha, 2);
    let mut batch = authzen_body("read_file");
    batch["evaluations"] = json!([{}, {}]);
    let r = send(
        &app,
        "POST",
        "/t/alpha/access/v1/evaluations",
        &[("authorization", &bearer(&token))],
        Some(batch),
    )
    .await;
    let body = r.json();
    assert_eq!(r.status, StatusCode::OK, "{body}");
    let answers = body["evaluations"].as_array().expect("two answers");
    assert_eq!(answers.len(), 2, "{body}");
    for a in answers {
        assert_eq!(a["decision"], false, "{body}");
        assert_eq!(a["context"]["reason"], "tenant_changed", "{body}");
    }
    // The chain holds the first evaluation's allow and stop too.
    let written = records(&alpha);
    assert_eq!(written.iter().filter(|r| r.decision.is_allow()).count(), 3);
    assert_eq!(
        written
            .iter()
            .filter(|r| r.reason == "tenant_changed")
            .count(),
        3
    );
}

/// The keys of a fake IdP on loopback, and the ID tokens it signs.
pub(crate) struct FakeIdp {
    _server: Spawned,
    pub(crate) issuer: String,
    key: attenuo_token::dpop::DpopKey,
}

impl FakeIdp {
    pub(crate) async fn start() -> Self {
        let key = attenuo_token::dpop::DpopKey::generate().unwrap();
        let mut jwk = key.public_jwk().clone();
        jwk["kid"] = json!("idp-1");
        let jwks = json!({ "keys": [jwk] });
        let app = axum::Router::new().route(
            "/jwks",
            axum::routing::get(move || {
                let jwks = jwks.clone();
                async move { axum::Json(jwks) }
            }),
        );
        let server = attenuo_proxy::testing::spawn_router(app).await.unwrap();
        Self {
            issuer: format!("http://{}", server.addr),
            _server: server,
            key,
        }
    }

    /// An ID token of `alice` for the client `aud`.
    pub(crate) fn id_token(&self, aud: &str, now: time::OffsetDateTime) -> String {
        let now = now.unix_timestamp();
        self.key.sign_jws(
            &json!({"alg": self.key.alg(), "typ": "JWT", "kid": "idp-1"}),
            &json!({"iss": self.issuer, "sub": "alice", "aud": aud,
                    "iat": now, "exp": now + 300}),
        )
    }
}

/// `/t/{tenant}/approvals/{id}`, with a real ID token: both tenants trust the same IdP (a fake
/// one on loopback, inside `egress_allow`) and the same user. A's approval at B, with A's
/// user's valid ID token, is `404` for `GET` and for a decision, and the token is not used up
/// there: at A the same token then decides it.
#[tokio::test]
async fn approvals_an_approval_of_one_tenant_is_unknown_at_another_with_its_users_id_token() {
    let idp = FakeIdp::start().await;
    let mut f = Fixture::new();
    if let Some(t) = f.config.tenancy.as_mut() {
        t.egress_allow.push("127.0.0.1/32".into());
    }
    let section = format!(
        "[[idps]]\nissuer = \"{}\"\njwks_url = \"{}/jwks\"\nallowed_algs = [\"EdDSA\", \"ES256\"]\n",
        idp.issuer, idp.issuer
    );
    for name in ["alpha", "beta"] {
        f.edit_tenant(name, |t| {
            t.replace(
                "[[idps]]\nissuer = \"https://idp.example\"\njwks_url = \"https://idp.example/jwks\"\n",
                &section,
            )
        });
    }
    std::fs::write(f.tenant_dir("beta").join("policies.cedar"), policy("beta")).unwrap();
    let (app, state) = f.server();
    let (alpha, beta) = (tenant(&state, "alpha").await, tenant(&state, "beta").await);
    let (a_root, _) = mint_root_of(&state, &alpha, None, &idp.issuer);
    let (b_root, _) = mint_root_of(&state, &beta, None, &idp.issuer);
    let ask = |tenant: &'static str, token: String| {
        let app = app.clone();
        async move {
            let asked = send(
                &app,
                "POST",
                &format!("/t/{tenant}/access/v1/evaluation"),
                &[("authorization", &bearer(&token))],
                Some(authzen_body("delete_repo")),
            )
            .await;
            asked.json()["context"]["approval_id"]
                .as_str()
                .unwrap_or_else(|| panic!("an approval: {:?}", asked.json()))
                .to_owned()
        }
    };
    let id = ask("alpha", a_root).await;
    let b_id = ask("beta", b_root).await;
    // The root agent is `planner`: an approval ID token names it as its audience.
    let id_token = idp.id_token("planner", state.now());
    let auth = [("authorization", bearer(&id_token))];
    let auth: Vec<(&str, &str)> = auth.iter().map(|(k, v)| (*k, v.as_str())).collect();
    // The same user's token reads B's own approval at B: the IdP is trusted there.
    let theirs = send(
        &app,
        "GET",
        &format!("/t/beta/approvals/{b_id}"),
        &auth,
        None,
    )
    .await;
    assert_eq!(theirs.status, StatusCode::OK, "{:?}", theirs.json());
    for path in [
        format!("/t/beta/approvals/{id}"),
        format!("/approvals/{id}"),
    ] {
        let x = send(&app, "GET", &path, &auth, None).await;
        assert_eq!(
            x.status,
            StatusCode::NOT_FOUND,
            "GET {path}: {:?}",
            x.json()
        );
        let body = Some(json!({"decision": "grant"}));
        let x = send(&app, "POST", &path, &auth, body).await;
        assert_eq!(
            x.status,
            StatusCode::NOT_FOUND,
            "POST {path}: {:?}",
            x.json()
        );
        assert!(
            !String::from_utf8_lossy(&x.bytes).contains("alpha"),
            "{path}"
        );
    }
    // At A, the same ID token, not used up at B, decides A's approval.
    let body = Some(json!({"decision": "grant"}));
    let x = send(
        &app,
        "POST",
        &format!("/t/alpha/approvals/{id}"),
        &auth,
        body,
    )
    .await;
    assert_eq!(x.status, StatusCode::OK, "{:?}", x.json());
    assert_eq!(x.json()["state"], "granted");
}

/// The metrics' route label of a tenant's MCP request is the outer template, the same series
/// for every tenant, naming none.
#[tokio::test]
async fn a_tenants_mcp_request_is_counted_under_the_outer_template() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let (a, _) = mint_root(&state, &alpha);
    let r = mcp(
        &app,
        "POST",
        "/t/alpha/mcp/github",
        Some(&a),
        None,
        &[],
        Some(initialize()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let text = state.metrics.render();
    assert!(
        text.contains("route=\"/t/{tenant}/mcp/{server}\""),
        "{text}"
    );
    assert!(!text.contains("/t/alpha"), "{text}");
}

/// What a held upstream does with a `tools/call` before it answers it.
type Hold = Arc<dyn Fn() -> futures_util::future::BoxFuture<'static, ()> + Send + Sync>;

/// `fake`, with every `tools/call` held by `hold` before the fake answers it.
async fn upstream_holding_calls(fake: &FakeMcpServer, hold: Hold) -> Spawned {
    let router = fake.router().layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let hold = Arc::clone(&hold);
            async move {
                let (parts, body) = req.into_parts();
                let bytes = axum::body::to_bytes(body, 1 << 20).await.unwrap();
                if String::from_utf8_lossy(&bytes).contains("\"tools/call\"") {
                    hold().await;
                }
                next.run(axum::extract::Request::from_parts(parts, Body::from(bytes)))
                    .await
            }
        },
    ));
    attenuo_proxy::testing::spawn_router(router).await.unwrap()
}

/// Open a session of `token` at `path` and list its tools: the session id.
async fn opened(app: &axum::Router, path: &str, token: &str) -> String {
    let s = mcp(
        app,
        "POST",
        path,
        Some(token),
        None,
        &[],
        Some(initialize()),
    )
    .await
    .session();
    let r = mcp(
        app,
        "POST",
        path,
        Some(token),
        Some(&s),
        &[],
        Some(tools_list()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    s
}

/// A tenant's MCP route has no handler deadline, as the default tenant's has none: with
/// `request_timeout_seconds = 1`, a call the upstream answers after 2 s gets its JSON-RPC
/// result, and the result is recorded in the tenant's audit log.
#[tokio::test]
async fn a_tenants_mcp_route_has_no_handler_deadline() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream_holding_calls(
        &fake,
        Arc::new(|| Box::pin(tokio::time::sleep(std::time::Duration::from_secs(2)))),
    )
    .await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.limits.request_timeout_seconds = 1;
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let (a, _) = mint_root(&state, &alpha);
    let p = "/t/alpha/mcp/github";
    let s = opened(&app, p, &a).await;
    let r = mcp(
        &app,
        "POST",
        p,
        Some(&a),
        Some(&s),
        &[],
        Some(call("read_file")),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert!(r.body["error"].is_null(), "{:?}", r.body);
    assert!(r.body["result"].is_object(), "{:?}", r.body);
    let results = attenuo_audit::AuditSink::range(alpha.stores.audit.as_ref(), 1, 1000)
        .unwrap()
        .into_iter()
        .filter(|e| e.record.kind == attenuo_core::RecordKind::ToolResult)
        .count();
    assert_eq!(results, 1, "the result is recorded");
}

/// A server whose node leadership the test sets ([`crate::cluster::Leadership::manual`]),
/// leading at first.
fn led_server(f: &Fixture) -> (axum::Router, Arc<AppState>) {
    let state = AppState::on_enabled_store_for_tests(
        &f.config,
        attenuo_core::clock::system_clock(),
        crate::state::Storage::Sqlite(Some(Box::new(crate::cluster::Leadership::manual(Some(1))))),
        None,
    )
    .unwrap();
    let state = Arc::new(state);
    (f.router(&state), state)
}

/// Assert that `r` is the JSON-RPC `-32006` answer with `code`.
fn assert_unavailable_rpc(r: &Mcp, code: &str, what: &str) {
    assert_eq!(
        r.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{what}: {:?}",
        r.body
    );
    assert_eq!(r.body["jsonrpc"], json!("2.0"), "{what}: {:?}", r.body);
    assert_eq!(
        r.body["error"]["code"],
        json!(-32006),
        "{what}: {:?}",
        r.body
    );
    assert_eq!(r.code(), code, "{what}");
}

/// A node that does not lead answers a tenant's MCP route as it answers the default tenant's:
/// `503` with the JSON-RPC `-32006` body (`not_leader`). A tenant's REST route keeps the REST
/// shape.
#[tokio::test]
async fn a_node_that_does_not_lead_answers_a_tenants_mcp_route_in_json_rpc() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let (app, state) = led_server(&f);
    let alpha = tenant(&state, "alpha").await;
    let default = tenant(&state, "default").await;
    let (a, _) = mint_root(&state, &alpha);
    let (d, _) = mint_root(&state, &default);
    state.leadership.set_serving(None);
    for (path, token) in [("/t/alpha/mcp/github", &a), ("/mcp/github", &d)] {
        let r = mcp(
            &app,
            "POST",
            path,
            Some(token),
            None,
            &[],
            Some(initialize()),
        )
        .await;
        assert_unavailable_rpc(&r, "not_leader", path);
    }
    let r = send(&app, "POST", "/t/alpha/token", &[], None).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.json()["error"], json!("temporarily_unavailable"));
    assert!(fake.recorded_requests().is_empty(), "nothing went upstream");
}

/// A tenant at its in-flight share (plan PR 11) answers its MCP route as an overloaded node
/// answers the default tenant's: `503` with the JSON-RPC `-32006` body (`overloaded`). A
/// tenant's REST route keeps the REST shape. The default tenant, below the global cap, is
/// still served. The request that held the slot is answered.
#[tokio::test]
async fn an_overloaded_node_answers_a_tenants_mcp_route_in_json_rpc() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let (e, r) = (Arc::clone(&entered), Arc::clone(&release));
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream_holding_calls(
        &fake,
        Arc::new(move || {
            let (e, r) = (Arc::clone(&e), Arc::clone(&r));
            Box::pin(async move {
                e.notify_one();
                r.notified().await;
            })
        }),
    )
    .await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.limits.max_in_flight = 2;
    f.config.tenancy.as_mut().unwrap().max_in_flight = Some(1);
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let default = tenant(&state, "default").await;
    let (a, _) = mint_root(&state, &alpha);
    let (d, _) = mint_root(&state, &default);
    let p = "/t/alpha/mcp/github";
    let s = opened(&app, p, &a).await;
    let held = tokio::spawn({
        let (app, a) = (app.clone(), a.clone());
        async move {
            mcp(
                &app,
                "POST",
                p,
                Some(&a),
                Some(&s),
                &[],
                Some(call("read_file")),
            )
            .await
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(10), entered.notified())
        .await
        .expect("the held call reached the upstream");
    let r = mcp(&app, "POST", p, Some(&a), None, &[], Some(initialize())).await;
    assert_unavailable_rpc(&r, "overloaded", p);
    let r = mcp(
        &app,
        "POST",
        "/mcp/github",
        Some(&d),
        None,
        &[],
        Some(initialize()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let r = send(&app, "POST", "/t/alpha/token", &[], None).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r.json()["error"], json!("temporarily_unavailable"));
    release.notify_one();
    let r = held.await.unwrap();
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert!(r.body["result"].is_object(), "{:?}", r.body);
}

/// `[limits] rate_limit_max_keys` bounds each tenant's MCP table apart: `alpha` filling its
/// table with runs is refused `table_full` for a new run, and a new run of `beta` and of the
/// default tenant is still served. (100 is the least `rate_limit_max_keys` `[limits]` takes.)
#[tokio::test]
async fn a_full_mcp_rate_table_of_one_tenant_refuses_no_other_tenant() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.limits.mcp_requests_per_minute = 5;
    f.config.limits.rate_limit_max_keys = 100;
    let (app, state) = f.server();
    let (alpha, beta) = (tenant(&state, "alpha").await, tenant(&state, "beta").await);
    let default = tenant(&state, "default").await;
    let ping = || json!({"jsonrpc": "2.0", "id": 9, "method": "ping"});
    for run in 0..=100 {
        let (a, _) = mint_root(&state, &alpha);
        let r = mcp(
            &app,
            "POST",
            "/t/alpha/mcp/github",
            Some(&a),
            None,
            &[],
            Some(ping()),
        )
        .await;
        if run < 100 {
            assert_ne!(
                r.status,
                StatusCode::TOO_MANY_REQUESTS,
                "run {run}: {:?}",
                r.body
            );
        } else {
            assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{:?}", r.body);
            assert_eq!(r.code(), "rate_limited", "{:?}", r.body);
        }
    }
    let m = state.metrics.render();
    assert!(
        m.contains("attenuo_requests_rate_limited_total{limit=\"mcp\",cause=\"table_full\"} 1\n"),
        "{m}"
    );
    let (b, _) = mint_root(&state, &beta);
    let (d, _) = mint_root(&state, &default);
    for (path, token) in [("/t/beta/mcp/github", &b), ("/mcp/github", &d)] {
        let r = mcp(
            &app,
            "POST",
            path,
            Some(token),
            None,
            &[],
            Some(initialize()),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {:?}", r.body);
    }
}

/// A tenant whose long request bodies take all of its room gets `overloaded` for one more, at its
/// proxy and its AuthZEN routes, and its short bodies are read. Another tenant and the default
/// one read long bodies beside it. `[limits] max_body_values` binds at a tenant's routes too, and
/// `long_body_rooms` gives it more places.
#[tokio::test]
async fn a_tenant_at_its_room_for_long_bodies_leaves_others_theirs() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.limits.max_body_values = 1_000;
    f.config.limits.long_body_rooms = 2;
    let (app, state) = f.server();
    let largest = attenuo_proxy::request_body::BodyLimits {
        bytes: f.config.proxy.max_request_body_bytes,
        values: 1_000,
    }
    .largest();
    let room = state.body_rooms.known_of(Some("alpha"));
    let medium = largest / crate::body_rooms::MEDIUM_IN_LARGE;
    let medium = (0..2 * crate::body_rooms::KNOWN.medium.tenant).map(|_| medium);
    let held: Vec<_> = (medium.chain([largest]).enumerate())
        .map(|(i, units)| {
            let run = format!("run {i}");
            let caller = attenuo_proxy::BodyCaller {
                run: &run,
                agent: None,
            };
            room.take(caller, units).unwrap()
        })
        .collect();

    let long = |mut body: Value| {
        body["pad"] = json!("a".repeat(200_000));
        body
    };
    let many = |mut body: Value| {
        body["pad"] = json!(vec![0; 1_000]);
        body
    };
    for (tenant_id, prefix) in [("alpha", "/t/alpha"), ("beta", "/t/beta"), ("default", "")] {
        let full = tenant_id == "alpha";
        let (token, _) = mint_root(&state, tenant(&state, tenant_id).await.as_ref());
        let at_proxy = async |body: Value| {
            let path = format!("{prefix}/mcp/github");
            mcp(&app, "POST", &path, Some(&token), None, &[], Some(body)).await
        };
        let at_authzen = async |body: Value| {
            let path = format!("{prefix}/access/v1/evaluation");
            let auth = bearer(&token);
            send(&app, "POST", &path, &[("authorization", &auth)], Some(body)).await
        };
        let r = at_proxy(long(initialize())).await;
        if full {
            assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{:?}", r.body);
            assert_eq!(r.code(), "overloaded", "{:?}", r.body);
            assert_eq!(r.headers["retry-after"], "1");
        } else {
            assert_eq!(r.status, StatusCode::OK, "{tenant_id}: {:?}", r.body);
        }
        let r = at_authzen(long(authzen_body("read_file"))).await;
        let want = match full {
            true => StatusCode::SERVICE_UNAVAILABLE,
            false => StatusCode::OK,
        };
        assert_eq!(r.status, want, "{tenant_id}: {}", r.json());

        let r = at_proxy(initialize()).await;
        assert_eq!(r.status, StatusCode::OK, "{tenant_id}: {:?}", r.body);
        let r = at_proxy(many(initialize())).await;
        assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{:?}", r.body);
        let r = at_authzen(many(authzen_body("read_file"))).await;
        assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", r.json());
    }
    drop(held);
    assert_eq!(state.body_rooms.held(), (0, 0));
}

/// GET (the listen stream) and DELETE with a session id of another tenant are unknown there:
/// A's at B and at the default tenant, and the default tenant's at A (`404 session_unknown`),
/// and nothing goes upstream, so neither session ends. A's and the default tenant's sessions
/// still answer afterwards.
#[tokio::test]
async fn mcp_a_session_of_one_tenant_cannot_be_listened_to_or_ended_at_another() {
    let fake = FakeMcpServer::new(&["read_file"]).with_fresh_session_ids(true);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let (app, state) = f.server();
    let (alpha, beta) = (tenant(&state, "alpha").await, tenant(&state, "beta").await);
    let default = tenant(&state, "default").await;
    let (a, _) = mint_root(&state, &alpha);
    let (b, _) = mint_root(&state, &beta);
    let (d, _) = mint_root(&state, &default);
    let sa = opened(&app, "/t/alpha/mcp/github", &a).await;
    let sd = opened(&app, "/mcp/github", &d).await;
    let seen = fake.recorded_requests().len();
    for (path, token, session) in [
        ("/t/beta/mcp/github", &b, &sa),
        ("/mcp/github", &d, &sa),
        ("/t/alpha/mcp/github", &a, &sd),
    ] {
        for method in ["GET", "DELETE"] {
            let r = mcp(&app, method, path, Some(token), Some(session), &[], None).await;
            assert_eq!(
                r.status,
                StatusCode::NOT_FOUND,
                "{method} {path}: {:?}",
                r.body
            );
            assert_eq!(r.code(), "session_unknown", "{method} {path}");
        }
    }
    assert_eq!(
        fake.recorded_requests().len(),
        seen,
        "nothing went upstream"
    );
    for (path, token, session) in [("/t/alpha/mcp/github", &a, &sa), ("/mcp/github", &d, &sd)] {
        let r = mcp(
            &app,
            "POST",
            path,
            Some(token),
            Some(session),
            &[],
            Some(tools_list()),
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {:?}", r.body);
        assert!(r.body["error"].is_null(), "{path}: {:?}", r.body);
    }
}

/// When a new state of a tenant replaces its entry in the registry (as a reload of the
/// tenant's policy will, through `keep_built`), the old state's proxy is out of force at once:
/// its requests are `503 tenant_changed`, and the tenant's route is served by the new state.
#[tokio::test]
async fn a_new_state_in_the_registry_takes_the_old_proxy_out_of_force() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let (app, state) = f.server();
    let first = tenant(&state, "alpha").await;
    let (a, _) = mint_root(&state, &first);
    let old = first.proxy().expect("the state has a proxy").clone();
    let r = mcp(
        &old,
        "POST",
        "/mcp/github",
        Some(&a),
        None,
        &[],
        Some(initialize()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);

    let id = attenuo_core::TenantId::parse("alpha").unwrap();
    let registry = state.tenants();
    let (spec, keys) = registry.routable(&id).expect("alpha has routes");
    let reloads = registry.reloads_now();
    let weak = Arc::downgrade(&state);
    let (s, k) = (Arc::clone(&spec), Arc::clone(&keys));
    let second = state
        .blocking(move |app| {
            let built = Arc::new(crate::tenancy::runtime::read_and_build(app, &s, &k)?);
            crate::tenancy::proxy::mount(weak, app, &built, &s)?;
            Ok::<_, anyhow::Error>(built)
        })
        .await
        .unwrap();
    let (kept, before) = registry.keep_built(
        "alpha",
        spec,
        keys,
        Ok(Arc::clone(&second)),
        reloads,
        state.now(),
    );
    assert!(matches!(kept, crate::tenant::Kept::Yes(Some(s)) if Arc::ptr_eq(&s, &second)));
    before.let_go(registry);

    let r = mcp(
        &old,
        "POST",
        "/mcp/github",
        Some(&a),
        None,
        &[],
        Some(initialize()),
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{:?}", r.body);
    assert_eq!(r.code(), "tenant_changed");
    assert!(Arc::ptr_eq(&tenant(&state, "alpha").await, &second));
    let r = mcp(
        &app,
        "POST",
        "/t/alpha/mcp/github",
        Some(&a),
        None,
        &[],
        Some(initialize()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
}

/// A request that passed authentication on a tenant's state just before the state was
/// replaced is not decided, or forwarded, on it: `authorize_with` denies it `tenant_changed`
/// with a deny record, and `recheck_allowed` stops an allowed call with a follow-up deny
/// naming the allow. The result of a call already forwarded is still recorded, to the chain
/// it was decided in.
#[tokio::test]
async fn a_request_past_the_in_force_check_is_not_decided_on_the_old_state() {
    use attenuo_proxy::Authorizer as _;
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let (_app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let (token, _) = mint_root(&state, &alpha);
    let now = state.now();
    let chain = alpha.keys().verifier.verify(&token, now).unwrap().chain;
    let call = attenuo_core::ToolCall::new("github", "read_file", json!({"repo": "alice/site"}));
    let ctx = attenuo_proxy::CallContext::default();
    let authorizer = |in_force: bool| {
        crate::authz::ServerAuthorizer::new(
            alpha.keys.clone(),
            alpha.pipeline.clone(),
            alpha.id().clone(),
        )
        .for_tenant(&alpha, Arc::new(move || in_force))
    };
    let live = authorizer(true);
    let allowed = live.authorize_with(&chain, &call, &ctx, now).await;
    assert!(allowed.decision.is_allow(), "{}", allowed.reason);
    live.recheck_allowed(&chain, &[(call.clone(), allowed.decision_id)], now)
        .await
        .unwrap();

    let gone = authorizer(false);
    let denied = gone.authorize_with(&chain, &call, &ctx, now).await;
    assert!(!denied.decision.is_allow());
    assert_eq!(denied.reason, "tenant_changed");
    let stops = gone
        .recheck_allowed(&chain, &[(call.clone(), allowed.decision_id)], now)
        .await
        .unwrap_err();
    assert_eq!(stops.len(), 1);
    assert!(!stops[0].decision.is_allow());
    assert_eq!(stops[0].reason, "tenant_changed");
    gone.record_result(
        &attenuo_core::ResultCall::of(&chain, &call),
        allowed.decision_id,
        &Arc::new(json!({"content": [{"type": "text", "text": "ok"}]})),
        false,
        now,
    )
    .await
    .unwrap();

    let records: Vec<attenuo_core::DecisionRecord> =
        attenuo_audit::AuditSink::range(alpha.stores.audit.as_ref(), 1, 1000)
            .unwrap()
            .into_iter()
            .map(|e| e.record)
            .collect();
    let deny = records
        .iter()
        .find(|r| r.id == denied.decision_id)
        .expect("the deny is recorded");
    assert_eq!(deny.reason, "tenant_changed");
    let follow = records
        .iter()
        .find(|r| r.id == stops[0].decision_id)
        .expect("the follow-up is recorded");
    assert_eq!(follow.reason, "tenant_changed");
    assert_eq!(follow.decision_id, Some(allowed.decision_id));
    assert!(records.iter().any(|r| {
        r.kind == attenuo_core::RecordKind::ToolResult && r.decision_id == Some(allowed.decision_id)
    }));
}

/// A call whose tenant's state goes out of force while it is decided (past the check at the
/// start of `authorize_with`) is not answered with its allow: the pipeline's own re-check
/// after the append covers the leases only, so `authorize_with` checks the state again and
/// stops the allow with a follow-up `tenant_changed` deny naming it. A lone allowed call is
/// forwarded on this answer with no other check.
#[tokio::test]
async fn a_tenant_out_of_force_during_the_decision_stops_the_allow() {
    use attenuo_proxy::Authorizer as _;
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let (_app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let (token, _) = mint_root(&state, &alpha);
    let now = state.now();
    let chain = alpha.keys().verifier.verify(&token, now).unwrap().chain;
    let call = attenuo_core::ToolCall::new("github", "read_file", json!({"repo": "alice/site"}));
    let ctx = attenuo_proxy::CallContext::default();
    // In force for the first check only: the tenant is disabled while the call is decided.
    let checks = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&checks);
    let authorizer = crate::authz::ServerAuthorizer::new(
        alpha.keys.clone(),
        alpha.pipeline.clone(),
        alpha.id().clone(),
    )
    .for_tenant(
        &alpha,
        Arc::new(move || seen.fetch_add(1, Ordering::SeqCst) == 0),
    );
    let answer = authorizer.authorize_with(&chain, &call, &ctx, now).await;
    assert!(
        checks.load(Ordering::SeqCst) >= 2,
        "checked again after the decision"
    );
    assert!(!answer.decision.is_allow(), "{}", answer.reason);
    assert_eq!(answer.reason, "tenant_changed");
    let records: Vec<attenuo_core::DecisionRecord> =
        attenuo_audit::AuditSink::range(alpha.stores.audit.as_ref(), 1, 1000)
            .unwrap()
            .into_iter()
            .map(|e| e.record)
            .collect();
    let allow = records
        .iter()
        .find(|r| r.decision.is_allow() && r.kind == attenuo_core::RecordKind::Decision)
        .expect("the allow is recorded");
    let follow = records
        .iter()
        .find(|r| r.id == answer.decision_id)
        .expect("the follow-up is recorded");
    assert_eq!(follow.reason, "tenant_changed");
    assert_eq!(follow.decision_id, Some(allow.id));
}

/// A tenant upstream at a listed name that resolves to one of the server's own listeners is
/// never sent a request (`502`, the listener sees nothing, and no connection is opened: the
/// client's resolver drops the address), though the name and its range are listed; the default tenant, whose upstream is the same listener, still reaches it.
#[tokio::test]
async fn a_tenant_upstream_that_resolves_to_an_own_listener_is_never_sent_a_request() {
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let fake = FakeMcpServer::new(&["read_file"]);
    let counted = fake.router().layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            seen.fetch_add(1, Ordering::SeqCst);
            next.run(req)
        },
    ));
    let _up = attenuo_proxy::testing::spawn_router_on(listener, counted)
        .await
        .unwrap();
    let resolver = Arc::new(Table(HashMap::from([(
        "up.test".to_owned(),
        vec![IpAddr::from([127, 0, 0, 1])],
    )])));
    let mut f = Fixture::new();
    // The upstream's address is, for this server, its own main listener.
    f.config.server.listen = SocketAddr::from(([127, 0, 0, 1], port));
    if let Some(t) = f.config.tenancy.as_mut() {
        t.egress_allow.push("up.test".into());
        t.egress_allow.push("127.0.0.1/32".into());
    }
    let url = format!("http://up.test:{port}/mcp");
    f.edit_tenant("alpha", |t| {
        t.replace("https://mcp.example.com/github", &url)
    });
    f.config.upstreams[0].url = format!("http://127.0.0.1:{port}/mcp");
    let state = AppState::on_enabled_store_for_tests(
        &f.config,
        attenuo_core::clock::system_clock(),
        crate::state::Storage::Sqlite(None),
        Some(resolver),
    )
    .unwrap();
    let state = Arc::new(state);
    let app = f.router(&state);
    let alpha = tenant(&state, "alpha").await;
    let (a, _) = mint_root(&state, &alpha);
    let r = mcp(
        &app,
        "POST",
        "/t/alpha/mcp/github",
        Some(&a),
        None,
        &[],
        Some(initialize()),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_GATEWAY, "{:?}", r.body);
    assert_eq!(r.code(), "upstream_unreachable", "{:?}", r.body);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the listener was sent a request"
    );
    // Refused by the client's resolver, before any connection was opened; never at connect.
    let refused = |stage: &str| {
        let series = format!("attenuo_egress_own_listener_refused_total{{stage=\"{stage}\"}} ");
        state
            .metrics
            .render()
            .lines()
            .find_map(|l| l.strip_prefix(series.as_str())?.parse::<u64>().ok())
            .unwrap_or(0)
    };
    assert!(refused("resolve") >= 1);
    assert_eq!(refused("connect"), 0);
    let default = tenant(&state, "default").await;
    let (d, _) = mint_root(&state, &default);
    let r = mcp(
        &app,
        "POST",
        "/mcp/github",
        Some(&d),
        None,
        &[],
        Some(initialize()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

/// A tenant removed by a tenants reload while a request of its old state was past
/// authentication: the `tenant_changed` deny goes to that tenant's own chain, through the
/// handles the old state holds, with no panic and nothing written to the default chain; the
/// stop before a forward is recorded there too.
#[tokio::test]
async fn a_deny_for_a_removed_tenant_goes_to_its_own_chain() {
    use attenuo_proxy::Authorizer as _;
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let (app, state) = f.server();
    let alpha = tenant(&state, "alpha").await;
    let (token, _) = mint_root(&state, &alpha);
    let now = state.now();
    let chain = alpha.keys().verifier.verify(&token, now).unwrap().chain;
    let call = attenuo_core::ToolCall::new("github", "read_file", json!({"repo": "alice/site"}));
    let ctx = attenuo_proxy::CallContext::default();
    let authorizer = crate::authz::ServerAuthorizer::new(
        alpha.keys.clone(),
        alpha.pipeline.clone(),
        alpha.id().clone(),
    )
    .for_tenant(&alpha, Arc::new(|| false));
    let default_chain = |s: &Arc<AppState>| {
        attenuo_audit::AuditSink::range(s.tenants().default_tenant().stores.audit.as_ref(), 1, 1000)
            .unwrap()
            .len()
    };
    std::fs::remove_dir_all(f.tenant_dir("alpha")).unwrap();
    // The reload records itself in the default chain; count after it.
    reload(&state).await;
    let default_before = default_chain(&state);
    let r = mcp(
        &app,
        "POST",
        "/t/alpha/mcp/github",
        Some(&token),
        None,
        &[],
        Some(initialize()),
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "the tenant is removed");

    let denied = authorizer.authorize_with(&chain, &call, &ctx, now).await;
    assert!(!denied.decision.is_allow());
    assert_eq!(denied.reason, "tenant_changed");
    let stops = authorizer
        .recheck_allowed(&chain, &[(call.clone(), uuid::Uuid::new_v4())], now)
        .await
        .unwrap_err();
    assert_eq!(stops[0].reason, "tenant_changed");
    let records: Vec<attenuo_core::DecisionRecord> =
        attenuo_audit::AuditSink::range(alpha.stores.audit.as_ref(), 1, 1000)
            .unwrap()
            .into_iter()
            .map(|e| e.record)
            .collect();
    for id in [denied.decision_id, stops[0].decision_id] {
        let r = records
            .iter()
            .find(|r| r.id == id)
            .expect("recorded in the tenant's chain");
        assert_eq!(r.reason, "tenant_changed");
    }
    assert_eq!(
        default_chain(&state),
        default_before,
        "nothing in the default chain"
    );
}

/// Every write of the tenants in force but a tenant's policy reload, which changes nothing
/// that it reads, is followed by `forget_unserved`, which reads the tenants only once it holds
/// `shares_lock`: a call that read an older set (a takeover's
/// put-back, or a reload) cannot apply it after a later change's call applied the newer one.
#[tokio::test]
async fn an_older_set_of_tenants_is_never_put_in_force_last() {
    use std::sync::mpsc;
    use std::time::Duration;
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let clock = attenuo_core::clock::ManualClock::new();
    let (_app, state) = f.server_on(clock as Arc<dyn attenuo_core::Clock>);
    let beta = "beta".to_owned();
    assert!(state.limits.tenants_with_shares().contains(&beta));
    let mut without_beta = (*state.tenants().others()).clone();
    assert!(without_beta.entries.remove("beta").is_some());
    let (paused_tx, paused_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (done_tx, done_rx) = mpsc::channel();
    std::thread::scope(|s| {
        let st = &*state;
        // A call that read the tenants with beta, and waits before it applies them.
        s.spawn(move || {
            crate::tenancy::after_reading_tenants(Box::new(move || {
                paused_tx.send(()).unwrap();
                go_rx.recv().unwrap();
            }));
            crate::tenancy::forget_unserved(st);
        });
        paused_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the first call read the tenants");
        // A later change that removes beta, followed by its own call.
        s.spawn(move || {
            st.leadership
                .change_memory(|c| {
                    st.tenants().replace_others(c, without_beta);
                })
                .unwrap();
            crate::tenancy::forget_unserved(st);
            done_tx.send(()).unwrap();
        });
        // The second call waits for the first; without the lock it would finish here. Either
        // way the first goes on after this.
        let _ = done_rx.recv_timeout(Duration::from_millis(500));
        go_tx.send(()).unwrap();
    });
    assert!(
        !state.limits.tenants_with_shares().contains(&beta),
        "the set written last is the one in force"
    );
    assert!(!state.tenants_with_writer_shares().contains(&beta));
}

/// Default shares are an even part of the tenants' total: the tenants served can all hold
/// their whole share at the same time. A tenant added later makes every default share
/// smaller in place, and the places already held count against the new sizes: nothing
/// overshoots the tenants' total.
#[tokio::test]
async fn default_shares_divide_the_tenants_total_evenly() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let clock = attenuo_core::clock::ManualClock::new();
    let (_app, state) = f.server_on(clock as Arc<dyn attenuo_core::Clock>);
    let total = state.limits.tenants_in_flight_total();
    let all = (*state.tenants().others()).clone();
    let names = state.limits.tenants_with_shares();
    assert!(names.len() >= 3, "{names:?}");
    let (added, first) = (names[0].clone(), names[1..].to_vec());
    // Without one tenant: the others' default shares each total / n, all held at once.
    let mut fewer = all.clone();
    fewer.entries.remove(&added);
    let put = |tenants: crate::tenancy::Tenants| {
        state
            .leadership
            .change_memory(|c| {
                state.tenants().replace_others(c, tenants);
            })
            .unwrap();
        crate::tenancy::forget_unserved(&state);
    };
    put(fewer);
    let n = first.len();
    // A tenant served before its share is set gets the default share for one more tenant.
    assert_eq!(state.limits.default_share(), total / (n + 1));
    let mut held = Vec::new();
    let mut before = Vec::new();
    for name in &first {
        let (size, share) = state.limits.share_size(name).unwrap();
        assert_eq!(size, total / n, "{name}");
        let got = state.limits.take_all_of(name);
        assert_eq!(got.len(), size, "{name} holds its whole share at once");
        held.push(got);
        before.push(share);
    }
    // One more tenant: every default share shrinks in place; the places held stay held and
    // count, so the tenants' total is never passed.
    put(all);
    for (name, share) in first.iter().zip(&before) {
        let (size, now) = state.limits.share_size(name).unwrap();
        assert!(Arc::ptr_eq(share, &now), "{name}: the same share, resized");
        assert_eq!(size, total / (n + 1), "{name}");
        assert!(
            state.limits.take_all_of(name).is_empty(),
            "{name}: above its new size"
        );
    }
    let late = state.limits.take_all_of(&added);
    let in_use: usize = held.iter().map(Vec::len).sum::<usize>() + late.len();
    assert!(
        in_use <= total,
        "{in_use} places held, the total is {total}"
    );
    drop(held);
    // Once the others gave their places back, the added tenant gets its whole share.
    drop(late);
    let (size, _) = state.limits.share_size(&added).unwrap();
    assert_eq!(state.limits.take_all_of(&added).len(), size);
}

/// Shares set by hand that add up to more than the tenants' total are said once when that
/// starts (a warning, and `tenant_shares_oversubscribed` at 1) and once when it ends (an
/// info line, the gauge back at 0); a change that leaves it as it was says nothing.
#[tokio::test]
async fn over_subscribed_shares_are_said_once_when_they_start_and_end() {
    #[derive(Clone, Default)]
    struct Buf(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let f = fixture_at(&up.url("/mcp"));
    let (_app, state) = f.server();
    let total = state.limits.tenants_in_flight_total() as u64;
    let all = (*state.tenants().others()).clone();
    let name = state.limits.tenants_with_shares()[0].clone();
    let mut over = all.clone();
    let entry = over.entries.get_mut(&name).unwrap();
    let mut spec = (**entry.spec.as_ref().unwrap()).clone();
    spec.caps.max_in_flight = total;
    spec.caps.explicit.max_in_flight = true;
    entry.spec = Some(Arc::new(spec));
    // Logged and gauged as each set of tenants is put in force.
    let put = |tenants: &crate::tenancy::Tenants| -> (String, String) {
        let buf = Buf::default();
        let w = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .finish();
        // Keeps tracing's cached interest alive whatever other tests drop (as in config.rs).
        static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
        tracing::subscriber::with_default(sub, || {
            state
                .leadership
                .change_memory(|c| {
                    state.tenants().replace_others(c, tenants.clone());
                })
                .unwrap();
            crate::tenancy::forget_unserved(&state);
        });
        let gauge = state
            .metrics
            .render()
            .lines()
            .find(|l| l.contains("tenant_shares_oversubscribed{pool=\"max_in_flight\"}"))
            .unwrap_or_default()
            .to_owned();
        let logged = buf.0.lock().unwrap().clone();
        (String::from_utf8(logged).unwrap(), gauge)
    };
    let said = |text: &str, what: &str| text.matches(what).count();
    const MORE: &str = "add up to more than the tenants may hold together";
    const FIT: &str = "fit within what the tenants may hold together again";
    let (text, gauge) = put(&over);
    assert_eq!(said(&text, MORE), 1, "{text}");
    assert!(text.contains("WARN"), "{text}");
    assert!(gauge.ends_with(" 1"), "{gauge}");
    let (text, gauge) = put(&over);
    assert_eq!((said(&text, MORE), said(&text, FIT)), (0, 0), "{text}");
    assert!(gauge.ends_with(" 1"), "{gauge}");
    let (text, gauge) = put(&all);
    assert_eq!((said(&text, MORE), said(&text, FIT)), (0, 1), "{text}");
    assert!(text.contains("INFO"), "{text}");
    assert!(gauge.ends_with(" 0"), "{gauge}");
    let (text, _) = put(&all);
    assert_eq!((said(&text, MORE), said(&text, FIT)), (0, 0), "{text}");
}

/// The share a tenant served before its own share is set gets is worked out as every default
/// share is: a platform value set by hand is kept, never replaced by an even part of the
/// total.
#[tokio::test]
async fn a_late_tenants_default_share_keeps_a_value_set_by_hand() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.limits.max_in_flight = 1024;
    f.config.tenancy.as_mut().unwrap().max_in_flight = Some(1);
    f.config.tenancy.as_mut().unwrap().replay_capacity = Some(2);
    let (_app, state) = f.server();
    assert_eq!(state.limits.default_share(), 1);
    assert_eq!(state.replay.default_share(), 2);
}

/// Open a new MCP session at `path` with `token`: the answer, `200` with a session id, or a
/// refusal.
async fn open_session(app: &axum::Router, path: &str, token: &str) -> Mcp {
    mcp(
        app,
        "POST",
        path,
        Some(token),
        None,
        &[],
        Some(initialize()),
    )
    .await
}

/// The refusal of a session past a share or a whole: `503 session_registry_full`.
fn assert_sessions_full(r: &Mcp, what: &str) {
    assert_eq!(
        r.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{what}: {:?}",
        r.body
    );
    assert_eq!(r.code(), "session_registry_full", "{what}");
    assert!(r.headers.get("mcp-session-id").is_none(), "{what}");
}

/// A tenant at its share of `[proxy] max_sessions` is refused alone: another tenant still
/// opens every session of its own share, the default tenant opens its sessions beside them,
/// and the sessions already open go on. Shares set by the platform's overrides, of a whole of
/// 16 (the tenants may hold 14 together); `nokey`'s default share is what the overrides
/// leave, at most an even part.
#[tokio::test]
async fn a_tenant_at_its_session_share_leaves_others_their_sessions() {
    let fake = FakeMcpServer::new(&["read_file"]).with_fresh_session_ids(true);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.proxy.max_sessions = 16;
    let t = f.config.tenancy.as_mut().unwrap();
    for (name, n) in [("alpha", 3), ("beta", 4)] {
        t.overrides.insert(
            name.into(),
            crate::config::TenantOverride {
                max_sessions: Some(n),
                ..Default::default()
            },
        );
    }
    let (app, state) = f.server();
    let shares = &state.session_shares;
    assert_eq!(shares.tenants_total(), 14);
    assert_eq!(shares.share_size("alpha"), Some((3, 0)));
    assert_eq!(shares.share_size("beta"), Some((4, 0)));
    assert_eq!(
        shares.share_size("nokey"),
        Some((4, 0)),
        "min(14 / 3, 14 - 7)"
    );
    let (alpha, beta) = (tenant(&state, "alpha").await, tenant(&state, "beta").await);
    let default = tenant(&state, "default").await;
    let (a, _) = mint_root(&state, &alpha);
    let (b, _) = mint_root(&state, &beta);
    let (d, _) = mint_root(&state, &default);
    let (pa, pb) = ("/t/alpha/mcp/github", "/t/beta/mcp/github");
    let mut alpha_sessions = Vec::new();
    for _ in 0..3 {
        alpha_sessions.push(open_session(&app, pa, &a).await.session());
    }
    assert_sessions_full(&open_session(&app, pa, &a).await, "alpha past its share");
    // Beta, with alpha at its share: every session of its own share.
    for i in 0..4 {
        let r = open_session(&app, pb, &b).await;
        assert_eq!(r.status, StatusCode::OK, "beta's session {i}: {:?}", r.body);
    }
    assert_sessions_full(&open_session(&app, pb, &b).await, "beta past its share");
    // The default tenant, beside both: the whole less what the tenants hold.
    for i in 0..5 {
        let r = open_session(&app, "/mcp/github", &d).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "default's session {i}: {:?}",
            r.body
        );
    }
    assert_eq!(shares.held(), (7, 12));
    // Alpha's sessions go on; one it ends gives its place back.
    for s in &alpha_sessions {
        let r = mcp(&app, "POST", pa, Some(&a), Some(s), &[], Some(tools_list())).await;
        assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    }
    let r = mcp(
        &app,
        "DELETE",
        pa,
        Some(&a),
        Some(&alpha_sessions[0]),
        &[],
        None,
    )
    .await;
    assert!(r.status.is_success(), "{:?}", r.status);
    assert_eq!(shares.share_size("alpha"), Some((3, 2)));
    assert_eq!(open_session(&app, pa, &a).await.status, StatusCode::OK);
    assert_sessions_full(
        &open_session(&app, pa, &a).await,
        "alpha at its share again",
    );
}

/// Listen streams have at most three quarters of each bound: of one run, of a tenant's share, of
/// what all tenants have together, and of the whole. At each of them the one that is too many is
/// refused, and calls go on: of the same run, of another of the tenant, of another tenant and of
/// the default one, those answered by a stream too. Every place comes back.
#[tokio::test]
async fn listen_streams_leave_calls_their_places_at_each_bound() {
    let fake = FakeMcpServer::new(&["read_file", "watch"])
        .with_listen_stream(true)
        .with_hanging_tool("watch");
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.proxy.max_streams = 16;
    f.config.proxy.max_streams_per_principal = 4;
    // The two shares are more than all tenants may have together, so that bound can be met
    // while the second tenant is still below its share.
    f.config.tenancy.as_mut().unwrap().max_streams = Some(8);
    let (app, state) = f.server();
    let streams = &state.answer_rooms.streams;
    assert_eq!(streams.tenants_total(), 14);
    let mut runs = HashMap::new();
    for name in ["alpha", "beta", "default"] {
        let of = tenant(&state, name).await;
        let path = match name {
            "default" => "/mcp/github".to_owned(),
            _ => format!("/t/{name}/mcp/github"),
        };
        for n in 0..3 {
            let token = mint_root(&state, &of).0;
            runs.insert((name, n), (path.clone(), token));
        }
        let (path, token) = &runs[&(name, 0)];
        let list = Some(tools_list());
        let r = mcp(&app, "POST", path, Some(token), None, &[], list).await;
        assert_eq!(r.status, StatusCode::OK, "{name}: {:?}", r.body);
    }
    let send = |run: (&'static str, i32), body: Option<Value>| {
        let (path, token) = &runs[&run];
        let request = Request::builder()
            .method(if body.is_some() { "POST" } else { "GET" })
            .uri(path)
            .header("accept", "application/json, text/event-stream")
            .header("content-type", "application/json")
            .header("authorization", bearer(token))
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap();
        app.clone().oneshot(request)
    };
    let mut open = Vec::new();
    // The listen streams to open, each with its run, until the next one is refused, and how.
    for (listen, refused, status, code) in [
        (
            vec![("alpha", 0); 3],
            ("alpha", 0),
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_streams",
        ),
        (
            vec![("alpha", 1); 3],
            ("alpha", 2),
            StatusCode::SERVICE_UNAVAILABLE,
            "overloaded",
        ),
        (
            vec![("beta", 0), ("beta", 0), ("beta", 0), ("beta", 1)],
            ("beta", 1),
            StatusCode::SERVICE_UNAVAILABLE,
            "overloaded",
        ),
        (
            vec![("default", 0); 2],
            ("default", 1),
            StatusCode::SERVICE_UNAVAILABLE,
            "overloaded",
        ),
    ] {
        for run in listen {
            let stream = send(run, None).await.unwrap();
            assert_eq!(stream.status(), StatusCode::OK, "{run:?}");
            open.push(stream);
        }
        let (path, token) = &runs[&refused];
        let r = mcp(&app, "GET", path, Some(token), None, &[], None);
        let r = ends(r).await;
        assert_eq!((r.status, &*r.code()), (status, code), "{refused:?}");
        let held = streams.held();
        assert_eq!(held.1, open.len());
        for run in [
            ("alpha", 0),
            ("alpha", 2),
            ("beta", 0),
            ("beta", 2),
            ("default", 0),
        ] {
            let (path, token) = &runs[&run];
            let plain = Some(call("read_file"));
            let r = mcp(&app, "POST", path, Some(token), None, &[], plain).await;
            assert_eq!(
                r.status,
                StatusCode::OK,
                "{run:?} {refused:?}: {:?}",
                r.body
            );
            assert!(r.body["result"].is_object(), "{run:?}: {:?}", r.body);
            let stream = send(run, Some(call("watch"))).await.unwrap();
            assert_eq!(stream.status(), StatusCode::OK, "{run:?} {refused:?}");
            assert_eq!(streams.held().1, held.1 + 1, "{run:?}");
            drop(stream);
            assert_eq!(streams.held(), held, "{run:?}");
        }
    }
    assert_eq!(open.len(), 12);
    drop(open);
    assert_eq!(streams.held(), (0, 0));
    let stream = send(("alpha", 0), None).await.unwrap();
    assert_eq!(stream.status(), StatusCode::OK);
}

/// A tenant at its share of `[proxy] max_streams` is refused one more stream alone: another
/// tenant and the default tenant open theirs beside it, and its own call goes through once a
/// stream has ended. Each tenant's long messages have places of their own too.
#[tokio::test]
async fn a_tenant_at_its_stream_share_leaves_others_their_streams() {
    let fake = FakeMcpServer::new(&["read_file"]).with_listen_stream(true);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.proxy.max_streams = 16;
    let t = f.config.tenancy.as_mut().unwrap();
    t.overrides.insert(
        "alpha".into(),
        crate::config::TenantOverride {
            max_streams: Some(3),
            ..Default::default()
        },
    );
    let (app, state) = f.server();
    let rooms = &state.answer_rooms;
    assert_eq!(rooms.streams.tenants_total(), 14);
    assert_eq!(rooms.streams.share_size("alpha"), Some((3, 0)));
    let mut tokens = Vec::new();
    for name in ["alpha", "beta", "default"] {
        let tenant = tenant(&state, name).await;
        tokens.push(mint_root(&state, &tenant).0);
    }
    let listen = |path: &str, token: &str| {
        let request = Request::get(path)
            .header("accept", "text/event-stream")
            .header("authorization", bearer(token))
            .body(Body::empty())
            .unwrap();
        app.clone().oneshot(request)
    };
    let pa = "/t/alpha/mcp/github";
    let mut open = Vec::new();
    for _ in 0..2 {
        let stream = listen(pa, &tokens[0]).await.unwrap();
        assert_eq!(stream.status(), StatusCode::OK);
        open.push(stream);
    }
    // Listen streams leave the last place of the share for a call.
    let r = ends(mcp(&app, "GET", pa, Some(&tokens[0]), None, &[], None)).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    let list = Some(tools_list());
    let r = mcp(&app, "POST", pa, Some(&tokens[0]), None, &[], list).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let last = rooms.streams.pool_of("alpha").unwrap().try_take().unwrap();
    for (method, body) in [("GET", None), ("POST", Some(tools_list()))] {
        let r = ends(mcp(&app, method, pa, Some(&tokens[0]), None, &[], body)).await;
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{method}");
        assert_eq!(r.code(), "overloaded", "{method}");
    }
    for line in ["proxy_streams_open 3", "requests_shed_total 3"] {
        let text = state.metrics.render();
        assert!(text.contains(&format!("attenuo_{line}\n")), "{line}");
    }
    for (path, token) in [
        ("/t/beta/mcp/github", &tokens[1]),
        ("/mcp/github", &tokens[2]),
    ] {
        let stream = listen(path, token).await.unwrap();
        assert_eq!(stream.status(), StatusCode::OK, "{path}");
        open.push(stream);
    }
    assert_eq!(rooms.streams.held(), (4, 5));
    let metrics = state.metrics.render();
    for line in [
        "attenuo_tenant_stream_share_held{tenant=\"alpha\"} 3",
        "attenuo_tenant_stream_share_most{tenant=\"alpha\"} 3",
        "attenuo_proxy_streams_open 5",
    ] {
        assert!(metrics.contains(line), "{line}");
    }
    drop(last);
    let r = mcp(
        &app,
        "POST",
        pa,
        Some(&tokens[0]),
        None,
        &[],
        Some(tools_list()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    drop(open);
    assert_eq!(rooms.streams.held(), (0, 0));

    let (a, b) = (rooms.room_of("alpha", 2), rooms.room_of("beta", 2));
    assert!(!Arc::ptr_eq(&a, &b) && !Arc::ptr_eq(&a, &rooms.of_default()));
    assert!(Arc::ptr_eq(&a, &rooms.room_of("alpha", 2)));
    assert_eq!((a.now().0, a.now().1), (TENANT.medium, TENANT.large));
}

/// A change of the tenants that lowers a tenant's default share ends none of its live
/// sessions, and admits no new one until it holds fewer than the new share. The tenant is not
/// rebuilt; its share is set in place.
#[tokio::test]
async fn a_lowered_session_share_keeps_live_sessions_and_admits_none_above_it() {
    let fake = FakeMcpServer::new(&["read_file"]).with_fresh_session_ids(true);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.proxy.max_sessions = 16;
    let (app, state) = f.server();
    let shares = &state.session_shares;
    // alpha, beta and nokey are served: 14 / 3 each.
    assert_eq!(shares.share_size("alpha"), Some((4, 0)));
    let alpha = tenant(&state, "alpha").await;
    let (a, _) = mint_root(&state, &alpha);
    let pa = "/t/alpha/mcp/github";
    let mut open = Vec::new();
    for _ in 0..4 {
        open.push(open_session(&app, pa, &a).await.session());
    }
    assert_sessions_full(&open_session(&app, pa, &a).await, "alpha at 4 of 4");
    // A fourth tenant: every default share is now 14 / 4.
    let gamma = f.tenant_dir("gamma");
    std::fs::create_dir(&gamma).unwrap();
    for file in [crate::tenancy::spec::TENANT_FILE, "policies.cedar"] {
        std::fs::copy(f.tenant_dir("alpha").join(file), gamma.join(file)).unwrap();
    }
    reload(&state).await;
    assert_eq!(shares.share_size("gamma"), Some((3, 0)));
    assert_eq!(
        shares.share_size("alpha"),
        Some((3, 4)),
        "4 held above the new 3"
    );
    assert!(
        Arc::ptr_eq(&alpha, &tenant(&state, "alpha").await),
        "alpha was not rebuilt"
    );
    for s in &open {
        let r = mcp(&app, "POST", pa, Some(&a), Some(s), &[], Some(tools_list())).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "a live session goes on: {:?}",
            r.body
        );
    }
    assert_sessions_full(&open_session(&app, pa, &a).await, "4 held of 3");
    let end = |s: String| {
        let app = app.clone();
        let a = a.clone();
        async move {
            let r = mcp(&app, "DELETE", pa, Some(&a), Some(&s), &[], None).await;
            assert!(r.status.is_success(), "{:?}", r.status);
        }
    };
    end(open.pop().unwrap()).await;
    assert_sessions_full(&open_session(&app, pa, &a).await, "3 held of 3");
    end(open.pop().unwrap()).await;
    assert_eq!(open_session(&app, pa, &a).await.status, StatusCode::OK);
    assert_eq!(shares.share_size("alpha"), Some((3, 3)));
}

/// A tenant whose state is rebuilt keeps one share: the old proxy's sessions (which no
/// request reaches any more) count in it for as long as that proxy lives, so the new state
/// gets only what they leave, and give their places back, in the share, the tenants' total
/// and the whole, once it is dropped.
#[tokio::test]
async fn a_rebuilt_tenants_old_sessions_give_their_places_back() {
    let fake = FakeMcpServer::new(&["read_file"]).with_fresh_session_ids(true);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.proxy.max_sessions = 16;
    let (app, state) = f.server();
    let shares = &state.session_shares;
    let pa = "/t/alpha/mcp/github";
    let first = tenant(&state, "alpha").await;
    let a = mint_root(&state, &first).0;
    for _ in 0..2 {
        assert_eq!(open_session(&app, pa, &a).await.status, StatusCode::OK);
    }
    assert_eq!(shares.share_size("alpha"), Some((4, 2)));
    assert_eq!(shares.held(), (2, 2));
    f.edit_tenant("alpha", |t| format!("display_name = \"Alpha\"\n{t}"));
    reload(&state).await;
    let second = tenant(&state, "alpha").await;
    assert!(!Arc::ptr_eq(&first, &second), "a new state");
    let a = mint_root(&state, &second).0;
    // The old proxy lives (this test holds its state): its two sessions still count.
    for _ in 0..2 {
        assert_eq!(open_session(&app, pa, &a).await.status, StatusCode::OK);
    }
    assert_sessions_full(&open_session(&app, pa, &a).await, "2 old and 2 new of 4");
    assert_eq!(shares.share_size("alpha"), Some((4, 4)));
    // The old state and its proxy gone: their places come back.
    drop(first);
    assert_eq!(shares.share_size("alpha"), Some((4, 2)));
    assert_eq!(shares.held(), (2, 2));
    for _ in 0..2 {
        assert_eq!(open_session(&app, pa, &a).await.status, StatusCode::OK);
    }
    assert_sessions_full(&open_session(&app, pa, &a).await, "the new state's share");
    assert_eq!(
        shares.tenants_with_shares(),
        ["alpha", "beta", "nokey"],
        "one share per tenant"
    );
}

/// With `[tenancy]` absent nothing of this changes: the proxy's sessions are bounded by
/// `[proxy] max_sessions` alone, as before, no pool counts them, and no tenant series is
/// written.
#[tokio::test]
async fn with_tenancy_absent_the_session_limit_is_unchanged() {
    let fake = FakeMcpServer::new(&["read_file"]).with_fresh_session_ids(true);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.proxy.max_sessions = 3;
    let mut plain = f.config.clone();
    plain.tenancy = None;
    let state = Arc::new(AppState::from_config(&plain).unwrap());
    assert!(state.tenancy().is_none());
    let app = crate::router(Arc::clone(&state), plain.upstreams.clone(), &plain);
    let default = tenant(&state, "default").await;
    let (d, _) = mint_root(&state, &default);
    for i in 0..3 {
        let r = open_session(&app, "/mcp/github", &d).await;
        assert_eq!(r.status, StatusCode::OK, "session {i}: {:?}", r.body);
    }
    // Refused at the whole of 3 as before, though the tenants' total would be 2.
    assert_sessions_full(&open_session(&app, "/mcp/github", &d).await, "the fourth");
    assert_eq!(state.session_shares.held(), (0, 0), "no pool is used");
    assert!(state.session_shares.tenants_with_shares().is_empty());
    // No series of a tenant or of the tenants' shares (the share pools gauge included).
    let text = state.metrics.render();
    let tenant_series: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("tenant=\"") || l.contains("tenant_shares_oversubscribed"))
        .collect();
    assert!(tenant_series.is_empty(), "{tenant_series:?}");
}

/// The caps in force for each tenant served, by name.
fn caps_by_name(state: &AppState) -> std::collections::BTreeMap<String, crate::config::TenantCaps> {
    state
        .caps_in_force(&state.tenants().others())
        .served
        .into_iter()
        .map(|(id, caps)| (id.as_str().to_owned(), caps))
        .collect()
}

/// A tenant's own `[limits]` bounds its own share and nothing else. Written at the platform's
/// cap for each of the four pools (the in-flight cap, replay markers, the audit queue and the
/// proxy's sessions), it leaves every other tenant's share as it was, and its own share at
/// most an even part of the tenants' total: it cannot take the others' part by naming the
/// whole total in its own file.
#[tokio::test]
async fn a_tenants_own_limits_at_the_cap_take_nothing_from_the_others() {
    let fake = FakeMcpServer::new(&["read_file"]);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.proxy.max_sessions = 16;
    let (_app, state) = f.server();
    let before = caps_by_name(&state);
    assert_eq!(
        before.keys().map(String::as_str).collect::<Vec<_>>(),
        ["alpha", "beta", "nokey"]
    );
    let platform = *state.tenancy().unwrap().caps();
    f.edit_tenant("alpha", |t| {
        format!(
            "{t}[limits]\nmax_in_flight = {}\nreplay_capacity = {}\naudit_queue_max = {}\n\
             max_sessions = {}\n",
            platform.max_in_flight,
            platform.replay_capacity,
            platform.audit_queue_max,
            platform.max_sessions
        )
    });
    let body = crate::tenancy::admin::reload_tenants(
        axum::extract::State(state.clone()),
        axum::Extension(crate::takeover::who()),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(body["changes"]["changed"], json!(["alpha"]), "{body}");
    assert_eq!(body["changes"]["refused"], json!([]), "{body}");
    // Only the tenant whose key does not read keeps it from being complete.
    let nokey = json!([{"name": "nokey", "code": "key_file_invalid"}]);
    assert_eq!(body["without_keys"], nokey, "{body}");
    assert_eq!(body["complete"], false, "{body}");
    let after = caps_by_name(&state);
    for name in ["beta", "nokey"] {
        assert_eq!(after[name], before[name], "{name}'s shares");
        let (size, _) = state.limits.share_size(name).unwrap();
        assert_eq!(size as u64, before[name].max_in_flight, "{name} in flight");
        let (most, _) = state.session_shares.share_size(name).unwrap();
        assert_eq!(most as u64, before[name].max_sessions, "{name} sessions");
        let (most, _) = state.answer_rooms.streams.share_size(name).unwrap();
        assert_eq!(most as u64, before[name].max_streams, "{name} streams");
    }
    let totals = state.caps_in_force(&state.tenants().others()).totals;
    let a = after["alpha"];
    for (pool, own, total) in [
        ("max_in_flight", a.max_in_flight, totals.max_in_flight),
        ("replay_capacity", a.replay_capacity, totals.replay_capacity),
        ("audit_queue_max", a.audit_queue_max, totals.audit_queue_max),
        ("max_sessions", a.max_sessions, totals.max_sessions),
        ("max_streams", a.max_streams, totals.max_streams),
    ] {
        assert!(
            own <= (total / 3).max(1),
            "{pool}: alpha's {own} of {total}"
        );
    }
    assert_eq!(a, before["alpha"], "alpha's shares as before");
}

/// A tenant served again whose proxy is built before its shares are set (a request in the
/// window between a tenants reload's swap and its setting of the shares) gets a session share
/// no larger than its own cap: with an override of 1, one session, not the default share.
#[tokio::test]
async fn a_proxy_built_before_its_share_is_set_gets_no_more_than_its_cap() {
    let fake = FakeMcpServer::new(&["read_file"]).with_fresh_session_ids(true);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.proxy.max_sessions = 16;
    f.config.tenancy.as_mut().unwrap().overrides.insert(
        "alpha".into(),
        crate::config::TenantOverride {
            max_sessions: Some(1),
            ..Default::default()
        },
    );
    let (app, state) = f.server();
    let all = (*state.tenants().others()).clone();
    let mut without = all.clone();
    without.entries.remove("alpha");
    let swap = |tenants: crate::tenancy::Tenants| {
        state
            .leadership
            .change_memory(|c| {
                state.tenants().replace_others(c, tenants);
            })
            .unwrap();
    };
    swap(without);
    crate::tenancy::forget_unserved(&state);
    assert_eq!(state.session_shares.share_size("alpha"), None);
    // Larger than alpha's cap: the default share for one more tenant than beta and nokey.
    assert!(state.session_shares.default_share() > 1);
    // Served again; its shares are not set yet.
    swap(all);
    let alpha = tenant(&state, "alpha").await;
    let (a, _) = mint_root(&state, &alpha);
    let pa = "/t/alpha/mcp/github";
    assert_eq!(open_session(&app, pa, &a).await.status, StatusCode::OK);
    assert_sessions_full(&open_session(&app, pa, &a).await, "alpha at its cap of 1");
    assert_eq!(state.session_shares.share_size("alpha"), Some((1, 1)));
}

/// The overrides of `f`'s config: each tenant's `max_sessions`.
fn session_overrides(f: &mut Fixture, set: &[(&str, u64)]) {
    let t = f.config.tenancy.as_mut().unwrap();
    for (name, n) in set {
        t.overrides.insert(
            (*name).into(),
            crate::config::TenantOverride {
                max_sessions: Some(*n),
                ..Default::default()
            },
        );
    }
}

/// Overrides that would leave a tenant directory with a default share no place of its own
/// refuse the start, naming the key in the whole message. Every directory counts, `off`
/// (disabled) too: alpha 7 and beta 6 of a tenants' total of 14 leave 1 for `nokey` and `off`.
/// With beta at 5 each gets its place; `nokey`, the one served, gets what is left.
#[tokio::test]
async fn overrides_that_leave_a_default_share_no_place_refuse_the_start() {
    let mut f = Fixture::new();
    f.config.proxy.max_sessions = 16;
    session_overrides(&mut f, &[("alpha", 7), ("beta", 6)]);
    let Err(e) = AppState::from_config_with_tenancy_for_tests(&f.config) else {
        panic!("the start is refused");
    };
    let text = format!("{e:#}");
    assert!(
        text.contains(
            "[tenancy.overrides] max_sessions: the overrides add up to 13 of the tenants' total \
             of 14, which leaves 1 for the 2 tenant(s) with a default share of max_sessions; \
             each needs at least 1; give a tenant a smaller override, or remove a tenant \
             directory"
        ),
        "{text}"
    );
    session_overrides(&mut f, &[("beta", 5)]);
    // A directory whose files are refused still counts: with it, the two
    // places left are too few for three default shares.
    let broken = f.tenant_dir("broken");
    std::fs::create_dir(&broken).unwrap();
    std::fs::write(
        broken.join(crate::tenancy::spec::TENANT_FILE),
        "not = [valid",
    )
    .unwrap();
    let Err(e) = AppState::from_config_with_tenancy_for_tests(&f.config) else {
        panic!("a directory whose files are refused still counts");
    };
    assert!(
        format!("{e:#}").contains("which leaves 2 for the 3 tenant(s)"),
        "{e:#}"
    );
    std::fs::remove_dir_all(&broken).unwrap();
    let (_app, state) = f.server();
    let shares = &state.session_shares;
    assert_eq!(shares.share_size("nokey"), Some((2, 0)));
    let sum: usize = ["alpha", "beta", "nokey"]
        .iter()
        .map(|n| shares.share_size(n).unwrap().0)
        .sum();
    assert_eq!(sum, 14);
}

/// The reload's answer, refused entries as `(name, reason, kept_previous)`.
async fn reload_refusals(state: &Arc<AppState>) -> (Value, Vec<(String, String, bool)>) {
    let body = crate::tenancy::admin::reload_tenants(
        axum::extract::State(state.clone()),
        axum::Extension(crate::takeover::who()),
    )
    .await
    .unwrap()
    .0;
    let refused = body["changes"]["refused"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["name"].as_str().unwrap().to_owned(),
                r["reason"].as_str().unwrap().to_owned(),
                r["kept_previous"].as_bool().unwrap(),
            )
        })
        .collect();
    (body, refused)
}

/// The tenants served, by name.
fn served_names(state: &AppState) -> Vec<String> {
    state
        .tenants()
        .others()
        .entries
        .iter()
        .filter(|(_, e)| e.enabled())
        .map(|(n, _)| n.clone())
        .collect()
}

/// A new tenant directory, a copy of alpha's files.
fn add_tenant_dir(f: &Fixture, name: &str) {
    let dir = f.tenant_dir(name);
    std::fs::create_dir(&dir).unwrap();
    for file in [crate::tenancy::spec::TENANT_FILE, "policies.cedar"] {
        std::fs::copy(f.tenant_dir("alpha").join(file), dir.join(file)).unwrap();
    }
}

/// Whether the default shares fit depends only on the platform: its tenant directories, its
/// overrides and its totals, never on a tenant's own `enabled` or `[limits]`. Of a total of
/// 700, alpha 400 and beta 297 leave 3 places, one for each directory with a default share.
/// `off` enabling itself and alpha lowering its share and raising it back change nothing, and
/// a restart then serves the same tenants. A new directory that fits (gamma) is served; one
/// that does not (delta) is refused alone at each reload, not served, and the others are as
/// they were; while it is there a restart is refused, naming the key. A directory removed
/// stops counting, and delta then fits.
#[tokio::test]
async fn whether_the_shares_fit_depends_on_the_platform_only() {
    let mut f = Fixture::new();
    f.config.proxy.max_sessions = 800;
    session_overrides(&mut f, &[("alpha", 400), ("beta", 297)]);
    let (app, state) = f.server();
    assert_eq!(served_names(&state), ["alpha", "beta", "nokey"]);
    // A tenant enables itself, another lowers its share: no refusal.
    f.edit_tenant("off", |t| t.replace("enabled = false\n", ""));
    f.edit_tenant("alpha", |t| format!("{t}[limits]\nmax_sessions = 1\n"));
    let (body, refused) = reload_refusals(&state).await;
    assert!(refused.is_empty(), "{body}");
    assert_eq!(served_names(&state), ["alpha", "beta", "nokey", "off"]);
    // The platform adds a directory that fits: 400 + 297 + 3 of 700.
    add_tenant_dir(&f, "gamma");
    let (body, refused) = reload_refusals(&state).await;
    assert!(refused.is_empty(), "{body}");
    // Alpha raises its share back to its override: still no refusal, whatever the order.
    f.edit_tenant("alpha", |t| t.replace("[limits]\nmax_sessions = 1\n", ""));
    let (body, refused) = reload_refusals(&state).await;
    assert!(refused.is_empty(), "{body}");
    assert_eq!(body["changes"]["changed"], json!(["alpha"]), "{body}");
    let served = served_names(&state);
    assert_eq!(served, ["alpha", "beta", "gamma", "nokey", "off"]);
    let sum: usize = served
        .iter()
        .map(|n| state.session_shares.share_size(n).unwrap().0)
        .sum();
    assert!(sum <= 700, "{sum}");
    // A restart serves the same tenants.
    drop((app, state));
    let (app, state) = f.server();
    assert_eq!(served_names(&state), served);
    // A directory that does not fit: refused alone, at each reload, and not served.
    add_tenant_dir(&f, "delta");
    for _ in 0..2 {
        let (body, refused) = reload_refusals(&state).await;
        assert_eq!(refused.len(), 1, "{body}");
        let (name, reason, kept) = &refused[0];
        assert_eq!((name.as_str(), *kept), ("delta", false), "{body}");
        assert!(
            reason.contains(crate::tenancy::DOES_NOT_FIT)
                && reason.contains("[tenancy.overrides] max_sessions"),
            "{reason}"
        );
        assert_eq!(served_names(&state), served);
        assert_eq!(state.session_shares.share_size("delta"), None);
        // Its files load, and still nothing is known of its policies.
        let known = state.tenancy().unwrap().policy_checks.names();
        assert!(!known.contains(&"delta".to_owned()), "{known:?}");
        assert!(known.contains(&"gamma".to_owned()), "{known:?}");
    }
    // While it is there, a restart is refused, naming the key.
    drop((app, state));
    let Err(e) = AppState::from_config_with_tenancy_for_tests(&f.config) else {
        panic!("the start is refused");
    };
    assert!(
        format!("{e:#}").contains("[tenancy.overrides] max_sessions"),
        "{e:#}"
    );
    std::fs::remove_dir_all(f.tenant_dir("delta")).unwrap();
    let (_app, state) = f.server();
    assert_eq!(served_names(&state), served);
    // Gamma's directory removed: it stops counting, and delta, added again, fits.
    std::fs::remove_dir_all(f.tenant_dir("gamma")).unwrap();
    add_tenant_dir(&f, "delta");
    let (body, refused) = reload_refusals(&state).await;
    assert!(refused.is_empty(), "{body}");
    assert_eq!(body["changes"]["removed"], json!(["gamma"]), "{body}");
    assert_eq!(
        served_names(&state),
        ["alpha", "beta", "delta", "nokey", "off"]
    );
}

/// The totals the start's and the reload's fit check use (`TenantTotals::of` the platform
/// config) are the totals of the pools in force, with the global in-flight cap off or set,
/// another audit queue and another number of sessions.
#[tokio::test]
async fn the_fit_check_uses_the_totals_in_force() {
    for (in_flight, queue, sessions) in [(0, 0, 0), (0, 100, 9), (17, 0, 0), (1000, 333, 800)] {
        let mut f = Fixture::new();
        f.config.limits.max_in_flight = in_flight;
        if queue > 0 {
            f.config.audit.append_queue_max = queue;
        }
        if sessions > 0 {
            f.config.proxy.max_sessions = sessions;
        }
        let (_app, state) = f.server();
        let in_force = state.caps_in_force(&state.tenants().others()).totals;
        let of = crate::config::TenantTotals::of(&f.config);
        assert_eq!(in_force, of, "{in_flight} {queue} {sessions}");
        assert_eq!(*state.tenancy().unwrap().totals(), of);
    }
}

/// A log line sink for one test: what the subscriber `logs` makes writes here.
#[derive(Clone, Default)]
pub(crate) struct Logged(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Logged {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logged {
    /// A subscriber writing here, to set as the default of this test's thread.
    pub(crate) fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync {
        // Keeps tracing's cached interest alive whatever other tests drop (as in config.rs).
        static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
        let w = self.clone();
        tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .finish()
    }

    /// The lines written so far that contain `what`.
    pub(crate) fn lines(&self, what: &str) -> Vec<String> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|l| l.contains(what))
            .map(str::to_owned)
            .collect()
    }
}

/// With every share set by hand (`[tenancy] max_sessions = 10` for each of three tenants, of
/// a tenants' total of 14) the shares add up to more than the total, which is reported once
/// (`tenant_shares_oversubscribed{pool="max_sessions"}` at 1). A tenant below its share is
/// then refused at the tenants' total, and the default tenant still gets the reserve: the
/// whole less what the tenants hold. Each refusal's log line names the bound it hit, and
/// each tenant's share is gauged (held and most).
#[tokio::test]
async fn tenants_at_their_total_leave_the_default_tenant_its_reserve() {
    let fake = FakeMcpServer::new(&["read_file"]).with_fresh_session_ids(true);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.proxy.max_sessions = 16;
    f.config.tenancy.as_mut().unwrap().max_sessions = Some(10);
    let logged = Logged::default();
    let _log = tracing::subscriber::set_default(logged.subscriber());
    let (app, state) = f.server();
    let shares = &state.session_shares;
    for name in ["alpha", "beta", "nokey"] {
        assert_eq!(shares.share_size(name), Some((10, 0)), "{name}");
    }
    let m = state.metrics.render();
    assert!(
        m.contains("tenant_shares_oversubscribed{pool=\"max_sessions\"} 1\n"),
        "{m}"
    );
    let (alpha, beta) = (tenant(&state, "alpha").await, tenant(&state, "beta").await);
    let default = tenant(&state, "default").await;
    let (a, _) = mint_root(&state, &alpha);
    let (b, _) = mint_root(&state, &beta);
    let (d, _) = mint_root(&state, &default);
    let (pa, pb) = ("/t/alpha/mcp/github", "/t/beta/mcp/github");
    for i in 0..10 {
        let r = open_session(&app, pa, &a).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "alpha's session {i}: {:?}",
            r.body
        );
    }
    assert_sessions_full(&open_session(&app, pa, &a).await, "alpha at its share");
    for i in 0..4 {
        let r = open_session(&app, pb, &b).await;
        assert_eq!(r.status, StatusCode::OK, "beta's session {i}: {:?}", r.body);
    }
    // Beta holds 4 of its 10: refused at the tenants' total of 14.
    assert_sessions_full(
        &open_session(&app, pb, &b).await,
        "beta at the tenants' total",
    );
    assert_eq!(shares.held(), (14, 14));
    // The default tenant: the reserve of 2, then the whole.
    for i in 0..2 {
        let r = open_session(&app, "/mcp/github", &d).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "default's session {i}: {:?}",
            r.body
        );
    }
    assert_sessions_full(&open_session(&app, "/mcp/github", &d).await, "the whole");
    assert_eq!(shares.held(), (14, 16));
    let full = logged.lines("session registry full");
    let bounds: Vec<&str> = full
        .iter()
        .map(|l| {
            ["tenant_share", "tenants_total", "whole", "registry_max"]
                .into_iter()
                .find(|b| {
                    l.contains(&format!("bound=\"{b}\"")) || l.contains(&format!("bound={b}"))
                })
                .unwrap_or("none")
        })
        .collect();
    assert_eq!(
        bounds,
        ["tenant_share", "tenants_total", "whole"],
        "{full:#?}"
    );
    let m = state.metrics.render();
    for (name, held, most) in [("alpha", 10, 10), ("beta", 4, 10), ("nokey", 0, 10)] {
        for (series, v) in [
            ("tenant_session_share_held", held),
            ("tenant_session_share_most", most),
        ] {
            let line = format!("attenuo_{series}{{tenant=\"{name}\"}} {v}\n");
            assert!(m.contains(&line), "{line}: {m}");
        }
    }
}

/// A tenant whose proxy is built before its share is set gets the default share, of sessions and
/// of streams, for one more tenant than those served (14 / 4 of a tenants' total of 14, three served),
/// set again at each change of the tenants served.
#[tokio::test]
async fn the_late_session_share_is_the_default_for_one_more_tenant() {
    let mut f = Fixture::new();
    f.config.proxy.max_sessions = 16;
    f.config.proxy.max_streams = 16;
    let (_app, state) = f.server();
    assert_eq!(state.session_shares.share_size("alpha"), Some((4, 0)));
    assert_eq!(state.session_shares.default_share(), 3);
    assert_eq!(state.answer_rooms.streams.default_share(), 3);
    let mut fewer = (*state.tenants().others()).clone();
    fewer.entries.remove("alpha");
    state
        .leadership
        .change_memory(|c| {
            state.tenants().replace_others(c, fewer);
        })
        .unwrap();
    crate::tenancy::forget_unserved(&state);
    assert_eq!(state.session_shares.default_share(), 14 / 3);
    assert_eq!(state.answer_rooms.streams.default_share(), 14 / 3);
}

/// An expired session of a quiet tenant gives its place back at the next run of the lease
/// maintenance timer, which tenancy starts: the default tenant, refused at the whole while
/// the tenant's expired sessions still count, binds again after one sweep, without the tenant
/// sending anything.
#[tokio::test]
async fn a_quiet_tenants_expired_sessions_are_swept_within_one_run() {
    let fake = FakeMcpServer::new(&["read_file"]).with_fresh_session_ids(true);
    let up = upstream(&fake).await;
    let mut f = fixture_at(&up.url("/mcp"));
    f.config.proxy.max_sessions = 16;
    f.config.proxy.session_ttl_seconds = 60;
    // No retention and no prune: only tenancy wants the maintenance timer.
    f.config.leases.retention_seconds = 0;
    f.config.leases.session_retention_seconds = 0;
    f.config.leases.run_state_retention_seconds = 0;
    f.config.leases.user_window_retention_seconds = 0;
    let mut plain = f.config.clone();
    plain.tenancy = None;
    let without = AppState::from_config(&plain).unwrap();
    assert!(
        !crate::maintenance_timer_wanted(&without),
        "nothing else wants the timer"
    );
    drop(without);
    let clock = attenuo_core::clock::ManualClock::new();
    let (app, state) = f.server_on(Arc::clone(&clock) as Arc<dyn attenuo_core::Clock>);
    assert!(crate::maintenance_timer_wanted(&state));
    let shares = &state.session_shares;
    let alpha = tenant(&state, "alpha").await;
    let (a, _) = mint_root(&state, &alpha);
    for _ in 0..4 {
        assert_eq!(
            open_session(&app, "/t/alpha/mcp/github", &a).await.status,
            StatusCode::OK
        );
    }
    clock.advance(std::time::Duration::from_secs(60));
    let default = tenant(&state, "default").await;
    let (d, _) = mint_root(&state, &default);
    for i in 0..12 {
        let r = open_session(&app, "/mcp/github", &d).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "default's session {i}: {:?}",
            r.body
        );
    }
    // Alpha's sessions expired, but alpha has sent nothing since: they still hold places.
    assert_sessions_full(&open_session(&app, "/mcp/github", &d).await, "the whole");
    assert_eq!(shares.share_size("alpha"), Some((4, 4)));
    crate::sweep_session_shares(&state);
    assert_eq!(shares.share_size("alpha"), Some((4, 0)));
    assert_eq!(shares.held(), (0, 12));
    for i in 0..4 {
        let r = open_session(&app, "/mcp/github", &d).await;
        assert_eq!(
            r.status,
            StatusCode::OK,
            "after the sweep {i}: {:?}",
            r.body
        );
    }
    // The default tenant's live sessions are never swept.
    crate::sweep_session_shares(&state);
    assert_eq!(shares.held(), (0, 16));
}

#[path = "connect_tests.rs"]
mod connect_tests;
#[path = "user_exchange_tests.rs"]
mod user_exchange_tests;

#[path = "taken_out_tests.rs"]
mod taken_out_tests;

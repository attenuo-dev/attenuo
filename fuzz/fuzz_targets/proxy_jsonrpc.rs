//! The MCP proxy's request path, end to end through `attenuo_proxy::router`: JSON-RPC body
//! parsing (single messages and batches, non-object `params.arguments` (SR-07), ids of every
//! JSON type), the `Mcp-Session-Id` checks (SR-27), the request body limit (SR-36), and the
//! rewriting of the upstream's answer (JSON or SSE, list filtering).
//!
//! The upstream is a small in-process HTTP server driven by the input: it either echoes a
//! well-formed answer to every request (optionally normalizing numeric ids the way a
//! JavaScript server does) or returns arbitrary bytes. It records every message it receives.
//!
//! Invariants:
//! - nothing reaches the upstream that the chain's capabilities do not permit, judged on the
//!   bytes the upstream actually received;
//! - an oversized body is refused with 413, a malformed `Mcp-Session-Id` with 400;
//! - a `tools/list` answer never reaches the client with a tool the chain cannot call;
//! - a response (a `result` or an `error`, or an `id` and no string `method`) with an id
//!   reaches the client only when it answers, exactly by id, a request the upstream received
//!   and no response passed for before: one of the same `POST`, or, with a session id, one
//!   the same agent sent in the same session (router, `Mcp-Session-Id`); or when it is the
//!   proxy's own error for a request of the same body the upstream never received, which
//!   takes nothing. Never with a string `method`. Without a session id, no other `POST` and no listen stream takes it;
//! - every relayed answer to an allowed call the upstream received is recorded for that call
//!   of that agent, once;
//! - in a session, the upstream never receives a request whose id a client may read as that
//!   of a request it received in the same session (from any agent of the run) whose `POST` is
//!   still open, or that waits for a call whose `POST` ended without its answer within its
//!   keep time (the default on one router, one millisecond on the other, so that an entry
//!   whose `POST` is open is seen never to expire);
//! - in a session, the requests the proxy holds (open, or calls left behind within their keep
//!   time) never exceed its bounds per agent and per session: past them it refuses, and never
//!   drops one it holds.
//!
//! Two agents of one run send requests: the root token and a sub-agent's. An input may send a
//! second `POST` while the upstream holds the first.
#![no_main]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};

use arbitrary::{Arbitrary, Result, Unstructured};
use async_trait::async_trait;
use attenuo_core::{
    AgentId, ArgConstraint, Capability, CapabilitySet, DelegationChain, LeaseId, OriginatingUser,
    ToolCall,
};
use attenuo_fuzz::{edge_number, edge_string, json_value};
use attenuo_proxy::jsonrpc::is_passthrough_method;
use attenuo_proxy::{AuthDecision, AuthError, Authorizer, ProxyConfig, UpstreamConfig};
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use libfuzzer_sys::fuzz_target;
use serde_json::{json, Value};
use time::OffsetDateTime;
use tower::ServiceExt;

const SERVER: &str = "fuzz";
const TOKEN: &str = "good-token";
/// A sub-agent of [`TOKEN`]'s run: the same root lease, its own last hop.
const CHILD_TOKEN: &str = "child-token";
const MAX_BODY: usize = 64 * 1024;

fn caps() -> CapabilitySet {
    CapabilitySet::from_iter([
        Capability::new(SERVER, "read_*"),
        Capability::new(SERVER, "create_issue")
            .with_constraint("repo", ArgConstraint::Prefix("acme/".into())),
        Capability::new(SERVER, "completion/complete")
            .with_constraint("ref", ArgConstraint::Equals(json!("ok"))),
        Capability::new(SERVER, "resources/read")
            .with_constraint("uri", ArgConstraint::Prefix("file:///pub/".into())),
    ])
}

fn chain() -> DelegationChain {
    let now = OffsetDateTime::now_utc();
    DelegationChain::root(
        OriginatingUser {
            subject: "user:mudit".into(),
            issuer: "https://idp.example".into(),
            authenticated_at: now,
            attributes: Default::default(),
        },
        AgentId::new("agent:planner"),
        caps(),
        now,
        time::Duration::days(3650),
        LeaseId::new("lease-1"),
    )
    .unwrap()
}

fn child_chain() -> DelegationChain {
    let root = chain();
    root.extend(
        AgentId::new("agent:helper"),
        caps(),
        OffsetDateTime::now_utc(),
        time::Duration::days(3650),
        LeaseId::new("lease-child"),
        8,
    )
    .unwrap()
}

struct FuzzAuth {
    chain: DelegationChain,
    child: DelegationChain,
}

#[async_trait]
impl Authorizer for FuzzAuth {
    async fn authenticate(
        &self,
        bearer: &str,
        _now: OffsetDateTime,
    ) -> std::result::Result<DelegationChain, AuthError> {
        if bearer == TOKEN {
            Ok(self.chain.clone())
        } else if bearer == CHILD_TOKEN {
            Ok(self.child.clone())
        } else {
            Err(AuthError::InvalidToken("unknown".into()))
        }
    }
    async fn check_active(
        &self,
        _chain: &DelegationChain,
        _now: OffsetDateTime,
    ) -> std::result::Result<(), AuthError> {
        Ok(())
    }
    async fn authorize(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        _now: OffsetDateTime,
    ) -> AuthDecision {
        let id = uuid::Uuid::nil();
        if chain
            .effective_capabilities()
            .is_some_and(|c| c.permits(call))
        {
            AuthDecision::allow("capability_allow", id)
        } else {
            AuthDecision::deny("capability_denied", id)
        }
    }
    fn knows_tool(&self, server: &str, tool: &str) -> bool {
        server == SERVER && tool == "read_catalogued"
    }
    async fn record_result(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        _decision_id: uuid::Uuid,
        _result: &Value,
        _is_error: bool,
        _now: OffsetDateTime,
    ) -> std::result::Result<(), String> {
        records().lock().unwrap().push((agent_of(chain), call.tool.clone()));
        Ok(())
    }
}

/// The agent of a chain: the lease of its last hop.
fn agent_of(chain: &DelegationChain) -> String {
    chain.hops.last().map(|h| h.lease.0.clone()).unwrap_or_default()
}

/// The results the proxy recorded for the current input: (agent, tool).
fn records() -> &'static Mutex<Vec<(String, String)>> {
    static R: OnceLock<Mutex<Vec<(String, String)>>> = OnceLock::new();
    R.get_or_init(Mutex::default)
}

/// What the upstream does with the next request.
#[derive(Debug, Clone)]
enum Upstream {
    /// Answer every request; ids normalized like JavaScript when `js_ids`; as SSE when `sse`.
    Echo {
        js_ids: bool,
        sse: bool,
        per_event: bool,
        session: Option<String>,
    },
    /// Return these bytes.
    Raw {
        status: u16,
        content_type: String,
        body: Vec<u8>,
    },
    /// Answer with these messages, whatever was asked (on a `GET` too), as JSON or SSE.
    Answers {
        status: u16,
        sse: bool,
        messages: Vec<Value>,
    },
}

struct Shared {
    next: Upstream,
    /// Messages the upstream received that the chain does not permit.
    violations: Vec<String>,
    /// Every message the upstream received for the current input, with the request (`0` the
    /// first, `1` the second) that carried it.
    received: Vec<(usize, Value)>,
    /// The request the upstream gets now.
    current: usize,
    /// Hold the next `POST` until [`release`] is notified, after notifying [`entered`].
    hold: bool,
}

fn entered() -> &'static tokio::sync::Notify {
    static N: OnceLock<tokio::sync::Notify> = OnceLock::new();
    N.get_or_init(tokio::sync::Notify::new)
}

fn release() -> &'static tokio::sync::Notify {
    static N: OnceLock<tokio::sync::Notify> = OnceLock::new();
    N.get_or_init(tokio::sync::Notify::new)
}

fn shared() -> &'static Mutex<Shared> {
    static S: OnceLock<Mutex<Shared>> = OnceLock::new();
    S.get_or_init(|| {
        Mutex::new(Shared {
            next: Upstream::Raw {
                status: 200,
                content_type: "application/json".into(),
                body: b"{}".to_vec(),
            },
            violations: Vec::new(),
            received: Vec::new(),
            current: 0,
            hold: false,
        })
    })
}

/// JavaScript's `JSON.parse` then `JSON.stringify` of a number.
fn js_number(v: &Value) -> Value {
    match v.as_f64() {
        // JavaScript prints an integral double below 1e21 in full ("18446744073709552000");
        // parsing that back gives an integer when it fits and a double otherwise.
        Some(f) if f.fract() == 0.0 && f.abs() < 1e21 => {
            serde_json::from_str(&format!("{f:.0}")).unwrap_or_else(|_| json!(f))
        }
        Some(f) => json!(f),
        None => v.clone(),
    }
}

/// What the proxy derives as the call for a message it authorizes (see `screen_message`).
fn call_of(msg: &Value, method: &str) -> ToolCall {
    let params = msg.get("params");
    let s = |k: &str| params.and_then(|p| p.get(k)).and_then(Value::as_str);
    match method {
        "tools/call" => ToolCall::new(
            SERVER,
            s("name").unwrap_or(""),
            params
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or(json!({})),
        ),
        "resources/read" | "resources/subscribe" => {
            ToolCall::new(SERVER, method, json!({"uri": s("uri")}))
        }
        "prompts/get" => ToolCall::new(
            SERVER,
            method,
            json!({"name": s("name"), "arguments": params.and_then(|p| p.get("arguments"))}),
        ),
        _ => ToolCall::new(SERVER, method, params.cloned().unwrap_or(json!({}))),
    }
}

fn check_received(msg: &Value, out: &mut Vec<String>) {
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        return;
    };
    if is_passthrough_method(method) {
        return;
    }
    if method == "tools/call" {
        let args = msg.get("params").and_then(|p| p.get("arguments"));
        if !matches!(args, None | Some(Value::Null) | Some(Value::Object(_))) {
            out.push(format!("SR-07: non-object arguments forwarded: {msg}"));
        }
    }
    if !caps().permits(&call_of(msg, method)) {
        out.push(format!("unpermitted message forwarded: {msg}"));
    }
}

fn listed_tools() -> Value {
    json!({"tools": [
        {"name": "read_file", "inputSchema": {"type": "object"}},
        {"name": "delete_repo", "inputSchema": {"type": "object"}},
    ]})
}

async fn upstream(headers: HeaderMap, body: Bytes) -> Response {
    let _ = headers;
    let parsed: Option<Value> = serde_json::from_slice(&body).ok();
    let msgs: Vec<Value> = match &parsed {
        Some(Value::Array(a)) => a.clone(),
        Some(v) => vec![v.clone()],
        None => vec![],
    };
    let hold = {
        let mut sh = shared().lock().unwrap();
        let mut v = Vec::new();
        for m in &msgs {
            check_received(m, &mut v);
        }
        sh.violations.extend(v);
        let current = sh.current;
        sh.received.extend(msgs.iter().map(|m| (current, m.clone())));
        std::mem::take(&mut sh.hold)
    };
    if hold {
        entered().notify_one();
        release().notified().await;
    }
    let next = shared().lock().unwrap().next.clone();
    match next {
        Upstream::Answers { .. } => answers_response(&next),
        Upstream::Raw {
            status,
            content_type,
            body,
        } => {
            let mut r =
                (StatusCode::from_u16(status).unwrap_or(StatusCode::OK), body).into_response();
            if let Ok(ct) = HeaderValue::from_str(&content_type) {
                r.headers_mut().insert("content-type", ct);
            }
            r
        }
        Upstream::Echo {
            js_ids,
            sse,
            per_event,
            session,
        } => {
            let replies: Vec<Value> = msgs
                .iter()
                .filter(|m| m.get("method").is_some() && m.get("id").is_some_and(|i| !i.is_null()))
                .map(|m| {
                    let id = if js_ids {
                        js_number(&m["id"])
                    } else {
                        m["id"].clone()
                    };
                    let result = match m["method"].as_str() {
                        Some("tools/list") => listed_tools(),
                        _ => json!({}),
                    };
                    json!({"jsonrpc": "2.0", "id": id, "result": result})
                })
                .collect();
            if replies.is_empty() {
                return StatusCode::ACCEPTED.into_response();
            }
            let batch = matches!(parsed, Some(Value::Array(_)));
            let whole = if batch {
                Value::Array(replies.clone())
            } else {
                replies[0].clone()
            };
            let mut r = if sse {
                let mut text = String::new();
                if per_event {
                    text.push_str("event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n");
                    for rep in &replies {
                        text.push_str(&format!("data: {rep}\n\n"));
                    }
                } else {
                    text.push_str(&format!("data: {whole}\n\n"));
                }
                let mut r = text.into_response();
                r.headers_mut().insert(
                    "content-type",
                    HeaderValue::from_static("text/event-stream"),
                );
                r
            } else {
                axum::Json(whole).into_response()
            };
            if let Some(s) = session.and_then(|s| HeaderValue::from_str(&s).ok()) {
                r.headers_mut().insert("mcp-session-id", s);
            }
            r
        }
    }
}

/// The response of an [`Upstream::Answers`] upstream.
fn answers_response(next: &Upstream) -> Response {
    let Upstream::Answers {
        status,
        sse,
        messages,
    } = next
    else {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    };
    let status = StatusCode::from_u16(*status).unwrap_or(StatusCode::OK);
    if *sse {
        let text: String = messages.iter().map(|m| format!("data: {m}\n\n")).collect();
        let mut r = (status, text).into_response();
        r.headers_mut().insert(
            "content-type",
            HeaderValue::from_static("text/event-stream"),
        );
        r
    } else {
        (status, axum::Json(Value::Array(messages.clone()))).into_response()
    }
}

async fn upstream_get() -> Response {
    let next = shared().lock().unwrap().next.clone();
    answers_response(&next)
}

struct World {
    rt: tokio::runtime::Runtime,
    routers: Vec<Router>,
}

fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        // libFuzzer's own `main` does not ignore SIGPIPE as a Rust program's does, so a write
        // to a connection the other side closed (the proxy and the upstream run here) would
        // end the process with no report of what failed. Ignore it, as a Rust `main` would.
        // Declared here rather than taken from a crate the fuzz targets do not depend on. Sound
        // on Linux and macOS, the platforms cargo-fuzz runs on: both have C `signal` with this
        // shape, SIGPIPE 13 and SIG_IGN 1. Not for any other platform.
        extern "C" {
            fn signal(signum: i32, handler: usize) -> usize;
        }
        const SIGPIPE: i32 = 13;
        const SIG_IGN: usize = 1;
        // SAFETY: setting a signal's disposition to "ignore" runs no code of ours on a signal.
        unsafe {
            signal(SIGPIPE, SIG_IGN);
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let addr: SocketAddr = rt.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let app = Router::new().route("/mcp", axum::routing::post(upstream).get(upstream_get));
            tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            addr
        });
        let auth: Arc<dyn Authorizer> = Arc::new(FuzzAuth {
            chain: chain(),
            child: child_chain(),
        });
        let routers = [false, true]
            .into_iter()
            .zip(KEEPS)
            .map(|(require_listed, awaited_keep)| {
                let config = ProxyConfig {
                    upstreams: vec![UpstreamConfig::new(SERVER, format!("http://{addr}/mcp"))],
                    listen: "127.0.0.1:0".parse().unwrap(),
                    stream_recheck: std::time::Duration::from_secs(60),
                    require_listed_tools: require_listed,
                    max_upstream_body_bytes: 1024 * 1024,
                    max_request_body_bytes: MAX_BODY,
                    session_ttl: std::time::Duration::from_secs(60),
                    max_sessions: 64,
                    max_sessions_per_principal: 64,
                    record_window: attenuo_proxy::records::DEFAULT_RECORD_WINDOW,
                    record_window_max_keys: attenuo_proxy::records::DEFAULT_RECORD_WINDOW_MAX_KEYS,
                    list_filter: attenuo_proxy::ListFilterMode::Capabilities,
                    upstream_connect_timeout:
                        attenuo_proxy::config::DEFAULT_UPSTREAM_CONNECT_TIMEOUT,
                    upstream_response_timeout:
                        attenuo_proxy::config::DEFAULT_UPSTREAM_RESPONSE_TIMEOUT,
                    ext_authz: Vec::new(),
                    credentials: Default::default(),
                    resource_metadata: Default::default(),
                    offer_dpop: false,
                    resource_binding: Default::default(),
                    // The proxy's own clients, as the default tenant's proxy has.
                    upstream_client: None,
                    // Only `max_sessions` bounds the sessions, as on a server without tenants.
                    session_pool: None,
                    awaited_keep,
                };
                attenuo_proxy::router(config, auth.clone())
            })
            .collect();
        World { rt, routers }
    })
}

const METHODS: &[&str] = &[
    "tools/call",
    "tools/call",
    "tools/list",
    "resources/read",
    "resources/list",
    "prompts/get",
    "completion/complete",
    "initialize",
    "ping",
    "notifications/initialized",
    "read_anything",
    "logging/setLevel",
];
const TOOLS: &[&str] = &[
    "read_file",
    "read_catalogued",
    "create_issue",
    "delete_repo",
    "Read_file",
    "read file",
    "read_file\u{0}",
    "resources/read",
];

fn id(u: &mut Unstructured<'_>) -> Result<Value> {
    Ok(match u.int_in_range(0u8..=7)? {
        0 => json!(1),
        1 => json!(1.0),
        2 => json!("1"),
        3 => Value::Null,
        4 => json!(9_007_199_254_740_993u64),
        5 => json!(-0.0),
        6 => edge_number(u)?,
        _ => json_value(u, 1)?,
    })
}

fn message(u: &mut Unstructured<'_>) -> Result<Value> {
    let method = if u.ratio(1u8, 8u8)? {
        json_value(u, 1)?
    } else {
        json!(*u.choose(METHODS)?)
    };
    let mut m = serde_json::Map::new();
    m.insert("jsonrpc".into(), json!("2.0"));
    if u.ratio(7u8, 8u8)? {
        m.insert("method".into(), method);
    }
    if u.ratio(4u8, 5u8)? {
        m.insert("id".into(), id(u)?);
    }
    let params = match u.int_in_range(0u8..=4)? {
        0 => json_value(u, 3)?,
        1 => Value::Null,
        _ => {
            let name = if u.ratio(1u8, 6u8)? {
                Value::String(edge_string(u)?)
            } else {
                json!(*u.choose(TOOLS)?)
            };
            let args = match u.int_in_range(0u8..=5)? {
                0 => json!({"repo": "acme/x"}),
                1 => json!({"repo": "evil/x"}),
                2 => json!(["acme/x"]),
                3 => json!("acme/x"),
                4 => Value::Null,
                _ => json_value(u, 3)?,
            };
            json!({
                "name": name,
                "arguments": args,
                "uri": *u.choose(&["file:///pub/a", "file:///etc/passwd", ""])?,
                "ref": *u.choose(&["ok", "no"])?,
            })
        }
    };
    if u.ratio(9u8, 10u8)? {
        m.insert("params".into(), params);
    }
    if u.ratio(1u8, 10u8)? {
        m.insert("result".into(), listed_tools());
    }
    Ok(Value::Object(m))
}

/// An answer for [`Upstream::Answers`]: a response with one of the ids requests use, a list
/// or an empty result or an error, sometimes with a `method` beside it.
fn planted(u: &mut Unstructured<'_>) -> Result<Value> {
    let mut m = serde_json::Map::new();
    m.insert("jsonrpc".into(), json!("2.0"));
    m.insert("id".into(), id(u)?);
    match u.int_in_range(0u8..=2)? {
        0 => m.insert("result".into(), listed_tools()),
        1 => m.insert("result".into(), json!({})),
        _ => m.insert("error".into(), json!({"code": -1, "message": "x"})),
    };
    if u.ratio(1u8, 8u8)? {
        m.insert("method".into(), json!("ping"));
    }
    Ok(Value::Object(m))
}

/// One request to the proxy.
#[derive(Debug)]
struct Req {
    /// A `GET` (the listen stream) instead of a `POST`.
    listen: bool,
    body: Vec<u8>,
    auth: Option<String>,
    sessions: Vec<Vec<u8>>,
    content_length: Option<String>,
}

fn request(u: &mut Unstructured<'_>, listen: bool) -> Result<Req> {
    let body = match u.int_in_range(0u8..=6)? {
        0 => u.arbitrary::<Vec<u8>>()?,
        1 => {
            let n = u.int_in_range(0usize..=8)?;
            let msgs = (0..n).map(|_| message(u)).collect::<Result<Vec<_>>>()?;
            serde_json::to_vec(&msgs).unwrap()
        }
        2 => {
            // Duplicate member names: only the last `method` counts.
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"delete_repo"},"method":"ping"}"#
                .to_vec()
        }
        3 => vec![b' '; MAX_BODY + u.int_in_range(0usize..=8)?],
        4 => {
            // A flood: more requests than one agent may await in a session, with ids of their
            // own, so the proxy's bounds are reached.
            let n = u.int_in_range(100usize..=300)?;
            let method = *u.choose(&["ping", "tools/list", "tools/call"])?;
            let msgs: Vec<Value> = (0..n)
                .map(|i| {
                    json!({"jsonrpc": "2.0", "id": format!("flood-{i}"), "method": method,
                           "params": {"name": "read_file", "arguments": {"path": "/pub/a"}}})
                })
                .collect();
            serde_json::to_vec(&msgs).unwrap()
        }
        _ => serde_json::to_vec(&message(u)?).unwrap(),
    };
    let auth = match u.int_in_range(0u8..=6)? {
        0 => None,
        1 => Some(edge_string(u)?),
        2 => Some(format!("DPoP {TOKEN}")),
        3 | 4 => Some(format!("Bearer {CHILD_TOKEN}")),
        _ => Some(format!("Bearer {TOKEN}")),
    };
    let sessions = match u.int_in_range(0u8..=5)? {
        0 => vec![u.arbitrary()?],
        1 => vec![b"sess-1".to_vec(), b"sess-1".to_vec()],
        2 | 3 => vec![b"sess-1".to_vec()],
        _ => vec![],
    };
    let content_length = if u.ratio(1u8, 10u8)? {
        Some(edge_string(u)?)
    } else {
        None
    };
    Ok(Req {
        listen,
        body,
        auth,
        sessions,
        content_length,
    })
}

#[derive(Debug)]
struct Input {
    router: usize,
    first: Req,
    /// A `POST` sent while the upstream holds the first one (when that is a `POST`).
    second: Option<Req>,
    upstream: Upstream,
}

impl<'a> Arbitrary<'a> for Input {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let listen = u.ratio(1u8, 6u8)?;
        let first = request(u, listen)?;
        let upstream = if u.ratio(1u8, 4u8)? {
            let n = u.int_in_range(0usize..=4)?;
            Upstream::Answers {
                status: *u.choose(&[200u16, 202, 400])?,
                sse: u.arbitrary()?,
                messages: (0..n).map(|_| planted(u)).collect::<Result<Vec<_>>>()?,
            }
        } else if u.ratio(2u8, 3u8)? {
            Upstream::Echo {
                js_ids: u.arbitrary()?,
                sse: u.arbitrary()?,
                per_event: u.arbitrary()?,
                session: if u.arbitrary()? {
                    Some("sess-1".into())
                } else {
                    None
                },
            }
        } else {
            Upstream::Raw {
                status: *u.choose(&[200u16, 202, 204, 400, 500, 307])?,
                content_type: (*u.choose(&[
                    "application/json",
                    "text/event-stream",
                    "text/plain",
                    " Application/JSON; charset=utf-8",
                ])?)
                .into(),
                body: u.arbitrary()?,
            }
        };
        let second = if !listen && u.ratio(1u8, 4u8)? {
            Some(request(u, false)?)
        } else {
            None
        };
        Ok(Input {
            router: u.int_in_range(0usize..=1)?,
            first,
            second,
            upstream,
        })
    }
}

/// What a request the upstream received waits for.
#[derive(Clone, PartialEq, Eq, Debug)]
enum Kind {
    /// An allowed call, whose answer is recorded: its tool.
    Call(String),
    Other,
}

/// A request the upstream received, not answered yet.
struct Entry {
    id: Value,
    kind: Kind,
    /// The agent that sent it.
    agent: String,
    /// The `POST` that carried it: the input's number and the request in it.
    owner: (u64, usize),
    /// Its `POST` ended without the answer: when the input that sent it started, at or before
    /// the start of its keep time at the proxy.
    left: Option<std::time::Instant>,
    seq: u64,
}

impl Entry {
    /// Does the proxy surely still hold it against new requests and its bounds: its `POST` is
    /// open (it never expires then), or it is a call left behind within its keep time on
    /// `router`? An entry left behind that waits for no call may have given its place up.
    fn surely_held(&self, router: usize) -> bool {
        match self.left {
            None => true,
            Some(since) => {
                matches!(self.kind, Kind::Call(_))
                    && since.elapsed() + std::time::Duration::from_secs(1) < KEEPS[router]
            }
        }
    }
}

/// A session of the model: the router and the `Mcp-Session-Id`.
type Group = (usize, String);

/// The model of what the proxy awaits in sessions: every request the upstream received with a
/// session id, until a response to it passes or a new request takes its place. It may hold
/// more than the proxy (entries that expired, or left behind waiting for no call and dropped
/// to make room), never less, so a response the proxy relays must take one of its entries.
/// The proxy never drops an entry whose `POST` is open, nor a call left behind within its keep
/// time ([`Entry::surely_held`]): those the model checks against every new request and the
/// bounds. Requests sent without a session id are awaited by their own `POST` only and are
/// kept per input.
#[derive(Default)]
struct Model {
    groups: HashMap<Group, Vec<Entry>>,
    len: usize,
    next_seq: u64,
    inputs: u64,
}

/// How many entries [`Model`] keeps; past it the response check stops.
const MODEL_CAP: usize = 1 << 16;

/// The keep time of each router: the default on the first, and so short on the second that
/// an entry left behind expires at once there, while one whose `POST` is open must not.
const KEEPS: [std::time::Duration; 2] = [
    attenuo_proxy::label::AWAITED_RESULT_TTL,
    std::time::Duration::from_millis(1),
];

fn model() -> &'static Mutex<Model> {
    static M: OnceLock<Mutex<Model>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(Model::default()))
}

/// The methods whose answers the proxy records (`LABELLED_METHODS`).
const LABELLED: &[&str] = &[
    "tools/call",
    "resources/read",
    "prompts/get",
    "completion/complete",
];

/// May a client read the ids `a` and `b` as one: the same value, or two numbers equal as
/// doubles.
fn loosely_same(a: &Value, b: &Value) -> bool {
    a == b
        || matches!((a.as_f64(), b.as_f64()), (Some(x), Some(y)) if a.is_number() && b.is_number() && x == y)
}

/// A request the upstream received: its id and what it waits for, if it asks for an answer.
fn awaited_of(msg: &Value) -> Option<(Value, Kind)> {
    let method = msg.get("method").and_then(Value::as_str)?;
    let id = msg.get("id").filter(|i| !i.is_null())?;
    let kind = if LABELLED.contains(&method) {
        Kind::Call(call_of(msg, method).tool)
    } else {
        Kind::Other
    };
    Some((id.clone(), kind))
}

impl Model {
    /// The proxy's reuse rule at the moment the upstream receives `msg` in `group`: no entry
    /// a client may read as its id whose `POST` is open, nor a call left behind. A request left
    /// behind that waits for no call gives its place up.
    fn receive(&mut self, group: &Group, msg: &Value, agent: &str, owner: (u64, usize)) {
        let Some((id, kind)) = awaited_of(msg) else {
            return;
        };
        let router = group.0;
        let entries = self.groups.entry(group.clone()).or_default();
        let before = entries.len();
        entries.retain(|e| {
            if !loosely_same(&e.id, &id) {
                return true;
            }
            assert!(
                e.left.is_some(),
                "in session {group:?}, {agent} sent {msg} while {} awaited {} in a POST \
                 still open",
                e.agent, e.id
            );
            if e.surely_held(router) {
                panic!(
                    "in session {group:?}, {agent} sent {msg} while the call {} of {} was \
                     left behind within its keep time",
                    e.id, e.agent
                );
            }
            false
        });
        self.len -= before - entries.len();
        self.next_seq += 1;
        entries.push(Entry {
            id,
            kind,
            agent: agent.to_owned(),
            owner,
            left: None,
            seq: self.next_seq,
        });
        self.len += 1;
        // The proxy refuses a request past its bounds rather than drop one it holds: what it
        // surely holds never exceeds them.
        let held: Vec<&Entry> = entries.iter().filter(|e| e.surely_held(router)).collect();
        let mine = held.iter().filter(|e| e.agent == agent).count();
        assert!(
            mine <= attenuo_proxy::label::MAX_AWAITED_RESULTS_PER_AGENT,
            "in session {group:?}, {agent} awaits {mine} requests"
        );
        assert!(
            held.len() <= attenuo_proxy::label::MAX_AWAITED_RESULTS_PER_SESSION,
            "session {group:?} awaits {} requests",
            held.len()
        );
    }

    /// Take the newest entry of `group` for exactly `id` that the body of `owner` (sent by
    /// `agent`) may take: its own, or one its agent awaits in the session.
    fn take(&mut self, group: &Group, agent: &str, owner: Option<(u64, usize)>, id: &Value) -> Option<Kind> {
        let entries = self.groups.get_mut(group)?;
        let (i, _) = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.id == *id && (e.agent == agent || Some(e.owner) == owner))
            .max_by_key(|(_, e)| e.seq)?;
        self.len -= 1;
        Some(entries.remove(i).kind)
    }

    /// The `POST`s of input `n`, which started at `since`, ended: what they still await is
    /// left behind.
    fn leave(&mut self, n: u64, since: std::time::Instant) {
        for e in self.groups.values_mut().flatten() {
            if e.owner.0 == n && e.left.is_none() {
                e.left = Some(since);
            }
        }
    }
}

/// Every JSON-RPC message in a client response: JSON (one or a batch) or SSE.
fn messages_in(body: &[u8]) -> Vec<Value> {
    let mut msgs = Vec::new();
    for d in docs_in(body) {
        match d {
            Value::Array(a) => msgs.extend(a),
            v => msgs.push(v),
        }
    }
    msgs
}

/// Every JSON document in a client response: the body, or the data of each SSE event.
fn docs_in(body: &[u8]) -> Vec<Value> {
    let mut docs: Vec<Value> = Vec::new();
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        docs.push(v);
    } else if let Ok(text) = std::str::from_utf8(body) {
        for line in text.lines() {
            if let Some(d) = line.strip_prefix("data:") {
                if let Ok(v) = serde_json::from_str::<Value>(d.trim_start()) {
                    docs.push(v);
                }
            }
        }
    }
    docs
}

/// Every `tools/list`-shaped result in a client response: JSON (one or a batch) or SSE.
fn tool_names_in(body: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    for m in messages_in(body) {
        if m.get("method").is_some() {
            continue;
        }
        if let Some(tools) = m.pointer("/result/tools").and_then(Value::as_array) {
            names.extend(
                tools
                    .iter()
                    .filter_map(|t| t.get("name").and_then(Value::as_str))
                    .map(str::to_owned),
            );
        }
    }
    names
}

/// What the harness knows of one request before it is sent.
struct Sent {
    listen: bool,
    body_len: usize,
    authed: bool,
    /// The agent of the token, when it is one the proxy takes.
    agent: Option<&'static str>,
    session_sent: bool,
    session_valid: bool,
    /// The one valid `Mcp-Session-Id`.
    session: Option<String>,
    /// The ids of the requests in this body: the proxy's own errors may carry one that the
    /// upstream never received.
    body_ids: Vec<Value>,
}

fn build(r: &Req) -> (Request<Body>, Sent) {
    let mut req = Request::builder()
        .method(if r.listen { "GET" } else { "POST" })
        .uri(format!("/mcp/{SERVER}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    if let Some(a) = &r.auth {
        if let Ok(v) = HeaderValue::from_str(a) {
            req = req.header("authorization", v);
        }
    }
    let mut session_valid = true;
    let mut session_sent = false;
    for s in &r.sessions {
        if let Ok(v) = HeaderValue::from_bytes(s) {
            session_valid &= !s.is_empty() && s.iter().all(|b| (0x21..=0x7e).contains(b));
            session_sent = true;
            req = req.header("mcp-session-id", v);
        }
    }
    let valid_sessions: Vec<&Vec<u8>> = r
        .sessions
        .iter()
        .filter(|s| HeaderValue::from_bytes(s).is_ok())
        .collect();
    if valid_sessions.len() > 1 {
        session_valid = false;
    }
    if let Some(cl) = &r.content_length {
        if let Ok(v) = HeaderValue::from_str(cl) {
            req = req.header("content-length", v);
        }
    }
    let auth = r
        .auth
        .as_deref()
        .filter(|a| HeaderValue::from_str(a).is_ok());
    let agent = match auth {
        Some(a) if a == format!("Bearer {TOKEN}") || a == format!("DPoP {TOKEN}") => {
            Some("lease-1")
        }
        Some(a) if a == format!("Bearer {CHILD_TOKEN}") => Some("lease-child"),
        _ => None,
    };
    let session = match valid_sessions.as_slice() {
        [one] => Some(String::from_utf8_lossy(one).into_owned()),
        _ => None,
    };
    let body_ids: Vec<Value> = if r.listen {
        Vec::new()
    } else {
        match serde_json::from_slice::<Value>(&r.body) {
            Ok(Value::Array(a)) => a,
            Ok(v) => vec![v],
            Err(_) => Vec::new(),
        }
        .iter()
        .filter_map(|m| m.get("id").cloned())
        .collect()
    };
    let req = if r.listen {
        req.body(Body::empty()).unwrap()
    } else {
        req.body(Body::from(r.body.clone())).unwrap()
    };
    let sent = Sent {
        listen: r.listen,
        body_len: r.body.len(),
        authed: agent.is_some(),
        agent,
        session_sent,
        session_valid,
        session,
        body_ids,
    };
    (req, sent)
}

async fn run(router: Router, req: Request<Body>) -> (StatusCode, Bytes) {
    let resp = router.oneshot(req).await.unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024 * 1024)
        .await
        .unwrap_or_default();
    (status, body)
}

/// The statuses every request must get.
fn check_status(sent: &Sent, status: StatusCode) {
    if sent.authed {
        if sent.session_sent && !sent.session_valid {
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "bad Mcp-Session-Id not refused"
            );
        } else if !sent.listen && sent.body_len > MAX_BODY && status != StatusCode::NOT_FOUND {
            assert_eq!(
                status,
                StatusCode::PAYLOAD_TOO_LARGE,
                "oversized body not refused"
            );
        }
    } else {
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

/// Check the responses a client read in `body` against the model: each one with an id takes
/// an entry its request may take, and each answer to a call takes a record of that call.
#[allow(clippy::too_many_arguments)]
fn check_body(
    model: &mut Model,
    router: usize,
    sent: &Sent,
    owner: (u64, usize),
    own: &mut Vec<(Value, Kind)>,
    received_ids: &[&Value],
    body: &[u8],
    records: &mut Vec<(String, String)>,
) {
    let agent = sent.agent.unwrap_or_default();
    for m in messages_in(body) {
        let shaped = m.get("result").is_some()
            || m.get("error").is_some()
            || (m.get("id").is_some() && !m.get("method").is_some_and(Value::is_string));
        let Some(id) = m.get("id").filter(|i| !i.is_null()) else {
            continue;
        };
        if !shaped {
            continue;
        }
        assert!(
            !m.get("method").is_some_and(Value::is_string),
            "a message that is both a request and a response was relayed: {m}"
        );
        // The proxy's own denial of a call whose answer it could not record answers the
        // call without a record.
        let label_error = m.pointer("/error/data/reason") == Some(&json!("label_error"));
        // The proxy's own answer to a request of this body that never left (a denial, say)
        // takes no entry: another request with its id may be awaited meanwhile.
        let own_reply = m
            .pointer("/error/message")
            .and_then(Value::as_str)
            .is_some_and(|t| t.starts_with("attenuo:"))
            && sent.body_ids.contains(id)
            && !received_ids.contains(&id);
        if own_reply {
            continue;
        }
        let taken = match &sent.session {
            Some(s) => {
                let own = (!sent.listen).then_some(owner);
                model.take(&(router, s.clone()), agent, own, id)
            }
            None => own
                .iter()
                .position(|(i, _)| i == id)
                .map(|i| own.remove(i).1),
        };
        match taken {
            Some(Kind::Call(tool)) if !label_error => {
                let i = records
                    .iter()
                    .position(|(a, t)| a == agent && *t == tool);
                assert!(
                    i.is_some(),
                    "an answer to {agent}'s call {tool} was relayed unrecorded: {m}\n\
                     records: {records:?}"
                );
                records.remove(i.unwrap());
            }
            Some(_) => {}
            None => panic!(
                "a response that answers no request it may take was relayed: {m}\n\
                 ids in the request: {:?}\nids received: {received_ids:?}",
                sent.body_ids
            ),
        }
    }
}

fuzz_target!(|input: Input| {
    let w = world();
    let since = std::time::Instant::now();
    {
        let mut sh = shared().lock().unwrap();
        sh.next = input.upstream.clone();
        sh.received.clear();
        sh.current = 0;
        sh.hold = input.second.is_some();
    }
    records().lock().unwrap().clear();
    let (req1, sent1) = build(&input.first);
    let second = input.second.as_ref().map(build);
    let router = w.routers[input.router].clone();
    let (first, second, first_ended_first) = w.rt.block_on(async move {
        let fut = async {
            let Some((req2, sent2)) = second else {
                return (run(router, req1).await, None, true);
            };
            // The first `POST`, held by the upstream if it gets there; the second runs
            // meanwhile.
            let mut first = tokio::spawn(run(router.clone(), req1));
            let done = tokio::select! {
                _ = entered().notified() => None,
                r = &mut first => Some(r.unwrap()),
            };
            {
                let mut sh = shared().lock().unwrap();
                sh.hold = false;
                sh.current = 1;
            }
            let got2 = run(router, req2).await;
            let ended_first = done.is_some();
            let got1 = match done {
                Some(r) => r,
                None => {
                    release().notify_one();
                    first.await.unwrap()
                }
            };
            (got1, Some((got2, sent2)), ended_first)
        };
        tokio::time::timeout(std::time::Duration::from_secs(20), fut)
            .await
            .expect("proxy request hung")
    });

    let (violations, received) = {
        let mut sh = shared().lock().unwrap();
        (
            std::mem::take(&mut sh.violations),
            std::mem::take(&mut sh.received),
        )
    };
    assert!(violations.is_empty(), "{violations:#?}");
    let mut model = model().lock().unwrap();
    model.inputs += 1;
    let n = model.inputs;
    let mut reqs = vec![(sent1, first)];
    if let Some((got, sent)) = second {
        reqs.push((sent, got));
    }
    for (sent, (status, _)) in &reqs {
        check_status(sent, *status);
    }
    // What each `POST` sent the upstream, in the order the upstream got it; the requests
    // sent without a session id are awaited by their own `POST` only.
    let mut own: Vec<Vec<(Value, Kind)>> = vec![Vec::new(); reqs.len()];
    for (r, msg) in &received {
        let sent = &reqs[*r].0;
        let agent = sent.agent.unwrap_or_default();
        match &sent.session {
            Some(s) => model.receive(&(input.router, s.clone()), msg, agent, (n, *r)),
            None => own[*r].extend(awaited_of(msg)),
        }
    }
    if model.len < MODEL_CAP {
        let mut records = std::mem::take(&mut *records().lock().unwrap());
        // In the order the `POST`s ended: the second first when the upstream held the first.
        let order: Vec<usize> = if first_ended_first {
            (0..reqs.len()).collect()
        } else {
            vec![1, 0]
        };
        for r in order {
            let (sent, (_, body)) = &reqs[r];
            // The ids of the requests the upstream received for this `POST` (a client's
            // response has an id too).
            let received_ids: Vec<&Value> = received
                .iter()
                .filter(|(from, m)| *from == r && m.get("method").is_some_and(Value::is_string))
                .filter_map(|(_, m)| m.get("id"))
                .collect();
            check_body(
                &mut model,
                input.router,
                sent,
                (n, r),
                &mut own[r],
                &received_ids,
                body,
                &mut records,
            );
        }
    }
    model.leave(n, since);
    drop(model);
    if matches!(
        input.upstream,
        Upstream::Echo { .. } | Upstream::Answers { .. }
    ) {
        for (_, (_, body)) in &reqs {
            for name in tool_names_in(body) {
                assert_ne!(
                    name, "delete_repo",
                    "a tools/list answer leaked a tool the chain cannot call"
                );
            }
        }
    }
});

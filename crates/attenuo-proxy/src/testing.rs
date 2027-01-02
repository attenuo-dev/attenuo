//! Test doubles: a fake MCP server and a static authorizer.
//!
//! Available in this crate's tests and, behind the `testing` feature, to other crates.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use attenuo_core::{
    AgentId, Capability, CapabilitySet, DecisionRecord, DelegationChain, LeaseId, OriginatingUser,
    ToolCall,
};
use axum::body::Bytes;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use futures_util::StreamExt;
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};

use crate::auth::{AuthDecision, AuthError, Authorizer};
use crate::jsonrpc::{error_response, id_of, is_request, method_of, CODE_INVALID_REQUEST};

/// Whether `ip`, a loopback address other than `127.0.0.1`, can be bound here.
///
/// Linux answers every address of `127.0.0.0/8`; macOS answers only `127.0.0.1`, so a test
/// that needs a second local address cannot run there. Where the system says the address is
/// not available and this is not Linux, one line says why and `false` comes back, and the
/// test returns. On Linux, and for any other failure, this panics: a missing address there
/// is a broken machine, never a reason to skip.
pub fn second_loopback_available(ip: std::net::IpAddr) -> bool {
    match std::net::TcpListener::bind(SocketAddr::new(ip, 0)) {
        Ok(_) => true,
        Err(e)
            if e.kind() == std::io::ErrorKind::AddrNotAvailable && !cfg!(target_os = "linux") =>
        {
            let test = std::thread::current();
            eprintln!(
                "{}: needs a second loopback address; this platform has only 127.0.0.1",
                test.name().unwrap_or("test")
            );
            false
        }
        Err(e) => panic!("cannot bind the loopback address {ip}: {e}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Spawning
// ---------------------------------------------------------------------------------------------

/// A router served on an ephemeral port. The server task is aborted on drop.
pub struct Spawned {
    /// The address the router listens on.
    pub addr: SocketAddr,
    handle: tokio::task::JoinHandle<()>,
}

impl Spawned {
    /// `http://{addr}{path}`.
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Serve `router` on `127.0.0.1:0` in a background task.
///
/// # Errors
///
/// When `127.0.0.1:0` cannot be bound or its local address cannot be read.
pub async fn spawn_router(router: Router) -> anyhow::Result<Spawned> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    spawn_router_on(listener, router).await
}

/// Serve `router` on `listener` in a background task: for a test that must know the address
/// before it builds the router (a config that names its own URL).
///
/// # Errors
///
/// When the listener's local address cannot be read.
pub async fn spawn_router_on(
    listener: tokio::net::TcpListener,
    router: Router,
) -> anyhow::Result<Spawned> {
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok(Spawned { addr, handle })
}

/// A loopback address where a connect is refused at once, for as long as this is held.
///
/// The address of a listener that was dropped is not one: the system can give its port to the
/// next socket that binds port 0, in this test or in one that runs beside it, which then
/// answers. Here a socket keeps the port and nothing listens on it.
pub struct RefusedAddr {
    /// The address.
    pub addr: SocketAddr,
    _held: Held,
}

/// On Linux, a socket that is bound and never listens. Bound without `SO_REUSEADDR`, as
/// [`tokio::net::TcpSocket`] leaves it, its port goes to no other socket.
///
/// The client end of an open connection refuses almost every connect there, but not all: Linux
/// can give a new connect to that port the same port as its own, and the socket is then
/// connected to itself.
#[cfg(target_os = "linux")]
type Held = tokio::net::TcpSocket;

/// Elsewhere, the two ends of an open connection; the address is the client's. macOS does not
/// answer a connect to a port that is bound and does not listen, so the connect would wait for
/// its timeout. That macOS never connects a socket to itself this way is assumed, not measured.
#[cfg(not(target_os = "linux"))]
type Held = (std::net::TcpStream, std::net::TcpStream);

impl RefusedAddr {
    /// `http://{addr}{path}`.
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

/// A new [`RefusedAddr`].
///
/// # Panics
///
/// When no loopback port can be taken.
#[cfg(target_os = "linux")]
pub fn refused_addr() -> RefusedAddr {
    let held = tokio::net::TcpSocket::new_v4().expect("a socket");
    held.bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind a loopback port");
    RefusedAddr {
        addr: held.local_addr().expect("the socket's address"),
        _held: held,
    }
}

/// A new [`RefusedAddr`].
///
/// # Panics
///
/// When a loopback connection cannot be made.
#[cfg(not(target_os = "linux"))]
pub fn refused_addr() -> RefusedAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    let to = listener.local_addr().expect("the listener's address");
    let client = std::net::TcpStream::connect(to).expect("connect to the listener");
    // Accepted and kept, so the connection stays established.
    let (server, _) = listener.accept().expect("accept the connection");
    RefusedAddr {
        addr: client.local_addr().expect("the client's address"),
        _held: (client, server),
    }
}

// ---------------------------------------------------------------------------------------------
// FakeMcpServer
// ---------------------------------------------------------------------------------------------

/// A `tools/call` the fake upstream received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCall {
    /// The tool name.
    pub name: String,
    /// The call's `arguments` member.
    pub arguments: Value,
    /// The `Mcp-Session-Id` header the call came with, if any.
    pub session_id: Option<String>,
    /// The whole `params` member as received (with `_meta`, if any).
    pub params: Value,
}

/// One HTTP request the fake upstream received: its method and every header as sent.
#[derive(Debug, Clone)]
pub struct RecordedRequest {
    /// `POST`, `GET` or `DELETE`.
    pub method: String,
    /// The request's headers.
    pub headers: HeaderMap,
}

/// A message without a string `method` that came to a [`FakeMcpServer`] in a `POST` (a
/// client's answer to a request of the server), with the `Mcp-Session-Id` it came with.
pub type ClientAnswer = (Option<String>, Value);

/// A minimal Streamable HTTP MCP server: `initialize`, `tools/list`, `tools/call`,
/// `resources/list`, `resources/templates/list`, `prompts/list` (all optionally paginated),
/// notifications, batches. Mounted at `POST /mcp`; `DELETE /mcp` ends a session and is recorded
/// ([`FakeMcpServer::deleted_sessions`]). `GET /mcp` answers `405`, as a server without a listen
/// stream does, unless [`FakeMcpServer::with_listen_stream`] or [`FakeMcpServer::with_replay`]
/// turns it on: then it opens a listen stream that stays open, starting with a
/// `notifications/message` event, and a `GET` that resumes with `Last-Event-ID` first replays
/// the messages given to `with_replay`, like a server that buffers the events of a broken
/// stream.
#[derive(Clone)]
pub struct FakeMcpServer {
    tools: Vec<Value>,
    resources: Vec<Value>,
    resource_templates: Vec<Value>,
    prompts: Vec<Value>,
    /// Entries per page for the four list methods; `None` returns everything at once.
    page_size: Option<usize>,
    calls: Arc<Mutex<Vec<RecordedCall>>>,
    methods: Arc<Mutex<Vec<String>>>,
    /// When set, every response is sent as a single `text/event-stream` event instead of JSON.
    sse: bool,
    /// With `sse`: send each response of a batch as its own event, preceded by a server
    /// notification event, like a streaming server does (instead of one event per HTTP reply).
    sse_event_per_response: bool,
    session_id: String,
    /// Resolve `tools/call` names case-insensitively, like some real servers do (SR-25).
    case_insensitive_names: bool,
    /// When set, every `initialize` opens a new session (`{session_id}-{n}`) and other responses
    /// carry no session id, like a real server; otherwise every response carries `session_id`.
    fresh_sessions: bool,
    sessions_opened: Arc<AtomicU64>,
    /// `Mcp-Session-Id` of every `DELETE` received, in order.
    deleted: Arc<Mutex<Vec<String>>>,
    /// `tools/call` names answered with a JSON-RPC error instead of a result.
    failing_tools: Vec<String>,
    /// Tools answered with an error object of the test's choice ([`Self::with_tool_error`]).
    tool_errors: Vec<(String, Value)>,
    /// `tools/call` names answered with a message in the proxy's stream-end shape.
    lookalike_tools: Vec<String>,
    /// `tools/call` names answered with an SSE stream that sends one notification and then
    /// stays open ([`Self::with_hanging_tool`]).
    hanging_tools: Vec<String>,
    /// Methods answered with this `Content-Type` and body instead of their result
    /// ([`Self::set_answer`], [`Self::with_initialize_answer`]).
    raw_answers: Arc<Mutex<HashMap<String, (String, String)>>>,
    /// The status of every answer to a `DELETE` (`0`: `200`), [`Self::set_delete_status`].
    delete_status: Arc<AtomicU16>,
    /// Answer `404` to every `POST` that carries a session id, as an upstream that lost every
    /// session does ([`Self::set_lose_sessions`]).
    lose_sessions: Arc<AtomicBool>,
    /// The media type of the held answer to `ping` ([`Self::with_held_ping`]).
    held_media: Option<String>,
    /// The body of the held answer to `ping` that is still open, and the `ping`'s id.
    held: Arc<Mutex<Option<HeldBody>>>,
    /// The `Content-Type` and body of a `404` that answers the next `POST` with a session id
    /// ([`Self::lose_session_once`]).
    lost_answer: Arc<Mutex<Option<(String, String)>>>,
    /// Serve `GET /mcp` as a listen stream instead of `405`.
    listen: bool,
    /// Messages replayed on a `GET` that carries `Last-Event-ID`.
    replay: Vec<Value>,
    /// What every listen stream sends first, one event each ([`Self::with_listen_messages`]);
    /// `None`: one `notifications/message`.
    listen_messages: Option<Vec<Value>>,
    /// `Last-Event-ID` of every `GET` that carried one, in order.
    last_event_ids: Arc<Mutex<Vec<String>>>,
    /// Every request received, with its headers, in order.
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    /// Every message without a string `method` received in a `POST` (a client's answer to a
    /// request of the server), with the session id it came with, in order.
    answers: Arc<Mutex<Vec<ClientAnswer>>>,
    /// Every message with a string `method` received in a `POST`, whole, in order.
    received: Arc<Mutex<Vec<Value>>>,
    /// A header every request must carry with this exact value, or get `401`, like an
    /// upstream that checks its own credential.
    required_header: Option<(String, String)>,
    /// Keep the calls, methods and requests received (the `recorded_*` accessors). On by
    /// default; a long-running process turns it off so its memory does not grow per request.
    record: bool,
}

/// The open body of a held answer to `ping`, and the `ping`'s id.
type HeldBody = (tokio::sync::mpsc::UnboundedSender<Bytes>, Value);

impl FakeMcpServer {
    /// A server exposing tools with these names (each with an open object schema).
    pub fn new(tool_names: &[&str]) -> Self {
        Self {
            tools: tool_names
                .iter()
                .map(|n| {
                    json!({
                        "name": n,
                        "description": format!("fake tool {n}"),
                        "inputSchema": {"type": "object"}
                    })
                })
                .collect(),
            resources: Vec::new(),
            resource_templates: Vec::new(),
            prompts: Vec::new(),
            page_size: None,
            calls: Arc::new(Mutex::new(Vec::new())),
            methods: Arc::new(Mutex::new(Vec::new())),
            sse: false,
            sse_event_per_response: false,
            session_id: "fake-session-1".into(),
            case_insensitive_names: false,
            fresh_sessions: false,
            sessions_opened: Arc::new(AtomicU64::new(0)),
            deleted: Arc::new(Mutex::new(Vec::new())),
            failing_tools: Vec::new(),
            tool_errors: Vec::new(),
            listen: false,
            replay: Vec::new(),
            listen_messages: None,
            last_event_ids: Arc::new(Mutex::new(Vec::new())),
            lookalike_tools: Vec::new(),
            hanging_tools: Vec::new(),
            raw_answers: Arc::new(Mutex::new(HashMap::new())),
            delete_status: Arc::new(AtomicU16::new(0)),
            lose_sessions: Arc::new(AtomicBool::new(false)),
            held_media: None,
            held: Arc::new(Mutex::new(None)),
            lost_answer: Arc::new(Mutex::new(None)),
            requests: Arc::new(Mutex::new(Vec::new())),
            answers: Arc::new(Mutex::new(Vec::new())),
            received: Arc::new(Mutex::new(Vec::new())),
            required_header: None,
            record: true,
        }
    }

    /// Do not keep the calls, methods and requests received: [`Self::recorded_calls`],
    /// [`Self::recorded_methods`] and [`Self::recorded_requests`] stay empty. For a standalone
    /// upstream that serves a benchmark or a demo for a long time; with recording on, its
    /// memory grows with every request (several GiB in one `attenuo-bench` pass).
    pub fn without_recording(mut self) -> Self {
        self.record = false;
        self
    }

    /// Answer `401` to every request that does not carry `name: value` exactly, as an
    /// upstream that checks its own credential does. The request is recorded either way.
    pub fn with_required_header(mut self, name: &str, value: &str) -> Self {
        self.required_header = Some((name.to_owned(), value.to_owned()));
        self
    }

    /// Every HTTP request received, with its method and headers, in order.
    pub fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().expect("requests mutex").clone()
    }

    /// Every message without a string `method` that came in a `POST` (a client's answer to a
    /// request of this server, such as an error), with the `Mcp-Session-Id` it came with, in
    /// order.
    pub fn recorded_answers(&self) -> Vec<ClientAnswer> {
        self.answers.lock().expect("answers mutex").clone()
    }

    /// Every message with a string `method` that came in a `POST` (a request or a
    /// notification of the client), whole, as the server got it, in order.
    pub fn received_messages(&self) -> Vec<Value> {
        self.received.lock().expect("received mutex").clone()
    }

    /// Serve a `GET` listen stream (one `notifications/message` event, then open until the
    /// client leaves) instead of answering `GET` with `405`.
    pub fn with_listen_stream(mut self, on: bool) -> Self {
        self.listen = on;
        self
    }

    /// Serve a `GET` listen stream and replay `messages` (one SSE event each, with ids `1`,
    /// `2`, ...) at the start of every one that resumes with `Last-Event-ID`, as a server does
    /// with the buffered events of a stream that broke off.
    pub fn with_replay(mut self, messages: Vec<Value>) -> Self {
        self.listen = true;
        self.replay = messages;
        self
    }

    /// Serve a `GET` listen stream that sends `messages` first (one SSE event each, in order)
    /// instead of its one `notifications/message`, then stays open.
    pub fn with_listen_messages(mut self, messages: Vec<Value>) -> Self {
        self.listen = true;
        self.listen_messages = Some(messages);
        self
    }

    /// The `Last-Event-ID` of every resumed `GET`, in order.
    pub fn last_event_ids(&self) -> Vec<String> {
        self.last_event_ids
            .lock()
            .expect("last-event-id mutex")
            .clone()
    }

    /// Give tool `name` these MCP `annotations` in `tools/list` (for example
    /// `{"readOnlyHint": true}`).
    pub fn with_tool_annotations(mut self, name: &str, annotations: Value) -> Self {
        for t in &mut self.tools {
            if t["name"] == name {
                t["annotations"] = annotations.clone();
            }
        }
        self
    }

    /// Answer `tools/call` for `name` with a JSON-RPC error (`-32000`, "tool failed").
    pub fn with_failing_tool(mut self, name: &str) -> Self {
        self.failing_tools.push(name.to_owned());
        self
    }

    /// Answer `tools/call` for `name` with a JSON-RPC error that has `error` as its `error`
    /// member, by the call's id: an upstream's own error, which may say anything (a `-32003`
    /// with `data.reason` `lease_revoked`, say).
    pub fn with_tool_error(mut self, name: &str, error: Value) -> Self {
        self.tool_errors.push((name.to_owned(), error));
        self
    }

    /// Answer `tools/call` for `name` with [`stream_end_lookalike`] instead of a result, as a
    /// hostile upstream could, to pass for the proxy cutting the call's stream.
    pub fn with_stream_end_lookalike(mut self, name: &str) -> Self {
        self.lookalike_tools.push(name.to_owned());
        self
    }

    /// Answer `initialize` with `200`, this `Content-Type` and this body, as a hostile upstream
    /// could (an odd type that names `text/event-stream` in a parameter, say).
    pub fn with_initialize_answer(self, content_type: &str, body: &str) -> Self {
        self.set_initialize_answer(Some((content_type, body)));
        self
    }

    /// [`Self::with_initialize_answer`] from now on, on a server already running (and on
    /// every clone of it); `None` answers `initialize` as before.
    pub fn set_initialize_answer(&self, answer: Option<(&str, &str)>) {
        self.set_answer("initialize", answer);
    }

    /// From now on (on every clone too), answer every `POST` of `method` with `200`, this
    /// `Content-Type` and this body, as a hostile upstream could; `None` answers it as before.
    /// Only the answer to `initialize` carries the session id.
    pub fn set_answer(&self, method: &str, answer: Option<(&str, &str)>) {
        let mut answers = self.raw_answers.lock().expect("raw answers mutex");
        match answer {
            Some((t, b)) => answers.insert(method.to_owned(), (t.to_owned(), b.to_owned())),
            None => answers.remove(method),
        };
    }

    /// Answer every `DELETE` with this status from now on (on every clone too).
    pub fn set_delete_status(&self, status: StatusCode) {
        self.delete_status.store(status.as_u16(), Ordering::SeqCst);
    }

    /// From now on (on every clone too), answer `404` to every `POST` that carries a session
    /// id: the upstream lost every session.
    pub fn set_lose_sessions(&self, on: bool) {
        self.lose_sessions.store(on, Ordering::SeqCst);
    }

    /// Answer the next `POST` that carries a session id (on any clone) with `404`, this
    /// `Content-Type` and this body, as an upstream that lost the session and says so in a
    /// body of its own; the requests after it are answered as before.
    pub fn lose_session_once(&self, content_type: &str, body: &str) {
        *self.lost_answer.lock().expect("lost answer mutex") =
            Some((content_type.to_owned(), body.to_owned()));
    }

    /// Answer a `ping` with `200` and a body of this media type (`text/event-stream` or
    /// `application/json`) that stays open. The next request after it is answered `202`, and
    /// its answer is written in that held body instead: for SSE as an event, followed by the
    /// `ping`'s own answer, for JSON as the whole body. Then the held body ends.
    pub fn with_held_ping(mut self, media: &str) -> Self {
        self.held_media = Some(media.to_owned());
        self
    }

    /// Answer `tools/call` for `name` with an SSE stream that sends one
    /// `notifications/message` event (`data` "working") and then stays open without an
    /// answer, as a long call does, until the client or the proxy ends it.
    pub fn with_hanging_tool(mut self, name: &str) -> Self {
        self.hanging_tools.push(name.to_owned());
        self
    }

    /// Open a new session on every `initialize` (`{session_id}-1`, `{session_id}-2`, ...), and
    /// send no session id on other responses, as a real server does.
    pub fn with_fresh_session_ids(mut self, on: bool) -> Self {
        self.fresh_sessions = on;
        self
    }

    /// Sessions opened so far with [`with_fresh_session_ids`](Self::with_fresh_session_ids).
    pub fn sessions_opened(&self) -> u64 {
        self.sessions_opened.load(Ordering::SeqCst)
    }

    /// The `Mcp-Session-Id` of every `DELETE` received so far, in order.
    pub fn deleted_sessions(&self) -> Vec<String> {
        self.deleted.lock().expect("deleted mutex").clone()
    }

    /// Resolve `tools/call` names case-insensitively against the tool list (`Delete_Repo` runs
    /// `delete_repo`), the way some servers do. The recorded call carries the resolved name.
    pub fn with_case_insensitive_names(mut self, on: bool) -> Self {
        self.case_insensitive_names = on;
        self
    }

    /// Resources returned by `resources/list`, one per URI.
    pub fn with_resources(mut self, uris: &[&str]) -> Self {
        self.resources = uris
            .iter()
            .map(|u| json!({"uri": u, "name": format!("fake resource {u}")}))
            .collect();
        self
    }

    /// Resource templates returned by `resources/templates/list`, one per URI template.
    pub fn with_resource_templates(mut self, templates: &[&str]) -> Self {
        self.resource_templates = templates
            .iter()
            .map(|t| json!({"uriTemplate": t, "name": format!("fake template {t}")}))
            .collect();
        self
    }

    /// Prompts returned by `prompts/list`, one per name.
    pub fn with_prompts(mut self, names: &[&str]) -> Self {
        self.prompts = names
            .iter()
            .map(|n| json!({"name": n, "description": format!("fake prompt {n}")}))
            .collect();
        self
    }

    /// Paginate `tools/list`, `resources/list`, `resources/templates/list` and `prompts/list`
    /// with this many entries per page. The cursor is the index of the next entry as a string;
    /// the last page has no `nextCursor`.
    pub fn with_page_size(mut self, size: usize) -> Self {
        self.page_size = Some(size.max(1));
        self
    }

    /// With SSE on: answer a batch with one event per response, after a
    /// `notifications/message` event, instead of one event holding the whole batch.
    pub fn with_sse_event_per_response(mut self, on: bool) -> Self {
        self.sse_event_per_response = on;
        self
    }

    /// Answer every request over SSE (`text/event-stream`) instead of JSON.
    pub fn with_sse(mut self, sse: bool) -> Self {
        self.sse = sse;
        self
    }

    /// Assign this `Mcp-Session-Id` (default `fake-session-1`; with fresh sessions, the prefix
    /// of each new id).
    pub fn with_session_id(mut self, id: impl Into<String>) -> Self {
        self.session_id = id.into();
        self
    }

    /// The `Mcp-Session-Id` this server assigns.
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Every `tools/call` received so far, in order.
    pub fn recorded_calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().expect("calls mutex").clone()
    }

    /// The method of every JSON-RPC message received so far (requests and notifications), in
    /// order. Lets a test assert that a denied request never reached the upstream.
    pub fn recorded_methods(&self) -> Vec<String> {
        self.methods.lock().expect("methods mutex").clone()
    }

    /// The fake server's router, with its endpoint at `/mcp`.
    pub fn router(&self) -> Router {
        let routes = post(fake_handle).delete(fake_delete);
        let routes = if self.listen {
            routes.get(fake_listen)
        } else {
            routes
        };
        Router::new()
            .route("/mcp", routes)
            .layer(axum::middleware::from_fn_with_state(
                self.clone(),
                record_request,
            ))
            .with_state(self.clone())
    }

    /// Serve [`router`](Self::router) on an ephemeral port.
    ///
    /// # Errors
    ///
    /// As [`spawn_router`].
    pub async fn spawn(&self) -> anyhow::Result<Spawned> {
        spawn_router(self.router()).await
    }

    fn page(&self, key: &str, entries: &[Value], msg: &Value) -> Value {
        let Some(size) = self.page_size else {
            return json!({ key: entries });
        };
        let start = msg["params"]["cursor"]
            .as_str()
            .and_then(|c| c.parse::<usize>().ok())
            .unwrap_or(0)
            .min(entries.len());
        let end = (start + size).min(entries.len());
        let mut result = json!({ key: &entries[start..end] });
        if end < entries.len() {
            result["nextCursor"] = json!(end.to_string());
        }
        result
    }

    /// [`Self::with_held_ping`]: the answer to `msg`, when the held body takes part in it.
    fn held_answer(&self, media: &str, msg: &Value, session_id: Option<&str>) -> Option<Response> {
        let method = method_of(msg)?;
        if !is_request(msg) || method == "initialize" {
            return None;
        }
        let with_session = |mut response: Response| {
            if let Ok(sid) = HeaderValue::from_str(&self.session_id) {
                response.headers_mut().insert("mcp-session-id", sid);
            }
            response
        };
        let mut held = self.held.lock().expect("held mutex");
        if method == "ping" && held.is_none() {
            // Recorded as any request is; its answer comes in the held body.
            let _ = self.respond_one(msg, session_id);
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
            *held = Some((tx, id_of(msg)));
            let body = axum::body::Body::from_stream(futures_util::stream::unfold(
                rx,
                |mut rx| async move { rx.recv().await.map(|b| (Ok::<_, std::io::Error>(b), rx)) },
            ));
            let response = (
                StatusCode::OK,
                [(header::CONTENT_TYPE, media.to_owned())],
                body,
            );
            return Some(with_session(response.into_response()));
        }
        let (tx, ping) = held.take()?;
        drop(held);
        if let Some(reply) = self.respond_one(msg, session_id) {
            let body = if media == "text/event-stream" {
                let own = json!({"jsonrpc": "2.0", "id": ping, "result": {}});
                format!("event: message\ndata: {reply}\n\nevent: message\ndata: {own}\n\n")
            } else {
                reply.to_string()
            };
            let _ = tx.send(Bytes::from(body));
        }
        Some(with_session(StatusCode::ACCEPTED.into_response()))
    }

    fn respond_one(&self, msg: &Value, session_id: Option<&str>) -> Option<Value> {
        let id = id_of(msg);
        let Some(method) = method_of(msg) else {
            if self.record {
                self.answers
                    .lock()
                    .expect("answers mutex")
                    .push((session_id.map(str::to_owned), msg.clone()));
            }
            return None;
        };
        if self.record {
            self.methods
                .lock()
                .expect("methods mutex")
                .push(method.to_owned());
            self.received
                .lock()
                .expect("received mutex")
                .push(msg.clone());
        }
        if !is_request(msg) {
            // notification: no response
            return None;
        }
        let result = match method {
            "initialize" => json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-mcp", "version": "0.0.0"}
            }),
            "tools/list" => self.page("tools", &self.tools, msg),
            "resources/list" => self.page("resources", &self.resources, msg),
            "resources/templates/list" => {
                self.page("resourceTemplates", &self.resource_templates, msg)
            }
            "prompts/list" => self.page("prompts", &self.prompts, msg),
            "tools/call" => {
                let mut name = msg["params"]["name"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                if self.case_insensitive_names {
                    if let Some(listed) = self
                        .tools
                        .iter()
                        .filter_map(|t| t["name"].as_str())
                        .find(|t| t.eq_ignore_ascii_case(&name))
                    {
                        name = listed.to_owned();
                    }
                }
                let arguments = msg["params"]
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                if self.record {
                    self.calls.lock().expect("calls mutex").push(RecordedCall {
                        name: name.clone(),
                        arguments: arguments.clone(),
                        session_id: session_id.map(str::to_owned),
                        params: msg["params"].clone(),
                    });
                }
                if self.failing_tools.contains(&name) {
                    return Some(error_response(id, -32000, "tool failed", None));
                }
                if let Some((_, error)) = self.tool_errors.iter().find(|(t, _)| *t == name) {
                    return Some(json!({"jsonrpc": "2.0", "id": id, "error": error}));
                }
                if self.lookalike_tools.contains(&name) {
                    return Some(stream_end_lookalike());
                }
                json!({
                    "content": [{
                        "type": "text",
                        "text": json!({"name": name, "arguments": arguments}).to_string()
                    }],
                    "isError": false
                })
            }
            "ping" => json!({}),
            "resources/read" => json!({
                "contents": [{"uri": msg["params"]["uri"], "text": "fake resource"}]
            }),
            "resources/subscribe" | "resources/unsubscribe" => json!({}),
            "prompts/get" => json!({
                "messages": [{"role": "user", "content": {"type": "text", "text": "fake prompt"}}]
            }),
            "completion/complete" => json!({"completion": {"values": ["a"]}}),
            other => {
                return Some(error_response(
                    id,
                    -32601,
                    format!("method not found: {other}"),
                    None,
                ))
            }
        };
        Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
    }
}

/// The decision id an upstream's [`stream_end_lookalike`] names: no record has it.
pub const LOOKALIKE_DECISION_ID: &str = "00000000-0000-4000-8000-000000000bad";

/// A message an upstream could send in the shape of the proxy's stream-end event (`id: null`,
/// `-32001`, `data.reason`, `data.decision_id`), naming [`LOOKALIKE_DECISION_ID`].
pub fn stream_end_lookalike() -> Value {
    error_response(
        Value::Null,
        crate::jsonrpc::CODE_UNAUTHORIZED,
        "attenuo: unauthorized: stream ended: lease_revoked",
        Some(json!({ "reason": "lease_revoked", "decision_id": LOOKALIKE_DECISION_ID })),
    )
}

/// The proxy's stream-end check over a chunk of whole SSE events, as the unfiltered SSE path
/// runs it (`crate::guard::disown_chunk`); for the cost measurement in
/// `tests/listen_stream_cost.rs`.
pub fn disown_chunk(chunk: Bytes) -> Bytes {
    crate::guard::disown_chunk(chunk)
}

/// Record every request, and refuse one without [`FakeMcpServer::with_required_header`].
async fn record_request(
    axum::extract::State(server): axum::extract::State<FakeMcpServer>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if server.record {
        server
            .requests
            .lock()
            .expect("requests mutex")
            .push(RecordedRequest {
                method: request.method().to_string(),
                headers: request.headers().clone(),
            });
    }
    if let Some((name, value)) = &server.required_header {
        let mut got = request.headers().get_all(name.as_str()).iter();
        let ok =
            got.next().is_some_and(|v| v.as_bytes() == value.as_bytes()) && got.next().is_none();
        if !ok {
            return StatusCode::UNAUTHORIZED.into_response();
        }
    }
    next.run(request).await
}

async fn fake_handle(
    axum::extract::State(server): axum::extract::State<FakeMcpServer>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                error_response(Value::Null, -32700, e.to_string(), None).to_string(),
            )
                .into_response()
        }
    };
    let lost = session_id
        .is_some()
        .then(|| server.lost_answer.lock().expect("lost answer mutex").take())
        .flatten();
    if let Some((t, b)) = lost {
        return (StatusCode::NOT_FOUND, [(header::CONTENT_TYPE, t)], b).into_response();
    }
    if session_id.is_some() && server.lose_sessions.load(Ordering::SeqCst) {
        return (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "application/json")],
            error_response(Value::Null, CODE_INVALID_REQUEST, "session not found", None)
                .to_string(),
        )
            .into_response();
    }
    let hangs = method_of(&parsed) == Some("tools/call")
        && parsed["params"]["name"]
            .as_str()
            .is_some_and(|n| server.hanging_tools.iter().any(|t| t == n));
    let method = method_of(&parsed);
    let odd = method.and_then(|m| {
        server
            .raw_answers
            .lock()
            .expect("raw answers mutex")
            .get(m)
            .cloned()
    });
    if let Some((content_type, body)) = odd {
        let mut response =
            (StatusCode::OK, [(header::CONTENT_TYPE, content_type)], body).into_response();
        if method == Some("initialize") {
            if let Ok(sid) = HeaderValue::from_str(&server.session_id) {
                response.headers_mut().insert("mcp-session-id", sid);
            }
        }
        return response;
    }
    if let Some(media) = server.held_media.clone() {
        if let Some(response) = server.held_answer(&media, &parsed, session_id.as_deref()) {
            return response;
        }
    }
    if hangs {
        // Recorded as any call is; its answer is never sent.
        let _ = server.respond_one(&parsed, session_id.as_deref());
        let first = Bytes::from(format!(
            "event: message\ndata: {}\n\n",
            json!({"jsonrpc": "2.0", "method": "notifications/message",
                   "params": {"level": "info", "data": "working"}})
        ));
        let body = axum::body::Body::from_stream(
            futures_util::stream::once(async move { Ok::<_, std::io::Error>(first) })
                .chain(futures_util::stream::pending()),
        );
        let mut response = (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/event-stream")],
            body,
        )
            .into_response();
        if !server.fresh_sessions {
            if let Ok(sid) = HeaderValue::from_str(&server.session_id) {
                response.headers_mut().insert("mcp-session-id", sid);
            }
        }
        return response;
    }
    let reply = match &parsed {
        Value::Array(items) => {
            let replies: Vec<Value> = items
                .iter()
                .filter_map(|m| server.respond_one(m, session_id.as_deref()))
                .collect();
            if replies.is_empty() {
                None
            } else {
                Some(Value::Array(replies))
            }
        }
        Value::Object(_) => server.respond_one(&parsed, session_id.as_deref()),
        _ => Some(error_response(
            Value::Null,
            CODE_INVALID_REQUEST,
            "invalid request",
            None,
        )),
    };
    let mut response = match reply {
        None => StatusCode::ACCEPTED.into_response(),
        Some(v) if server.sse => {
            let body = if server.sse_event_per_response {
                // A streaming server: a progress-style notification first, then one event
                // (with an `id:` field) per response.
                let mut body = format!(
                    "event: message\ndata: {}\n\n",
                    json!({"jsonrpc": "2.0", "method": "notifications/message",
                           "params": {"level": "info", "data": "working"}})
                );
                let items = match &v {
                    Value::Array(items) => items.clone(),
                    other => vec![other.clone()],
                };
                for (n, item) in items.iter().enumerate() {
                    body.push_str(&format!("id: {n}\nevent: message\ndata: {item}\n\n"));
                }
                body
            } else {
                format!("event: message\ndata: {v}\n\n")
            };
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/event-stream")],
                body,
            )
                .into_response()
        }
        Some(v) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            v.to_string(),
        )
            .into_response(),
    };
    let assigned = if !server.fresh_sessions {
        Some(server.session_id.clone())
    } else if method_of(&parsed) == Some("initialize") {
        let n = server.sessions_opened.fetch_add(1, Ordering::SeqCst) + 1;
        Some(format!("{}-{n}", server.session_id))
    } else {
        None
    };
    if let Some(sid) = assigned.and_then(|s| HeaderValue::from_str(&s).ok()) {
        response.headers_mut().insert("mcp-session-id", sid);
    }
    response
}

async fn fake_listen(
    axum::extract::State(server): axum::extract::State<FakeMcpServer>,
    headers: HeaderMap,
) -> Response {
    let resumed = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let mut events: Vec<String> = match &server.listen_messages {
        Some(messages) => messages
            .iter()
            .map(|m| format!("event: message\ndata: {m}\n\n"))
            .collect(),
        None => vec![format!(
            "event: message\ndata: {}\n\n",
            json!({"jsonrpc": "2.0", "method": "notifications/message",
                   "params": {"level": "info", "data": "listening"}})
        )],
    };
    if let Some(id) = resumed {
        server
            .last_event_ids
            .lock()
            .expect("last-event-id mutex")
            .push(id);
        for (n, msg) in server.replay.iter().enumerate() {
            events.push(format!("id: {}\nevent: message\ndata: {msg}\n\n", n + 1));
        }
    }
    let open = futures_util::stream::iter(
        events
            .into_iter()
            .map(|e| Ok::<_, std::io::Error>(Bytes::from(e))),
    )
    .chain(futures_util::stream::pending());
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/event-stream")],
        axum::body::Body::from_stream(open),
    )
        .into_response()
}

async fn fake_delete(
    axum::extract::State(server): axum::extract::State<FakeMcpServer>,
    headers: HeaderMap,
) -> StatusCode {
    let Some(sid) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) else {
        return StatusCode::BAD_REQUEST;
    };
    server
        .deleted
        .lock()
        .expect("deleted mutex")
        .push(sid.to_owned());
    match server.delete_status.load(Ordering::SeqCst) {
        0 => StatusCode::OK,
        n => StatusCode::from_u16(n).unwrap_or(StatusCode::OK),
    }
}

// ---------------------------------------------------------------------------------------------
// StaticAuthorizer
// ---------------------------------------------------------------------------------------------

/// One `observe_tool_hints` report: server, tool, `readOnlyHint`, `destructiveHint`.
pub type ObservedHints = (String, String, Option<bool>, Option<bool>);

/// Maps bearer strings to pre-built chains and decides purely from
/// `chain.effective_capabilities().permits(call)`. Every decision is recorded.
///
/// Without [`with_catalog`](Self::with_catalog) every tool counts as catalogued
/// ([`Authorizer::knows_tool`] is always true), so the proxy's `require_listed_tools` check
/// never refuses anything; with a catalog, only the listed `(server, tool)` pairs are known.
///
/// Results the proxy reports ([`Authorizer::record_result`]) are kept
/// ([`recorded_results`](Self::recorded_results)) and can be made to fail
/// ([`fail_results`](Self::fail_results)); tool annotations are kept too
/// ([`observed_hints`](Self::observed_hints)), and so are new sessions
/// ([`recorded_sessions`](Self::recorded_sessions)), the ends of listen streams
/// ([`stream_ends`](Self::stream_ends)) and suppressed records
/// ([`suppressed_records`](Self::suppressed_records)). Rejection records can be made to fail
/// ([`fail_rejections`](Self::fail_rejections)).
#[derive(Default)]
pub struct StaticAuthorizer {
    chains: HashMap<String, DelegationChain>,
    /// Bearer -> the lease reason `check_active` gives for it.
    revoked: Arc<Mutex<HashMap<String, &'static str>>>,
    stream_ends: Arc<Mutex<Vec<crate::guard::StreamEndCause>>>,
    suppressed: Arc<Mutex<Vec<(String, crate::guard::StreamEndCause)>>>,
    decisions: Arc<Mutex<Vec<DecisionRecord>>>,
    catalog: Option<std::collections::HashSet<(String, String)>>,
    results: Arc<Mutex<Vec<RecordedResult>>>,
    fail_results: Arc<std::sync::atomic::AtomicBool>,
    room: Option<Arc<tokio::sync::Semaphore>>,
    rooms_held: Arc<Mutex<Vec<bool>>>,
    message_rooms: Arc<Mutex<Option<Vec<crate::auth::Room>>>>,
    rejections_take: Arc<Mutex<std::time::Duration>>,
    hints: Arc<Mutex<Vec<ObservedHints>>>,
    ask_for: std::collections::HashSet<String>,
    contexts: Arc<Mutex<Vec<crate::auth::CallContext>>>,
    sessions: Arc<Mutex<Vec<RecordedSession>>>,
    fail_rejections: Arc<std::sync::atomic::AtomicBool>,
    rejection_attempts: Arc<std::sync::atomic::AtomicUsize>,
    hidden: std::collections::HashSet<String>,
    screens: Arc<Mutex<Vec<Vec<String>>>>,
    credential_echoes: Arc<std::sync::atomic::AtomicUsize>,
    /// Responses dropped on a `POST` answer and on the listen stream.
    dropped_responses: Arc<Mutex<(usize, usize, usize)>>,
    /// A bearer whose lease is revoked right after the next call of its chain is allowed.
    revoke_after_allow: Arc<Mutex<Option<String>>>,
    /// `recheck_allowed` answers no denial at all for a dead chain.
    no_recheck_denials: Arc<std::sync::atomic::AtomicBool>,
    /// [`Authorizer::rechecks_after_append`] answers this.
    rechecks_after_append: bool,
    messages: Arc<Mutex<Vec<RecordedMessage>>>,
    /// Methods whose messages [`Authorizer::record_upstream_message`] fails to record.
    fail_messages: Arc<Mutex<std::collections::HashSet<String>>>,
    /// Kinds reported through [`Authorizer::observe_upstream_request_refused`], in order.
    refused_requests: Arc<Mutex<Vec<crate::auth::UpstreamRequestKind>>>,
    /// Messages counted through [`Authorizer::observe_malformed_messages`].
    malformed_messages: Arc<std::sync::atomic::AtomicUsize>,
    /// Calls of [`Authorizer::check_active`].
    active_checks: tokio::sync::watch::Sender<usize>,
}

/// A message reported through [`Authorizer::record_upstream_message`] to a
/// [`StaticAuthorizer`].
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedMessage {
    /// The message as its record names it (its `tool` is the method).
    pub message: attenuo_core::ResultCall,
    /// The value recorded: the message's `params`, or the whole message.
    pub value: Value,
}

/// A session reported through [`Authorizer::record_session`] to a [`StaticAuthorizer`]:
/// the root lease of the chain, the server and the session digest.
pub type RecordedSession = (attenuo_core::LeaseId, String, String);

/// A result reported through [`Authorizer::record_result`] to a [`StaticAuthorizer`].
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedResult {
    /// The call the result answers, as its record names it.
    pub call: attenuo_core::ResultCall,
    /// The id of the call's decision record.
    pub decision_id: uuid::Uuid,
    /// The upstream's `result` member.
    pub result: Value,
    /// Whether the result had `isError: true`.
    pub is_error: bool,
}

impl StaticAuthorizer {
    /// The reason of an allowed call.
    pub const REASON_ALLOW: &'static str = "capability_allow";
    /// The reason of a call the chain's capabilities do not permit.
    pub const REASON_DENY: &'static str = "capability_denied";

    /// An authorizer that knows no bearer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolve `bearer` to `chain`.
    pub fn with_chain(mut self, bearer: impl Into<String>, chain: DelegationChain) -> Self {
        self.chains.insert(bearer.into(), chain);
        self
    }

    /// Know only these `(server, tool)` pairs ([`Authorizer::knows_tool`]).
    pub fn with_catalog<'a>(mut self, tools: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        self.catalog = Some(
            tools
                .into_iter()
                .map(|(s, t)| (s.to_owned(), t.to_owned()))
                .collect(),
        );
        self
    }

    /// Resolve `bearer` to `chain`, in place.
    pub fn insert(&mut self, bearer: impl Into<String>, chain: DelegationChain) {
        self.chains.insert(bearer.into(), chain);
    }

    /// Answer `true` from [`Authorizer::rechecks_after_append`], as the server's authorizer
    /// does: the proxy then forwards a lone allowed call without another lease check, unless
    /// something came after the decision.
    pub fn with_rechecks_after_append(mut self) -> Self {
        self.rechecks_after_append = true;
        self
    }

    /// Mark a bearer's lease revoked: `check_active` fails for it from now on, and so does
    /// `authorize` (reason `lease_revoked`), like the real pipeline.
    pub fn revoke(&self, bearer: &str) {
        self.lapse(bearer, "lease_revoked");
    }

    /// Mark a bearer's lease expired: like [`revoke`](Self::revoke), with reason
    /// `lease_expired`.
    pub fn expire_lease(&self, bearer: &str) {
        self.lapse(bearer, "lease_expired");
    }

    /// With `on`, [`Authorizer::recheck_allowed`] answers a dead chain with no denial at all,
    /// fewer than the calls it was given, like a faulty authorizer; the proxy must still stop
    /// every call and name a real record.
    pub fn answer_no_recheck_denials(&self, on: bool) {
        self.no_recheck_denials
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    /// Revoke `bearer`'s lease right after the next call of its chain is allowed: that call
    /// is answered as allowed, and the lease is revoked from then on. Like a revocation that
    /// commits after an authorizer checked the leases and wrote its allow, before the proxy
    /// forwards the call (ADR-0037 section 11).
    pub fn revoke_after_next_allow(&self, bearer: &str) {
        *self
            .revoke_after_allow
            .lock()
            .expect("revoke_after_allow mutex") = Some(bearer.to_owned());
    }

    fn lapse(&self, bearer: &str, reason: &'static str) {
        self.revoked
            .lock()
            .expect("revoked mutex")
            .insert(bearer.to_owned(), reason);
    }

    /// The lease reason of `chain`, when a bearer of it was revoked or expired.
    fn lapsed(&self, chain: &DelegationChain) -> Option<&'static str> {
        let revoked = self.revoked.lock().expect("revoked mutex");
        self.chains
            .iter()
            .filter(|(_, c)| *c == chain)
            .find_map(|(bearer, _)| revoked.get(bearer).copied())
    }

    /// Every listen-stream end reported through [`Authorizer::observe_stream_end`], in order.
    pub fn stream_ends(&self) -> Vec<crate::guard::StreamEndCause> {
        self.stream_ends.lock().expect("stream ends mutex").clone()
    }

    /// Every suppressed record reported through [`Authorizer::observe_record_suppressed`],
    /// as `(tool, reason)`, in order.
    pub fn suppressed_records(&self) -> Vec<(String, crate::guard::StreamEndCause)> {
        self.suppressed.lock().expect("suppressed mutex").clone()
    }

    /// How many upstream answers the proxy withheld for holding the upstream's credential
    /// ([`Authorizer::observe_upstream_credential_echo`]).
    pub fn credential_echoes(&self) -> usize {
        self.credential_echoes
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The kinds of the upstream requests the proxy refused, in order
    /// ([`Authorizer::observe_upstream_request_refused`]).
    pub fn refused_requests(&self) -> Vec<crate::auth::UpstreamRequestKind> {
        self.refused_requests
            .lock()
            .expect("refused requests mutex")
            .clone()
    }

    /// How many client messages the proxy refused as not well-formed JSON-RPC
    /// ([`Authorizer::observe_malformed_messages`]).
    pub fn malformed_messages(&self) -> usize {
        self.malformed_messages
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many responses the proxy dropped for answering no request it knows of, on `POST`
    /// answers and on the listen stream ([`Authorizer::observe_dropped_responses`]).
    pub fn dropped_responses(&self) -> (usize, usize) {
        let d = *self.dropped_responses.lock().expect("dropped mutex");
        (d.0, d.1)
    }

    /// How many upstream values the proxy dropped in the answer to a `DELETE` or an error
    /// answer to a `GET` ([`crate::auth::DroppedResponsesOn::Other`]).
    pub fn dropped_other_responses(&self) -> usize {
        self.dropped_responses.lock().expect("dropped mutex").2
    }

    /// Every decision recorded so far, in order.
    pub fn decisions(&self) -> Vec<DecisionRecord> {
        self.decisions.lock().expect("decisions mutex").clone()
    }

    /// Wait until [`Authorizer::check_active`] was called `n` more times, by any request or
    /// stream.
    pub async fn wait_for_active_checks(&self, n: usize) {
        let mut checks = self.active_checks.subscribe();
        let until = *checks.borrow() + n;
        // The sender is in `self`, so it is not gone.
        let _ = checks.wait_for(|made| *made >= until).await;
    }

    /// Deny calls to `tool` (any server) that the capabilities permit with reason
    /// `approval_required`, as an `@obligation("approval")` forbid would. The decision carries
    /// an approval ticket whose id is the decision id and which expires 120 s later.
    pub fn with_approval_required(mut self, tool: &str) -> Self {
        self.ask_for.insert(tool.to_owned());
        self
    }

    /// The [`CallContext`](crate::auth::CallContext) of every decision made through
    /// [`Authorizer::authorize_with`], in order.
    pub fn contexts(&self) -> Vec<crate::auth::CallContext> {
        self.contexts.lock().expect("contexts mutex").clone()
    }

    /// Every result reported through [`Authorizer::record_result`], in order (failed ones
    /// included).
    pub fn recorded_results(&self) -> Vec<RecordedResult> {
        self.results.lock().expect("results mutex").clone()
    }

    /// Every message reported through [`Authorizer::record_upstream_message`], in order
    /// (failed ones included).
    pub fn recorded_messages(&self) -> Vec<RecordedMessage> {
        self.messages.lock().expect("messages mutex").clone()
    }

    /// Make [`Authorizer::record_upstream_message`] fail with `label_error` for messages whose
    /// method is `method` (`fail`), or succeed again.
    pub fn fail_messages(&self, method: &str, fail: bool) {
        let mut failing = self.fail_messages.lock().expect("fail messages mutex");
        if fail {
            failing.insert(method.to_owned());
        } else {
            failing.remove(method);
        }
    }

    /// Have room for the messages of streams only as far as `places` has permits
    /// ([`Authorizer::room_to_record`]).
    pub fn with_room(mut self, places: Arc<tokio::sync::Semaphore>) -> Self {
        self.room = Some(places);
        self
    }

    /// For each result and message reported, in order: did it have the room of its stream?
    pub fn rooms_held(&self) -> Vec<bool> {
        self.rooms_held.lock().expect("rooms mutex").clone()
    }

    fn note_room(&self) {
        let has = crate::auth::Room::current().is_some();
        self.rooms_held.lock().expect("rooms mutex").push(has);
        let mut kept = self.message_rooms.lock().expect("message rooms mutex");
        if let Some(kept) = kept.as_mut() {
            kept.extend(crate::auth::Room::of_message());
        }
    }

    /// With `on`, keep the room in memory of each message recorded, as a record does that is
    /// not written yet; without, let all of them go.
    pub fn keep_message_rooms(&self, on: bool) {
        *self.message_rooms.lock().expect("message rooms mutex") = on.then(Vec::new);
    }

    /// Make [`Authorizer::record_rejection_checked`] take so long.
    pub fn slow_rejections(&self, time: std::time::Duration) {
        *self.rejections_take.lock().expect("rejections mutex") = time;
    }

    /// Make [`Authorizer::record_result`] fail with `label_error` (or succeed again).
    pub fn fail_results(&self, fail: bool) {
        self.fail_results
            .store(fail, std::sync::atomic::Ordering::SeqCst);
    }

    /// Make [`Authorizer::record_rejection_checked`] fail (`true`) as a failed audit append
    /// would: nothing is recorded and it returns `None`; or succeed again (`false`).
    /// [`Authorizer::record_rejection`] is unaffected.
    pub fn fail_rejections(&self, fail: bool) {
        self.fail_rejections
            .store(fail, std::sync::atomic::Ordering::SeqCst);
    }

    /// How many times [`Authorizer::record_rejection_checked`] was called, failed or not.
    pub fn rejection_attempts(&self) -> usize {
        self.rejection_attempts
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Every session reported through [`Authorizer::record_session`], in order.
    pub fn recorded_sessions(&self) -> Vec<RecordedSession> {
        self.sessions.lock().expect("sessions mutex").clone()
    }

    /// Hide these tool names (any server) from [`Authorizer::screen_tools`], as a list screen
    /// that found no call could use them would.
    pub fn with_hidden_tools(mut self, tools: &[&str]) -> Self {
        self.hidden = tools.iter().map(|t| t.to_string()).collect();
        self
    }

    /// The names of every [`Authorizer::screen_tools`] call, in order.
    pub fn screens(&self) -> Vec<Vec<String>> {
        self.screens.lock().expect("screens mutex").clone()
    }

    /// Every tool annotation reported through [`Authorizer::observe_tool_hints`], as
    /// `(server, tool, readOnlyHint, destructiveHint)`.
    pub fn observed_hints(&self) -> Vec<ObservedHints> {
        self.hints.lock().expect("hints mutex").clone()
    }
}

impl StaticAuthorizer {
    /// A denial per call with its own record that names the allow, as the server's authorizer
    /// answers.
    fn record_stops(
        &self,
        chain: &DelegationChain,
        allowed: &[(ToolCall, uuid::Uuid)],
        reason: &str,
    ) -> Vec<AuthDecision> {
        let stop = |(call, allow): &(ToolCall, uuid::Uuid)| {
            let now = OffsetDateTime::now_utc();
            let deny = attenuo_core::Decision::Deny;
            let mut record = DecisionRecord::new(now, deny, reason, chain, call, vec![]);
            record.decision_id = Some(*allow);
            let decision = AuthDecision::deny(reason, record.id);
            self.decisions.lock().expect("decisions mutex").push(record);
            decision
        };
        allowed.iter().map(stop).collect()
    }
}

#[async_trait]
impl Authorizer for StaticAuthorizer {
    async fn authenticate(
        &self,
        bearer: &str,
        now: OffsetDateTime,
    ) -> Result<DelegationChain, AuthError> {
        let chain = self
            .chains
            .get(bearer)
            .ok_or_else(|| AuthError::InvalidToken("unknown token".into()))?;
        chain
            .validate_at(now, attenuo_core::chain::DEFAULT_MAX_DEPTH)
            .map_err(|e| match e {
                attenuo_core::ChainError::HopExpired { .. } => AuthError::TokenExpired,
                other => AuthError::InvalidToken(other.to_string()),
            })?;
        Ok(chain.clone())
    }

    async fn check_active(
        &self,
        chain: &DelegationChain,
        _now: OffsetDateTime,
    ) -> Result<(), AuthError> {
        self.active_checks.send_modify(|made| *made += 1);
        if let Some(reason) = self.lapsed(chain) {
            Err(AuthError::LeaseInactive(reason.into()))
        } else {
            Ok(())
        }
    }

    fn rechecks_after_append(&self) -> bool {
        self.rechecks_after_append
    }

    async fn recheck_allowed(
        &self,
        chain: &DelegationChain,
        allowed: &[(ToolCall, uuid::Uuid)],
        _now: OffsetDateTime,
    ) -> Result<(), Vec<AuthDecision>> {
        let Some(reason) = self.lapsed(chain) else {
            return Ok(());
        };
        if self
            .no_recheck_denials
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(Vec::new());
        }
        Err(self.record_stops(chain, allowed, reason))
    }

    async fn stop_allowed(
        &self,
        chain: &DelegationChain,
        allowed: &[(ToolCall, uuid::Uuid)],
        reason: &'static str,
        _why: &'static str,
        _now: OffsetDateTime,
    ) -> Vec<AuthDecision> {
        self.record_stops(chain, allowed, reason)
    }

    async fn authorize(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        now: OffsetDateTime,
    ) -> AuthDecision {
        let lapsed = self.lapsed(chain);
        let revoked = lapsed.is_some();
        let allowed = !revoked
            && chain
                .effective_capabilities()
                .map(|caps| caps.permits(call))
                .unwrap_or(false);
        let (decision, reason) = if allowed && self.ask_for.contains(&call.tool) {
            (
                attenuo_core::Decision::Deny,
                crate::auth::REASON_APPROVAL_REQUIRED,
            )
        } else if allowed {
            (attenuo_core::Decision::Allow, Self::REASON_ALLOW)
        } else if let Some(reason) = lapsed {
            (attenuo_core::Decision::Deny, reason)
        } else {
            (attenuo_core::Decision::Deny, Self::REASON_DENY)
        };
        let record = DecisionRecord::new(now, decision.clone(), reason, chain, call, vec![]);
        let id = record.id;
        self.decisions.lock().expect("decisions mutex").push(record);
        if decision == attenuo_core::Decision::Allow {
            let mut pending = self
                .revoke_after_allow
                .lock()
                .expect("revoke_after_allow mutex");
            if let Some(bearer) = pending.take_if(|b| self.chains.get(b.as_str()) == Some(chain)) {
                self.revoke(&bearer);
            }
        }
        // An approval ticket for `approval_required`, as the server would store one: the
        // approval id is the decision id here, so tests can predict it.
        let approval = (reason == crate::auth::REASON_APPROVAL_REQUIRED).then(|| {
            crate::auth::ApprovalTicket {
                approval_id: id,
                expires_at: now + time::Duration::seconds(120),
            }
        });
        AuthDecision {
            decision,
            reason: reason.into(),
            decision_id: id,
            approval,
            limit: None,
            untrusted_args: None,
            untrusted_args_left_out: 0,
            index_incomplete: false,
            usage: None,
            declined: None,
        }
    }

    async fn authorize_with(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        ctx: &crate::auth::CallContext,
        now: OffsetDateTime,
    ) -> AuthDecision {
        self.contexts
            .lock()
            .expect("contexts mutex")
            .push(ctx.clone());
        self.authorize(chain, call, now).await
    }

    async fn screen_tools(
        &self,
        _chain: &DelegationChain,
        _server: &str,
        tools: &[String],
    ) -> Vec<bool> {
        self.screens
            .lock()
            .expect("screens mutex")
            .push(tools.to_vec());
        tools.iter().map(|t| !self.hidden.contains(t)).collect()
    }

    fn knows_tool(&self, server: &str, tool: &str) -> bool {
        self.catalog
            .as_ref()
            .is_none_or(|c| c.contains(&(server.to_owned(), tool.to_owned())))
    }

    async fn record_rejection(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        reason: &str,
        now: OffsetDateTime,
    ) -> uuid::Uuid {
        let record = DecisionRecord::new(
            now,
            attenuo_core::Decision::Deny,
            reason,
            chain,
            call,
            vec![],
        );
        let id = record.id;
        self.decisions.lock().expect("decisions mutex").push(record);
        id
    }

    async fn record_rejection_checked(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        reason: &str,
        now: OffsetDateTime,
    ) -> Option<uuid::Uuid> {
        self.rejection_attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let time = *self.rejections_take.lock().expect("rejections mutex");
        if !time.is_zero() {
            tokio::time::sleep(time).await;
        }
        if self
            .fail_rejections
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return None;
        }
        Some(self.record_rejection(chain, call, reason, now).await)
    }

    async fn record_session(
        &self,
        chain: &DelegationChain,
        server: &str,
        session_digest: &str,
        _now: OffsetDateTime,
    ) {
        let root = chain
            .hops
            .first()
            .map_or_else(|| attenuo_core::LeaseId::new(""), |h| h.lease.clone());
        self.sessions.lock().expect("sessions mutex").push((
            root,
            server.to_owned(),
            session_digest.to_owned(),
        ));
    }

    async fn room_to_record(&self) -> Option<crate::auth::Room> {
        let places = Arc::clone(self.room.as_ref()?);
        let place = places.acquire_owned().await;
        Some(crate::auth::Room::new(place))
    }

    async fn record_result(
        &self,
        call: &attenuo_core::ResultCall,
        decision_id: uuid::Uuid,
        result: &Arc<Value>,
        is_error: bool,
        _now: OffsetDateTime,
    ) -> Result<(), String> {
        self.note_room();
        self.results
            .lock()
            .expect("results mutex")
            .push(RecordedResult {
                call: call.clone(),
                decision_id,
                result: Value::clone(result),
                is_error,
            });
        if self.fail_results.load(std::sync::atomic::Ordering::SeqCst) {
            Err(crate::auth::REASON_LABEL_ERROR.to_owned())
        } else {
            Ok(())
        }
    }

    async fn record_upstream_message(
        &self,
        message: &attenuo_core::ResultCall,
        value: &Arc<Value>,
        _now: OffsetDateTime,
    ) -> Result<(), String> {
        self.note_room();
        self.messages
            .lock()
            .expect("messages mutex")
            .push(RecordedMessage {
                message: message.clone(),
                value: Value::clone(value),
            });
        let failing = self.fail_messages.lock().expect("fail messages mutex");
        if failing.contains(&message.tool) {
            Err(crate::auth::REASON_LABEL_ERROR.to_owned())
        } else {
            Ok(())
        }
    }

    fn observe_tool_hints(
        &self,
        server: &str,
        tool: &str,
        read_only_hint: Option<bool>,
        destructive_hint: Option<bool>,
    ) {
        self.hints.lock().expect("hints mutex").push((
            server.to_owned(),
            tool.to_owned(),
            read_only_hint,
            destructive_hint,
        ));
    }

    fn observe_stream_end(&self, cause: crate::guard::StreamEndCause) {
        self.stream_ends
            .lock()
            .expect("stream ends mutex")
            .push(cause);
    }

    fn observe_record_suppressed(&self, tool: &'static str, reason: crate::guard::StreamEndCause) {
        self.suppressed
            .lock()
            .expect("suppressed mutex")
            .push((tool.to_owned(), reason));
    }

    fn observe_dropped_responses(&self, on: crate::auth::DroppedResponsesOn, n: usize) {
        let mut d = self.dropped_responses.lock().expect("dropped mutex");
        match on {
            crate::auth::DroppedResponsesOn::Post => d.0 += n,
            crate::auth::DroppedResponsesOn::Listen => d.1 += n,
            crate::auth::DroppedResponsesOn::Other => d.2 += n,
        }
    }

    fn observe_upstream_credential_echo(&self) {
        self.credential_echoes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    fn observe_upstream_request_refused(&self, kind: crate::auth::UpstreamRequestKind) {
        self.refused_requests
            .lock()
            .expect("refused requests mutex")
            .push(kind);
    }

    fn observe_malformed_messages(&self, n: usize) {
        self.malformed_messages
            .fetch_add(n, std::sync::atomic::Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------------------------------------
// Chain builders
// ---------------------------------------------------------------------------------------------

/// A user `subject` at `https://idp.test`, authenticated now, with no attributes.
pub fn test_user(subject: &str) -> OriginatingUser {
    OriginatingUser {
        subject: subject.into(),
        issuer: "https://idp.test".into(),
        authenticated_at: OffsetDateTime::now_utc(),
        attributes: BTreeMap::new(),
    }
}

/// A single-hop chain for `agent` on behalf of `subject`, valid for one hour from now.
pub fn test_chain(
    subject: &str,
    agent: &str,
    caps: impl IntoIterator<Item = Capability>,
) -> DelegationChain {
    DelegationChain::root(
        test_user(subject),
        AgentId::new(agent),
        CapabilitySet::from_iter(caps),
        OffsetDateTime::now_utc(),
        Duration::hours(1),
        LeaseId::new(format!("lease-{agent}")),
    )
    .expect("valid test chain")
}

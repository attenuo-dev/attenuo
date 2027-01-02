//! The axum router: authentication, `tools/call` interception, list-result filtering
//! (`tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`), and transparent
//! forwarding of everything else.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_core::media::{media_of, Media};
use attenuo_core::{chain_id_of, CapabilitySet, ChainNames, Clock, DelegationChain, ToolCall};
use axum::body::{Body, Bytes};
use axum::extract::{FromRequestParts, OriginalUri, Path, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use futures_util::StreamExt;
use serde_json::Value;
use time::OffsetDateTime;
use tower_http::trace::TraceLayer;
use tracing::Instrument;
use uuid::Uuid;

use crate::answer_room::{self, AnswerRoom, Meter, NoStream, Principal, StreamPlace, TooDear};
use crate::auth::{
    AuthDecision, AuthError, Authenticated, Authorizer, CallContext, ClientCertThumbprint,
    DroppedResponsesOn, RequestAuth, META_APPROVAL_KEY, REASON_APPROVAL_REQUIRED,
};
use crate::config::{ProxyConfig, SharedBodyRoom};
use crate::filter::{list_kinds_by_shape, same_id, ListFilter, ListKind};
use crate::guard::{disown_stream, disown_stream_end, StreamEndCause, StreamGuard};
use crate::jsonrpc::{
    self, approval_required_response, attenuo_error, denied_response, denied_response_with, id_of,
    is_passthrough_method, is_request, method_of, CODE_INVALID_PARAMS, CODE_INVALID_REQUEST,
    CODE_PARSE_ERROR, CODE_TOO_MANY, CODE_UNAUTHORIZED, CODE_UNAVAILABLE, CODE_UNKNOWN_SERVER,
    CODE_UPSTREAM, CODE_URL_ELICITATION_REQUIRED,
};
use crate::label::{
    chain_names_too_long, client_envelope_problem, is_labelled_method, label_stream,
    strip_to_envelope, AwaitedCall, AwaitedResults, BodyAnswers, Forwarded, Hold, IdRefused,
    Labeller, MessageOrigin, PendingResult, ResultScope, MAX_AWAITED_CHAIN_BYTES,
    MAX_AWAITED_RESULTS_PER_SESSION, MAX_REQUEST_ID_BYTES,
};
use crate::listed::ListedTools;
use crate::log_window::{bounded_warn, LogWindow};
use crate::records::{Admission, RecordWindow};
use crate::relay;
use crate::request_body::{self, BodyCaller, BodyLimits, BodyRefused, ReadBody, Values};
use crate::screen::{screen_body, screen_stream, ListFilterMode, StreamScreen};
use crate::session::{
    session_digest, session_tag, BindOutcome, SessionCheck, SessionOwner, SessionRegistry,
};
use crate::stage::Stage;
use crate::traceparent::{otel_int, TraceParent, OTEL_TARGET, TRACEPARENT_HEADER};
use crate::user_credential::{SignIn, UserCredentialError};
use upstream::{Caller, ConfiguredCredential, Sender, Upstream};
use upstream_requests::UpstreamRequests;

pub(crate) mod ext_authz;
mod resource_gate;
mod upstream;
pub(crate) mod upstream_requests;

/// Response header carrying the decision record id(s) of every `tools/call` in the request,
/// comma separated in request order.
pub const DECISION_ID_HEADER: &str = "x-attenuo-decision-id";

/// Reason code (audit and JSON-RPC `data.reason`) for a request carrying an `Mcp-Session-Id`
/// bound to another principal (SR-11).
pub const REASON_SESSION_MISMATCH: &str = "session_mismatch";

/// Reason code for a `tools/call` whose name is not a valid tool name
/// ([`attenuo_core::names`]; SR-25).
pub const REASON_INVALID_NAME: &str = "invalid_name";

/// Reason code (JSON-RPC `data.reason`, HTTP 503) when a response would bind a new session but
/// every slot of the session registry holds a live binding (SR-36).
pub const REASON_SESSION_REGISTRY_FULL: &str = "session_registry_full";

/// Reason code (JSON-RPC `data.reason`, HTTP 429) when a response would bind a new session but
/// the caller's principal (root lease) already holds `max_sessions_per_principal` live
/// bindings at that upstream (SR-49).
pub const REASON_TOO_MANY_SESSIONS: &str = "too_many_sessions";

/// Reason code (JSON-RPC `data.reason`, HTTP 429) of a request whose answer could be one more
/// stream when the caller's principal (root lease) has as many open, or calls in progress, as
/// it may ([`crate::ProxyConfig::max_streams_per_principal`]). Nothing was decided or sent.
pub const REASON_TOO_MANY_STREAMS: &str = "too_many_streams";

/// How long the proxy waits for the upstream to acknowledge the `DELETE` of a session it
/// refused to bind (SR-49).
const UPSTREAM_DELETE_TIMEOUT: Duration = Duration::from_secs(5);

/// Reason code (JSON-RPC `data.reason`, HTTP 429) of a request sent with a session id while
/// its agent, session, run or upstream, or the proxy, awaits as many answers as it may ([`crate::label::MAX_AWAITED_RESULTS_PER_AGENT`] and the other bounds).
/// A request awaited while its `POST` is open is never dropped to make room, so the new one is
/// refused. A token whose lease is not live gets the lease refusal instead.
pub const REASON_TOO_MANY_AWAITED: &str = "too_many_awaited";

/// `data.code` of a call sent with a session id whose token's delegation chain names more
/// than [`crate::label::MAX_AWAITED_CHAIN_BYTES`] (the run, the user, and the agent and lease
/// of each hop, as JSON): its entry would keep them while its answer is awaited. `400`, and
/// refused so whenever the call is sent with that token: not a reason to retry.
pub const REASON_CHAIN_TOO_LONG: &str = "chain_too_long";

/// The most messages one JSON-RPC batch from a client may hold. Batches are in MCP revision
/// 2025-03-26 only (2025-06-18 removed them) and that revision sets no bound; this one is the
/// most requests a batch may have awaited at once
/// ([`crate::label::MAX_AWAITED_RESULTS_PER_SESSION`]), so a batch an upstream could answer
/// whole is never refused. A longer batch is refused whole with [`REASON_BATCH_TOO_LARGE`].
pub const MAX_BATCH_MESSAGES: usize = crate::label::MAX_AWAITED_RESULTS_PER_SESSION;

/// `data.code` of a client batch of more than [`MAX_BATCH_MESSAGES`] messages: `400`,
/// JSON-RPC `-32600`, a null id. Nothing of the batch is screened, decided or forwarded.
pub const REASON_BATCH_TOO_LARGE: &str = "batch_too_large";

/// Reason code (HTTP 503, JSON-RPC `-32006`) of a long request body for which the callers'
/// shared room has no place left now ([`crate::request_body`]).
pub const REASON_OVERLOADED: &str = "overloaded";

/// Reason code (HTTP 413) for a request body over `max_request_body_bytes` or
/// `max_request_body_values` (SR-36).
pub const REASON_REQUEST_TOO_LARGE: &str = "request_too_large";

/// Reason code (HTTP 502) for an upstream body over `max_upstream_body_bytes` (SR-36).
pub const REASON_UPSTREAM_BODY_TOO_LARGE: &str = "upstream_body_too_large";

/// Reason code (HTTP 502, JSON-RPC `data.reason`) when the upstream cannot be reached; the
/// transport error itself is only logged (SR-17).
pub const REASON_UPSTREAM_UNREACHABLE: &str = "upstream_unreachable";

/// Reason code (HTTP 502, JSON-RPC `data.reason`) when the upstream answered `401`, or a `407`
/// reached the proxy as an answer (from the upstream, a reverse proxy in front of it, or a
/// forward proxy before a plain `http://` upstream without a credential; a `407` to the
/// `CONNECT` of an `https://` upstream is a transport error, [`REASON_UPSTREAM_UNREACHABLE`]):
/// the request was refused for the
/// credentials of attenuo's own hop to the upstream (its `[upstreams.credential]`: missing,
/// wrong or expired), not for the agent's attenuo token. The agent gets `502` so that it does
/// not start OAuth discovery against attenuo, or fetch a new attenuo token, which cannot help.
/// The upstream's body and its challenge are not relayed.
pub const REASON_UPSTREAM_AUTH_REFUSED: &str = "upstream_auth_refused";

/// Reason code (HTTP 504, JSON-RPC `data.reason`) when the upstream accepted the request but
/// did not send its response headers, or the rest of a body the proxy buffers, within
/// [`ProxyConfig::upstream_response_timeout`]. Unlike [`REASON_UPSTREAM_UNREACHABLE`] the
/// request was sent, so the upstream may have acted on it: a client should not retry a
/// call with side effects blindly.
pub const REASON_UPSTREAM_TIMEOUT: &str = "upstream_timeout";

/// Reason code (HTTP 502, JSON-RPC `data.reason`) when an upstream answers a `GET` with a
/// success status but not `text/event-stream`. MCP allows only an SSE listen stream or `405`
/// there, and such a body would reach the client without the list filter or result labelling
/// the proxy applies to the listen stream, so it is refused rather than relayed.
pub const REASON_UPSTREAM_NOT_EVENT_STREAM: &str = "upstream_not_event_stream";

/// Reason code for a `tools/call` whose name the upstream never listed and the catalog does not
/// know, with [`ProxyConfig::require_listed_tools`] on (SR-25).
pub const REASON_TOOL_NOT_LISTED: &str = "tool_not_listed";

/// Code (JSON-RPC `data.code`, HTTP 502) when the upstream's answer to a request the proxy must
/// filter or label is not one it can read: a list answer with an unsupported content type or
/// invalid JSON, or a body it cannot label.
pub const REASON_UPSTREAM_INVALID_RESPONSE: &str = "upstream_invalid_response";

/// Reason code recorded on the exported `attenuo.session_gate` span for a session id the
/// proxy does not know (answered `404`, the MCP signal to start a new session).
pub const REASON_SESSION_UNKNOWN: &str = "session_unknown";

/// Reason code (audit `deny`, and JSON-RPC `data.code` of the error the upstream gets) of a
/// `sampling/*` or `elicitation/*` request an upstream sent to the client on its own while its
/// `[[upstreams]]` entry does not allow that kind ([`crate::UpstreamConfig::allow_sampling`],
/// [`crate::UpstreamConfig::allow_elicitation`]). The request is never relayed to the client.
pub const REASON_UPSTREAM_REQUEST_REFUSED: &str = "upstream_request_refused";

/// Reason code (HTTP 403, `-32003`, audit `deny`) of a request to an upstream that takes the
/// user's own credential, from a run whose user its source does not serve
/// ([`crate::UserCredentialSource::user_key`], ADR-0046).
pub const REASON_UPSTREAM_USER_NOT_ELIGIBLE: &str = "upstream_user_not_eligible";

/// Reason code (JSON-RPC `-32042` or `-32005`, audit `deny`) of a request to an upstream the
/// user has to sign in for first ([`crate::UserCredentialError::SignInRequired`], ADR-0046
/// section 8).
pub const REASON_UPSTREAM_SIGN_IN_REQUIRED: &str = "upstream_sign_in_required";

/// Reason code (HTTP 502) when the broker does not give the user a credential for the
/// upstream ([`crate::UserCredentialError::UserRefused`]). Nothing was sent to the upstream.
pub const REASON_UPSTREAM_USER_REFUSED: &str = "upstream_user_refused";

/// Reason code when the user's credential for the upstream cannot be had: HTTP 502 when an
/// operator has to act ([`crate::UserCredentialError::BrokerUnusable`]), HTTP 503 with
/// `Retry-After` when a later request may get one ([`crate::UserCredentialError::Unavailable`]).
/// Nothing was sent to the upstream.
pub const REASON_UPSTREAM_CREDENTIAL_UNAVAILABLE: &str = "upstream_credential_unavailable";

/// Reason code (HTTP 503 with `Retry-After`) when the signer that states who the user is gave
/// no signature ([`crate::UserCredentialError::SignerUnavailable`]). Nothing was sent to the
/// upstream.
pub const REASON_SIGNER_UNAVAILABLE: &str = "signer_unavailable";

/// Reason code (HTTP 503 with `Retry-After`) when the keys that open what is stored for the user
/// cannot be had now ([`crate::UserCredentialError::KeysUnavailable`]). Nothing was sent to the
/// upstream.
pub const REASON_ENCRYPTION_KEY_UNAVAILABLE: &str = "encryption_key_unavailable";

const HEADER_MCP_SESSION_ID: &str = "mcp-session-id";

/// Reason code of a request to an upstream with a credential from a token that holds no
/// capability for that upstream ([`credential_gate`], ADR-0030): the reason a `tools/call`
/// the capabilities do not permit gets from the decision pipeline.
const REASON_CAPABILITY_DENIED: &str = "capability_denied";

/// Request headers forwarded to the upstream. `Authorization` is deliberately absent: the
/// bearer the proxy receives is attenuo's token, not an upstream credential, and an upstream
/// with a configured credential gets that one instead ([`Sender::request`], ADR-0030). So is
/// `Mcp-Session-Id`: the proxy inserts the one value it checked ([`session_id_of`],
/// [`with_session_header`]), never the client's headers as sent (SR-27). `Mcp-Protocol-Version`
/// is not on the list either: it goes to the upstream only as the one value
/// [`protocol_version_of`] accepts ([`upstream_request_headers`]). Nor is `Content-Type`: the
/// body is screened as UTF-8 JSON and sent re-encoded, so it goes out as `application/json`
/// and never with the client's `charset`, which could make the upstream decode another call
/// than the one decided. Every other header of the client is dropped.
const FORWARD_REQUEST_HEADERS: &[&str] = &["accept", "last-event-id"];

const HEADER_MCP_PROTOCOL_VERSION: &str = "mcp-protocol-version";

/// Upstream response headers forwarded back to the client. `Content-Length` and hop-by-hop
/// headers are recomputed by the server. Never `WWW-Authenticate`: the agent authenticates to
/// attenuo, not to the upstream, and a challenge from the upstream could send it to a
/// `resource_metadata` document, and an authorization server, of the upstream's choosing
/// (ADR-0031). An upstream's `401` does not reach the agent at all: it gets `502`
/// [`REASON_UPSTREAM_AUTH_REFUSED`] ([`upstream_auth_refused`]).
const FORWARD_RESPONSE_HEADERS: &[&str] = &[
    "content-type",
    HEADER_MCP_SESSION_ID,
    HEADER_MCP_PROTOCOL_VERSION,
    "cache-control",
];

/// The answer that replaces an upstream response holding its own secret
/// ([`secret_echo_error`], HTTP 502), logged and counted ([`report_secret_echo`]).
fn secret_echo_response(server: &str, authorizer: &dyn Authorizer) -> Response {
    report_secret_echo(server, authorizer);
    json_response(StatusCode::BAD_GATEWAY, &secret_echo_error())
}

/// Read the body of a `DELETE` or of an error answer to a `GET` whole, at most
/// `max_upstream_body_bytes` by `deadline`: a JSON one (to drop the responses in it,
/// [`answer_free`]), or any from an upstream with a credential, which is searched for the
/// secret (ADR-0030, [`Sender::echoes_secret_in_whole_body`]) and replaced by the `502` of
/// [`secret_echo_response`] when it holds it. JSON that does not parse is dropped, the status
/// kept; an SSE body is relayed as every SSE body is ([`sse_events`]); a body of any other
/// media type is dropped, the status kept.
async fn buffer_scanned(
    state: &AppState,
    sender: &Sender,
    server: &str,
    chain: &DelegationChain,
    resp: reqwest::Response,
    deadline: tokio::time::Instant,
    origin: &MessageOrigin,
) -> Response {
    let status = resp.status();
    let headers = resp.headers().clone();
    let values = match media_of_headers(&headers) {
        Media::EventStream => Values::of_events(),
        Media::Json | Media::Other => Values::default(),
    };
    let mut meter = state.meter(chain, values);
    let read = read_upstream_body(resp, state.max_upstream_body, deadline, &mut meter);
    let bytes = match read.await {
        Ok(b) => b,
        Err(UpstreamBodyError::TooLarge) => {
            return upstream_body_too_large(state.max_upstream_body)
        }
        Err(UpstreamBodyError::Failed(f)) => return upstream_error(f),
    };
    if sender.echoes_secret_in_whole_body(&bytes) {
        return secret_echo_response(server, state.authorizer.as_ref());
    }
    match media_of_headers(&headers) {
        Media::EventStream => {
            // Read whole, then relayed as every SSE body is ([`sse_events`]).
            let events = sse_events(
                futures_util::stream::iter([Ok::<_, std::io::Error>(bytes)]),
                state.max_upstream_body,
                None,
                Some(answer_free(state.authorizer.clone(), state.logs.clone())),
            );
            let labeller = origin_labeller(state, origin).holding(meter.held());
            let events = label_stream(events, labeller);
            let body = Body::from_stream(events);
            // The whole body took its places, and holds them until the last event is taken.
            let body = relay::parts(body, meter.held(), state.response_timeout);
            build_response(status, &headers, body)
        }
        Media::Json if !bytes.is_empty() => {
            let parsed = serde_json::from_slice::<Value>(&bytes);
            drop(bytes);
            let mut value = match parsed {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(
                        error = ?e.to_string(),
                        status = %status,
                        "upstream JSON body that does not parse dropped"
                    );
                    return build_response(status, &headers, Body::empty());
                }
            };
            answer_free(state.authorizer.clone(), state.logs.clone())(&mut value);
            if !value.is_null() {
                let labeller = origin_labeller(state, origin).holding(meter.held());
                labeller.label_value(&mut value).await;
            }
            if value.is_null() {
                return build_response(status, &headers, Body::empty());
            }
            let body = serde_json::to_vec(&value).unwrap_or_default();
            drop(value);
            let body = relay::whole(body, meter.held(), state.response_timeout);
            build_response(status, &headers, body)
        }
        // Empty, or of another media type: the proxy can label nothing in it, so nothing of
        // it is relayed but the status.
        _ => {
            if !bytes.is_empty() {
                tracing::warn!(
                    status = %status,
                    "upstream body of another media type to a DELETE or a GET error dropped"
                );
            }
            build_response(status, &headers, Body::empty())
        }
    }
}

/// Who gets what upstream `server` sends on its own in the body of a request authenticated as
/// `who` and sent by `sender`, in session `session_id` with protocol version `version`, and how
/// the requests of its own that the upstream may not send are refused ([`UpstreamRequests`]). `names` are the
/// names of `who`'s chain when already worked out.
fn message_origin(
    state: &AppState,
    sender: &Sender,
    server: &str,
    names: Option<Arc<ChainNames>>,
    session_id: Option<&str>,
    version: Option<&HeaderValue>,
    who: &Authenticated,
) -> MessageOrigin {
    let names = names.unwrap_or_else(|| Arc::new(ChainNames::of(&who.chain)));
    let requests = UpstreamRequests::new(state, sender, server, who, session_id, version);
    MessageOrigin::new(server, names, session_id, who, Arc::new(requests))
}

/// The labeller of a body that answers no request (the answer to a `DELETE`, an error answer
/// to a `GET`): it records only the messages the upstream sends on its own, for `origin`, and
/// drops the errors with a null or missing id ([`Labeller::dropping_errors_without_id`]).
fn origin_labeller(state: &AppState, origin: &MessageOrigin) -> Labeller {
    let none = Arc::new(BodyAnswers::post(Vec::new(), Vec::new(), Vec::new()));
    Labeller::new(state.authorizer.clone(), none)
        .with_origin(origin.clone())
        .dropping_errors_without_id()
}

/// The filter of a body that answers no request: the answer to a `DELETE`, or an error
/// answer to a `GET`. Every response in it with a non-null id is dropped and counted
/// ([`BodyAnswers::admit`]), the stream-end shape disowned. An error with a null or missing id
/// is left for the labeller ([`origin_labeller`]), which drops it.
fn answer_free(
    authorizer: Arc<dyn Authorizer>,
    logs: Arc<LogWindow>,
) -> impl FnMut(&mut Value) + Send + 'static {
    let none = BodyAnswers::post(Vec::new(), Vec::new(), Vec::new());
    move |body: &mut Value| {
        admit_answers(
            &none,
            body,
            authorizer.as_ref(),
            &logs,
            DroppedResponsesOn::Other,
        );
        disown_stream_end(body);
    }
}

struct AppState {
    upstreams: HashMap<String, Arc<Upstream>>,
    /// [`ProxyConfig::upstream_response_timeout`].
    response_timeout: Duration,
    authorizer: Arc<dyn Authorizer>,
    sessions: Arc<SessionRegistry>,
    /// [`ProxyConfig::stream_recheck`].
    stream_recheck: Duration,
    /// [`ProxyConfig::require_listed_tools`].
    require_listed_tools: bool,
    /// [`ProxyConfig::list_filter`] is [`ListFilterMode::Policy`].
    screen_lists: bool,
    /// Tool names each upstream has listed (SR-25).
    listed: Arc<ListedTools>,
    /// [`ProxyConfig::max_upstream_body_bytes`].
    max_upstream_body: usize,
    /// [`ProxyConfig::answer_room`].
    answers: Arc<AnswerRoom>,
    /// [`ProxyConfig::max_request_body_bytes`] and [`ProxyConfig::max_request_body_values`].
    body_limits: BodyLimits,
    /// [`ProxyConfig::body_room`].
    body_room: Option<SharedBodyRoom>,
    /// Allowed calls whose answers may arrive on the `GET` listen stream (ADR-0009).
    awaited: Arc<AwaitedResults>,
    /// The bound on `stream.end` records of `GET` listen streams, shared by all of them
    /// ([`ProxyConfig::record_window`], [`ProxyConfig::record_window_max_keys`]).
    stream_end_records: Arc<RecordWindow>,
    /// The bound on lease-refusal records of undecided requests ([`record_lease_refusal`]).
    /// The same window and capacity as `stream_end_records`, in its own table so a flood of
    /// one kind cannot fill the other's.
    lease_refusal_records: RecordWindow,
    /// The bound on the records of upstream requests refused for their kind
    /// ([`upstream_requests`]): the same window and capacity, in a table of its own.
    upstream_request_records: Arc<RecordWindow>,
    /// The bound on the records of requests whose user has to sign in first ([`sign_in_gate`]):
    /// the same window and capacity, in a table of its own.
    sign_in_records: RecordWindow,
    /// The time of the request checks: token and lease expiry, session TTL, record windows
    /// ([`router_with_clock`]), and of each stream re-check ([`StreamGuard::with_clock`]).
    /// Awaited results read the system clock.
    clock: Arc<dyn Clock>,
    /// [`ProxyConfig::ext_authz`], by server name.
    ext_authz: HashMap<String, ext_authz::Entry>,
    /// [`ProxyConfig::resource_metadata`], by server name.
    resource_metadata: HashMap<String, String>,
    /// [`ProxyConfig::offer_dpop`].
    offer_dpop: bool,
    /// [`ProxyConfig::resource_binding`] ([`resource_gate`]).
    resource_binding: crate::ResourceBinding,
    /// The bound on warnings written at another party's pace ([`crate::log_window`]), on
    /// `clock`.
    logs: Arc<LogWindow>,
}

impl AppState {
    /// The part of the principal of `chain` (its root lease) in the room of the answers.
    fn answers_of(&self, chain: &DelegationChain) -> Arc<Principal> {
        let root = chain.hops.first().map_or("", |h| h.lease.0.as_str());
        self.answers.of(root)
    }

    /// What counts an answer to `chain` whose bytes are counted as `values` says.
    fn meter(&self, chain: &DelegationChain, values: Values) -> Meter {
        Meter::new(self.answers_of(chain), values, self.max_upstream_body)
    }

    /// The echo check of an event stream that answers a request of `sender` ([`EchoCheck`]),
    /// when that carried a credential.
    fn echo_check(&self, sender: &Sender, server: &str) -> Option<EchoCheck> {
        sender.upstream().has_credential().then(|| EchoCheck {
            sender: sender.clone(),
            server: server.to_owned(),
            authorizer: self.authorizer.clone(),
            strike: None,
        })
    }

    /// The re-check (SR-28) for a response streamed to `who` from `server` in `session_id`.
    /// A stream the re-check ends for a lease or token reason is recorded under
    /// [`crate::guard::STREAM_END_TOOL`]. `who` passed full verification, so the record names
    /// a principal attenuo issued a token to (SR-18).
    fn stream_guard(
        &self,
        who: &Authenticated,
        server: &str,
        session_id: Option<&str>,
    ) -> StreamGuard {
        StreamGuard::new(
            self.authorizer.clone(),
            who.chain.clone(),
            self.stream_recheck,
        )
        .with_clock(self.clock.clone())
        .recording(server, session_id, who.dpop_bound)
        .with_cert_bound(who.cert_bound)
    }

    /// What a `401` on `/mcp/{server}` adds to its `WWW-Authenticate` challenges.
    fn challenge_extras(&self, server: &str) -> ChallengeExtras<'_> {
        ChallengeExtras {
            resource_metadata: self.resource_metadata.get(server).map(String::as_str),
            offer_dpop: self.offer_dpop,
        }
    }
}

/// Build the proxy router. Upstreams are mounted at `/mcp/{name}`.
pub fn router(config: ProxyConfig, authorizer: Arc<dyn Authorizer>) -> Router {
    router_with_clock(config, authorizer, attenuo_core::clock::system_clock())
}

/// [`router`], reading the time of its request checks (token and lease expiry, the session
/// TTL, the record windows, the stream re-checks) from `clock`. Tests pass a [`attenuo_core::ManualClock`] to step
/// past a TTL instead of sleeping; [`router`] passes the system clock.
pub fn router_with_clock(
    config: ProxyConfig,
    authorizer: Arc<dyn Authorizer>,
    clock: Arc<dyn Clock>,
) -> Router {
    let stream_recheck = config.stream_recheck;
    let require_listed_tools = config.require_listed_tools;
    let screen_lists = config.list_filter == ListFilterMode::Policy;
    let max_upstream_body = config.max_upstream_body_bytes.max(1);
    let body_limits = BodyLimits {
        bytes: config.max_request_body_bytes.max(1),
        values: config.max_request_body_values.max(1),
    };
    let body_room = config.body_room.clone();
    let answers = config.answer_room.clone().unwrap_or_else(|| {
        AnswerRoom::new(
            answer_room::WHOLE,
            crate::SessionPool::named("streams", None, config.max_streams),
            config.max_streams_per_principal,
        )
    });
    let record_window = config.record_window;
    let record_window_max_keys = config.record_window_max_keys;
    // The caller's client, for every upstream, when it gives one (a tenant's, bound by its
    // egress rule); otherwise the proxy's own.
    let (client, direct) = match &config.upstream_client {
        Some(c) => (c.client().clone(), c.client().clone()),
        None => (
            upstream_client(config.upstream_connect_timeout),
            direct_client(config.upstream_connect_timeout),
        ),
    };
    let response_timeout = config.upstream_response_timeout;
    let awaited_keep = config.awaited_keep;
    let mut sessions = SessionRegistry::new(config.session_ttl, config.max_sessions)
        .with_max_per_principal(config.max_sessions_per_principal);
    if let Some(pool) = config.session_pool.clone() {
        sessions = sessions.with_pool(pool);
    }
    // A pool sweeps the registries in it ([`crate::SessionPool::sweep`]), so the expired
    // bindings of a quiet proxy give their places back to the others.
    let sessions = Arc::new(sessions);
    if let Some(pool) = &config.session_pool {
        pool.watch(&sessions);
    }
    let credentials = config.credentials;
    let sources = config.user_credentials;
    // The fields are public, so an upstream may have got another name or URL after its source
    // was set with `ProxyConfig::with_user_credential_source`. Which one is not known, so then none
    // without a credential of its own is mounted (below).
    let mut source_without_upstream = false;
    for name in sources.upstreams() {
        let served =
            |u: &crate::UpstreamConfig| u.name == name && sources.get_for(name, &u.url).is_some();
        if !config.upstreams.iter().any(served) {
            source_without_upstream = true;
            tracing::error!(
                server = ?name,
                "a user credential source was set for a name and URL that no upstream has; no \
                 upstream without a credential of its own is mounted"
            );
        }
    }
    let logs = Arc::new(LogWindow::new(clock.clone()));
    let upstreams = config
        .upstreams
        .into_iter()
        .filter_map(|u| {
            // A credential counts only for the URL it was configured for.
            let credential = credentials
                .get(&u.name)
                .filter(|c| c.url() == u.url)
                .cloned();
            // Fail closed: a user's own credential is never replaced by a shared one or by none.
            let per_user = u.takes_user_credentials();
            if per_user && sources.get_for(&u.name, &u.url).is_none() {
                tracing::error!(
                    server = ?u.name,
                    "upstream takes a user's own credential, and no source of them was set for \
                     its name and URL; not mounted"
                );
                return None;
            }
            if u.credential.is_some() && !per_user && credential.is_none() {
                // Fail closed: without its credential the upstream would be called without
                // one, which is not what the configuration says.
                tracing::error!(
                    server = ?u.name,
                    "upstream names a credential that was not resolved for its URL; not mounted"
                );
                return None;
            }
            let credential = match (credential, sources.get_for(&u.name, &u.url)) {
                // Fail closed: with both, a call could go out with the wrong one.
                _ if sources.get(&u.name).is_some()
                    && (credentials.get(&u.name).is_some()
                        || (u.credential.is_some() && !per_user)) =>
                {
                    tracing::error!(
                        server = ?u.name,
                        "upstream has a shared credential and a user credential source; not mounted"
                    );
                    return None;
                }
                (_, Some(source)) => ConfiguredCredential::PerUser(source.clone()),
                (Some(shared), None) => ConfiguredCredential::Shared(Arc::new(shared)),
                // Fail closed: this may be the upstream the source was set for, and its calls
                // would go out with no credential.
                (None, None) if source_without_upstream || sources.get(&u.name).is_some() => {
                    tracing::error!(
                        server = ?u.name,
                        "upstream has no credential, and a user credential source was set for \
                         its name with another URL, or for a name and URL that no upstream has: \
                         it may be this one; not mounted"
                    );
                    return None;
                }
                (None, None) => ConfiguredCredential::Nothing,
            };
            // A loopback host is never reached through a proxy named in the environment
            // (`HTTP_PROXY`, `ALL_PROXY`), and neither is a plain `http://` upstream with a
            // credential, which that proxy would see.
            let has_credential = !matches!(credential, ConfiguredCredential::Nothing);
            let client = if goes_direct(&u.url, has_credential) {
                direct.clone()
            } else {
                client.clone()
            };
            let mut upstream =
                Upstream::new(u.name.clone(), u.url, credential, client, logs.clone());
            upstream.allow_sampling = u.allow_sampling;
            upstream.allow_elicitation = u.allow_elicitation;
            Some((u.name, Arc::new(upstream)))
        })
        .collect();
    let ext_authz: HashMap<String, ext_authz::Entry> = config
        .ext_authz
        .iter()
        .map(|r| (r.server.clone(), ext_authz::Entry::from_config(r)))
        .collect();
    // `resource_metadata` is a public field, so a config may hold a URL
    // `ProxyConfig::with_challenges` would refuse: leave it out, loudly, once here.
    let resource_metadata = config
        .resource_metadata
        .into_iter()
        .filter(|(server, url)| {
            let ok = crate::auth::is_challenge_url(url);
            if !ok {
                tracing::error!(
                    server = %server.escape_debug(),
                    url = ?url,
                    "resource_metadata not used: it holds a quote, a backslash or a byte that is \
                     not visible ASCII"
                );
            }
            ok
        })
        .collect();
    let offer_dpop = config.offer_dpop;
    let resource_binding = config.resource_binding;
    let state = Arc::new(AppState {
        upstreams,
        response_timeout,
        authorizer,
        sessions,
        stream_recheck,
        require_listed_tools,
        screen_lists,
        listed: Arc::new(ListedTools::new()),
        max_upstream_body,
        answers,
        body_limits,
        body_room,
        awaited: Arc::new(AwaitedResults::with_keep(awaited_keep)),
        stream_end_records: Arc::new(RecordWindow::with_max_keys(
            record_window,
            record_window_max_keys,
        )),
        lease_refusal_records: RecordWindow::with_max_keys(record_window, record_window_max_keys),
        upstream_request_records: Arc::new(RecordWindow::with_max_keys(
            record_window,
            record_window_max_keys,
        )),
        sign_in_records: RecordWindow::with_max_keys(record_window, record_window_max_keys),
        logs,
        clock,
        ext_authz,
        resource_metadata,
        offer_dpop,
        resource_binding,
    });
    let mut router = Router::new().route(
        "/mcp/{server}",
        post(handle_post)
            .get(handle_passthrough)
            .delete(handle_passthrough),
    );
    if !state.ext_authz.is_empty() {
        // Only with an `[[ext_authz]]` entry; otherwise the path is unknown.
        router = router.route(
            "/ext-authz/v1/mcp/{server}",
            post(ext_authz::handle)
                .get(ext_authz::handle)
                .delete(ext_authz::handle),
        );
    }
    router
        // The span records the route template, never the URI (SR-90).
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(crate::http_trace::request_span)
                .on_failure(crate::http_trace::BoundedOnFailure),
        )
        .with_state(state)
}

/// The HTTP client used for upstream requests.
///
/// Redirects are never followed: the upstream is untrusted (threat model, A3), and a followed
/// `307`/`308` would replay an already-authorized `tools/call` body to a host of the upstream's
/// choosing (including internal addresses only the proxy can reach). A redirect response is
/// returned to the client as-is, without its `Location` header.
///
/// Connecting is bounded by `connect_timeout`. There is deliberately no client-wide total
/// timeout: it would also cut streamed bodies (the `GET` listen stream, a `POST` answered over
/// SSE) that legitimately stay open. The wait for response headers, and for a body the proxy
/// buffers, is bounded per request instead ([`send_upstream`], [`read_upstream_body`]).
fn upstream_client(connect_timeout: Duration) -> reqwest::Client {
    upstream_client_builder(connect_timeout)
        .build()
        .expect("reqwest client with static configuration builds")
}

/// The settings every upstream client shares ([`upstream_client`]).
fn upstream_client_builder(connect_timeout: Duration) -> reqwest::ClientBuilder {
    attenuo_tls::http_client_builder(attenuo_tls::Peer::Upstream)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
}

/// The client for an upstream on a loopback host (ADR-0049), and for one with a credential whose
/// URL is plain `http://` (ADR-0030), see [`goes_direct`]: [`upstream_client`] without the
/// proxies of the environment (`HTTP_PROXY`, `ALL_PROXY`, ...), which would relay a loopback
/// request off the machine or receive the credential in cleartext, and with `localhost`
/// connected to `127.0.0.1` and `[::1]` itself rather than asking the system resolver, as the
/// key-fetch client does (SR-107). An `https://` upstream off loopback keeps the environment's
/// proxy: through it, `CONNECT` shows the proxy the host and port only.
fn direct_client(connect_timeout: Duration) -> reqwest::Client {
    direct_client_builder(connect_timeout)
        .build()
        .expect("reqwest client with static configuration builds")
}

fn direct_client_builder(connect_timeout: Duration) -> reqwest::ClientBuilder {
    // The port is ignored: reqwest connects to the URL's port.
    let loopback = [
        std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)),
    ];
    upstream_client_builder(connect_timeout)
        .no_proxy()
        .resolve_to_addrs("localhost", &loopback)
}

/// Do the requests to the upstream at `url` go there without the environment's proxy
/// ([`direct_client`])? For a loopback host (`localhost`, `127.0.0.0/8`, `[::1]`) whatever the
/// scheme, and for plain `http://` when they carry a credential.
fn goes_direct(url: &str, has_credential: bool) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        // Not a URL: no request can be sent, so no proxy can see one.
        return true;
    };
    is_loopback(&parsed) || (has_credential && parsed.scheme() != "https")
}

/// Is the host of `url` a loopback one: `localhost`, `127.0.0.0/8` or `[::1]`?
pub(crate) fn is_loopback(url: &reqwest::Url) -> bool {
    // The parser lowercases domain names and prints IPv6 addresses in brackets.
    url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    })
}

/// Bind `config.listen` and serve the proxy until the task is cancelled.
///
/// # Errors
///
/// When `config.listen` cannot be bound (in use, or not permitted), when the bound address cannot
/// be read back, or when the server itself fails with an I/O error.
pub async fn serve(config: ProxyConfig, authorizer: Arc<dyn Authorizer>) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    tracing::info!(addr = %listener.local_addr()?, "attenuo proxy listening");
    axum::serve(listener, router(config, authorizer)).await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------------------------

/// The token of `Authorization: Bearer <token>` or `Authorization: DPoP <token>` (RFC 9449
/// §7.1). Whether a proof is needed depends on the token, not on the scheme; whether the scheme
/// fits the token is for the authorizer, which gets it with the token. The parsing is
/// [`attenuo_core::authorization::token_of`], shared with the server.
fn bearer_of(headers: &HeaderMap) -> Result<&str, AuthError> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .ok_or(AuthError::MissingToken)?
        .to_str()
        .map_err(|_| AuthError::InvalidToken("authorization header is not ASCII".into()))?;
    attenuo_core::authorization::token_of(raw)
        .ok_or_else(|| AuthError::InvalidToken(crate::auth::NO_BEARER_TOKEN.into()))
}

/// Whether the `Authorization` header names the `DPoP` scheme (in any letter case).
pub(crate) fn dpop_scheme_of(headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("dpop"))
}

/// The request's `DPoP` header: none, or exactly one ASCII value (RFC 9449 §4.3).
fn dpop_of(headers: &HeaderMap) -> Result<Option<&str>, AuthError> {
    let mut values = headers.get_all("dpop").iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(AuthError::InvalidDpopProof(
            "more than one DPoP header".into(),
        ));
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| AuthError::InvalidDpopProof("DPoP header is not ASCII".into()))
}

async fn authenticate(
    state: &AppState,
    method: &Method,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    client_cert: Option<ClientCertThumbprint>,
    now: OffsetDateTime,
) -> Result<Authenticated, AuthError> {
    let req = RequestAuth {
        token: bearer_of(headers)?,
        dpop: dpop_of(headers)?,
        method: method.as_str(),
        path: uri.path(),
        host: header_str(headers, header::HOST.as_str()),
        url: None,
        dpop_scheme: dpop_scheme_of(headers),
        client_cert: client_cert.map(|c| c.0),
    };
    state.authorizer.authenticate_request(&req, now).await
}

/// A 401 that names only the stable reason code ([`AuthError::reason`]); the verifier's detail
/// (wrong audience, unknown `kid`, ...) goes to the debug log, never to the client (SR-17).
fn unauthorized(logs: &LogWindow, err: AuthError) -> Response {
    unauthorized_recorded(logs, err, None)
}

/// [`unauthorized`] for a refusal recorded in the audit log as `decision_id`, or standing
/// under that earlier record of its window ([`record_lease_refusal`]): the id goes in
/// `X-Attenuo-Decision-Id` and `data.decision_id`.
fn unauthorized_recorded(logs: &LogWindow, err: AuthError, decision_id: Option<Uuid>) -> Response {
    unauthorized_with(logs, err, decision_id, ChallengeExtras::default())
}

/// What a `401` adds to its `WWW-Authenticate` challenges ([`AuthError::challenges`]): on
/// `/mcp/{server}` the server's [`ProxyConfig::resource_metadata`] URL and
/// [`ProxyConfig::offer_dpop`] ([`AppState::challenge_extras`]); nothing on the gateway route.
#[derive(Debug, Clone, Copy, Default)]
struct ChallengeExtras<'a> {
    resource_metadata: Option<&'a str>,
    offer_dpop: bool,
}

/// [`unauthorized_recorded`], with `extras` in the challenges of a `401`.
fn unauthorized_with(
    logs: &LogWindow,
    err: AuthError,
    decision_id: Option<Uuid>,
    extras: ChallengeExtras<'_>,
) -> Response {
    let reason = err.reason();
    if let AuthError::RateLimited(secs) = &err {
        // Over a per-run rate limit: the token is good, so not a 401. Logged by the
        // authorizer once per run and window, not here per request.
        tracing::debug!(reason, "request refused: rate limited");
        let body = attenuo_error(
            Value::Null,
            CODE_TOO_MANY,
            reason,
            "attenuo: too many requests for this run; retry later",
            Some(serde_json::json!({ "reason": reason })),
        );
        let mut resp = json_response(StatusCode::TOO_MANY_REQUESTS, &body);
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from((*secs).max(1)));
        return resp;
    }
    let retry_after = match &err {
        AuthError::Unavailable(_) => Some(5),
        AuthError::UnavailableFor { seconds, .. } => Some((*seconds).max(1)),
        _ => None,
    };
    if let Some(secs) = retry_after {
        // A server-side limit, not a bad credential: 503, so the client keeps its token and
        // key and retries (SR-47).
        bounded_warn!(
            logs.admit(&format!("unavailable\0{reason}")),
            reason = ?reason,
            "request refused: temporarily unavailable"
        );
        let body = attenuo_error(
            Value::Null,
            CODE_UNAVAILABLE,
            reason,
            format!("attenuo: temporarily unavailable: {reason}"),
            Some(serde_json::json!({ "reason": reason })),
        );
        let mut resp = json_response(StatusCode::SERVICE_UNAVAILABLE, &body);
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        return resp;
    }
    // At an unauthenticated caller's pace: bounded per reason (a fixed set) and window.
    bounded_warn!(
        logs.admit(&format!("unauthenticated\0{reason}")),
        reason = ?reason,
        "request rejected: unauthenticated"
    );
    // The detail can carry attacker-chosen text (an unknown `kid`): Debug-format it (SR-18).
    tracing::debug!(error = ?err.to_string(), "authentication failure detail");
    let body = unauthorized_body(Value::Null, &err, decision_id);
    let mut resp = json_response(StatusCode::UNAUTHORIZED, &body);
    if let Some(id) = decision_id {
        add_decision_header(&mut resp, &[id]);
    }
    for challenge in err.challenges(extras.resource_metadata, extras.offer_dpop) {
        // `AuthError::challenges` puts only visible ASCII in a challenge, so this does not
        // fail; if it ever did, the answer says so in the log rather than lose it quietly.
        match HeaderValue::from_str(&challenge) {
            Ok(challenge) => {
                resp.headers_mut()
                    .append(header::WWW_AUTHENTICATE, challenge);
            }
            Err(_) => tracing::error!(
                challenge = ?challenge,
                "a WWW-Authenticate challenge is not a valid header value and was not sent"
            ),
        }
    }
    resp
}

/// The JSON-RPC `-32001` error for `err`: `message` and `data.reason` carry the reason code,
/// and `data.decision_id` the audit record of a recorded refusal.
fn unauthorized_body(id: Value, err: &AuthError, decision_id: Option<Uuid>) -> Value {
    let reason = err.reason();
    let mut data = serde_json::json!({ "reason": reason });
    if let Some(d) = decision_id {
        data["decision_id"] = Value::String(d.to_string());
    }
    attenuo_error(
        id,
        CODE_UNAUTHORIZED,
        reason,
        format!("attenuo: unauthorized: {reason}"),
        Some(data),
    )
}

/// Record a request refused because the token's lease chain is no longer live (revoked,
/// expired, unknown, or not checkable), when no per-call decision recorded it already: an
/// `initialize`, `tools/list` or other undecided message, or a `GET`/`DELETE`. A client that
/// opens a session per call (LangChain's MCP adapter) meets revocation here, never at a
/// `tools/call`, and without this record the audit log would not show that it kept trying.
///
/// Only [`AuthError::LeaseInactive`] is recorded: the token verified (signature, audience,
/// expiry, DPoP), so the record names a principal attenuo issued a token to. A token that
/// fails verification stays a log line (SR-18): recording it would let anyone write to the
/// audit log. `tool` is a fixed name (an allowlisted method or `http.<METHOD>`), never text
/// from the request.
///
/// Bounded by [`AppState::lease_refusal_records`]: the first refusal per delegation chain
/// (digest), `tool` and reason in a [`ProxyConfig::record_window`] is
/// recorded; a later one in the window is still refused, but logged and counted through
/// [`Authorizer::observe_record_suppressed`] instead of recorded, and its 401 names the
/// window's first record. Returns the id the 401 names: the new record, the window's first
/// record, or `None` when nothing was recorded (not a lease refusal), the window's record is
/// still being written by a concurrent request, or the record could not be written (then no
/// window opens on it and the next refusal is recorded, SR-81).
async fn record_lease_refusal(
    state: &AppState,
    who: &Authenticated,
    server: &str,
    session_id: Option<&str>,
    tool: &'static str,
    err: &AuthError,
    now: OffsetDateTime,
) -> Option<Uuid> {
    let AuthError::LeaseInactive(reason) = err else {
        return None;
    };
    let key = who.chain.digest();
    let records = &state.lease_refusal_records;
    match records.admit(&key, tool, reason, state.clock.now()) {
        Admission::Suppress { first } => {
            state
                .authorizer
                .observe_record_suppressed(tool, StreamEndCause::of_lease_reason(reason));
            tracing::warn!(
                reason = ?reason,
                tool,
                decision_id = ?first.map(|id| id.to_string()),
                record_suppressed = true,
                "request refused, not recorded: lease inactive, recorded earlier in the window"
            );
            return first;
        }
        Admission::Record { suppressed_before } if suppressed_before > 0 => {
            tracing::info!(
                reason = ?reason,
                tool,
                suppressed = suppressed_before,
                chain_id = ?chain_id_of(&who.chain),
                subject = ?state.authorizer.subject_log().show(&who.chain.originating_user.subject),
                "lease refusal records suppressed in the previous window"
            );
        }
        Admission::Record { .. } => {}
    }
    let mut call = ToolCall::new(server, tool, serde_json::json!({}))
        .with_dpop_bound(who.dpop_bound)
        .with_cert_bound(who.cert_bound);
    if let Some(sid) = session_id {
        call = call.with_session(session_tag(sid));
    }
    let Some(id) = state
        .authorizer
        .record_rejection_checked(&who.chain, &call, reason, now)
        .await
    else {
        // Not in the log: open no window on it, so the next refusal is recorded (SR-81), and
        // name no decision id.
        records.forget(&key, tool, reason);
        tracing::warn!(reason = ?reason, tool, "request refused, record not written: lease inactive");
        return None;
    };
    records.recorded(&key, tool, reason, id);
    tracing::warn!(reason = ?reason, tool, decision_id = %id, "request refused and recorded: lease inactive");
    Some(id)
}

/// The fixed name a lease refusal of `method` is recorded under: the allowlisted method
/// itself, or `http.POST` for a notification or a message without a method.
fn refused_tool_name(method: Option<&str>) -> &'static str {
    method
        .and_then(|m| {
            jsonrpc::PASSTHROUGH_METHODS
                .iter()
                .copied()
                .find(|p| *p == m)
        })
        .unwrap_or("http.POST")
}

fn unknown_server(logs: &LogWindow, server: &str) -> Response {
    // Before authentication, with a name the caller chose: one key for every unknown name.
    bounded_warn!(
        logs.admit("unknown_server"),
        server = ?server,
        "request rejected: unknown upstream"
    );
    let body = attenuo_error(
        Value::Null,
        CODE_UNKNOWN_SERVER,
        "unknown_server",
        format!("attenuo: unknown server `{server}`"),
        None,
    );
    json_response(StatusCode::NOT_FOUND, &body)
}

/// The `{server}` of `/mcp/{server}`. A name that is not UTF-8 once percent-decoded is refused
/// as HTTP 400 with JSON-RPC `-32600` and `id: null`, not axum's `text/plain` rejection (K-10);
/// the message does not repeat the name.
///
/// Taken by its name, so the route may be reached under an outer route with parameters of its
/// own (the server's tenant routes, `/t/{tenant}/mcp/{server}`, whose parameters stay in the
/// request): the last `server` is this route's.
struct ServerName(String);

impl<S: Send + Sync> FromRequestParts<S> for ServerName {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &S,
    ) -> Result<Self, Response> {
        let named = Path::<Vec<(String, String)>>::from_request_parts(parts, state)
            .await
            .map_err(|e| e.body_text())
            .and_then(|Path(params)| {
                params
                    .into_iter()
                    .rev()
                    .find_map(|(k, v)| (k == "server").then_some(v))
                    .ok_or_else(|| "the route has no `server` parameter".to_owned())
            });
        match named {
            Ok(server) => Ok(ServerName(server)),
            Err(e) => {
                tracing::debug!(error = ?e, "request rejected: bad server name");
                let body = attenuo_error(
                    Value::Null,
                    CODE_INVALID_REQUEST,
                    "invalid_request",
                    "attenuo: the server name in the path is not valid UTF-8".to_string(),
                    None,
                );
                Err(json_response(StatusCode::BAD_REQUEST, &body))
            }
        }
    }
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        bytes,
    )
        .into_response()
}

fn request_span(
    state: &AppState,
    server: &str,
    chain: &DelegationChain,
    session_id: Option<&str>,
) -> tracing::Span {
    let agent = chain
        .current_agent()
        .map(ToString::to_string)
        .unwrap_or_default();
    // Server, agent and subject are caller-controlled: Debug-format them (SR-18).
    tracing::info_span!(
        "mcp_request",
        server = ?server,
        agent = ?agent,
        subject = ?state.authorizer.subject_log().show(&chain.originating_user.subject),
        chain_depth = chain.depth(),
        // Session ids grant access to a session: log a hash prefix only (SR-11).
        session = %session_id.map(session_tag).unwrap_or_default(),
    )
}

/// The exported `mcp.request` span of one proxied request ([`OTEL_TARGET`], design section
/// 3.2). It carries only the allow-listed fields (section 3.3): the method, the route
/// template, the configured upstream name, and, filled in later, the session tag, the run's
/// chain id and depth, whether the request was DPoP-bound, and the status code. Never the
/// subject, the token or the URI. The trace hook, when tracing is on, makes the request's
/// `traceparent` its parent or a link before it is first entered (section 4).
fn otel_request_span(
    state: &AppState,
    method: &Method,
    server: &str,
    headers: &HeaderMap,
) -> tracing::Span {
    let span = tracing::info_span!(
        target: OTEL_TARGET,
        "mcp.request",
        otel.kind = "server",
        http.request.method = %method,
        http.route = "/mcp/{server}",
        attenuo.server = %server,
        attenuo.session_tag = tracing::field::Empty,
        attenuo.chain_id = tracing::field::Empty,
        attenuo.chain_depth = tracing::field::Empty,
        attenuo.dpop_bound = tracing::field::Empty,
        http.response.status_code = tracing::field::Empty,
    );
    if let Some(hook) = state.authorizer.trace() {
        hook.inbound(&span, TraceParent::from_headers(headers));
    }
    span
}

/// [`authenticate`] inside the exported `attenuo.authenticate` span, which records the
/// reason code of a refusal; on success the run's chain id, depth and DPoP binding go on the
/// request span `otel`.
async fn authenticate_traced(
    state: &AppState,
    otel: &tracing::Span,
    method: &Method,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    client_cert: Option<ClientCertThumbprint>,
    now: OffsetDateTime,
) -> Result<Authenticated, AuthError> {
    let span = tracing::info_span!(
        target: OTEL_TARGET,
        "attenuo.authenticate",
        attenuo.token.cache = tracing::field::Empty,
        attenuo.dpop_bound = tracing::field::Empty,
        attenuo.reason = tracing::field::Empty,
    );
    let out = authenticate(state, method, uri, headers, client_cert, now)
        .instrument(span.clone())
        .await;
    match &out {
        Ok(who) => {
            span.record("attenuo.dpop_bound", who.dpop_bound);
            if let Some(chain_id) = chain_id_of(&who.chain) {
                otel.record("attenuo.chain_id", chain_id.as_str());
            }
            otel.record("attenuo.chain_depth", otel_int(who.chain.depth() as u64));
            otel.record("attenuo.dpop_bound", who.dpop_bound);
        }
        Err(e) => {
            span.record("attenuo.reason", e.reason());
        }
    }
    out
}

/// [`session_gate`] inside the exported `attenuo.session_gate` span, which records the
/// reason of a refusal (`session_mismatch`, or `session_unknown` for the `404`).
// The `Err` is a full response, built once per refused request; boxing it buys nothing.
#[allow(clippy::result_large_err)]
async fn session_gate_traced(
    state: &AppState,
    server: &str,
    method: &Method,
    who: &Authenticated,
    session_id: Option<&str>,
    now: OffsetDateTime,
) -> Result<Option<SessionOwner>, Response> {
    let span = tracing::info_span!(
        target: OTEL_TARGET,
        "attenuo.session_gate",
        attenuo.reason = tracing::field::Empty,
    );
    let out = session_gate(state, server, method, who, session_id, now)
        .instrument(span.clone())
        .await;
    if let Err(resp) = &out {
        let reason = if resp.status() == StatusCode::FORBIDDEN {
            REASON_SESSION_MISMATCH
        } else {
            REASON_SESSION_UNKNOWN
        };
        span.record("attenuo.reason", reason);
    }
    out
}

/// The exported `attenuo.upstream` span (client kind) around sending a screened request to
/// `server`, and the `traceparent` to insert on it: attenuo's own span, never the client's
/// header (SR-27), and only when the trace hook says so (`[telemetry.traces]
/// propagate_upstream`).
fn upstream_span(state: &AppState, server: &str, headers: &mut HeaderMap) -> tracing::Span {
    let span = tracing::info_span!(
        target: OTEL_TARGET,
        "attenuo.upstream",
        otel.kind = "client",
        attenuo.server = %server,
        http.response.status_code = tracing::field::Empty,
        attenuo.reason = tracing::field::Empty,
    );
    let outbound = state.authorizer.trace().and_then(|h| h.outbound(&span));
    if let Some(value) = outbound.and_then(|tp| HeaderValue::from_str(&tp.to_header()).ok()) {
        headers.insert(HeaderName::from_static(TRACEPARENT_HEADER), value);
    }
    span
}

/// Why an upstream request produced no usable response.
enum UpstreamFailure {
    /// Could not connect (including the connect timeout), or the connection failed:
    /// [`REASON_UPSTREAM_UNREACHABLE`].
    Transport(reqwest::Error),
    /// The response headers, or a buffered body, did not arrive by the request's deadline:
    /// [`REASON_UPSTREAM_TIMEOUT`].
    Timeout,
}

impl UpstreamFailure {
    /// Did the request surely not reach the upstream: no connection was made?
    fn never_sent(&self) -> bool {
        matches!(self, UpstreamFailure::Transport(e) if e.is_connect())
    }

    fn reason(&self) -> &'static str {
        match self {
            UpstreamFailure::Transport(_) => REASON_UPSTREAM_UNREACHABLE,
            UpstreamFailure::Timeout => REASON_UPSTREAM_TIMEOUT,
        }
    }
}

/// Send `req` inside `span` ([`upstream_span`]) and wait for the response headers until
/// `deadline`, recording the status, or the failure's reason. Only the headers are awaited:
/// the body is read, or relayed, by the caller.
async fn send_upstream(
    span: tracing::Span,
    req: reqwest::RequestBuilder,
    deadline: tokio::time::Instant,
) -> Result<reqwest::Response, UpstreamFailure> {
    let out = match tokio::time::timeout_at(deadline, req.send().instrument(span.clone())).await {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(e)) => Err(UpstreamFailure::Transport(e)),
        Err(_) => Err(UpstreamFailure::Timeout),
    };
    match &out {
        Ok(resp) => span.record(
            "http.response.status_code",
            i64::from(resp.status().as_u16()),
        ),
        Err(f) => span.record("attenuo.reason", f.reason()),
    };
    out
}

/// The SR-11 session check, made after authentication. `Ok` carries the caller's
/// [`SessionOwner`], to bind a session id the upstream assigns in its response. A session id
/// bound to someone else is refused with `403` (`session_mismatch`, recorded through
/// [`Authorizer::record_rejection`]); one the proxy does not know gets `404`, the MCP signal
/// to start a new session. Bindings are per upstream: a session id bound at another upstream
/// only is unknown here.
// The `Err` is a full response, built once per refused request; boxing it buys nothing.
#[allow(clippy::result_large_err)]
async fn session_gate(
    state: &AppState,
    server: &str,
    method: &Method,
    who: &Authenticated,
    session_id: Option<&str>,
    now: OffsetDateTime,
) -> Result<Option<SessionOwner>, Response> {
    let chain = &who.chain;
    let owner = SessionOwner::of(chain);
    let Some(sid) = session_id else {
        return Ok(owner);
    };
    let check = match &owner {
        Some(o) => state.sessions.check(server, sid, o, state.clock.now()),
        None => SessionCheck::Mismatch,
    };
    match check {
        SessionCheck::Owned => Ok(owner),
        SessionCheck::Unknown => {
            tracing::warn!(session = %session_tag(sid), "request rejected: unknown session");
            Err(session_unknown())
        }
        SessionCheck::Mismatch => {
            let tag = session_tag(sid);
            let call = ToolCall::new(server, format!("http.{method}"), serde_json::json!({}))
                .with_session(tag.clone())
                .with_dpop_bound(who.dpop_bound)
                .with_cert_bound(who.cert_bound);
            let id = state
                .authorizer
                .record_rejection(chain, &call, REASON_SESSION_MISMATCH, now)
                .await;
            tracing::warn!(
                session = %tag,
                decision_id = %id,
                "request rejected: session belongs to another principal"
            );
            let body = denied_response(Value::Null, REASON_SESSION_MISMATCH, id);
            let mut resp = json_response(StatusCode::FORBIDDEN, &body);
            add_decision_header(&mut resp, &[id]);
            Err(resp)
        }
    }
}

/// The ADR-0030 gate of an upstream with a credential: a request is sent there only for a
/// token that holds a capability for that server, in every hop of its chain
/// ([`CapabilitySet::names_server`], the server match a `tools/call` decision makes first). So
/// a token for other servers cannot have the credential sent on its behalf by a request that
/// carries no decision (`initialize`, the list methods, `ping`, notifications, client replies,
/// `GET`, `DELETE`). Refused with `403` and a `capability_denied` `deny` record of tool
/// `http.<METHOD>`, as a session mismatch is. An upstream without a credential is not gated
/// here: its requests are as before.
///
/// An upstream that takes the user's own credential also needs a user its source serves
/// (ADR-0046 section 2). A run of any other gets the same answer with the reason
/// [`REASON_UPSTREAM_USER_NOT_ELIGIBLE`].
///
/// A request that passes gets the [`Caller`] all its requests to the upstream are sent
/// through. Nothing else makes one.
// The `Err` is a full response, built once per refused request; boxing it buys nothing.
#[allow(clippy::result_large_err)]
async fn credential_gate(
    state: &AppState,
    upstream: &Arc<Upstream>,
    server: &str,
    method: &Method,
    who: &Authenticated,
    session_id: Option<&str>,
    now: OffsetDateTime,
) -> Result<Caller, Response> {
    let chain = &who.chain;
    let reason = if upstream.has_credential() && !chain_names_server(chain, server) {
        REASON_CAPABILITY_DENIED
    } else {
        match upstream.for_caller(chain) {
            Some(caller) => return Ok(caller),
            None => REASON_UPSTREAM_USER_NOT_ELIGIBLE,
        }
    };
    let id = record_refused_request(state, who, server, method, session_id, reason, now).await;
    if reason == REASON_CAPABILITY_DENIED {
        tracing::warn!(
            server = ?server,
            %method,
            decision_id = %id,
            "request refused: the token holds no capability for this upstream, which has a credential"
        );
    } else {
        tracing::warn!(
            server = ?server,
            %method,
            decision_id = %id,
            "request refused: the run's user can have no credential for this upstream"
        );
    }
    let body = denied_response(Value::Null, reason, id);
    let mut resp = json_response(StatusCode::FORBIDDEN, &body);
    add_decision_header(&mut resp, &[id]);
    Err(resp)
}

/// The `deny` record of a request refused whole, for `reason`, before anything of it was
/// decided: tool `http.<METHOD>`. Its id.
async fn record_refused_request(
    state: &AppState,
    who: &Authenticated,
    server: &str,
    method: &Method,
    session_id: Option<&str>,
    reason: &str,
    now: OffsetDateTime,
) -> Uuid {
    let call = refused_request(who, server, method, session_id);
    state
        .authorizer
        .record_rejection(&who.chain, &call, reason, now)
        .await
}

/// A request that is refused whole, as its record names it: tool `http.<METHOD>`.
fn refused_request(
    who: &Authenticated,
    server: &str,
    method: &Method,
    session_id: Option<&str>,
) -> ToolCall {
    let call = ToolCall::new(server, format!("http.{method}"), serde_json::json!({}))
        .with_dpop_bound(who.dpop_bound)
        .with_cert_bound(who.cert_bound);
    match session_id {
        Some(sid) => call.with_session(session_tag(sid)),
        None => call,
    }
}

/// The question before the decision (ADR-0046 section 8): the sign-in that the user of `caller`
/// needs before a request can be sent, and the id of the `deny` record that stands for it. `None`
/// when none is needed, when the source cannot tell, and when the chain's leases are not live:
/// the request then goes on, and gets the answer of its lease.
async fn sign_in_gate(
    state: &AppState,
    caller: &Caller,
    who: &Authenticated,
    server: &str,
    method: &Method,
    session_id: Option<&str>,
) -> Option<(SignIn, Option<Uuid>)> {
    let sign_in = caller.sign_in_needed().await?;
    let now = state.clock.now_utc();
    state.authorizer.check_active(&who.chain, now).await.ok()?;
    let id = record_sign_in(state, who, server, method, session_id, now).await;
    warn_sign_in(&state.logs, server, "before the decision");
    Some((sign_in, id))
}

/// The `deny` record of a request whose user has to sign in first. Nothing is charged for such a
/// request, so a client can repeat it at will: only the first one of a delegation chain at an
/// upstream in [`ProxyConfig::record_window`] is recorded, whatever its method. The later ones get
/// the same answer. The id of the record that stands for this request; `None` when that one is
/// still being written or could not be written.
async fn record_sign_in(
    state: &AppState,
    who: &Authenticated,
    server: &str,
    method: &Method,
    session_id: Option<&str>,
    now: OffsetDateTime,
) -> Option<Uuid> {
    const TOOL: &str = "sign_in";
    let reason = REASON_UPSTREAM_SIGN_IN_REQUIRED;
    // The digest is hex and a server name has no NUL, so keys cannot run together.
    let key = format!("{}\0{server}", who.chain.digest());
    let records = &state.sign_in_records;
    match records.admit(&key, TOOL, reason, state.clock.now()) {
        Admission::Suppress { first } => {
            tracing::debug!(
                server = ?server,
                %method,
                reason,
                decision_id = ?first.map(|id| id.to_string()),
                record_suppressed = true,
                "request refused, not recorded: its user has to sign in, recorded earlier in the \
                 window"
            );
            return first;
        }
        Admission::Record { suppressed_before } if suppressed_before > 0 => {
            tracing::info!(
                server = ?server,
                reason,
                suppressed = suppressed_before,
                "sign-in refusal records suppressed in the previous window"
            );
        }
        Admission::Record { .. } => {}
    }
    let call = refused_request(who, server, method, session_id);
    let id = state
        .authorizer
        .record_rejection_checked(&who.chain, &call, reason, now)
        .await;
    match id {
        Some(id) => records.recorded(&key, TOOL, reason, id),
        // Not in the log: no window opens on it, so the next one is recorded.
        None => {
            records.forget(&key, TOOL, reason);
            bounded_warn!(
                state.logs.admit(&format!("sign_in_unrecorded\0{server}")),
                server = ?server,
                "request refused, record not written: its user has to sign in"
            );
        }
    }
    id
}

/// The log line of a request that waits for a sign-in of its user, bounded per upstream and
/// `found`: when the proxy learned of it. It names nobody, and holds no address or id.
fn warn_sign_in(logs: &LogWindow, server: &str, found: &'static str) {
    bounded_warn!(
        logs.admit(&format!("sign_in\0{server}\0{found}")),
        server = ?server,
        reason = REASON_UPSTREAM_SIGN_IN_REQUIRED,
        found,
        "the user has to sign in before requests of theirs can be sent to the upstream"
    );
}

/// The error with `id` that says the user has to sign in (ADR-0046 section 8). For a client that
/// opens URLs (`opens_urls`), and a sign-in with a page, it is MCP's
/// `URLElicitationRequiredError`. For any other it is a plain error with the address, when there
/// is one, in `data.url` and in the message. `decision_id` is that of the `deny` record that
/// stands for the request.
fn sign_in_error(
    id: Value,
    sign_in: &SignIn,
    opens_urls: bool,
    decision_id: Option<Uuid>,
) -> Value {
    let mut data = serde_json::json!({ "reason": REASON_UPSTREAM_SIGN_IN_REQUIRED });
    if let Some(decision_id) = decision_id {
        data["decision_id"] = Value::String(decision_id.to_string());
    }
    let mut message = "attenuo: sign-in required".to_owned();
    let number = match sign_in.page() {
        Some((url, elicitation_id)) if opens_urls => {
            data["elicitations"] = serde_json::json!([{
                "mode": "url",
                "elicitationId": elicitation_id,
                "url": url,
                "message": sign_in.text(),
            }]);
            CODE_URL_ELICITATION_REQUIRED
        }
        page => {
            message = format!("{message}: {}", sign_in.text());
            if let Some((url, _)) = page {
                message = format!("{message} Open {url}");
                data["url"] = Value::String(url.to_owned());
            }
            CODE_UPSTREAM
        }
    };
    let reason = REASON_UPSTREAM_SIGN_IN_REQUIRED;
    attenuo_error(id, number, reason, message, Some(data))
}

/// `403` with [`sign_in_error`], for a request whose client sent nothing that can have an
/// answer: a `GET`, a `DELETE`, or a `POST` with notifications only.
fn sign_in_refusal(sign_in: &SignIn, record: Option<Uuid>, decision_ids: &[Uuid]) -> Response {
    let body = sign_in_error(Value::Null, sign_in, false, record);
    let mut resp = json_response(StatusCode::FORBIDDEN, &body);
    add_decision_header(&mut resp, decision_ids);
    resp
}

/// Does the client of a `POST` open URLs for its user? What the `initialize` request it sends
/// says, else what the one that opened its session said ([`SessionRegistry::opens_urls`]).
fn client_opens_urls(
    state: &AppState,
    server: &str,
    chain: &DelegationChain,
    session_id: Option<&str>,
    timing: &PostTiming,
) -> bool {
    if timing.initialize {
        return timing.opens_urls;
    }
    session_id
        .zip(SessionOwner::of(chain))
        .is_some_and(|(sid, owner)| {
            let now = state.clock.now();
            state.sessions.opens_urls(server, sid, &owner, now)
        })
}

/// Does every hop of `chain` hold a capability for `server` ([`CapabilitySet::names_server`])?
/// Every hop narrows its parent, so the last decides; all are read so a chain that did not
/// narrow cannot pass on its last hop alone. `false` for a chain without hops.
fn chain_names_server(chain: &DelegationChain, server: &str) -> bool {
    !chain.hops.is_empty()
        && chain
            .hops
            .iter()
            .all(|h| h.capabilities.names_server(server))
}

/// Bind the session id a successful upstream response assigns to the caller, at upstream
/// `server`. In MCP a server
/// assigns the session id on its answer to `initialize`, so only that answer binds one:
/// `opens_session` is set for a `POST` of one `initialize` request that carried no session id.
/// A JSON answer is read whole first ([`initialize_failed`]): one that holds no `result` (a
/// JSON-RPC error) opened no session the client can use, so its id is removed and bound to no
/// one, and an upstream that fails every `initialize` cannot use up the principal's share.
/// On any other answer, a session id other than the one the request carried (`requested`) is
/// removed from the response and bound to no one, as an invalid one is
/// ([`sanitize_session_header`]): otherwise an upstream that names a fresh id on every answer
/// would use up the caller's principal's share (SR-49) with no new session asked for, and the
/// agent would see a session id the proxy does not know. The request's own id sent back
/// passes; the session gate already checked it. A session id
/// already bound to another principal is removed from the response. When the registry has no
/// free slot, the whole response is replaced by `503` `session_registry_full` (SR-36); when the
/// caller's principal already holds its share, by `429` `too_many_sessions` (SR-49). The
/// client cannot use a session the proxy would not let it back into, and no other user's live
/// binding is given up for it. In both refusals the session the upstream just created is
/// deleted there ([`delete_upstream_session`], with the request's `protocol_version`), so
/// refused attempts leave nothing open. `sender` sent the request `response` answers; `None`
/// when none was sent, and then no session was opened. `opens_urls` is what the `initialize`
/// request said of its client; it is kept with the binding ([`SessionRegistry::bind_client`]).
#[allow(clippy::too_many_arguments)]
async fn adopt_session(
    state: &AppState,
    sender: Option<&Sender>,
    server: &str,
    owner: Option<&SessionOwner>,
    requested: Option<&str>,
    opens_session: bool,
    opens_urls: bool,
    protocol_version: Option<&HeaderValue>,
    response: &mut Response,
) {
    let Some(sid) = header_str(response.headers(), HEADER_MCP_SESSION_ID).map(str::to_owned) else {
        return;
    };
    if requested == Some(sid.as_str()) {
        return;
    }
    if !opens_session || requested.is_some() || !response.status().is_success() {
        tracing::warn!(
            session = %session_tag(&sid),
            "upstream named a new session id on an answer that opens no session; header removed"
        );
        response.headers_mut().remove(HEADER_MCP_SESSION_ID);
        return;
    }
    if initialize_failed(response) {
        tracing::warn!(
            session = %session_tag(&sid),
            "upstream named a session id on a failed answer to initialize; header removed"
        );
        response.headers_mut().remove(HEADER_MCP_SESSION_ID);
        return;
    }
    let outcome = match owner {
        Some(o) => {
            let now = state.clock.now();
            state.sessions.bind_client(server, &sid, o, opens_urls, now)
        }
        None => (BindOutcome::Taken, None),
    };
    let (outcome, full_at) = outcome;
    match outcome {
        BindOutcome::Bound => {}
        BindOutcome::Taken => {
            tracing::warn!(
                session = %session_tag(&sid),
                "upstream assigned a session id bound to another principal; header removed"
            );
            response.headers_mut().remove(HEADER_MCP_SESSION_ID);
        }
        BindOutcome::Full => {
            // Which bound: the proxy's own `max_sessions`, or with tenancy the tenant's
            // share, the tenants' total or the whole.
            tracing::warn!(
                session = %session_tag(&sid),
                bound = full_at.map_or("registry_max", crate::session::FullAt::as_str),
                "session registry full; refusing to bind a new session"
            );
            let body = attenuo_error(
                Value::Null,
                CODE_UNAVAILABLE,
                REASON_SESSION_REGISTRY_FULL,
                "attenuo: too many open sessions; try again later",
                Some(serde_json::json!({ "reason": REASON_SESSION_REGISTRY_FULL })),
            );
            let mut resp = json_response(StatusCode::SERVICE_UNAVAILABLE, &body);
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("30"));
            *response = resp;
            delete_upstream_session(sender, &sid, protocol_version).await;
        }
        BindOutcome::PrincipalFull => {
            tracing::warn!(
                session = %session_tag(&sid),
                "principal holds too many sessions; refusing to bind a new one"
            );
            let body = attenuo_error(
                Value::Null,
                CODE_TOO_MANY,
                REASON_TOO_MANY_SESSIONS,
                "attenuo: too many open sessions for this principal at this upstream; close one or try again later",
                Some(serde_json::json!({ "reason": REASON_TOO_MANY_SESSIONS })),
            );
            let mut resp = json_response(StatusCode::TOO_MANY_REQUESTS, &body);
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("30"));
            *response = resp;
            delete_upstream_session(sender, &sid, protocol_version).await;
        }
    }
}

/// What [`buffer_and_rewrite`] leaves with a JSON answer that is one JSON-RPC response with a
/// `result` and no `error`.
#[derive(Clone, Copy)]
struct HasResult;

/// Does the successful answer to `initialize` in `response` hold no usable session? A JSON
/// answer fails when it is not one JSON-RPC response with a `result` and no `error`
/// ([`HasResult`]). An SSE answer is relayed as it streams and not looked at here: it does not
/// fail. Any other answer (no body, no `Content-Type`, another media type, which the client gets
/// as `application/octet-stream`) fails: it holds no answer to `initialize`.
fn initialize_failed(response: &Response) -> bool {
    match media_of_headers(response.headers()) {
        Media::Json => response.extensions().get::<HasResult>().is_none(),
        Media::EventStream => false,
        Media::Other => true,
    }
}

/// The upstream answered `404` to a `POST` or `DELETE` that carried session id `sid` (which
/// the session gate found bound to the caller, `owner`): in MCP that says the session is gone,
/// so its binding at `server` ends here too and stops counting against the principal's share
/// (SR-49). Otherwise an upstream that answers `404` to every session (hostile, or broken)
/// would make a client that opens a new session on `404` use up the principal's bindings
/// there until they expired. Past the session gate the proxy answers `404` itself only in
/// place of an upstream `404` whose body it would not relay, so `404` here is the upstream's.
///
/// The binding is removed only if it is still `owner`'s when the answer comes
/// ([`SessionRegistry::remove_if_owned`]): it may have expired and been bound to someone else
/// while the request was out. A `404` to a `GET` ends nothing: an upstream that serves no
/// listen stream may answer `GET` that way, and the session goes on.
fn forget_lost_session(
    state: &AppState,
    server: &str,
    method: &Method,
    owner: Option<&SessionOwner>,
    sid: Option<&str>,
    response: &Response,
) {
    if response.status() != StatusCode::NOT_FOUND
        || !(method == Method::POST || method == Method::DELETE)
    {
        return;
    }
    let (Some(sid), Some(owner)) = (sid, owner) else {
        return;
    };
    if state.sessions.remove_if_owned(server, sid, owner) {
        tracing::info!(
            session = %session_tag(sid),
            "upstream answered 404 for the session; binding ended"
        );
    }
}

/// After [`adopt_session`]: the digest of the session id the response still carries when the
/// request did not carry it (an `initialize` the upstream answered with a new session that
/// the proxy bound to the caller), for [`Authorizer::record_session`], so the session can be
/// revoked by id. A session id that was refused has been removed from the response by then,
/// so only a binding the proxy made is recorded, and only for a caller whose token verified.
fn new_session_digest(requested: Option<&str>, response: &Response) -> Option<String> {
    if !response.status().is_success() {
        return None;
    }
    let sid = header_str(response.headers(), HEADER_MCP_SESSION_ID)?;
    (requested != Some(sid)).then(|| session_digest(sid))
}

/// The proxy's own `404` for a session it does not know (`session_unknown`), which MCP clients
/// answer by opening a new session.
fn session_unknown() -> Response {
    let body = attenuo_error(
        Value::Null,
        CODE_INVALID_REQUEST,
        REASON_SESSION_UNKNOWN,
        "attenuo: session not found; start a new session",
        None,
    );
    json_response(StatusCode::NOT_FOUND, &body)
}

/// End, at the upstream, a session the proxy refused to bind (SR-49): the MCP `DELETE` with
/// its `Mcp-Session-Id`, and the `Mcp-Protocol-Version` of the request whose answer opened the
/// session when it carried a valid one ([`protocol_version_of`]). The proxy keeps no other
/// record of a session's negotiated version, and a client usually sends none on `initialize`,
/// so this `DELETE` then goes without the header, as before. Best effort: a failure or a
/// timeout is logged, and the refusal stands. `opened_by` sent the request that opened the
/// session; the `DELETE` carries a credential of the same user, and none is fetched for it
/// ([`Sender::for_own_request`]).
async fn delete_upstream_session(
    opened_by: Option<&Sender>,
    session_id: &str,
    protocol_version: Option<&HeaderValue>,
) {
    let Some(sender) = opened_by.map(Sender::for_own_request) else {
        return;
    };
    let tag = session_tag(session_id);
    let mut headers = with_session_header(HeaderMap::new(), Some(session_id));
    if let Some(v) = protocol_version {
        headers.insert(
            HeaderName::from_static(HEADER_MCP_PROTOCOL_VERSION),
            v.clone(),
        );
    }
    let req = sender
        .request(Method::DELETE, headers)
        .timeout(UPSTREAM_DELETE_TIMEOUT);
    let sent = req.send().await;
    if let Ok(resp) = &sent {
        // No agent waits for this answer, so nobody is told to sign in.
        let _ = sender.answered(resp.status());
    }
    match sent {
        Ok(resp) if resp.status().is_success() => {
            tracing::info!(session = %tag, "refused session deleted at the upstream");
        }
        Ok(resp) => tracing::warn!(
            session = %tag,
            status = resp.status().as_u16(),
            "upstream did not accept the DELETE of a refused session"
        ),
        Err(e) => tracing::warn!(
            session = %tag,
            error = ?e.to_string(),
            "DELETE of a refused session at the upstream failed"
        ),
    }
}

/// `400` for a `GET`, `HEAD` or `DELETE` with a body: the proxy decides only on a `POST`'s
/// body, so it sends none on these methods and refuses one rather than drop it unseen.
pub(super) fn body_not_allowed(method: &Method) -> Response {
    tracing::warn!(%method, "request rejected: body on a method that carries none");
    let body = attenuo_error(
        Value::Null,
        CODE_INVALID_REQUEST,
        "invalid_request",
        format!("attenuo: a {method} request carries no body"),
        None,
    );
    json_response(StatusCode::BAD_REQUEST, &body)
}

/// Read the body of a request of `chain` within the proxy's limits
/// ([`crate::request_body::read`]), with the room it takes, to be held until the request is
/// answered. Over a limit is `413` (the bytes are checked against `Content-Length` first, then
/// while reading), no room for a long one `503` `overloaded`, and a broken body `400`.
// The `Err` is a full response, built once per refused request; boxing it buys nothing.
#[allow(clippy::result_large_err)]
async fn read_request_body(
    state: &AppState,
    headers: &HeaderMap,
    chain: &DelegationChain,
    body: Body,
) -> Result<ReadBody, Response> {
    let limits = state.body_limits;
    // A caller is a run: the chain's root lease.
    let run = chain_id_of(chain).unwrap_or_default();
    let caller = BodyCaller {
        run: &run,
        agent: chain.current_agent().map(|a| a.0.as_str()),
    };
    let refused = match request_body::read(
        headers,
        body,
        limits,
        state.body_room.as_ref().map(|r| &*r.0),
        caller,
    )
    .await
    {
        Ok(read) => return Ok(read),
        Err(refused) => refused,
    };
    let too_large = |message: String| {
        tracing::warn!(?limits, "request rejected: body too large");
        let body = attenuo_error(
            Value::Null,
            CODE_INVALID_REQUEST,
            REASON_REQUEST_TOO_LARGE,
            message,
            Some(serde_json::json!({ "reason": REASON_REQUEST_TOO_LARGE })),
        );
        json_response(StatusCode::PAYLOAD_TOO_LARGE, &body)
    };
    Err(match refused {
        BodyRefused::TooManyBytes => too_large(format!(
            "attenuo: request body larger than {} bytes",
            limits.bytes
        )),
        BodyRefused::TooManyValues => too_large(format!(
            "attenuo: request body with more than {} JSON values",
            limits.values
        )),
        BodyRefused::NoRoom => {
            tracing::debug!("request refused: no room for a body of its size");
            let body = attenuo_error(
                Value::Null,
                CODE_UNAVAILABLE,
                REASON_OVERLOADED,
                format!("attenuo: temporarily unavailable: {REASON_OVERLOADED}"),
                Some(serde_json::json!({ "reason": REASON_OVERLOADED })),
            );
            let mut resp = json_response(StatusCode::SERVICE_UNAVAILABLE, &body);
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            resp
        }
        BodyRefused::Broken(e) => {
            tracing::warn!(error = %e, "request body could not be read");
            let body = attenuo_error(
                Value::Null,
                CODE_INVALID_REQUEST,
                "invalid_request",
                "attenuo: request body could not be read",
                None,
            );
            json_response(StatusCode::BAD_REQUEST, &body)
        }
    })
}

/// The refusal of a request, whose JSON-RPC id is `id` when it is one, for which there is no
/// place among the streams open ([`AnswerRoom`]). Nothing was sent.
fn no_stream(full: NoStream, id: Value) -> Response {
    let (status, code, reason, message) = match full {
        NoStream::Principal => (
            StatusCode::TOO_MANY_REQUESTS,
            CODE_TOO_MANY,
            REASON_TOO_MANY_STREAMS,
            "attenuo: too many open streams and calls in progress for this principal; close one or try again later",
        ),
        NoStream::Room(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            CODE_UNAVAILABLE,
            REASON_OVERLOADED,
            "attenuo: temporarily unavailable: overloaded",
        ),
    };
    tracing::debug!(?full, "request refused: no place for one more stream");
    let data = serde_json::json!({ "reason": reason });
    let body = attenuo_error(id, code, reason, message, Some(data));
    let mut resp = json_response(status, &body);
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    resp
}

/// Why reading an upstream body failed.
enum UpstreamBodyError {
    TooLarge,
    Failed(UpstreamFailure),
}

/// Read an upstream body, at most `limit` bytes (checked against `Content-Length` first, then
/// while reading), all of it by `deadline` (the request's, [`send_upstream`]). It is read only as
/// far as `meter` has places for it, which waits for them until the same deadline.
async fn read_upstream_body(
    resp: reqwest::Response,
    limit: usize,
    deadline: tokio::time::Instant,
    meter: &mut Meter,
) -> Result<Bytes, UpstreamBodyError> {
    let declared = resp.content_length().unwrap_or(0);
    let Some(declared) = usize::try_from(declared).ok().filter(|n| *n <= limit) else {
        return Err(UpstreamBodyError::TooLarge);
    };
    let read = async {
        let dear = |_: TooDear| UpstreamBodyError::TooLarge;
        meter.expect(declared).await.map_err(dear)?;
        let mut out = Vec::with_capacity(declared);
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let failed = |e| UpstreamBodyError::Failed(UpstreamFailure::Transport(e));
            let chunk = chunk.map_err(failed)?;
            if out.len() + chunk.len() > limit {
                return Err(UpstreamBodyError::TooLarge);
            }
            meter.read(&chunk).await.map_err(dear)?;
            out.extend_from_slice(&chunk);
        }
        Ok(Bytes::from(out))
    };
    tokio::time::timeout_at(deadline, read)
        .await
        .unwrap_or_else(|_| {
            tracing::error!("upstream body not complete by the response deadline");
            Err(UpstreamBodyError::Failed(UpstreamFailure::Timeout))
        })
}

/// Read an upstream body that is not relayed to its end, as [`read_upstream_body`] does, and keep
/// nothing of it: whether it is empty.
async fn upstream_body_is_empty(
    resp: reqwest::Response,
    limit: usize,
    deadline: tokio::time::Instant,
) -> Result<bool, UpstreamBodyError> {
    let read = async {
        let mut read = 0;
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let failed = |e| UpstreamBodyError::Failed(UpstreamFailure::Transport(e));
            read += chunk.map_err(failed)?.len();
            if read > limit {
                return Err(UpstreamBodyError::TooLarge);
            }
        }
        Ok(read == 0)
    };
    tokio::time::timeout_at(deadline, read)
        .await
        .unwrap_or_else(|_| {
            tracing::error!("upstream body not complete by the response deadline");
            Err(UpstreamBodyError::Failed(UpstreamFailure::Timeout))
        })
}

fn upstream_body_too_large(limit: usize) -> Response {
    tracing::error!(limit, "upstream body larger than the proxy buffers");
    let body = attenuo_error(
        Value::Null,
        CODE_UPSTREAM,
        REASON_UPSTREAM_BODY_TOO_LARGE,
        format!("attenuo: upstream response larger than {limit} bytes"),
        Some(serde_json::json!({ "reason": REASON_UPSTREAM_BODY_TOO_LARGE })),
    );
    json_response(StatusCode::BAD_GATEWAY, &body)
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// Is `value` a session id the proxy takes: non-empty, visible ASCII only (`0x21..=0x7E`), as
/// the MCP specification allows, and at most
/// [`attenuo_core::session_id::MAX_SESSION_ID_BYTES`] long, the bound `attenuo connect`
/// holds to as well ([`attenuo_core::session_id::is_valid_session_id`]).
fn is_valid_session_id(value: &[u8]) -> bool {
    attenuo_core::session_id::is_valid_session_id(value)
}

/// The request's `Mcp-Session-Id`, checked (SR-27). More than one such header, or a value
/// that is not visible ASCII, is refused with `400`: the session gate and the upstream must
/// act on the same, single value, and the proxy forwards only the value returned here.
// The `Err` is a full response, built once per refused request; boxing it buys nothing.
#[allow(clippy::result_large_err)]
fn session_id_of(headers: &HeaderMap) -> Result<Option<String>, Response> {
    let mut values = headers.get_all(HEADER_MCP_SESSION_ID).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    let several = values.next().is_some();
    if several || !is_valid_session_id(first.as_bytes()) {
        tracing::warn!(
            several,
            "request rejected: Mcp-Session-Id header repeated or not visible ASCII"
        );
        let body = attenuo_error(
            Value::Null,
            CODE_INVALID_REQUEST,
            "invalid_request",
            "attenuo: invalid request: exactly one Mcp-Session-Id header, visible ASCII",
            None,
        );
        return Err(json_response(StatusCode::BAD_REQUEST, &body));
    }
    // Visible ASCII is valid UTF-8.
    Ok(Some(String::from_utf8_lossy(first.as_bytes()).into_owned()))
}

/// Add the checked session id to headers bound for the upstream.
fn with_session_header(mut headers: HeaderMap, session_id: Option<&str>) -> HeaderMap {
    if let Some(v) = session_id.and_then(|s| HeaderValue::from_str(s).ok()) {
        headers.insert(HeaderName::from_static(HEADER_MCP_SESSION_ID), v);
    }
    headers
}

/// Drop every `Mcp-Session-Id` of an upstream response unless there is exactly one and it is
/// one the proxy takes ([`is_valid_session_id`]: visible ASCII, at most 256 bytes), so a
/// client never sees two session ids, or one the proxy could not bind (SR-27).
fn sanitize_session_header(headers: &mut HeaderMap) {
    let mut values = headers.get_all(HEADER_MCP_SESSION_ID).iter();
    let Some(first) = values.next() else {
        return;
    };
    let several = values.next().is_some();
    if several || !is_valid_session_id(first.as_bytes()) {
        tracing::warn!(
            several,
            "upstream sent Mcp-Session-Id headers the proxy cannot bind; removed"
        );
        headers.remove(HEADER_MCP_SESSION_ID);
    }
}

/// Is `value` a protocol version of the shape the MCP specification gives its revisions:
/// `YYYY-MM-DD`, exactly ten bytes, ASCII digits and two hyphens? The date itself is not
/// checked: which versions exist is the upstream's business, not the proxy's.
fn is_valid_protocol_version(value: &[u8]) -> bool {
    value.len() == 10
        && value.iter().enumerate().all(|(i, b)| match i {
            4 | 7 => *b == b'-',
            _ => b.is_ascii_digit(),
        })
}

/// The request's `Mcp-Protocol-Version`, when it has exactly one such header and its value is
/// well formed ([`is_valid_protocol_version`]). Anything else (two or more headers, even equal
/// ones; a value of another shape, length or charset) gives `None`: the header is dropped,
/// as every value was before the proxy forwarded it, and the request goes on. It is not
/// refused: the proxy does not negotiate the version, the upstream does, and a client that
/// works today with a value of another shape (one copied from an upstream's `initialize`
/// answer, say) keeps working.
fn protocol_version_of(headers: &HeaderMap) -> Option<HeaderValue> {
    let mut values = headers.get_all(HEADER_MCP_PROTOCOL_VERSION).iter();
    let first = values.next()?;
    let several = values.next().is_some();
    if several || !is_valid_protocol_version(first.as_bytes()) {
        tracing::debug!(
            several,
            "Mcp-Protocol-Version header repeated or not YYYY-MM-DD; not forwarded"
        );
        return None;
    }
    Some(first.clone())
}

/// The headers of the agent's request as they go to the upstream (before
/// [`Sender::request`] adds its credential): [`FORWARD_REQUEST_HEADERS`], the checked
/// session id ([`with_session_header`]) and the checked protocol version
/// ([`protocol_version_of`] of the same headers).
fn upstream_request_headers(
    headers: &HeaderMap,
    session_id: Option<&str>,
    protocol_version: Option<&HeaderValue>,
) -> HeaderMap {
    let mut out = with_session_header(
        forward_headers(headers, FORWARD_REQUEST_HEADERS),
        session_id,
    );
    if let Some(v) = protocol_version {
        out.insert(
            HeaderName::from_static(HEADER_MCP_PROTOCOL_VERSION),
            v.clone(),
        );
    }
    out
}

fn forward_headers(headers: &HeaderMap, names: &[&'static str]) -> HeaderMap {
    let mut out = HeaderMap::new();
    for name in names {
        let name = HeaderName::from_static(name);
        for value in headers.get_all(&name) {
            out.append(name.clone(), value.clone());
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// GET / DELETE: passthrough (SSE listen stream, its answers labelled; session termination)
// ---------------------------------------------------------------------------------------------

async fn handle_passthrough(
    State(state): State<Arc<AppState>>,
    ServerName(server): ServerName,
    OriginalUri(uri): OriginalUri,
    method: Method,
    cert: Option<axum::Extension<ClientCertThumbprint>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let cert = cert.map(|c| c.0);
    let Some(upstream) = state.upstreams.get(&server).cloned() else {
        return unknown_server(&state.logs, &server);
    };
    let otel = otel_request_span(&state, &method, &server, &headers);
    let response = passthrough_request(
        &state, &otel, upstream, server, uri, method, headers, cert, body,
    )
    .instrument(otel.clone())
    .await;
    otel.record(
        "http.response.status_code",
        i64::from(response.status().as_u16()),
    );
    response
}

/// [`handle_passthrough`] for a known upstream, inside its `mcp.request` span `otel`.
#[allow(clippy::too_many_arguments)]
async fn passthrough_request(
    state: &Arc<AppState>,
    otel: &tracing::Span,
    upstream: Arc<Upstream>,
    server: String,
    uri: axum::http::Uri,
    method: Method,
    headers: HeaderMap,
    cert: Option<ClientCertThumbprint>,
    body: Body,
) -> Response {
    let state = state.clone();
    let now = state.clock.now_utc();
    let who = match authenticate_traced(&state, otel, &method, &uri, &headers, cert, now).await {
        Ok(a) => a,
        Err(e) => return unauthorized_with(&state.logs, e, None, state.challenge_extras(&server)),
    };
    let tool = if method == Method::DELETE {
        "http.DELETE"
    } else {
        "http.GET"
    };
    let sid = session_id_of(&headers).ok().flatten();
    if let Err((e, id)) = resource_gate::check(
        &state,
        &who,
        &server,
        resource_gate::Route::Mcp,
        tool,
        sid.as_deref(),
        now,
    )
    .await
    {
        return unauthorized_with(&state.logs, e, id, state.challenge_extras(&server));
    }
    let chain = who.chain.clone();
    if let Err(e) = state.authorizer.check_active(&chain, now).await {
        let id = record_lease_refusal(&state, &who, &server, sid.as_deref(), tool, &e, now).await;
        return unauthorized_with(&state.logs, e, id, state.challenge_extras(&server));
    }
    let session_id = match session_id_of(&headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Some(sid) = session_id.as_deref() {
        otel.record("attenuo.session_tag", session_tag(sid).as_str());
    }
    let caller = match credential_gate(
        &state,
        &upstream,
        &server,
        &method,
        &who,
        session_id.as_deref(),
        now,
    )
    .await
    {
        Ok(caller) => caller,
        Err(resp) => return resp,
    };
    // Nothing decides on the body of a `GET` (the listen stream, `HEAD` too) or a `DELETE`
    // (the session end): one would reach the upstream undecided, so a non-empty one is
    // refused and none is sent.
    match read_request_body(&state, &headers, &chain, body).await {
        Ok(b) if b.bytes.is_empty() => {}
        Ok(_) => return body_not_allowed(&method),
        Err(resp) => return resp,
    }
    let span = request_span(&state, &server, &chain, session_id.as_deref());
    async move {
        let owner =
            match session_gate_traced(&state, &server, &method, &who, session_id.as_deref(), now)
                .await
            {
                Ok(o) => o,
                Err(resp) => return resp,
            };
        let id = session_id.as_deref();
        if let Some((sign_in, record)) =
            sign_in_gate(&state, &caller, &who, &server, &method, id).await
        {
            return sign_in_refusal(&sign_in, record, record.as_slice());
        }
        // Before the check below, as it may take seconds (ADR-0046 section 4). Without it
        // nothing is sent, and a `DELETE` leaves the binding, so the client can try again. A
        // sign-in in its place is shown after the check only: a run that was revoked gets the
        // answer of its lease.
        let sender = match caller.sender().await {
            Ok((sender, _)) => Ok(sender),
            Err(e @ UserCredentialError::SignInRequired(_)) => Err(e),
            Err(e) => return user_credential_failed(&state.logs, &server, e, &[]),
        };
        // The lease check above ran before the client-paced body read, the session gate and the
        // wait for the credential: check again just before the send, at the time it happens, so
        // a lease revoked or expired meanwhile forwards nothing (ADR-0037 section 11).
        let at = state.clock.now_utc();
        if let Err(e) = state.authorizer.check_active(&chain, at).await {
            let id =
                record_lease_refusal(&state, &who, &server, sid.as_deref(), tool, &e, at).await;
            return unauthorized_with(&state.logs, e, id, state.challenge_extras(&server));
        }
        let sender = match sender {
            Ok(sender) => sender,
            Err(e) => return user_credential_failed(&state.logs, &server, e, &[]),
        };
        let is_delete = method == Method::DELETE;
        // Before anything is sent: the listen stream is open from then on. A `DELETE` only frees
        // things, so it is not refused; its answer hardly ever is a stream ([`stream_response`]).
        let place = match (!is_delete).then(|| state.answers_of(&chain).stream(true)) {
            None => None,
            Some(Ok(place)) => Some(place),
            Some(Err(full)) => return no_stream(full, Value::Null),
        };
        tracing::debug!(%method, "forwarding transparently");
        let guard = state.stream_guard(&who, &server, session_id.as_deref());
        // Who gets what the upstream sends on its own in the answer (a `DELETE`'s, a `GET`'s).
        let version = protocol_version_of(&headers);
        let origin = message_origin(
            &state,
            &sender,
            &server,
            None,
            session_id.as_deref(),
            version.as_ref(),
            &who,
        );
        let mut req_headers =
            upstream_request_headers(&headers, session_id.as_deref(), version.as_ref());
        let up = upstream_span(&state, &server, &mut req_headers);
        let req = sender.request(method, req_headers);
        // Headers only: the listen stream and a relayed body stay open as long as they last.
        let deadline = tokio::time::Instant::now() + state.response_timeout;
        let sent = send_upstream(up, req, deadline).await;
        // The client is done with the session: once the `DELETE` went to the upstream and its
        // answer came, or the send failed, the binding is released whatever the upstream
        // answered (`405`, which MCP allows, a `5xx`, a refusal), so a session the upstream
        // will not end does not hold one of the principal's places until its TTL. Only the
        // owner's `DELETE` releases it. The binding is the proxy's own record: an upstream that
        // keeps the session (a `405`, say) still has it open.
        if let (true, Some(sid), Some(o)) = (is_delete, session_id.as_deref(), owner.as_ref()) {
            state.sessions.remove_if_owned(&server, sid, o);
        }
        let sign_in = match &sent {
            Ok(resp) => sender.answered(resp.status()),
            Err(_) => None,
        };
        let mut response = match sent {
            Ok(resp) if sender.echoes_secret_in_headers(resp.headers()) => {
                return secret_echo_response(&server, state.authorizer.as_ref());
            }
            Ok(resp) if has_two_content_types(resp.headers()) => {
                return two_content_types_response(&server);
            }
            // Refused for attenuo's own credentials, not the agent's token: `502`, the body
            // unread, and the upstream's session left as it is (a `DELETE` did not end it,
            // though the proxy's binding of it is released).
            Ok(resp) if refuses_proxy_auth(resp.status()) => {
                if let Some(sign_in) = sign_in {
                    warn_sign_in(&state.logs, &server, "refused by the upstream");
                    return sign_in_refusal(&sign_in, None, &[]);
                }
                return upstream_auth_refused(&upstream, &server, resp.status(), &chain, &[]);
            }
            // A body of an upstream with a credential is read whole and searched (ADR-0030),
            // and a JSON one read for the responses it may not hold.
            Ok(resp)
                if is_delete
                    && (upstream.has_credential()
                        || media_of_headers(resp.headers()) == Media::Json) =>
            {
                buffer_scanned(&state, &sender, &server, &chain, resp, deadline, &origin).await
            }
            Ok(resp) if is_delete => stream_response(&state, resp, guard, place, None, &origin),
            // The listen stream lives as long as the client keeps it open: re-check it
            // (SR-28), count its end, and bound its `stream.end` records per chain and
            // reason. List answers on it (replayed on a resumed stream) are filtered, and
            // responses to allowed calls labelled, like `POST` answers.
            Ok(resp) if is_event_stream(resp.headers()) => {
                // A response here passes only when it answers a request this agent awaits in
                // the session, which it takes. A request sent without a session id (the
                // `initialize` that opened the session, for one) is awaited by its own `POST`
                // alone: an answer to it here is dropped.
                let scope = ResultScope::new(&server, session_id.as_deref(), &chain);
                let answers = Arc::new(BodyAnswers::listen(state.awaited.clone(), scope));
                let mut labeller = Labeller::new(state.authorizer.clone(), answers.clone())
                    .with_origin(origin.clone());
                if !resp.status().is_success() {
                    // An error, not the listen stream: its status is the answer.
                    labeller = labeller.dropping_errors_without_id();
                }
                let guard = guard
                    .listen(state.stream_end_records.clone())
                    .ending_at(sender.stream_end())
                    .ending_when(sender.stream_ends_when());
                let filter = listen_list_filter(&state, &chain, &server, answers);
                let screen = state.screen_lists.then(|| StreamScreen {
                    authorizer: state.authorizer.clone(),
                    chain: chain.clone(),
                    server: server.clone(),
                });
                stream_response_sse(
                    &state,
                    resp,
                    None,
                    guard,
                    place.expect("a listen stream has its place"),
                    Some(filter),
                    screen,
                    Some(labeller),
                    state.echo_check(&sender, &server),
                )
            }
            // Any other success answer to a `GET` is a protocol violation, and the one body
            // that would pass the list filter by: refused. `405` and errors are relayed.
            Ok(resp) if resp.status().is_success() => return upstream_not_event_stream(&resp),
            Ok(resp)
                if upstream.has_credential() || media_of_headers(resp.headers()) == Media::Json =>
            {
                buffer_scanned(&state, &sender, &server, &chain, resp, deadline, &origin).await
            }
            Ok(resp) => stream_response(
                &state,
                resp,
                guard,
                place,
                state.echo_check(&sender, &server),
                &origin,
            ),
            Err(f) => return upstream_error(f),
        };
        let method = if is_delete {
            Method::DELETE
        } else {
            Method::GET
        };
        forget_lost_session(
            &state,
            &server,
            &method,
            owner.as_ref(),
            session_id.as_deref(),
            &response,
        );
        // A `GET` or `DELETE` never opens a session: a new id on its answer is removed.
        adopt_session(
            &state,
            Some(&sender),
            &server,
            owner.as_ref(),
            session_id.as_deref(),
            false,
            false,
            version.as_ref(),
            &mut response,
        )
        .await;
        response
    }
    .instrument(span)
    .await
}

/// The filter of a `GET` listen stream. A response passes only when `answers` admits it: it
/// answers a request awaited in the stream's scope (an upstream answers there after a `202`,
/// and replays the events of a broken `POST` stream when the client resumes with
/// `Last-Event-ID`). Every other response is dropped and counted. Then every response whose
/// `result` holds a list array ([`list_kinds_by_shape`]) is filtered for `chain`, the holder
/// of the stream, through the same [`ListFilter`] as a `POST` answer, and its tools are
/// recorded for SR-25 the same way ([`observe_listed`]).
fn listen_list_filter(
    state: &AppState,
    chain: &DelegationChain,
    server: &str,
    answers: Arc<BodyAnswers>,
) -> impl FnMut(&mut Value) + Send + 'static {
    let caps = chain.effective_capabilities().cloned().unwrap_or_default();
    let server = server.to_owned();
    let listed = state.listed.clone();
    let authorizer = state.authorizer.clone();
    let logs = state.logs.clone();
    move |body: &mut Value| {
        if !admit_answers(
            &answers,
            body,
            authorizer.as_ref(),
            &logs,
            DroppedResponsesOn::Listen,
        ) {
            return;
        }
        let messages: Vec<&mut Value> = match body {
            Value::Array(items) => items.iter_mut().collect(),
            other => vec![other],
        };
        for msg in messages {
            let pending = list_kinds_by_shape(msg);
            if pending.is_empty() {
                continue;
            }
            let filter = ListFilter::new(&pending, &caps, &server);
            observe_listed(&filter, msg, &server, &listed, authorizer.as_ref());
            let removed = filter.apply_message(msg);
            if removed > 0 {
                tracing::debug!(removed, "filtered list result on the listen stream");
            }
        }
    }
}

/// Filter, for `caps`, every response in `body` (a message or a batch) whose `result` holds a
/// list array ([`list_kinds_by_shape`]), whatever request it answers. A client may route an
/// answer to another awaited request (a `ping` with id `1`) to a list request whose id it
/// reads as the same (`1.0`), so an admitted response is never relayed with entries the chain
/// could not use. Nothing is added; a non-list result that carries such a member loses entries.
fn filter_lists_by_shape(body: &mut Value, caps: &CapabilitySet, server: &str) {
    let messages: Vec<&mut Value> = match body {
        Value::Array(items) => items.iter_mut().collect(),
        other => vec![other],
    };
    for msg in messages {
        let kinds = list_kinds_by_shape(msg);
        if kinds.is_empty() {
            continue;
        }
        let removed = ListFilter::new(&kinds, caps, server).apply_message(msg);
        if removed > 0 {
            tracing::debug!(removed, "filtered a list-shaped result");
        }
    }
}

/// Filter each list answer in `body` (a message or a batch) admitted by `answers` as the list
/// request it took ([`BodyAnswers::take_list`]), after recording the tools a `tools/list`
/// answer names ([`observe_listed`]).
fn filter_claimed_lists(
    answers: &BodyAnswers,
    body: &mut Value,
    caps: &CapabilitySet,
    server: &str,
    listed: &ListedTools,
    authorizer: &dyn Authorizer,
) -> usize {
    let messages: Vec<&mut Value> = match body {
        Value::Array(items) => items.iter_mut().collect(),
        other => vec![other],
    };
    let mut removed = 0;
    for msg in messages {
        let Some(list) = answers.take_list(msg) else {
            continue;
        };
        let taken = [list];
        let filter = ListFilter::new(&taken, caps, server);
        observe_listed(&filter, msg, server, listed, authorizer);
        removed += filter.apply_message(msg);
    }
    removed
}

/// Drop every response in `body` that `answers` does not admit ([`BodyAnswers::admit`]): count
/// them, and log them in `logs`' bound. Returns whether anything is left; a body with nothing left is `null`.
fn admit_answers(
    answers: &BodyAnswers,
    body: &mut Value,
    authorizer: &dyn Authorizer,
    logs: &LogWindow,
    on: DroppedResponsesOn,
) -> bool {
    let dropped = answers.admit_body(body);
    if dropped > 0 {
        // At the upstream's pace (an event of the listen stream each): counted every time,
        // logged at warn level once per path and window.
        bounded_warn!(
            logs.admit(&format!("dropped\0{}", on.as_str())),
            dropped,
            on = on.as_str(),
            "upstream responses that answer no awaited request dropped"
        );
        authorizer.observe_dropped_responses(on, dropped);
    }
    !body.is_null()
}

/// `502` for an upstream that answered a `GET` with a success status and a body that is not
/// SSE ([`REASON_UPSTREAM_NOT_EVENT_STREAM`]). The status and content type are logged; the
/// body is dropped unread, which closes the upstream connection, and no session it may
/// assign is bound.
fn upstream_not_event_stream(resp: &reqwest::Response) -> Response {
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
    tracing::error!(
        status = resp.status().as_u16(),
        content_type = ?content_type,
        "upstream answered GET with a success status that is not an SSE stream; refused"
    );
    let body = attenuo_error(
        Value::Null,
        CODE_UPSTREAM,
        REASON_UPSTREAM_NOT_EVENT_STREAM,
        "attenuo: upstream answered GET without an event stream",
        Some(serde_json::json!({ "reason": REASON_UPSTREAM_NOT_EVENT_STREAM })),
    );
    json_response(StatusCode::BAD_GATEWAY, &body)
}

/// The answer to a failed upstream request: `502` [`REASON_UPSTREAM_UNREACHABLE`] for a
/// transport failure, `504` [`REASON_UPSTREAM_TIMEOUT`] for a missed deadline. The `reqwest`
/// error names the internal upstream URL and the transport failure: it is logged, and the
/// client gets only the reason code (SR-17).
fn upstream_error(failure: UpstreamFailure) -> Response {
    let (status, message) = match &failure {
        UpstreamFailure::Transport(err) => {
            tracing::error!(error = ?err.to_string(), "upstream request failed");
            (StatusCode::BAD_GATEWAY, "attenuo: upstream unreachable")
        }
        UpstreamFailure::Timeout => {
            tracing::error!("upstream did not answer by the response deadline");
            (StatusCode::GATEWAY_TIMEOUT, "attenuo: upstream timed out")
        }
    };
    let body = attenuo_error(
        Value::Null,
        CODE_UPSTREAM,
        failure.reason(),
        message,
        Some(serde_json::json!({ "reason": failure.reason() })),
    );
    json_response(status, &body)
}

/// The answer to a request whose user's credential for `server` could not be had (ADR-0046
/// section 5): nothing was sent to the upstream. `502` `-32005` when trying again does not help,
/// `503` with `Retry-After` when it may, and `403` when the user has to sign in and the request
/// can have no answer of its own ([`sign_in_refusal`]). Never a `401`: the agent's attenuo token
/// is fine.
/// `decision_ids` are those of the request's calls. The log line is bounded per upstream and
/// reason; the source logs the cause.
fn user_credential_failed(
    logs: &LogWindow,
    server: &str,
    error: UserCredentialError,
    decision_ids: &[Uuid],
) -> Response {
    let (reason, retry_after, message) = match &error {
        UserCredentialError::SignInRequired(sign_in) => {
            warn_sign_in(logs, server, "with the credential");
            return sign_in_refusal(sign_in, None, decision_ids);
        }
        UserCredentialError::UserRefused => (
            REASON_UPSTREAM_USER_REFUSED,
            None,
            "attenuo: this user can get no credential for the upstream",
        ),
        UserCredentialError::BrokerUnusable => (
            REASON_UPSTREAM_CREDENTIAL_UNAVAILABLE,
            None,
            "attenuo: the user's credential for the upstream cannot be had",
        ),
        UserCredentialError::Unavailable {
            retry_after_seconds,
        } => (
            REASON_UPSTREAM_CREDENTIAL_UNAVAILABLE,
            Some(*retry_after_seconds),
            "attenuo: the user's credential for the upstream cannot be had now; retry later",
        ),
        UserCredentialError::KeysUnavailable {
            retry_after_seconds,
        } => (
            REASON_ENCRYPTION_KEY_UNAVAILABLE,
            Some(*retry_after_seconds),
            "attenuo: the keys that open the user's stored login are unavailable; retry later",
        ),
        UserCredentialError::SignerUnavailable {
            retry_after_seconds,
        } => (
            REASON_SIGNER_UNAVAILABLE,
            Some(*retry_after_seconds),
            "attenuo: the signer is unavailable; retry later",
        ),
    };
    bounded_warn!(
        logs.admit(&format!("user_credential\0{server}\0{reason}\0{}", retry_after.is_some())),
        server = ?server,
        reason,
        error = %error,
        "request not sent: no credential of its user for the upstream"
    );
    let (status, number) = match retry_after {
        None => (StatusCode::BAD_GATEWAY, CODE_UPSTREAM),
        Some(_) => (StatusCode::SERVICE_UNAVAILABLE, CODE_UNAVAILABLE),
    };
    let body = attenuo_error(
        Value::Null,
        number,
        reason,
        message,
        Some(serde_json::json!({ "reason": reason })),
    );
    let mut resp = json_response(status, &body);
    if let Some(seconds) = retry_after {
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(seconds.max(1)));
    }
    add_decision_header(&mut resp, decision_ids);
    resp
}

/// Does an upstream answer with `status` refuse the proxy's request for the credentials of
/// attenuo's hop to the upstream: `401`, or `407` as an answer (see
/// [`REASON_UPSTREAM_AUTH_REFUSED`] for where one can come from)? Neither is about the agent's
/// attenuo token, so neither is relayed
/// ([`upstream_auth_refused`]). A `403` is: it is the upstream's answer to a request it could
/// authenticate, and without a `WWW-Authenticate` challenge (never forwarded) it sends an MCP
/// client to no authorization step.
fn refuses_proxy_auth(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::UNAUTHORIZED | StatusCode::PROXY_AUTHENTICATION_REQUIRED
    )
}

/// `502` [`REASON_UPSTREAM_AUTH_REFUSED`] in place of an upstream's `401` or `407`
/// ([`refuses_proxy_auth`]). An agent that got the `401` would read it as attenuo's own: an MCP
/// client would start OAuth discovery against attenuo or fetch a new attenuo token, which
/// cannot help. The upstream's body is dropped unread (it may describe the upstream's
/// credential problem), and so is its challenge. The error log names the upstream, the status,
/// the kind of credential configured for it (never a value), the run (`chain_id`) and the
/// decisions of the request's allowed calls, whose ids also go in `X-Attenuo-Decision-Id`.
/// Counted, like every answer, in `http_requests_total` under its `502`.
fn upstream_auth_refused(
    upstream: &Upstream,
    server: &str,
    status: StatusCode,
    chain: &DelegationChain,
    decision_ids: &[Uuid],
) -> Response {
    let credential = upstream.credential_kind().unwrap_or("none");
    let chain_id = chain_id_of(chain);
    let decisions: Vec<String> = decision_ids.iter().map(ToString::to_string).collect();
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        tracing::error!(
            server = ?server,
            status = status.as_u16(),
            credential,
            chain_id = ?chain_id,
            decision_ids = ?decisions,
            "the upstream, a reverse proxy in front of it, or a forward proxy before a plain \
             http upstream answered 407 (proxy credentials asked for); the agent gets 502 \
             upstream_auth_refused"
        );
    } else {
        tracing::error!(
            server = ?server,
            status = status.as_u16(),
            credential,
            chain_id = ?chain_id,
            decision_ids = ?decisions,
            "the upstream refused the proxy's credential for it (missing, wrong or expired; one \
             shared by all users is set in [upstreams.credential]); the agent gets 502 \
             upstream_auth_refused"
        );
    }
    let body = attenuo_error(
        Value::Null,
        CODE_UPSTREAM,
        REASON_UPSTREAM_AUTH_REFUSED,
        "attenuo: the upstream refused attenuo's credentials for it; the agent's token is not \
         the cause",
        Some(serde_json::json!({ "reason": REASON_UPSTREAM_AUTH_REFUSED })),
    );
    let mut resp = json_response(StatusCode::BAD_GATEWAY, &body);
    add_decision_header(&mut resp, decision_ids);
    resp
}

// ---------------------------------------------------------------------------------------------
// POST: JSON-RPC messages
// ---------------------------------------------------------------------------------------------

/// What the proxy decided about the messages of one HTTP request.
#[derive(Default)]
struct Screened {
    /// Messages to send upstream, in request order.
    forward: Vec<Value>,
    /// Responses the proxy produced itself (denials, invalid params).
    replies: Vec<Value>,
    /// Decision ids of every `tools/call`, in request order.
    decision_ids: Vec<Uuid>,
    /// Ids and kinds of the list requests (`tools/list`, `resources/list`,
    /// `resources/templates/list`, `prompts/list`), whose responses must be filtered.
    list_requests: Vec<(Value, ListKind)>,
    /// Result of the lease check made for messages forwarded without a per-call decision;
    /// made at most once per HTTP request.
    lease_check: Option<Result<(), AuthError>>,
    /// The audit record of a failed lease check ([`record_lease_refusal`]): written for this
    /// HTTP request (at most one), or the earlier record of its window that stands for it.
    lease_refusal: Option<Uuid>,
    /// Allowed mediated calls whose responses must be labelled before they are relayed
    /// (ADR-0009).
    results: Vec<PendingResult>,
    /// The kind of credential the request that forwards these messages carries (ADR-0030),
    /// for [`ToolCall::upstream_credential`]. Set before screening; `None` for a gateway's
    /// question (`ext_authz`), whose forwarding the proxy does not do.
    upstream_credential: Option<&'static str>,
    /// The allowed calls among `forward`, for the re-check before the forward
    /// ([`recheck_before_forward`]).
    allowed: Vec<AllowedCall>,
    /// A message was screened after an allowed call, so that call's own re-check (in its
    /// decision) is no longer the last check before the forward. Also set when the request
    /// waited for the user's credential ([`Caller::sender`], ADR-0046 section 4): the last
    /// check was before the wait.
    recheck: bool,
}

/// An allowed call of one HTTP request, kept for [`recheck_before_forward`].
struct AllowedCall {
    /// Its message's index in [`Screened::forward`].
    forward_at: usize,
    /// Its index in [`Screened::decision_ids`], which holds its allow's id.
    decision_at: usize,
    /// The JSON-RPC id of its message.
    id: Value,
    call: ToolCall,
}

/// Stage timings of one `POST`, filled in by [`handle_post_inner`] and reported by
/// [`handle_post`] once the response is ready, and what else that needs of the request sent.
#[derive(Default)]
struct PostTiming {
    /// At least one message got a per-call decision.
    decided: bool,
    /// The body is one `initialize` request: its answer may assign a session
    /// ([`adopt_session`]).
    initialize: bool,
    /// Its client said there that it opens URLs for its user
    /// ([`upstream_requests::client_opens_urls`]).
    opens_urls: bool,
    /// The upstream round trip, up to its response headers.
    upstream: Option<Duration>,
    /// When the upstream's response headers arrived.
    upstream_done: Option<Instant>,
    /// What sent the request to the upstream, for the `DELETE` of a session its answer opened.
    sender: Option<Sender>,
}

async fn handle_post(
    State(state): State<Arc<AppState>>,
    ServerName(server): ServerName,
    OriginalUri(uri): OriginalUri,
    cert: Option<axum::Extension<ClientCertThumbprint>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let cert = cert.map(|c| c.0);
    let started = Instant::now();
    let Some(upstream) = state.upstreams.get(&server).cloned() else {
        return unknown_server(&state.logs, &server);
    };
    let otel = otel_request_span(&state, &Method::POST, &server, &headers);
    let response = post_request(
        &state, &otel, &upstream, &server, &uri, &headers, cert, body, started,
    )
    .instrument(otel.clone())
    .await;
    otel.record(
        "http.response.status_code",
        i64::from(response.status().as_u16()),
    );
    response
}

/// [`handle_post`] for a known upstream, inside its `mcp.request` span `otel`.
#[allow(clippy::too_many_arguments)]
async fn post_request(
    state: &AppState,
    otel: &tracing::Span,
    upstream: &Arc<Upstream>,
    server: &str,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    cert: Option<ClientCertThumbprint>,
    body: Body,
    started: Instant,
) -> Response {
    let now = state.clock.now_utc();
    let who = match authenticate_traced(state, otel, &Method::POST, uri, headers, cert, now).await {
        Ok(a) => a,
        Err(e) => return unauthorized_with(&state.logs, e, None, state.challenge_extras(server)),
    };
    let sid = session_id_of(headers).ok().flatten();
    if let Err((e, id)) = resource_gate::check(
        state,
        &who,
        server,
        resource_gate::Route::Mcp,
        "http.POST",
        sid.as_deref(),
        now,
    )
    .await
    {
        return unauthorized_with(&state.logs, e, id, state.challenge_extras(server));
    }
    let chain = &who.chain;
    let session_id = match session_id_of(headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Some(sid) = session_id.as_deref() {
        otel.record("attenuo.session_tag", session_tag(sid).as_str());
    }
    let caller = match credential_gate(
        state,
        upstream,
        server,
        &Method::POST,
        &who,
        session_id.as_deref(),
        now,
    )
    .await
    {
        Ok(caller) => caller,
        Err(resp) => return resp,
    };
    // Read only after authentication, so an anonymous caller cannot make the proxy buffer.
    let ReadBody {
        bytes: body,
        taken: _taken,
    } = match read_request_body(state, headers, chain, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    // The client paces the body: decide at the time it arrived, not when the headers did, so
    // a lease that expired during the upload is refused.
    let now = state.clock.now_utc();
    let span = request_span(state, server, chain, session_id.as_deref());
    async {
        let owner = match session_gate_traced(
            state,
            server,
            &Method::POST,
            &who,
            session_id.as_deref(),
            now,
        )
        .await
        {
            Ok(o) => o,
            Err(resp) => return resp,
        };
        let mut timing = PostTiming::default();
        let version = protocol_version_of(headers);
        let mut response = handle_post_inner(
            state,
            &caller,
            server,
            &who,
            session_id.as_deref(),
            version.as_ref(),
            headers,
            body,
            &mut timing,
        )
        .await;
        forget_lost_session(
            state,
            server,
            &Method::POST,
            owner.as_ref(),
            session_id.as_deref(),
            &response,
        );
        adopt_session(
            state,
            timing.sender.as_ref(),
            server,
            owner.as_ref(),
            session_id.as_deref(),
            timing.initialize,
            timing.opens_urls,
            version.as_ref(),
            &mut response,
        )
        .await;
        if let Some(digest) = new_session_digest(session_id.as_deref(), &response) {
            state
                .authorizer
                .record_session(&who.chain, server, &digest, now)
                .await;
        }
        if timing.decided {
            report_post_timing(state, &timing, started);
        }
        response
    }
    .instrument(span)
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_post_inner(
    state: &AppState,
    caller: &Caller,
    server: &str,
    who: &Authenticated,
    session_id: Option<&str>,
    protocol_version: Option<&HeaderValue>,
    headers: &HeaderMap,
    body: Bytes,
    timing: &mut PostTiming,
) -> Response {
    let chain = &who.chain;
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = ?e.to_string(), "request body is not JSON");
            let body = attenuo_error(
                Value::Null,
                CODE_PARSE_ERROR,
                "parse_error",
                format!("attenuo: parse error: {e}"),
                None,
            );
            return json_response(StatusCode::BAD_REQUEST, &body);
        }
    };

    let (messages, is_batch) = match parsed {
        Value::Array(items) => (items, true),
        Value::Object(_) => (vec![parsed], false),
        _ => {
            let body = attenuo_error(
                Value::Null,
                CODE_INVALID_REQUEST,
                "invalid_request",
                "attenuo: invalid request: expected a JSON-RPC object or batch",
                None,
            );
            return json_response(StatusCode::BAD_REQUEST, &body);
        }
    };
    timing.initialize = !is_batch
        && messages
            .first()
            .is_some_and(|m| is_request(m) && method_of(m) == Some("initialize"));
    // Read here, as the screening removes the member for some upstreams.
    timing.opens_urls = timing.initialize && upstream_requests::client_opens_urls(&messages[0]);
    if is_batch && messages.is_empty() {
        let body = attenuo_error(
            Value::Null,
            CODE_INVALID_REQUEST,
            "invalid_request",
            "attenuo: invalid request: empty batch",
            None,
        );
        return json_response(StatusCode::BAD_REQUEST, &body);
    }
    if is_batch && messages.len() > MAX_BATCH_MESSAGES {
        return batch_too_large(&state.logs, server, messages.len());
    }
    // A message that is not a well-formed JSON-RPC request, notification or response never
    // reaches the upstream, whatever the lease or the decision would say: the upstream could
    // read it as something other than what was screened. A single one is refused with `400`;
    // in a batch, each gets its own error and the rest go on. One with member names that
    // differ only in case is left to the screening, which refuses it as such.
    let mut malformed = Vec::new();
    let mut first_problem = None;
    let messages: Vec<Value> = messages
        .into_iter()
        .filter(|m| match client_envelope_problem(m) {
            _ if m.is_object() && jsonrpc::member_case_conflict(m).is_some() => true,
            None => true,
            Some(detail) => {
                first_problem.get_or_insert(detail);
                malformed.push(malformed_reply(m, detail));
                false
            }
        })
        .collect();
    report_malformed(state, server, malformed.len(), first_problem);
    if !is_batch {
        if let Some(reply) = malformed.pop() {
            return json_response(StatusCode::BAD_REQUEST, &reply);
        }
    }

    // Whether the client sent a request, forwarded or not, or a malformed message it gets an
    // error for: only then does it read the body for answers. The upstream's answers in it are
    // still only those to this `POST`'s own requests, so a notification gets none.
    let carried_request = !malformed.is_empty() || messages.iter().any(asks);
    let mut screened = Screened {
        upstream_credential: caller.upstream().credential_kind(),
        replies: malformed,
        ..Screened::default()
    };
    // Every request is awaited from now until it is answered. With a session id, in the
    // session (upstream, session, run), where its answer may come in this body, on the `GET`
    // listen stream, or in another `POST` body of the same agent: one entry per id over all
    // the agents of the run, as the upstream keys requests by session and id, so a request
    // whose id is awaited there already is refused here, before it is screened or sent, unless
    // it may take the old entry's place (`AwaitedResults::reserve`), and so is one past what
    // its agent, session or run, or the proxy, may await at once: nothing in flight is
    // dropped to make room for it. Without a session id, by
    // this `POST` alone. Either way, so is a request whose id this `POST` asked for before, an
    // id longer than `MAX_REQUEST_ID_BYTES`, and every request past the first
    // `MAX_AWAITED_RESULTS_PER_SESSION`, whose ids are not even copied.
    let scope = ResultScope::new(server, session_id, chain);
    let asking: Vec<&Value> = messages
        .iter()
        .filter(|m| asks(m))
        .take(MAX_AWAITED_RESULTS_PER_SESSION + 1)
        .collect();
    let asked: Vec<Value> = asking.iter().filter_map(|m| m.get("id").cloned()).collect();
    // The names of the chain, which the entry of each allowed call keeps while its answer is
    // awaited, as the record of the answer names them: worked out once, for a request that
    // may be such a call. In a session they are bounded: a call whose chain names more is
    // refused here, whenever it is sent with this token.
    let is_call = |m: &Value| method_of(m).is_some_and(is_labelled_method);
    let names = asking
        .iter()
        .any(|m| is_call(m))
        .then(|| Arc::new(ChainNames::of(chain)));
    let refused: Vec<Option<IdRefused>> = match &names {
        Some(n) if scope.shared() && chain_names_too_long(n) => asking
            .iter()
            .map(|m| is_call(m).then_some(IdRefused::ChainTooLong))
            .collect(),
        _ => Vec::new(),
    };
    let reservation = state
        .awaited
        .reserve_with(&scope, &asked, &refused, Instant::now());
    // Until the request is sent, dropping the hold releases the entries; after, it leaves
    // those not answered behind. It goes with the body, so the `POST` ends with its body.
    let mut hold = Hold::new(state.awaited.clone(), scope.clone(), reservation.owner);
    // A request refused here is refused for a token whose lease is live only: a revoked or
    // expired one gets the lease refusal (`401` for a single message), as it would have once
    // screened, and never `429` or `400`. The check is cached for the screening below.
    let refused_first = messages
        .iter()
        .filter(|m| asks(m))
        .enumerate()
        .find(|(i, _)| !matches!(reservation.ids.get(*i), Some(Ok(()))))
        .map(|(_, m)| refused_tool_name(method_of(m)));
    if let Some(tool) = refused_first {
        let now = state.clock.now_utc();
        let check = state.authorizer.check_active(chain, now).await;
        if let Err(e) = &check {
            screened.lease_refusal =
                record_lease_refusal(state, who, server, session_id, tool, e, now).await;
        }
        screened.lease_check = Some(check);
    }
    let lease_refused = match &screened.lease_check {
        Some(Err(e)) => Some(unauthorized_body(Value::Null, e, screened.lease_refusal)),
        _ => None,
    };
    let mut verdicts = reservation.ids.into_iter();
    let messages: Vec<Value> = messages
        .into_iter()
        .filter(|m| {
            if !asks(m) {
                return true;
            }
            let why = match verdicts.next() {
                Some(Ok(())) => return true,
                Some(Err(why)) => why,
                None => IdRefused::TooMany,
            };
            screened
                .replies
                .push(lease_refused.clone().unwrap_or_else(|| id_refused(why)));
            false
        })
        .collect();
    // A single request refused for its id: `400`, as a request the proxy cannot take; `429`
    // when it was refused because too many requests are awaited, so the client backs off. A
    // token whose lease is not live gets `401` below instead.
    if !is_batch && messages.is_empty() && lease_refused.is_none() {
        if let Some(reply) = screened.replies.pop() {
            if reply["error"]["data"]["code"] == REASON_TOO_MANY_AWAITED {
                let mut resp = json_response(StatusCode::TOO_MANY_REQUESTS, &reply);
                resp.headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from(1u32));
                return resp;
            }
            return json_response(StatusCode::BAD_REQUEST, &reply);
        }
    }
    // Whether the user has to sign in first (ADR-0046 section 8). Then nothing is decided, and
    // dropping the hold releases the ids awaited. Asked only when there is something to decide.
    if caller.has_sign_in() && !messages.is_empty() && lease_refused.is_none() {
        let post = &Method::POST;
        if let Some((sign_in, record)) =
            sign_in_gate(state, caller, who, server, post, session_id).await
        {
            let opens_urls = client_opens_urls(state, server, chain, session_id, timing);
            let errors = messages
                .iter()
                .filter(|m| asks(m))
                .map(|m| sign_in_error(id_of(m), &sign_in, opens_urls, record));
            screened.replies.extend(errors);
            if screened.replies.is_empty() {
                return sign_in_refusal(&sign_in, record, record.as_slice());
            }
            screened.decision_ids.extend(record);
            return local_answer(screened, is_batch, session_id);
        }
        // The answer may have taken a while: a lease check from before it is not the last one.
        screened.recheck |= screened.lease_check.is_some();
    }
    // A place among the streams open, before anything is decided: whether the answer is a stream
    // is known only once the upstream has done what it was asked for.
    let place = if carried_request && !messages.is_empty() && lease_refused.is_none() {
        match state.answers_of(chain).stream(false) {
            Ok(place) => Some(place),
            Err(full) => {
                // As above: a token whose lease is not live gets the refusal of its lease.
                let now = state.clock.now_utc();
                if let Err(e) = state.authorizer.check_active(chain, now).await {
                    let tool = refused_tool_name(messages.first().and_then(method_of));
                    let id =
                        record_lease_refusal(state, who, server, session_id, tool, &e, now).await;
                    return unauthorized_with(&state.logs, e, id, state.challenge_extras(server));
                }
                let id = if is_batch {
                    Value::Null
                } else {
                    id_of(&messages[0])
                };
                return no_stream(full, id);
            }
        }
    } else {
        None
    };
    for msg in messages {
        // An allowed call before this message was re-checked before it was screened.
        screened.recheck |= !screened.allowed.is_empty();
        // A decision written after the lease check cached for earlier undecided messages:
        // that check is no longer the last one before the forward.
        let checked = matches!(screened.lease_check, Some(Ok(())));
        let decided = screened.decision_ids.len();
        // At the time it is screened: the decisions before it in the batch took time, and a
        // lease may have expired meanwhile.
        let at = state.clock.now_utc();
        screen_message(state, who, server, session_id, msg, at, &mut screened).await;
        screened.recheck |= checked && screened.decision_ids.len() > decided;
    }
    timing.decided = !screened.decision_ids.is_empty();
    // The credential, once everything is decided and only for a request that has something to
    // forward (ADR-0046 section 4), so a denied call asks for none. Getting it may take
    // seconds: the lease check below comes after it. Without it nothing is sent, and dropping
    // the hold releases the ids awaited, so the client may use them again. The calls stay
    // allowed in the log, as when the upstream is down.
    let mut sender = None;
    if !screened.forward.is_empty() {
        match caller.sender().await {
            Ok((ready, waited)) => {
                sender = Some(ready);
                screened.recheck |= waited;
            }
            Err(UserCredentialError::SignInRequired(sign_in)) => {
                // The leases first, as before a send: a run revoked meanwhile gets the answer
                // of its lease below, and no page.
                recheck_before_forward(state, who, server, session_id, &mut screened).await;
                if !screened.forward.is_empty() {
                    let stops = stop_for_sign_in(state, chain, &mut screened).await;
                    warn_sign_in(&state.logs, server, "with the credential");
                    let opens = client_opens_urls(state, server, chain, session_id, timing);
                    return not_forwarded(screened, &sign_in, opens, &stops, is_batch, session_id);
                }
            }
            Err(e) => {
                return user_credential_failed(&state.logs, server, e, &screened.decision_ids)
            }
        }
    }
    if needs_recheck(state, &screened) {
        recheck_before_forward(state, who, server, session_id, &mut screened).await;
    }

    // A single message that was refused only because the token's lease is inactive is an
    // authentication failure for the whole request.
    if !is_batch && screened.forward.is_empty() && screened.decision_ids.is_empty() {
        if let Some(Err(e)) = screened.lease_check.take() {
            return unauthorized_with(
                &state.logs,
                e,
                screened.lease_refusal,
                state.challenge_extras(server),
            );
        }
    }

    // Nothing left to forward: answer locally.
    let Some(sender) = sender.filter(|_| !screened.forward.is_empty()) else {
        return local_answer(screened, is_batch, session_id);
    };

    // Forward exactly what was screened, re-encoded. The original bytes are never sent: JSON
    // with duplicate member names parses differently across implementations (serde_json keeps
    // the last, others keep the first), so forwarding the raw body would let a client get
    // `{"method":"ping",...,"method":"tools/call"}`-style messages past screening. A batch also
    // drops the messages the proxy answered itself.
    let encoded = if is_batch {
        serde_json::to_vec(&screened.forward)
    } else {
        serde_json::to_vec(&screened.forward[0])
    };
    let upstream_body = match encoded {
        Ok(v) => Bytes::from(v),
        Err(e) => {
            tracing::error!(error = %e, "re-encoding the screened request failed");
            let body = attenuo_error(
                Value::Null,
                CODE_INVALID_REQUEST,
                "invalid_request",
                "attenuo: invalid request",
                None,
            );
            return json_response(StatusCode::BAD_REQUEST, &body);
        }
    };
    let mut req_headers = upstream_request_headers(headers, session_id, protocol_version);
    req_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    // The reserved entries now say what they wait for: an allowed call, to be labelled
    // wherever its answer comes; a list request (SR-87), to be filtered; any other request
    // (`ping`, ...), whose answer only needs a request it answers. The entry of a request the
    // proxy refused or answered itself is dropped. Once the request may have reached the
    // upstream, the entries of a `POST` that ends without their answers (timed out, `401`/
    // `407`, an error, a client that stopped reading) are left behind: in a session the
    // upstream may still answer on the listen stream. They are dropped when the upstream
    // could not be reached at all, or a body was withheld for holding the credential.
    let own_ids: Vec<Value> = screened
        .forward
        .iter()
        .filter(|m| asks(m))
        .filter_map(|m| m.get("id").cloned())
        .collect();
    let other_ids: Vec<Value> = own_ids
        .iter()
        .filter(|id| {
            !screened.results.iter().any(|p| same_id(&p.id, id))
                && !screened.list_requests.iter().any(|(l, _)| same_id(l, id))
        })
        .cloned()
        .collect();
    let names = names.unwrap_or_else(|| Arc::new(ChainNames::of(chain)));
    let own_calls: Vec<AwaitedCall> = screened
        .results
        .iter()
        .map(|p| AwaitedCall::new(p, &names))
        .collect();
    let forwarded = Forwarded {
        calls: &own_calls,
        lists: &screened.list_requests,
        others: &other_ids,
    };
    state.awaited.settle(&scope, hold.owner(), forwarded);
    // From here the request may reach the upstream.
    hold.sending();
    let up = upstream_span(state, server, &mut req_headers);
    let sent = Instant::now();
    // The headers, and a body the proxy buffers, must be in by then; a streamed body is not
    // cut by it.
    let deadline = tokio::time::Instant::now() + state.response_timeout;
    let sender = &*timing.sender.insert(sender);
    let req = sender
        .request(Method::POST, req_headers)
        .body(upstream_body);
    let resp = match send_upstream(up, req, deadline).await {
        Ok(r) => r,
        Err(f) => {
            // The calls were decided and allowed: their ids go with the failure, so the agent
            // can name them (a refund, say). They are left behind when the request may have
            // reached the upstream, which may still answer on the listen stream; when no
            // connection was made, nothing can answer them, and the client may send them again.
            if f.never_sent() {
                hold.release();
            }
            let mut resp = upstream_error(f);
            add_decision_header(&mut resp, &screened.decision_ids);
            return resp;
        }
    };
    let sign_in = sender.answered(resp.status());
    if sender.echoes_secret_in_headers(resp.headers()) {
        // Withheld. The upstream got the requests and may still answer them on the listen
        // stream, so their entries are left behind, as after any other failure.
        return secret_echo_response(server, state.authorizer.as_ref());
    }
    if refuses_proxy_auth(resp.status()) {
        // Refused for attenuo's own credentials. The allowed calls and list requests are left
        // behind, as on a transport failure: an upstream that answered `401` here could still
        // send their answers on the listen stream, and there they must be labelled and
        // filtered like any late answer (fail safe).
        if let Some(sign_in) = sign_in {
            // The calls were sent, so their allow stands with no follow-up.
            warn_sign_in(&state.logs, server, "refused by the upstream");
            let opens_urls = client_opens_urls(state, server, chain, session_id, timing);
            let none = HashMap::new();
            return not_forwarded(screened, &sign_in, opens_urls, &none, is_batch, session_id);
        }
        return upstream_auth_refused(
            sender.upstream(),
            server,
            resp.status(),
            chain,
            &screened.decision_ids,
        );
    }
    if has_two_content_types(resp.headers()) {
        // The calls are left behind, as on a transport failure: their answers may still come
        // on the listen stream, where they are labelled like any late answer.
        let mut resp = two_content_types_response(server);
        add_decision_header(&mut resp, &screened.decision_ids);
        return resp;
    }
    let headers_in = Instant::now();
    timing.upstream = Some(headers_in - sent);
    timing.upstream_done = Some(headers_in);
    // From the upstream's response headers to the response handed back: the exported
    // `attenuo.response` span. Results recorded while the body is buffered are its children.
    let response_span = tracing::info_span!(target: OTEL_TARGET, "attenuo.response");
    async {
        // Clients route a response by its id, whatever body it comes in. So a response in this
        // body is relayed only when it answers one of this `POST`'s own requests, or a request
        // of its scope (upstream, session, run) still awaited when the response is read, which
        // it then takes: an answer to an earlier call is labelled here (SR-85), and one to an
        // earlier list request filtered (SR-87). Any other response is dropped. A `POST` whose
        // client sent no request gets no body at all: the client reads none.
        let Some(place) = place else {
            let status = resp.status();
            let upstream_headers = resp.headers().clone();
            drop(resp);
            let mut response = build_response(status, &upstream_headers, Body::empty());
            add_decision_header(&mut response, &screened.decision_ids);
            return response;
        };
        let answers = Arc::new(
            BodyAnswers::post(own_ids, own_calls, screened.list_requests.clone()).held(hold),
        );
        let lists = answers.clone();
        let labeller = Some(
            Labeller::new(state.authorizer.clone(), answers.clone()).with_origin(message_origin(
                state,
                sender,
                server,
                Some(names),
                session_id,
                protocol_version,
                who,
            )),
        );
        let content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|ct| ct.trim_start().to_ascii_lowercase())
            .unwrap_or_default();
        let media = media_of_headers(resp.headers());
        let is_json = media == Media::Json;
        let is_sse = media == Media::EventStream;

        let mut response = if is_json {
            buffer_and_rewrite(
                state,
                sender,
                resp,
                chain,
                server,
                &screened,
                &lists,
                labeller.as_ref(),
                is_batch,
                session_id.is_some(),
                deadline,
            )
            .await
        } else if is_sse {
            // The list response is an event of the stream, alone or inside a batch: filter each
            // event as it passes; label every response to an allowed call the same way. Replies
            // the proxy generated itself lead the stream.
            let prelude = sse_prelude(&screened.replies);
            let guard = state.stream_guard(who, server, session_id);
            let filter = {
                let lists = lists.clone();
                let caps = chain.effective_capabilities().cloned().unwrap_or_default();
                let server = server.to_owned();
                let listed = state.listed.clone();
                let authorizer = state.authorizer.clone();
                let logs = state.logs.clone();
                move |msg: &mut Value| {
                    if !admit_answers(
                        &lists,
                        msg,
                        authorizer.as_ref(),
                        &logs,
                        DroppedResponsesOn::Post,
                    ) {
                        return;
                    }
                    let removed = filter_claimed_lists(
                        &lists,
                        msg,
                        &caps,
                        &server,
                        &listed,
                        authorizer.as_ref(),
                    );
                    if removed > 0 {
                        tracing::debug!(removed, "filtered list result in SSE stream");
                    }
                    filter_lists_by_shape(msg, &caps, &server);
                }
            };
            let screen = state.screen_lists.then(|| StreamScreen {
                authorizer: state.authorizer.clone(),
                chain: chain.clone(),
                server: server.to_owned(),
            });
            stream_response_sse(
                state,
                resp,
                prelude,
                guard,
                place,
                Some(filter),
                screen,
                labeller,
                state.echo_check(sender, server),
            )
        } else {
            // Neither JSON nor SSE, whatever the status (a `202` too): the proxy cannot find
            // the results or the lists in it, so it can neither record nor filter them, and an
            // unrecorded result or an unfiltered list must not reach the agent (ADR-0009). Such
            // a body is never relayed: an empty one (a redirect, a `202`, say) carries nothing
            // and keeps its status; any other fails closed, as a client may still read it as an
            // answer, to this request or to a call remembered while it was read.
            let status = resp.status();
            let upstream_headers = resp.headers().clone();
            let empty = upstream_body_is_empty(resp, state.max_upstream_body, deadline).await;
            // What is pending once the body is in, not as the headers arrived.
            let lists_now = lists.may_answer();
            let own_calls = labeller.as_ref().is_some_and(Labeller::has_own_calls);
            match empty {
                Ok(true) if status.is_success() && !screened.replies.is_empty() => {
                    own_replies(&screened, is_batch)
                }
                Ok(true) => build_response(status, &upstream_headers, Body::empty()),
                // The upstream lost the session: its body is dropped, but the `404` stays, so
                // the binding is ended ([`forget_lost_session`]) and the client opens a new
                // session. The request's own calls stay awaited until they expire, as after any
                // other `404`: the upstream's word that they never ran is not taken, so a result
                // it sends later for one of them is still recorded and labelled.
                Ok(_) | Err(UpstreamBodyError::TooLarge)
                    if status == StatusCode::NOT_FOUND && session_id.is_some() =>
                {
                    session_unknown()
                }
                // An error with nothing of the request's own pending, and no list awaited:
                // the status stays, the body is dropped.
                Ok(_) | Err(UpstreamBodyError::TooLarge)
                    if !status.is_success() && !lists_now && !own_calls =>
                {
                    tracing::warn!(
                        content_type = ?content_type,
                        status = %status,
                        "upstream error body of another media type dropped"
                    );
                    build_response(status, &upstream_headers, Body::empty())
                }
                Ok(_) | Err(UpstreamBodyError::TooLarge) => match labeller.as_ref() {
                    Some(labeller) if !lists_now => {
                        tracing::error!(
                            content_type = ?content_type,
                            status = %status,
                            "upstream answered a mediated call with a body the proxy cannot label"
                        );
                        label_failure(&screened, labeller, is_batch)
                    }
                    _ => {
                        tracing::error!(
                            content_type = ?content_type,
                            status = %status,
                            "upstream answered a list request with a body the proxy cannot filter"
                        );
                        let body = attenuo_error(
                            Value::Null,
                            CODE_UPSTREAM,
                            REASON_UPSTREAM_INVALID_RESPONSE,
                            "attenuo: upstream answered a list request with an unsupported \
                             content type",
                            None,
                        );
                        json_response(StatusCode::BAD_GATEWAY, &body)
                    }
                },
                Err(UpstreamBodyError::Failed(f)) => upstream_error(f),
            }
        };
        add_decision_header(&mut response, &screened.decision_ids);
        response
    }
    .instrument(response_span)
    .await
}

/// The proxy's own replies to a `POST` of which nothing is sent, or whose sending gave nothing to
/// relay: `200` with the reply, or an array of them for a batch, the session id of the request,
/// and the decision ids.
fn local_answer(mut screened: Screened, is_batch: bool, session_id: Option<&str>) -> Response {
    let body = if is_batch {
        Value::Array(screened.replies)
    } else {
        screened.replies.pop().unwrap_or(Value::Null)
    };
    let mut resp = json_response(StatusCode::OK, &body);
    if let Some(sid) = session_id.and_then(|s| HeaderValue::from_str(s).ok()) {
        resp.headers_mut()
            .insert(HeaderName::from_static(HEADER_MCP_SESSION_ID), sid);
    }
    add_decision_header(&mut resp, &screened.decision_ids);
    resp
}

/// The follow-up `deny` record of each allowed call that is not sent because the source asked
/// for a sign-in in place of a credential ([`Authorizer::stop_allowed`]). Its id takes the place
/// of the allow's in the answer, as after a failed lease check. The ids, by the place of the
/// call in [`Screened::forward`]. A message that was not decided gets no record.
async fn stop_for_sign_in(
    state: &AppState,
    chain: &DelegationChain,
    screened: &mut Screened,
) -> HashMap<usize, Uuid> {
    let allowed = std::mem::take(&mut screened.allowed);
    if allowed.is_empty() {
        return HashMap::new();
    }
    let calls: Vec<(ToolCall, Uuid)> = allowed
        .iter()
        .map(|a| (a.call.clone(), screened.decision_ids[a.decision_at]))
        .collect();
    let reason = REASON_UPSTREAM_SIGN_IN_REQUIRED;
    let why = "the user has to sign in for the upstream first";
    let now = state.clock.now_utc();
    let stops = state
        .authorizer
        .stop_allowed(chain, &calls, reason, why, now)
        .await;
    let stopped = allowed.iter().zip(stops);
    stopped
        .map(|(a, stop)| {
            screened.decision_ids[a.decision_at] = stop.decision_id;
            (a.forward_at, stop.decision_id)
        })
        .collect()
}

/// The answer to a `POST` whose messages to forward need a sign-in of the user: the replies the
/// proxy has already, and [`sign_in_error`] for each request among those messages. `records` are
/// the follow-up records of [`stop_for_sign_in`]. `403` when there is nothing to answer.
fn not_forwarded(
    mut screened: Screened,
    sign_in: &SignIn,
    opens_urls: bool,
    records: &HashMap<usize, Uuid>,
    is_batch: bool,
    session_id: Option<&str>,
) -> Response {
    let errors = screened
        .forward
        .iter()
        .enumerate()
        .filter(|(_, m)| asks(m))
        .map(|(i, m)| sign_in_error(id_of(m), sign_in, opens_urls, records.get(&i).copied()));
    screened.replies.extend(errors);
    if screened.replies.is_empty() {
        return sign_in_refusal(sign_in, None, &screened.decision_ids);
    }
    local_answer(screened, is_batch, session_id)
}

/// `400` [`REASON_BATCH_TOO_LARGE`] for a batch of `len` messages, more than
/// [`MAX_BATCH_MESSAGES`]: nothing of it is screened, decided or forwarded.
fn batch_too_large(logs: &LogWindow, server: &str, len: usize) -> Response {
    bounded_warn!(
        logs.admit(&format!("batch_too_large\0{server}")),
        server = ?server,
        messages = len,
        "request refused: batch holds too many messages"
    );
    let body = attenuo_error(
        Value::Null,
        CODE_INVALID_REQUEST,
        REASON_BATCH_TOO_LARGE,
        format!("attenuo: invalid request: a batch may hold at most {MAX_BATCH_MESSAGES} messages"),
        Some(serde_json::json!({ "reason": REASON_BATCH_TOO_LARGE })),
    );
    json_response(StatusCode::BAD_REQUEST, &body)
}

/// The refusal of a request whose id cannot be awaited ([`AwaitedResults::reserve`]). Its
/// id is null: the id it carries may be that of a request still awaited, and the client must
/// not take the refusal for that request's answer.
fn id_refused(why: IdRefused) -> Value {
    let detail = match why {
        IdRefused::InUse => "a request with this id is still awaited".to_owned(),
        IdRefused::Repeated => "the batch holds this id twice".to_owned(),
        IdRefused::TooLong => format!("the id is longer than {MAX_REQUEST_ID_BYTES} bytes"),
        IdRefused::NotAnId => "the id is not a string or a number".to_owned(),
        IdRefused::ChainTooLong => {
            tracing::warn!("call refused before it was sent: its chain names too much to await");
            return attenuo_error(
                Value::Null,
                CODE_INVALID_REQUEST,
                REASON_CHAIN_TOO_LONG,
                format!(
                    "attenuo: the token's delegation chain names more than \
                     {MAX_AWAITED_CHAIN_BYTES} bytes, more than a call awaited in a session may keep"
                ),
                Some(serde_json::json!({ "reason": REASON_CHAIN_TOO_LONG })),
            );
        }
        IdRefused::TooMany => {
            format!("more than {MAX_AWAITED_RESULTS_PER_SESSION} requests in one batch")
        }
        IdRefused::Full => {
            tracing::warn!("request refused before it was sent: too many requests awaited");
            return attenuo_error(
                Value::Null,
                CODE_TOO_MANY,
                REASON_TOO_MANY_AWAITED,
                "attenuo: too many requests awaiting an answer; retry once some are answered",
                Some(serde_json::json!({ "reason": REASON_TOO_MANY_AWAITED })),
            );
        }
    };
    tracing::warn!(detail, "request refused before it was sent");
    attenuo_error(
        Value::Null,
        CODE_INVALID_REQUEST,
        "invalid_request",
        format!("attenuo: invalid request: {detail}"),
        None,
    )
}

/// The answer to `msg`, a message a client sent that is not well-formed JSON-RPC for `detail`
/// ([`client_envelope_problem`]): `-32600` with code `malformed_message`, for the message's
/// `id` when it is a string or a number, else `null`, as JSON-RPC answers a request whose id
/// cannot be read. It writes no log line: the caller writes one per request
/// ([`report_malformed`]).
pub(super) fn malformed_reply(msg: &Value, detail: &str) -> Value {
    let id = match msg.get("id") {
        Some(id @ (Value::String(_) | Value::Number(_))) => id.clone(),
        _ => Value::Null,
    };
    attenuo_error(
        id,
        CODE_INVALID_REQUEST,
        "malformed_message",
        format!("attenuo: invalid request: {detail}"),
        None,
    )
}

/// Count and log the messages of one request refused as not well-formed JSON-RPC: each is
/// counted ([`Authorizer::observe_malformed_messages`]), and one line is written for the
/// request, with how many it held and the first one's `detail`, bounded per upstream and
/// window ([`crate::log_window`]); nothing when `count` is 0.
fn report_malformed(state: &AppState, server: &str, count: usize, first: Option<&str>) {
    if count == 0 {
        return;
    }
    state.authorizer.observe_malformed_messages(count);
    let logs = &state.logs;
    bounded_warn!(
        logs.admit(&format!("malformed\0{server}")),
        server = ?server,
        count,
        detail = first.unwrap_or_default(),
        "messages refused: not well-formed JSON-RPC"
    );
}

/// Is `msg` a request a client expects an answer to: a string `method` and a non-null `id`?
/// A client's response to a server request has an id but asks nothing.
fn asks(msg: &Value) -> bool {
    is_request(msg) && method_of(msg).is_some()
}

/// Report the proxy's own stages of a `POST` that carried a decided call: to the authorizer
/// ([`Authorizer::observe_stage`]) and as one debug event.
fn report_post_timing(state: &AppState, timing: &PostTiming, started: Instant) {
    let done = Instant::now();
    let total = done - started;
    let response = timing.upstream_done.map(|t| done - t);
    let a = &state.authorizer;
    if let Some(d) = timing.upstream {
        a.observe_stage(Stage::Upstream, d);
    }
    if let Some(d) = response {
        a.observe_stage(Stage::Response, d);
    }
    a.observe_stage(Stage::Total, total);
    tracing::debug!(
        upstream_us = timing.upstream.map(micros),
        response_us = response.map(micros),
        total_us = micros(total),
        "proxy stages"
    );
}

/// A duration in whole microseconds for a log field, saturating at `u64::MAX` (about 584,000
/// years, so never reached in practice).
fn micros(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX)
}

/// Classify one JSON-RPC message and route it. See the method table in the crate docs.
///
/// - `tools/call`, `resources/read`, `resources/subscribe`, `prompts/get`,
///   `completion/complete` and every unrecognised non-notification method get an
///   authorization decision; only an allow is forwarded.
/// - Allowlisted methods and `notifications/*` are forwarded, after a lease check. (A
///   `notifications/*` message with an `id` was refused before, as malformed.)
async fn screen_message(
    state: &AppState,
    who: &Authenticated,
    server: &str,
    session_id: Option<&str>,
    mut msg: Value,
    now: OffsetDateTime,
    out: &mut Screened,
) {
    let chain = &who.chain;
    // An upstream that matches member names without regard to case would read another
    // message than the one screened here (SR-133): refuse it, as a request that cannot be
    // read one way. A notification is dropped.
    if let Some(detail) = jsonrpc::member_case_conflict(&msg) {
        tracing::warn!(
            detail,
            "message refused: member names that differ only in case"
        );
        if is_request(&msg) {
            out.replies.push(attenuo_error(
                id_of(&msg),
                CODE_INVALID_REQUEST,
                "invalid_request",
                format!("attenuo: invalid request: {detail}"),
                None,
            ));
        }
        return;
    }
    // A member the envelope does not define is removed, as from what an upstream sends
    // (`strip_to_envelope`): the upstream gets only what was read here. A case variant of a
    // member name was refused above, so none is removed that a decoder could read as one.
    strip_to_envelope(&mut msg);
    // The approval token is for the decision, never for the upstream (ADR-0009). Removed
    // before anything below reads the params, so it is in no `ToolCall` and no call hash.
    let approval_token = match take_approval_token(&mut msg) {
        Ok(t) => t,
        Err(detail) => {
            if is_request(&msg) {
                out.replies.push(attenuo_error(
                    id_of(&msg),
                    CODE_INVALID_PARAMS,
                    "invalid_params",
                    format!("attenuo: invalid params: {detail}"),
                    None,
                ));
            }
            return;
        }
    };
    let method = method_of(&msg).map(str::to_owned);
    let Some(method) = method else {
        // A response to a server-initiated request, or something malformed: the upstream
        // decides. Still requires a live lease.
        if lease_live(state, who, server, session_id, &msg, now, out).await {
            out.forward.push(msg);
        }
        return;
    };

    if is_passthrough_method(&method) {
        if !lease_live(state, who, server, session_id, &msg, now, out).await {
            return;
        }
        if let Some(kind) = ListKind::from_method(&method) {
            if is_request(&msg) {
                out.list_requests.push((id_of(&msg), kind));
            }
        }
        if method == "initialize" {
            // The upstream is not told the client takes a kind of request the proxy refuses.
            if let Some(upstream) = state.upstreams.get(server) {
                upstream_requests::strip_client_capabilities(&mut msg, upstream);
            }
        }
        out.forward.push(msg);
        return;
    }

    // Everything else needs a decision. Work out the ToolCall.
    let id = id_of(&msg);
    let params = msg.get("params");
    let str_param = |key: &str| {
        params
            .and_then(|p| p.get(key))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let invalid = |detail: &str| {
        tracing::warn!(method = ?method, detail = ?detail, "invalid params");
        attenuo_error(
            id.clone(),
            CODE_INVALID_PARAMS,
            "invalid_params",
            format!("attenuo: invalid params: {detail}"),
            None,
        )
    };
    let (tool, arguments) = match method.as_str() {
        jsonrpc::METHOD_TOOLS_CALL => {
            let Some(name) = str_param("name") else {
                out.replies.push(invalid("tools/call requires params.name"));
                return;
            };
            if let Some(reason) = tool_name_refusal(state, server, &name) {
                refuse_call(state, who, server, session_id, &name, id, reason, now, out).await;
                return;
            }
            let arguments = match params.and_then(|p| p.get("arguments")) {
                None | Some(Value::Null) => Value::Object(Default::default()),
                Some(v @ Value::Object(_)) => v.clone(),
                Some(_) => {
                    // `ToolCall` would read a non-object as "no arguments", so policy would see
                    // something other than what the upstream receives. Refuse it (SR-07).
                    out.replies
                        .push(invalid("tools/call params.arguments must be an object"));
                    return;
                }
            };
            (name, arguments)
        }
        jsonrpc::METHOD_RESOURCES_READ | jsonrpc::METHOD_RESOURCES_SUBSCRIBE => {
            let Some(uri) = str_param("uri") else {
                out.replies
                    .push(invalid(&format!("{method} requires params.uri")));
                return;
            };
            (method.clone(), serde_json::json!({ "uri": uri }))
        }
        jsonrpc::METHOD_PROMPTS_GET => {
            let Some(name) = str_param("name") else {
                out.replies
                    .push(invalid("prompts/get requires params.name"));
                return;
            };
            let arguments = params
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| Value::Object(Default::default()));
            (
                method.clone(),
                serde_json::json!({ "name": name, "arguments": arguments }),
            )
        }
        // `completion/complete` and unknown methods: the whole params object is the input.
        _ => match params {
            None | Some(Value::Null) => (method.clone(), Value::Object(Default::default())),
            Some(v @ Value::Object(_)) => (method.clone(), v.clone()),
            Some(_) => {
                // As for `tools/call` arguments: policy would decide "no arguments" and the
                // upstream would get the array.
                out.replies
                    .push(invalid(&format!("{method} params must be an object")));
                return;
            }
        },
    };

    let mut call = ToolCall::new(server, tool.clone(), arguments)
        .with_dpop_bound(who.dpop_bound)
        .with_cert_bound(who.cert_bound)
        .with_upstream_credential(out.upstream_credential);
    if let Some(sid) = session_id {
        // Policy and the audit log see a stable hash prefix, not the session id (SR-11).
        call = call.with_session(session_tag(sid));
    }
    let ctx = CallContext {
        approval_token,
        jkt: who.jkt.clone(),
        x5t_s256: who.x5t_s256.clone(),
        // The chain is the presented token's own (ADR-0033).
        token_presented: true,
    };
    let verdict = state
        .authorizer
        .authorize_with(chain, &call, &ctx, now)
        .await;
    // Method and tool name are the caller's: Debug-format them so a newline cannot forge a
    // log line (SR-18).
    tracing::info!(
        method = ?method,
        tool = ?tool,
        decision = ?verdict.decision,
        reason = ?verdict.reason,
        decision_id = %verdict.decision_id,
        "request authorized"
    );
    out.decision_ids.push(verdict.decision_id);
    if verdict.is_allow() {
        out.allowed.push(AllowedCall {
            forward_at: out.forward.len(),
            decision_at: out.decision_ids.len() - 1,
            id: id.clone(),
            call: call.clone(),
        });
        // Every request that reaches this line was decided, so its answer is labelled
        // whatever its method is (`label::is_labelled_method`).
        if is_request(&msg) {
            out.results.push(PendingResult {
                id,
                call,
                decision_id: verdict.decision_id,
                origin: state.authorizer.trace().and_then(|h| h.current()),
            });
        }
        out.forward.push(msg);
    } else {
        let refusal = if verdict.reason == REASON_APPROVAL_REQUIRED {
            approval_required_response(
                id,
                verdict.decision_id,
                &call.call_hash(),
                verdict.approval.as_ref(),
                verdict.untrusted_args.as_ref(),
            )
        } else {
            jsonrpc::with_declined(
                denied_response_with(
                    id,
                    &verdict.reason,
                    verdict.decision_id,
                    verdict.limit.as_ref(),
                    verdict.untrusted_args.as_ref(),
                ),
                verdict.declined.as_ref(),
            )
        };
        let refusal = jsonrpc::with_unnamed(
            refusal,
            verdict.untrusted_args_left_out,
            verdict.index_incomplete,
        );
        out.replies
            .push(jsonrpc::with_usage(refusal, verdict.usage.as_ref()));
    }
}

/// Whether the request must have its chain checked once more just before the forward
/// (ADR-0037 section 11): a message was screened after an allowed call or after the cached
/// lease check of an undecided message, or the request waited for the user's credential after
/// it ([`Screened::recheck`]), or the request carries an
/// allowed call and the authorizer does not re-check after its own append
/// ([`Authorizer::rechecks_after_append`]).
fn needs_recheck(state: &AppState, screened: &Screened) -> bool {
    !screened.forward.is_empty()
        && (screened.recheck
            || (!screened.allowed.is_empty() && !state.authorizer.rechecks_after_append()))
}

/// The lease re-check just before the forward (ADR-0037 section 11), for a request whose
/// last check is behind it ([`needs_recheck`]). The chain (one for the whole request) is
/// checked again: through [`Authorizer::recheck_allowed`] when the request carries allowed
/// calls, which records a follow-up for each when the chain is dead, else through
/// [`Authorizer::check_active`]. While the chain is live, `out` stays as it is. If it is no
/// longer live, nothing of the request is forwarded: each allowed call gets the denial of a lease
/// refusal, with the id of the record that stops it in place of its allow's; the undecided
/// messages are refused as [`lease_live`] refuses them, under one lease refusal record
/// ([`record_lease_refusal`]), requests with the `-32001` reply and notifications dropped. What
/// the calls would have answered is no longer awaited, and no list answer is expected.
async fn recheck_before_forward(
    state: &AppState,
    who: &Authenticated,
    server: &str,
    session_id: Option<&str>,
    out: &mut Screened,
) {
    let allowed = std::mem::take(&mut out.allowed);
    let now = state.clock.now_utc();
    let (err, stops) = if allowed.is_empty() {
        match state.authorizer.check_active(&who.chain, now).await {
            Ok(()) => return,
            Err(e) => (e, Vec::new()),
        }
    } else {
        let calls: Vec<(ToolCall, Uuid)> = allowed
            .iter()
            .map(|a| (a.call.clone(), out.decision_ids[a.decision_at]))
            .collect();
        match state
            .authorizer
            .recheck_allowed(&who.chain, &calls, now)
            .await
        {
            Ok(()) => {
                out.allowed = allowed;
                return;
            }
            Err(stops) => {
                let reason = stops
                    .first()
                    .map(|s| s.reason.clone())
                    .unwrap_or_else(|| "lease_error".to_string());
                (AuthError::LeaseInactive(reason), stops)
            }
        }
    };
    tracing::warn!(
        reason = ?err.reason(),
        calls = allowed.len(),
        "request not forwarded: its leases were not live when checked again before the forward"
    );
    let forward = std::mem::take(&mut out.forward);
    let decided: std::collections::HashSet<usize> = allowed.iter().map(|a| a.forward_at).collect();
    // One record for the undecided messages, under the method of the first, as for a failed
    // cached check. An authorizer that answered fewer denials than calls leaves the calls
    // after the last denial with no record that stops them: they share that record too.
    let short = allowed.get(stops.len()).map(|a| a.forward_at);
    let refused = forward
        .iter()
        .enumerate()
        .find(|(i, _)| !decided.contains(i))
        .map(|(_, m)| m)
        .or_else(|| short.map(|i| &forward[i]))
        .map(|m| refused_tool_name(method_of(m)));
    let refusal = match refused {
        Some(tool) => record_lease_refusal(state, who, server, session_id, tool, &err, now).await,
        None => None,
    };
    // Calls left with no record id at all (the refusal could not be written).
    let mut unnamed = Vec::new();
    let mut stops = stops.into_iter();
    let mut by_forward: HashMap<usize, (AllowedCall, Option<AuthDecision>)> = allowed
        .into_iter()
        .map(|a| (a.forward_at, (a, stops.next())))
        .collect();
    for (i, msg) in forward.into_iter().enumerate() {
        match by_forward.remove(&i) {
            Some((a, stop)) => {
                // An authorizer that answered too few denials fails closed with the reason,
                // naming the lease refusal record, or no record when it could not be written.
                let (stop_reason, stop_id) = match &stop {
                    Some(s) => (s.reason.as_str(), Some(s.decision_id)),
                    None => (err.reason(), refusal),
                };
                match stop_id {
                    Some(id) => {
                        out.decision_ids[a.decision_at] = id;
                        out.replies.push(denied_response(a.id, stop_reason, id));
                    }
                    None => {
                        unnamed.push(a.decision_at);
                        let mut reply = denied_response(a.id, stop_reason, Uuid::nil());
                        if let Some(data) = reply["error"]["data"].as_object_mut() {
                            data.remove("decision_id");
                        }
                        out.replies.push(reply);
                    }
                }
            }
            None if is_request(&msg) => {
                out.replies
                    .push(unauthorized_body(id_of(&msg), &err, refusal));
            }
            None => {}
        }
    }
    // The allow ids of calls that name no record are not answered either: the call was
    // stopped, and its allow does not say so.
    unnamed.sort_unstable();
    for at in unnamed.into_iter().rev() {
        out.decision_ids.remove(at);
    }
    out.lease_refusal = refusal;
    // A single message stopped here with no record that names it is answered as a lease
    // refused before the forward is: `401` ([`unauthorized_with`]), which only the proxy
    // sends, so a client can trust that the lease is gone. A call named by a record keeps its
    // denial, whose id the `X-Attenuo-Decision-Id` header carries.
    out.lease_check = Some(Err(err));
    out.results.clear();
    out.list_requests.clear();
}

/// Remove `params._meta["dev.attenuo/approval"]` from `msg` and return it; drop `_meta` when
/// nothing else is left in it, so the message is what it would be without the token. `Err`
/// when the value is not a string.
fn take_approval_token(msg: &mut Value) -> Result<Option<String>, &'static str> {
    let Some(params) = msg.get_mut("params").and_then(Value::as_object_mut) else {
        return Ok(None);
    };
    let Some(meta) = params.get_mut("_meta").and_then(Value::as_object_mut) else {
        return Ok(None);
    };
    let Some(token) = meta.remove(META_APPROVAL_KEY) else {
        return Ok(None);
    };
    if meta.is_empty() {
        params.remove("_meta");
    }
    match token {
        Value::String(t) => Ok(Some(t)),
        _ => Err("params._meta[\"dev.attenuo/approval\"] must be a string"),
    }
}

/// Why a `tools/call` for `name` must be refused before a decision, if it must (SR-25): the
/// name is not a valid tool name, or (with `require_listed_tools`) neither the upstream listed
/// it nor the catalog knows it.
fn tool_name_refusal(state: &AppState, server: &str, name: &str) -> Option<&'static str> {
    if attenuo_core::names::check_tool_name(name).is_err() {
        return Some(REASON_INVALID_NAME);
    }
    if state.require_listed_tools
        && !state.listed.contains(server, name)
        && !state.authorizer.knows_tool(server, name)
    {
        return Some(REASON_TOOL_NOT_LISTED);
    }
    None
}

/// Deny a `tools/call` the proxy refuses on its own: record it through
/// [`Authorizer::record_rejection`] and reply with a denial.
#[allow(clippy::too_many_arguments)]
async fn refuse_call(
    state: &AppState,
    who: &Authenticated,
    server: &str,
    session_id: Option<&str>,
    name: &str,
    id: Value,
    reason: &'static str,
    now: OffsetDateTime,
    out: &mut Screened,
) {
    let mut call = ToolCall::new(server, name, serde_json::json!({}))
        .with_dpop_bound(who.dpop_bound)
        .with_cert_bound(who.cert_bound);
    if let Some(sid) = session_id {
        call = call.with_session(session_tag(sid));
    }
    let decision_id = state
        .authorizer
        .record_rejection(&who.chain, &call, reason, now)
        .await;
    // `name` is caller-controlled: Debug-format it so it cannot forge log lines.
    tracing::warn!(tool = ?name, reason, %decision_id, "tools/call refused");
    out.decision_ids.push(decision_id);
    out.replies.push(denied_response(id, reason, decision_id));
}

/// Lease check for a message forwarded without a decision. On failure, a request gets a
/// `-32001` reply and a notification is dropped; returns whether to forward. The first failure
/// of an HTTP request is recorded ([`record_lease_refusal`]) under the method of the message
/// that met it.
async fn lease_live(
    state: &AppState,
    who: &Authenticated,
    server: &str,
    session_id: Option<&str>,
    msg: &Value,
    now: OffsetDateTime,
    out: &mut Screened,
) -> bool {
    if out.lease_check.is_none() {
        // `now` is the time this message is screened, not the request's: in a batch, the
        // decisions before it took time, and a lease may have expired meanwhile.
        let check = state.authorizer.check_active(&who.chain, now).await;
        if let Err(e) = &check {
            let tool = refused_tool_name(method_of(msg));
            out.lease_refusal =
                record_lease_refusal(state, who, server, session_id, tool, e, now).await;
        }
        out.lease_check = Some(check);
    }
    match out.lease_check.as_ref() {
        Some(Err(e)) => {
            tracing::warn!(reason = ?e.reason(), "request refused: lease inactive");
            if is_request(msg) {
                out.replies
                    .push(unauthorized_body(id_of(msg), e, out.lease_refusal));
            }
            false
        }
        _ => true,
    }
}

/// Read a JSON upstream response fully, filter list results and merge in the replies
/// the proxy generated for a batch, then re-encode.
#[allow(clippy::too_many_arguments)]
async fn buffer_and_rewrite(
    state: &AppState,
    sender: &Sender,
    resp: reqwest::Response,
    chain: &DelegationChain,
    server: &str,
    screened: &Screened,
    lists: &Arc<BodyAnswers>,
    labeller: Option<&Labeller>,
    is_batch: bool,
    in_session: bool,
    deadline: tokio::time::Instant,
) -> Response {
    let status = resp.status();
    let headers = resp.headers().clone();
    // The upstream's `404` to a session stays one when its body is empty, too large, not JSON
    // or left with nothing, so the binding ends ([`forget_lost_session`]) and the client opens
    // a new session. A body that holds the upstream's credential is a `502` at any status.
    let session_lost = status == StatusCode::NOT_FOUND && in_session;
    let mut meter = state.meter(chain, Values::default());
    let read = read_upstream_body(resp, state.max_upstream_body, deadline, &mut meter);
    let bytes = match read.await {
        Ok(b) => b,
        Err(UpstreamBodyError::TooLarge) if session_lost => return session_unknown(),
        Err(UpstreamBodyError::TooLarge) => {
            return upstream_body_too_large(state.max_upstream_body)
        }
        Err(UpstreamBodyError::Failed(f)) => return upstream_error(f),
    };
    // Nobody gets this body: the answers in it, and the request's own requests it may answer,
    // keep their ids spent; the others are left behind ([`Labeller::withhold`]).
    let withheld = |body: Option<&Value>| {
        if let Some(l) = labeller {
            l.withhold(body);
        }
        secret_echo_response(server, state.authorizer.as_ref())
    };
    if sender.echoes_secret(&bytes) {
        let parsed: Option<Value> = serde_json::from_slice(&bytes).ok();
        return withheld(parsed.as_ref());
    }
    let mut value: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) if session_lost => return session_unknown(),
        // An empty body answers nothing, so it hides nothing either: relayed as it is when no
        // call or list of this request awaits an answer in it (SR-85 reads the bodies of
        // requests that only might hold an earlier call's answer).
        Err(_)
            if bytes.is_empty()
                && screened.list_requests.is_empty()
                && labeller.is_none_or(|l| !l.has_own_calls()) =>
        {
            if status.is_success() && !screened.replies.is_empty() {
                // The proxy's own replies are then the whole answer.
                return own_replies(screened, is_batch);
            }
            return build_response(status, &headers, Body::from(bytes));
        }
        Err(e) => {
            if lists.may_answer() {
                // A list result the proxy cannot parse is one it cannot filter (an answer to
                // an earlier list request of the scope may be in it, SR-87).
                tracing::error!(
                    error = ?e.to_string(),
                    "upstream answered a list request with invalid JSON"
                );
                let body = attenuo_error(
                    Value::Null,
                    CODE_UPSTREAM,
                    REASON_UPSTREAM_INVALID_RESPONSE,
                    "attenuo: upstream answered a list request with invalid JSON",
                    None,
                );
                return json_response(StatusCode::BAD_GATEWAY, &body);
            }
            if let Some(labeller) = labeller {
                // A result the proxy cannot parse is one it cannot record (ADR-0009).
                tracing::error!(
                    error = ?e.to_string(),
                    "upstream answered a mediated call with invalid JSON; withheld"
                );
                return label_failure(screened, labeller, is_batch);
            }
            tracing::warn!(
                error = ?e.to_string(),
                "upstream JSON response did not parse; passing through"
            );
            let body = relay::whole(bytes.into(), meter.held(), state.response_timeout);
            return build_response(status, &headers, body);
        }
    };
    drop(bytes);
    if sender.echoes_secret_in_value(&value) {
        return withheld(Some(&value));
    }
    // Nothing in the body answers a request awaited here, or nothing is left of it, as if it
    // were empty: the request's own calls fail closed, the proxy's own replies are the answer,
    // and an error status stays without the body.
    let nothing_left = || match labeller {
        _ if session_lost => session_unknown(),
        Some(l) if l.has_own_calls() => label_failure(screened, l, is_batch),
        _ if !screened.replies.is_empty() => own_replies(screened, is_batch),
        _ if !status.is_success() => build_response(status, &headers, Body::empty()),
        _ => {
            let body = attenuo_error(
                Value::Null,
                CODE_UPSTREAM,
                REASON_UPSTREAM_INVALID_RESPONSE,
                "attenuo: upstream answered with no response to a request it was sent",
                None,
            );
            json_response(StatusCode::BAD_GATEWAY, &body)
        }
    };
    if !admit_answers(
        lists,
        &mut value,
        state.authorizer.as_ref(),
        &state.logs,
        DroppedResponsesOn::Post,
    ) {
        return nothing_left();
    }

    // A chain with no hops has no capabilities: list nothing.
    let no_caps = CapabilitySet::new();
    let caps = chain.effective_capabilities().unwrap_or(&no_caps);
    let removed = filter_claimed_lists(
        lists,
        &mut value,
        caps,
        server,
        &state.listed,
        state.authorizer.as_ref(),
    );
    if removed > 0 {
        tracing::debug!(removed, "filtered list result");
    }
    filter_lists_by_shape(&mut value, caps, server);
    // Screened by shape, as the capability filter above: an admitted list answer is screened
    // whatever request it answers.
    if state.screen_lists {
        let hidden = screen_body(state.authorizer.as_ref(), chain, server, &mut value).await;
        if hidden > 0 {
            tracing::debug!(hidden, "list screen hid tools");
        }
    }
    // An upstream error must not read as the proxy's stream end (`id: null`, `-32001`).
    disown_stream_end(&mut value);
    if let Some(labeller) = labeller {
        let labeller = labeller.clone().holding(meter.held());
        let withheld = labeller.label_value(&mut value).await.withheld;
        if withheld > 0 {
            tracing::warn!(withheld, "results withheld: they could not be labelled");
        }
    }
    // The answers admitted are relayed now (those the proxy replaced are spent already).
    lists.commit();
    if value.is_null() {
        // Only messages the upstream sent on its own, or errors with no id, were left, and none
        // could be labelled.
        return nothing_left();
    }

    if !screened.replies.is_empty() || (is_batch && !value.is_array()) {
        let mut items = match value {
            Value::Array(items) => items,
            Value::Null => vec![],
            other => vec![other],
        };
        items.extend(screened.replies.iter().cloned());
        value = Value::Array(items);
    }

    let has_result = value.get("result").is_some() && value.get("error").is_none();
    let body = serde_json::to_vec(&value).unwrap_or_default();
    drop(value);
    let body = relay::whole(body, meter.held(), state.response_timeout);
    let mut response = build_response(status, &headers, body);
    if has_result {
        response.extensions_mut().insert(HasResult);
    }
    response
}

/// Record the tool names of the `tools/list` results in `body` (SR-25) and report the tools'
/// MCP annotations to the authorizer ([`Authorizer::observe_tool_hints`]). Before filtering,
/// so every tool the upstream lists is seen.
fn observe_listed(
    filter: &ListFilter<'_>,
    body: &Value,
    server: &str,
    listed: &ListedTools,
    authorizer: &dyn Authorizer,
) {
    let names = filter.listed_tool_names(body);
    if !names.is_empty() {
        listed.record(server, names.iter().map(String::as_str));
    }
    for (tool, read_only, destructive) in filter.listed_tool_hints(body) {
        authorizer.observe_tool_hints(server, &tool, read_only, destructive);
    }
}

/// The answer when the upstream's body to a request with allowed mediated calls cannot be
/// read (ADR-0009): the proxy's own replies, then a `label_error` denial for each call, as
/// one JSON body (an array for a batch).
fn label_failure(screened: &Screened, labeller: &Labeller, is_batch: bool) -> Response {
    let mut items = screened.replies.clone();
    items.extend(labeller.failure_replies());
    if items.is_empty() {
        // No call of this request was allowed, but the body may answer an earlier one
        // (SR-85): nothing in it can be relayed.
        let body = attenuo_error(
            Value::Null,
            CODE_UPSTREAM,
            REASON_UPSTREAM_INVALID_RESPONSE,
            "attenuo: upstream answered with a body the proxy cannot label",
            None,
        );
        return json_response(StatusCode::BAD_GATEWAY, &body);
    }
    let body = if is_batch || items.len() > 1 {
        Value::Array(items)
    } else {
        items.pop().unwrap_or(Value::Null)
    };
    json_response(StatusCode::OK, &body)
}

/// The proxy's own replies to a request, as one JSON body (an array for a batch), when the
/// upstream's answer holds nothing a client reads: it is empty, or neither JSON nor SSE.
fn own_replies(screened: &Screened, is_batch: bool) -> Response {
    let mut items = screened.replies.clone();
    let body = if is_batch || items.len() > 1 {
        Value::Array(items)
    } else {
        items.pop().unwrap_or(Value::Null)
    };
    json_response(StatusCode::OK, &body)
}

/// SSE events for locally generated replies, to prepend to an upstream event stream.
fn sse_prelude(replies: &[Value]) -> Option<Bytes> {
    if replies.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for r in replies {
        out.extend_from_slice(b"event: message\ndata: ");
        out.extend_from_slice(&serde_json::to_vec(r).unwrap_or_default());
        out.extend_from_slice(b"\n\n");
    }
    Some(Bytes::from(out))
}

/// Is this an SSE body?
fn is_event_stream(headers: &HeaderMap) -> bool {
    media_of_headers(headers) == Media::EventStream
}

/// The [`Media`] of an answer's `Content-Type` ([`attenuo_core::media::media_of`]); none is
/// [`Media::Other`].
fn media_of_headers(headers: &HeaderMap) -> Media {
    headers
        .get(header::CONTENT_TYPE)
        .map_or(Media::Other, |v| media_of(v.as_bytes()))
}

/// Stream the body of a `DELETE` or of an error answer to a `GET` back without buffering. The
/// stream is re-checked and ended when the check fails (SR-28). An SSE
/// body is relayed event by event ([`sse_events`]), so the proxy's final event never lands
/// inside a partial upstream event, with the responses in it dropped ([`answer_free`]). Any
/// other (not JSON, which [`buffer_scanned`] reads) is not relayed: the status stays and the
/// body is dropped, as the proxy can label nothing in it. So is an SSE body without a `place`
/// among the streams open when none is free.
fn stream_response(
    state: &AppState,
    resp: reqwest::Response,
    guard: StreamGuard,
    place: Option<StreamPlace>,
    echo: Option<EchoCheck>,
    origin: &MessageOrigin,
) -> Response {
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = if is_event_stream(&headers) {
        let free = || state.answers_of(&guard.chain).stream_if_free();
        let Ok(place) = place.map_or_else(free, Ok) else {
            tracing::debug!("event stream dropped: no place for one more stream");
            return build_response(status, &headers, Body::empty());
        };
        let meter = state.meter(&guard.chain, Values::of_events());
        let held = meter.held();
        let framed = sse_events(
            resp.bytes_stream(),
            state.max_upstream_body,
            Some(meter),
            Some(answer_free(state.authorizer.clone(), state.logs.clone())),
        );
        // What the upstream sends on its own is recorded before it is relayed, after the
        // credential check, as on every SSE path.
        let labeller = origin_labeller(state, origin).holding(held.clone());
        let events = scan_events(framed, echo, |events| {
            Box::pin(label_stream(events, labeller))
        });
        relay::stream(events, guard, held, place, state.response_timeout)
    } else {
        // Neither JSON nor SSE: the proxy cannot find the messages in it, so it can neither
        // drop the responses nor record what the upstream says on its own. It is not relayed:
        // the status stays, the body is dropped unread.
        if resp.content_length() != Some(0) {
            tracing::warn!(
                status = %status,
                "upstream body of another media type to a DELETE or a GET error dropped"
            );
        }
        Body::empty()
    };
    build_response(status, &headers, body)
}

/// Like [`stream_response`] for an SSE body, always re-checked: with a `filter`, it runs over
/// every JSON-RPC message in the events (see [`crate::sse`]); with a `labeller`, every
/// response to an allowed call is recorded before its event is relayed ([`crate::label`]).
/// Either way an upstream event in the shape of the proxy's stream-end event is rewritten
/// first ([`crate::guard::disown_stream_end`]).
#[allow(clippy::too_many_arguments)]
fn stream_response_sse<F>(
    state: &AppState,
    resp: reqwest::Response,
    prelude: Option<Bytes>,
    guard: StreamGuard,
    place: StreamPlace,
    filter: Option<F>,
    screen: Option<StreamScreen>,
    labeller: Option<Labeller>,
    echo: Option<EchoCheck>,
) -> Response
where
    F: FnMut(&mut Value) + Send + 'static,
{
    let status = resp.status();
    let headers = resp.headers().clone();
    let meter = state.meter(&guard.chain, Values::of_events());
    let held = meter.held();
    let limit = state.max_upstream_body;
    let events = sse_events(resp.bytes_stream(), limit, Some(meter), filter);
    // Before the screen and the labeller: an event that holds the secret is never relayed.
    let echo = echo.map(|e| EchoCheck {
        strike: labeller.clone(),
        ..e
    });
    let events = scan_events(events, echo, |events| {
        let events: Events = match screen {
            Some(s) => Box::pin(screen_stream(events, s)),
            None => events,
        };
        match labeller {
            Some(l) => Box::pin(label_stream(events, l.holding(held.clone()))),
            None => events,
        }
    });
    let prelude = futures_util::stream::iter(prelude.map(Ok::<_, std::io::Error>));
    let events = prelude.chain(events);
    let body = relay::stream(events, guard, held, place, state.response_timeout);
    build_response(status, &headers, body)
}

/// Every SSE body the proxy relays, on every path (a `POST` answer with or without a filter or
/// a labeller, the listen stream, an error answer to a `GET`, the answer to a `DELETE`, a body
/// read whole from an upstream with a credential), goes through here first: cut into whole
/// events, each written again from the fields the proxy read in it ([`crate::sse`]), and no
/// upstream event left in the shape of the proxy's own stream-end event
/// ([`crate::guard::disown_stream_end`]; the guard appends that one). With a `filter`, it runs
/// over every JSON-RPC message, in the same pass that parses each event. `meter` counts each
/// event, and waits until there is a place for a long one.
fn sse_events<S, E, F>(upstream: S, limit: usize, meter: Option<Meter>, filter: Option<F>) -> Events
where
    S: futures_util::Stream<Item = Result<Bytes, E>> + Send + Unpin + 'static,
    E: std::error::Error + Send + Sync + 'static,
    F: FnMut(&mut Value) + Send + 'static,
{
    match filter {
        Some(mut f) => Box::pin(crate::sse::rewrite_metered(
            upstream,
            limit,
            meter,
            move |msg: &mut Value| {
                f(msg);
                disown_stream_end(msg);
            },
        )),
        // A look-alike stream-end event is written again after framing, so the limit is
        // checked once more on what goes out.
        None => Box::pin(crate::sse::held_to(
            disown_stream(crate::sse::frame_metered(upstream, limit, meter)),
            limit,
        )),
    }
}

/// Whole SSE events, as [`sse_events`] yields them.
type Events =
    std::pin::Pin<Box<dyn futures_util::Stream<Item = Result<Bytes, std::io::Error>> + Send>>;

/// The best-effort echo check of an event stream from an upstream with a credential
/// (ADR-0030): every chunk of whole events is searched for what `sender` says to search for at
/// that moment ([`Sender::secrets`]).
struct EchoCheck {
    /// The sender of the request the stream answers.
    sender: Sender,
    server: String,
    authorizer: Arc<dyn Authorizer>,
    /// The labeller of the stream: when the stream is cut, the answers the cut chunk took are
    /// spent, and its own requests not answered yet are left behind ([`Labeller::cut`]).
    strike: Option<Labeller>,
}

/// `events` with [`EchoCheck`] applied, then `relay` (the screen and the labeller): the first
/// chunk that holds the secret is replaced by one JSON-RPC error event ([`secret_echo_error`]),
/// and the stream ends there: the upstream's body is dropped with the cut, whether or not it
/// would send more. The error is the proxy's own, so it is put after `relay`: the labeller
/// records only what the upstream sent. Without a check, `relay` over `events` as they are.
fn scan_events(
    events: Events,
    echo: Option<EchoCheck>,
    relay: impl FnOnce(Events) -> Events,
) -> Events {
    let Some(echo) = echo else {
        return relay(events);
    };
    let found = Arc::new(AtomicBool::new(false));
    let cut = found.clone();
    let scanned = futures_util::stream::unfold(Some((events, echo)), move |state| {
        let cut = cut.clone();
        async move {
            let (mut events, echo) = state?;
            match events.next().await? {
                Ok(chunk) if echo.sender.echoes_secret(&chunk) => {
                    if let Some(l) = &echo.strike {
                        l.cut();
                    }
                    report_secret_echo(&echo.server, echo.authorizer.as_ref());
                    cut.store(true, Ordering::SeqCst);
                    None
                }
                item => Some((item, Some((events, echo)))),
            }
        }
    });
    // Asked once `relay` has ended, so after the cut if there was one.
    let error = futures_util::stream::once(async move {
        found
            .load(Ordering::SeqCst)
            .then(|| Ok(Bytes::from(crate::sse::message_event(&secret_echo_error()))))
    })
    .filter_map(std::future::ready);
    Box::pin(relay(Box::pin(scanned.fuse())).chain(error))
}

/// Log and count an upstream answer withheld because it holds one of the secrets searched for
/// ([`Sender::secrets`]). Names the upstream, never the secret.
fn report_secret_echo(server: &str, authorizer: &dyn Authorizer) {
    tracing::error!(
        server = ?server,
        "upstream answer withheld: it holds a credential the proxy has for that upstream"
    );
    authorizer.observe_upstream_credential_echo();
}

/// The error that replaces an upstream answer holding the upstream's secret: `-32005`,
/// [`REASON_UPSTREAM_INVALID_RESPONSE`], HTTP 502 for a body.
fn secret_echo_error() -> Value {
    attenuo_error(
        Value::Null,
        CODE_UPSTREAM,
        REASON_UPSTREAM_INVALID_RESPONSE,
        "attenuo: upstream answer withheld: it holds the upstream's credential",
        Some(serde_json::json!({ "reason": REASON_UPSTREAM_INVALID_RESPONSE })),
    )
}

fn build_response(status: StatusCode, upstream_headers: &HeaderMap, body: Body) -> Response {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = forward_headers(upstream_headers, FORWARD_RESPONSE_HEADERS);
    plain_content_type(response.headers_mut());
    sanitize_session_header(response.headers_mut());
    response
}

/// Does an upstream answer carry more than one `Content-Type`? The proxy reads the first to
/// decide how to filter and label the body, and a client may read another, so such an answer
/// is refused rather than relayed.
fn has_two_content_types(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONTENT_TYPE)
        .iter()
        .nth(1)
        .is_some()
}

/// HTTP 502, `-32005` [`REASON_UPSTREAM_INVALID_RESPONSE`]: the upstream answered with more
/// than one `Content-Type` ([`has_two_content_types`]).
fn two_content_types_response(server: &str) -> Response {
    tracing::error!(
        server = ?server,
        "upstream answer refused: it carries more than one Content-Type"
    );
    let body = attenuo_error(
        Value::Null,
        CODE_UPSTREAM,
        REASON_UPSTREAM_INVALID_RESPONSE,
        "attenuo: upstream answered with more than one Content-Type",
        Some(serde_json::json!({ "reason": REASON_UPSTREAM_INVALID_RESPONSE })),
    );
    json_response(StatusCode::BAD_GATEWAY, &body)
}

/// Replace the upstream's `Content-Type` with one the proxy chose: the bare media type of a
/// JSON or SSE answer ([`attenuo_core::media::media_of`]), and `application/octet-stream` for
/// any other. The proxy reads JSON and SSE as UTF-8, so an upstream's `charset` (or any other
/// parameter) must not reach a client that would decode the body by it and read an answer the
/// proxy never read. And a body the proxy did not screen as SSE must not reach a client under
/// a type that client could read as SSE (`application/x; a=text/event-stream`, say), where an
/// upstream's look-alike of the proxy's stream-end event would pass unchanged. An answer with
/// no `Content-Type` (a `202`) keeps none.
fn plain_content_type(headers: &mut HeaderMap) {
    let Some(value) = headers.get(header::CONTENT_TYPE) else {
        return;
    };
    let plain = match media_of(value.as_bytes()) {
        Media::Json => "application/json",
        Media::EventStream => "text/event-stream",
        Media::Other => "application/octet-stream",
    };
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(plain));
}

fn add_decision_header(response: &mut Response, ids: &[Uuid]) {
    if ids.is_empty() {
        return;
    }
    let joined = ids
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    if let Ok(v) = HeaderValue::from_str(&joined) {
        response
            .headers_mut()
            .insert(HeaderName::from_static(DECISION_ID_HEADER), v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A relayed event stream with no filter is held to its limit after the look-alike of
    /// the stream end is written again: an event that fits as it came, and is longer once
    /// rewritten, ends the stream with an error.
    #[tokio::test]
    async fn an_event_rewritten_after_framing_is_held_to_the_limit() {
        use futures_util::StreamExt;
        let event = "data: {\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32001,\"message\":\"x\"}}\n\n";
        let run = |limit: usize| async move {
            let upstream = futures_util::stream::iter(vec![Ok::<_, std::io::Error>(
                Bytes::from_static(event.as_bytes()),
            )]);
            sse_events(upstream, limit, None, None::<fn(&mut Value)>)
                .collect::<Vec<_>>()
                .await
        };
        let wide = run(64 * 1024).await;
        assert_eq!(wide.len(), 1);
        let written = wide[0].as_ref().unwrap();
        assert!(
            written.len() > event.len(),
            "the look-alike is written again"
        );
        assert!(String::from_utf8_lossy(written).contains("-32005"));

        let tight = run(event.len()).await;
        assert_eq!(tight.len(), 1, "the stream ends at the first error");
        assert!(
            tight[0].is_err(),
            "an event over the limit as written is not relayed"
        );

        let exact = run(written.len()).await;
        assert!(
            exact[0].is_ok(),
            "an event at the limit as written is relayed"
        );
    }

    /// The events of a stream with no filter are counted as all others are.
    #[tokio::test]
    async fn an_event_with_no_filter_is_counted() {
        use futures_util::StreamExt;
        let pool = crate::SessionPool::named("whole", None, 1);
        let room = AnswerRoom::new(crate::answer_room::WHOLE, pool, 1);
        let meter = Meter::new(room.of("a"), Values::of_events(), 64 * 1024);
        let event = format!("data: \"{}\"\n\n", "x".repeat(40_000));
        let upstream = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from(event))]);
        let mut events = sse_events(upstream, 64 * 1024, Some(meter), None::<fn(&mut Value)>);
        assert!(events.next().await.unwrap().is_ok());
        assert_eq!(room.now().0, crate::answer_room::WHOLE.medium - 1);
    }

    /// As SR-107 for key fetches: a resolver that answers `localhost` with an address off this
    /// machine does not move a credentialed request there. Without the pin this client asks
    /// the resolver and tries 192.0.2.1 (TEST-NET-1).
    #[tokio::test]
    async fn localhost_is_pinned_to_loopback_for_a_credential() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Elsewhere(Arc<AtomicUsize>);
        impl reqwest::dns::Resolve for Elsewhere {
            fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    let addrs: reqwest::dns::Addrs = Box::new(std::iter::once(
                        std::net::SocketAddr::from(([192, 0, 2, 1], 0)),
                    ));
                    Ok(addrs)
                })
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = Router::new().route("/mcp", axum::routing::get(|| async { "here" }));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let asked = Arc::new(AtomicUsize::new(0));
        let client = direct_client_builder(Duration::from_secs(2))
            .dns_resolver(Arc::new(Elsewhere(asked.clone())))
            .build()
            .unwrap();
        let resp = client
            .get(format!("http://localhost:{port}/mcp"))
            .send()
            .await
            .expect("reached on loopback");
        assert_eq!(resp.text().await.unwrap(), "here");
        assert_eq!(asked.load(Ordering::SeqCst), 0, "the resolver was asked");
    }

    /// The gate reads every hop: a forged chain whose root names only `jira` and whose last
    /// hop names `github` (one that never narrowed, which chain verification refuses) does
    /// not pass for `github` on its last hop alone.
    #[test]
    fn the_gate_needs_the_server_in_every_hop() {
        use attenuo_core::{AgentId, Capability, CapabilitySet, LeaseId};
        let root =
            crate::testing::test_chain("user:a", "agent:root", [Capability::new("jira", "*")]);
        let mut forged = root.clone();
        let mut hop = root.hops[0].clone();
        hop.agent = AgentId::new("agent:child");
        hop.lease = LeaseId::new("lease-child");
        hop.capabilities = CapabilitySet::from_iter([Capability::new("github", "*")]);
        forged.hops.push(hop);
        assert!(forged
            .effective_capabilities()
            .unwrap()
            .names_server("github"));
        assert!(!chain_names_server(&forged, "github"));
        assert!(!chain_names_server(&forged, "jira"));
        assert!(chain_names_server(&root, "jira"));
        assert!(!chain_names_server(&root, "github"));
        let mut empty = root.clone();
        empty.hops.clear();
        assert!(!chain_names_server(&empty, "jira"));
        // A narrowing chain passes where every hop names the server.
        let both = crate::testing::test_chain(
            "user:a",
            "agent:root",
            [Capability::new("jira", "*"), Capability::new("git*", "*")],
        );
        let mut child = both.clone();
        let mut hop = both.hops[0].clone();
        hop.agent = AgentId::new("agent:child");
        hop.lease = LeaseId::new("lease-child");
        hop.capabilities = CapabilitySet::from_iter([Capability::new("github", "read_*")]);
        child.hops.push(hop);
        assert!(chain_names_server(&child, "github"));
        assert!(!chain_names_server(&child, "jira"));
    }

    #[test]
    fn loopback_goes_direct_and_so_does_a_credential_for_http() {
        for url in [
            "http://127.0.0.1:3001/mcp",
            "http://localhost:3001/mcp",
            "http://127.1/mcp",
            "http://[::1]:3001/mcp",
            "https://localhost:3001/mcp",
            "https://LOCALHOST/mcp",
            "https://127.0.0.5/mcp",
            "https://[::1]:8443/mcp",
        ] {
            assert!(goes_direct(url, true), "{url}");
            assert!(goes_direct(url, false), "{url}");
        }
        for url in [
            "http://mcp.internal/mcp",
            "http://10.0.0.1/mcp",
            "http://app.localhost/mcp",
            "http://localhost.:3001/mcp",
        ] {
            assert!(goes_direct(url, true), "{url}");
            assert!(!goes_direct(url, false), "{url}");
        }
        for url in ["https://mcp.example/mcp", "https://10.0.0.1/mcp"] {
            assert!(!goes_direct(url, true), "{url}");
            assert!(!goes_direct(url, false), "{url}");
        }
    }

    fn headers_with_auth(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        h
    }

    #[test]
    fn approval_token_is_taken_out_of_meta() {
        let mut msg = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "t", "arguments": {"a": 1},
                       "_meta": {"dev.attenuo/approval": "tok"}}});
        assert_eq!(take_approval_token(&mut msg), Ok(Some("tok".to_string())));
        assert_eq!(
            msg["params"],
            serde_json::json!({"name": "t", "arguments": {"a": 1}})
        );
        let mut msg = serde_json::json!({"method": "tools/call", "params": {"name": "t",
            "_meta": {"progressToken": 7, "dev.attenuo/approval": "tok"}}});
        assert_eq!(take_approval_token(&mut msg), Ok(Some("tok".to_string())));
        assert_eq!(
            msg["params"]["_meta"],
            serde_json::json!({"progressToken": 7})
        );
        let mut msg = serde_json::json!({"method": "tools/call", "params": {"name": "t",
            "_meta": {"progressToken": 7}}});
        let before = msg.clone();
        assert_eq!(take_approval_token(&mut msg), Ok(None));
        assert_eq!(msg, before);
        let mut msg = serde_json::json!({"method": "tools/call", "params": {"name": "t",
            "_meta": {"dev.attenuo/approval": 5}}});
        assert!(take_approval_token(&mut msg).is_err());
        assert_eq!(
            take_approval_token(&mut serde_json::json!({"method": "ping"})),
            Ok(None)
        );
    }

    #[test]
    fn bearer_extraction() {
        assert_eq!(bearer_of(&HeaderMap::new()), Err(AuthError::MissingToken));
        assert_eq!(bearer_of(&headers_with_auth("Bearer abc")), Ok("abc"));
        assert_eq!(bearer_of(&headers_with_auth("bearer abc ")), Ok("abc"));
        // Another scheme, the scheme alone, or no scheme: no token presented (its challenge
        // names no error, RFC 6750 §3.1).
        for value in ["Basic abc", "Bearer ", "Bearer", "DPoP  ", "abc"] {
            let err = bearer_of(&headers_with_auth(value)).unwrap_err();
            assert_eq!(
                err,
                AuthError::InvalidToken(crate::auth::NO_BEARER_TOKEN.into()),
                "{value}"
            );
            assert_eq!(err.challenge(), "Bearer realm=\"attenuo\"", "{value}");
        }
        assert_eq!(
            bearer_of(&headers_with_auth("Bearer abc"))
                .map_err(|e| e.challenge())
                .ok(),
            Some("abc")
        );
    }

    #[test]
    fn session_header_must_be_single_and_visible_ascii() {
        let with = |values: &[&[u8]]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append(HEADER_MCP_SESSION_ID, HeaderValue::from_bytes(v).unwrap());
            }
            h
        };
        assert_eq!(session_id_of(&HeaderMap::new()).ok(), Some(None));
        assert_eq!(
            session_id_of(&with(&[b"sess-1"])).ok(),
            Some(Some("sess-1".to_owned()))
        );
        for bad in [
            &[&b"a"[..], &b"b"[..]][..],
            &[&b"a"[..], &b"a"[..]][..],
            &[&b"\x80"[..]][..],
            &[&b"a b"[..]][..],
            &[&b"a\tb"[..]][..],
            &[&b""[..]][..],
        ] {
            let resp = session_id_of(&with(bad)).unwrap_err();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{bad:?}");
        }
    }

    #[test]
    fn upstream_session_headers_are_dropped_unless_single_and_valid() {
        let mut h = HeaderMap::new();
        h.append(HEADER_MCP_SESSION_ID, HeaderValue::from_static("one"));
        sanitize_session_header(&mut h);
        assert_eq!(h.get(HEADER_MCP_SESSION_ID).unwrap(), "one");
        h.append(HEADER_MCP_SESSION_ID, HeaderValue::from_static("two"));
        sanitize_session_header(&mut h);
        assert!(h.get(HEADER_MCP_SESSION_ID).is_none());
        h.append(
            HEADER_MCP_SESSION_ID,
            HeaderValue::from_bytes(b"\x80").unwrap(),
        );
        sanitize_session_header(&mut h);
        assert!(h.get(HEADER_MCP_SESSION_ID).is_none());
    }

    #[test]
    fn a_protocol_version_is_one_header_of_shape_yyyy_mm_dd() {
        for good in ["2025-06-18", "2024-11-05", "0000-00-00", "9999-99-99"] {
            assert!(is_valid_protocol_version(good.as_bytes()), "{good}");
        }
        for bad in [
            &b""[..],
            b"2025-06-1",
            b"2025-06-188",
            b"2025_06_18",
            b"2025-06-1a",
            b"-025-06-18",
            b"2025-06--8",
            b"20250-6-18",
            b" 2025-06-18",
            b"2025-06-1\xb8",
            "２０２５-06-18".as_bytes(),
        ] {
            assert!(!is_valid_protocol_version(bad), "{bad:?}");
        }

        let with = |values: &[&str]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append(
                    HEADER_MCP_PROTOCOL_VERSION,
                    HeaderValue::from_str(v).unwrap(),
                );
            }
            h
        };
        assert_eq!(protocol_version_of(&HeaderMap::new()), None);
        assert_eq!(
            protocol_version_of(&with(&["2025-06-18"])).unwrap(),
            "2025-06-18"
        );
        assert_eq!(
            protocol_version_of(&with(&["2025-06-18", "2025-06-18"])),
            None
        );
        assert_eq!(
            protocol_version_of(&with(&["2025-06-18", "2025-03-26"])),
            None
        );
        assert_eq!(protocol_version_of(&with(&["draft"])), None);

        // Inserted after the forwarded headers, once; nothing else of the client's comes along.
        let mut h = with(&["2025-06-18"]);
        h.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        h.insert("x-other", HeaderValue::from_static("1"));
        let v = protocol_version_of(&h);
        let out = upstream_request_headers(&h, Some("s-1"), v.as_ref());
        assert_eq!(out.len(), 3, "{out:?}");
        assert_eq!(out[HEADER_MCP_PROTOCOL_VERSION], "2025-06-18");
        assert_eq!(out[HEADER_MCP_SESSION_ID], "s-1");
        let out = upstream_request_headers(&with(&["x", "y"]), None, None);
        assert!(out.is_empty(), "{out:?}");
    }

    #[test]
    fn upstream_auth_refusals_are_401_and_407_only() {
        for code in 100..=599u16 {
            let status = StatusCode::from_u16(code).unwrap();
            assert_eq!(
                refuses_proxy_auth(status),
                code == 401 || code == 407,
                "{code}"
            );
        }
    }

    #[test]
    fn sse_prelude_encodes_each_reply_as_an_event() {
        assert!(sse_prelude(&[]).is_none());
        let p = sse_prelude(&[serde_json::json!({"id": 1}), serde_json::json!({"id": 2})]).unwrap();
        let s = std::str::from_utf8(&p).unwrap();
        assert_eq!(
            s,
            "event: message\ndata: {\"id\":1}\n\nevent: message\ndata: {\"id\":2}\n\n"
        );
    }
}

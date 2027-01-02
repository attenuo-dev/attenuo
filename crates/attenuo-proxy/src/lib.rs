//! `attenuo-proxy`: the policy enforcement point.
//!
//! An HTTP reverse proxy in front of one or more MCP servers speaking the Streamable HTTP
//! transport (JSON-RPC 2.0 over `POST`, responses as JSON or `text/event-stream`). Each upstream
//! is mounted at `/mcp/{server}`. For every request the proxy:
//!
//! 1. resolves the caller's `Authorization: Bearer <token>` into a [`DelegationChain`] through
//!    the pluggable [`Authorizer`] (missing or invalid token: HTTP 401, JSON-RPC error `-32001`);
//! 2. intercepts every request that can read data or cause an effect, asks the [`Authorizer`]
//!    for a decision, forwards allowed ones upstream unchanged and answers denied ones with
//!    JSON-RPC error `-32003` (`"attenuo: denied: <reason>"`, `data: {reason, decision_id}`);
//! 3. filters `tools/list`, `resources/list`, `resources/templates/list` and `prompts/list`
//!    results down to the entries the caller's effective capabilities could ever permit, using
//!    the same names the request mapping below uses (see [`filter::could_permit_tool`],
//!    [`filter::could_permit_resource`], [`filter::could_permit_prompt`]); `nextCursor` is
//!    passed through untouched. With [`ProxyConfig::list_filter`] set to
//!    [`ListFilterMode::Policy`], the `tools/list` entries that remain are then screened by
//!    [`Authorizer::screen_tools`], which hides a tool no call could be allowed for (see
//!    [`screen`]); the default, [`ListFilterMode::Capabilities`], is the capability filter alone;
//! 4. forwards the remaining allowlisted methods transparently, preserving `Mcp-Session-Id`.
//!    These, `tools/list` and `GET`/`DELETE` session requests are authenticated and
//!    lease-checked ([`Authorizer::check_active`]) first, so a revoked token gets `401` there
//!    too. That refusal is recorded through [`Authorizer::record_rejection`] (one record per
//!    request, tool = the allowlisted method or `http.<METHOD>`) and the `401` names the record;
//!    a token that does not verify is never recorded.
//! 5. binds every `Mcp-Session-Id` the upstream assigns to the principal it was assigned to
//!    (originating user and root lease) and refuses the id from anyone else: `403` with reason
//!    `session_mismatch`, recorded through [`Authorizer::record_rejection`]. An id the proxy
//!    does not know gets `404`, which tells an MCP client to start a new session. Decision
//!    records and logs carry a hash prefix of the id ([`session::session_tag`]), never the id.
//!    A request must carry at most one `Mcp-Session-Id`, visible ASCII only, or it gets `400`;
//!    only that checked value is forwarded. Upstream responses with more than one session id
//!    (or an invalid one) have the header removed and bind nothing (SR-27). See [`session`].
//!
//! 6. checks every `tools/call` name before asking for a decision (SR-25): it must be a valid
//!    tool name ([`attenuo_core::names`]: `[A-Za-z0-9_.-]`, at most 128 bytes, compared
//!    case-sensitively), or the call is denied with reason `invalid_name`; and, with
//!    [`ProxyConfig::require_listed_tools`] (default on), it must be a name the upstream
//!    returned from `tools/list` or one the authorizer's catalog knows
//!    ([`Authorizer::knows_tool`]), or the call is denied with reason `tool_not_listed`. So an
//!    upstream that resolves `Delete_Repo` to `delete_repo` cannot be used to step around a rule
//!    keyed on `delete_repo`. Both denials are recorded through
//!    [`Authorizer::record_rejection`]. See [`listed`].
//!
//! 7. bounds what it holds in memory (SR-36): request bodies over
//!    [`ProxyConfig::max_request_body_bytes`] (default 4 MiB), or with more JSON values than
//!    [`ProxyConfig::max_request_body_values`] (default 100,000), get `413` before they are
//!    parsed ([`request_body`]); an upstream body it
//!    must buffer (a JSON response to filter, one SSE event) over
//!    [`ProxyConfig::max_upstream_body_bytes`] (default 16 MiB) gets `502` (or ends the
//!    stream); and when every one of [`ProxyConfig::max_sessions`] session slots holds a live
//!    binding, a response that would bind a new session is replaced by `503` with reason
//!    `session_registry_full`. Expired bindings are reclaimed; live ones are never evicted.
//!    One principal (root lease) holds at most [`ProxyConfig::max_sessions_per_principal`]
//!    (default 64) live bindings at each upstream; one more there gets `429` with reason
//!    `too_many_sessions`, while other principals, and its other upstreams, keep working
//!    (SR-49). Either way the session the upstream just created
//!    is deleted there with an MCP `DELETE`, best effort.
//!
//! 8. passes a `DPoP` proof (RFC 9449), with the method and path it must name, to
//!    [`Authorizer::authenticate_request`] (SR-24). A token bound to a key (`cnf.jkt`) is
//!    refused without a valid proof: `401` with reason `dpop_required` or
//!    `invalid_dpop_proof` and a `WWW-Authenticate: DPoP` challenge. Either
//!    `Authorization: Bearer <token>` or `Authorization: DPoP <token>` is accepted; the
//!    binding comes from the token. Decisions record whether the request was bound
//!    ([`attenuo_core::ToolCall::dpop_bound`]).
//!    On `/mcp/{server}`, every `401` names the server's OAuth 2.0 Protected Resource
//!    Metadata in `resource_metadata` (RFC 9728 §5.1) when [`ProxyConfig::resource_metadata`]
//!    has its URL, and a request with no token also gets a `DPoP` challenge after the
//!    `Bearer` one with [`ProxyConfig::offer_dpop`] (RFC 9449 §7.2). That is every `401` the
//!    proxy answers itself, and the only `401` there: an upstream's `401` is answered `502`
//!    [`REASON_UPSTREAM_AUTH_REFUSED`], without the upstream's body or its
//!    `WWW-Authenticate`, which is never forwarded.
//!    A token bound to RFC 8707 resources ([`Authenticated::resources`]) is accepted on
//!    `/mcp/{server}` only when [`ProxyConfig::resource_binding`] gives that server one of
//!    them as its URL; otherwise `401` `resource_mismatch`, recorded, with the challenge
//!    (ADR-0032, [`resource`]).
//!
//! 9. re-checks every response it streams (the `GET` listen stream, and a `POST` answered with
//!    a streamed body such as SSE) every [`ProxyConfig::stream_recheck`] (default 2 s) against
//!    the token's expiry and [`Authorizer::check_active`], and ends the stream at the first
//!    failure: an SSE stream after a final event carrying JSON-RPC error `-32001` with
//!    `data.reason` (`token_expired`, `lease_revoked`, ...), any other body with a transport
//!    error (SR-28). On the `GET` listen stream every end is counted by cause
//!    ([`Authorizer::observe_stream_end`]) and the `stream.end` records are bounded to one
//!    per delegation chain and reason per [`ProxyConfig::record_window`] (default a minute), the rest
//!    counted ([`Authorizer::observe_record_suppressed`]). See [`guard`]. An upstream message
//!    in the shape of that final event (a response with `id` `null` or absent and error
//!    `-32001`), on any SSE stream it relays or in a JSON body it reads, is rewritten to a
//!    `-32005` with `data.reason` `upstream_stream_end_shape` and the upstream's error in
//!    `data.upstream_error`, so an upstream cannot pass for the proxy cutting a stream
//!    ([`guard::disown_stream_end`]).
//!
//! 10. removes a signed approval token from `params._meta["dev.attenuo/approval"]`
//!     ([`auth::META_APPROVAL_KEY`]) of every message before it goes upstream (and `_meta`
//!     itself when nothing else is left in it), and hands the token to the decision in
//!     [`CallContext::approval_token`] (output labelling, ADR-0009). The key is removed before
//!     the [`ToolCall`](attenuo_core::ToolCall) is built, so it never reaches the arguments or
//!     the call hash. A value that is not a string gets `-32602`.
//!
//! Every authorized request's response carries an `X-Attenuo-Decision-Id` header with the
//! id(s) of the decision record(s) the authorizer produced, so a client can correlate a reply
//! with the audit log.
//!
//! The proxy times its own stages of a `POST` that carried a decided call (upstream round trip,
//! response handling, total; see [`Stage`]) and reports them through
//! [`Authorizer::observe_stage`] and a `tracing` debug event.
//!
//! # Method to `ToolCall` mapping
//!
//! The authorizer sees a [`ToolCall`](attenuo_core::ToolCall) with `server` = the `/mcp/{server}`
//! name and these fields. Capabilities and Cedar policies therefore name `resources/read` or
//! `prompts/get` exactly as they name a tool.
//!
//! | JSON-RPC method | `tool` | `arguments` |
//! |---|---|---|
//! | `tools/call` | `params.name` | `params.arguments` (or `{}`) |
//! | `resources/read` | `"resources/read"` | `{ "uri": params.uri }` |
//! | `resources/subscribe` | `"resources/subscribe"` | `{ "uri": params.uri }` |
//! | `prompts/get` | `"prompts/get"` | `{ "name": params.name, "arguments": params.arguments or {} }` |
//! | `completion/complete` | `"completion/complete"` | `params` as sent (`ref`, `argument`, `context`) |
//! | any other method not listed below | the method name | `params` as sent (or `{}`) |
//!
//! Not authorized per call (forwarded after authentication and a lease check):
//! `initialize`, `ping`, `tools/list`, `resources/list`, `resources/templates/list`,
//! `prompts/list`, `resources/unsubscribe`, `logging/setLevel`, and every `notifications/*` (one
//! with an `id` that is not `null` is refused as malformed). A message with no `method` (a client
//! response to a server request) is forwarded after the lease check. A failed lease check of any of them is recorded as a `deny` under the method's
//! name (or `http.POST`, `http.GET`, `http.DELETE`), at most once per delegation chain, name
//! and reason per [`ProxyConfig::record_window`]; later refusals in the window are
//! still refused, name the window's record, and are counted
//! ([`Authorizer::observe_record_suppressed`]). `resources/unsubscribe` only gives something
//! up, so it needs no decision; `resources/subscribe` does.
//!
//! The default is deny: an unknown method (including `sampling/*`) is allowed only if a
//! capability and the policy permit a tool named after the method. A request missing the field the mapping needs (`name`, `uri`) is answered with
//! `-32602` and is not forwarded. `tools/call` and `prompts/get` with the same `name` stay
//! distinct because the latter's tool is `prompts/get`.
//!
//! # Limitations (v0)
//!
//! - List results are filtered in `application/json` bodies (single or batch) and in
//!   `text/event-stream` bodies, event by event ([`sse`]). A list request answered with any
//!   other content type, or with a body that does not parse, gets `502` instead of an
//!   unfiltered result. Denials inside a JSON-RPC batch whose remainder is answered over SSE
//!   are emitted as leading SSE `message` events on the same stream.
//! - The bearer token the proxy receives is attenuo's, not the upstream's, and is never
//!   forwarded. The only credential an upstream sees is a static one configured for it
//!   ([`UpstreamConfig::credential`], [`credential`], ADR-0030), the same for every caller:
//!   there are no per-user upstream tokens, no OAuth exchange to the upstream and no refresh.
//! - On a server-to-client stream (the `GET` SSE channel, including one resumed with
//!   `Last-Event-ID`) the proxy did not see the requests, so a response there whose `result`
//!   holds a list array is filtered by its shape ([`filter::list_kinds_by_shape`]), answers to
//!   allowed calls are labelled ([`label`]), and everything else is relayed event by event and
//!   re-checked. An error answer to a `GET` (such as `405`, from an upstream with no
//!   listen stream) keeps its status; of its body only requests and notifications of the
//!   upstream's own are relayed, once recorded. A success answer to a `GET` that is not SSE is
//!   a `502`. The client's replies to server requests are forwarded after a lease check, not
//!   authorized.
//! - Authentication is performed per HTTP request; there is no caching of resolved chains.
//!
//! [`DelegationChain`]: attenuo_core::DelegationChain

#![deny(unsafe_code)]
#![warn(missing_docs)]
#![warn(unreachable_pub)]
#![warn(clippy::missing_errors_doc)]
#![warn(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]

pub mod answer_room;
pub mod auth;
pub mod config;
pub mod credential;
pub mod filter;
pub mod guard;
pub mod http_trace;
pub mod jsonrpc;
pub mod label;
pub mod listed;
pub(crate) mod log_window;
pub mod proxy;
pub mod records;
pub mod relay;
pub mod request_body;
pub mod resource;
pub mod screen;
pub mod session;
pub mod sse;
pub mod stage;
pub mod subject_log;
mod token_index;
pub mod traceparent;
pub mod user_credential;

#[cfg(any(test, feature = "testing"))]
pub mod testing;

/// Crate-private SSE helpers re-exported for the cargo-fuzz targets (`fuzz/`). Not an API.
/// The `fuzzing` feature also lowers a safety bound ([`label::MIN_AWAITED_KEEP`], to 1 ms):
/// never enable it outside the fuzz workspace.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    use serde_json::Value;

    pub fn strip_leading_bom(buf: &mut Vec<u8>, start: &mut bool) -> bool {
        crate::sse::strip_leading_bom(buf, start)
    }
    pub fn parse_data(text: &str) -> Option<Value> {
        crate::sse::parse_data(text)
    }
    pub fn replace_lone_surrogates(text: &str) -> String {
        crate::sse::replace_lone_surrogates(text)
    }
    pub fn has_data(event: &[u8]) -> bool {
        crate::sse::has_data(event)
    }
    pub fn event_json(event: &[u8]) -> Option<Value> {
        crate::sse::event_json(event)
    }
    pub fn split_events(buf: &[u8]) -> Vec<&[u8]> {
        crate::sse::split_events(buf)
    }
    pub fn rewrite_event(
        event: &[u8],
        f: &mut impl FnMut(&mut Value),
        out: &mut Vec<u8>,
    ) -> Result<(), std::io::Error> {
        crate::sse::rewrite_event(event, f, out)
    }
    pub fn disown_events(chunk: &[u8]) -> Vec<u8> {
        crate::guard::disown_events(chunk)
    }
    pub fn may_hold_stream_end_code(event: &[u8]) -> bool {
        crate::guard::may_hold_stream_end_code(event)
    }
    /// A body that sends `first` at once and `rest` once it is ready.
    pub fn body_then(
        first: bytes::Bytes,
        rest: impl std::future::Future<Output = bytes::Bytes> + Send + 'static,
    ) -> axum::body::Body {
        use futures_util::StreamExt;
        let parts = futures_util::stream::iter([Ok::<_, std::io::Error>(first)])
            .chain(futures_util::stream::once(async move { Ok(rest.await) }));
        axum::body::Body::from_stream(parts)
    }
}

pub use answer_room::AnswerRoom;
pub use auth::{
    is_challenge_url, ApprovalTicket, AuthDecision, AuthError, Authenticated, Authorizer,
    CallContext, ClientCertThumbprint, DeclinedApproval, DroppedResponsesOn, RequestAuth, Room,
    UpstreamRequestKind, META_APPROVAL_KEY, REASON_APPROVAL_REQUIRED, REASON_LABEL_ERROR,
};
pub use config::{
    ExtAuthzRoute, InvalidChallengeUrl, ProxyConfig, SharedBodyRoom, UpstreamClient, UpstreamConfig,
};
pub use credential::{
    CredentialConfig, CredentialError, CredentialKind, UpstreamCredential, UpstreamCredentials,
};
pub use guard::{EndsWhen, StreamEndCause, REASON_UPSTREAM_STREAM_END_SHAPE};
pub use proxy::ext_authz::{
    GATEWAY_SECRET_HEADER, PARTIAL_BODY_HEADER, REASON_EXT_AUTHZ_AMBIGUOUS_BODY,
    REASON_EXT_AUTHZ_BATCH_UNSUPPORTED, REASON_EXT_AUTHZ_BODY_INCOMPLETE,
    REASON_EXT_AUTHZ_DPOP_URL_UNSET, REASON_EXT_AUTHZ_UNAUTHENTICATED,
};
pub use proxy::upstream_requests::CODE_URL_ELICITATION_REQUIRED;
pub use proxy::{
    router, router_with_clock, serve, DECISION_ID_HEADER, MAX_BATCH_MESSAGES,
    REASON_BATCH_TOO_LARGE, REASON_CHAIN_TOO_LONG, REASON_ENCRYPTION_KEY_UNAVAILABLE,
    REASON_INVALID_NAME, REASON_OVERLOADED, REASON_REQUEST_TOO_LARGE, REASON_SESSION_MISMATCH,
    REASON_SESSION_REGISTRY_FULL, REASON_SIGNER_UNAVAILABLE, REASON_TOOL_NOT_LISTED,
    REASON_TOO_MANY_AWAITED, REASON_TOO_MANY_SESSIONS, REASON_TOO_MANY_STREAMS,
    REASON_UPSTREAM_AUTH_REFUSED, REASON_UPSTREAM_BODY_TOO_LARGE,
    REASON_UPSTREAM_CREDENTIAL_UNAVAILABLE, REASON_UPSTREAM_NOT_EVENT_STREAM,
    REASON_UPSTREAM_REQUEST_REFUSED, REASON_UPSTREAM_SIGN_IN_REQUIRED, REASON_UPSTREAM_TIMEOUT,
    REASON_UPSTREAM_UNREACHABLE, REASON_UPSTREAM_USER_NOT_ELIGIBLE, REASON_UPSTREAM_USER_REFUSED,
};
pub use request_body::{BodyCaller, BodyRoom, BodyUnits};
pub use resource::{ResourceBinding, REASON_RESOURCE_MISMATCH, REASON_RESOURCE_REQUIRED};
pub use screen::ListFilterMode;
pub use session::{FullAt, SessionOwner, SessionPlace, SessionPool, SessionRegistry};
pub use stage::Stage;
pub use subject_log::{LoggedSubject, SubjectLog};
pub use traceparent::{otel_int, TraceHook, TraceParent, OTEL_TARGET};
pub use user_credential::{
    CredentialKey, CredentialUser, InvalidSignIn, InvalidUserToken, Obtained, SearchList, SignIn,
    UserCredential, UserCredentialError, UserCredentialSource, UserCredentialSourceError,
    UserCredentialSources,
};

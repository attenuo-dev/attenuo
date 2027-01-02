//! Proxy configuration.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::credential::{CredentialConfig, UpstreamCredentials};
use crate::resource::ResourceBinding;
use crate::screen::ListFilterMode;
use crate::user_credential::{
    UserCredentialSource, UserCredentialSourceError, UserCredentialSources,
};

/// One upstream MCP server, mounted at `/mcp/{name}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Logical server name. This is the `server` field of every [`attenuo_core::ToolCall`]
    /// derived from requests to this upstream, so it must match the server names used in
    /// capabilities (e.g. `github`).
    pub name: String,
    /// Full URL of the upstream's Streamable HTTP endpoint (e.g. `http://127.0.0.1:3001/mcp`).
    pub url: String,
    /// Where the credential the proxy adds to every request to this upstream is, and how it is
    /// sent (`[upstreams.credential]`, ADR-0030). `None` (the default): none is added. The
    /// secret itself is resolved by the caller into [`ProxyConfig::credentials`], or for
    /// `user_exchange` a source is set ([`ProxyConfig::with_user_credential_source`]); an
    /// upstream that names a credential and has neither is not mounted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialConfig>,
    /// Relay the `sampling/*` requests this upstream sends to the client on its own (the
    /// upstream asks the client's model for a completion). Default `false`: each one is
    /// refused, never relayed. It is recorded as a `deny` with reason
    /// [`crate::proxy::REASON_UPSTREAM_REQUEST_REFUSED`], and the upstream gets a JSON-RPC
    /// error for it. `capabilities.sampling` is also removed from the client's `initialize`
    /// before it goes to this upstream. An allowed one is labelled like any other message of
    /// the upstream (output labelling, ADR-0009).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_sampling: bool,
    /// [`UpstreamConfig::allow_sampling`] for `elicitation/*` requests (the upstream asks the
    /// client's user for input) and `capabilities.elicitation`. Default `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_elicitation: bool,
}

impl UpstreamConfig {
    /// An upstream mounted at `/mcp/{name}` and forwarded to `url`, with no credential.
    pub fn new(name: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            url: url.into(),
            credential: None,
            allow_sampling: false,
            allow_elicitation: false,
        }
    }

    /// Set [`UpstreamConfig::credential`].
    pub fn with_credential(mut self, credential: CredentialConfig) -> Self {
        self.credential = Some(credential);
        self
    }

    /// Is the entry of a kind that [is per user](crate::CredentialKind::is_per_user), so that
    /// its requests carry the credential of their user, from a source
    /// ([`ProxyConfig::with_user_credential_source`])?
    pub fn takes_user_credentials(&self) -> bool {
        self.credential
            .as_ref()
            .is_some_and(|c| c.kind.is_per_user())
    }

    /// Set [`UpstreamConfig::allow_sampling`].
    pub fn with_allow_sampling(mut self, allow: bool) -> Self {
        self.allow_sampling = allow;
        self
    }

    /// Set [`UpstreamConfig::allow_elicitation`].
    pub fn with_allow_elicitation(mut self, allow: bool) -> Self {
        self.allow_elicitation = allow;
        self
    }
}

/// One server an external gateway may ask about at `/ext-authz/v1/mcp/{server}`
/// (agentgateway's HTTP `extAuthz`; `docs/design/agentgateway-ext-authz.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtAuthzRoute {
    /// The MCP server name the calls are decided for, as `name` is for an upstream.
    pub server: String,
    /// Lowercase hex SHA-256 of the secret the gateway sends in `X-Attenuo-Gateway-Secret`.
    pub secret_sha256: String,
    /// The URL the agent calls on the gateway, which a DPoP proof names in `htu`. `None`: a
    /// request with a `DPoP` header is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_url: Option<String>,
}

/// Default for [`ProxyConfig::stream_recheck`].
pub const DEFAULT_STREAM_RECHECK: Duration = Duration::from_secs(2);
/// Default for [`ProxyConfig::max_upstream_body_bytes`]: 16 MiB.
pub const DEFAULT_MAX_UPSTREAM_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Default for [`ProxyConfig::max_request_body_bytes`]: 4 MiB.
pub const DEFAULT_MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Default for [`ProxyConfig::upstream_connect_timeout`].
pub const DEFAULT_UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default for [`ProxyConfig::upstream_response_timeout`].
pub const DEFAULT_UPSTREAM_RESPONSE_TIMEOUT: Duration = Duration::from_secs(120);

/// Everything the proxy needs to serve: its upstreams, its listen address, and its limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    /// The MCP servers the proxy fronts, each at `/mcp/{name}`.
    pub upstreams: Vec<UpstreamConfig>,
    /// The address [`crate::serve`] binds.
    pub listen: SocketAddr,
    /// How often a long-lived response stream (the `GET` listen stream, or a `POST` answered
    /// with a streamed body such as SSE) is re-checked against lease state and token expiry.
    /// The stream is ended at the first failed check (SR-28). Default
    /// [`DEFAULT_STREAM_RECHECK`]; a zero value is treated as one millisecond.
    #[serde(default = "default_stream_recheck")]
    pub stream_recheck: Duration,
    /// Deny a `tools/call` (reason `tool_not_listed`) whose exact name the upstream never
    /// returned from `tools/list` and the authorizer's catalog does not know
    /// ([`crate::Authorizer::knows_tool`]). Default `true` (SR-25); see [`crate::listed`].
    #[serde(default = "default_true")]
    pub require_listed_tools: bool,
    /// Largest upstream body the proxy buffers: a JSON response it must filter or merge
    /// replies into, or one SSE event of a stream it relays. Larger gets `502` (or ends the
    /// stream) instead of unbounded memory (SR-36). Default
    /// [`DEFAULT_MAX_UPSTREAM_BODY_BYTES`].
    #[serde(default = "default_max_upstream_body_bytes")]
    pub max_upstream_body_bytes: usize,
    /// Largest client request body accepted; larger gets `413` (SR-36). Default
    /// [`DEFAULT_MAX_REQUEST_BODY_BYTES`].
    #[serde(default = "default_max_request_body_bytes")]
    pub max_request_body_bytes: usize,
    /// Most JSON values, the keys of objects included, in one client request body; more gets
    /// `413`, before the body is parsed ([`crate::request_body`]). Default
    /// [`crate::request_body::DEFAULT_MAX_BODY_VALUES`].
    #[serde(default = "default_max_request_body_values")]
    pub max_request_body_values: usize,
    /// Idle lifetime of an `Mcp-Session-Id` binding. Default
    /// [`crate::session::DEFAULT_SESSION_TTL`].
    #[serde(default = "default_session_ttl")]
    pub session_ttl: Duration,
    /// Most live session bindings held. When every slot is live, a response that would bind a
    /// new session gets `503` with reason `session_registry_full` (SR-36). Default
    /// [`crate::session::DEFAULT_MAX_SESSIONS`].
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
    /// Most live session bindings one principal (the chain's root lease) holds at each
    /// upstream: counted per upstream, so one upstream cannot use up the principal's sessions
    /// at the others. One more there gets `429` with reason `too_many_sessions`, and the
    /// session the upstream just opened is deleted there (SR-49). Default
    /// [`crate::session::DEFAULT_MAX_SESSIONS_PER_PRINCIPAL`].
    #[serde(default = "default_max_sessions_per_principal")]
    pub max_sessions_per_principal: usize,
    /// The window bounding repeated audit records ([`crate::records`]): after a record, further
    /// occurrences of the same delegation chain, tool name and reason within it are counted
    /// instead of recorded. One window for both bounded kinds, the `stream.end` records of
    /// `GET` listen streams and the lease refusals of undecided requests (each kind keeps its
    /// own table). Default [`crate::records::DEFAULT_RECORD_WINDOW`]; the server's
    /// `[proxy] record_window_seconds` sets it in whole seconds.
    #[serde(default = "default_record_window")]
    pub record_window: Duration,
    /// Most (chain, tool, reason) windows each bounded kind keeps open at once; a table full
    /// of open windows records rather than suppresses ([`crate::records::RecordWindow`]).
    /// Default [`crate::records::DEFAULT_RECORD_WINDOW_MAX_KEYS`].
    #[serde(default = "default_record_window_max_keys")]
    pub record_window_max_keys: usize,
    /// How list answers are filtered: by capability shape alone (the default), or with
    /// [`ListFilterMode::Policy`] also by [`crate::Authorizer::screen_tools`] for
    /// `tools/list` (ADR-0011, see [`crate::screen`]).
    #[serde(default)]
    pub list_filter: ListFilterMode,
    /// How long to wait for the connection to an upstream (TCP and TLS). Not connected in
    /// time answers `502` with reason [`crate::proxy::REASON_UPSTREAM_UNREACHABLE`]: nothing
    /// was sent. Default [`DEFAULT_UPSTREAM_CONNECT_TIMEOUT`].
    #[serde(default = "default_upstream_connect_timeout")]
    pub upstream_connect_timeout: Duration,
    /// How long to wait, from sending a request, for the upstream's response headers, and for
    /// the rest of a body the proxy buffers (a JSON answer it filters, labels or merges
    /// replies into). Past it the answer is `504` with reason
    /// [`crate::proxy::REASON_UPSTREAM_TIMEOUT`]. A body relayed as it arrives (SSE, the `GET`
    /// listen stream) is never cut by it once the headers are in. Default
    /// [`DEFAULT_UPSTREAM_RESPONSE_TIMEOUT`].
    #[serde(default = "default_upstream_response_timeout")]
    pub upstream_response_timeout: Duration,
    /// The servers a gateway may ask about at `/ext-authz/v1/mcp/{server}`. Empty (the
    /// default): the route is not mounted.
    #[serde(default)]
    pub ext_authz: Vec<ExtAuthzRoute>,
    /// The resolved credentials of the upstreams, by upstream name (ADR-0030). An upstream's
    /// credential is added to its requests only when the credential's URL is the upstream's
    /// `url`. Never serialized; its `Debug` never shows a value. Default: none.
    #[serde(skip)]
    pub credentials: UpstreamCredentials,
    /// The sources of the upstreams that take the user's own credential, by upstream name
    /// (ADR-0046, [`crate::user_credential`]). Set through
    /// [`ProxyConfig::with_user_credential_source`]. The server sets one for each upstream with
    /// `[upstreams.credential] kind = "user_exchange"`; one of a kind that is per user without a
    /// source is not mounted. An upstream has a shared credential or a source, never both: one with both is
    /// not mounted. A source counts only for the name and URL its upstream had when it was set.
    /// When no upstream has them any more, no upstream without a credential of its own is
    /// mounted. Never serialized. Default: none.
    #[serde(skip)]
    pub user_credentials: UserCredentialSources,
    /// The URL of the OAuth 2.0 Protected Resource Metadata document (RFC 9728) of each
    /// upstream, by server name. A `401` on `/mcp/{server}` names it in a `resource_metadata`
    /// parameter of each `WWW-Authenticate` challenge (RFC 9728 §5.1). Built by the caller
    /// from its configuration, never from a request. Empty (the default): no challenge names
    /// one. Not used on `/ext-authz/v1/mcp/{server}`, whose `401` goes to a gateway.
    #[serde(default)]
    pub resource_metadata: BTreeMap<String, String>,
    /// Answer a request to `/mcp/{server}` that carries no token with a `DPoP` challenge as
    /// well as the `Bearer` one (RFC 9449 §7.2), as two `WWW-Authenticate` header fields,
    /// `Bearer` first. Set it when the authorizer accepts DPoP-bound tokens. Default `false`:
    /// only the `Bearer` challenge.
    #[serde(default)]
    pub offer_dpop: bool,
    /// The RFC 8707 resource binding enforced on `/mcp/{server}` and
    /// `/ext-authz/v1/mcp/{server}` (ADR-0032, [`crate::resource`]): each server's resource URL
    /// and whether a token bound to no resource is refused. Default: no URLs and not required,
    /// so a token bound to no resource is accepted as before, and a bound one nowhere.
    #[serde(default)]
    pub resource_binding: ResourceBinding,
    /// The HTTP client every request to every upstream goes through, with a credential or
    /// without, in place of the proxy's own clients. `None` (the default): the proxy's own,
    /// which follow no redirect, and use no proxy of the environment for an upstream on a
    /// loopback host or for one with a credential on plain `http://`. For a caller that bounds
    /// where upstream requests may go (the server's tenants and their `[tenancy]
    /// egress_allow`): it builds the client so that it follows no redirect, and checks every
    /// upstream URL before it puts the upstream in this config. Never serialized.
    #[serde(skip)]
    pub upstream_client: Option<UpstreamClient>,
    /// A pool the session bindings are also counted in, shared with other proxies
    /// ([`crate::session::SessionPool`]): a binding needs a free place there besides one of
    /// [`ProxyConfig::max_sessions`], or the response gets `503` with reason
    /// `session_registry_full`. `None` (the default): only `max_sessions` bounds them. Never
    /// serialized.
    #[serde(skip)]
    pub session_pool: Option<std::sync::Arc<crate::session::SessionPool>>,
    /// The room that the long request bodies of this proxy share with those of others
    /// ([`crate::request_body::BodyRoom`]): one that finds no room gets `503` `overloaded`.
    /// `None` (the default): only the two limits above bound a body, and nothing bounds all of
    /// them together. Never serialized.
    #[serde(skip)]
    pub body_room: Option<SharedBodyRoom>,
    /// Most streams open at once, and calls in progress, whose answers may be streams. One more
    /// gets `503` `overloaded`. Listen streams get at most three quarters of these and of the next.
    /// Not used with [`ProxyConfig::answer_room`]. Default
    /// [`crate::answer_room::DEFAULT_MAX_STREAMS`].
    #[serde(default = "default_max_streams")]
    pub max_streams: usize,
    /// Most of them of one principal (the chain's root lease). One more gets `429`
    /// `too_many_streams`. Not used with [`ProxyConfig::answer_room`]. Default
    /// [`crate::answer_room::DEFAULT_MAX_STREAMS_PER_PRINCIPAL`].
    #[serde(default = "default_max_streams_per_principal")]
    pub max_streams_per_principal: usize,
    /// The room that the answers of this proxy share with those of others
    /// ([`crate::answer_room`]): long messages wait in it, and streams are counted in it. `None`
    /// (the default): a room of its own, with the places of
    /// [`WHOLE`](crate::answer_room::WHOLE) and the two limits above. Never serialized.
    #[serde(skip)]
    pub answer_room: Option<std::sync::Arc<crate::AnswerRoom>>,
    /// The keep time of a request awaited in a session whose `POST` ended without its answer:
    /// the upstream may still answer it on the listen stream or in another body of the session
    /// for this long ([`crate::label`]). A request whose `POST` is open stays awaited however
    /// long it is open. Default [`crate::label::AWAITED_RESULT_TTL`] (10 minutes). Held
    /// between [`crate::label::MIN_AWAITED_KEEP`] (1 second) and
    /// [`crate::label::MAX_AWAITED_KEEP`] (1 hour): a value outside is raised or lowered to the
    /// nearest, by [`ProxyConfig::with_awaited_keep`] and again when the proxy is built. Not a
    /// setting of the server's configuration, and never serialized.
    #[serde(skip, default = "default_awaited_keep")]
    pub awaited_keep: Duration,
}

/// A client for [`ProxyConfig::upstream_client`]. Two are equal only when they are the same
/// client.
#[derive(Debug, Clone)]
pub struct UpstreamClient(std::sync::Arc<reqwest::Client>);

impl UpstreamClient {
    /// Wrap `client`.
    pub fn new(client: reqwest::Client) -> Self {
        Self(std::sync::Arc::new(client))
    }

    /// The client.
    pub fn client(&self) -> &reqwest::Client {
        &self.0
    }
}

impl PartialEq for UpstreamClient {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for UpstreamClient {}

/// A [`ProxyConfig::resource_metadata`] URL that cannot be put in a `WWW-Authenticate`
/// challenge as it is ([`ProxyConfig::with_challenges`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the resource_metadata URL of server {server:?} is empty or holds a quote, a backslash or a \
     byte that is not visible ASCII"
)]
pub struct InvalidChallengeUrl {
    /// The server whose URL was refused.
    pub server: String,
}

fn default_upstream_connect_timeout() -> Duration {
    DEFAULT_UPSTREAM_CONNECT_TIMEOUT
}

fn default_awaited_keep() -> Duration {
    crate::label::AWAITED_RESULT_TTL
}

fn default_upstream_response_timeout() -> Duration {
    DEFAULT_UPSTREAM_RESPONSE_TIMEOUT
}

fn default_record_window() -> Duration {
    crate::records::DEFAULT_RECORD_WINDOW
}

fn default_record_window_max_keys() -> usize {
    crate::records::DEFAULT_RECORD_WINDOW_MAX_KEYS
}

fn default_max_upstream_body_bytes() -> usize {
    DEFAULT_MAX_UPSTREAM_BODY_BYTES
}

fn default_max_request_body_values() -> usize {
    crate::request_body::DEFAULT_MAX_BODY_VALUES
}

fn default_max_request_body_bytes() -> usize {
    DEFAULT_MAX_REQUEST_BODY_BYTES
}

fn default_session_ttl() -> Duration {
    crate::session::DEFAULT_SESSION_TTL
}

fn default_max_sessions() -> usize {
    crate::session::DEFAULT_MAX_SESSIONS
}

fn default_max_sessions_per_principal() -> usize {
    crate::session::DEFAULT_MAX_SESSIONS_PER_PRINCIPAL
}

fn default_max_streams() -> usize {
    crate::answer_room::DEFAULT_MAX_STREAMS
}

fn default_max_streams_per_principal() -> usize {
    crate::answer_room::DEFAULT_MAX_STREAMS_PER_PRINCIPAL
}

fn default_stream_recheck() -> Duration {
    DEFAULT_STREAM_RECHECK
}

fn default_true() -> bool {
    true
}

/// [`ProxyConfig::body_room`]. Two are equal only when they are the same room.
#[derive(Clone)]
pub struct SharedBodyRoom(pub(crate) std::sync::Arc<dyn crate::request_body::BodyRoom>);

impl std::fmt::Debug for SharedBodyRoom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedBodyRoom")
    }
}

impl PartialEq for SharedBodyRoom {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::addr_eq(
            std::sync::Arc::as_ptr(&self.0),
            std::sync::Arc::as_ptr(&other.0),
        )
    }
}

impl Eq for SharedBodyRoom {}

impl ProxyConfig {
    /// A config for these upstreams on `listen`, with every other setting at its default.
    pub fn new(listen: SocketAddr, upstreams: Vec<UpstreamConfig>) -> Self {
        Self {
            upstreams,
            listen,
            stream_recheck: DEFAULT_STREAM_RECHECK,
            require_listed_tools: true,
            max_upstream_body_bytes: DEFAULT_MAX_UPSTREAM_BODY_BYTES,
            max_request_body_bytes: DEFAULT_MAX_REQUEST_BODY_BYTES,
            max_request_body_values: crate::request_body::DEFAULT_MAX_BODY_VALUES,
            session_ttl: crate::session::DEFAULT_SESSION_TTL,
            max_sessions: crate::session::DEFAULT_MAX_SESSIONS,
            max_sessions_per_principal: crate::session::DEFAULT_MAX_SESSIONS_PER_PRINCIPAL,
            max_streams: crate::answer_room::DEFAULT_MAX_STREAMS,
            max_streams_per_principal: crate::answer_room::DEFAULT_MAX_STREAMS_PER_PRINCIPAL,
            answer_room: None,
            record_window: crate::records::DEFAULT_RECORD_WINDOW,
            record_window_max_keys: crate::records::DEFAULT_RECORD_WINDOW_MAX_KEYS,
            list_filter: ListFilterMode::Capabilities,
            upstream_connect_timeout: DEFAULT_UPSTREAM_CONNECT_TIMEOUT,
            upstream_response_timeout: DEFAULT_UPSTREAM_RESPONSE_TIMEOUT,
            ext_authz: Vec::new(),
            credentials: UpstreamCredentials::new(),
            user_credentials: UserCredentialSources::default(),
            resource_metadata: BTreeMap::new(),
            offer_dpop: false,
            resource_binding: ResourceBinding::default(),
            upstream_client: None,
            session_pool: None,
            body_room: None,
            awaited_keep: crate::label::AWAITED_RESULT_TTL,
        }
    }

    /// Set [`ProxyConfig::session_pool`].
    pub fn with_session_pool(mut self, pool: std::sync::Arc<crate::session::SessionPool>) -> Self {
        self.session_pool = Some(pool);
        self
    }

    /// Bound the streams open at once: `max` of them, `per_principal` of one principal.
    pub fn with_max_streams(mut self, max: usize, per_principal: usize) -> Self {
        self.max_streams = max;
        self.max_streams_per_principal = per_principal;
        self
    }

    /// Share `room` among the answers of this proxy and of others.
    pub fn with_answer_room(mut self, room: std::sync::Arc<crate::AnswerRoom>) -> Self {
        self.answer_room = Some(room);
        self
    }

    /// Set [`ProxyConfig::body_room`].
    pub fn with_body_room(
        mut self,
        room: std::sync::Arc<dyn crate::request_body::BodyRoom>,
    ) -> Self {
        self.body_room = Some(SharedBodyRoom(room));
        self
    }

    /// Set [`ProxyConfig::upstream_client`].
    pub fn with_upstream_client(mut self, client: UpstreamClient) -> Self {
        self.upstream_client = Some(client);
        self
    }

    /// Set [`ProxyConfig::resource_binding`].
    pub fn with_resource_binding(mut self, binding: ResourceBinding) -> Self {
        self.resource_binding = binding;
        self
    }

    /// Set [`ProxyConfig::credentials`].
    pub fn with_credentials(mut self, credentials: UpstreamCredentials) -> Self {
        self.credentials = credentials;
        self
    }

    /// Send each user's own credential to the upstream named `upstream`, asked for per request
    /// from `source` ([`crate::user_credential`]). The URL's scheme is not checked here, as for
    /// a shared credential: give a source only to an `https` or loopback upstream.
    ///
    /// # Errors
    ///
    /// [`UserCredentialSourceError::UnknownUpstream`] when no upstream of this config has the
    /// name, [`UserCredentialSourceError::AmbiguousUpstream`] when more than one has it, and
    /// [`UserCredentialSourceError::HasCredential`] when it has a shared credential
    /// or a source already.
    pub fn with_user_credential_source(
        mut self,
        upstream: &str,
        source: std::sync::Arc<dyn UserCredentialSource>,
    ) -> Result<Self, UserCredentialSourceError> {
        let mut named = self.upstreams.iter().filter(|u| u.name == upstream);
        let Some(entry) = named.next() else {
            return Err(UserCredentialSourceError::UnknownUpstream(
                upstream.to_owned(),
            ));
        };
        if named.next().is_some() {
            return Err(UserCredentialSourceError::AmbiguousUpstream(
                upstream.to_owned(),
            ));
        }
        if (entry.credential.is_some() && !entry.takes_user_credentials())
            || self.credentials.get(upstream).is_some()
            || self.user_credentials.get(upstream).is_some()
        {
            return Err(UserCredentialSourceError::HasCredential(
                upstream.to_owned(),
            ));
        }
        let url = entry.url.clone();
        self.user_credentials
            .insert(upstream.to_owned(), url, source);
        Ok(self)
    }

    /// Set [`ProxyConfig::resource_metadata`] and [`ProxyConfig::offer_dpop`].
    ///
    /// # Errors
    ///
    /// [`InvalidChallengeUrl`] for the first URL that cannot be quoted in a challenge as it
    /// is ([`crate::auth::is_challenge_url`]: empty, or holding `"`, `\` or a byte that is not
    /// visible ASCII); the config is then not changed.
    pub fn with_challenges(
        mut self,
        resource_metadata: BTreeMap<String, String>,
        offer_dpop: bool,
    ) -> Result<Self, InvalidChallengeUrl> {
        if let Some((server, _)) = resource_metadata
            .iter()
            .find(|(_, url)| !crate::auth::is_challenge_url(url))
        {
            return Err(InvalidChallengeUrl {
                server: server.clone(),
            });
        }
        self.resource_metadata = resource_metadata;
        self.offer_dpop = offer_dpop;
        Ok(self)
    }

    /// Set [`ProxyConfig::ext_authz`].
    pub fn with_ext_authz(mut self, routes: Vec<ExtAuthzRoute>) -> Self {
        self.ext_authz = routes;
        self
    }

    /// Set [`ProxyConfig::upstream_connect_timeout`] and
    /// [`ProxyConfig::upstream_response_timeout`].
    pub fn with_upstream_timeouts(mut self, connect: Duration, response: Duration) -> Self {
        self.upstream_connect_timeout = connect;
        self.upstream_response_timeout = response;
        self
    }

    /// Set [`ProxyConfig::awaited_keep`], held between [`crate::label::MIN_AWAITED_KEEP`] and
    /// [`crate::label::MAX_AWAITED_KEEP`].
    pub fn with_awaited_keep(mut self, keep: Duration) -> Self {
        self.awaited_keep = crate::label::clamp_keep(keep);
        self
    }

    /// Set [`ProxyConfig::list_filter`].
    pub fn with_list_filter(mut self, mode: ListFilterMode) -> Self {
        self.list_filter = mode;
        self
    }

    /// Set [`ProxyConfig::record_window`] and [`ProxyConfig::record_window_max_keys`].
    pub fn with_record_window(mut self, window: Duration, max_keys: usize) -> Self {
        self.record_window = window;
        self.record_window_max_keys = max_keys;
        self
    }

    /// Set [`ProxyConfig::max_upstream_body_bytes`].
    pub fn with_max_upstream_body_bytes(mut self, bytes: usize) -> Self {
        self.max_upstream_body_bytes = bytes;
        self
    }

    /// Set [`ProxyConfig::max_request_body_bytes`].
    pub fn with_max_request_body_bytes(mut self, bytes: usize) -> Self {
        self.max_request_body_bytes = bytes;
        self
    }

    /// Set [`ProxyConfig::max_request_body_values`].
    pub fn with_max_request_body_values(mut self, values: usize) -> Self {
        self.max_request_body_values = values;
        self
    }

    /// Set [`ProxyConfig::session_ttl`] and [`ProxyConfig::max_sessions`].
    pub fn with_sessions(mut self, ttl: Duration, max: usize) -> Self {
        self.session_ttl = ttl;
        self.max_sessions = max;
        self
    }

    /// Set [`ProxyConfig::max_sessions_per_principal`].
    pub fn with_max_sessions_per_principal(mut self, max: usize) -> Self {
        self.max_sessions_per_principal = max;
        self
    }

    /// Set [`ProxyConfig::require_listed_tools`].
    pub fn with_require_listed_tools(mut self, on: bool) -> Self {
        self.require_listed_tools = on;
        self
    }

    /// Set [`ProxyConfig::stream_recheck`].
    pub fn with_stream_recheck(mut self, interval: Duration) -> Self {
        self.stream_recheck = interval;
        self
    }
}

//! The decoupling contract between the proxy and the token/policy/audit crates.
//!
//! The proxy never verifies tokens or evaluates policy itself. It hands the bearer token to an
//! [`Authorizer`] to obtain a [`DelegationChain`], and hands each [`ToolCall`] back to it for a
//! decision. The real implementation (token verification + policy engine + audit log) plugs in
//! behind this trait; tests use `testing::StaticAuthorizer` (behind the `testing` feature).

use std::any::Any;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use attenuo_core::{Decision, DelegationChain, ResultCall, ToolCall};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::guard::StreamEndCause;
use crate::stage::Stage;
use crate::traceparent::TraceHook;

/// The outcome of authorizing one call, plus the id of the audit record that was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthDecision {
    /// Whether the call may go upstream.
    pub decision: Decision,
    /// Short machine-readable reason (e.g. `capability_allow`, `policy_deny`, `lease_revoked`).
    pub reason: String,
    /// Id of the [`attenuo_core::DecisionRecord`] the authorizer stored for this decision.
    pub decision_id: Uuid,
    /// For an `approval_required` decision: the pending approval the authorizer stored, which
    /// the `-32008` error data names (ADR-0009). `None` otherwise, or when it could not be
    /// stored.
    pub approval: Option<ApprovalTicket>,
    /// For a `budget_exhausted` decision: the run limit that was hit, `{hop, kind, arg, max,
    /// used}` (ADR-0010), which the `-32003` error data carries as `limit`. `None` otherwise.
    pub limit: Option<serde_json::Value>,
    /// The arguments that matched an untrusted result of the run, or were not looked up,
    /// `[{arg, seq, kind}]` (ADR-0009 phase 2), which the `-32008` and `-32003` error data carry
    /// as `untrusted_args`. `None` when there are none.
    pub untrusted_args: Option<serde_json::Value>,
    /// How many more arguments count as untrusted and are not in `untrusted_args`, which the same
    /// error data carry as `untrusted_args_left_out` when it is not 0.
    pub untrusted_args_left_out: u64,
    /// The run has read more than the server indexed, so an argument that is not in
    /// `untrusted_args` may still copy an untrusted result. The same error data carry it as
    /// `index_incomplete` when it is true.
    pub index_incomplete: bool,
    /// For a call to a destructive tool: the run's usage of it before the call,
    /// `{calls, amount, destination_seen}` (run-limits design section 3.5), which the `-32008`
    /// and `-32003` error data carry as `usage`. `None` for any other tool.
    pub usage: Option<serde_json::Value>,
    /// For an `approval_declined` decision: the declined approval that blocks asking again,
    /// and when the block ends (ADR-0029), which the `-32003` error data carries as
    /// `approval_id` and `blocked_until`. `None` otherwise.
    pub declined: Option<DeclinedApproval>,
}

/// The `params._meta` key that carries a signed approval token (output labelling, ADR-0009).
/// The proxy removes it from every message before the message goes upstream and hands the
/// token to [`Authorizer::authorize_with`] in [`CallContext::approval_token`].
pub const META_APPROVAL_KEY: &str = "dev.attenuo/approval";

/// What the proxy knows about a decided call besides the chain and the call itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallContext {
    /// The signed approval token from `params._meta["dev.attenuo/approval"]`, if the message
    /// carried one.
    pub approval_token: Option<String>,
    /// `cnf.jkt` of the calling hop's token when the request proved possession of its key
    /// ([`Authenticated::jkt`]).
    pub jkt: Option<String>,
    /// `cnf.x5t#S256` of the calling hop's token when the request showed that TLS client
    /// certificate ([`Authenticated::x5t_s256`]). With `jkt`, the holder binding a pending
    /// approval is stored with and a granted one must be consumed with (ADR-0027).
    pub x5t_s256: Option<String>,
    /// The chain is the chain of a token this request presented, so `jkt` and `x5t_s256` are
    /// what that token's binding proved (the MCP proxy, the gateway route, AuthZEN with a
    /// bearer). `false`, the default, is a chain without its token, such as an AuthZEN body
    /// chain a `[[peps]]` entry sent under `[authzen] allow_unsigned_chain`: the holder then
    /// says nothing of the hop's token, so a call the policy gates opens an approval only when
    /// the lease store records the hop's token as bound to nothing (ADR-0033). Fail closed: a
    /// caller that does not set it is treated as an unsigned chain.
    pub token_presented: bool,
}

/// The pending approval behind an `approval_required` decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalTicket {
    /// The id to grant or decline at `POST /approvals/{id}`.
    pub approval_id: Uuid,
    /// When the approval can no longer be granted or used.
    pub expires_at: OffsetDateTime,
}

/// The declined approval behind an `approval_declined` decision (ADR-0029).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclinedApproval {
    /// The approval that was declined.
    pub approval_id: Uuid,
    /// When the same holder may ask for the call again: the decline plus `[approvals]
    /// decline_blocks_retry_seconds`.
    pub blocked_until: OffsetDateTime,
}

impl AuthDecision {
    /// An allow decision with this reason, recorded as `decision_id`.
    pub fn allow(reason: impl Into<String>, decision_id: Uuid) -> Self {
        Self {
            decision: Decision::Allow,
            reason: reason.into(),
            decision_id,
            approval: None,
            limit: None,
            untrusted_args: None,
            untrusted_args_left_out: 0,
            index_incomplete: false,
            usage: None,
            declined: None,
        }
    }

    /// A deny decision with this reason, recorded as `decision_id`.
    pub fn deny(reason: impl Into<String>, decision_id: Uuid) -> Self {
        Self {
            decision: Decision::Deny,
            reason: reason.into(),
            decision_id,
            approval: None,
            limit: None,
            untrusted_args: None,
            untrusted_args_left_out: 0,
            index_incomplete: false,
            usage: None,
            declined: None,
        }
    }

    /// Attach the pending approval of an `approval_required` decision.
    pub fn with_approval(mut self, approval: Option<ApprovalTicket>) -> Self {
        self.approval = approval;
        self
    }

    /// Attach the declined approval of an `approval_declined` decision.
    pub fn with_declined(mut self, declined: Option<DeclinedApproval>) -> Self {
        self.declined = declined;
        self
    }

    /// Attach the run limit a `budget_exhausted` decision hit.
    pub fn with_limit(mut self, limit: Option<serde_json::Value>) -> Self {
        self.limit = limit;
        self
    }

    /// Attach the arguments that matched an untrusted result (`[{arg, seq, kind}]`).
    pub fn with_untrusted_args(mut self, untrusted_args: Option<serde_json::Value>) -> Self {
        self.untrusted_args = untrusted_args;
        self
    }

    /// Attach the run's usage of a destructive tool (`{calls, amount, destination_seen}`).
    pub fn with_usage(mut self, usage: Option<serde_json::Value>) -> Self {
        self.usage = usage;
        self
    }

    /// Whether the decision lets the call through.
    pub fn is_allow(&self) -> bool {
        self.decision.is_allow()
    }
}

/// Why a request could not be authenticated.
///
/// Only [`AuthError::reason`], a stable code, is sent to the client; the `Display` text (which
/// can name the verifier's exact complaint, such as a wrong audience or an unknown `kid`) is
/// logged at debug level and never returned (SR-17).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// The request has no `Authorization: Bearer` header.
    #[error("missing bearer token")]
    MissingToken,
    /// The token verified but has expired.
    #[error("token has expired")]
    TokenExpired,
    /// The token did not verify (signature, audience, issuer, `kid` or shape); the string is
    /// the verifier's complaint, logged only.
    #[error("invalid token: {0}")]
    InvalidToken(String),
    /// The token is valid but a lease in its chain is revoked, expired or unknown, or its chain
    /// is not the one the leases were issued for. The string is a reason code (`lease_revoked`,
    /// `lease_expired`, `lease_unknown`, `chain_not_issued`, `lease_error`).
    #[error("lease inactive: {0}")]
    LeaseInactive(String),
    /// The token is sender-constrained (`cnf.jkt`, or the server requires DPoP for every
    /// token) and the request carries no DPoP proof (SR-24), or it was sent as `Bearer`.
    #[error("this token must be sent as `Authorization: DPoP` with a DPoP proof")]
    DpopRequired,
    /// The request's DPoP proof is malformed, signed by the wrong key, made for another
    /// method, URL or token, outside the accepted time window, or replayed.
    #[error("invalid DPoP proof: {0}")]
    InvalidDpopProof(String),
    /// The server wants a fresh server-provided nonce in the DPoP proof (RFC 9449 §9) and the
    /// proof has none, or a stale or wrong one. The client retries with the nonce from the
    /// response's `DPoP-Nonce` header, which the server adds to every DPoP response.
    #[error("the DPoP proof needs the server's current nonce: {0}")]
    UseDpopNonce(String),
    /// The request could not be checked because of a server-side limit, not because of
    /// anything wrong with it (a full DPoP replay cache). The string is a reason code. The
    /// proxy answers `503` with `Retry-After`, not `401`, so a client does not discard a
    /// good token or key (SR-47).
    #[error("temporarily unavailable: {0}")]
    Unavailable(String),
    /// [`AuthError::Unavailable`] with its own `Retry-After`, in seconds: for a refusal the
    /// server expects to clear within that time (a DPoP liveness marker being rewritten).
    #[error("temporarily unavailable: {reason}; retry in {seconds} s")]
    UnavailableFor {
        /// The reason code.
        reason: String,
        /// Seconds the client should wait, sent as `Retry-After` (at least 1).
        seconds: u64,
    },
    /// The caller is over a rate limit of the authorizer (the server's `[limits]
    /// mcp_requests_per_minute`, per run). The number is how many seconds until it may retry.
    /// The proxy answers `429` with `Retry-After` and JSON-RPC `-32007`, not `401`: the token
    /// is good.
    #[error("rate limited; retry in {0} s")]
    RateLimited(u64),
    /// The token is bound to a TLS client certificate (`cnf.x5t#S256`, RFC 8705 §3) and the
    /// request does not show that certificate, shows another one, or carries a DPoP proof. The
    /// string is the reason code (`client_certificate_required`, `client_certificate_mismatch`,
    /// `dpop_with_certificate_binding`).
    #[error("certificate-bound token refused: {0}")]
    CertificateBinding(String),
    /// The token's RFC 8707 resources do not allow this endpoint (ADR-0032,
    /// [`crate::resource::ResourceBinding::check`]).
    #[error("token not issued for this resource: {reason}")]
    Resource {
        /// The reason code: `resource_mismatch` or `resource_required`.
        reason: &'static str,
        /// The token is DPoP-bound, so the challenge is a `DPoP` one (RFC 9449 §7.1), as for
        /// the other refusals of a DPoP-bound token.
        dpop: bool,
    },
}

/// The detail of the [`AuthError::InvalidToken`] for an `Authorization` header that holds no
/// bearer or DPoP token: another scheme (`Basic ...`), or the scheme with nothing after it. No
/// token was presented, so its challenge names no `error` (RFC 6750 §3.1), as for
/// [`AuthError::MissingToken`]; its reason code stays `invalid_token`.
pub const NO_BEARER_TOKEN: &str = "expected `Bearer <token>`";

/// Reason code of [`AuthError::MissingToken`].
pub const REASON_MISSING_TOKEN: &str = "missing_token";
/// Reason code of [`AuthError::InvalidToken`].
pub const REASON_INVALID_TOKEN: &str = "invalid_token";
/// Reason code of an [`AuthError::LeaseInactive`] whose lease store could not be read: a
/// fault of the server, so its challenge names no `error`.
const LEASE_ERROR: &str = "lease_error";
/// Reason code of [`AuthError::TokenExpired`].
pub const REASON_TOKEN_EXPIRED: &str = "token_expired";
/// Reason code of [`AuthError::DpopRequired`].
pub const REASON_DPOP_REQUIRED: &str = "dpop_required";
/// Reason code of [`AuthError::InvalidDpopProof`].
pub const REASON_INVALID_DPOP_PROOF: &str = "invalid_dpop_proof";
/// Reason code of [`AuthError::RateLimited`].
pub const REASON_RATE_LIMITED: &str = "rate_limited";
/// Reason code of [`AuthError::UseDpopNonce`] (RFC 9449 §9).
pub const REASON_USE_DPOP_NONCE: &str = "use_dpop_nonce";
/// Reason code (JSON-RPC `data.reason`) for a call whose result was withheld because it could
/// not be labelled: the `tool_result` audit record or the run's taint state could not be
/// written (ADR-0009). The call ran upstream; its result never reaches the agent.
pub const REASON_LABEL_ERROR: &str = "label_error";
/// Reason code of a decision that asks for an approval (`@obligation("approval")`, ADR-0009).
/// The proxy answers it with JSON-RPC `-32008`.
pub const REASON_APPROVAL_REQUIRED: &str = "approval_required";
/// DPoP signature algorithms accepted, for `WWW-Authenticate: DPoP algs="..."` (RFC 9449 §7.1).
pub const DPOP_ALGS: &str = "EdDSA ES256";

impl AuthError {
    /// The stable reason code sent to the client (JSON-RPC `error.data.reason`).
    pub fn reason(&self) -> &str {
        match self {
            AuthError::MissingToken => REASON_MISSING_TOKEN,
            AuthError::TokenExpired => REASON_TOKEN_EXPIRED,
            AuthError::InvalidToken(_) => REASON_INVALID_TOKEN,
            AuthError::LeaseInactive(reason) => reason,
            AuthError::DpopRequired => REASON_DPOP_REQUIRED,
            AuthError::InvalidDpopProof(_) => REASON_INVALID_DPOP_PROOF,
            AuthError::UseDpopNonce(_) => REASON_USE_DPOP_NONCE,
            AuthError::Unavailable(reason) | AuthError::UnavailableFor { reason, .. } => reason,
            AuthError::RateLimited(_) => REASON_RATE_LIMITED,
            AuthError::CertificateBinding(reason) => reason,
            AuthError::Resource { reason, .. } => reason,
        }
    }

    /// The `WWW-Authenticate` challenge for this error: `DPoP` (RFC 9449 §7.1) for a DPoP
    /// failure, `Bearer` otherwise.
    pub fn challenge(&self) -> String {
        match self {
            AuthError::DpopRequired => format!(
                "DPoP error=\"invalid_token\", error_description=\"{REASON_DPOP_REQUIRED}\", algs=\"{DPOP_ALGS}\""
            ),
            AuthError::InvalidDpopProof(_) => format!(
                "DPoP error=\"{REASON_INVALID_DPOP_PROOF}\", algs=\"{DPOP_ALGS}\""
            ),
            AuthError::UseDpopNonce(_) => format!(
                "DPoP error=\"{REASON_USE_DPOP_NONCE}\", error_description=\"Resource server requires nonce in DPoP proof\", algs=\"{DPOP_ALGS}\""
            ),
            // RFC 6750 §3.1 (RFC 9449 §7.1 for a DPoP-bound token): a token that is not valid
            // for this resource.
            AuthError::Resource { reason, dpop: true } => format!(
                "DPoP error=\"invalid_token\", error_description=\"{reason}\", algs=\"{DPOP_ALGS}\""
            ),
            AuthError::Resource { reason, dpop: false } => format!(
                "Bearer realm=\"attenuo\", error=\"invalid_token\", error_description=\"{reason}\""
            ),
            // RFC 6750 §3.1: a token was presented and it is expired, does not verify, has a
            // lease that is no longer live, or (RFC 8705 §3) lacks its certificate. The
            // description is the stable reason code, never the verifier's detail (SR-17).
            AuthError::InvalidToken(detail) if detail == NO_BEARER_TOKEN => {
                "Bearer realm=\"attenuo\"".to_string()
            }
            AuthError::TokenExpired
            | AuthError::InvalidToken(_)
            | AuthError::CertificateBinding(_) => self.invalid_token_challenge(),
            AuthError::LeaseInactive(reason) if reason != LEASE_ERROR => {
                self.invalid_token_challenge()
            }
            // No token (RFC 6750 §3.1: no error code when the request has no credentials, or
            // tried another scheme; the arm above), a
            // lease store that could not be read (a fault of the server, not of the token),
            // and the refusals that are not answered with a `401`.
            _ => "Bearer realm=\"attenuo\"".to_string(),
        }
    }

    /// The request presented no token: no `Authorization` header, or one with another scheme
    /// or nothing after the scheme ([`NO_BEARER_TOKEN`]).
    fn presents_no_token(&self) -> bool {
        match self {
            AuthError::MissingToken => true,
            AuthError::InvalidToken(detail) => detail == NO_BEARER_TOKEN,
            _ => false,
        }
    }

    /// `Bearer realm="attenuo", error="invalid_token", error_description="<reason>"`. Only
    /// for reason codes, which are visible ASCII with no quote or backslash.
    fn invalid_token_challenge(&self) -> String {
        let reason = self.reason();
        // The quoting rule of a challenge URL holds for a reason code too.
        if is_challenge_url(reason) {
            format!(
                "Bearer realm=\"attenuo\", error=\"invalid_token\", error_description=\"{reason}\""
            )
        } else {
            "Bearer realm=\"attenuo\", error=\"invalid_token\"".to_string()
        }
    }

    /// The `WWW-Authenticate` challenges of a `401` for this error on `/mcp/{server}`, one per
    /// header field: [`AuthError::challenge`], with `resource_metadata="<url>"` added when the
    /// server's Protected Resource Metadata URL is given (RFC 9728 §5.1). For a request with
    /// no token and `offer_dpop`, a second challenge `DPoP algs="..."` (with the same
    /// `resource_metadata`) follows the `Bearer` one, as RFC 9449 §7.2 shows.
    ///
    /// A `resource_metadata` that [`is_challenge_url`] refuses is left out, with an error
    /// logged, so every challenge returned is a valid header value and is never malformed by
    /// the URL. [`crate::ProxyConfig::with_challenges`] refuses such a URL before it gets here.
    pub fn challenges(&self, resource_metadata: Option<&str>, offer_dpop: bool) -> Vec<String> {
        let param = match resource_metadata {
            Some(url) if is_challenge_url(url) => format!(", resource_metadata=\"{url}\""),
            Some(url) => {
                tracing::error!(
                    url = ?url,
                    "resource_metadata left out of a challenge: it holds a quote, a backslash \
                     or a byte that is not visible ASCII"
                );
                String::new()
            }
            None => String::new(),
        };
        let mut out = vec![format!("{}{param}", self.challenge())];
        if offer_dpop && self.presents_no_token() {
            out.push(format!("DPoP algs=\"{DPOP_ALGS}\"{param}"));
        }
        out
    }
}

/// Can `url` go, as it is, between the quotes of a `resource_metadata="..."` challenge
/// parameter (RFC 9110 §11.2 `quoted-string`)? Only when it is not empty and every byte is
/// visible ASCII (`0x21` to `0x7E`) other than `"` and `\`: nothing to escape, and nothing a
/// header value cannot hold.
pub fn is_challenge_url(url: &str) -> bool {
    !url.is_empty()
        && url
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
}

/// The SHA-256 of the TLS client certificate a request showed, put into the request's
/// extensions by the server that runs the proxy: from its own TLS handshake, or from a trusted
/// proxy's forwarded certificate. Never read from the request itself. The proxy hands it to the
/// [`Authorizer`] in [`RequestAuth::client_cert`], for tokens bound to a certificate (RFC 8705
/// §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientCertThumbprint(pub [u8; 32]);

/// What the proxy hands the [`Authorizer`] about a request (SR-24): the token, the DPoP proof
/// if one was sent, the method and target the proof must name, and the client certificate the
/// request showed.
#[derive(Debug, Clone, Copy)]
pub struct RequestAuth<'a> {
    /// The token from `Authorization: Bearer <token>` or `Authorization: DPoP <token>`.
    pub token: &'a str,
    /// The single `DPoP` header, if present.
    pub dpop: Option<&'a str>,
    /// HTTP method of the request.
    pub method: &'a str,
    /// Path of the request as received, without the query.
    pub path: &'a str,
    /// The `Host` header, used to rebuild the request URL when no public URL is configured.
    pub host: Option<&'a str>,
    /// The full URL the DPoP proof must name in `htu`, when it is not this server's own URL
    /// for `path`: the gateway URL the agent called, from an `[[ext_authz]]` entry's
    /// `dpop_url`. Always from configuration, never from the request. `None` everywhere else.
    pub url: Option<&'a str>,
    /// The `Authorization` header names the `DPoP` scheme, not `Bearer`.
    pub dpop_scheme: bool,
    /// The SHA-256 of the TLS client certificate the request showed
    /// ([`ClientCertThumbprint`]). `None` without one, and always on the gateway route
    /// (`/ext-authz/v1/mcp/{server}`), where the certificate is the gateway's, not the agent's.
    pub client_cert: Option<[u8; 32]>,
}

/// An authenticated caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authenticated {
    /// The verified delegation chain.
    pub chain: DelegationChain,
    /// The token is sender-constrained and the request proved possession of its key.
    pub dpop_bound: bool,
    /// The token's `cnf.jkt` when `dpop_bound`: the key an approval for this hop is bound to.
    pub jkt: Option<String>,
    /// The token is bound to a TLS client certificate and the request showed it.
    pub cert_bound: bool,
    /// The token's `cnf.x5t#S256` when `cert_bound`: the certificate an approval for this hop
    /// is bound to.
    pub x5t_s256: Option<String>,
    /// The RFC 8707 resources the token is bound to (ADR-0032); empty for a token bound to
    /// none. The proxy accepts the request only where [`crate::ProxyConfig::resource_binding`]
    /// allows them ([`crate::resource`]). An authorizer that cannot read them must refuse a
    /// bound token rather than leave this empty.
    pub resources: Vec<String>,
}

tokio::task_local! {
    static ROOM: Room;
    static MESSAGE: Room;
}

/// Room to record a message ([`Authorizer::room_to_record`]). It is free again when the last
/// clone is dropped.
#[derive(Debug, Clone)]
pub struct Room(#[allow(dead_code)] Arc<dyn Any + Send + Sync>);

impl Room {
    /// Room that is free again when `held` is dropped.
    pub fn new(held: impl Any + Send + Sync) -> Self {
        Self(Arc::new(held))
    }

    /// Run `work` with this room: [`Room::current`] is this one in it.
    pub async fn hold<F: Future>(self, work: F) -> F::Output {
        ROOM.scope(self, work).await
    }

    /// The room that the message being recorded has already. An implementation that records on
    /// another task takes it along, so that the room is not free before the record is written.
    pub fn current() -> Option<Self> {
        ROOM.try_with(Clone::clone).ok()
    }

    /// Run `work`, which records a message, with this room as the one that the message takes in
    /// memory: [`Room::of_message`] is this one in it.
    pub async fn hold_message<F: Future>(self, work: F) -> F::Output {
        MESSAGE.scope(self, work).await
    }

    /// The room in memory of the message being recorded, when it is a long one. An
    /// implementation that reads the message on another task takes this along too, so that the
    /// room is not free while the message is still in memory.
    pub fn of_message() -> Option<Self> {
        MESSAGE.try_with(Clone::clone).ok()
    }
}

/// Authentication and authorization, as the proxy sees it.
#[async_trait]
pub trait Authorizer: Send + Sync {
    /// Resolve the caller from the request's `Authorization: Bearer <token>` header into a
    /// validated delegation chain. `bearer` is the token with the `Bearer ` prefix removed.
    async fn authenticate(
        &self,
        bearer: &str,
        now: OffsetDateTime,
    ) -> Result<DelegationChain, AuthError>;

    /// Authenticate a request: the token, and the DPoP proof that must accompany a
    /// sender-constrained token (SR-24). The default ignores DPoP and calls
    /// [`Authorizer::authenticate`], so authorizers that know nothing of DPoP keep working;
    /// the server's authorizer overrides it.
    async fn authenticate_request(
        &self,
        req: &RequestAuth<'_>,
        now: OffsetDateTime,
    ) -> Result<Authenticated, AuthError> {
        Ok(Authenticated {
            chain: self.authenticate(req.token, now).await?,
            dpop_bound: false,
            jkt: None,
            cert_bound: false,
            x5t_s256: None,
            resources: Vec::new(),
        })
    }

    /// Is every lease of `chain` live at `now`? Called for requests that are forwarded
    /// without a per-call decision (`tools/list`, `initialize`, `ping`, `GET`/`DELETE` session
    /// requests), so a revoked or lapsed token cannot use them either. `Err` carries the
    /// reason (for example `lease_revoked`). Implementations must fail closed.
    async fn check_active(
        &self,
        chain: &DelegationChain,
        now: OffsetDateTime,
    ) -> Result<(), AuthError>;

    /// Decide one call. Implementations must also record the decision (audit) and return the
    /// record's id in [`AuthDecision::decision_id`].
    ///
    /// The lease check of a decision runs before its record is written, so a revocation can
    /// land in between (ADR-0037 section 11). An implementation that checks the chain's
    /// leases again after its own append, and stops the call there, says so with
    /// [`Authorizer::rechecks_after_append`]; for any other, the proxy calls
    /// [`Authorizer::recheck_allowed`] before every forward (or gateway `200`) that carries an
    /// allowed call.
    async fn authorize(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        now: OffsetDateTime,
    ) -> AuthDecision;

    /// [`Authorizer::authorize`] with what the proxy knows about the call besides the chain:
    /// a presented approval token and the calling hop's key binding. The proxy always calls
    /// this. The default ignores the context, so authorizers that know nothing of approval
    /// tokens keep working; the server's authorizer overrides it. The re-check after the
    /// append is as for [`Authorizer::authorize`]: an override that re-checks says so with
    /// [`Authorizer::rechecks_after_append`], and the proxy re-checks for any other.
    async fn authorize_with(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        ctx: &CallContext,
        now: OffsetDateTime,
    ) -> AuthDecision {
        let _ = ctx;
        self.authorize(chain, call, now).await
    }

    /// Whether [`Authorizer::authorize`] and [`Authorizer::authorize_with`] check the chain's
    /// leases again after they record an allow, and deny the call when the chain is no longer
    /// live (ADR-0037 section 11). The default, `false`, makes the proxy call
    /// [`Authorizer::recheck_allowed`] before every forward that carries an allowed call, so
    /// an authorizer that knows nothing of this is safe. The server's authorizer re-checks
    /// inside its decision and answers `true`; the proxy then re-checks only requests whose
    /// decision is no longer the last check before the forward (a batch).
    fn rechecks_after_append(&self) -> bool {
        false
    }

    /// The lease re-check after the append (ADR-0037 section 11) for allowed calls of `chain`
    /// that are about to be forwarded: the calls of a JSON-RPC batch, each decided by
    /// [`Authorizer::authorize_with`] before the messages after it were screened, or any
    /// allowed call of an authorizer that does not re-check after its own append
    /// ([`Authorizer::rechecks_after_append`]). The proxy calls this once per request, just
    /// before the forward. `allowed` pairs each call with the decision id its allow returned.
    ///
    /// `Ok` when every lease of `chain` is live. Otherwise `Err` holds one denial per call, in
    /// order, with the lease reason and the id of the record that stops it; the proxy then
    /// forwards nothing of the batch. Implementations that keep an audit log must append, for
    /// each call, a `deny` record whose `decision_id` names the allow. The default calls
    /// [`Authorizer::check_active`] and records nothing, so it fails closed; the server's
    /// authorizer overrides it. An `Err` with fewer denials than calls still stops every
    /// call: those without a denial are refused under a lease refusal record the proxy writes
    /// ([`Authorizer::record_rejection_checked`]), or with no id when it cannot be written.
    async fn recheck_allowed(
        &self,
        chain: &DelegationChain,
        allowed: &[(ToolCall, Uuid)],
        now: OffsetDateTime,
    ) -> Result<(), Vec<AuthDecision>> {
        let Err(e) = self.check_active(chain, now).await else {
            return Ok(());
        };
        Err(allowed
            .iter()
            .map(|_| AuthDecision {
                decision: Decision::Deny,
                reason: e.reason().to_string(),
                decision_id: Uuid::new_v4(),
                approval: None,
                limit: None,
                untrusted_args: None,
                untrusted_args_left_out: 0,
                index_incomplete: false,
                usage: None,
                declined: None,
            })
            .collect())
    }

    /// Stop allowed calls of `chain` that will not be sent after all, for a `reason` that has
    /// nothing to do with the leases: the user has to sign in for the upstream first
    /// ([`crate::REASON_UPSTREAM_SIGN_IN_REQUIRED`]). `allowed` pairs each call with the
    /// decision id its allow returned, and `why` says in the record what stopped them. Answers
    /// one denial per call, in order, with the id of the record that stops it.
    ///
    /// Implementations that keep an audit log must append, for each call, a `deny` record
    /// whose `decision_id` names the allow, as for [`Authorizer::recheck_allowed`]. The default
    /// calls [`Authorizer::record_rejection`] for each call: the log then has a `deny` record of
    /// it, which does not name the allow or say `why`. The calls are not sent, whatever this
    /// answers.
    async fn stop_allowed(
        &self,
        chain: &DelegationChain,
        allowed: &[(ToolCall, Uuid)],
        reason: &'static str,
        why: &'static str,
        now: OffsetDateTime,
    ) -> Vec<AuthDecision> {
        let _ = why;
        let mut stops = Vec::with_capacity(allowed.len());
        for (call, _) in allowed {
            let id = self.record_rejection(chain, call, reason, now).await;
            stops.push(AuthDecision::deny(reason, id));
        }
        stops
    }

    /// How user subjects are written into the proxy's log lines (`[logging]
    /// redact_subjects`). The default writes them as they are.
    fn subject_log(&self) -> &crate::SubjectLog {
        &crate::subject_log::CLEAR
    }

    /// Is `(server, tool)` in the tool catalog behind this authorizer? Used by the proxy's
    /// `require_listed_tools` check (SR-25): a `tools/call` whose name the upstream never listed
    /// is still screened if the catalog knows it. Names are compared exactly. The default knows
    /// nothing, which leaves only the upstream's own `tools/list` results.
    fn knows_tool(&self, server: &str, tool: &str) -> bool {
        let _ = (server, tool);
        false
    }

    /// The policy screen of a `tools/list` answer (`[proxy] list_filter = "policy"`,
    /// ADR-0011): for each of `tools` (names on `server` that passed the capability filter),
    /// whether it stays listed. Must return one verdict per name, in order; any other length
    /// keeps every tool. Called on the response path; an implementation that does real work
    /// should run it off the async workers. It must not record, approve, charge or read run
    /// state: a hidden tool that is called anyway is decided like any other call. The default
    /// keeps everything.
    async fn screen_tools(
        &self,
        chain: &DelegationChain,
        server: &str,
        tools: &[String],
    ) -> Vec<bool> {
        let _ = (chain, server);
        vec![true; tools.len()]
    }

    /// Record a request the proxy refused on its own, before any per-call decision (for
    /// example `session_mismatch`, SR-11, or a failed [`Authorizer::check_active`] of an
    /// `initialize`), and return the audit record's id. `call` describes the HTTP request
    /// (`tool` = `http.POST`, `http.GET`, `http.DELETE`, or the allowlisted method refused). Implementations
    /// that keep an audit log must append a `deny` record; the default records nothing and
    /// returns a fresh id.
    async fn record_rejection(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        reason: &str,
        now: OffsetDateTime,
    ) -> Uuid {
        let _ = (chain, call, reason, now);
        Uuid::new_v4()
    }

    /// [`Authorizer::record_rejection`], saying whether the record was written: `Some(id)` if
    /// it is in the audit log, `None` if the append failed. The proxy calls this for the
    /// refusals it bounds with a [`crate::records::RecordWindow`] (lease refusals of undecided
    /// requests, `stream.end` of listen streams), and opens a window only on a written record,
    /// so a failed append does not hide the repeats that follow it (SR-81). The default calls
    /// [`Authorizer::record_rejection`] and reports it written; an implementation whose append
    /// can fail should override it. The server's authorizer does.
    async fn record_rejection_checked(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        reason: &str,
        now: OffsetDateTime,
    ) -> Option<Uuid> {
        Some(self.record_rejection(chain, call, reason, now).await)
    }

    /// Record that upstream `server` assigned a new MCP session to a caller of `chain`, so
    /// the session can later be revoked by its id (`POST /admin/leases/revoke` with
    /// `session`). `session_digest` is [`crate::session::session_digest`] of the
    /// `Mcp-Session-Id`, never the id. Called after the proxy bound the session (SR-11), which
    /// happens only for a request whose token and DPoP proof verified and whose lease chain is
    /// live, so an unauthenticated caller cannot cause a write (SR-18). Best effort: the
    /// session is already in use when this runs, and an implementation logs its own failures.
    /// The default records nothing.
    async fn record_session(
        &self,
        chain: &DelegationChain,
        server: &str,
        session_digest: &str,
        now: OffsetDateTime,
    ) {
        let _ = (chain, server, session_digest, now);
    }

    /// Room to record one message of a stream, or `None` when this authorizer keeps no count of
    /// what it records at once (the default). The proxy asks before it makes the value that is
    /// recorded, and reads no further in the stream until it has been recorded: a message waits
    /// for room as bytes and not as a parsed value, and when the client has gone it is dropped
    /// and not recorded. The room is held ([`Room::hold`]) while
    /// [`Authorizer::record_result`] and [`Authorizer::record_upstream_message`] run for the
    /// message: see [`Room::current`].
    async fn room_to_record(&self) -> Option<Room> {
        None
    }

    /// Record the upstream's answer to an allowed request of any method that gets a decision
    /// (`tools/call`, `resources/read`, `tasks/result`, ...;
    /// [`crate::label::is_labelled_method`]) before the proxy relays it (output labelling,
    /// ADR-0009). `result` is the JSON-RPC `result` member, or the `error` member when
    /// `is_error`, or the whole message when it holds more than one of these; `decision_id` is the id the call's decision returned. `call` names the call
    /// and its chain as the call's decision record does, with the digest of its arguments and
    /// not the arguments: what the proxy keeps of a call while it waits.
    ///
    /// `result` is counted so that an implementation can work on it on another thread without a
    /// copy. It should have let go of its own count when it returns, else the proxy copies it.
    ///
    /// Implementations that keep an audit log must append a `tool_result` record and, for an
    /// untrusted result, add a label to the delegation run's taint state. `Err` carries a
    /// reason code (normally [`REASON_LABEL_ERROR`]) and the proxy then withholds the result:
    /// the agent gets a JSON-RPC error instead. The default records nothing and lets every
    /// result through.
    async fn record_result(
        &self,
        call: &ResultCall,
        decision_id: Uuid,
        result: &Arc<Value>,
        is_error: bool,
        now: OffsetDateTime,
    ) -> Result<(), String> {
        let _ = (call, decision_id, result, is_error, now);
        Ok(())
    }

    /// Record a message upstream `message.server` sent to the client on its own (a JSON-RPC
    /// request or notification: `sampling/createMessage`, `elicitation/create`,
    /// `notifications/message`, any method), or an error it sent with a null or missing id or in
    /// answer to a request that got no decision, before the proxy relays it, on a `POST` answer
    /// or the `GET` listen stream (output labelling, ADR-0009). `message` names the chain of the request whose body carries it
    /// and, as its tool, the method ([`ResultCall::upstream_message`]), or
    /// [`attenuo_core::OTHER_METHOD`] for such an error, whose `value` is the whole of it.
    /// Else `value` is the message's `params` (`null` when it has none), or the whole message
    /// when it has members other than `jsonrpc`, `id`, `method` and `params`.
    ///
    /// Implementations that keep an audit log must, unless the deployment trusts the method's
    /// output on that upstream, append a `tool_result` record and add a label to the delegation
    /// run's taint state and the value's fingerprints to its span index, as for an untrusted
    /// result. `Err` carries a reason code and the proxy then withholds the message: the client
    /// never gets it. The default records nothing and lets every message through.
    async fn record_upstream_message(
        &self,
        message: &ResultCall,
        value: &Arc<Value>,
        now: OffsetDateTime,
    ) -> Result<(), String> {
        let _ = (message, value, now);
        Ok(())
    }

    /// Report the MCP annotations an upstream gave a tool in a `tools/list` result
    /// (`readOnlyHint`, `destructiveHint`; `None` when absent). Called for every listed tool
    /// that carries either hint, before the list is filtered. The server uses them under
    /// `[policy] import_annotations = "narrowing"`, where they can only make a tool more
    /// restricted. Called on the response path, so it must be cheap. The default ignores them.
    fn observe_tool_hints(
        &self,
        server: &str,
        tool: &str,
        read_only_hint: Option<bool>,
        destructive_hint: Option<bool>,
    ) {
        let _ = (server, tool, read_only_hint, destructive_hint);
    }

    /// The hook that joins the proxy's exported spans to traces outside the process
    /// ([`crate::traceparent`]): the inbound `traceparent`, the one inserted upstream, and the
    /// links of results and stream ends recorded after a response. `None` (the default) when
    /// tracing is off: the proxy then reads no `traceparent` and inserts none.
    fn trace(&self) -> Option<&dyn TraceHook> {
        None
    }

    /// Record how long one stage of a proxied request took ([`Stage::Upstream`],
    /// [`Stage::Response`], [`Stage::Total`] come from the proxy). Called on the request path,
    /// so it must be cheap. The default discards it.
    fn observe_stage(&self, stage: Stage, elapsed: Duration) {
        let _ = (stage, elapsed);
    }

    /// Count one `GET` listen stream that ended, by why it ended (the server's
    /// `proxy_streams_ended_total{cause}`). Called exactly once per listen stream, however it
    /// ended (see [`crate::guard`]), from a `Drop`, so it must be cheap and must not block.
    /// The default discards it.
    fn observe_stream_end(&self, cause: StreamEndCause) {
        let _ = cause;
    }

    /// Count one audit record the proxy did not write because an earlier record of the same
    /// delegation chain, tool and reason stands for it (the server's
    /// `audit_records_suppressed_total{tool,reason}`; see [`crate::records`]). `tool` is
    /// [`crate::guard::STREAM_END_TOOL`] for an end of a `GET` listen stream, or the fixed
    /// name of a lease refusal of an undecided request
    /// ([`crate::records::is_lease_refusal_tool`]); `reason` is one of
    /// [`StreamEndCause::RECORDED`] (a lease refusal's reason mapped by
    /// [`StreamEndCause::of_lease_reason`]). Called on the request path, so it must be cheap.
    /// The default discards it.
    fn observe_record_suppressed(&self, tool: &'static str, reason: StreamEndCause) {
        let _ = (tool, reason);
    }

    /// Count `n` upstream responses the proxy dropped because they answer no request it knows
    /// of ([`crate::label`]; the server's `proxy_responses_dropped_total{stream}`). Called on
    /// the response path, so it must be cheap. The default discards it.
    fn observe_dropped_responses(&self, on: DroppedResponsesOn, n: usize) {
        let _ = (on, n);
    }

    /// Count one upstream answer the proxy withheld because it held the secret the proxy
    /// sends to that upstream (ADR-0030; the server's
    /// `proxy_upstream_credential_echoes_total`). Called on the response path, so it must be
    /// cheap. The default discards it.
    fn observe_upstream_credential_echo(&self) {}

    /// Count one request an upstream sent to the client on its own that the proxy refused
    /// because the upstream's `[[upstreams]]` entry does not allow its kind
    /// ([`crate::UpstreamConfig::allow_sampling`], [`crate::UpstreamConfig::allow_elicitation`];
    /// the server's `proxy_upstream_requests_refused_total{kind}`). Called on the response
    /// path, so it must be cheap. The default discards it.
    fn observe_upstream_request_refused(&self, kind: UpstreamRequestKind) {
        let _ = kind;
    }

    /// Count `n` messages a client sent that the proxy refused as not well-formed JSON-RPC
    /// (code `malformed_message`; the server's `proxy_malformed_messages_total`), on
    /// `POST /mcp/{server}` and on the ext-authz route. Called on the request path, so it must
    /// be cheap. The default discards it.
    fn observe_malformed_messages(&self, n: usize) {
        let _ = n;
    }
}

/// A kind of request an upstream sends to the client on its own that the proxy relays only
/// when the upstream's `[[upstreams]]` entry allows it ([`UpstreamRequestKind::of_method`]).
/// The metric label values are fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UpstreamRequestKind {
    /// `sampling/*`: the upstream asks the client's model for a completion.
    Sampling,
    /// `elicitation/*`: the upstream asks the client's user for input.
    Elicitation,
}

impl UpstreamRequestKind {
    /// Every value, in label order.
    pub const ALL: [Self; 2] = [Self::Sampling, Self::Elicitation];

    /// The kind of a message whose `method` is `method`: the first `/`-separated segment of
    /// the method is exactly `sampling` or `elicitation` (case and all). `samplingX/y`, `x/sampling`
    /// and `Sampling/y` are of no kind.
    pub fn of_method(method: &str) -> Option<Self> {
        match method.split('/').next() {
            Some("sampling") => Some(Self::Sampling),
            Some("elicitation") => Some(Self::Elicitation),
            _ => None,
        }
    }

    /// The metric label value, and the name of the `[[upstreams]]` key that allows the kind
    /// without its `allow_` prefix.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sampling => "sampling",
            Self::Elicitation => "elicitation",
        }
    }
}

/// Where the proxy dropped upstream responses that answer no request it knows of
/// ([`Authorizer::observe_dropped_responses`]). The label values are fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DroppedResponsesOn {
    /// The answer to a `POST`.
    Post,
    /// The `GET` listen stream.
    Listen,
    /// Another body the proxy relays: an error answer to a `GET`, the answer to a `DELETE`.
    Other,
}

impl DroppedResponsesOn {
    /// Every value, in label order.
    pub const ALL: [Self; 3] = [Self::Post, Self::Listen, Self::Other];

    /// The metric label value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Post => "post",
            Self::Listen => "listen",
            Self::Other => "other",
        }
    }
}

#[cfg(test)]
mod challenge_tests {
    use super::*;

    #[test]
    fn a_challenge_url_is_visible_ascii_with_no_quote_or_backslash() {
        assert!(is_challenge_url(
            "https://a.example/.well-known/oauth-protected-resource/mcp/x"
        ));
        for bad in [
            "",
            "https://a.example/\"x",
            "https://a.example/\\x",
            "https://a.example/ x",
            "https://a.example/\tx",
            "https://a.example/\r\nX-Evil: 1",
            "https://a.example/\u{e9}",
            "https://a.example/\u{7f}",
        ] {
            assert!(!is_challenge_url(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_bad_url_is_left_out_of_every_challenge() {
        let good = "https://a.example/m";
        assert_eq!(
            AuthError::MissingToken.challenges(Some(good), true),
            [
                "Bearer realm=\"attenuo\", resource_metadata=\"https://a.example/m\"".to_string(),
                format!("DPoP algs=\"{DPOP_ALGS}\", resource_metadata=\"https://a.example/m\""),
            ]
        );
        for bad in ["https://a.example/\", x=\"1", "https://a.example/\\", ""] {
            let got = AuthError::MissingToken.challenges(Some(bad), true);
            assert_eq!(
                got,
                AuthError::MissingToken.challenges(None, true),
                "{bad:?}"
            );
            for challenge in got {
                assert!(axum::http::HeaderValue::from_str(&challenge).is_ok());
            }
        }
    }

    /// RFC 6750 §3.1: `error="invalid_token"` when a token was presented and is not good,
    /// never when none was presented, and not for a lease store fault (RFC 6750 §3.1 leaves
    /// out the code when the request is not at fault).
    #[test]
    fn a_presented_token_that_is_not_good_names_invalid_token() {
        let rm = "https://a.example/m";
        let invalid = |reason: &str| {
            format!(
                "Bearer realm=\"attenuo\", error=\"invalid_token\", \
                 error_description=\"{reason}\", resource_metadata=\"{rm}\""
            )
        };
        for (err, reason) in [
            (AuthError::TokenExpired, "token_expired"),
            (
                AuthError::InvalidToken("bad kid \"x\"".into()),
                "invalid_token",
            ),
            (
                AuthError::LeaseInactive("lease_revoked".into()),
                "lease_revoked",
            ),
            (
                AuthError::LeaseInactive("lease_expired".into()),
                "lease_expired",
            ),
            (
                AuthError::LeaseInactive("lease_unknown".into()),
                "lease_unknown",
            ),
            (
                AuthError::LeaseInactive("chain_not_issued".into()),
                "chain_not_issued",
            ),
            (
                AuthError::CertificateBinding("client_certificate_required".into()),
                "client_certificate_required",
            ),
        ] {
            // One challenge only, even with DPoP offered: the second is for a request with
            // no token.
            assert_eq!(err.challenges(Some(rm), true), [invalid(reason)], "{err:?}");
        }
        // The verifier's detail never reaches the header (SR-17).
        assert!(!AuthError::InvalidToken("bad kid".into())
            .challenge()
            .contains("kid"));
        // No token: no error code (RFC 6750 §3.1), as before. Another scheme, or the scheme
        // alone, presents no token either: no error code, and DPoP is offered too.
        assert_eq!(
            AuthError::MissingToken.challenge(),
            "Bearer realm=\"attenuo\""
        );
        let no_bearer = AuthError::InvalidToken(NO_BEARER_TOKEN.into());
        assert_eq!(no_bearer.challenge(), "Bearer realm=\"attenuo\"");
        assert_eq!(no_bearer.reason(), REASON_INVALID_TOKEN);
        assert_eq!(
            no_bearer.challenges(Some(rm), true),
            AuthError::MissingToken.challenges(Some(rm), true)
        );
        // A header that is not ASCII presented something: it is named.
        assert_eq!(
            AuthError::InvalidToken("authorization header is not ASCII".into()).challenge(),
            "Bearer realm=\"attenuo\", error=\"invalid_token\", error_description=\"invalid_token\""
        );
        // A lease store that could not be read is the server's fault, not the token's.
        assert_eq!(
            AuthError::LeaseInactive("lease_error".into()).challenge(),
            "Bearer realm=\"attenuo\""
        );
        // A reason that could not be quoted is left out, never put in the header.
        assert_eq!(
            AuthError::LeaseInactive("a \"b\"".into()).challenge(),
            "Bearer realm=\"attenuo\", error=\"invalid_token\""
        );
    }

    #[test]
    fn with_challenges_refuses_a_url_it_cannot_quote() {
        use std::collections::BTreeMap;
        let base = crate::ProxyConfig::new(([127, 0, 0, 1], 0).into(), Vec::new());
        let urls = |url: &str| BTreeMap::from([("github".to_string(), url.to_string())]);
        let ok = base
            .clone()
            .with_challenges(urls("https://a.example/m"), true)
            .unwrap();
        assert_eq!(ok.resource_metadata["github"], "https://a.example/m");
        assert!(ok.offer_dpop);
        for bad in [
            "https://a.example/\"",
            "https://a.example/\\",
            "",
            "https://a b",
        ] {
            assert_eq!(
                base.clone().with_challenges(urls(bad), true).unwrap_err(),
                crate::InvalidChallengeUrl {
                    server: "github".into()
                },
                "{bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod recheck_default_tests {
    use super::*;
    use crate::testing::{test_chain, StaticAuthorizer};
    use attenuo_core::Capability;

    /// The default re-check before a batch is forwarded (ADR-0037 section 11) asks
    /// `check_active`: nothing on a live chain, and one denial per call, with the lease
    /// reason, once the lease is revoked.
    #[tokio::test]
    async fn the_default_recheck_fails_closed_on_a_dead_chain() {
        let chain = test_chain("alice", "coder", [Capability::new("github", "*")]);
        let a = StaticAuthorizer::new().with_chain("t", chain.clone());
        let calls = [
            (
                ToolCall::new("github", "read_file", serde_json::json!({})),
                Uuid::new_v4(),
            ),
            (
                ToolCall::new("github", "create_issue", serde_json::json!({})),
                Uuid::new_v4(),
            ),
        ];
        let now = OffsetDateTime::now_utc();
        assert!(a.recheck_allowed(&chain, &calls, now).await.is_ok());
        a.revoke("t");
        let stops = a.recheck_allowed(&chain, &calls, now).await.unwrap_err();
        assert_eq!(stops.len(), 2);
        for s in stops {
            assert_eq!(s.decision, Decision::Deny);
            assert_eq!(s.reason, "lease_revoked");
        }
    }
}

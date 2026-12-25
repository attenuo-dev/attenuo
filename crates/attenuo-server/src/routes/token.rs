//! `POST /token`: RFC 8693 token exchange.
//!
//! Two kinds of request share this endpoint:
//!
//! - **Hop 0 (IdP intake).** `subject_token_type` is `...:token-type:id_token` or
//!   `...:token-type:id-jag` (or `grant_type` is `...:grant-type:jwt-bearer`): the subject token
//!   is a user credential from a trusted IdP, and the agent authenticates with its client
//!   credentials or an `actor_token`, under the same `[token] actor_auth` modes as an
//!   exchange. Handled by `crate::idp::intake`.
//! - **Hop n to n+1.** `subject_token_type` is `...:token-type:jwt` and the subject token is an
//!   attenuo token. Described below.
//!
//! Accepts `application/x-www-form-urlencoded` (RFC 8693 §2.1) or `application/json`. Fields:
//!
//! | Field | Notes |
//! |---|---|
//! | `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
//! | `subject_token` | the parent attenuo token |
//! | `subject_token_type` | `urn:ietf:params:oauth:token-type:jwt` |
//! | `actor` | the sub-agent's id; the request must authenticate as this agent (below) |
//! | `client_id`, `client_secret` | the actor's `[[agents]]` credentials; HTTP Basic also accepted |
//! | `client_assertion_type`, `client_assertion` | instead of a secret: a `private_key_jwt` client assertion (RFC 7523 §2.2) signed by one of the actor's `[[agents]] jwks` keys (`crate::clientauth`) |
//! | `actor_token`, `actor_token_type` | RFC 8693 §2.1: a workload-identity JWT for the actor, type `urn:ietf:params:oauth:token-type:jwt` (`crate::actor`) |
//! | `authorization_details` | RFC 9396 list with one `{"type":"attenuo_capabilities","capabilities":[...]}`; a JSON string in form encoding |
//! | `scope` | form only, alternative to `authorization_details`: space-separated `server:tool` |
//! | `requested_ttl_seconds` | optional |
//! | `may_act` | optional RFC 8693 §4.4 `may_act` for the child token: agent ids (JSON list or `{"sub": [...]}`; space-separated in form encoding) |
//! | `resource` | optional RFC 8707 resources to bind the child to (a JSON string or list; repeated in form encoding); each the canonical URL of an MCP endpoint here, and the parent's when it is bound. Without it the child keeps the parent's. See `crate::resources` |
//!
//! **Actor authentication (SR-10).** With `[token] require_actor_auth = true` (the default) the
//! caller must authenticate as `actor`, with whichever methods `[token] actor_auth` accepts
//! (`either` by default):
//!
//! - client credentials from `[[agents]]` (HTTP Basic, `client_id` / `client_secret`, or a
//!   `private_key_jwt` assertion, as the agent's entry allows); the client id must equal
//!   `actor`. Failures are 401 `invalid_client` (sub-codes as for intake, and
//!   `client_assertion_*`). An assertion is used up as soon as it authenticates, even when the
//!   exchange is then refused, except by the agent's rate limit or a refused `DPoP` header
//!   proof, which are checked first (SR-108, SR-111).
//! - an `actor_token` from an `[[actor_trust]]` issuer (a SPIFFE JWT-SVID, or any JWT with a
//!   JWKS), verified by `crate::actor::ActorTrustRegistry::verify`; the agent its `sub` maps
//!   to must equal `actor`. Failures are 400 `invalid_request` with `actor_token_*` sub-codes.
//!
//! When both are sent, both are checked. A method `actor_auth` does not accept is refused
//! (`actor_token_not_accepted`, `client_auth_not_accepted`); with `actor_auth = "actor_token"`
//! and no token, 401 `invalid_client` / `actor_token_required`. So an agent can only receive a delegation in its own
//! name, and `principal` in Cedar and the agent in the audit log are authenticated, not
//! asserted. A mismatch is 400 `invalid_request` / `actor_mismatch`. An `actor` that already
//! appears in the parent chain is 400 `invalid_request` / `duplicate_actor`.
//!
//! An actor token is used once: a second exchange with the same token (same `jti`, or the same
//! signed content when it has none) is 400 `invalid_grant` / `replayed`. The child token's
//! expiry is also capped at the actor token's `exp`.
//!
//! Besides what `ExchangeRequest::execute` checks (signature, chain validity, attenuation,
//! depth), the parent's leases must all be live: a revoked parent cannot delegate. A parent
//! token delegates to a given actor once; a second exchange of the same parent for the same
//! actor is 400 `invalid_grant` / `replayed` until the parent expires (`crate::replay`). The new lease
//! is registered as a child of the parent token's last lease, so revoking the parent cascades.
//!
//! **Sender constraint (SR-24).** A `DPoP` header binds the child to the proof's key; a bound
//! subject token needs a proof by its key (in the header, with `ath`, or in the body field
//! `subject_token_dpop` when the child is bound to another key), and its child is always
//! bound. See [`crate::dpop`] for the rule and `[token] dpop`. A subject token bound to a TLS
//! client certificate needs a request that shows that certificate, and its child is bound to
//! the same one; with `[token] tls_client_certificate_bound_access_tokens`, the child of an
//! unbound subject token is bound to the certificate the agent authenticated with. See
//! `crate::cert_binding`.
//!
//! **Audited refusals.** Once the subject token has verified (signature, type, issuer,
//! audience, expiry, chain) and so has its DPoP proof, a refusal the caller caused is recorded
//! through [`crate::authz::Pipeline::record_rejection`]: one `deny` record against the
//! parent's chain, server `attenuo`, tool `token.exchange`, and a reason from
//! [`EXCHANGE_REFUSAL_REASONS`] (`exchange_widening`, `exchange_too_deep`,
//! `exchange_actor_not_permitted`, `exchange_actor_mismatch`, `exchange_duplicate_actor`,
//! `exchange_reserved_agent`, `exchange_no_lifetime_left`, `exchange_replayed`,
//! `exchange_invalid_capability`, `exchange_refused`, the lease reason of a parent that
//! cannot delegate, `tenant_quota_exceeded` for a tenant at its quota of live leases, or
//! `encryption_key_unavailable` when the keys of the tenant's records or stored values cannot be
//! used; that record holds its header only while they cannot). The
//! 400 (429 for the quota, 503 for the keys) carries the record id in `X-Attenuo-Decision-Id` and
//! `decision_id`. An authenticated agent naming another agent as `actor` is therefore refused
//! only after the subject token verified. Not recorded: malformed requests, failed client or
//! actor-token authentication, and subject tokens or DPoP proofs that do not verify (a log line
//! only, SR-18), and server faults. A refused exchange uses up nothing: not the parent's one
//! delegation per actor, not the actor token, not run limits. It does use up its DPoP proof. The
//! exception is a refusal met as the lease and its record are written, after the credentials were
//! recorded as used: `encryption_key_unavailable`, a parent revoked at that moment, and a quota
//! whose last place another request took. The parent's one delegation to that actor and the actor
//! token are then used up, so the same request sent again is refused as `exchange_replayed`: the
//! agent needs a fresh parent token.

use std::sync::Arc;

use std::collections::HashMap;

use attenuo_audit::{RecordedChanges, RunLimits};
use attenuo_core::{CapabilitySet, Charge, Hop, LimitKind, ToolCall};
use attenuo_token::{ExchangeRequest, AUTHORIZATION_DETAILS_TYPE};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};
use time::OffsetDateTime;

use super::extract::Body;
use super::{cannot_delegate, issuance_record, no_store, register_issued, IssueError};
use crate::actor::{VerifiedActor, ACTOR_TOKEN_TYPE};
use crate::client_cert::ClientCertificate;
use crate::clientauth;
use crate::config::{capability_set, ActorAuth, CapSpec};
use crate::error::{mint_refusal, ApiError, INVALID_CAPABILITY};
use crate::limits::CallerMark;
use crate::replay::ReplayRefusal;
use crate::state::AppState;
use crate::tenant::{TenantCtx, TenantState};

/// `POST /token`: RFC 8693 exchange from hop n to n+1, or hop-0 IdP intake (see the module
/// docs).
///
/// # Errors
///
/// As the module docs say: 400 `invalid_request` for a malformed body or a failed actor token
/// check, 401 `invalid_client` for failed client authentication, 400 `invalid_grant` for a subject
/// token that does not verify, a parent lease that cannot delegate or a replay, 400 `invalid_scope`
/// for a widening or too deep a chain (audited when the subject token verified), 401 for a failed
/// DPoP proof, 503 when the actor token issuer's keys or the replay cache are unavailable, and 500
/// `server_error` for a store or signing fault. Hop-0 intake fails as `crate::idp::intake`
/// describes.
pub async fn exchange(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
    Body(body): Body,
) -> Result<Response, ApiError> {
    // Set by `crate::limits::token_peer_limit`, which `crate::router` mounts on this route.
    let mark = extensions.get::<CallerMark>().cloned();
    // The TLS client certificate of the connection, set by the accept loop only
    // (`crate::listen`): never read from a header.
    let cert = extensions.get::<ClientCertificate>().cloned();
    let value = parse_body(&headers, &body)?;
    // A request from a new address on a full per-peer table goes on only to authenticate an
    // agent with client credentials (SR-109, `crate::limits::refuse_on_full_table`): a secret,
    // an assertion, or a client id on a connection with a client certificate.
    let present = |k: &str| value.get(k).is_some_and(|v| !v.is_null());
    let basic = || clientauth::basic_credentials(&headers).is_ok_and(|b| b.is_some());
    if mark.as_ref().is_some_and(CallerMark::on_full_table) {
        let client = present("client_secret")
            || present("client_assertion")
            || basic()
            || (present("client_id") && cert.is_some());
        crate::limits::refuse_on_full_table(mark.as_ref(), client, present("actor_token"))?;
    }
    // On the forwarding listener over its limit, only a forwarded certificate with a client
    // id, and no other credential, goes on (`crate::limits::refuse_unless_certificate_only`).
    if mark.as_ref().is_some_and(CallerMark::certificate_only) {
        let only = cert.is_some()
            && present("client_id")
            && !present("client_secret")
            && !present("client_assertion")
            && !present("actor_token")
            && !basic();
        crate::limits::refuse_unless_certificate_only(mark.as_ref(), only)?;
    }
    let now = state.now();
    if crate::idp::intake::is_intake(&value) {
        // Hop 0 from an IdP credential: the exported span (`crate::telemetry::trace_route`)
        // is `attenuo.token.root`, not `attenuo.token.exchange`.
        crate::telemetry::rename_current_span("attenuo.token.root");
        return crate::idp::intake::handle(
            &state,
            &tenant,
            &headers,
            value,
            cert.as_ref(),
            mark.as_ref(),
            now,
        )
        .await;
    }
    let mut value = value;
    // The actor token is verified here, on the async side: it may need a JWKS fetch.
    let actor = match take_actor_token(&mut value, state.actor_auth)? {
        Some(token) => Some((tenant.actor_trust.verify(&token, now).await?, token)),
        None => None,
    };
    // A client assertion's key, for an agent with `jwks_url`, is fetched here too; the
    // request is checked against the same snapshot of the lists. Not when client credentials
    // are refused anyway.
    let clients = tenant.clients.snapshot();
    let assertion = value
        .get("client_assertion")
        .and_then(Value::as_str)
        .filter(|_| state.actor_auth != ActorAuth::ActorToken);
    let mut fetched = clients.agents.fetch_key(assertion).await;
    // So is the key set of an agent with `jwks_url` and `tls_client_cert_from_jwks` that the
    // request names with its certificate as its only credential.
    if state.actor_auth != ActorAuth::ActorToken {
        let field = |k: &str| value.get(k).and_then(Value::as_str);
        if let Some(id) = clientauth::certificate_client(
            &headers,
            field("client_id"),
            field("client_secret"),
            assertion,
            cert.as_ref(),
        ) {
            clients
                .agents
                .fetch_certificate(&mut fetched, &[id], cert.as_ref(), now)
                .await;
        }
    }
    // Lease lookups, registration and the audit append are SQLite calls: off the async workers.
    state
        .blocking(move |s| {
            let client_keys = (&clients.agents, &fetched, cert.as_ref());
            exchange_sync(
                s,
                &tenant,
                &headers,
                value,
                actor,
                client_keys,
                mark.as_ref(),
                now,
            )
        })
        .await
}

/// Remove `actor_token` / `actor_token_type` from the body and check them: both or neither,
/// the type is the JWT URN, and `[token] actor_auth` accepts actor tokens.
pub(crate) fn take_actor_token(
    value: &mut Value,
    mode: ActorAuth,
) -> Result<Option<String>, ApiError> {
    let Some(obj) = value.as_object_mut() else {
        return Ok(None);
    };
    let take = |obj: &mut Map<String, Value>, k: &str| -> Result<Option<String>, ApiError> {
        match obj.remove(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s)),
            Some(_) => Err(clientauth::invalid_request(
                "malformed_request",
                format!("{k} must be a string"),
            )),
        }
    };
    let token = take(obj, "actor_token")?;
    let token_type = take(obj, "actor_token_type")?;
    let token = match (token, token_type) {
        (None, None) => return Ok(None),
        (Some(_), None) => {
            return Err(clientauth::invalid_request(
                "malformed_request",
                "actor_token_type is required with actor_token (RFC 8693 §2.1)",
            ))
        }
        (None, Some(_)) => {
            return Err(clientauth::invalid_request(
                "malformed_request",
                "actor_token_type without actor_token",
            ))
        }
        (Some(t), Some(ty)) if ty == ACTOR_TOKEN_TYPE => t,
        (Some(_), Some(ty)) => {
            return Err(clientauth::invalid_request(
                "actor_token_type_unsupported",
                format!("unsupported actor_token_type `{ty}`; use `{ACTOR_TOKEN_TYPE}`"),
            ))
        }
    };
    if mode == ActorAuth::Secret {
        return Err(clientauth::invalid_request(
            "actor_token_not_accepted",
            "this server authenticates actors with client credentials only ([token] actor_auth = \"secret\")",
        ));
    }
    Ok(Some(token))
}

/// Audit `reason` of a refused exchange whose request widens the parent's capabilities
/// (`invalid_scope`).
pub const REASON_EXCHANGE_WIDENING: &str = "exchange_widening";
/// Audit `reason`: the new chain would be deeper than `[issuer] max_depth` (`invalid_scope`).
pub const REASON_EXCHANGE_TOO_DEEP: &str = "exchange_too_deep";
/// Audit `reason`: the parent's `may_act` does not list the actor (`actor_not_permitted`).
pub const REASON_EXCHANGE_ACTOR_NOT_PERMITTED: &str = "exchange_actor_not_permitted";
/// Audit `reason`: the authenticated client or actor token is another agent than `actor`
/// (`actor_mismatch`).
pub const REASON_EXCHANGE_ACTOR_MISMATCH: &str = "exchange_actor_mismatch";
/// Audit `reason`: `actor` already acts in the parent chain (`duplicate_actor`).
pub const REASON_EXCHANGE_DUPLICATE_ACTOR: &str = "exchange_duplicate_actor";
/// Audit `reason`: `actor` is the reserved agent id `attenuo` (`reserved_agent`).
pub const REASON_EXCHANGE_RESERVED_AGENT: &str = "exchange_reserved_agent";
/// Audit `reason`: a cap on the child's lifetime (the actor token's `exp`) leaves none
/// (`actor_token_expired`, `no_lifetime_left`).
pub const REASON_EXCHANGE_NO_LIFETIME_LEFT: &str = "exchange_no_lifetime_left";
/// Audit `reason`: the parent already delegated to this actor, or the actor token was already
/// used (`invalid_grant` / `replayed`).
pub const REASON_EXCHANGE_REPLAYED: &str = "exchange_replayed";
/// Audit `reason`: a requested capability has an invalid name or a malformed limit.
pub const REASON_EXCHANGE_INVALID_CAPABILITY: &str = "exchange_invalid_capability";
/// Audit `reason`: any other refusal of the minting step that the request caused.
pub const REASON_EXCHANGE_REFUSED: &str = "exchange_refused";

/// Every reason code a refused exchange can be audited with: the `exchange_*` codes above,
/// the lease reasons of a parent that cannot delegate (`chain_not_issued` for a chain that is
/// not the one its leases were issued for), `tenant_quota_exceeded` for a
/// tenant at its quota of live leases, and `encryption_key_unavailable` while the keys the
/// issuance is stored and recorded with cannot be used.
pub const EXCHANGE_REFUSAL_REASONS: [&str; 16] = [
    REASON_EXCHANGE_WIDENING,
    REASON_EXCHANGE_TOO_DEEP,
    REASON_EXCHANGE_ACTOR_NOT_PERMITTED,
    REASON_EXCHANGE_ACTOR_MISMATCH,
    REASON_EXCHANGE_DUPLICATE_ACTOR,
    REASON_EXCHANGE_RESERVED_AGENT,
    REASON_EXCHANGE_NO_LIFETIME_LEFT,
    REASON_EXCHANGE_REPLAYED,
    REASON_EXCHANGE_INVALID_CAPABILITY,
    REASON_EXCHANGE_REFUSED,
    crate::authz::REASON_LEASE_REVOKED,
    crate::authz::REASON_LEASE_EXPIRED,
    crate::authz::REASON_LEASE_UNKNOWN,
    crate::authz::REASON_CHAIN_NOT_ISSUED,
    crate::error::REASON_TENANT_QUOTA_EXCEEDED,
    crate::authz::REASON_KEY_UNAVAILABLE,
];

/// `code` of a request that asks for no capability (as at hop-0 intake).
pub(crate) const NO_CAPABILITIES_REQUESTED: &str = "no_capabilities_requested";
/// `code` of a `POST /token` body, form parameter or field that does not parse or is missing
/// (as at hop-0 intake).
pub(crate) const MALFORMED_REQUEST: &str = "malformed_request";
/// `code` of an exchange whose `subject_token_type` is not the JWT URN (as at hop-0 intake).
const UNSUPPORTED_TOKEN_TYPE: &str = "unsupported_token_type";

/// The audit `tool` of an exchange, issued or refused.
const EXCHANGE_TOOL: &str = "token.exchange";

/// Why an exchange failed once its subject token verified.
enum Failure {
    /// Refused for a reason that is the caller's doing, or since the keys of what an issuance
    /// stores cannot be used: audited as a `deny` record with this reason code, whose id the
    /// response carries.
    Refused(&'static str, ApiError),
    /// Anything else (a server fault): not audited.
    Other(ApiError),
}

impl From<ApiError> for Failure {
    fn from(e: ApiError) -> Self {
        if e.stable_code() == crate::authz::REASON_KEY_UNAVAILABLE {
            return Failure::Refused(crate::authz::REASON_KEY_UNAVAILABLE, e);
        }
        Failure::Other(e)
    }
}

/// A failure of the check of the tenant's quota before an exchange spends its credentials: a
/// refusal when the tenant is at its quota, a server fault otherwise.
fn quota_failure(e: attenuo_audit::AuditError) -> Failure {
    match e {
        e @ attenuo_audit::AuditError::TenantQuotaExceeded { .. } => {
            Failure::Refused(crate::error::REASON_TENANT_QUOTA_EXCEEDED, e.into())
        }
        e => ApiError::of_token_request(e).into(),
    }
}

/// The audit reason of a minting failure, `None` for one that is not the caller's doing.
fn refusal_reason(e: &attenuo_token::TokenError) -> Option<&'static str> {
    use attenuo_core::ChainError;
    use attenuo_token::TokenError;
    Some(match e {
        // A signer that gives no signature (Vault down, ADR-0035) is the server's fault, not
        // the caller's: no `deny` record names the caller for it. A token too long for the
        // signer is what the caller asked for.
        TokenError::Signer(e) if e.kind == attenuo_token::SignerErrorKind::MessageTooLarge => {
            REASON_EXCHANGE_REFUSED
        }
        TokenError::Key(_)
        | TokenError::Signer(_)
        | TokenError::BindingRequired
        | TokenError::BindingMismatch => return None,
        TokenError::Chain(ChainError::AttenuationViolated { .. }) => REASON_EXCHANGE_WIDENING,
        TokenError::Chain(ChainError::TooDeep { .. }) => REASON_EXCHANGE_TOO_DEEP,
        TokenError::Chain(ChainError::DuplicateAgent { .. }) => REASON_EXCHANGE_DUPLICATE_ACTOR,
        TokenError::Chain(
            ChainError::InvalidName { .. }
            | ChainError::InvalidLimit { .. }
            | ChainError::TooLarge { .. },
        ) => REASON_EXCHANGE_INVALID_CAPABILITY,
        TokenError::ActorNotPermitted(_) => REASON_EXCHANGE_ACTOR_NOT_PERMITTED,
        TokenError::NoLifetimeLeft(_) => REASON_EXCHANGE_NO_LIFETIME_LEFT,
        // A resource the parent is not bound to widens the parent's binding (ADR-0032).
        TokenError::ResourceNotInParent(_) => REASON_EXCHANGE_WIDENING,
        _ => REASON_EXCHANGE_REFUSED,
    })
}

#[allow(clippy::too_many_arguments)]
fn exchange_sync(
    state: &AppState,
    tenant: &TenantState,
    headers: &HeaderMap,
    value: Value,
    actor: Option<(VerifiedActor, String)>,
    (agents, fetched, cert): (
        &clientauth::Clients,
        &clientauth::FetchedKey,
        Option<&ClientCertificate>,
    ),
    mark: Option<&CallerMark>,
    now: OffsetDateTime,
) -> Result<Response, ApiError> {
    let field = |k: &str| value.get(k).and_then(Value::as_str).map(str::to_owned);
    let (client_id, client_secret) = (field("client_id"), field("client_secret"));
    let subject_proof = field("subject_token_dpop");
    let mut value = value;
    let mut assertion = None;
    if let Some(obj) = value.as_object_mut() {
        obj.remove("client_id");
        obj.remove("client_secret");
        obj.remove("subject_token_dpop");
        assertion = clientauth::take_client_assertion(obj)?;
    }
    let mut req = parse_request(value)?;
    // An agent id with a control character (U+0000 among them) is refused before anything
    // else: the id goes into the child token and its records, and a record with U+0000 is
    // one the Postgres store cannot write.
    if super::has_control_character(&req.actor.0) {
        return Err(clientauth::invalid_request(
            "actor_control_character",
            "the `actor` holds a control character; an agent id may not",
        ));
    }
    // So is a `may_act` entry with one: no exchange could ever name it as `actor`.
    super::check_may_act_text(req.may_act.as_ref())?;
    let presented = clientauth::presented(
        headers,
        client_id.as_deref(),
        client_secret.as_deref(),
        assertion.as_deref(),
        cert,
    )?;
    if presented && state.actor_auth == ActorAuth::ActorToken {
        return Err(clientauth::invalid_request(
            "client_auth_not_accepted",
            "this server authenticates actors with an actor_token only ([token] actor_auth = \"actor_token\")",
        ));
    }
    // An authenticated agent that names another agent as `actor` is refused, but only once the
    // subject token has verified, so that the refusal is audited against its chain.
    let mut mismatch = None;
    let mut actor_auth = "none";
    // `client_cert` of the record's arguments: only for a client authenticated by its TLS
    // client certificate, so other records digest as before.
    let mut client_cert = None;
    // `[token] tls_client_certificate_bound_access_tokens`: the certificate an unbound
    // parent's child is bound to, when the agent authenticated with one.
    let mut issuing = None;
    // The agent this request authenticated as, for `[limits] token_requests_per_minute`.
    let mut caller = actor.as_ref().map(|(verified, _)| verified.agent.clone());
    if let Some((verified, _)) = &actor {
        if verified.agent != req.actor.0 {
            mismatch = Some(clientauth::invalid_request(
                "actor_mismatch",
                format!(
                    "actor `{}` is not the agent `{}` the actor_token identifies",
                    req.actor.0, verified.agent
                ),
            ));
        }
        actor_auth = "actor_token";
    }
    if presented || (state.require_actor_auth && actor.is_none()) {
        if state.actor_auth == ActorAuth::ActorToken {
            // No credential at all: RFC 6749 §5.2 `invalid_client` ("no client authentication
            // included"), decided before any agent is looked up, so it reads the same for a
            // known and an unknown `actor` (SR-110).
            return Err(clientauth::invalid_client(
                "actor_token_required",
                format!("an actor_token (actor_token_type `{ACTOR_TOKEN_TYPE}`) is required"),
            ));
        }
        let client = agents.authenticate_with(
            headers,
            client_id.as_deref(),
            client_secret.as_deref(),
            assertion.as_deref(),
            fetched,
            cert,
            now,
        )?;
        let method = client.method();
        client_cert = client.client_cert_audit();
        issuing =
            crate::cert_binding::issuing_cert(state.cert_bound_tokens, Some(&client)).cloned();
        // The rate limit and a DPoP proof that will be refused come first, so that a request
        // the client is told to send again does not use its assertion up (SR-108, SR-111).
        client.check_before_commit(
            state,
            headers,
            tenant.id(),
            &tenant.path("/token"),
            mark,
            now,
        )?;
        // So do the refusals of a certificate-bound subject token, which the client can
        // correct (`crate::cert_binding::check_exchange_of_cert_bound`). A subject token that
        // does not verify is refused below, in its usual place.
        if let Ok(parent) = tenant
            .keys()
            .verifier
            .verify_ignoring_resources(&req.subject_token, now)
        {
            if let Some(bound) = parent
                .claims
                .cnf
                .as_ref()
                .and_then(attenuo_token::Confirmation::cert_thumbprint)
            {
                let checked = crate::cert_binding::check_exchange_of_cert_bound(
                    bound,
                    crate::dpop::header_proof(headers)?.is_some() || subject_proof.is_some(),
                    cert.map(ClientCertificate::sha256),
                )
                .and_then(|()| {
                    crate::cert_binding::check_revocation(&tenant.clients, &parent.chain, cert, now)
                });
                if let Err(refused) = checked {
                    // Counted by `[limits] token_requests_per_minute` as the refusals after
                    // the commit are, so that this check costs the agent its budget too: over
                    // the limit the answer is the usual 429. The assertion is not used up;
                    // one already used is refused as a replay and not counted
                    // (`clientauth::refuse_before_commit`).
                    return Err(clientauth::refuse_before_commit(
                        state,
                        client.replay_key(tenant.id()).as_deref(),
                        tenant.id(),
                        client.id(),
                        mark,
                        now,
                        refused.into(),
                    ));
                }
            }
        }
        // Past that, an assertion authenticates this one request, whatever its outcome: its
        // `jti` is recorded now (`crate::clientauth`).
        let agent = client.commit(&state.replay, tenant.id(), now)?;
        if agent != req.actor.0 && mismatch.is_none() {
            mismatch = Some(clientauth::invalid_request(
                "actor_mismatch",
                format!(
                    "actor `{}` is not the authenticated client `{agent}`",
                    req.actor.0
                ),
            ));
        }
        actor_auth = if actor.is_some() {
            method.with_actor_token()
        } else {
            method.as_str()
        };
        caller = Some(agent);
    }
    // Before the subject token, the lease lookups, signing and the audit append. A request
    // the early certificate-binding check refused was counted there and does not get here,
    // so each request is counted once.
    if let Some(agent) = &caller {
        state.limits.admit_agent(mark, tenant.id(), agent)?;
    }
    if req.requested.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!("authorization_details must contain a `{AUTHORIZATION_DETAILS_TYPE}` entry with at least one capability"),
        )
        .with_code(NO_CAPABILITIES_REQUESTED));
    }
    // RFC 8707 `resource` (ADR-0032): each one an MCP endpoint of this server whose server
    // the child holds a capability for. Checked before the subject token, as a malformed
    // request is, so it is not audited; one the parent is not bound to is, below.
    tenant.resource_indicators.check_request(&req.resources)?;
    tenant
        .resource_indicators
        .check_capabilities(&req.resources, &req.requested)?;
    // A subject token that does not verify, or whose DPoP proof does not, is refused with a
    // server log line only, so an anonymous caller cannot write to the audit log (SR-18).
    // One snapshot of the issuer's keys for the whole exchange: the parent is verified, the
    // child signed and read back with the same keys, whatever a key reload does meanwhile.
    let issuer_keys = tenant.keys();
    let parent = issuer_keys
        .verifier
        .verify_ignoring_resources(&req.subject_token, now)?;
    // DPoP (SR-24): bind the child to the header proof's key; a bound parent needs proof of
    // its key and a bound child. A certificate-bound parent (RFC 8705 §3) needs the request to
    // show its certificate, and its child is bound to the same one (`crate::cert_binding`).
    let cnf = crate::cert_binding::bind_exchange(
        &state.dpop,
        &crate::cert_binding::ExchangeBinding {
            parent: parent.claims.cnf.as_ref(),
            subject_token: &req.subject_token,
            actor: &req.actor.0,
            header: crate::dpop::header_proof(headers)?,
            subject_proof: subject_proof.as_deref(),
            issuing: issuing.as_ref(),
            cert: cert.map(ClientCertificate::sha256),
            url: &state.dpop.expected_url_for(headers, &tenant.path("/token")),
            tenant: tenant.id(),
        },
        now,
    )?;
    // The bound certificate passes its entry's CRL check (`crate::cert_binding`), whoever
    // authenticated the request.
    if crate::cert_binding::Binding::of(parent.claims.cnf.as_ref()).cert() {
        crate::cert_binding::check_revocation(&tenant.clients, &parent.chain, cert, now)?;
    }
    let asked = req.requested.clone();
    let binding = crate::cert_binding::Binding::of(cnf.as_ref());
    let dpop_bound = binding.dpop();
    // A certificate-bound child never outlives its certificate, which this request showed.
    let cert_not_after = crate::cert_binding::bound_not_after(cnf.as_ref(), cert, now);
    let verified = Verified {
        keys: &issuer_keys,
        parent: &parent,
        mismatch,
        actor_auth,
        client_cert: client_cert.clone(),
        cnf,
        cert_not_after,
    };
    match exchange_verified(state, tenant, &mut req, verified, actor.as_ref(), now) {
        Ok(resp) => Ok(resp),
        Err(Failure::Other(e)) => Err(e),
        Err(Failure::Refused(reason, e)) => {
            // One `deny` record against the verified parent chain, under a fixed tool name.
            // The request's own strings reach the record only digested, in the arguments.
            let mut args = json!({
                "actor": req.actor,
                "requested": asked,
                "parent_lease": parent.chain.hops.last().map(|h| &h.lease),
                "actor_auth": actor_auth,
                "dpop_bound": dpop_bound,
            });
            binding.add_to(&mut args);
            // Only when the request named resources, so other records digest as before.
            if !req.resources.is_empty() {
                args["resources"] = json!(req.resources);
            }
            if let Some(c) = client_cert {
                args["client_cert"] = c;
            }
            let call = ToolCall::new(super::AUDIT_SERVER, EXCHANGE_TOOL, args)
                .with_dpop_bound(dpop_bound)
                .with_cert_bound(binding.cert());
            let id = tenant
                .pipeline
                .record_rejection(&parent.chain, &call, reason, now);
            Err(e.with_decision_id(id))
        }
    }
}

/// What [`exchange_sync`] established before the subject token's chain is used.
struct Verified<'a> {
    /// The request's snapshot of the issuer's keys, which verified `parent`.
    keys: &'a crate::issuer_keys::IssuerKeys,
    parent: &'a attenuo_token::VerifiedToken,
    mismatch: Option<ApiError>,
    actor_auth: &'static str,
    /// The `client_cert` member of the record's arguments, for a client authenticated by its
    /// TLS client certificate.
    client_cert: Option<Value>,
    cnf: Option<attenuo_token::Confirmation>,
    /// The `notAfter` of the certificate `cnf` binds the child to, or why it leaves no
    /// lifetime ([`crate::cert_binding::bound_not_after`]).
    cert_not_after: Result<Option<OffsetDateTime>, attenuo_token::TokenError>,
}

/// The exchange once the subject token (and its DPoP proof) verified: every refusal the
/// caller caused from here on is a [`Failure::Refused`].
// A refusal is rare and answered once: it is not boxed, as elsewhere in the routes.
#[allow(clippy::result_large_err)]
fn exchange_verified(
    state: &AppState,
    tenant: &TenantState,
    req: &mut ExchangeRequest,
    verified: Verified<'_>,
    actor: Option<&(VerifiedActor, String)>,
    now: OffsetDateTime,
) -> Result<Response, Failure> {
    let Verified {
        keys: issuer_keys,
        parent,
        mismatch,
        actor_auth,
        client_cert,
        cnf,
        cert_not_after,
    } = verified;
    if let Some(e) = mismatch {
        return Err(Failure::Refused(REASON_EXCHANGE_ACTOR_MISMATCH, e));
    }
    if let Err((reason, detail)) = tenant.pipeline.check_leases(&parent.chain, now) {
        if reason == crate::authz::REASON_LEASE_ERROR {
            // The detail is the lease store's error text: logged by `internal`, not returned
            // (SR-43). A storage failure is the server's, not the grant's.
            return Err(Failure::Other(ApiError::internal(format!(
                "lease check failed: {}",
                detail.join("; ")
            ))));
        }
        return Err(Failure::Refused(reason, cannot_delegate(reason, &detail)));
    }

    if req.actor.0 == super::AUDIT_SERVER {
        // The agent id `attenuo` is reserved for the server's own audit records (SR-34). The
        // config check covers `[[agents]]`, but an exchange without actor authentication, or
        // an `[[actor_trust]]` mapping, can still name it (SR-45).
        return Err(Failure::Refused(
            REASON_EXCHANGE_RESERVED_AGENT,
            clientauth::invalid_request(
                "reserved_agent",
                "agent id `attenuo` is reserved for the server's own records",
            ),
        ));
    }
    if parent.chain.hops.iter().any(|h| h.agent == req.actor) {
        return Err(Failure::Refused(
            REASON_EXCHANGE_DUPLICATE_ACTOR,
            clientauth::invalid_request(
                "duplicate_actor",
                format!(
                    "agent `{}` already acts in this delegation chain; an agent cannot delegate \
                     to itself or to an agent above it",
                    req.actor.0
                ),
            ),
        ));
    }
    // The child never outlives the actor token that authenticated the exchange.
    let not_after = match actor {
        Some((verified, _)) => {
            if verified.expires_at - now.unix_timestamp() < 1 {
                return Err(Failure::Refused(
                    REASON_EXCHANGE_NO_LIFETIME_LEFT,
                    clientauth::invalid_request(
                        "actor_token_expired",
                        "the actor_token expires now; present a fresh one",
                    ),
                ));
            }
            Some(
                OffsetDateTime::from_unix_timestamp(verified.expires_at)
                    .map_err(|e| ApiError::bad_request("invalid_request", e.to_string()))?,
            )
        }
        None => None,
    };
    // Nor the certificate it is bound to: `no_lifetime_left` when that leaves under a second.
    let cert_not_after = cert_not_after
        .map_err(|e| Failure::Refused(REASON_EXCHANGE_NO_LIFETIME_LEFT, mint_refusal(e)))?;
    let not_after = crate::cert_binding::earliest(not_after, cert_not_after);
    let binding = crate::cert_binding::Binding::of(cnf.as_ref());
    let dpop_bound = binding.dpop();
    // Run limits (ADR-0010): the child's `calls` and `sum` figures are clamped to what the
    // parent hop has left now, not only to its static figures. What was asked is audited.
    let asked = req.requested.clone();
    if let Some(parent_hop) = parent.chain.hops.last() {
        req.requested = clamp_to_remaining(tenant, parent_hop, &req.requested)?;
    }
    let resp = req
        .execute_with(&issuer_keys.issuer, now, not_after, cnf)
        .map_err(|e| match refusal_reason(&e) {
            Some(reason) => Failure::Refused(reason, mint_refusal(e)),
            None => Failure::Other(mint_refusal(e)),
        })?;
    // A parent token delegates to a given actor once, and an actor token authenticates one
    // exchange, keyed by its `jti` (see `crate::replay`). Recorded only once the exchange has
    // succeeded, so a refused request (say `invalid_scope`) does not use up the slot, and
    // together, so a request refused as a replay of one does not use up the other (SR-44), as
    // at hop 0. If this refuses, the token just minted is dropped before its lease is
    // registered, so it could not be used anyway.
    let exchange_key = format!("exchange\n{}\n{}", parent.claims.jti, req.actor.0);
    let actor_keys = actor.map(|(verified, token)| {
        let used_at = state.used_at(tenant.id());
        (
            verified.replay_keys(token, used_at),
            verified.replay_until(),
        )
    });
    let mut keys = vec![(exchange_key.as_str(), parent.claims.exp)];
    if let Some((actor_keys, until)) = &actor_keys {
        keys.extend(crate::replay::until(actor_keys, *until));
    }
    let replay_failure = |r: ReplayRefusal| match r {
        ReplayRefusal::Replayed => Failure::Refused(REASON_EXCHANGE_REPLAYED, r.into()),
        ReplayRefusal::Full | ReplayRefusal::Unavailable => Failure::Other(r.into()),
    };
    // A tenant at its quota of live leases is refused before its credentials are spent: the
    // count in the lease's transaction below still decides, and a request that loses the race
    // for the last place to another is refused there, with its credentials spent. A replay is
    // answered as a replay whatever the quota holds: the keys are read (not recorded) first.
    if let Err(e) = tenant
        .stores
        .leases
        .check_quota(attenuo_audit::QuotaKind::LiveLeases, now)
    {
        if matches!(e, attenuo_audit::AuditError::TenantQuotaExceeded { .. }) {
            state
                .replay
                .refuse_used(tenant.id(), &keys, now)
                .map_err(replay_failure)?;
        }
        return Err(quota_failure(e));
    }
    // The actor and the subject token were checked against the tenant's state the request found;
    // nothing is spent and nothing issued unless that state is still the one in force.
    crate::tenancy::require_in_force_to_commit(state, tenant, "exchange")?;
    state
        .replay
        .use_all_once(tenant.id(), &keys, now)
        .map_err(replay_failure)?;
    #[cfg(test)]
    after_spent(parent.chain.hops.last().map_or("", |h| h.lease.0.as_str()));
    // The response carries no chain; read it back from the token we just minted.
    let issued = issuer_keys
        .verifier
        .verify_ignoring_resources(&resp.access_token, now)
        .map_err(ApiError::from)?;
    let hop = issued
        .chain
        .hops
        .last()
        .ok_or_else(|| ApiError::internal("issued token has no hops"))?;
    let parent_lease = parent.chain.hops.last().map(|h| &h.lease);
    // A revocation of an ancestor that landed after the chain check above is refused here,
    // as that check refuses it: the token just minted is dropped with its lease unregistered.
    // The lease and its record commit together (one transaction on Postgres).
    let unit = tenant.stores.recorded.begin_change();
    register_issued(
        tenant,
        &*unit,
        &issuer_keys.verifier,
        &resp.access_token,
        &resp.lease,
        parent_lease,
        hop.expires_at,
        now,
    )
    .map_err(|e| match e {
        IssueError::AncestorRevoked(e) => Failure::Refused(crate::authz::REASON_LEASE_REVOKED, e),
        IssueError::QuotaExceeded(e) => {
            Failure::Refused(crate::error::REASON_TENANT_QUOTA_EXCEEDED, e)
        }
        IssueError::Other(e) => e.into(),
    })?;

    let mut args = json!({
        "actor": req.actor,
        "requested": asked,
        "parent_lease": parent_lease,
        "actor_auth": actor_auth,
        "dpop_bound": dpop_bound,
    });
    binding.add_to(&mut args);
    // The resources the child is bound to (ADR-0032), asked for or kept from the parent: only
    // for a bound child, so the digest of every other record is unchanged.
    if issued.claims.is_resource_bound() {
        args["resources"] = json!(issued.claims.resources);
    }
    if let Some((verified, _)) = actor {
        args["actor_subject"] = verified.subject.clone().into();
        args["actor_trust"] = verified.trust.clone().into();
    }
    // The thumbprint for the log line: base64url only, nothing caller-written beyond it.
    let client_x5t = client_cert
        .as_ref()
        .and_then(|c| c.get("x5t#S256"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let client_source = client_cert
        .as_ref()
        .and_then(|c| c.get("source"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    if let Some(c) = client_cert {
        args["client_cert"] = c;
    }
    // An issuance we cannot record must not be usable.
    let record = issuance_record(EXCHANGE_TOOL, &issued.chain, args, binding, None, now);
    super::commit_issuance(
        state,
        tenant,
        unit,
        vec![record],
        &resp.lease,
        hop.expires_at,
        now,
    )?;
    tracing::info!(
        // Caller-controlled strings are Debug-formatted (SR-18).
        subject = ?tenant
            .pipeline
            .subject_log()
            .show(&issued.chain.originating_user.subject),
        actor = ?req.actor,
        actor_auth,
        actor_subject = ?actor.map(|(v, _)| v.subject.as_str()),
        client_cert_x5t_s256 = client_x5t.as_deref(),
        client_cert_source = client_source.as_deref(),
        lease = %resp.lease.0,
        depth = issued.chain.depth(),
        dpop_bound,
        cert_bound = binding.cert(),
        "token exchanged"
    );
    let mut out = Json(resp).into_response();
    no_store(out.headers_mut());
    Ok(out)
}

/// Clamp the run limits of `requested` to what the capabilities of `parent` (the subject
/// token's last hop) have left, read from the lease store
/// ([`CapabilitySet::attenuate_with`]). A request the parent does not cover is returned as is,
/// so the exchange refuses it with the usual error. Counters that cannot be read refuse the
/// exchange (500): a child's figure cannot be made honest without them.
fn clamp_to_remaining(
    tenant: &TenantState,
    parent: &Hop,
    requested: &CapabilitySet,
) -> Result<CapabilitySet, ApiError> {
    let mut probes = Vec::new();
    for (i, cap) in parent.capabilities.iter().enumerate() {
        if let Some(max) = cap.limits.calls {
            probes.push(Charge::probe(
                parent.lease.clone(),
                i,
                LimitKind::Calls,
                None,
                max,
            ));
        }
        if let Some(sum) = &cap.limits.sum {
            probes.push(Charge::probe(
                parent.lease.clone(),
                i,
                LimitKind::Sum,
                Some(sum.arg.clone()),
                sum.max,
            ));
        }
    }
    if probes.is_empty() {
        return Ok(requested.clone());
    }
    let used = tenant
        .stores
        .leases
        .budget_used(&probes)
        .map_err(|e| ApiError::internal(format!("budget counters unreadable: {e}")))?;
    let left: HashMap<(usize, LimitKind), u64> = probes
        .iter()
        .zip(used)
        .map(|(p, u)| ((p.cap, p.kind), p.max.saturating_sub(u)))
        .collect();
    Ok(parent
        .capabilities
        .attenuate_with(requested, |i, kind, _| left.get(&(i, kind)).copied())
        .unwrap_or_else(|_| requested.clone()))
}

fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
        .unwrap_or(false)
}

/// Why a `POST /token` body is not a request. The OAuth class and the code of each case are
/// chosen by variant, in one place (`From<RequestError> for ApiError`), never from the text,
/// which is for people and is sent as `detail` unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RequestError {
    /// The body, a form parameter or a field of the request does not parse, or is missing.
    Malformed(String),
    /// A form `scope` entry is not a capability (`server:tool`).
    InvalidScope(String),
    /// `grant_type` is not the token-exchange grant (hop-0 grants are dispatched before).
    UnsupportedGrantType(String),
    /// `subject_token_type` is not the JWT URN (hop-0 credential types are dispatched before).
    UnsupportedTokenType(String),
}

impl From<attenuo_token::ExchangeRequestError> for RequestError {
    fn from(e: attenuo_token::ExchangeRequestError) -> Self {
        use attenuo_token::ExchangeRequestError as E;
        let text = e.to_string();
        match e {
            E::Malformed(_) => RequestError::Malformed(text),
            E::UnsupportedGrantType(_) => RequestError::UnsupportedGrantType(text),
            E::UnsupportedSubjectTokenType(_) => RequestError::UnsupportedTokenType(text),
        }
    }
}

impl From<RequestError> for ApiError {
    fn from(e: RequestError) -> Self {
        match e {
            // As hop-0 intake names it (there also as `error_description`).
            RequestError::Malformed(detail) => {
                ApiError::bad_request("invalid_request", detail).with_code(MALFORMED_REQUEST)
            }
            RequestError::InvalidScope(detail) => {
                ApiError::bad_request("invalid_scope", detail).with_code(INVALID_CAPABILITY)
            }
            RequestError::UnsupportedGrantType(detail) => {
                ApiError::bad_request("unsupported_grant_type", detail)
            }
            // The code hop-0 intake answers an unknown type with.
            RequestError::UnsupportedTokenType(detail) => {
                ApiError::bad_request("invalid_request", detail).with_code(UNSUPPORTED_TOKEN_TYPE)
            }
        }
    }
}

/// The request body as JSON, from either encoding.
fn parse_body(headers: &HeaderMap, body: &Bytes) -> Result<Value, ApiError> {
    if is_form(headers) {
        Ok(form_to_json(body)?)
    } else {
        serde_json::from_slice(body).map_err(|e| RequestError::Malformed(e.to_string()).into())
    }
}

fn parse_request(value: Value) -> Result<ExchangeRequest, RequestError> {
    Ok(ExchangeRequest::from_json(value)?)
}

/// Turn RFC 8693 form fields into the JSON shape `ExchangeRequest` deserializes.
fn form_to_json(body: &Bytes) -> Result<Value, RequestError> {
    let pairs: Vec<(String, String)> =
        serde_urlencoded::from_bytes(body).map_err(|e| RequestError::Malformed(e.to_string()))?;
    let mut obj = Map::new();
    let mut scope: Option<String> = None;
    // RFC 8707 §2: `resource` may be sent more than once, one URI each time.
    let mut resources: Vec<Value> = Vec::new();
    for (k, v) in pairs {
        if k == "resource" {
            resources.push(Value::String(v));
            continue;
        }
        // `scope` is kept aside until the end, so it is checked here too (SR-88).
        if obj.contains_key(&k) || (k == "scope" && scope.is_some()) {
            // RFC 6749 §3.1: parameters must not be included more than once.
            return Err(RequestError::Malformed(format!("parameter `{k}` repeated")));
        }
        let value = match k.as_str() {
            "authorization_details" => serde_json::from_str(&v).map_err(|e| {
                RequestError::Malformed(format!("authorization_details is not JSON: {e}"))
            })?,
            "requested_ttl_seconds" => Value::from(
                v.parse::<u64>()
                    .map_err(|e| RequestError::Malformed(format!("requested_ttl_seconds: {e}")))?,
            ),
            "scope" => {
                scope = Some(v);
                continue;
            }
            "may_act" if v.trim_start().starts_with(['[', '{']) => serde_json::from_str(&v)
                .map_err(|e| RequestError::Malformed(format!("may_act is not JSON: {e}")))?,
            "may_act" => Value::from(v.split_whitespace().collect::<Vec<_>>()),
            _ => Value::String(v),
        };
        obj.insert(k, value);
    }
    if !resources.is_empty() {
        obj.insert("resource".into(), Value::Array(resources));
    }
    if let Some(scope) = scope {
        if obj.contains_key("authorization_details") {
            return Err(RequestError::Malformed(
                "use either scope or authorization_details, not both".into(),
            ));
        }
        let specs: Vec<CapSpec> = scope
            .split_whitespace()
            .map(|s| CapSpec::Short(s.to_string()))
            .collect();
        let caps = capability_set(&specs).map_err(RequestError::InvalidScope)?;
        obj.insert(
            "authorization_details".into(),
            json!([{ "type": AUTHORIZATION_DETAILS_TYPE, "capabilities": caps }]),
        );
    }
    Ok(Value::Object(obj))
}

/// A hook run once.
#[cfg(test)]
type Hook = Box<dyn FnOnce() + Send>;

/// Tests: hooks an exchange runs, by the lease of its parent's last hop, once its credentials
/// are spent and before its lease is written: what another request may do in between.
#[cfg(test)]
pub(crate) static AFTER_SPENT: std::sync::Mutex<Vec<(String, Hook)>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn after_spent(parent: &str) {
    let hook = {
        let mut hooks = AFTER_SPENT.lock().unwrap();
        let i = hooks.iter().position(|(p, _)| p == parent);
        i.map(|i| hooks.remove(i).1)
    };
    if let Some(f) = hook {
        f();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_scope_becomes_authorization_details() {
        let body = Bytes::from(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange\
             &subject_token=a.b.c&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt\
             &actor=coder&scope=github%3Aread_file+github%3Aread_dir&requested_ttl_seconds=60",
        );
        let v = form_to_json(&body).unwrap();
        let req: ExchangeRequest = serde_json::from_value(v).unwrap();
        assert_eq!(req.requested.len(), 2);
        assert_eq!(req.ttl_seconds, Some(60));
        assert_eq!(req.actor.0, "coder");
        assert_eq!(req.may_act, None);
        for may_act in ["reviewer+tester", "%5B%22reviewer%22%2C%22tester%22%5D"] {
            let v = form_to_json(&Bytes::from(format!(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange\
                 &subject_token=a&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt\
                 &actor=coder&scope=github%3Aread_file&may_act={may_act}"
            )))
            .unwrap();
            let req: ExchangeRequest = serde_json::from_value(v).unwrap();
            assert_eq!(
                req.may_act,
                Some(attenuo_token::MayAct::new(["reviewer", "tester"]))
            );
        }
    }

    #[test]
    fn actor_token_fields_are_checked_and_removed() {
        let mut v =
            json!({"actor": "c", "actor_token": "a.b.c", "actor_token_type": ACTOR_TOKEN_TYPE});
        assert_eq!(
            take_actor_token(&mut v, ActorAuth::Either)
                .unwrap()
                .as_deref(),
            Some("a.b.c")
        );
        assert_eq!(v, json!({"actor": "c"}));
        let code = |mut v: Value, mode| take_actor_token(&mut v, mode).unwrap_err().description;
        assert_eq!(
            code(json!({"actor_token": "x"}), ActorAuth::Either),
            Some("malformed_request")
        );
        assert_eq!(
            code(
                json!({"actor_token_type": ACTOR_TOKEN_TYPE}),
                ActorAuth::Either
            ),
            Some("malformed_request")
        );
        assert_eq!(
            code(
                json!({"actor_token": "x", "actor_token_type": "urn:ietf:params:oauth:token-type:access_token"}),
                ActorAuth::Either
            ),
            Some("actor_token_type_unsupported")
        );
        assert_eq!(
            code(
                json!({"actor_token": "x", "actor_token_type": ACTOR_TOKEN_TYPE}),
                ActorAuth::Secret
            ),
            Some("actor_token_not_accepted")
        );
        let mut none = json!({"actor": "c"});
        assert_eq!(
            take_actor_token(&mut none, ActorAuth::Secret).unwrap(),
            None
        );
    }

    #[test]
    fn refusal_reasons_come_from_the_listed_set() {
        use attenuo_core::ChainError;
        use attenuo_token::TokenError;
        let cases = [
            (
                TokenError::Chain(ChainError::TooDeep { depth: 9, max: 8 }),
                Some(REASON_EXCHANGE_TOO_DEEP),
            ),
            (
                TokenError::ActorNotPermitted("x".into()),
                Some(REASON_EXCHANGE_ACTOR_NOT_PERMITTED),
            ),
            (
                TokenError::NoLifetimeLeft("x".into()),
                Some(REASON_EXCHANGE_NO_LIFETIME_LEFT),
            ),
            (
                TokenError::Chain(ChainError::DuplicateAgent {
                    index: 1,
                    first: 0,
                    agent: "x".into(),
                }),
                Some(REASON_EXCHANGE_DUPLICATE_ACTOR),
            ),
            (
                TokenError::Malformed("x".into()),
                Some(REASON_EXCHANGE_REFUSED),
            ),
            (TokenError::Key("x".into()), None),
            (
                TokenError::Signer(attenuo_token::SignerError::new(
                    "vault",
                    attenuo_token::SignerErrorKind::Unavailable,
                    "x",
                )),
                None,
            ),
            (
                TokenError::Signer(attenuo_token::SignerError::new(
                    "memory",
                    attenuo_token::SignerErrorKind::MessageTooLarge,
                    "x",
                )),
                Some(REASON_EXCHANGE_REFUSED),
            ),
            (TokenError::BindingRequired, None),
        ];
        for (e, want) in cases {
            assert_eq!(refusal_reason(&e), want, "{e}");
        }
        let mut seen = std::collections::HashSet::new();
        for r in EXCHANGE_REFUSAL_REASONS {
            assert!(seen.insert(r), "{r} listed twice");
            assert!(
                r.starts_with("exchange_")
                    || r.starts_with("lease_")
                    || r == crate::error::REASON_TENANT_QUOTA_EXCEEDED
                    || r == crate::authz::REASON_KEY_UNAVAILABLE
                    || r == crate::authz::REASON_CHAIN_NOT_ISSUED,
                "{r}"
            );
        }
    }

    /// RFC 8707 §2: `resource` may be repeated; it becomes a list, in order.
    #[test]
    fn form_resource_may_be_repeated() {
        let v = form_to_json(&Bytes::from(
            "actor=a&resource=https%3A%2F%2Fa.example%2Fmcp%2Fgithub&resource=https%3A%2F%2Fa.example%2Fmcp%2Ffiles",
        ))
        .unwrap();
        assert_eq!(
            v["resource"],
            json!([
                "https://a.example/mcp/github",
                "https://a.example/mcp/files"
            ])
        );
        assert!(form_to_json(&Bytes::from("actor=a"))
            .unwrap()
            .get("resource")
            .is_none());
    }

    #[test]
    fn form_rejects_repeats_and_bad_json() {
        assert!(form_to_json(&Bytes::from("actor=a&actor=b")).is_err());
        // `scope` too, which used to keep the last one (SR-88).
        let repeated = form_to_json(&Bytes::from("scope=github%3Aread_file&scope=github%3A*"));
        assert!(repeated.is_err(), "{repeated:?}");
        assert!(form_to_json(&Bytes::from("authorization_details=%5Bnope")).is_err());
        assert!(form_to_json(&Bytes::from("scope=nocolon")).is_err());
    }
}

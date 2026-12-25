//! The `POST /token` branch that mints hop 0 from an IdP credential.
//!
//! Request fields (form or JSON, as for every `/token` request):
//!
//! | Field | Notes |
//! |---|---|
//! | `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange`, or `urn:ietf:params:oauth:grant-type:jwt-bearer` for an ID-JAG |
//! | `subject_token` | the ID token or ID-JAG (token exchange) |
//! | `subject_token_type` | `urn:ietf:params:oauth:token-type:id_token` or `urn:ietf:params:oauth:token-type:id-jag` |
//! | `assertion` | the ID-JAG (jwt-bearer) |
//! | `client_id`, `client_secret` | the agent's credentials from `[[agents]]`; HTTP Basic also accepted (RFC 6749 §2.3.1). With an `actor_token`, `client_id` alone may name the agent |
//! | `client_assertion_type`, `client_assertion` | instead of a secret: a `private_key_jwt` client assertion (RFC 7523 §2.2) signed by one of the agent's `[[agents]] jwks` keys ([`crate::clientauth`]); `client_id`, when sent, must equal its `sub` |
//! | `actor_token`, `actor_token_type` | RFC 8693 §2.1: a workload-identity JWT for the agent from an `[[actor_trust]]` issuer, type `urn:ietf:params:oauth:token-type:jwt` ([`crate::actor`]) |
//! | `actor` | optional; must equal the authenticated agent when given |
//! | `authorization_details` / `scope` | requested capabilities, as for an exchange |
//! | `requested_ttl_seconds` | optional |
//! | `resource` | optional RFC 8707 resources to bind the root token to, as for an exchange (`crate::resources`) |
//! | `may_act` | optional RFC 8693 §4.4 `may_act` for the root token (agent ids); within the grant's |
//!
//! **Agent authentication** follows `[token] actor_auth`, as for an exchange: client
//! credentials (`"secret"`: the client secret or a `private_key_jwt` assertion, whichever the
//! agent's entry holds), an `actor_token` (`"actor_token"`), or either (`"either"`, the
//! default; when both are sent, both are checked and must name the same agent). A method the
//! mode does not accept is refused (`actor_token_not_accepted`, `client_auth_not_accepted`),
//! and with `"actor_token"` and no token the request fails with 401 `invalid_client` /
//! `actor_token_required`. Hop 0
//! always needs an authenticated agent: `[token] require_actor_auth` does not apply. The agent
//! an actor token maps to must equal `actor` and `client_id` when the request names them
//! (`actor_mismatch`), and is the agent `[[root_grants]]` and the IdP's `client_ids` are looked
//! up for.
//!
//! Steps, in order: check and verify the actor token, if any (`invalid_request` with
//! `actor_token_*` sub-codes); authenticate the agent (`invalid_client`, 401, for client
//! credentials, or for no credential at all); check `actor` and that capabilities were requested (`invalid_request`); verify
//! the credential ([`IdpRegistry::verify`](super::IdpRegistry::verify), `invalid_grant`, which
//! first refuses a kind the issuer's `[[idps]] credentials` does not list with
//! `credential_type_not_accepted`, SR-122); for
//! an ID-JAG, require its `client_id` to be the authenticated agent and, when it has a
//! `cnf.jkt`, a DPoP proof by that key (`credential_pop_required`, `credential_pop_mismatch`),
//! or, when it has a `cnf.x5t#S256`, that the agent authenticated with that TLS client
//! certificate and that the root token is bound to it ([`check_cert_bound_id_jag`]:
//! `credential_cert_required`, `credential_cert_mismatch`; a `cnf` with anything else is
//! `credential_cnf_unsupported`). The `cnf` rules are also applied to the ID-JAG's payload
//! right after the agent is authenticated, before anything single-use is recorded, so that a
//! refusal for the binding uses nothing up;
//! build the originating user
//! ([`claims::originating_user`]); find the `[[root_grants]]` entry for (issuer, agent,
//! subject) and attenuate the request against it (`invalid_scope`); for an ID-JAG from an
//! issuer with `[idps.id_jag_ceiling]`, narrow that entry by the ID-JAG's `resource`, `scope`
//! and `authorization_details` ([`super::ceiling`]; `id_jag_ceiling_empty` when nothing is
//! left) and attenuate the request against the result too (`scope_exceeds_id_jag`), these
//! attenuations on the blocking pool ([`narrow`]); cap the TTL at the
//! credential's remaining lifetime (`credential_expired` if none is left) and at the actor
//! token's `exp` (`actor_token_expired`); use the credential and the actor token once
//! ([`crate::replay`], `replayed`); then `Issuer::issue_root`, register the lease, and audit
//! as `token.root` / `token_issued`, with `agent_auth` and the actor token's subject and trust
//! entry in the record's arguments, and, under `[idps.id_jag_ceiling]`, the record's
//! `id_jag_ceiling` member (the claims that narrowed and a digest of their values, SR-126).

use attenuo_audit::RecordedChanges;
use attenuo_core::{AgentId, CapabilitySet, CeilingInfo};
use attenuo_token::{ExchangeResponse, AUTHORIZATION_DETAILS_TYPE, TOKEN_EXCHANGE_GRANT_TYPE};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

use super::JWT_BEARER_GRANT_TYPE;
use super::{claims, CredentialKind, IntakeError, ID_JAG_TOKEN_TYPE, ID_TOKEN_TYPE};
use crate::actor::{VerifiedActor, ACTOR_TOKEN_TYPE};
use crate::client_cert::ClientCertificate;
use crate::clientauth::{self, invalid_request, Authenticated, Clients, FetchedKey};
use crate::config::{capability_set, ActorAuth, RootGrant};
use crate::error::{
    limit_conflict_detail, limit_split_detail, size_code, ApiError, LIMIT_CONFLICT_AT_ROOT,
    LIMIT_SPLIT_AT_ROOT,
};
use crate::routes::token::take_actor_token;
use crate::routes::{issuance_record, no_store, register_issued, IssueError};
use crate::state::AppState;
use crate::tenant::{TenantCtx, TenantState};

/// Does this `/token` request carry an IdP credential (rather than an attenuo token)?
pub(crate) fn is_intake(body: &Value) -> bool {
    let s = |k: &str| body.get(k).and_then(Value::as_str);
    matches!(
        s("subject_token_type"),
        Some(ID_TOKEN_TYPE) | Some(ID_JAG_TOKEN_TYPE)
    ) || s("grant_type") == Some(JWT_BEARER_GRANT_TYPE)
}

#[derive(Debug, Deserialize)]
struct Detail {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    capabilities: CapabilitySet,
}

#[derive(Debug, Deserialize)]
struct IntakeRequest {
    grant_type: String,
    #[serde(default)]
    subject_token: Option<String>,
    #[serde(default)]
    subject_token_type: Option<String>,
    #[serde(default)]
    assertion: Option<String>,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    authorization_details: Vec<Detail>,
    #[serde(default)]
    requested_ttl_seconds: Option<u64>,
    #[serde(default)]
    may_act: Option<attenuo_token::MayAct>,
    /// RFC 8707 `resource` (ADR-0032).
    #[serde(default, deserialize_with = "crate::resources::one_or_many")]
    resource: Vec<String>,
}

fn invalid_scope(description: &'static str, detail: impl Into<String>) -> ApiError {
    ApiError::bad_request("invalid_scope", detail).with_description(description)
}

/// Handle an intake request whose body has already been parsed to JSON.
pub(crate) async fn handle(
    state: &Arc<AppState>,
    tenant: &TenantCtx,
    headers: &HeaderMap,
    body: Value,
    cert: Option<&ClientCertificate>,
    mark: Option<&crate::limits::CallerMark>,
    now: OffsetDateTime,
) -> Result<Response, ApiError> {
    let mut body = body;
    let actor_token = take_actor_token(&mut body, state.actor_auth)?;
    let assertion = match body.as_object_mut() {
        Some(obj) => clientauth::take_client_assertion(obj)?,
        None => None,
    };
    // `IntakeRequest` has no `scope` member: a JSON `scope` would be dropped unseen.
    let asks_capabilities = body
        .as_object()
        .is_some_and(|o| o.contains_key("scope") || o.contains_key("authorization_details"));
    let req: IntakeRequest = serde_json::from_value(body)
        .map_err(|e| invalid_request("malformed_request", e.to_string()))?;
    // A requested `may_act` entry with a control character is refused before anything is
    // verified or used up: no exchange could ever name it as `actor` (finding E2).
    crate::routes::check_may_act_text(req.may_act.as_ref())?;
    let (kind, credential) = credential_of(&req)?;
    // RFC 8707 `resource` (ADR-0032): before anything is verified or used up, as a malformed
    // request is refused.
    tenant.resource_indicators.check_request(&req.resource)?;
    // A Workload Authorization Grant (ADR-0042): only with `[[wag_issuers]]` configured, and
    // only for an assertion whose header `typ` says so. Without an entry nothing changes.
    if req.grant_type == JWT_BEARER_GRANT_TYPE && tenant.wags.takes(credential) {
        let wag = Wag {
            assertion: credential,
            actor_token: actor_token.is_some(),
            client_assertion: assertion.as_deref(),
            asks_capabilities,
        };
        return handle_wag(state, tenant, headers, &req, wag, cert, mark, now).await;
    }

    // The actor token is verified before anything else touches the request: it may need a
    // JWKS fetch, and it decides which agent this is.
    let actor = match actor_token {
        Some(token) => Some((tenant.actor_trust.verify(&token, now).await?, token)),
        None => None,
    };
    // A client assertion's key, for an agent with `jwks_url`, is fetched before the check,
    // which uses the same snapshot of the lists. Not when client credentials are refused
    // anyway.
    let clients = tenant.clients.snapshot();
    let fetched = match state.actor_auth {
        ActorAuth::ActorToken => FetchedKey::none(),
        _ => {
            let mut fetched = clients.agents.fetch_key(assertion.as_deref()).await;
            // The key set of an agent with `jwks_url` and `tls_client_cert_from_jwks`, for a
            // request whose only credential is its certificate.
            if let Some(id) = crate::clientauth::certificate_client(
                headers,
                req.client_id.as_deref(),
                req.client_secret.as_deref(),
                assertion.as_deref(),
                cert,
            ) {
                clients
                    .agents
                    .fetch_certificate(&mut fetched, &[id], cert, now)
                    .await;
            }
            fetched
        }
    };
    let (agent, agent_auth, client) = authenticate_agent(
        &clients.agents,
        state.actor_auth,
        headers,
        &req,
        (assertion.as_deref(), &fetched),
        cert,
        actor.as_ref().map(|(v, _)| v),
        now,
    )?;
    // `client_cert` of the record's arguments, only for an agent authenticated by its TLS
    // client certificate, so other records digest as before.
    let client_cert = client.as_ref().and_then(Authenticated::client_cert_audit);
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
    // The SHA-256 of the certificate that authenticated the agent, if one did: the only
    // certificate an ID-JAG bound to a certificate (`cnf.x5t#S256`) can be used with.
    let authenticated_cert = client
        .as_ref()
        .and_then(Authenticated::client_cert)
        .map(|c| *c.sha256());
    // An ID-JAG's `cnf` decides, before anything is used up, what this request may be: read
    // from the ID-JAG's payload before its signature is checked, so that a request refused for
    // its binding uses up no client assertion, DPoP proof, ID-JAG or actor token, and the
    // client can send it again corrected (SR-108, SR-111). Only a refusal comes of it: the
    // verified claims decide again below. Counted by `[limits] token_requests_per_minute` as
    // the later refusals are, except that an assertion already used is refused as a replay
    // first (`clientauth::refuse_before_commit`).
    if kind == CredentialKind::IdJag {
        if let Some(payload) = super::unverified_payload(credential) {
            let early = claims::id_jag_cnf(&payload)
                .map_err(ApiError::from)
                .and_then(|cnf| match cnf {
                    claims::IdJagCnf::X5tS256(bound) => check_cert_bound_id_jag(
                        state.cert_bound_tokens,
                        authenticated_cert.as_ref(),
                        cert.is_some(),
                        headers,
                        &bound,
                    ),
                    claims::IdJagCnf::None | claims::IdJagCnf::Jkt(_) => Ok(()),
                });
            if let Err(refused) = early {
                // A used client assertion is answered as a replay and not counted; an unused
                // one is not recorded, and the request is counted.
                let key = client.as_ref().and_then(|c| c.replay_key(tenant.id()));
                let (agent, mark) = (agent.clone(), mark.cloned());
                let tenant_id = tenant.id().clone();
                return Err(state
                    .blocking(move |s| {
                        clientauth::refuse_before_commit(
                            s,
                            key.as_deref(),
                            &tenant_id,
                            &agent,
                            mark.as_ref(),
                            now,
                            refused,
                        )
                    })
                    .await);
            }
        }
    }
    // A client assertion authenticates this one request, whatever its outcome: its `jti` is
    // recorded now (`crate::clientauth`), unlike the actor token and the IdP credential, which
    // are recorded together once the root token is issued. The rate limit and a DPoP proof
    // that will be refused come first, so that a request the client is told to send again
    // does not use its assertion up (SR-108, SR-111).
    // `[token] tls_client_certificate_bound_access_tokens`: the certificate the root token is
    // bound to, when the agent authenticated with one (`crate::cert_binding`). A `DPoP`
    // header would bind it a second time: refused before anything is used up.
    let issuing =
        crate::cert_binding::issuing_cert(state.cert_bound_tokens, client.as_ref()).cloned();
    if issuing.is_some() && crate::dpop::header_proof(headers)?.is_some() {
        return Err(crate::cert_binding::CertFailure::WithDpop { issuing: true }.into());
    }
    if let Some(client) = client {
        client.check_before_commit(
            state,
            headers,
            tenant.id(),
            &tenant.path("/token"),
            mark,
            now,
        )?;
        let id = tenant.id().clone();
        state
            .blocking(move |s| client.commit(&s.replay, &id, now))
            .await?;
    }
    // `[limits] token_requests_per_minute`: before the DPoP proof, the IdP credential, the
    // lease registration, signing and the audit append.
    state.limits.admit_agent(mark, tenant.id(), &agent)?;
    // DPoP (SR-24): bind the root token to the proof's key, per `[token] dpop`; or to the
    // agent's certificate (RFC 8705 §3), per `[token]
    // tls_client_certificate_bound_access_tokens`.
    let cnf = crate::cert_binding::bind_root(
        &state.dpop,
        issuing.as_ref(),
        crate::dpop::header_proof(headers)?,
        &state.dpop.expected_url_for(headers, &tenant.path("/token")),
        tenant.id(),
        now,
    )?;
    let binding = crate::cert_binding::Binding::of(cnf.as_ref());
    let dpop_bound = binding.dpop();
    // A certificate-bound root token never outlives its certificate (ADR-0022).
    // `no_lifetime_left` when the certificate expires now; nothing single-use is spent yet
    // but a client assertion, which was recorded above.
    let cert_not_after = crate::cert_binding::bound_not_after(cnf.as_ref(), issuing.as_ref(), now)
        .map_err(crate::error::mint_refusal)?;
    let requested: CapabilitySet = req
        .authorization_details
        .iter()
        .filter(|d| d.kind == AUTHORIZATION_DETAILS_TYPE)
        .flat_map(|d| d.capabilities.iter().cloned())
        .collect();
    if requested.is_empty() {
        return Err(invalid_request(
            "no_capabilities_requested",
            format!("authorization_details must contain a `{AUTHORIZATION_DETAILS_TYPE}` entry with at least one capability (or use scope)"),
        ));
    }

    let verified = tenant.idps.verify(credential, kind, &agent, now).await?;
    // An ID-JAG bound to the certificate the root token is bound to: the record's `id_jag_cnf`.
    let mut id_jag_cert_bound = false;
    if kind == CredentialKind::IdJag {
        let jag = claims::map_id_jag(&verified.claims)?;
        if jag.client_id != agent {
            return Err(IntakeError::ClientIdMismatch {
                assertion: jag.client_id,
                client: agent,
            }
            .into());
        }
        id_jag_cert_bound = verified_binding(
            &jag.cnf,
            cnf.as_ref(),
            &Binder {
                dpop_off: state.dpop.mode() == crate::config::DpopMode::Off,
                cert_bound_tokens: state.cert_bound_tokens,
                authenticated_cert: authenticated_cert.as_ref(),
                request_has_cert: cert.is_some(),
                headers,
            },
        )?;
    }
    let user = claims::originating_user(&verified)?;
    crate::routes::check_subject_text(state.records_refuse_nul(), &user.subject)?;
    if crate::routes::is_reserved_subject(&user.subject) {
        // Audit records of admin actions use a subject under this prefix (SR-34).
        return Err(ApiError::bad_request(
            "invalid_grant",
            "the credential's subject uses a prefix reserved for the server's own records",
        )
        .with_description("reserved_subject"));
    }

    let grant = RootGrant::find(
        &tenant.root_grants,
        &verified.issuer,
        &agent,
        &verified.subject,
    )
    .ok_or_else(|| {
        invalid_scope(
            "no_root_grant",
            format!(
                "no [[root_grants]] entry for agent `{agent}` and users of `{}`",
                verified.issuer
            ),
        )
    })?;
    let granted = capability_set(&grant.capabilities).map_err(ApiError::internal)?;
    // The attenuations against the grant and the ceiling, the ceiling's meet and the split
    // checks are CPU work on the request (tens of milliseconds at the bounds, SR-123): on the
    // blocking pool, as the exchange runs its own. The credential goes there and comes back.
    let (verified, narrowed) = {
        let agent = agent.clone();
        let tenant = Arc::clone(tenant.state());
        state
            .blocking(move |_| {
                let narrowed = narrow(&tenant, kind, &agent, &verified, &granted, &requested);
                (verified, narrowed)
            })
            .await
    };
    let Narrowed {
        capabilities,
        ceiling_claims,
        ceiling_record,
        ceiling_log,
    } = narrowed?;
    let may_act = grant
        .may_act_for(req.may_act.clone())
        .map_err(|e| invalid_request("may_act_exceeds_grant", e))?;
    // Each resource's server is one the root token holds a capability for.
    tenant
        .resource_indicators
        .check_capabilities(&req.resource, &capabilities)?;
    let resources = req.resource.clone();

    // The root token lives at most `[issuer] max_ttl_seconds`, a longer request cut down to it,
    // and never outlives the credential it was minted from.
    let requested_ttl = tenant.keys().root_ttl(req.requested_ttl_seconds);
    let remaining = Duration::seconds(verified.expires_at - now.unix_timestamp());
    if remaining < Duration::seconds(1) {
        return Err(ApiError::bad_request(
            "invalid_grant",
            "the credential expires now; present a fresh one",
        )
        .with_description("credential_expired"));
    }
    let mut ttl = requested_ttl.min(remaining);
    // Nor the actor token that authenticated the agent.
    if let Some((verified_actor, _)) = &actor {
        let left = Duration::seconds(verified_actor.expires_at - now.unix_timestamp());
        if left < Duration::seconds(1) {
            return Err(invalid_request(
                "actor_token_expired",
                "the actor_token expires now; present a fresh one",
            ));
        }
        ttl = ttl.min(left);
    }
    let ttl = Some(ttl);

    let used_at = state.used_at(tenant.id());
    let replay_keys = verified.replay_keys(credential, used_at);
    let replay_until = verified
        .expires_at
        .saturating_add(i64::try_from(verified.clock_skew_seconds).unwrap_or(i64::MAX));
    let actor_replay = actor
        .as_ref()
        .map(|(v, token)| (v.replay_keys(token, used_at), v.replay_until()));
    let actor_info = actor
        .as_ref()
        .map(|(v, _)| (v.subject.clone(), v.trust.clone()));
    let (agent_id, idp, kind_str) = (agent.clone(), verified.issuer.clone(), kind.as_str());
    // Everything from here on touches SQLite; run it on the blocking pool.
    let issued = tenant
        .blocking(state, move |state, tenant| {
            // One snapshot of the issuer's keys to sign and register the token with.
            let issuer_keys = tenant.keys();
            let issued = issuer_keys
                .issuer
                .issue_root_with(
                    user,
                    AgentId::new(agent_id.clone()),
                    capabilities,
                    ttl,
                    now,
                    &attenuo_token::IssueOptions {
                        may_act,
                        not_after: cert_not_after,
                        cnf,
                        resources,
                    },
                )
                .map_err(crate::error::mint_refusal)?;
            // Used once, recorded only after issuance succeeded; a refused token is never
            // registered.
            // The actor token authenticates one request, hop 0 or exchange alike; both are
            // recorded or neither is.
            let mut keys = crate::replay::until(&replay_keys, replay_until);
            if let Some((actor_keys, until)) = &actor_replay {
                keys.extend(crate::replay::until(actor_keys, *until));
            }
            // A tenant at its quota of live leases is refused (`429`) before the credential
            // is spent; the count in the lease's transaction below still decides. A replay is
            // answered as a replay whatever the quota holds: the keys are read (not
            // recorded) first.
            if let Err(e) = tenant
                .stores
                .leases
                .check_quota(attenuo_audit::QuotaKind::LiveLeases, now)
            {
                if matches!(e, attenuo_audit::AuditError::TenantQuotaExceeded { .. }) {
                    state.replay.refuse_used(tenant.id(), &keys, now)?;
                }
                return Err(e.into());
            }
            // The agent and the credential were checked against the tenant's state the request
            // found: nothing is spent or issued unless it is still the one in force.
            crate::tenancy::require_in_force_to_commit(state, tenant, "intake")?;
            state.replay.use_all_once(tenant.id(), &keys, now)?;
            // The lease and its record commit together (one transaction on Postgres).
            let unit = tenant.stores.recorded.begin_change();
            register_issued(
                tenant,
                &*unit,
                &issuer_keys.verifier,
                &issued.token,
                &issued.lease,
                None,
                issued.expires_at,
                now,
            )
            // No parent (a root): nothing above it can be revoked.
            .map_err(IssueError::of_root)?;
            let mut args = json!({
                "agent": agent_id,
                "requested": issued.chain.hops[0].capabilities,
                "credential": kind_str,
                "idp": idp,
                "agent_auth": agent_auth,
                "dpop_bound": dpop_bound,
            });
            binding.add_to(&mut args);
            // Present only for a token bound to resources (ADR-0032), so the digest of every
            // other record is unchanged.
            if !issued.resources.is_empty() {
                args["resources"] = json!(issued.resources);
            }
            // Present only for an ID-JAG bound to a certificate, so the digest of every other
            // record is unchanged.
            if id_jag_cert_bound {
                args["id_jag_cnf"] = "x5t#S256".into();
            }
            // Present only under `[idps.id_jag_ceiling]`, so the digest of every other
            // record is unchanged: the claims that narrowed the root grant (empty when the
            // ID-JAG carried none of them).
            if let Some(claims) = ceiling_claims {
                args["id_jag_ceiling"] = claims.into();
            }
            if let Some((subject, trust)) = actor_info {
                args["actor_subject"] = subject.into();
                args["actor_trust"] = trust.into();
            }
            if let Some(c) = client_cert {
                args["client_cert"] = c;
            }
            // The same claims as a readable member of the record, with a digest of their full
            // values (SR-126); absent without the ceiling, so other records are unchanged.
            let record = issuance_record(
                "token.root",
                &issued.chain,
                args,
                binding,
                ceiling_record,
                now,
            );
            crate::routes::commit_issuance(
                state,
                tenant,
                unit,
                vec![record],
                &issued.lease,
                issued.expires_at,
                now,
            )?;
            Ok::<_, ApiError>(issued)
        })
        .await?;
    tracing::info!(
        // Caller-controlled strings are Debug-formatted (SR-18).
        subject = ?tenant.pipeline.subject_log().show(&verified.subject),
        idp = ?verified.issuer,
        credential = kind.as_str(),
        agent = ?agent,
        agent_auth,
        client_cert_x5t_s256 = client_x5t.as_deref(),
        client_cert_source = client_source.as_deref(),
        id_jag_cnf = id_jag_cert_bound.then_some("x5t#S256"),
        lease = %issued.lease.0,
        // Only when `[idps.id_jag_ceiling]` was applied: which claims narrowed the root grant
        // and what they said, as the IdP signed them, capped and Debug-formatted (SR-126).
        id_jag_ceiling = ceiling_log.as_ref().map(|(names, _)| tracing::field::display(names)),
        id_jag_claims = ceiling_log.as_ref().map(|(_, values)| tracing::field::debug(values)),
        "root token issued from IdP credential"
    );
    let mut out = Json(ExchangeResponse::from_issued(&issued, now)).into_response();
    no_store(out.headers_mut());
    Ok(out)
}

/// What a WAG request carries besides its fields, for [`handle_wag`].
struct Wag<'a> {
    /// The WAG (`assertion`).
    assertion: &'a str,
    /// Whether the request also sent an `actor_token`.
    actor_token: bool,
    /// The request's client assertion, if any.
    client_assertion: Option<&'a str>,
    /// Whether the body has a `scope` or an `authorization_details` member, whatever it
    /// holds (a form `scope` arrives as `authorization_details`).
    asks_capabilities: bool,
}

/// Hop 0 from a Workload Authorization Grant (ADR-0042, [`super::wag`]). Steps, in order:
///
/// 1. When every entry has `client_auth = "platform"`, the client authenticates first and is
///    refused unless it is some entry's `platform_client` (`wag_platform_mismatch`), so that
///    only a platform learns which issuers are trusted.
/// 2. The entry from `iss` and the tenant claim (`untrusted_issuer`, `missing_claim`,
///    `tenant_mismatch`), before any network call.
/// 3. The entry's `client_auth`: with `"none"` no client credential
///    (`client_auth_not_accepted`); with `"platform"` the client authenticates (if it has not
///    yet) with today's methods and codes as the entry's `platform_client`
///    (`wag_platform_mismatch` for another).
/// 4. In `"platform"` mode, the refusals that need only the request and the WAG's payload
///    ([`wag_refusals_before_commit`]): a `cnf` claim, a `scope` claim the entry cannot read
///    or map, an `actor_token`, an `actor` other than the named workload, no DPoP proof for
///    `require_dpop`, no capability asked for. Then a DPoP proof with a certificate binding,
///    the platform client's own rate limit and a DPoP proof that will be refused; then the
///    platform client's assertion is recorded and the client counted by `[limits]
///    token_requests_per_minute`, as for every request. Each refusal from step 1 to here
///    answers a used assertion as a replay and counts nothing ([`refuse_platform`],
///    [`replay_first`]).
/// 5. The WAG verified ([`super::wag::WagRegistry::verify`]). In `"none"` mode the refusals
///    of step 4 come now, so a caller with no valid grant learns nothing of the entry's scope
///    map or `require_dpop`. A DPoP proof that will be refused is refused now when step 4 did
///    not check it, before anything is counted.
/// 6. The principal (`subject_prefix` + `sub`); a WAG used before (`replayed`), not counted; a
///    workload over `[limits] token_requests_per_minute`, checked without counting; the
///    entry's `requests_per_minute` (`wag_rate_limited`), counted; the workload counted, in its
///    entry's own table, which is also where a `"none"` request is first marked authenticated:
///    until then it is counted by the per-peer limit of unauthenticated requests.
/// 7. The DPoP or certificate binding of the token, as for every hop-0 request, and
///    `require_dpop` checked again on the binding.
/// 8. The ceiling (the entry's `capabilities`, narrowed by the `scope` claim through the scope
///    map, cut down to the servers of `resource` when it is sent; `wag_ceiling_empty`,
///    `scope_exceeds_wag_ceiling`, the limit split and conflict codes); the TTL, at most
///    `[issuer] default_ttl_seconds` and `max_ttl_seconds`, `max_token_ttl_seconds` and the
///    WAG's `exp`
///    (`credential_expired`).
/// 9. The entry's share of replay markers (`replay_cache_full`), the WAG used once
///    (`replayed`), the token issued, its lease registered and a `token.root` record written,
///    with `credential` = `wag` and a `wag` member.
///
/// A refusal before step 9 uses the WAG up in no case; the platform client's assertion, in
/// `"platform"` mode, is used up once it is recorded in step 4, as on every request.
#[allow(clippy::too_many_arguments)]
async fn handle_wag(
    state: &Arc<AppState>,
    tenant: &TenantCtx,
    headers: &HeaderMap,
    req: &IntakeRequest,
    wag: Wag<'_>,
    cert: Option<&ClientCertificate>,
    mark: Option<&crate::limits::CallerMark>,
    now: OffsetDateTime,
) -> Result<Response, ApiError> {
    use crate::config::WagClientAuth;
    let registry = &tenant.wags;
    let presented = clientauth::presented(
        headers,
        req.client_id.as_deref(),
        req.client_secret.as_deref(),
        wag.client_assertion,
        cert,
    )?;
    // Every refusal from here until the platform client's assertion is recorded goes through
    // `refuse_platform`: a used assertion is answered as a replay and not counted, an unused
    // one is not recorded and the platform client is counted, so that a caller holding a used
    // assertion learns nothing else (which issuers are trusted, say) and spends nothing.
    // Every entry wants the platform's credentials: check them before the WAG is read, and
    // refuse a client that is no entry's platform before the WAG names an entry, so that
    // only a platform learns which issuers are trusted.
    let mut client = if registry.all_platform() {
        let client =
            wag_platform_client(tenant, headers, req, wag.client_assertion, cert, now).await?;
        if !registry.is_platform_client(client.id()) {
            return Err(refuse_platform(
                state,
                tenant,
                Some(&client),
                mark,
                now,
                wag_platform_mismatch(),
            )
            .await);
        }
        Some(client)
    } else {
        None
    };
    let entry = match registry.find(wag.assertion) {
        Ok(entry) => entry,
        Err(e) => {
            return Err(refuse_platform(state, tenant, client.as_ref(), mark, now, e.into()).await)
        }
    };
    let client = match entry.config.client_auth {
        WagClientAuth::None if presented => return Err(invalid_request(
            "client_auth_not_accepted",
            "this [[wag_issuers]] entry takes no client authentication (client_auth = \"none\")",
        )),
        WagClientAuth::None => None,
        WagClientAuth::Platform => {
            let client = match client.take() {
                Some(c) => c,
                None => {
                    wag_platform_client(tenant, headers, req, wag.client_assertion, cert, now)
                        .await?
                }
            };
            if entry.config.platform_client.as_deref() != Some(client.id()) {
                return Err(refuse_platform(
                    state,
                    tenant,
                    Some(&client),
                    mark,
                    now,
                    wag_platform_mismatch(),
                )
                .await);
            }
            Some(client)
        }
    };
    // The refusals that need no more than the request and the WAG's payload. In "platform"
    // mode they come here, before the platform client's assertion is used up, so it can be
    // sent again with a corrected request; only an authenticated platform learns from them
    // what the entry holds. In "none" mode they come once the WAG verifies (below): before
    // that, a caller with no valid grant could read the entry's scope map and `require_dpop`
    // from them.
    let requested: CapabilitySet = req
        .authorization_details
        .iter()
        .filter(|d| d.kind == AUTHORIZATION_DETAILS_TYPE)
        .flat_map(|d| d.capabilities.iter().cloned())
        .collect();
    if client.is_some() {
        if let Err(refused) = wag_refusals_before_commit(entry, req, headers, &wag, &requested) {
            return Err(refuse_platform(state, tenant, client.as_ref(), mark, now, refused).await);
        }
    }
    // Whether the DPoP proof was checked before anything was used up: with a client assertion,
    // `check_before_commit` does it before the assertion is recorded.
    let proof_checked = client.as_ref().is_some_and(Authenticated::has_assertion);
    let agent_auth = client
        .as_ref()
        .map_or(super::wag::CREDENTIAL, |c| c.method().as_str());
    let client_cert = client.as_ref().and_then(Authenticated::client_cert_audit);
    let issuing =
        crate::cert_binding::issuing_cert(state.cert_bound_tokens, client.as_ref()).cloned();
    let proof = match crate::dpop::header_proof(headers) {
        Ok(proof) => proof,
        Err(e) => {
            return Err(refuse_platform(state, tenant, client.as_ref(), mark, now, e.into()).await)
        }
    };
    if issuing.is_some() && proof.is_some() {
        let refused = crate::cert_binding::CertFailure::WithDpop { issuing: true }.into();
        return Err(refuse_platform(state, tenant, client.as_ref(), mark, now, refused).await);
    }
    if let Some(client) = client {
        // Its rate limit (checked, not counted) and a DPoP proof that will be refused: a used
        // assertion is still answered as a replay, so these answers say nothing more about the
        // entry the WAG named; an unused one is answered as they say, uncounted (SR-108,
        // SR-111).
        if let Err(refused) = client.check_before_commit(
            state,
            headers,
            tenant.id(),
            &tenant.path("/token"),
            mark,
            now,
        ) {
            return Err(replay_first(state, tenant, &client, now, refused).await);
        }
        let id = tenant.id().clone();
        let platform = client.id().to_owned();
        state
            .blocking(move |s| client.commit(&s.replay, &id, now))
            .await?;
        // `[limits] token_requests_per_minute` for the platform client, as for any agent that
        // authenticates, before the WAG is verified: its keys may need a fetch.
        state.limits.admit_agent(mark, tenant.id(), &platform)?;
    }

    let verified = registry.verify(entry, wag.assertion, now).await?;
    if entry.config.client_auth == WagClientAuth::None {
        wag_refusals_before_commit(entry, req, headers, &wag, &requested)?;
    }
    if !proof_checked {
        // A DPoP proof the binding will refuse (`use_dpop_nonce` above all) is refused before
        // the entry and the workload are counted, so the nonce round trip of `[token]
        // dpop_nonce = "required"` counts them once, not twice. It only refuses: the binding
        // checks the proof again and records it.
        state.dpop.check_header_first(
            proof,
            &state.dpop.expected_url_for(headers, &tenant.path("/token")),
            now,
        )?;
    }
    let user = super::wag::originating_user(entry, &verified)?;
    crate::routes::check_subject_text(state.records_refuse_nul(), &user.subject)?;
    if crate::routes::is_reserved_subject(&user.subject) {
        // The start refuses a `subject_prefix` that a `sub` could complete into a reserved
        // subject, in any case; this is the request-time check every intake path makes.
        return Err(ApiError::bad_request(
            "invalid_grant",
            "the credential's subject uses a prefix reserved for the server's own records",
        )
        .with_description("reserved_subject"));
    }
    let agent = verified.principal.clone();
    // A WAG used before is a replay, answered before the workload is counted, and without
    // marking the request authenticated: a caller holding a used WAG cannot spend the
    // workload's minute, and in "none" mode it counts against its peer address.
    {
        let key = super::wag::replay_key(&entry.config, &verified.jti, tenant.id());
        let until = verified.replay_until;
        let tenant_id = tenant.id().clone();
        state
            .blocking(move |s| {
                s.replay
                    .refuse_used(&tenant_id, &[(key.as_str(), until)], now)
                    .map_err(ApiError::from)
            })
            .await?;
    }
    // A workload over `[limits] token_requests_per_minute` (or new while its entry's table is
    // full) is refused before the entry is counted, and counts nothing: one workload takes
    // at most its own limit out of the entry's minute. An entry limit at or under the workload
    // limit can still be used up by one workload.
    state
        .limits
        .check_workload(mark, entry.workloads.as_ref(), &agent)?;
    // The entry's own `requests_per_minute`, across all its workloads, before the workload is
    // counted: a WIP, or a thief of its key, that mints grants for ever new `sub` values is
    // held to it.
    entry_rate_limit(entry)?;
    // `[limits] token_requests_per_minute`, for the workload, in its entry's own table,
    // before the DPoP proof, the lease registration, signing and the audit append.
    state
        .limits
        .admit_workload(mark, entry.workloads.as_ref(), &agent)?;
    let cnf = crate::cert_binding::bind_root(
        &state.dpop,
        issuing.as_ref(),
        proof,
        &state.dpop.expected_url_for(headers, &tenant.path("/token")),
        tenant.id(),
        now,
    )?;
    let binding = crate::cert_binding::Binding::of(cnf.as_ref());
    let dpop_bound = binding.dpop();
    // `require_dpop`: the token is bound to the proof's key, or not issued. A request without
    // a proof was refused before anything was used up; this holds whatever binding did.
    require_dpop_bound(entry.config.require_dpop, dpop_bound)?;
    let cert_not_after = crate::cert_binding::bound_not_after(cnf.as_ref(), issuing.as_ref(), now)
        .map_err(crate::error::mint_refusal)?;

    // The ceiling: the entry's capabilities, narrowed by the WAG's `scope` claim through the
    // entry's scope map, and cut down to the servers of `resource` when the request names
    // any. CPU work on the request: on the blocking pool (SR-123).
    let scoped = super::wag::verified_scopes(entry, &verified)?;
    let (scope_names, scope_caps) = match scoped {
        Some((names, caps)) => (Some(names), Some(caps)),
        None => (None, None),
    };
    let servers: Vec<String> = req
        .resource
        .iter()
        .filter_map(|r| tenant.resource_indicators.server_of(r).map(str::to_owned))
        .collect();
    let ceiling = entry.ceiling.clone();
    let capabilities = state
        .blocking(move |_| wag_narrow(&ceiling, scope_caps.as_ref(), &servers, &requested))
        .await?;
    tenant
        .resource_indicators
        .check_capabilities(&req.resource, &capabilities)?;
    let resources = req.resource.clone();
    let may_act = crate::config::resolve_may_act(None, req.may_act.clone())
        .map_err(|e| invalid_request("may_act_exceeds_grant", e))?;

    // The token never outlives the WAG, nor the entry's cap, nor the default TTL, nor
    // `[issuer] max_ttl_seconds` (at least the default): the lowest wins.
    let keys = tenant.keys();
    let default_ttl = keys.issuer.config().default_ttl;
    let requested_ttl = keys.root_ttl(req.requested_ttl_seconds);
    drop(keys);
    let remaining = Duration::seconds(verified.expires_at - now.unix_timestamp());
    if remaining < Duration::seconds(1) {
        return Err(ApiError::bad_request(
            "invalid_grant",
            "the credential expires now; present a fresh one",
        )
        .with_description("credential_expired"));
    }
    let cap =
        Duration::seconds(i64::try_from(entry.config.max_token_ttl_seconds).unwrap_or(i64::MAX));
    let ttl = Some(requested_ttl.min(default_ttl).min(cap).min(remaining));

    let wag_member = super::wag::audit_member(entry, &verified, scope_names.as_deref());
    let replay_key = super::wag::replay_key(&entry.config, &verified.jti, tenant.id());
    let replay_until = verified.replay_until;
    let (agent_id, idp) = (agent.clone(), verified.issuer.clone());
    let markers = std::sync::Arc::clone(&entry.markers);
    let wag_issuer = entry.config.issuer.escape_debug().to_string();
    let issued = tenant
        .blocking(state, move |state, tenant| {
            let issuer_keys = tenant.keys();
            let issued = issuer_keys
                .issuer
                .issue_root_with(
                    user,
                    AgentId::new(agent_id.clone()),
                    capabilities,
                    ttl,
                    now,
                    &attenuo_token::IssueOptions {
                        may_act,
                        not_after: cert_not_after,
                        cnf,
                        resources,
                    },
                )
                .map_err(crate::error::mint_refusal)?;
            let keys = [(replay_key.as_str(), replay_until)];
            if let Err(e) = tenant
                .stores
                .leases
                .check_quota(attenuo_audit::QuotaKind::LiveLeases, now)
            {
                if matches!(e, attenuo_audit::AuditError::TenantQuotaExceeded { .. }) {
                    state.replay.refuse_used(tenant.id(), &keys, now)?;
                }
                return Err(e.into());
            }
            // As for an ID token: the state the WAG was checked against is still in force.
            crate::tenancy::require_in_force_to_commit(state, tenant, "wag")?;
            // The entry's share of the replay store: one entry's grants cannot fill it for
            // the client assertions, actor tokens, other credentials and other entries.
            let Some(place) = markers.take(replay_until, now.unix_timestamp()) else {
                state.replay.refuse_used(tenant.id(), &keys, now)?;
                // Once per grant while the share is full: a warn line a minute per entry.
                static LOG: attenuo_core::log_limit::LogLimit =
                    attenuo_core::log_limit::LogLimit::new(std::time::Duration::from_secs(60));
                let share = markers.cap();
                match LOG.allow(&wag_issuer.to_string()) {
                    Some(suppressed) => tracing::warn!(
                        entry = %wag_issuer,
                        share,
                        suppressed,
                        "a [[wag_issuers]] entry holds its share of replay markers; refusing its \
                         grant until some expire"
                    ),
                    None => tracing::debug!(
                        entry = %wag_issuer,
                        share,
                        "a [[wag_issuers]] entry holds its share of replay markers; refusing its \
                         grant"
                    ),
                }
                return Err(crate::replay::ReplayRefusal::Full.into());
            };
            state.replay.use_all_once(tenant.id(), &keys, now)?;
            place.keep();
            let unit = tenant.stores.recorded.begin_change();
            register_issued(
                tenant,
                &*unit,
                &issuer_keys.verifier,
                &issued.token,
                &issued.lease,
                None,
                issued.expires_at,
                now,
            )
            .map_err(IssueError::of_root)?;
            let mut args = json!({
                "agent": agent_id,
                "requested": issued.chain.hops[0].capabilities,
                "credential": super::wag::CREDENTIAL,
                "idp": idp,
                "agent_auth": agent_auth,
                "dpop_bound": dpop_bound,
                "wag": wag_member,
            });
            binding.add_to(&mut args);
            if !issued.resources.is_empty() {
                args["resources"] = json!(issued.resources);
            }
            if let Some(c) = client_cert {
                args["client_cert"] = c;
            }
            let record = issuance_record("token.root", &issued.chain, args, binding, None, now);
            crate::routes::commit_issuance(
                state,
                tenant,
                unit,
                vec![record],
                &issued.lease,
                issued.expires_at,
                now,
            )?;
            Ok::<_, ApiError>(issued)
        })
        .await?;
    tracing::info!(
        // Caller-controlled strings are Debug-formatted (SR-18). `nickname` is never logged.
        subject = ?tenant.pipeline.subject_log().show(&agent),
        idp = ?verified.issuer,
        credential = super::wag::CREDENTIAL,
        agent = ?agent,
        agent_auth,
        lease = %issued.lease.0,
        "root token issued from IdP credential"
    );
    let mut out = Json(ExchangeResponse::from_issued(&issued, now)).into_response();
    no_store(out.headers_mut());
    Ok(out)
}

/// The client of a WAG request to an entry with `client_auth = "platform"`, authenticated
/// with today's methods and codes (its key fetched first, for an agent with `jwks_url`).
async fn wag_platform_client(
    tenant: &TenantCtx,
    headers: &HeaderMap,
    req: &IntakeRequest,
    assertion: Option<&str>,
    cert: Option<&ClientCertificate>,
    now: OffsetDateTime,
) -> Result<Authenticated, ApiError> {
    let clients = tenant.clients.snapshot();
    let mut fetched = clients.agents.fetch_key(assertion).await;
    if let Some(id) = clientauth::certificate_client(
        headers,
        req.client_id.as_deref(),
        req.client_secret.as_deref(),
        assertion,
        cert,
    ) {
        clients
            .agents
            .fetch_certificate(&mut fetched, &[id], cert, now)
            .await;
    }
    authenticate_client(
        &clients.agents,
        headers,
        req,
        (assertion, &fetched),
        cert,
        now,
    )
}

/// The answer to a WAG request refused after `client` (the platform client, when the request
/// authenticated one) authenticated and before its assertion was recorded: as
/// [`clientauth::refuse_before_commit`], a used assertion is a replay and is not counted,
/// otherwise the platform client is counted and the request refused with `refused`. Without
/// a client, `refused` as it is.
async fn refuse_platform(
    state: &Arc<AppState>,
    tenant: &TenantCtx,
    client: Option<&Authenticated>,
    mark: Option<&crate::limits::CallerMark>,
    now: OffsetDateTime,
    refused: ApiError,
) -> ApiError {
    let Some(client) = client else {
        return refused;
    };
    let key = client.replay_key(tenant.id());
    let (platform, mark) = (client.id().to_owned(), mark.cloned());
    let tenant_id = tenant.id().clone();
    state
        .blocking(move |s| {
            clientauth::refuse_before_commit(
                s,
                key.as_deref(),
                &tenant_id,
                &platform,
                mark.as_ref(),
                now,
                refused,
            )
        })
        .await
}

/// `refused`, unless `client`'s assertion was already used: then `client_assertion_replayed`,
/// as [`Authenticated::commit`] would answer. Nothing is counted or recorded. A store read
/// on the blocking pool.
async fn replay_first(
    state: &Arc<AppState>,
    tenant: &TenantCtx,
    client: &Authenticated,
    now: OffsetDateTime,
    refused: ApiError,
) -> ApiError {
    let Some(key) = client.replay_key(tenant.id()) else {
        return refused;
    };
    let tenant_id = tenant.id().clone();
    state
        .blocking(move |s| match s.replay.is_used(&tenant_id, &key, now) {
            Ok(true) => clientauth::AssertionError::Replayed.into(),
            Ok(false) => refused,
            Err(r) => r.into(),
        })
        .await
}

/// `requests_per_minute` of `entry`: one bucket for the whole entry.
///
/// # Errors
///
/// `429` `rate_limited` / `wag_rate_limited`, with `Retry-After`.
fn entry_rate_limit(entry: &super::wag::WagEntry) -> Result<(), ApiError> {
    let Some(bucket) = &entry.bucket else {
        return Ok(());
    };
    let verdict = bucket.admit("", std::time::Instant::now());
    let Some(retry) = crate::limits::refused_after(verdict) else {
        return Ok(());
    };
    if matches!(verdict, crate::limits::Verdict::Limited { first: true, .. }) {
        tracing::warn!(
            entry = %entry.config.issuer.escape_debug(),
            limit = entry.config.requests_per_minute,
            retry_after_seconds = retry,
            "a [[wag_issuers]] entry is over its requests_per_minute; its grants are refused \
             until the minute ends"
        );
    }
    Err(ApiError::new(
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        crate::limits::RATE_LIMITED,
        "too many token requests for this [[wag_issuers]] entry; retry later",
    )
    .with_description("wag_rate_limited")
    .with_retry_after(retry))
}

/// The second `require_dpop` check, once the token's binding is known: `wag_dpop_required`
/// unless it is bound to a DPoP key. A request without a proof is refused before anything is
/// used up; with one, the binding is a DPoP key under every setting the start accepts with
/// `require_dpop` (`[token] dpop` is not `"off"`, and a proof with a certificate binding is
/// refused before), so this holds should either change.
fn require_dpop_bound(require_dpop: bool, dpop_bound: bool) -> Result<(), ApiError> {
    if require_dpop && !dpop_bound {
        return Err(wag_dpop_required());
    }
    Ok(())
}

/// The refusal of a WAG request without a DPoP proof to an entry with `require_dpop = true`.
fn wag_dpop_required() -> ApiError {
    invalid_request(
        "wag_dpop_required",
        "this [[wag_issuers]] entry needs a DPoP proof on the request (require_dpop = true)",
    )
}

/// The refusal of a client that authenticated, but is not the platform client of the
/// [[wag_issuers]] entry (or, when every entry wants a platform, of any entry).
fn wag_platform_mismatch() -> ApiError {
    clientauth::invalid_client(
        "wag_platform_mismatch",
        "the client authenticated, but not as the platform client of the [[wag_issuers]] \
         entry of this WAG's issuer",
    )
}

/// The refusals of a WAG request to `entry` that need no more than the request and the
/// WAG's payload (in `"platform"` mode read before its signature is checked, in `"none"` mode
/// after it is, see [`handle_wag`]): a `cnf` claim, a `scope` claim the
/// entry cannot read or map, an `actor_token`, an `actor` that is not the workload the WAG
/// names, no DPoP proof for an entry with `require_dpop`, and no capability asked for. Only
/// the bare RFC 8707 `resource` asks for the ceiling cut down to its servers: a request with a
/// `scope` or `authorization_details` member that asks for no capability is refused, as on the
/// other intake paths.
fn wag_refusals_before_commit(
    entry: &super::wag::WagEntry,
    req: &IntakeRequest,
    headers: &HeaderMap,
    wag: &Wag<'_>,
    requested: &CapabilitySet,
) -> Result<(), ApiError> {
    super::wag::refuse_unread_claims(entry, wag.assertion)?;
    if wag.actor_token {
        return Err(invalid_request(
            "actor_token_not_accepted",
            "a Workload Authorization Grant is not presented with an actor_token",
        ));
    }
    if let Some(named) = &req.actor {
        if super::wag::named_principal(entry, wag.assertion).as_deref() != Some(named.as_str()) {
            return Err(invalid_request(
                "actor_mismatch",
                "actor is not the workload the Workload Authorization Grant names \
                 (subject_prefix + sub)",
            ));
        }
    }
    if entry.config.require_dpop && crate::dpop::header_proof(headers)?.is_none() {
        return Err(wag_dpop_required());
    }
    if requested.is_empty() && (req.resource.is_empty() || wag.asks_capabilities) {
        return Err(invalid_request(
            "no_capabilities_requested",
            format!("authorization_details must contain a `{AUTHORIZATION_DETAILS_TYPE}` entry with at least one capability (or use scope, or name a resource alone)"),
        ));
    }
    Ok(())
}

/// The capabilities of a WAG's token. The ceiling starts as the entry's `ceiling`. When the
/// WAG has a `scope` claim, `scoped` is what its scopes stand for, and the ceiling becomes
/// [`super::ceiling::meet`]`(ceiling, scoped)` (`invalid_scope` / `wag_ceiling_empty` when
/// nothing is left); a scope mapped to more than the entry allows adds nothing. When the
/// request names resources, the ceiling is cut down to their `servers` (`meet` with
/// `<server>:*` for each; `invalid_target` / `wag_ceiling_empty` when nothing is left). A
/// request that names resources and no capability asks for that cut-down ceiling.
///
/// The request is attenuated in turn against each set the ceiling was formed from, the
/// entry's `ceiling` first, then `scoped`, then each step's result: `meet` may keep a
/// capability of one side under a single limited capability of the other with its own limits
/// only, so a limit of `scoped` is checked against `scoped` itself. As for a root grant, no
/// limit may be split across two capabilities, and each capability carries every limit over
/// it.
fn wag_narrow(
    ceiling: &CapabilitySet,
    scoped: Option<&CapabilitySet>,
    servers: &[String],
    requested: &CapabilitySet,
) -> Result<CapabilitySet, ApiError> {
    const WHERE: &str = "the [[wag_issuers]] entry";
    let map = |e: attenuo_core::AttenuationError| match e {
        attenuo_core::AttenuationError::LimitSplit { first, second } => invalid_scope(
            LIMIT_SPLIT_AT_ROOT,
            limit_split_detail(&first, &second, WHERE),
        ),
        attenuo_core::AttenuationError::LimitConflict { requested } => invalid_scope(
            LIMIT_CONFLICT_AT_ROOT,
            limit_conflict_detail(&requested, WHERE),
        ),
        attenuo_core::AttenuationError::TooLarge(e) => invalid_scope(size_code(&e), e.to_string()),
        e => invalid_scope("scope_exceeds_wag_ceiling", e.to_string()),
    };
    let mut steps = vec![ceiling.clone()];
    let mut top = ceiling.clone();
    if let Some(scoped) = scoped {
        let narrowed = super::ceiling::meet(&top, scoped);
        if narrowed.is_empty() {
            // A refused scope is `invalid_scope` (draft -02 §7).
            return Err(invalid_scope(
                "wag_ceiling_empty",
                "the scopes of the Workload Authorization Grant leave nothing of the \
                 [[wag_issuers]] entry's capabilities",
            ));
        }
        steps.push(scoped.clone());
        steps.push(narrowed.clone());
        top = narrowed;
    }
    if !servers.is_empty() {
        let named: CapabilitySet = servers
            .iter()
            .map(|s| attenuo_core::Capability::new(s.clone(), "*"))
            .collect();
        let cut = super::ceiling::meet(&top, &named);
        if cut.is_empty() {
            // A refused `resource` is `invalid_target` (draft -02 §7, RFC 8707).
            return Err(ApiError::bad_request(
                "invalid_target",
                "the request's resource leaves nothing of the [[wag_issuers]] entry's \
                 capabilities",
            )
            .with_description("wag_ceiling_empty"));
        }
        steps.push(cut.clone());
        top = cut;
    }
    let mut narrowed = if requested.is_empty() && !servers.is_empty() {
        top
    } else {
        requested.clone()
    };
    for step in &steps {
        narrowed = step.attenuate_root(&narrowed).map_err(map)?;
    }
    Ok(narrowed)
}

/// The `detail` of a `limit_split_at_root` refusal at the ceiling when the two capabilities
/// cannot be named as requested.
const SPLIT_OF_THE_CLAIMS: &str = "two requested capabilities fall under the same limited \
     capability of the ID-JAG's claims: ask for one capability covering both instead";

/// The `detail` of a `limit_conflict_at_root` refusal at the ceiling when the capability cannot
/// be named as requested.
const CONFLICT_OF_THE_CLAIMS: &str = "a requested capability is under one or more limited \
     capabilities of the ID-JAG's claims whose limits one capability cannot carry together";

/// What [`narrow`] gives: the root token's capabilities and, under `[idps.id_jag_ceiling]`,
/// the claims that narrowed (for the record's arguments and its `id_jag_ceiling` member) and
/// their names and values (for the log line).
pub(crate) struct Narrowed {
    pub(crate) capabilities: CapabilitySet,
    ceiling_claims: Option<Vec<&'static str>>,
    ceiling_record: Option<CeilingInfo>,
    ceiling_log: Option<(String, String)>,
}

/// Attenuate `requested` against the root grant `granted`, then, for an ID-JAG from an issuer
/// with `[idps.id_jag_ceiling]`, against the ceiling its claims leave of the grant. No limit of
/// the grant, of the ceiling or of a step of the ceiling that holds limits may be split across
/// two root token capabilities (`limit_split_at_root`, SR-121, SR-127), and each root token
/// capability carries the limits of every limited capability there that covers its calls
/// (`limit_conflict_at_root` when one capability cannot carry them all, SR-128). CPU work on the
/// request: run it on the blocking pool ([`AppState::blocking`]).
fn narrow(
    tenant: &TenantState,
    kind: CredentialKind,
    agent: &str,
    verified: &super::VerifiedAssertion,
    granted: &CapabilitySet,
    requested: &CapabilitySet,
) -> Result<Narrowed, ApiError> {
    let ceiling = match kind {
        CredentialKind::IdJag => tenant.idps.id_jag_ceiling(&verified.issuer),
        _ => None,
    };
    narrow_with(
        ceiling,
        &verified.issuer,
        agent,
        &verified.claims,
        granted,
        requested,
    )
}

/// [`narrow`] once the ceiling is known: `ceiling` is the `[idps.id_jag_ceiling]` of
/// `issuer` for an ID-JAG, `None` otherwise. Also driven by the `idjag_ceiling` fuzz target,
/// through `crate::fuzzing` (feature `fuzzing`).
pub(crate) fn narrow_with(
    ceiling: Option<&super::ceiling::IdJagCeiling>,
    issuer: &str,
    agent: &str,
    claims: &serde_json::Map<String, Value>,
    granted: &CapabilitySet,
    requested: &CapabilitySet,
) -> Result<Narrowed, ApiError> {
    // `attenuate_root`: a limit of the grant bounds one capability of the root token (SR-121),
    // and each limited capability of the grant over a requested one bounds it (SR-128).
    let capabilities = granted.attenuate_root(requested).map_err(|e| match e {
        attenuo_core::AttenuationError::LimitSplit { first, second } => invalid_scope(
            LIMIT_SPLIT_AT_ROOT,
            limit_split_detail(&first, &second, "the [[root_grants]] entry"),
        ),
        attenuo_core::AttenuationError::LimitConflict { requested } => invalid_scope(
            LIMIT_CONFLICT_AT_ROOT,
            limit_conflict_detail(&requested, "the [[root_grants]] entry"),
        ),
        attenuo_core::AttenuationError::TooLarge(e) => invalid_scope(size_code(&e), e.to_string()),
        e => invalid_scope("scope_exceeds_grant", e.to_string()),
    })?;
    // `[idps.id_jag_ceiling]` (opt-in): the ID-JAG's `resource`, `scope` and
    // `authorization_details` narrow the root grant further (draft -06 §4.4.1). Without the
    // table nothing here runs, and the answer and the audit record are as before.
    match ceiling {
        Some(ceiling) => {
            let applied = ceiling.apply(granted, claims);
            if applied.capabilities.is_empty() {
                return Err(invalid_scope(
                    "id_jag_ceiling_empty",
                    format!(
                        "the ID-JAG's {} leave nothing of the [[root_grants]] entry for agent `{agent}` \
                         ([idps.id_jag_ceiling] of `{issuer}`)",
                        applied.claims.join(", "),
                    ),
                ));
            }
            let mut narrowed = applied
                .capabilities
                .attenuate_root(&capabilities)
                .map_err(|e| {
                    // Name a refused capability as the request has it: `capabilities` carry
                    // the root grant's limits, which the caller was not given (SR-124).
                    // Each requested capability against the grant alone, as `attenuate_root`
                    // gives it, the grant prepared once (SR-123).
                    let each = granted.attenuate_root_each(requested.iter());
                    let as_requested = |shown: &str| {
                        requested
                            .iter()
                            .zip(&each)
                            .find(|(_, c)| c.as_ref().is_ok_and(|c| c.display() == shown))
                            .map(|(r, _)| r)
                    };
                    match &e {
                        attenuo_core::AttenuationError::LimitSplit { first, second } => {
                            let detail = match (as_requested(first), as_requested(second)) {
                                (Some(a), Some(b)) => limit_split_detail(
                                    &a.display(),
                                    &b.display(),
                                    "the ID-JAG's claims",
                                ),
                                _ => SPLIT_OF_THE_CLAIMS.into(),
                            };
                            return invalid_scope(LIMIT_SPLIT_AT_ROOT, detail);
                        }
                        attenuo_core::AttenuationError::LimitConflict { requested: shown } => {
                            let detail = match as_requested(shown) {
                                Some(r) => {
                                    limit_conflict_detail(&r.display(), "the ID-JAG's claims")
                                }
                                None => CONFLICT_OF_THE_CLAIMS.into(),
                            };
                            return invalid_scope(LIMIT_CONFLICT_AT_ROOT, detail);
                        }
                        _ => {}
                    }
                    // Then each that passes the grant against the ceiling, prepared once.
                    let under_ceiling = applied
                        .capabilities
                        .attenuate_each(each.iter().filter_map(|c| c.as_ref().ok()));
                    let mut under_ceiling = under_ceiling.into_iter();
                    let refused = requested.iter().zip(&each).find_map(|(r, c)| {
                        let passes =
                            c.is_ok() && under_ceiling.next().is_some_and(|under| under.is_ok());
                        (!passes).then_some(r)
                    });
                    let detail = match refused {
                        Some(r) => attenuo_core::AttenuationError::NotCovered {
                            requested: r.display(),
                        }
                        .to_string(),
                        None => "the request asks for more than the ID-JAG's claims allow".into(),
                    };
                    invalid_scope("scope_exceeds_id_jag", detail)
                })?;
            // Every earlier step of the ceiling that holds limits: `meet` copied them into
            // each capability a later claim named under them, so two capabilities of the
            // result may take one limit of `scopes` (SR-127), and `meet` copied into each the
            // limits of one capability of the step, where several limited ones may cover it
            // (SR-128). Made over the result, so a request refused above keeps its answer, and
            // the result is the step's: each capability lowered to the limits of every
            // limited capability of the step over it.
            // Then what each claim that holds limits named: `meet` keeps a capability of the
            // step before under a capability the claim names with its own limits, so the
            // claim's limit would otherwise bound none of them (SR-131).
            let also = applied.also_checked();
            for (k, step) in also.iter().enumerate() {
                narrowed = step.attenuate_root(&narrowed).map_err(|e| {
                    let (first, second) = match e {
                        attenuo_core::AttenuationError::LimitSplit { first, second } => {
                            (first, Some(second))
                        }
                        attenuo_core::AttenuationError::LimitConflict { requested } => {
                            (requested, None)
                        }
                        // Not reached: the result is within every step. Fail closed.
                        _ => {
                            return invalid_scope(
                                "scope_exceeds_id_jag",
                                "the request asks for more than the ID-JAG's claims allow",
                            )
                        }
                    };
                    // Named as requested: `narrowed` carries the ceiling's limits (SR-124).
                    // Each requested capability through the grant, the ceiling and the steps
                    // before this one, as `attenuate_root` gives it.
                    let mut shown: Vec<Option<attenuo_core::Capability>> = granted
                        .attenuate_root_each(requested.iter())
                        .into_iter()
                        .map(Result::ok)
                        .collect();
                    for set in
                        std::iter::once(&applied.capabilities).chain(also[..k].iter().copied())
                    {
                        let mut next = set.attenuate_root_each(shown.iter().flatten()).into_iter();
                        shown = shown
                            .into_iter()
                            .map(|c| c.and_then(|_| next.next().and_then(Result::ok)))
                            .collect();
                    }
                    let as_requested = |d: &str| {
                        requested
                            .iter()
                            .zip(&shown)
                            .find(|(_, s)| s.as_ref().is_some_and(|s| s.display() == d))
                            .map(|(r, _)| r)
                    };
                    let Some(second) = second else {
                        let detail = match as_requested(&first) {
                            Some(r) => limit_conflict_detail(&r.display(), "the ID-JAG's claims"),
                            None => CONFLICT_OF_THE_CLAIMS.into(),
                        };
                        return invalid_scope(LIMIT_CONFLICT_AT_ROOT, detail);
                    };
                    let detail = match (as_requested(&first), as_requested(&second)) {
                        (Some(a), Some(b)) => {
                            limit_split_detail(&a.display(), &b.display(), "the ID-JAG's claims")
                        }
                        _ => SPLIT_OF_THE_CLAIMS.into(),
                    };
                    invalid_scope(LIMIT_SPLIT_AT_ROOT, detail)
                })?;
            }
            tracing::debug!(claims = ?applied.claims, "ID-JAG ceiling applied");
            let ceiling_log = Some((
                applied.claims.join(","),
                ceiling_claim_values(&applied.claims, claims),
            ));
            // The full values, not the log line's cut ones: the digest lets an investigation
            // check the claims of an ID-JAG it holds against the record (SR-126).
            let ceiling_record = Some(CeilingInfo::new(applied.claims.iter().copied(), claims));
            Ok(Narrowed {
                capabilities: narrowed,
                ceiling_claims: Some(applied.claims),
                ceiling_record,
                ceiling_log,
            })
        }
        None => Ok(Narrowed {
            capabilities,
            ceiling_claims: None,
            ceiling_record: None,
            ceiling_log: None,
        }),
    }
}

/// The most bytes of one claim's value the intake's info line shows (SR-126).
const MAX_LOGGED_CLAIM_BYTES: usize = 512;

/// The values of the ID-JAG claims named in `names`, for the info line of an intake under
/// `[idps.id_jag_ceiling]`: `name=<compact JSON>` for each, space-separated, each value cut to
/// [`MAX_LOGGED_CLAIM_BYTES`] (at a character boundary) with its full length noted. The claims
/// are the IdP's signed values, not secrets, but the agent may have asked for them, so the line
/// Debug-formats the result (SR-18): a newline or a control character cannot forge a line.
fn ceiling_claim_values(names: &[&str], claims: &serde_json::Map<String, Value>) -> String {
    names
        .iter()
        .map(|name| {
            let text = claims.get(*name).map(Value::to_string).unwrap_or_default();
            if text.len() <= MAX_LOGGED_CLAIM_BYTES {
                return format!("{name}={text}");
            }
            let mut end = MAX_LOGGED_CLAIM_BYTES;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            format!("{name}={}...({} bytes)", &text[..end], text.len())
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// What the binding of a hop-0 request depends on, for [`verified_binding`].
struct Binder<'a> {
    /// `[token] dpop = "off"`.
    dpop_off: bool,
    /// `[token] tls_client_certificate_bound_access_tokens`.
    cert_bound_tokens: bool,
    /// The SHA-256 of the certificate that authenticated the agent, if one did.
    authenticated_cert: Option<&'a [u8; 32]>,
    /// Whether the request shows a verified client certificate at all.
    request_has_cert: bool,
    /// The request's headers (for a `DPoP` header).
    headers: &'a HeaderMap,
}

/// The binding rules on the verified `cnf` of an ID-JAG (`cnf_claim`), given the binding the
/// root token is about to get (`root`). Returns whether the ID-JAG is bound to a certificate
/// (the record's `id_jag_cnf`).
///
/// - no `cnf`: nothing to check;
/// - `cnf.jkt`: the root token is bound to that key, else `credential_pop_mismatch` (another
///   key) or `credential_pop_required` (no key, or the agent's certificate);
/// - `cnf.x5t#S256`: [`check_cert_bound_id_jag`], and the root token is bound to that
///   certificate, else `credential_cert_mismatch`.
fn verified_binding(
    cnf_claim: &claims::IdJagCnf,
    root: Option<&attenuo_token::Confirmation>,
    b: &Binder<'_>,
) -> Result<bool, ApiError> {
    match cnf_claim {
        claims::IdJagCnf::None => Ok(false),
        // A sender-constrained ID-JAG (draft -04 §9.8.1.2, -06 §4.4.1): the request must
        // carry a DPoP proof by the key in `cnf.jkt`, and the root token is then bound to
        // that key.
        claims::IdJagCnf::Jkt(jkt) => match root {
            Some(c) if c.key_thumbprint() == Some(jkt.as_str()) => Ok(false),
            Some(attenuo_token::Confirmation::Jkt(_)) => Err(IntakeError::PopMismatch.into()),
            // Bound to the agent's certificate: the ID-JAG's key binding cannot be kept.
            Some(attenuo_token::Confirmation::X5tS256(_)) => Err(IntakeError::PopRequired(
                "the ID-JAG is bound to a DPoP key, and this server binds tokens of \
                     agents that authenticate with a certificate to the certificate \
                     ([token] tls_client_certificate_bound_access_tokens)"
                    .into(),
            )
            .into()),
            None => Err(IntakeError::PopRequired(if b.dpop_off {
                "the ID-JAG is bound to a DPoP key and [token] dpop is off".into()
            } else {
                "the ID-JAG is bound to a DPoP key: send a DPoP proof by that key".into()
            })
            .into()),
        },
        // Bound to a TLS client certificate (-06 §9.11.2, RFC 8705 §3, ADR-0025): the
        // agent authenticated with that certificate, and the root token is bound to it.
        // `handle` decided this already from the payload; here it is decided from the
        // verified claims.
        claims::IdJagCnf::X5tS256(bound) => {
            check_cert_bound_id_jag(
                b.cert_bound_tokens,
                b.authenticated_cert,
                b.request_has_cert,
                b.headers,
                bound,
            )?;
            match root.and_then(attenuo_token::Confirmation::cert_thumbprint) {
                Some(issued) if crate::cert_binding::check_cert(issued, Some(bound)).is_ok() => {}
                // Not reached: the root token is bound to the certificate that
                // authenticated the agent, which is the one checked. Fail closed.
                _ => return Err(IntakeError::CertMismatch.into()),
            }
            Ok(true)
        }
    }
}

/// The rules of an ID-JAG bound to a TLS client certificate (`cnf.x5t#S256`, SHA-256
/// `bound`; draft -06 §9.11.2, RFC 8705 §3,
/// [ADR-0025](../../docs/decisions/0025-id-jag-certificate-binding.md)), in this order:
///
/// 1. no `DPoP` header: the root token gets one binding, the certificate
///    (400 `invalid_request` / `dpop_with_certificate_binding`);
/// 2. `[token] tls_client_certificate_bound_access_tokens` on (`enabled`): otherwise the root
///    token would be a bearer token, so the ID-JAG's binding would be lost
///    (`credential_cert_required`);
/// 3. the agent authenticated with a TLS client certificate on this request
///    (`self_signed_tls_client_auth` or `tls_client_auth`, from the handshake or from a
///    trusted proxy): `authenticated` is its SHA-256. A certificate on the request
///    (`request_has_cert`) that did not authenticate the agent does not count
///    (`credential_cert_required`);
/// 4. that certificate is the bound one, compared in constant time
///    (`credential_cert_mismatch`).
///
/// Every refusal but the first is 400 `invalid_grant`, as for `cnf.jkt` (-06 §9.11).
fn check_cert_bound_id_jag(
    enabled: bool,
    authenticated: Option<&[u8; 32]>,
    request_has_cert: bool,
    headers: &HeaderMap,
    bound: &[u8; 32],
) -> Result<(), ApiError> {
    if crate::dpop::header_proof(headers)?.is_some() {
        return Err(crate::cert_binding::CertFailure::WithDpop { issuing: true }.into());
    }
    if !enabled {
        return Err(IntakeError::CertRequired(
            "this server does not bind its tokens to client certificates \
             ([token] tls_client_certificate_bound_access_tokens is off)",
        )
        .into());
    }
    let Some(authenticated) = authenticated else {
        return Err(IntakeError::CertRequired(if request_has_cert {
            "the agent did not authenticate with the TLS client certificate of this request"
        } else {
            "the request shows no verified TLS client certificate"
        })
        .into());
    };
    if crate::routes::admin::constant_time_eq(authenticated, bound) {
        Ok(())
    } else {
        Err(IntakeError::CertMismatch.into())
    }
}

/// Which credential the request carries, by grant type and token type.
fn credential_of(req: &IntakeRequest) -> Result<(CredentialKind, &str), ApiError> {
    match req.grant_type.as_str() {
        TOKEN_EXCHANGE_GRANT_TYPE => {
            let kind = match req.subject_token_type.as_deref() {
                Some(ID_TOKEN_TYPE) => CredentialKind::IdToken,
                Some(ID_JAG_TOKEN_TYPE) => CredentialKind::IdJag,
                other => {
                    return Err(invalid_request(
                        "unsupported_token_type",
                        format!("unsupported subject_token_type {other:?}"),
                    ))
                }
            };
            let token = req
                .subject_token
                .as_deref()
                .ok_or_else(|| invalid_request("malformed_request", "subject_token is required"))?;
            Ok((kind, token))
        }
        JWT_BEARER_GRANT_TYPE => req
            .assertion
            .as_deref()
            .map(|a| (CredentialKind::IdJag, a))
            .ok_or_else(|| invalid_request("malformed_request", "assertion is required")),
        other => Err(ApiError::bad_request(
            "unsupported_grant_type",
            format!("unsupported grant_type `{other}`"),
        )),
    }
}

/// Authenticate the agent against `[[agents]]` with its client credentials (secret,
/// assertion or certificate). `assertion` is the client assertion, if any, and what was
/// fetched before the check: the assertion's key, or the key set that registers the
/// certificate, for an entry with `jwks_url` ([`Clients::fetch_key`],
/// [`Clients::fetch_certificate`]).
fn authenticate_client(
    agents: &Clients,
    headers: &HeaderMap,
    req: &IntakeRequest,
    assertion: (Option<&str>, &FetchedKey),
    cert: Option<&ClientCertificate>,
    now: OffsetDateTime,
) -> Result<Authenticated, ApiError> {
    let (assertion, fetched) = assertion;
    agents.authenticate_with(
        headers,
        req.client_id.as_deref(),
        req.client_secret.as_deref(),
        assertion,
        fetched,
        cert,
        now,
    )
}

/// The agent id, how it authenticated, and the client credential whose use the caller must
/// still record ([`Authenticated::commit`]).
type AgentAuth = (String, &'static str, Option<Authenticated>);

/// Authenticate the agent of a hop-0 request under `[token] actor_auth` (see the module
/// docs), and check that `actor` and `client_id` name it. Returns the agent id, how it
/// authenticated (`client_secret`, `private_key_jwt`, `self_signed_tls_client_auth`,
/// `actor_token`, or `actor_token+` one of the three) and, for client credentials, the
/// [`Authenticated`] to commit.
#[allow(clippy::too_many_arguments)]
fn authenticate_agent(
    agents: &Clients,
    mode: ActorAuth,
    headers: &HeaderMap,
    req: &IntakeRequest,
    assertion: (Option<&str>, &FetchedKey),
    cert: Option<&ClientCertificate>,
    actor: Option<&VerifiedActor>,
    now: OffsetDateTime,
) -> Result<AgentAuth, ApiError> {
    let presented = clientauth::presented(
        headers,
        req.client_id.as_deref(),
        req.client_secret.as_deref(),
        assertion.0,
        cert,
    )?;
    if presented && mode == ActorAuth::ActorToken {
        return Err(invalid_request(
            "client_auth_not_accepted",
            "this server authenticates agents with an actor_token only ([token] actor_auth = \"actor_token\")",
        ));
    }
    let (agent, how, client) = match actor {
        Some(verified) => {
            if let Some(id) = &req.client_id {
                if *id != verified.agent {
                    return Err(invalid_request(
                        "actor_mismatch",
                        format!(
                            "client_id `{id}` is not the agent `{}` the actor_token identifies",
                            verified.agent
                        ),
                    ));
                }
            }
            if presented {
                let client = authenticate_client(agents, headers, req, assertion, cert, now)?;
                let id = client.id().to_owned();
                if id != verified.agent {
                    return Err(invalid_request(
                        "actor_mismatch",
                        format!(
                            "the authenticated client `{id}` is not the agent `{}` the actor_token identifies",
                            verified.agent
                        ),
                    ));
                }
                (id, client.method().with_actor_token(), Some(client))
            } else {
                (verified.agent.clone(), "actor_token", None)
            }
        }
        None if mode == ActorAuth::ActorToken => {
            // No credential at all: `invalid_client` (RFC 6749 §5.2; -06 §4.4 for an ID-JAG),
            // decided before any agent is looked up (SR-110).
            return Err(clientauth::invalid_client(
                "actor_token_required",
                format!("an actor_token (actor_token_type `{ACTOR_TOKEN_TYPE}`) is required"),
            ));
        }
        None => {
            let client = authenticate_client(agents, headers, req, assertion, cert, now)?;
            (
                client.id().to_owned(),
                client.method().as_str(),
                Some(client),
            )
        }
    };
    if let Some(named) = &req.actor {
        if *named != agent {
            return Err(invalid_request(
                "actor_mismatch",
                format!("actor `{named}` is not the authenticated agent `{agent}`"),
            ));
        }
    }
    Ok((agent, how, client))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clientauth::AssertionPolicy;
    use crate::config::AgentConfig;
    use axum::http::{header, HeaderValue};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use sha2::{Digest, Sha256};

    fn policy() -> AssertionPolicy {
        AssertionPolicy {
            audience: "https://attenuo.example".into(),
            max_lifetime_seconds: 300,
            clock_skew_seconds: 60,
        }
    }

    fn validate_agents(agents: &[AgentConfig]) -> anyhow::Result<Clients> {
        Clients::agents(agents, policy())
    }

    fn agents() -> Clients {
        validate_agents(&[AgentConfig::with_secret_sha256(
            "planner",
            hex::encode(Sha256::digest(b"s3cret")).to_uppercase(),
        )])
        .unwrap()
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_000_000).unwrap()
    }

    /// [`authenticate_client`] with a secret (no assertion), to the client id.
    fn authenticate_secret(
        agents: &Clients,
        h: &HeaderMap,
        r: &IntakeRequest,
    ) -> Result<String, ApiError> {
        authenticate_client(agents, h, r, (None, &FetchedKey::none()), None, now())
            .map(|c| c.id().to_owned())
    }

    fn req(id: Option<&str>, secret: Option<&str>) -> IntakeRequest {
        IntakeRequest {
            grant_type: TOKEN_EXCHANGE_GRANT_TYPE.into(),
            subject_token: Some("x".into()),
            subject_token_type: Some(ID_TOKEN_TYPE.into()),
            assertion: None,
            actor: None,
            client_id: id.map(Into::into),
            client_secret: secret.map(Into::into),
            authorization_details: vec![],
            requested_ttl_seconds: None,
            may_act: None,
            resource: Vec::new(),
        }
    }

    fn code(r: Result<String, ApiError>) -> &'static str {
        r.unwrap_err().description.unwrap()
    }

    #[test]
    fn client_auth_form_and_basic() {
        let h = HeaderMap::new();
        assert_eq!(
            authenticate_secret(&agents(), &h, &req(Some("planner"), Some("s3cret"))).unwrap(),
            "planner"
        );
        assert_eq!(
            code(authenticate_secret(
                &agents(),
                &h,
                &req(Some("planner"), Some("nope"))
            )),
            "client_authentication_failed"
        );
        assert_eq!(
            code(authenticate_secret(
                &agents(),
                &h,
                &req(Some("ghost"), Some("s3cret"))
            )),
            "client_authentication_failed"
        );
        assert_eq!(
            code(authenticate_secret(&agents(), &h, &req(None, None))),
            "client_auth_missing"
        );
        assert_eq!(
            code(authenticate_secret(
                &validate_agents(&[]).unwrap(),
                &h,
                &req(Some("planner"), Some("s3cret"))
            )),
            "no_agents_configured"
        );

        let mut basic = HeaderMap::new();
        basic.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {}", STANDARD.encode("planner:s3cret"))).unwrap(),
        );
        assert_eq!(
            authenticate_secret(&agents(), &basic, &req(None, None)).unwrap(),
            "planner"
        );
        assert_eq!(
            code(authenticate_secret(
                &agents(),
                &basic,
                &req(None, Some("s3cret"))
            )),
            "multiple_client_auth"
        );
    }

    #[test]
    fn agents_config_is_validated() {
        let bad = AgentConfig::with_secret_sha256("a", "abc");
        assert!(validate_agents(&[bad]).is_err());
        let a = AgentConfig::with_secret_sha256("a", hex::encode(Sha256::digest(b"x")));
        assert!(validate_agents(&[a.clone(), a]).is_err());
        let neither = AgentConfig {
            id: "a".into(),
            secret_sha256: None,
            jwks: None,
            jwks_url: None,
            jwks_ttl_seconds: None,
            ca_pem_path: None,
            tls_client_cert_sha256: None,
            tls_client_ca_pem_path: None,
            tls_client_auth_san_uri: None,
            tls_client_auth_san_dns: None,
            tls_client_crl_paths: None,
            tls_client_crl_issuer_pem_path: None,
            tls_client_crl_stale: None,
            tls_client_crl_missing: None,
            tls_client_cert_from_jwks: false,
            tls_client_spiffe_bundle_url: None,
            tls_client_spiffe_bundle_ca_pem_path: None,
            tls_client_spiffe_bundle_profile: None,
            tls_client_spiffe_bundle_endpoint_spiffe_id: None,
            tls_client_spiffe_bundle_bootstrap_path: None,
            tls_client_spiffe_bundle_state_path: None,
        };
        let e = validate_agents(&[neither]).err().unwrap().to_string();
        assert!(e.contains("set secret_sha256, jwks"), "{e}");
    }

    fn verified(agent: &str) -> VerifiedActor {
        VerifiedActor {
            agent: agent.into(),
            subject: format!("spiffe://example.org/{agent}"),
            trust: "spiffe://example.org".into(),
            expires_at: 2_000_000_000,
            clock_skew_seconds: 0,
            jti: Some("j".into()),
        }
    }

    #[test]
    fn agent_auth_follows_actor_auth_modes() {
        let h = HeaderMap::new();
        let auth = |mode, r: &IntakeRequest, actor: Option<&VerifiedActor>| {
            let none = FetchedKey::none();
            authenticate_agent(&agents(), mode, &h, r, (None, &none), None, actor, now())
                .map(|(a, how, _)| (a, how))
        };
        let desc = |r: Result<(String, &'static str), ApiError>| r.unwrap_err().description;
        let planner = verified("planner");

        // Actor token alone; `client_id` may name the agent without a secret.
        for r in [req(None, None), req(Some("planner"), None)] {
            assert_eq!(
                auth(ActorAuth::Either, &r, Some(&planner)).unwrap(),
                ("planner".into(), "actor_token")
            );
            assert_eq!(
                auth(ActorAuth::ActorToken, &r, Some(&planner)).unwrap(),
                ("planner".into(), "actor_token")
            );
        }
        // Both: both checked, and they must agree.
        let both = req(Some("planner"), Some("s3cret"));
        assert_eq!(
            auth(ActorAuth::Either, &both, Some(&planner)).unwrap(),
            ("planner".into(), "actor_token+client_secret")
        );
        assert_eq!(
            desc(auth(
                ActorAuth::Either,
                &req(Some("planner"), Some("nope")),
                Some(&planner)
            )),
            Some("client_authentication_failed")
        );
        assert_eq!(
            desc(auth(ActorAuth::Either, &both, Some(&verified("coder")))),
            Some("actor_mismatch")
        );
        // `client_id` or `actor` naming someone else.
        assert_eq!(
            desc(auth(
                ActorAuth::Either,
                &req(Some("coder"), None),
                Some(&planner)
            )),
            Some("actor_mismatch")
        );
        let mut named = req(None, None);
        named.actor = Some("coder".into());
        assert_eq!(
            desc(auth(ActorAuth::Either, &named, Some(&planner))),
            Some("actor_mismatch")
        );
        // Modes.
        assert_eq!(
            desc(auth(ActorAuth::ActorToken, &both, Some(&planner))),
            Some("client_auth_not_accepted")
        );
        assert_eq!(
            desc(auth(ActorAuth::ActorToken, &req(None, None), None)),
            Some("actor_token_required")
        );
        assert_eq!(
            auth(ActorAuth::Secret, &both, None).unwrap(),
            ("planner".into(), "client_secret")
        );
        assert_eq!(
            desc(auth(ActorAuth::Either, &req(Some("planner"), None), None)),
            Some("client_auth_missing")
        );
    }

    /// Hop 0 with a `private_key_jwt` assertion: alone, or with an actor token that must name
    /// the same agent; refused under `actor_auth = "actor_token"`.
    #[test]
    fn agent_auth_with_a_client_assertion() {
        let key = attenuo_token::DpopKey::generate().unwrap();
        let agents = validate_agents(&[
            AgentConfig::with_jwks("planner", json!({ "keys": [key.public_jwk()] }).to_string()),
            AgentConfig::with_jwks("coder", json!({ "keys": [key.public_jwk()] }).to_string()),
        ])
        .unwrap();
        let assertion = |client: &str| {
            attenuo_token::client_assertion::sign(
                &key,
                None,
                client,
                &policy().audience,
                attenuo_token::client_assertion::DEFAULT_LIFETIME,
                now(),
            )
        };
        let h = HeaderMap::new();
        let auth = |mode, a: &str, actor: Option<&VerifiedActor>| {
            let none = FetchedKey::none();
            authenticate_agent(
                &agents,
                mode,
                &h,
                &req(None, None),
                (Some(a), &none),
                None,
                actor,
                now(),
            )
            .map(|(a, how, c)| (a, how, c.is_some()))
        };
        let desc = |r: Result<(String, &'static str, bool), ApiError>| r.unwrap_err().description;
        assert_eq!(
            auth(ActorAuth::Either, &assertion("planner"), None).unwrap(),
            ("planner".into(), "private_key_jwt", true)
        );
        assert_eq!(
            auth(ActorAuth::Secret, &assertion("planner"), None).unwrap(),
            ("planner".into(), "private_key_jwt", true)
        );
        assert_eq!(
            auth(
                ActorAuth::Either,
                &assertion("planner"),
                Some(&verified("planner"))
            )
            .unwrap(),
            ("planner".into(), "actor_token+private_key_jwt", true)
        );
        assert_eq!(
            desc(auth(
                ActorAuth::Either,
                &assertion("coder"),
                Some(&verified("planner"))
            )),
            Some("actor_mismatch")
        );
        assert_eq!(
            desc(auth(
                ActorAuth::ActorToken,
                &assertion("planner"),
                Some(&verified("planner"))
            )),
            Some("client_auth_not_accepted")
        );
    }

    /// The rules of an ID-JAG bound to a certificate, in their order: a DPoP proof first, then
    /// the setting, then a certificate that authenticated the agent, then the thumbprint.
    #[test]
    fn a_certificate_bound_id_jag_needs_the_certificate_that_authenticated() {
        let bound = [1u8; 32];
        let other = [2u8; 32];
        let none = HeaderMap::new();
        let mut dpop = HeaderMap::new();
        dpop.insert("dpop", HeaderValue::from_static("x.y.z"));
        let code = |r: Result<(), ApiError>| r.unwrap_err().stable_code().to_owned();
        let check = |enabled, authenticated, on_request, headers: &HeaderMap| {
            check_cert_bound_id_jag(enabled, authenticated, on_request, headers, &bound)
        };
        assert!(check(true, Some(&bound), true, &none).is_ok());
        for (enabled, authenticated, on_request, headers, want) in [
            (
                true,
                Some(&bound),
                true,
                &dpop,
                "dpop_with_certificate_binding",
            ),
            (
                false,
                Some(&bound),
                true,
                &dpop,
                "dpop_with_certificate_binding",
            ),
            (false, Some(&bound), true, &none, "credential_cert_required"),
            (true, None, true, &none, "credential_cert_required"),
            (true, None, false, &none, "credential_cert_required"),
            (true, Some(&other), true, &none, "credential_cert_mismatch"),
        ] {
            let e = check(enabled, authenticated, on_request, headers).unwrap_err();
            assert_eq!(e.stable_code(), want);
            let error = if want == "dpop_with_certificate_binding" {
                "invalid_request"
            } else {
                "invalid_grant"
            };
            assert_eq!((e.status.as_u16(), e.code.as_str()), (400, error), "{want}");
        }
        // A thumbprint that differs in its last byte only.
        let mut near = bound;
        near[31] ^= 1;
        assert_eq!(
            code(check(true, Some(&near), true, &none)),
            "credential_cert_mismatch"
        );
    }

    /// The checks on the verified claims, which also hold when the earlier pass on the
    /// payload did not run: a `cnf.x5t#S256` needs the certificate that authenticated the
    /// agent and a root token bound to it; a `cnf.jkt` needs a root token bound to its key.
    #[test]
    fn the_verified_cnf_decides_the_binding() {
        use attenuo_token::Confirmation;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let bound = [3u8; 32];
        let other = [4u8; 32];
        let x5t = |d: &[u8; 32]| Confirmation::x5t_s256(URL_SAFE_NO_PAD.encode(d));
        let headers = HeaderMap::new();
        let binder = |authenticated: Option<&'static [u8; 32]>| Binder {
            dpop_off: false,
            cert_bound_tokens: true,
            authenticated_cert: authenticated,
            request_has_cert: authenticated.is_some(),
            headers: &headers,
        };
        static BOUND: [u8; 32] = [3u8; 32];
        static OTHER: [u8; 32] = [4u8; 32];
        let cert = claims::IdJagCnf::X5tS256(bound);
        let code = |r: Result<bool, ApiError>| r.unwrap_err().stable_code().to_owned();

        assert!(verified_binding(&cert, Some(&x5t(&bound)), &binder(Some(&BOUND))).unwrap());
        // The root token would be unbound, bound to a key, or bound to another certificate.
        for root in [None, Some(Confirmation::jkt("k")), Some(x5t(&other))] {
            assert_eq!(
                code(verified_binding(
                    &cert,
                    root.as_ref(),
                    &binder(Some(&BOUND))
                )),
                "credential_cert_mismatch",
                "{root:?}"
            );
        }
        // The agent did not authenticate with the bound certificate.
        assert_eq!(
            code(verified_binding(&cert, Some(&x5t(&bound)), &binder(None))),
            "credential_cert_required"
        );
        assert_eq!(
            code(verified_binding(
                &cert,
                Some(&x5t(&bound)),
                &binder(Some(&OTHER))
            )),
            "credential_cert_mismatch"
        );
        let mut off = binder(Some(&BOUND));
        off.cert_bound_tokens = false;
        assert_eq!(
            code(verified_binding(&cert, Some(&x5t(&bound)), &off)),
            "credential_cert_required"
        );

        // `cnf.jkt` and no `cnf`.
        let jkt = claims::IdJagCnf::Jkt("k".into());
        let b = binder(None);
        assert!(!verified_binding(&jkt, Some(&Confirmation::jkt("k")), &b).unwrap());
        assert_eq!(
            code(verified_binding(&jkt, Some(&Confirmation::jkt("j")), &b)),
            "credential_pop_mismatch"
        );
        for root in [None, Some(x5t(&bound))] {
            assert_eq!(
                code(verified_binding(&jkt, root.as_ref(), &b)),
                "credential_pop_required"
            );
        }
        assert!(!verified_binding(&claims::IdJagCnf::None, None, &b).unwrap());
        assert!(!verified_binding(&claims::IdJagCnf::None, Some(&x5t(&bound)), &b).unwrap());
    }

    /// The second `require_dpop` check: an entry with `require_dpop` gets no token that is not
    /// bound to a DPoP key, whatever the binding came out as. Not reachable over HTTP with a
    /// config the start accepts (the first check, or a binding refusal, comes first), so it is
    /// checked here.
    #[test]
    fn require_dpop_holds_on_the_binding() {
        let got = require_dpop_bound(true, false).unwrap_err();
        assert_eq!(got.description, Some("wag_dpop_required"));
        assert!(require_dpop_bound(true, true).is_ok());
        assert!(require_dpop_bound(false, false).is_ok());
        assert!(require_dpop_bound(false, true).is_ok());
    }

    #[test]
    fn intake_detection() {
        assert!(is_intake(&json!({"subject_token_type": ID_TOKEN_TYPE})));
        assert!(is_intake(&json!({"subject_token_type": ID_JAG_TOKEN_TYPE})));
        assert!(is_intake(&json!({"grant_type": JWT_BEARER_GRANT_TYPE})));
        assert!(!is_intake(&json!({
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt"
        })));
    }

    /// SR-126: the info line of an intake under the ceiling carries each claim's value, cut to
    /// a bound, and Debug-formatting it keeps a newline the IdP signed on one line.
    #[test]
    fn ceiling_claim_values_are_capped_sr126() {
        let claims = json!({
            "resource": "https://mcp.example/github",
            "scope": "repo.read\nfake log line",
            "authorization_details": [{"type": "attenuo_capabilities",
                "capabilities": [{"server": "github", "tool": "x".repeat(2000)}]}],
            "sub": "not named",
        });
        let claims = claims.as_object().unwrap();
        let out = ceiling_claim_values(&["resource", "scope", "authorization_details"], claims);
        assert!(
            out.starts_with("resource=\"https://mcp.example/github\" scope="),
            "{out}"
        );
        assert!(!out.contains("not named"));
        let details = out.split(" authorization_details=").nth(1).unwrap();
        assert!(
            details.len() < MAX_LOGGED_CLAIM_BYTES + 32,
            "{}",
            details.len()
        );
        assert!(details.ends_with(" bytes)"), "{details}");
        assert!(!format!("{out:?}").contains('\n'));
        // A cut inside a multi-byte character backs up to its start.
        let wide = json!({"scope": "é".repeat(600)});
        let out = ceiling_claim_values(&["scope"], wide.as_object().unwrap());
        assert!(out.ends_with(" bytes)"), "{out}");
        assert_eq!(ceiling_claim_values(&[], claims), "");
    }
}

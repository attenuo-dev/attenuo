//! [`ServerAuthorizer`]: the proxy's [`Authorizer`], with its verified-token cache.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use attenuo_core::fingerprint::{fingerprints, TakenFingerprints};
use attenuo_core::{DelegationChain, OutputLabel, ResultCall, ToolCall};
use attenuo_proxy::{
    AuthDecision, AuthError, Authenticated, Authorizer, CallContext, RequestAuth, Stage,
};
use attenuo_token::{Claims, VerifiedToken};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use super::pipeline::{on_blocking_pool, record_on_blocking_pool};
use super::usage::micros;
use super::{
    result_digest, untrusted_args_json, usage_json, LimitHit, Pipeline, REASON_LABEL_ERROR,
};
use crate::issuer_keys::VerifierSource;

/// The proxy's authorizer: token verification, DPoP ([`crate::dpop`]) and
/// [`Pipeline::decide`].
pub struct ServerAuthorizer {
    verifier: VerifierSource,
    pipeline: Arc<Pipeline>,
    pub(super) verified: VerifiedTokens,
    dpop: Option<Arc<crate::dpop::Dpop>>,
    trace: Option<Arc<crate::telemetry::ServerTrace>>,
    /// The limits, with the rate tables of this authorizer's tenant they count in
    /// ([`Self::with_limits`]). `None`: nothing is counted.
    limits: Option<(Arc<crate::limits::Limits>, Arc<crate::limits::RateTables>)>,
    /// The tenant this authorizer decides for: the part of the DPoP replay cache its proofs
    /// are kept in. Given at construction, never derived from a URL.
    tenant: attenuo_core::TenantId,
    /// The tenant, for the `[[agents]]` in force: the revocation check of a token bound to a
    /// certificate (`crate::cert_binding::check_revocation`).
    clients: Option<TenantOf>,
    /// What the tenant's routes start with (`crate::tenant::TenantState::route_prefix`): the
    /// path of a DPoP proof's `htu` is this and the path the proxy serves. Empty for the
    /// default tenant.
    route_prefix: String,
    /// For a tenant other than the default (plan PR 8): whether the state this authorizer was
    /// built with is still the one the tenant is served from. When it is not (a tenants reload
    /// changed its files, its keys entry was made anew, it was disabled or removed), every
    /// request and every lease check is refused with `503` [`TENANT_CHANGED`], so an open
    /// stream ends at its next re-check. `None`: always in force (the default tenant).
    in_force: Option<InForceCheck>,
    /// Whether this node leads ([`crate::cluster`]): a node that does not answers every lease
    /// check `not_leader`, so an open stream ends at its next re-check. `None` leads.
    leadership: Option<Arc<crate::cluster::Leadership>>,
    /// Where the windows of `[limits] upstream_messages_per_minute` read the time from
    /// ([`Self::with_clock`]); the system clock by default.
    clock: Arc<dyn attenuo_core::Clock>,
}

impl ServerAuthorizer {
    /// An authorizer that verifies tokens with `verifier` (a [`attenuo_token::Verifier`], or
    /// the server's [`crate::issuer_keys::SharedKeys`], which a key reload swaps) and decides
    /// with `pipeline`, for `tenant` (the default tenant for the default proxy). DPoP is not
    /// checked until [`Self::with_dpop`], so a bound token is refused until then.
    pub fn new(
        verifier: impl Into<VerifierSource>,
        pipeline: Arc<Pipeline>,
        tenant: attenuo_core::TenantId,
    ) -> Self {
        Self {
            verifier: verifier.into(),
            pipeline,
            verified: VerifiedTokens::new(VERIFIED_TOKENS_CAPACITY),
            dpop: None,
            trace: None,
            limits: None,
            tenant,
            clients: None,
            route_prefix: String::new(),
            in_force: None,
            leadership: None,
            clock: attenuo_core::clock::system_clock(),
        }
    }

    /// Read the time of the message budget's windows from `clock` (the server's, which tests
    /// advance instead of sleeping).
    pub(crate) fn with_clock(mut self, clock: Arc<dyn attenuo_core::Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// For the state of a tenant other than the default (plan PR 8): its `[[agents]]` from
    /// `tenant` for the revocation check, held weakly (the tenant's state holds the proxy
    /// that holds this authorizer, so a strong one would keep every old state alive); DPoP
    /// proofs checked against the URLs under its prefix; and every request and lease check
    /// refused once `in_force` says the state is no longer the one the tenant is served from.
    /// A revocation check after the state is gone fails closed.
    pub(crate) fn for_tenant(
        mut self,
        tenant: &Arc<crate::tenant::TenantState>,
        in_force: InForceCheck,
    ) -> Self {
        debug_assert_eq!(
            tenant.id(),
            &self.tenant,
            "an authorizer for another tenant"
        );
        self.route_prefix = tenant.route_prefix().to_owned();
        self.clients = Some(TenantOf::Weak(Arc::downgrade(tenant)));
        self.in_force = Some(in_force);
        self
    }

    /// `Err` with [`TENANT_CHANGED`] when this authorizer's tenant state is no longer in force.
    fn check_in_force(&self) -> Result<(), AuthError> {
        match &self.in_force {
            Some(f) if !f() => Err(AuthError::Unavailable(TENANT_CHANGED.to_owned())),
            _ => Ok(()),
        }
    }

    /// Refuse every lease check (`check_active`, which the stream re-check and the requests
    /// forwarded without a decision make) with `not_leader` while `leadership` does not serve,
    /// before the store is read (ADR-0037 section 2, rule 5: a node that fenced itself ends its
    /// streams). On Postgres the store's fenced read refuses too; this also covers a node that
    /// fenced itself on its own clock.
    pub(crate) fn with_leadership(mut self, leadership: Arc<crate::cluster::Leadership>) -> Self {
        self.leadership = Some(leadership);
        self
    }

    /// Check a certificate-bound token's certificate against the CRLs of its agents' entries
    /// in `tenant`'s `[[agents]]` (`crate::cert_binding::check_revocation`). Without this, the
    /// thumbprint alone decides.
    pub(crate) fn with_clients(mut self, tenant: Arc<crate::tenant::TenantState>) -> Self {
        self.clients = Some(TenantOf::Strong(tenant));
        self
    }

    /// Count each authenticated request against `[limits] mcp_requests_per_minute` of its run
    /// ([`crate::limits`]) in `tables`, the rate tables of this authorizer's tenant
    /// ([`crate::limits::Limits::tables_of`]), so a tenant that fills its table refuses no
    /// other tenant. Without this nothing is counted.
    pub(crate) fn with_limits(
        mut self,
        limits: Arc<crate::limits::Limits>,
        tables: Arc<crate::limits::RateTables>,
    ) -> Self {
        self.limits = Some((limits, tables));
        self
    }

    /// Join the proxy's exported spans to outside traces through `trace` (`[telemetry]`);
    /// `None` leaves tracing off.
    pub fn with_trace(mut self, trace: Option<Arc<crate::telemetry::ServerTrace>>) -> Self {
        self.trace = trace;
        self
    }

    /// Check DPoP proofs with these settings and replay cache (the server's own). Without
    /// this, a bound token is always refused (`dpop_required`): the proof cannot be checked.
    pub fn with_dpop(mut self, dpop: Arc<crate::dpop::Dpop>) -> Self {
        self.dpop = Some(dpop);
        self
    }

    fn verify(&self, token: &str, now: OffsetDateTime) -> Result<Verified, AuthError> {
        let started = Instant::now();
        let out = self.verify_inner(token, now);
        let elapsed = started.elapsed();
        let (stage, hit) = match &out {
            Ok((_, true)) => (Stage::TokenVerifyHit, true),
            _ => (Stage::TokenVerifyMiss, false),
        };
        self.pipeline.metrics().observe_stage(stage, elapsed);
        // On the proxy's `attenuo.authenticate` span.
        tracing::Span::current().record("attenuo.token.cache", if hit { "hit" } else { "miss" });
        tracing::debug!(
            cache_hit = hit,
            token_verify_us = micros(elapsed),
            "token verified"
        );
        out.map(|(v, _)| v)
    }

    /// [`ServerAuthorizer::verify`], and whether the cache answered.
    pub(super) fn verify_inner(
        &self,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<(Verified, bool), AuthError> {
        // One set of keys for the lookup and the verification; the cache entry is tied to it,
        // so a key reload is never answered from an entry the old set verified.
        let verifier = self.verifier.current();
        let key = VerifiedTokens::key(verifier.generation(), token);
        if let Some(claims) = self.verified.get(&key, now, verifier.max_depth()) {
            return Ok((
                Verified {
                    claims,
                    chain: None,
                },
                true,
            ));
        }
        let VerifiedToken {
            chain,
            claims,
            trusted_until,
        } = verifier
            .verify_ignoring_resources(token, now)
            .map_err(|e| {
                if crate::error::is_expiry(&e) {
                    AuthError::TokenExpired
                } else {
                    AuthError::InvalidToken(e.to_string())
                }
            })?;
        // The cache is bounded by count; a size bound per entry makes it bounded in bytes
        // (SR-46). Larger tokens are verified on every call.
        let claims = Arc::new(claims);
        if token.len() <= VERIFIED_TOKEN_MAX_BYTES {
            let kept = KeptToken {
                claims: Arc::clone(&claims),
                trusted_until,
            };
            self.verified.insert(key, kept, now);
        }
        Ok((
            Verified {
                claims,
                chain: Some(chain),
            },
            false,
        ))
    }
}

/// The code of the `503` for a request or lease check made against a tenant's state that is no
/// longer the one the tenant is served from ([`ServerAuthorizer::for_tenant`]).
pub(crate) const TENANT_CHANGED: &str = "tenant_changed";

/// What stopped an allowed call of a tenant's state that was replaced before the call was
/// forwarded, in its follow-up record's diagnostics.
const STATE_REPLACED: &str =
    "the tenant's state it was decided in was replaced after that decision was recorded";

/// Stop the call `call`, allowed in the decision `allow` on a tenant's state that is no longer
/// in force: a follow-up deny record naming the allow, with the reason [`TENANT_CHANGED`].
/// Returns the decision the call is answered with, which is never an allow.
pub(crate) fn stop_replaced(
    pipeline: &crate::authz::Pipeline,
    chain: &DelegationChain,
    call: &ToolCall,
    allow: Uuid,
    now: OffsetDateTime,
) -> crate::authz::PipelineDecision {
    pipeline.stop_one_allowed(chain, call, allow, TENANT_CHANGED, STATE_REPLACED, now)
}

/// [`stop_replaced`] for an allowed call that was kept without its arguments.
pub(crate) fn stop_replaced_kept(
    pipeline: &crate::authz::Pipeline,
    chain: &DelegationChain,
    kept: &crate::authz::KeptCall,
    now: OffsetDateTime,
) -> crate::authz::PipelineDecision {
    pipeline.stop_kept(chain, kept, TENANT_CHANGED, STATE_REPLACED, now)
}

/// Whether a tenant's state is still the one its routes are served from
/// ([`ServerAuthorizer::for_tenant`]).
pub(crate) type InForceCheck = Arc<dyn Fn() -> bool + Send + Sync>;

/// The tenant of [`ServerAuthorizer::with_clients`] or [`ServerAuthorizer::for_tenant`].
enum TenantOf {
    Strong(Arc<crate::tenant::TenantState>),
    Weak(std::sync::Weak<crate::tenant::TenantState>),
}

impl TenantOf {
    fn get(&self) -> Option<Arc<crate::tenant::TenantState>> {
        match self {
            Self::Strong(t) => Some(Arc::clone(t)),
            Self::Weak(t) => t.upgrade(),
        }
    }
}

/// A verified token as [`ServerAuthorizer::verify`] returns it.
///
/// [`VerifiedToken`] holds the chain twice, as `chain` and `claims.chain` (the same chain:
/// [`Verifier::verify`] validates `claims.chain` and returns a copy of it beside the claims).
/// The cache keeps only the claims, shared, so an entry holds one chain and a hit copies a
/// pointer; the one chain copy a hit makes is the owned chain the proxy is handed.
pub(super) struct Verified {
    /// The token's claims; `claims.chain` is the verified chain.
    pub(super) claims: Arc<Claims>,
    /// On a miss, the chain `Verifier::verify` already copied out, so a miss does not copy
    /// it again; `None` on a hit.
    chain: Option<DelegationChain>,
}

impl Verified {
    /// The verified chain, owned.
    pub(super) fn into_chain(self) -> DelegationChain {
        match self.chain {
            Some(chain) => chain,
            None => self.claims.chain.clone(),
        }
    }
}

/// Tokens kept by the verified-token cache (`VerifiedTokens`).
pub const VERIFIED_TOKENS_CAPACITY: usize = 4096;

/// Largest token the verified-token cache (`VerifiedTokens`) keeps, in bytes. A token of a few hops with ordinary
/// capabilities is 1 to 4 KiB; a child can carry an arbitrarily long constraint list (a
/// narrowing of its parent), which would make the cache's 4096 entries hundreds of MiB (SR-46).
pub const VERIFIED_TOKEN_MAX_BYTES: usize = 16 * 1024;

/// Claims of tokens that already passed [`attenuo_token::Verifier::verify`], keyed by the
/// SHA-256 of the generation of the keys that verified them and the exact token text. An entry is the claims alone: `claims.chain` is the verified chain, and
/// the copy [`VerifiedToken`] keeps beside it is not stored.
///
/// An agent sends the same bearer token on every call, and verifying it (two Ed25519
/// signatures, JSON decoding, structural checks) costs about 100 us, the largest single stage
/// after the policy. None of that can change for a given set of keys: the trusted keys are fixed
/// within one generation (a key reload starts the next, whose lookups miss every older entry),
/// and the token's bytes are what was signed. The only
/// time-dependent checks are expiry, so a cache hit re-runs `validate_at(now)` (every hop's
/// expiry, which includes the token's `exp`, the last hop's) and nothing is cached for a token
/// that failed. One more time is not the token's: a delegated key is trusted until its
/// `verify_until` ([`attenuo_token::delegation`]), so an entry is not used from that time of
/// its keys on, whatever the token's own expiry says ([`KeptToken`]). Lease revocation is
/// unaffected: leases are checked on every call.
///
/// Bounded: when full, expired chains are dropped, and if that frees nothing the map is
/// cleared (the next calls simply verify again).
pub(super) struct VerifiedTokens {
    pub(super) chains: Mutex<HashMap<[u8; 32], KeptToken>>,
    capacity: usize,
}

/// A verified token, as [`VerifiedTokens`] keeps it.
#[derive(Clone)]
pub(super) struct KeptToken {
    pub(super) claims: Arc<Claims>,
    /// [`VerifiedToken::trusted_until`]: from then on the entry is not used.
    pub(super) trusted_until: Option<OffsetDateTime>,
}

impl KeptToken {
    /// Whether the keys that verified the token are trusted at `now`.
    fn keys_trusted(&self, now: OffsetDateTime) -> bool {
        self.trusted_until.is_none_or(|until| now < until)
    }
}

impl VerifiedTokens {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            chains: Mutex::new(HashMap::new()),
            capacity,
        }
    }

    /// The key of `token` verified by the keys of `generation`
    /// ([`crate::issuer_keys::IssuerKeys::generation`]).
    pub(super) fn key(generation: u64, token: &str) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::new()
            .chain_update(generation.to_be_bytes())
            .chain_update(token.as_bytes())
            .finalize()
            .into()
    }

    /// The cached claims, if their chain is still valid at `now`.
    fn get(&self, key: &[u8; 32], now: OffsetDateTime, max_depth: usize) -> Option<Arc<Claims>> {
        let chains = self.chains.lock().ok()?;
        let kept = chains.get(key).filter(|k| k.keys_trusted(now))?;
        kept.claims.chain.validate_at(now, max_depth).ok()?;
        Some(Arc::clone(&kept.claims))
    }

    pub(super) fn insert(&self, key: [u8; 32], token: KeptToken, now: OffsetDateTime) {
        let Ok(mut chains) = self.chains.lock() else {
            return;
        };
        if chains.len() >= self.capacity {
            chains.retain(|_, k| {
                k.keys_trusted(now) && k.claims.chain.hops.iter().all(|h| h.expires_at > now)
            });
            if chains.len() >= self.capacity {
                chains.clear();
            }
        }
        chains.insert(key, token);
    }
}

#[async_trait]
impl Authorizer for ServerAuthorizer {
    /// Without the request there is no DPoP proof and no client certificate to check, and no
    /// server to hold a resource-bound token to: a bound token of any kind is refused.
    async fn authenticate(
        &self,
        bearer: &str,
        now: OffsetDateTime,
    ) -> Result<DelegationChain, AuthError> {
        let v = self.verify(bearer, now)?;
        // Without the request there is no server to hold a resource-bound token to
        // (ADR-0032): refused, as a bound token without its proof is.
        if v.claims.is_resource_bound() {
            return Err(AuthError::Resource {
                reason: attenuo_proxy::REASON_RESOURCE_MISMATCH,
                dpop: matches!(
                    crate::cert_binding::Binding::of(v.claims.cnf.as_ref()),
                    crate::cert_binding::Binding::Dpop
                ),
            });
        }
        match crate::cert_binding::Binding::of(v.claims.cnf.as_ref()) {
            crate::cert_binding::Binding::None => Ok(v.into_chain()),
            crate::cert_binding::Binding::Dpop => Err(AuthError::DpopRequired),
            crate::cert_binding::Binding::Cert => {
                Err(crate::cert_binding::CertFailure::Required.into())
            }
        }
    }

    async fn authenticate_request(
        &self,
        req: &RequestAuth<'_>,
        now: OffsetDateTime,
    ) -> Result<Authenticated, AuthError> {
        self.check_in_force()?;
        let v = self.verify(req.token, now)?;
        let binding = match &self.dpop {
            Some(dpop) => {
                // An `[[ext_authz]]` entry names the gateway URL the agent's proof is for.
                // Otherwise the URL the request was sent to: under a tenant's prefix, the
                // prefix and the path the proxy serves.
                let url = req.url.map_or_else(
                    || {
                        if self.route_prefix.is_empty() {
                            dpop.expected_url(req.host, req.path)
                        } else {
                            let path = format!("{}{}", self.route_prefix, req.path);
                            dpop.expected_url(req.host, &path)
                        }
                    },
                    str::to_owned,
                );
                // A token bound to a certificate needs the request's certificate, which the
                // proxy has from the server (`crate::cert_binding::expose_to_proxy`); the
                // gateway route never passes one.
                crate::cert_binding::check_presented(
                    dpop,
                    &crate::cert_binding::Presented {
                        cnf: v.claims.cnf.as_ref(),
                        token: req.token,
                        proof: req.dpop,
                        dpop_scheme: req.dpop_scheme,
                        cert: req.client_cert.as_ref(),
                        method: req.method,
                        url: &url,
                        tenant: &self.tenant,
                    },
                    now,
                )?
            }
            // Without the DPoP checker (unit tests only), a bound token is refused.
            None => match crate::cert_binding::Binding::of(v.claims.cnf.as_ref()) {
                crate::cert_binding::Binding::None => crate::cert_binding::Binding::None,
                crate::cert_binding::Binding::Dpop => return Err(AuthError::DpopRequired),
                crate::cert_binding::Binding::Cert => {
                    return Err(crate::cert_binding::CertFailure::Required.into())
                }
            },
        };
        // A token bound to the request's certificate: that certificate still passes the check
        // of its agents' entries with CRLs. Only for such a token: nothing more for others.
        if binding.cert() {
            if let Some(tenant) = &self.clients {
                // A tenant's state that is gone has no agents to check against: refused.
                let tenant = tenant
                    .get()
                    .ok_or(crate::cert_binding::CertFailure::RevocationUnknown)?;
                let cert = crate::cert_binding::request_certificate();
                crate::cert_binding::check_revocation(
                    &tenant.clients,
                    &v.claims.chain,
                    cert.as_ref(),
                    now,
                )?;
            }
        }
        let dpop_bound = binding.dpop();
        // The key an approval for this hop is bound to: only when the request proved it.
        let jkt = dpop_bound
            .then(|| {
                v.claims
                    .cnf
                    .as_ref()
                    .and_then(|c| c.key_thumbprint().map(str::to_owned))
            })
            .flatten();
        // The per-run rate limit, keyed by the root lease: known from the verified token (a
        // cache hit after the first request), before any lease lookup, decision, audit append
        // or upstream call. Counted only once the token and its DPoP proof verified, so a
        // caller without the token's key cannot use up a run's requests.
        if let Some((limits, tables)) = &self.limits {
            if let Some(run) = v.claims.chain.hops.first().map(|h| h.lease.0.as_str()) {
                limits
                    .admit_mcp(tables, run)
                    .map_err(AuthError::RateLimited)?;
            }
        }
        // The certificate an approval for this hop is bound to: only when the request showed it.
        let x5t_s256 = binding
            .cert()
            .then(|| {
                v.claims
                    .cnf
                    .as_ref()
                    .and_then(|c| c.cert_thumbprint().map(str::to_owned))
            })
            .flatten();
        // The proxy holds the token to these (ADR-0032, `attenuo_proxy::resource`).
        let resources = v.claims.resources.clone();
        Ok(Authenticated {
            chain: v.into_chain(),
            dpop_bound,
            jkt,
            cert_bound: binding.cert(),
            x5t_s256,
            resources,
        })
    }

    async fn check_active(
        &self,
        chain: &DelegationChain,
        now: OffsetDateTime,
    ) -> Result<(), AuthError> {
        // A tenant's state that is no longer in force: an open stream ends here.
        self.check_in_force()?;
        // Not served, or not the term this request or stream was admitted in.
        if self
            .leadership
            .as_ref()
            .is_some_and(|l| !l.serves_admitted())
        {
            return Err(AuthError::Unavailable(
                crate::cluster::NOT_LEADER.to_owned(),
            ));
        }
        let chain = chain.clone();
        on_blocking_pool(&self.pipeline, move |p| p.check_leases(&chain, now))
            .await
            .map_err(|(reason, detail)| {
                // The store refused the read because this node no longer leads (the refusal
                // cleared its fence): that is `not_leader`, not a fault of the leases.
                if self
                    .leadership
                    .as_ref()
                    .is_some_and(|l| !l.serves_admitted())
                {
                    return AuthError::Unavailable(crate::cluster::NOT_LEADER.to_owned());
                }
                tracing::warn!(reason, detail = ?detail.join("; "), "lease check failed");
                AuthError::LeaseInactive(reason.to_string())
            })
    }

    async fn authorize(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        now: OffsetDateTime,
    ) -> AuthDecision {
        self.authorize_with(chain, call, &CallContext::default(), now)
            .await
    }

    async fn authorize_with(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        ctx: &CallContext,
        now: OffsetDateTime,
    ) -> AuthDecision {
        // A request that passed `authenticate` just before its tenant's state was replaced is
        // not decided on the old state: it is refused with a record of the refusal.
        if self.check_in_force().is_err() {
            let id = self
                .record_rejection(chain, call, TENANT_CHANGED, now)
                .await;
            return AuthDecision::deny(TENANT_CHANGED, id);
        }
        let (owned_chain, owned_call, ctx) = (chain.clone(), call.clone(), ctx.clone());
        let started = Instant::now();
        let (d, decide_time) = on_blocking_pool(&self.pipeline, move |p| {
            let t = Instant::now();
            let d = p.decide_with(&owned_chain, &owned_call, &ctx, now);
            (d, t.elapsed())
        })
        .await;
        // What the hop to the blocking pool and back cost, beyond the decision itself.
        let hop = started.elapsed().saturating_sub(decide_time);
        self.pipeline
            .metrics()
            .observe_stage(Stage::BlockingPool, hop);
        tracing::debug!(blocking_pool_us = micros(hop), "decision returned");
        // The pipeline checked the leases again after its append, and the proxy relies on
        // that (`rechecks_after_append`) to forward a lone allowed call without another check.
        // The tenant's state is checked again at the same point: a call allowed on a state
        // that was replaced, disabled or removed while it was decided is stopped with a
        // follow-up deny naming its allow, as `recheck_allowed` stops it.
        if d.decision.is_allow() && self.check_in_force().is_err() {
            let (chain, call) = (chain.clone(), call.clone());
            let stop = on_blocking_pool(&self.pipeline, move |p| {
                stop_replaced(p, &chain, &call, d.decision_id, now)
            })
            .await;
            return auth_decision(stop);
        }
        auth_decision(d)
    }

    /// `Pipeline::decide_with` re-checks after the append (ADR-0037 section 11).
    fn rechecks_after_append(&self) -> bool {
        true
    }

    async fn recheck_allowed(
        &self,
        chain: &DelegationChain,
        allowed: &[(ToolCall, Uuid)],
        now: OffsetDateTime,
    ) -> Result<(), Vec<AuthDecision>> {
        let (chain, allowed) = (chain.clone(), allowed.to_vec());
        // Calls allowed on a tenant's state that was replaced since are not forwarded: each
        // gets a follow-up deny record naming its allow, as for a lease that is no longer
        // live. The results of calls already forwarded are still recorded
        // (`record_result`), to the chain they were decided in.
        if self.check_in_force().is_err() {
            let stops = on_blocking_pool(&self.pipeline, move |p| {
                p.stop_all_allowed(&chain, &allowed, TENANT_CHANGED, STATE_REPLACED, now)
            })
            .await;
            return Err(stops.into_iter().map(auth_decision).collect());
        }
        on_blocking_pool(&self.pipeline, move |p| {
            p.recheck_allowed(&chain, &allowed, now)
        })
        .await
        .map_err(|stops| stops.into_iter().map(auth_decision).collect())
    }

    async fn room_to_record(&self) -> Option<attenuo_proxy::Room> {
        self.pipeline.room_to_record().await
    }

    async fn stop_allowed(
        &self,
        chain: &DelegationChain,
        allowed: &[(ToolCall, Uuid)],
        reason: &'static str,
        why: &'static str,
        now: OffsetDateTime,
    ) -> Vec<AuthDecision> {
        let (chain, allowed) = (chain.clone(), allowed.to_vec());
        on_blocking_pool(&self.pipeline, move |p| {
            p.stop_all_allowed(&chain, &allowed, reason, why, now)
        })
        .await
        .into_iter()
        .map(auth_decision)
        .collect()
    }

    async fn record_result(
        &self,
        call: &ResultCall,
        decision_id: Uuid,
        result: &Arc<Value>,
        is_error: bool,
        now: OffsetDateTime,
    ) -> Result<(), String> {
        // The digest and the fingerprints take a core for as long as the result is long, so
        // they are worked out on the thread that writes the record, in a turn of the tenant's.
        let (call, result) = (call.clone(), Arc::clone(result));
        record_on_blocking_pool(&self.pipeline, move |p| {
            let (digest, spans) = p.in_turn_to_the_end(&result, || {
                let label = p.output_label_of(&call.server, &call.tool);
                (result_digest(&result), spans_of(label, &result))
            });
            let digest = digest.map_err(|e| {
                tracing::error!(error = %e, "result has no canonical form; withholding it");
                REASON_LABEL_ERROR.to_string()
            })?;
            p.record_result(&call, decision_id, digest, &spans, is_error, now)
        })
        .await
        .map(|_| ())
    }

    async fn record_upstream_message(
        &self,
        message: &ResultCall,
        value: &Arc<Value>,
        now: OffsetDateTime,
    ) -> Result<(), String> {
        // The name it is recorded, labelled and counted under.
        let message = self.pipeline.bounded_message(message);
        // A trusted method records nothing and uses none of the budget: no digest or
        // fingerprints to work out.
        if self
            .pipeline
            .message_label_of(&message.server, &message.tool)
            == OutputLabel::Trusted
        {
            return Ok(());
        }
        // The run's budget of recorded messages for this upstream. Past it the message is
        // withheld, never relayed unrecorded; one record per run, upstream and minute says so.
        if let (Some((limits, tables)), Some(chain_id)) =
            (&self.limits, message.chain.chain_id.as_deref())
        {
            let verdict =
                limits.admit_upstream_message(tables, chain_id, &message.server, self.clock.now());
            if let crate::limits::MessageBudget::Withhold { first } = verdict {
                self.pipeline.metrics().upstream_message_withheld();
                if first {
                    let withheld = message.clone();
                    let at = self.clock.now_utc();
                    // Best effort: the message is withheld whether or not this is written.
                    on_blocking_pool(&self.pipeline, move |p| {
                        p.record_upstream_messages_withheld(&withheld, at)
                    })
                    .await;
                }
                return Err(attenuo_core::REASON_UPSTREAM_MESSAGES_WITHHELD.to_string());
            }
        }
        let value = Arc::clone(value);
        record_on_blocking_pool(&self.pipeline, move |p| {
            // As for a result.
            let (digest, spans) =
                p.in_turn_to_the_end(&value, || (result_digest(&value), fingerprints(&value)));
            let digest = digest.map_err(|e| {
                tracing::error!(error = %e, "upstream message has no canonical form; withholding it");
                REASON_LABEL_ERROR.to_string()
            })?;
            p.record_upstream_message(&message, digest, &spans, now)
        })
        .await
        .map(|_| ())
    }

    fn observe_tool_hints(
        &self,
        server: &str,
        tool: &str,
        read_only_hint: Option<bool>,
        destructive_hint: Option<bool>,
    ) {
        // The narrowing is shared by every engine a reload builds from this one, so importing
        // into the snapshot holds for the engine in force whatever is swapped in meanwhile.
        let engine = self.pipeline.policy_snapshot();
        if engine.import_annotations(server, tool, read_only_hint, destructive_hint) {
            // Server and tool come from the upstream: Debug-format them (SR-18).
            tracing::info!(
                server = ?server,
                tool = ?tool,
                read_only_hint = ?read_only_hint,
                destructive_hint = ?destructive_hint,
                "tool annotations narrowed a catalog entry"
            );
        }
    }

    async fn screen_tools(
        &self,
        chain: &DelegationChain,
        server: &str,
        tools: &[String],
    ) -> Vec<bool> {
        let (chain, server, tools) = (chain.clone(), server.to_owned(), tools.to_vec());
        // Cedar runs on the blocking pool, as for a decision.
        on_blocking_pool(&self.pipeline, move |p| {
            p.screen_tools(&chain, &server, &tools)
        })
        .await
    }

    fn subject_log(&self) -> &attenuo_proxy::SubjectLog {
        self.pipeline.subject_log()
    }

    fn knows_tool(&self, server: &str, tool: &str) -> bool {
        self.pipeline
            .policy_snapshot()
            .catalog()
            .contains(server, tool)
    }

    async fn record_rejection(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        reason: &str,
        now: OffsetDateTime,
    ) -> Uuid {
        let (chain, call, reason) = (chain.clone(), call.clone(), reason.to_string());
        on_blocking_pool(&self.pipeline, move |p| {
            p.record_rejection(&chain, &call, &reason, now)
        })
        .await
    }

    async fn record_rejection_checked(
        &self,
        chain: &DelegationChain,
        call: &ToolCall,
        reason: &str,
        now: OffsetDateTime,
    ) -> Option<Uuid> {
        let (chain, call, reason) = (chain.clone(), call.clone(), reason.to_string());
        on_blocking_pool(&self.pipeline, move |p| {
            p.record_rejection_checked(&chain, &call, &reason, now)
        })
        .await
    }

    async fn record_session(
        &self,
        chain: &DelegationChain,
        server: &str,
        session_digest: &str,
        now: OffsetDateTime,
    ) {
        let (chain, server, session) = (
            chain.clone(),
            server.to_string(),
            session_digest.to_string(),
        );
        on_blocking_pool(&self.pipeline, move |p| {
            p.record_session(&chain, &server, &session, now)
        })
        .await
    }

    fn trace(&self) -> Option<&dyn attenuo_proxy::TraceHook> {
        self.trace
            .as_deref()
            .map(|t| t as &dyn attenuo_proxy::TraceHook)
    }

    fn observe_stage(&self, stage: Stage, elapsed: Duration) {
        self.pipeline.metrics().observe_stage(stage, elapsed);
    }

    fn observe_stream_end(&self, cause: attenuo_proxy::StreamEndCause) {
        self.pipeline.metrics().stream_ended(cause);
    }

    fn observe_record_suppressed(&self, tool: &'static str, reason: attenuo_proxy::StreamEndCause) {
        self.pipeline.metrics().record_suppressed(tool, reason);
    }

    fn observe_upstream_credential_echo(&self) {
        self.pipeline.metrics().upstream_credential_echo();
    }

    fn observe_dropped_responses(&self, on: attenuo_proxy::DroppedResponsesOn, n: usize) {
        self.pipeline.metrics().responses_dropped(on, n);
    }

    fn observe_upstream_request_refused(&self, kind: attenuo_proxy::UpstreamRequestKind) {
        self.pipeline.metrics().upstream_request_refused(kind);
    }

    fn observe_malformed_messages(&self, n: usize) {
        self.pipeline.metrics().malformed_messages(n);
    }
}

/// What the index takes of `result`, whose tool is labelled `label` now. Nothing of a trusted one,
/// and it says so: the label is read again when the result is recorded, and if a reload has made
/// the tool untrusted by then, the run has read a result that is not in its index.
pub(super) fn spans_of(label: OutputLabel, result: &Value) -> TakenFingerprints {
    match label {
        OutputLabel::Untrusted => fingerprints(result),
        OutputLabel::Trusted => TakenFingerprints {
            list: Vec::new(),
            cut: true,
        },
    }
}

/// What the proxy is told of a pipeline decision.
fn auth_decision(d: super::PipelineDecision) -> AuthDecision {
    AuthDecision {
        decision: d.decision,
        reason: d.reason,
        decision_id: d.decision_id,
        approval: d.approval,
        declined: d.declined,
        limit: d.limit.as_ref().map(LimitHit::to_json),
        untrusted_args: (!d.untrusted_args.is_empty())
            .then(|| untrusted_args_json(&d.untrusted_args)),
        untrusted_args_left_out: d.untrusted_args_left_out,
        index_incomplete: d.index_incomplete,
        usage: d.usage.as_ref().map(usage_json),
    }
}

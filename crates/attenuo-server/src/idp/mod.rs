//! Hop-0 intake: turning a verified user credential from a trusted identity provider into a
//! root delegation token (RFC-0001 §4, property P1).
//!
//! Two credential types are accepted at `POST /token` (RFC 8693 token exchange):
//!
//! | `subject_token_type` | Credential | `aud` must be |
//! |---|---|---|
//! | `urn:ietf:params:oauth:token-type:id_token` | OIDC ID token | `[[idps]] audience` |
//! | `urn:ietf:params:oauth:token-type:id-jag` | ID-JAG (draft-ietf-oauth-identity-assertion-authz-grant, checked against -06), header `typ` = `oauth-id-jag+jwt` (or `application/oauth-id-jag+jwt`) | `[issuer] issuer` |
//!
//! An ID-JAG may also be presented as the draft describes it, with
//! `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` and `assertion=<ID-JAG>`.
//!
//! Nothing here is specific to one IdP: any issuer that publishes a JWKS (directly or through
//! OIDC discovery) and signs with RS256, ES256 or EdDSA can be listed in `[[idps]]`.
//!
//! # Verification ([`IdpRegistry::verify`])
//!
//! 1. Header and payload decode; a header with `crit` is refused (`malformed_token`; RFC 7515
//!    section 4.1.11: this server understands no extension); the header `typ` is checked: an ID-JAG must say
//!    `oauth-id-jag+jwt` (case-insensitive, with or without `application/`, RFC 7515
//!    §4.1.9); an ID token must not carry any other explicit `…+jwt` type (RFC 8725 §3.11),
//!    so an access token or an ID-JAG cannot be replayed as an ID token.
//! 2. The unverified `iss` selects the `[[idps]]` entry; unknown issuers are rejected before
//!    any network call. At hop 0, a credential of a kind the entry's `credentials` does not
//!    list is refused at the same step (`credential_type_not_accepted`, SR-122), so before any
//!    network call too, and before the credential could be used up.
//! 3. `alg` must be in that IdP's `allowed_algs` (asymmetric only).
//! 4. The key is looked up by `kid` in the IdP's cached JWKS ([`jwks::JwksCache`]), refetching
//!    once on an unknown `kid`.
//! 5. Signature, then what the payload says the credential is ([`check_payload_kind`]): one with an
//!    `events` member, and an ID token whose `token_use` or `typ` claim names another kind, are
//!    refused (`typ_mismatch`). Then `iss` (exact), `aud` (string or array containing the expected
//!    value), `exp` (required), `iat` (required, not in the future), `nbf` (optional), all with
//!    `clock_skew_seconds` of leeway, then `sub` (required, non-empty, and within the rules of
//!    [`check_subject`]: at most 255 bytes, no control or invisible formatting character, no white
//!    space at either end; `invalid_subject` otherwise).
//! 6. For an ID-JAG only: `aud` must be a string or a one-element array, and with
//!    `[[idps]] tenant` set, `tenant` must equal it (draft -06 §4.4.1).
//! 7. For an ID token only: every claim that `[[idps]] id_token_required_claims` lists is
//!    present and not null (`missing_claim`).
//!
//! The intake handler then reads the ID-JAG's own claims ([`claims::map_id_jag`]: `client_id`
//! and `jti` required, and a `cnf` with exactly one of `jkt` and `x5t#S256` if bound,
//! `credential_cnf_unsupported` otherwise). For `cnf.jkt` it requires a DPoP proof by that key
//! on the request (`credential_pop_required`, `credential_pop_mismatch`; draft -04 §9.8.1.2,
//! -06 §4.4.1). For `cnf.x5t#S256` it requires that the agent authenticated with that TLS
//! client certificate and that the root token is bound to it (`credential_cert_required`,
//! `credential_cert_mismatch`; -06 §9.11.2, RFC 8705 §3,
//! [ADR-0025](../../docs/decisions/0025-id-jag-certificate-binding.md)).
//!
//! `nonce` is ignored: it binds an ID token to the browser session that requested it, and the
//! agent presenting the token here is not that session. Replay is bounded instead by requiring
//! the agent's own client credentials, by the root grants, and by using each credential once:
//! a second presentation of the same (`iss`, `jti`), or of the same credential when it has no
//! `jti`, is refused with `replayed` ([`crate::replay`]). The root token issued from a
//! credential never outlives the credential's `exp`.
//!
//! # Errors
//!
//! Every rejection has a stable `error_description` sub-code ([`IntakeError::description`]),
//! with the OAuth `error` code `invalid_grant` (400) except `jwks_unavailable`, which is
//! `temporarily_unavailable` (503). An `invalid_grant` carries the sub-code as `detail` too,
//! except `invalid_subject`, whose `detail` names the rule the `sub` breaks (fixed text, never
//! the `sub`); the verifier's message (issuer, audience, `kid`, client ids) is logged at debug
//! level and never returned (SR-17).

pub(crate) mod ceiling;
pub(crate) mod claims;
pub(crate) mod intake;
pub(crate) mod jwks;
pub(crate) mod wag;

use std::str::FromStr;
use std::time::Duration;

use attenuo_token::jose::typ_is;
pub(crate) use attenuo_token::subject::check_subject;
use axum::http::StatusCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{Algorithm, Validation};
use serde_json::{Map, Value};
use time::OffsetDateTime;

use crate::config::{IdpConfig, IdpCredential};
use crate::error::ApiError;
use crate::replay::{KeyDigest, Marker, UsedAt};
use jwks::{JwksCache, JwksError};

/// RFC 8693 §3 token type of an OIDC ID token.
pub(crate) const ID_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:id_token";
/// Token type of an ID-JAG (draft-ietf-oauth-identity-assertion-authz-grant).
pub(crate) const ID_JAG_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:id-jag";
/// Header `typ` of an ID-JAG.
pub(crate) const ID_JAG_TYP: &str = "oauth-id-jag+jwt";
/// RFC 7523 grant type, the draft's way of presenting an ID-JAG.
pub(crate) const JWT_BEARER_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// Timeout for discovery and JWKS requests.
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Which credential is being verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    IdToken,
    IdJag,
}

impl CredentialKind {
    /// Short name used in audit arguments and logs.
    pub fn as_str(self) -> &'static str {
        match self {
            CredentialKind::IdToken => "id_token",
            CredentialKind::IdJag => "id-jag",
        }
    }

    /// The `[[idps]] credentials` name of this kind.
    fn config(self) -> IdpCredential {
        match self {
            CredentialKind::IdToken => IdpCredential::IdToken,
            CredentialKind::IdJag => IdpCredential::IdJag,
        }
    }
}

/// A rejected user credential.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IntakeError {
    #[error("credential is not a well-formed JWT: {0}")]
    Malformed(String),
    /// A header with `crit` (RFC 7515 section 4.1.11): this server understands no extension.
    /// Its sub-code is `malformed_token`, as for any other malformed credential.
    #[error("credential is not a well-formed JWT: {0}")]
    CritHeader(&'static str),
    #[error("algorithm `{0}` is not allowed for this issuer")]
    UnsupportedAlg(String),
    #[error("JWT typ {0:?} does not match the subject_token_type")]
    TypMismatch(Option<String>),
    /// The payload says the credential is of another kind ([`check_payload_kind`]). Its sub-code
    /// is `typ_mismatch`, as for a header `typ` that says so.
    #[error("the credential's `{0}` claim says it is another kind of token")]
    ClaimsNameAnotherKind(&'static str),
    #[error("issuer `{0}` is not a trusted [[idps]] entry")]
    UntrustedIssuer(String),
    #[error("the [[idps]] entry of `{issuer}` does not accept {kind} credentials (credentials)")]
    KindNotAccepted { issuer: String, kind: &'static str },
    #[error("token has no kid and the issuer has several keys")]
    MissingKid,
    #[error("no key with this kid at the issuer")]
    UnknownKid,
    #[error("signature verification failed: {0}")]
    BadSignature(String),
    #[error("aud does not contain `{0}`")]
    AudienceMismatch(String),
    #[error("token expired")]
    Expired,
    #[error("token is not valid yet (iat or nbf in the future)")]
    NotYetValid,
    #[error("required claim `{0}` is missing or has the wrong type")]
    MissingClaim(&'static str),
    /// An ID token without a claim its entry's `id_token_required_claims` lists. Its sub-code is
    /// `missing_claim`.
    #[error("claim `{0}` (id_token_required_claims) is missing or null")]
    MissingRequiredClaim(String),
    #[error("the credential was not issued to client `{0}`: aud/azp name another client")]
    CredentialAudienceMismatch(String),
    #[error("ID-JAG client_id `{assertion}` does not match the authenticated client `{client}`")]
    ClientIdMismatch { assertion: String, client: String },
    #[error("ID-JAG tenant {0:?} is not the [[idps]] tenant")]
    TenantMismatch(Option<String>),
    #[error("proof of possession required: {0}")]
    PopRequired(String),
    #[error("the DPoP proof's key is not the key the ID-JAG is bound to (cnf.jkt)")]
    PopMismatch,
    /// The ID-JAG's `cnf` is one this server cannot check: two bindings, a member it does not
    /// know, or an `x5t#S256` that is not a base64url SHA-256.
    #[error("unsupported confirmation method: {0}")]
    CnfUnsupported(&'static str),
    /// The ID-JAG is bound to a TLS client certificate (`cnf.x5t#S256`) and the agent did not
    /// authenticate with a verified client certificate on this request, or the server does not
    /// bind its tokens to certificates.
    #[error("the ID-JAG is bound to a TLS client certificate: {0}")]
    CertRequired(&'static str),
    /// The agent authenticated with another certificate than the one the ID-JAG is bound to.
    #[error(
        "the agent's TLS client certificate is not the one the ID-JAG is bound to (cnf.x5t#S256)"
    )]
    CertMismatch,
    /// The keys of `issuer` (a configured `[[idps]]` or `[[wag_issuers]]` issuer) cannot be
    /// fetched.
    #[error("cannot fetch the issuer's keys: {detail}")]
    JwksUnavailable { issuer: String, detail: String },
    /// A WAG whose `iss` (and tenant claim) matches no `[[wag_issuers]]` entry.
    #[error("issuer `{0}` is not a trusted [[wag_issuers]] entry")]
    WagUntrustedIssuer(String),
    /// A WAG whose `exp - iat` is over its entry's `max_assertion_lifetime_seconds`.
    #[error("the WAG's lifetime (exp - iat) is {lifetime} s, over the entry's {max} s")]
    WagLifetimeTooLong { lifetime: i64, max: u64 },
    /// A WAG whose `sub` is empty, too long, or holds a control character.
    #[error("the WAG's sub is not usable: {0}")]
    WagSubjectInvalid(&'static str),
    /// An ID token or ID-JAG whose `sub` breaks a rule of [`check_subject`].
    #[error("the credential's sub is not usable: {0}")]
    SubjectInvalid(&'static str),
    /// A WAG with a `cnf` claim: the draft defines no binding, and one must never be dropped.
    #[error("the WAG has a cnf claim, which this server does not accept")]
    WagCnfUnsupported,
    /// A WAG with a `scope` claim to an entry without `[wag_issuers.scopes]`: the grant's own
    /// limit must never be ignored.
    #[error("the WAG has a scope claim, and its [[wag_issuers]] entry maps no scopes")]
    WagScopeUnsupported,
    /// A WAG whose `scope` claim is not a string of scopes separated by single spaces.
    #[error("the WAG's scope claim is not a list of scopes separated by single spaces")]
    WagScopeInvalid,
    /// A WAG whose `scope` claim names a scope its entry's `[wag_issuers.scopes]` does not map.
    #[error("the WAG's scope claim names a scope its [[wag_issuers]] entry does not map")]
    WagScopeUnmapped,
    /// A WAG whose `exp` is not after its `iat`.
    #[error("the WAG's exp is not after its iat")]
    WagLifetimeInvalid,
}

impl IntakeError {
    /// The stable `error_description` sub-code.
    pub fn description(&self) -> &'static str {
        match self {
            IntakeError::Malformed(_) | IntakeError::CritHeader(_) => "malformed_token",
            IntakeError::UnsupportedAlg(_) => "unsupported_alg",
            IntakeError::TypMismatch(_) | IntakeError::ClaimsNameAnotherKind(_) => "typ_mismatch",
            IntakeError::UntrustedIssuer(_) => "untrusted_issuer",
            IntakeError::KindNotAccepted { .. } => "credential_type_not_accepted",
            IntakeError::MissingKid => "missing_kid",
            IntakeError::UnknownKid => "unknown_kid",
            IntakeError::BadSignature(_) => "bad_signature",
            IntakeError::AudienceMismatch(_) => "audience_mismatch",
            IntakeError::Expired => "expired",
            IntakeError::NotYetValid => "not_yet_valid",
            IntakeError::MissingClaim(_) | IntakeError::MissingRequiredClaim(_) => "missing_claim",
            IntakeError::CredentialAudienceMismatch(_) => "credential_audience_mismatch",
            IntakeError::ClientIdMismatch { .. } => "client_id_mismatch",
            IntakeError::TenantMismatch(_) => "tenant_mismatch",
            IntakeError::PopRequired(_) => "credential_pop_required",
            IntakeError::PopMismatch => "credential_pop_mismatch",
            IntakeError::CnfUnsupported(_) => "credential_cnf_unsupported",
            IntakeError::CertRequired(_) => "credential_cert_required",
            IntakeError::CertMismatch => "credential_cert_mismatch",
            IntakeError::JwksUnavailable { .. } => "jwks_unavailable",
            IntakeError::WagUntrustedIssuer(_) => "untrusted_issuer",
            IntakeError::WagLifetimeTooLong { .. } => "wag_lifetime_too_long",
            IntakeError::WagSubjectInvalid(_) => "wag_subject_invalid",
            IntakeError::SubjectInvalid(_) => crate::error::INVALID_SUBJECT,
            IntakeError::WagCnfUnsupported => "wag_cnf_unsupported",
            IntakeError::WagScopeUnsupported => "wag_scope_unsupported",
            IntakeError::WagScopeInvalid => "wag_scope_invalid",
            IntakeError::WagScopeUnmapped => "wag_scope_unmapped",
            IntakeError::WagLifetimeInvalid => "wag_lifetime_invalid",
        }
    }
}

impl From<IntakeError> for ApiError {
    fn from(e: IntakeError) -> Self {
        let d = e.description();
        match e {
            // The fetch error names the JWKS URL and the transport failure: log it, do not
            // return it (SR-17).
            IntakeError::JwksUnavailable { issuer, detail } => {
                jwks_unavailable_line(&JWKS_LOG, std::time::Instant::now(), &issuer, &detail);
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    "the identity provider's keys cannot be fetched; try again later",
                )
            }
            // A scope of the WAG that its entry does not map is a refused scope (draft -02 §7).
            IntakeError::WagScopeUnmapped => ApiError::bad_request("invalid_scope", d),
            // The rule the `sub` breaks is fixed text; the `sub` itself is not echoed.
            IntakeError::SubjectInvalid(_) => {
                tracing::debug!(reason = d, detail = ?e.to_string(), "IdP credential refused");
                ApiError::bad_request("invalid_grant", e.to_string())
            }
            // The verifier's text names the issuer, the expected audience, the client ids and
            // the signature library's complaint: log it at debug level and return only the
            // stable sub-code, as `detail` and `error_description` (SR-17).
            _ => {
                tracing::debug!(reason = d, detail = ?e.to_string(), "IdP credential refused");
                ApiError::bad_request("invalid_grant", d)
            }
        }
        .with_description(d)
    }
}

/// The bound on the `IdP JWKS unavailable` lines ([`jwks_unavailable_line`]).
static JWKS_LOG: attenuo_core::log_limit::LogLimit =
    attenuo_core::log_limit::LogLimit::new(std::time::Duration::from_secs(60));

/// Log that the keys of `issuer` could not be fetched, for one request: at the caller's pace
/// while the provider is down, so a `warn` line per issuer and minute (with `suppressed`, the
/// lines left out since), and the rest at `debug`. Each issuer has its own window: a second
/// provider's outage in the same minute writes its own line. The issuers are those of the
/// configuration, so the keys are few.
fn jwks_unavailable_line(
    limit: &attenuo_core::log_limit::LogLimit,
    now: std::time::Instant,
    issuer: &str,
    detail: &str,
) {
    match limit.allow_at(issuer, now) {
        Some(suppressed) => {
            tracing::warn!(issuer = ?issuer, detail = ?detail, suppressed, "IdP JWKS unavailable");
        }
        None => tracing::debug!(issuer = ?issuer, detail = ?detail, "IdP JWKS unavailable"),
    }
}

impl IntakeError {
    /// The refusal for `e`, an error fetching or choosing a key of the configured `issuer`.
    pub(crate) fn from_keys(e: JwksError, issuer: &str) -> Self {
        match e {
            JwksError::Unavailable(detail) => IntakeError::JwksUnavailable {
                issuer: issuer.to_owned(),
                detail,
            },
            JwksError::UnknownKid => IntakeError::UnknownKid,
            JwksError::MissingKid => IntakeError::MissingKid,
            JwksError::AlgMismatch { .. } => IntakeError::UnsupportedAlg(e.to_string()),
        }
    }
}

/// A credential whose signature and standard claims have been checked.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedAssertion {
    pub kind: CredentialKind,
    /// `iss`, equal to the matching `[[idps]] issuer`.
    pub issuer: String,
    /// `sub`.
    pub subject: String,
    /// The whole verified payload.
    pub claims: Map<String, Value>,
    /// `[[idps]] attribute_claims` of the issuer.
    pub attribute_claims: Vec<String>,
    /// `exp`, unix seconds.
    pub expires_at: i64,
    /// `[[idps]] clock_skew_seconds` of the issuer: the credential is accepted until
    /// `expires_at` plus this.
    pub clock_skew_seconds: u64,
    /// The key that verified the signature.
    pub(crate) key: KeyDigest,
}

impl VerifiedAssertion {
    /// The markers with which the credential is used once at `at`, all recorded together
    /// (`crate::replay`): an ID-JAG names one tenant's issuer URL as its audience and has one;
    /// an ID token may be valid at two tenants and has a second one with tenancy on.
    pub(crate) fn markers(&self, credential: &str, at: UsedAt<'_>) -> Vec<Marker> {
        let jti = self.claims.get("jti").and_then(Value::as_str);
        let used = crate::replay::Credential {
            kind: "idp",
            issuer: &self.issuer,
            jti: jti.filter(|j| !j.is_empty()),
            jws: credential,
            key: self.key,
            expires_at: self.expires_at,
            clock_skew_seconds: self.clock_skew_seconds,
        };
        match self.kind {
            CredentialKind::IdToken => used.markers_at(at),
            CredentialKind::IdJag => vec![used.marker_at(at.tenant)],
        }
    }
}

struct TrustedIdp {
    config: IdpConfig,
    algs: Vec<Algorithm>,
    jwks: JwksCache,
    /// `[idps.id_jag_ceiling]`, checked.
    ceiling: Option<ceiling::IdJagCeiling>,
}

/// The configured `[[idps]]`, each with its key cache.
pub struct IdpRegistry {
    idps: Vec<TrustedIdp>,
    /// `[issuer] issuer`: the `aud` an ID-JAG must carry.
    our_issuer: String,
}

impl IdpRegistry {
    /// The tenant each entry's key cache fetches under (`None`: the platform's), in order.
    pub(crate) fn bound_to(&self) -> Vec<Option<&str>> {
        self.idps.iter().map(|i| i.jwks.bound_to()).collect()
    }

    /// Validate the `[[idps]]` entries and build their key caches. Logs each entry and its
    /// warnings.
    pub fn from_config(idps: &[IdpConfig], our_issuer: &str) -> anyhow::Result<Self> {
        Self::load(idps, our_issuer, false)
    }

    /// [`from_config`](Self::from_config), which logs nothing when `quiet`: the caller then
    /// logs the warnings itself where it needs them ([`log_warnings`]).
    pub(crate) fn load(idps: &[IdpConfig], our_issuer: &str, quiet: bool) -> anyhow::Result<Self> {
        // One client for every entry without `ca_pem_path` and one for each such file, so its
        // extra roots are trusted for the fetches of the entries that name it and no other.
        let mut clients = jwks::EntryClients::new(FETCH_TIMEOUT);
        let mut out: Vec<TrustedIdp> = Vec::with_capacity(idps.len());
        let mut issuers = std::collections::BTreeSet::new();
        for cfg in idps {
            if cfg.issuer.is_empty() {
                anyhow::bail!("[[idps]]: issuer must not be empty");
            }
            // How the messages name the entry: an issuer can be a URL with user info.
            let shown = jwks::url_for_log(&cfg.issuer);
            if !quiet {
                log_warnings_of(None, cfg);
            }
            if !issuers.insert(cfg.issuer.as_str()) {
                anyhow::bail!("[[idps]]: issuer `{shown}` is listed twice");
            }
            if cfg.allowed_algs.is_empty() {
                anyhow::bail!("[[idps]] `{shown}`: allowed_algs is empty");
            }
            let algs = cfg
                .allowed_algs
                .iter()
                .map(|a| parse_asymmetric_alg(a))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| anyhow::anyhow!("[[idps]] `{shown}`: {e}"))?;
            // An empty tenant would look set and could match no real ID-JAG (or one with an
            // empty `tenant` claim): a mistake in the file, so refuse it at startup.
            if cfg.tenant.as_deref().is_some_and(|t| t.trim().is_empty()) {
                anyhow::bail!(
                    "[[idps]] `{shown}`: tenant is empty; remove the line or name a tenant"
                );
            }
            let ceiling = cfg
                .id_jag_ceiling
                .as_ref()
                .map(ceiling::IdJagCeiling::from_config)
                .transpose()
                .map_err(|e| anyhow::anyhow!("[[idps]] `{shown}`: {e}"))?;
            // A name that is not a kind was refused by the parser; an empty list would refuse
            // every credential of this issuer, which is a mistake in the file (SR-122).
            if cfg.credentials.is_empty() {
                anyhow::bail!(
                    "[[idps]] `{shown}`: credentials is empty; list \"id_token\", \"id-jag\" or both, \
                     or remove the line to accept both"
                );
            }
            check_required_claims(&cfg.id_token_required_claims).map_err(|e| {
                anyhow::anyhow!(
                    "[[idps]] `{}`: id_token_required_claims {e}",
                    jwks::url_for_log(&cfg.issuer)
                )
            })?;
            if cfg.jwks_ttl_seconds == 0 {
                anyhow::bail!("[[idps]] `{shown}`: jwks_ttl_seconds must be positive");
            }
            // S-8: the key source is https (or http on loopback). Without jwks_url the keys
            // are found by discovery at the issuer, so the issuer is the URL checked.
            let (key, source) = match &cfg.jwks_url {
                Some(u) => ("jwks_url", u.as_str()),
                None => (
                    "issuer (used for discovery, no jwks_url)",
                    cfg.issuer.as_str(),
                ),
            };
            jwks::check_fetch_url(source).map_err(|e| {
                anyhow::anyhow!(
                    "[[idps]] `{shown}`: {key} {:?}: {e}",
                    jwks::url_for_log(source)
                )
            })?;
            let (client, _) = clients
                .client(cfg.ca_pem_path.as_deref())
                .map_err(|e| anyhow::anyhow!("[[idps]] `{shown}`: {e}"))?;
            let jwks = JwksCache::new(
                client,
                cfg.issuer.clone(),
                cfg.jwks_url.clone(),
                Duration::from_secs(cfg.jwks_ttl_seconds),
            );
            if !quiet {
                tracing::info!(issuer = %shown, algs = ?cfg.allowed_algs, "trusted IdP");
            }
            out.push(TrustedIdp {
                config: cfg.clone(),
                algs,
                jwks,
                ceiling,
            });
        }
        Ok(Self {
            idps: out,
            our_issuer: our_issuer.to_owned(),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.idps.is_empty()
    }

    /// The `issuer` of each entry, in order.
    pub(crate) fn issuers(&self) -> impl Iterator<Item = &str> {
        self.idps.iter().map(|i| i.config.issuer.as_str())
    }

    /// The `[idps.id_jag_ceiling]` of the IdP `issuer`, when it has one.
    pub(crate) fn id_jag_ceiling(&self, issuer: &str) -> Option<&ceiling::IdJagCeiling> {
        self.idps
            .iter()
            .find(|i| i.config.issuer == issuer)?
            .ceiling
            .as_ref()
    }

    /// The `aud` an ID token must name when presented by `agent` at the IdP `issuer`: the
    /// `client_ids` entry, else the agent id.
    pub fn expected_client_id(&self, issuer: &str, agent: &str) -> Option<String> {
        let idp = self.idps.iter().find(|i| i.config.issuer == issuer)?;
        Some(client_id_for(&idp.config, agent))
    }

    /// Verify `token` as a credential of `kind` presented by `agent` at `now`. See the module
    /// docs for the order.
    pub async fn verify(
        &self,
        token: &str,
        kind: CredentialKind,
        agent: &str,
        now: OffsetDateTime,
    ) -> Result<VerifiedAssertion, IntakeError> {
        self.verify_for(token, kind, ClientId::Agent(agent), Purpose::Intake, now)
            .await
    }

    /// Verify an OIDC ID token for an approval (ADR-0009): the same checks as hop-0 intake,
    /// with `aud` (and `azp`) bound to `client_id` when given, else to the client id intake
    /// expects for `agent` (the run's root agent).
    pub async fn verify_approval(
        &self,
        token: &str,
        client_id: Option<&str>,
        agent: &str,
        now: OffsetDateTime,
    ) -> Result<VerifiedAssertion, IntakeError> {
        let client = match client_id {
            Some(c) => ClientId::Fixed(c),
            None => ClientId::Agent(agent),
        };
        self.verify_for(
            token,
            CredentialKind::IdToken,
            client,
            Purpose::Approval,
            now,
        )
        .await
    }

    async fn verify_for(
        &self,
        token: &str,
        kind: CredentialKind,
        client: ClientId<'_>,
        purpose: Purpose,
        now: OffsetDateTime,
    ) -> Result<VerifiedAssertion, IntakeError> {
        let (header, payload) = peek(token)?;
        attenuo_token::jose::check_crit(&header).map_err(IntakeError::CritHeader)?;

        let typ = header.get("typ").and_then(Value::as_str);
        let typ_ok = match kind {
            CredentialKind::IdJag => typ.is_some_and(|t| typ_is(t, ID_JAG_TYP)),
            CredentialKind::IdToken => {
                !typ.is_some_and(|t| t.to_ascii_lowercase().ends_with("+jwt"))
            }
        };
        if !typ_ok {
            return Err(IntakeError::TypMismatch(typ.map(str::to_owned)));
        }

        let iss = payload
            .get("iss")
            .and_then(Value::as_str)
            .ok_or(IntakeError::MissingClaim("iss"))?;
        let idp = self
            .idps
            .iter()
            .find(|i| i.config.issuer == iss)
            .ok_or_else(|| IntakeError::UntrustedIssuer(iss.to_owned()))?;
        // SR-122: at hop 0, the entry names the credentials it accepts. Refused at the step
        // that refuses an unknown issuer, before any key fetch, so a refusal costs the same
        // for both and nothing about this credential has been checked or recorded. Approval ID
        // tokens are not hop-0 credentials and are not affected.
        if purpose == Purpose::Intake && !idp.config.credentials.contains(&kind.config()) {
            return Err(IntakeError::KindNotAccepted {
                issuer: idp.config.issuer.clone(),
                kind: kind.as_str(),
            });
        }

        let alg_name = header.get("alg").and_then(Value::as_str).unwrap_or("");
        let alg = Algorithm::from_str(alg_name)
            .ok()
            .filter(|a| idp.algs.contains(a))
            .ok_or_else(|| IntakeError::UnsupportedAlg(alg_name.to_owned()))?;
        let kid = header.get("kid").and_then(Value::as_str);
        let key = idp
            .jwks
            .key_for(kid, alg)
            .await
            .map_err(|e| IntakeError::from_keys(e, &idp.config.issuer))?;

        let mut validation = Validation::new(alg);
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();
        let claims = jsonwebtoken::decode::<Map<String, Value>>(token, &key, &validation)
            .map_err(|e| match e.kind() {
                jsonwebtoken::errors::ErrorKind::InvalidSignature => {
                    IntakeError::BadSignature("signature does not match".into())
                }
                _ => IntakeError::BadSignature(e.to_string()),
            })?
            .claims;

        check_payload_kind(kind, &claims)?;

        // SR-37: an ID token is for one client, and the presenter must be that client. The
        // check comes before the other claims' so its sub-code is the one a
        // replayed-by-another-agent token gets.
        let client_id = match client {
            ClientId::Agent(agent) => client_id_for(&idp.config, agent),
            ClientId::Fixed(c) => c.to_owned(),
        };
        let expected_aud = match kind {
            CredentialKind::IdToken => {
                check_bound_to_agent(&claims, &client_id)?;
                client_id.as_str()
            }
            CredentialKind::IdJag => self.our_issuer.as_str(),
        };
        let subject = check_claims(
            &claims,
            &idp.config.issuer,
            expected_aud,
            now,
            idp.config.clock_skew_seconds,
        )?;
        // The rules a WAG's `sub` follows (`check_subject`): the subject becomes the root
        // token's originating user, the Cedar `User` id and the records' subject.
        check_subject(&subject).map_err(IntakeError::SubjectInvalid)?;
        if kind == CredentialKind::IdJag {
            check_id_jag(&claims, &idp.config, expected_aud)?;
        }
        if kind == CredentialKind::IdToken {
            for name in &idp.config.id_token_required_claims {
                if claims.get(name).is_none_or(Value::is_null) {
                    return Err(IntakeError::MissingRequiredClaim(name.clone()));
                }
            }
        }
        // `check_claims` required a numeric `exp`; read it the same way (a JSON float is a
        // valid NumericDate, and `as_i64` alone would turn it into 0).
        let expires_at = numeric_date(&claims, "exp").unwrap_or(0);
        Ok(VerifiedAssertion {
            kind,
            issuer: idp.config.issuer.clone(),
            subject,
            claims,
            attribute_claims: idp.config.attribute_claims.clone(),
            expires_at,
            clock_skew_seconds: idp.config.clock_skew_seconds,
            key: KeyDigest::of(&key),
        })
    }
}

/// The ID-JAG checks beyond [`check_claims`] (draft -06 §4.4.1):
///
/// - `aud` names this server and nothing else: a string, or an array with exactly one element
///   ("If the aud claim is an array, it MUST contain exactly one element", also in -04). An
///   ID-JAG for several authorization servers could be redeemed at each of them.
/// - With `[[idps]] tenant` set (a multi-tenant issuer), the `tenant` claim must be present and
///   equal to it, so that `iss` and `tenant` together name the tenant whose users the
///   `[[root_grants]]` cover (-06 §4.4.1, §6.1).
fn check_id_jag(
    claims: &Map<String, Value>,
    cfg: &IdpConfig,
    audience: &str,
) -> Result<(), IntakeError> {
    if let Some(Value::Array(list)) = claims.get("aud") {
        if list.len() != 1 {
            return Err(IntakeError::AudienceMismatch(audience.to_owned()));
        }
    }
    if let Some(expected) = &cfg.tenant {
        let tenant = claims.get("tenant");
        match tenant.and_then(Value::as_str) {
            Some(t) if t == expected => {}
            Some(t) => return Err(IntakeError::TenantMismatch(Some(t.to_owned()))),
            None if tenant.is_none() => return Err(IntakeError::MissingClaim("tenant")),
            None => return Err(IntakeError::TenantMismatch(None)),
        }
    }
    Ok(())
}

/// What a credential is verified for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// Hop-0 intake: `[[idps]] credentials` applies.
    Intake,
    /// An approval's ID token (ADR-0009): `credentials` does not apply.
    Approval,
}

/// Log the warnings of `idps`, the entries of the tenant `tenant`, which
/// [`IdpRegistry::load`] did not log.
pub(crate) fn log_warnings(tenant: &str, idps: &[IdpConfig]) {
    for cfg in idps {
        log_warnings_of(Some(tenant), cfg);
    }
}

/// The warnings of one entry, with the tenant's name when it is given.
fn log_warnings_of(tenant: Option<&str>, cfg: &IdpConfig) {
    if !cfg.audience.is_empty() {
        tracing::warn!(
            tenant,
            issuer = %jwks::url_for_log(&cfg.issuer),
            "[[idps]] audience is no longer used for ID tokens (SR-37); \
             use client_ids = {{ <agent> = \"<client id at the IdP>\" }}"
        );
    }
    if let Some(warning) = ceiling_bypass_warning(cfg) {
        tracing::warn!(tenant, "{warning}");
    }
    if let Some(warning) = unverified_email_warning(cfg) {
        tracing::warn!(tenant, "{warning}");
    }
}

/// The start-up warning for an entry whose `[idps.id_jag_ceiling]` an agent can step around:
/// the entry also accepts ID tokens, which the ceiling never narrows (SR-122). `None` when the
/// entry has no ceiling or accepts no ID tokens.
fn ceiling_bypass_warning(cfg: &IdpConfig) -> Option<String> {
    (cfg.id_jag_ceiling.is_some() && cfg.credentials.contains(&IdpCredential::IdToken)).then(|| {
        format!(
            "[[idps]] `{}`: [idps.id_jag_ceiling] does not apply to ID tokens, and this entry \
             accepts them: an agent that can present this issuer's ID tokens gets its root grant \
             without the ceiling. Set credentials = [\"id-jag\"] to accept ID-JAGs only (SR-122)",
            jwks::url_for_log(&cfg.issuer)
        )
    })
}

/// The start-up warning for an entry that copies `email` into the user's attributes without
/// `email_verified`: at many providers an address the provider did not verify is text the
/// account chose, so a policy that reads `email` cannot tell. `None` when `email` is not
/// copied, or `email_verified` is copied with it (a policy can then check it).
fn unverified_email_warning(cfg: &IdpConfig) -> Option<String> {
    let copies = |name: &str| cfg.attribute_claims.iter().any(|c| c == name);
    (copies("email") && !copies("email_verified")).then(|| {
        format!(
            "[[idps]] `{}`: attribute_claims copies `email` but not `email_verified`; at many \
             providers an address the provider did not verify is text the account chose. Add \
             \"email_verified\" to attribute_claims and check it in any policy that reads \
             `email`, or drop \"email\"",
            jwks::url_for_log(&cfg.issuer)
        )
    })
}

/// Which client an ID token must have been issued to.
#[derive(Clone, Copy)]
enum ClientId<'a> {
    /// The client id configured for this agent (`client_ids`, else the agent id).
    Agent(&'a str),
    /// Exactly this client id (`[approvals] client_id`).
    Fixed(&'a str),
}

fn client_id_for(cfg: &IdpConfig, agent: &str) -> String {
    cfg.client_ids
        .get(agent)
        .cloned()
        .unwrap_or_else(|| agent.to_owned())
}

/// SR-37: the ID token must have been issued to the presenting agent's client. `aud` must
/// contain `client_id`; when `aud` has several values, or `azp` is present at all, `azp` must
/// equal it (OIDC Core 2.: `azp` names the party the token was issued to).
fn check_bound_to_agent(claims: &Map<String, Value>, client_id: &str) -> Result<(), IntakeError> {
    let mismatch = || IntakeError::CredentialAudienceMismatch(client_id.to_owned());
    let (aud_has, multiple) = match claims.get("aud") {
        Some(Value::String(a)) => (a == client_id, false),
        Some(Value::Array(l)) => (l.iter().any(|a| a.as_str() == Some(client_id)), l.len() > 1),
        _ => (false, false),
    };
    if !aud_has {
        return Err(mismatch());
    }
    match claims.get("azp") {
        Some(Value::String(azp)) if azp == client_id => Ok(()),
        Some(_) => Err(mismatch()),
        None if multiple => Err(mismatch()),
        None => Ok(()),
    }
}

/// Only asymmetric JWS algorithms may be trusted from an IdP: an HMAC "key" in a public JWKS
/// would let anyone mint tokens.
fn parse_asymmetric_alg(name: &str) -> Result<Algorithm, String> {
    let alg = Algorithm::from_str(name).map_err(|_| format!("unknown algorithm `{name}`"))?;
    match alg {
        Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512 => {
            Err(format!("symmetric algorithm `{name}` is not allowed"))
        }
        a => Ok(a),
    }
}

/// Header `typ` values of JWTs that others sign and that are never an actor token or a client
/// assertion. A Workload Authorization Grant is one, configured or not: a WIP may sign its WAGs
/// with a key and an audience this server trusts for something else (ADR-0042).
const FOREIGN_TYPS: &[&str] = &[ID_JAG_TYP, "at+jwt", wag::WAG_TYP];

/// Does the header `typ` of a JWT say it is another kind of token than `expected` (`None`: than
/// any this server knows)? True for every type attenuo signs
/// ([`attenuo_token::jose::SIGNED_TYPES`]) and for [`FOREIGN_TYPS`], but for `expected`. Not an
/// allow-list: identity providers send many values of `typ`, and none.
pub(crate) fn names_another_kind(typ: &str, expected: Option<&str>) -> bool {
    attenuo_token::jose::SIGNED_TYPES
        .iter()
        .chain(FOREIGN_TYPS)
        .any(|t| Some(*t) != expected && typ_is(typ, t))
}

/// Values of an ID token's payload claims that say it is another kind of token, as providers
/// document them for the tokens they sign with the same key and the same header `typ`. A value
/// that is not listed says nothing: providers write many.
const FOREIGN_CLAIM_VALUES: &[(&str, &[&str])] = &[
    ("token_use", &["access"]),
    (
        "typ",
        &[
            "Bearer",
            "DPoP",
            "Refresh",
            "Offline",
            "Logout",
            "Serialized-ID",
            "at+jwt",
            "logout+jwt",
        ],
    ),
];

/// Refuse a credential whose payload says it is something else. A security event token
/// (RFC 8417), and so a back-channel logout token, has an `events` member; no ID token or ID-JAG
/// has one. An ID token is also refused when a claim has one of the values of
/// [`FOREIGN_CLAIM_VALUES`], compared as a header `typ` is ([`typ_is`]).
fn check_payload_kind(
    kind: CredentialKind,
    claims: &Map<String, Value>,
) -> Result<(), IntakeError> {
    if claims.contains_key("events") {
        return Err(IntakeError::ClaimsNameAnotherKind("events"));
    }
    if kind != CredentialKind::IdToken {
        return Ok(());
    }
    for (claim, values) in FOREIGN_CLAIM_VALUES {
        let said = claims.get(*claim).and_then(Value::as_str);
        if said.is_some_and(|v| values.iter().any(|f| typ_is(v, f))) {
            return Err(IntakeError::ClaimsNameAnotherKind(claim));
        }
    }
    Ok(())
}

/// The most names `[[idps]] id_token_required_claims` may list, and the most bytes of each.
const MAX_REQUIRED_CLAIMS: usize = 16;
const MAX_CLAIM_NAME_BYTES: usize = 128;

/// The rules of `[[idps]] id_token_required_claims`: at most 16 names of 1 to 128 bytes, no name
/// twice. A name with white space at an end is refused as a mistake: no ID token would have it.
fn check_required_claims(names: &[String]) -> Result<(), String> {
    if names.len() > MAX_REQUIRED_CLAIMS {
        return Err(format!(
            "lists {} names; at most {MAX_REQUIRED_CLAIMS} are allowed",
            names.len()
        ));
    }
    for (i, name) in names.iter().enumerate() {
        if name.is_empty() || name.len() > MAX_CLAIM_NAME_BYTES || name.trim() != name {
            return Err(format!(
                "has the name {name:?}; a name has 1 to {MAX_CLAIM_NAME_BYTES} bytes and no white \
                 space at an end"
            ));
        }
        if names[..i].contains(name) {
            return Err(format!("lists {name:?} twice"));
        }
    }
    Ok(())
}

type JsonObject = Map<String, Value>;

/// Decode header and payload without verifying anything.
/// The `iss` claim of a JWT, read without verifying anything. Used only to choose how to
/// verify a bearer that may be either a delegation token or an IdP ID token.
pub(crate) fn unverified_issuer(token: &str) -> Option<String> {
    let (_, payload) = peek(token).ok()?;
    payload.get("iss")?.as_str().map(str::to_owned)
}

/// The payload of `token`, not verified: for refusals made before the credential is verified,
/// which the verified claims then decide again. `None` when it does not decode; verification
/// refuses it then.
pub(crate) fn unverified_payload(token: &str) -> Option<JsonObject> {
    peek(token).ok().map(|(_, payload)| payload)
}

fn peek(token: &str) -> Result<(JsonObject, JsonObject), IntakeError> {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(IntakeError::Malformed(
            "expected three dot-separated parts".into(),
        ));
    };
    let part = |s: &str, what: &str| -> Result<Map<String, Value>, IntakeError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|e| IntakeError::Malformed(format!("{what}: {e}")))?;
        serde_json::from_slice(&bytes).map_err(|e| IntakeError::Malformed(format!("{what}: {e}")))
    };
    Ok((part(h, "header")?, part(p, "payload")?))
}

/// A claim that is present but is not a NumericDate this server can compare: a string, `null`,
/// `true`, an object, an array, or a number outside the `i64` range of seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NotANumericDate;

/// An optional NumericDate claim as whole seconds: `None` only when `claims` has no `name`.
/// [`numeric_date`] says how a number is read, and is the reader for a required claim.
///
/// # Errors
///
/// [`NotANumericDate`] when the claim is present and is not a usable number. The caller refuses
/// the credential: such a claim is never read as absent.
pub(crate) fn optional_numeric_date(
    claims: &Map<String, Value>,
    name: &str,
) -> Result<Option<i64>, NotANumericDate> {
    match claims.get(name) {
        None => Ok(None),
        Some(_) => numeric_date(claims, name).map(Some).ok_or(NotANumericDate),
    }
}

/// A required NumericDate claim as whole seconds. `None` when it is absent and when it is not a
/// usable number, so every caller must refuse `None`; an optional claim is read with
/// [`optional_numeric_date`], which tells the two apart.
///
/// RFC 7519 §2 allows a NumericDate to be a non-integer: a float is rounded down to the whole
/// second (`exp` of `5.5` expires at `5`, never later). A float that is not finite or is outside
/// the `i64` range of seconds (`1e300`) is not a NumericDate this server can compare, so the
/// claim is refused with `missing_claim`; it never saturates into a far-future `exp`.
pub(crate) fn numeric_date(claims: &Map<String, Value>, name: &str) -> Option<i64> {
    let v = claims.get(name)?;
    v.as_i64().or_else(|| v.as_f64().and_then(float_seconds))
}

/// `f` rounded down to a whole number of seconds, if that fits in an `i64`.
fn float_seconds(f: f64) -> Option<i64> {
    // -2^63 is exact as an f64; i64::MAX is not (it rounds up to 2^63), so the upper bound is
    // exclusive. NaN and the infinities are outside the range too.
    const LIMIT: f64 = 9_223_372_036_854_775_808.0;
    let s = f.floor();
    if !(-LIMIT..LIMIT).contains(&s) {
        return None;
    }
    // In range and whole, so the cast is exact.
    #[allow(clippy::cast_possible_truncation)]
    Some(s as i64)
}

/// Check `iss`, `aud`, `exp`, `iat`, `nbf` and `sub`; return `sub`.
fn check_claims(
    claims: &Map<String, Value>,
    issuer: &str,
    audience: &str,
    now: OffsetDateTime,
    skew_seconds: u64,
) -> Result<String, IntakeError> {
    if claims.get("iss").and_then(Value::as_str) != Some(issuer) {
        return Err(IntakeError::UntrustedIssuer(
            claims
                .get("iss")
                .map(ToString::to_string)
                .unwrap_or_default(),
        ));
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(a)) => a == audience,
        Some(Value::Array(list)) => list.iter().any(|a| a.as_str() == Some(audience)),
        _ => false,
    };
    if !aud_ok {
        return Err(IntakeError::AudienceMismatch(audience.to_owned()));
    }
    let now = now.unix_timestamp();
    let skew = i64::try_from(skew_seconds).unwrap_or(i64::MAX);
    let exp = numeric_date(claims, "exp").ok_or(IntakeError::MissingClaim("exp"))?;
    if now >= exp.saturating_add(skew) {
        return Err(IntakeError::Expired);
    }
    let iat = numeric_date(claims, "iat").ok_or(IntakeError::MissingClaim("iat"))?;
    if iat > now.saturating_add(skew) {
        return Err(IntakeError::NotYetValid);
    }
    let nbf = optional_numeric_date(claims, "nbf")
        .map_err(|NotANumericDate| IntakeError::MissingClaim("nbf"))?;
    if nbf.is_some_and(|t| t > now.saturating_add(skew)) {
        return Err(IntakeError::NotYetValid);
    }
    match claims.get("sub").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => Ok(s.to_owned()),
        _ => Err(IntakeError::MissingClaim("sub")),
    }
}

/// Values that are no NumericDate, for the tests of every path that reads an optional one: digits
/// in a string, `null`, an object and an array (each with a member and empty), `true`, and
/// numbers past `i64`.
#[cfg(test)]
pub(crate) fn not_numeric_dates() -> Vec<Value> {
    use serde_json::json;
    vec![
        json!("999000"),
        Value::Null,
        json!({"seconds": 999_000}),
        json!([999_000]),
        json!({}),
        json!([]),
        json!(true),
        json!(i64::MAX as u64 + 1),
        json!(1e300),
    ]
}

/// Whether the JWT library fails to decode claims with `value` as `exp` or `nbf`: an object or an
/// array with a member. The token is then refused where its signature is checked, before the
/// claim checks; an empty object or array is decoded, and the claim checks refuse it.
#[cfg(test)]
pub(crate) fn stops_the_decoding(value: &Value) -> bool {
    value.as_object().is_some_and(|o| !o.is_empty())
        || value.as_array().is_some_and(|a| !a.is_empty())
}

#[cfg(test)]
pub(crate) mod fetch_proxy_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::IdJagCeilingConfig;
    use serde_json::json;

    fn claims(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    /// Every kind but the expected one, in each spelling of RFC 7515 section 4.1.9; a value that
    /// names no known kind passes.
    #[test]
    fn another_kind_of_token_is_known_by_its_typ() {
        use attenuo_token::jose::SIGNED_TYPES;
        let foreign = ["oauth-id-jag+jwt", "at+jwt", "oauth-wag+jwt"];
        for expected in SIGNED_TYPES.iter().map(|t| Some(*t)).chain([None]) {
            for t in SIGNED_TYPES.iter().chain(&foreign) {
                for typ in [
                    (*t).to_owned(),
                    t.to_ascii_uppercase(),
                    format!("application/{t}"),
                ] {
                    assert_eq!(
                        names_another_kind(&typ, expected),
                        Some(*t) != expected,
                        "{typ} where {expected:?} is expected"
                    );
                }
            }
            for typ in ["", "JWT", "jose", "application/jwt", "vendor+jwt"] {
                assert!(!names_another_kind(typ, expected), "{typ}");
            }
        }
    }

    #[test]
    fn float_numeric_dates_round_down_and_refuse_out_of_range() {
        assert_eq!(float_seconds(f64::NAN), None);
        assert_eq!(float_seconds(f64::INFINITY), None);
        assert_eq!(float_seconds(f64::NEG_INFINITY), None);
        assert_eq!(float_seconds(1e300), None);
        assert_eq!(float_seconds(-1e300), None);
        assert_eq!(float_seconds(9_223_372_036_854_775_808.0), None);
        assert_eq!(float_seconds(-9_223_372_036_854_775_808.0), Some(i64::MIN));
        assert_eq!(float_seconds(-1.0), Some(-1));
        assert_eq!(float_seconds(-0.5), Some(-1));
        assert_eq!(float_seconds(5.0), Some(5));
        assert_eq!(float_seconds(5.5), Some(5));

        // Through the claim reader: an integer is read as is, a fraction rounds down, and a
        // float too large for an i64 is no date rather than a saturated far-future one.
        let c = claims(json!({"a": 7, "b": 1_000_100.9, "c": 1e300, "d": -1.0, "e": "5"}));
        assert_eq!(numeric_date(&c, "a"), Some(7));
        assert_eq!(numeric_date(&c, "b"), Some(1_000_100));
        assert_eq!(numeric_date(&c, "c"), None);
        assert_eq!(numeric_date(&c, "d"), Some(-1));
        assert_eq!(numeric_date(&c, "e"), None);
        assert_eq!(numeric_date(&c, "missing"), None);
        // The reader of optional claims tells the claim that is absent from one that is no date.
        assert_eq!(optional_numeric_date(&c, "a"), Ok(Some(7)));
        assert_eq!(optional_numeric_date(&c, "b"), Ok(Some(1_000_100)));
        assert_eq!(optional_numeric_date(&c, "missing"), Ok(None));
        for (name, v) in ["c", "e"].iter().map(|k| (*k, c[*k].clone())) {
            assert_eq!(optional_numeric_date(&c, name), Err(NotANumericDate), "{v}");
        }

        // An `exp` of 1e300 used to saturate to i64::MAX and never expire; now it is refused.
        let now = OffsetDateTime::from_unix_timestamp(1_000_000).unwrap();
        let c = claims(json!({"iss": "i", "aud": "a", "sub": "u", "exp": 1e300, "iat": 999_990}));
        assert_eq!(
            check_claims(&c, "i", "a", now, 60),
            Err(IntakeError::MissingClaim("exp"))
        );
        // A fractional `exp` in the past is expired, not read as 0 or as a later second.
        let c =
            claims(json!({"iss": "i", "aud": "a", "sub": "u", "exp": 999_900.5, "iat": 999_800.5}));
        assert_eq!(
            check_claims(&c, "i", "a", now, 60),
            Err(IntakeError::Expired)
        );
    }

    #[test]
    fn claim_checks_have_stable_codes() {
        let now = OffsetDateTime::from_unix_timestamp(1_000_000).unwrap();
        let ok =
            json!({"iss": "i", "aud": ["x", "a"], "sub": "u", "exp": 1_000_100, "iat": 999_990});
        assert_eq!(
            check_claims(&claims(ok.clone()), "i", "a", now, 60).unwrap(),
            "u"
        );
        let with = |k: &str, v: Value| {
            let mut c = claims(ok.clone());
            c.insert(k.into(), v);
            check_claims(&c, "i", "a", now, 60)
                .unwrap_err()
                .description()
        };
        assert_eq!(with("aud", json!("b")), "audience_mismatch");
        assert_eq!(with("exp", json!(999_900)), "expired");
        assert_eq!(with("iat", json!(1_000_500)), "not_yet_valid");
        assert_eq!(with("nbf", json!(1_000_500)), "not_yet_valid");
        assert_eq!(with("sub", json!("")), "missing_claim");
        assert_eq!(with("iss", json!("j")), "untrusted_issuer");
        // Within the skew is still fine.
        let mut c = claims(ok);
        c.insert("exp".into(), json!(999_970));
        assert!(check_claims(&c, "i", "a", now, 60).is_ok());
        c.remove("exp");
        assert_eq!(
            check_claims(&c, "i", "a", now, 60).unwrap_err(),
            IntakeError::MissingClaim("exp")
        );
    }

    /// `nbf` is optional, but one that is present must be a number: any other value is refused
    /// as a missing or mistyped claim, never read as absent.
    #[test]
    fn an_nbf_that_is_not_a_number_is_refused() {
        let now = OffsetDateTime::from_unix_timestamp(1_000_000).unwrap();
        let base = json!({"iss": "i", "aud": "a", "sub": "u", "exp": 1_000_100, "iat": 999_990});
        let check = |nbf: Option<Value>| {
            let mut c = claims(base.clone());
            c.extend(nbf.map(|v| ("nbf".to_owned(), v)));
            check_claims(&c, "i", "a", now, 60)
        };
        for bad in not_numeric_dates() {
            assert_eq!(
                check(Some(bad.clone())),
                Err(IntakeError::MissingClaim("nbf")),
                "{bad}"
            );
        }
        assert_eq!(check(None).unwrap(), "u");
        for past in [json!(999_000), json!(999_000.5), json!(1_000_060)] {
            assert_eq!(check(Some(past.clone())).unwrap(), "u", "{past}");
        }
        assert_eq!(check(Some(json!(1_000_061))), Err(IntakeError::NotYetValid));
    }

    #[test]
    fn id_token_must_name_the_presenting_agent_sr37() {
        let c = |v: Value| check_bound_to_agent(&claims(v), "planner");
        assert!(c(json!({"aud": "planner"})).is_ok());
        assert!(c(json!({"aud": ["planner"]})).is_ok());
        assert!(c(json!({"aud": ["planner", "other"], "azp": "planner"})).is_ok());
        for bad in [
            json!({"aud": "coder"}),
            json!({"aud": ["coder"]}),
            json!({"aud": ["planner", "coder"]}),
            json!({"aud": ["planner", "coder"], "azp": "coder"}),
            json!({"aud": "planner", "azp": "coder"}),
            json!({"aud": "planner", "azp": 7}),
            json!({}),
        ] {
            assert_eq!(
                c(bad.clone()).unwrap_err().description(),
                "credential_audience_mismatch",
                "{bad}"
            );
        }
    }

    #[test]
    fn symmetric_algs_are_refused_in_config() {
        assert!(parse_asymmetric_alg("HS256").is_err());
        assert!(parse_asymmetric_alg("none").is_err());
        assert_eq!(parse_asymmetric_alg("EdDSA").unwrap(), Algorithm::EdDSA);
        let cfg = IdpConfig {
            issuer: "https://idp".into(),
            audience: "a".into(),
            jwks_url: None,
            allowed_algs: vec!["HS256".into()],
            attribute_claims: vec![],
            jwks_ttl_seconds: 300,
            clock_skew_seconds: 60,
            tenant: None,
            ca_pem_path: None,
            client_ids: Default::default(),
            id_jag_ceiling: None,
            credentials: crate::config::DEFAULT_IDP_CREDENTIALS.to_vec(),
            id_token_required_claims: Vec::new(),
            user_key_claim: None,
        };
        assert!(IdpRegistry::from_config(std::slice::from_ref(&cfg), "me").is_err());
        let good = IdpConfig {
            allowed_algs: vec!["RS256".into()],
            ..cfg
        };
        assert!(IdpRegistry::from_config(&[good.clone(), good], "me").is_err());
    }

    #[test]
    fn an_empty_tenant_is_refused_in_config() {
        let idp = |tenant: Option<&str>| IdpConfig {
            issuer: "https://idp.example".into(),
            audience: "a".into(),
            jwks_url: None,
            allowed_algs: vec!["RS256".into()],
            attribute_claims: vec![],
            jwks_ttl_seconds: 300,
            clock_skew_seconds: 60,
            tenant: tenant.map(str::to_owned),
            ca_pem_path: None,
            client_ids: Default::default(),
            id_jag_ceiling: None,
            credentials: crate::config::DEFAULT_IDP_CREDENTIALS.to_vec(),
            id_token_required_claims: Vec::new(),
            user_key_claim: None,
        };
        for ok in [None, Some("acme")] {
            IdpRegistry::from_config(&[idp(ok)], "me").unwrap();
        }
        for bad in ["", "  "] {
            let err = IdpRegistry::from_config(&[idp(Some(bad))], "me")
                .err()
                .expect("an empty tenant must be refused")
                .to_string();
            assert!(err.contains("tenant is empty"), "{err}");
        }
    }

    /// `id_token_required_claims` is a short list of claim names, each once.
    #[test]
    fn the_required_claims_of_an_entry_are_checked_at_start() {
        let load_as = |issuer: &str, names: Vec<String>| {
            let keys = "https://idp.example/jwks";
            let entry = format!("issuer = \"{issuer}\"\njwks_url = \"{keys}\"\n");
            let mut cfg: IdpConfig = toml::from_str(&entry).unwrap();
            assert!(cfg.id_token_required_claims.is_empty());
            cfg.id_token_required_claims = names;
            IdpRegistry::from_config(&[cfg], "https://attenuo.example")
                .map(drop)
                .map_err(|e| e.to_string())
        };
        let load = |names| load_as("https://idp.example", names);
        let many = |n: usize| (0..n).map(|i| format!("c{i}")).collect::<Vec<_>>();
        load(vec!["nonce".into(), "at hash".into()]).unwrap();
        load(many(16)).unwrap();
        load(vec!["n".repeat(128)]).unwrap();
        for (names, why) in [
            (many(17), "at most 16"),
            (vec![String::new()], "a name has 1 to 128 bytes"),
            (vec!["n".repeat(129)], "a name has 1 to 128 bytes"),
            (vec![" nonce".into()], "no white space at an end"),
            (vec!["nonce".into(), "a".into(), "nonce".into()], "twice"),
        ] {
            let e = load(names).unwrap_err();
            assert!(
                e.contains("https://idp.example")
                    && e.contains("id_token_required_claims")
                    && e.contains(why),
                "{e}"
            );
        }
        // The message shows no password of an issuer that is a URL with user info.
        let e = load_as("https://u:s3cret@idp.example", many(17)).unwrap_err();
        assert!(
            e.contains("@idp.example") && e.contains("at most 16"),
            "{e}"
        );
        assert!(!e.contains("s3cret"), "{e}");
    }

    /// A bad `[idps.id_jag_ceiling]` refuses to start, naming the entry.
    #[test]
    fn a_bad_id_jag_ceiling_is_refused_in_config() {
        let idp = |ceiling: &str| IdpConfig {
            issuer: "https://idp.example".into(),
            audience: String::new(),
            jwks_url: None,
            allowed_algs: vec!["RS256".into()],
            attribute_claims: vec![],
            jwks_ttl_seconds: 300,
            clock_skew_seconds: 60,
            tenant: None,
            ca_pem_path: None,
            client_ids: Default::default(),
            id_jag_ceiling: Some(toml::from_str(ceiling).unwrap()),
            credentials: crate::config::DEFAULT_IDP_CREDENTIALS.to_vec(),
            id_token_required_claims: Vec::new(),
            user_key_claim: None,
        };
        let reg =
            IdpRegistry::from_config(&[idp(r#"scopes = { "s" = ["github:*"] }"#)], "me").unwrap();
        assert!(reg.id_jag_ceiling("https://idp.example").is_some());
        assert!(reg.id_jag_ceiling("https://other.example").is_none());
        let err = IdpRegistry::from_config(&[idp(r#"resources = { "r" = [] }"#)], "me")
            .err()
            .expect("a resource mapped to no server must be refused")
            .to_string();
        assert!(
            err.contains("https://idp.example") && err.contains("maps to no server"),
            "{err}"
        );
    }

    /// SR-122: `credentials` defaults to both kinds; an empty list or an unknown name refuses to
    /// start; a ceiling on an entry that accepts ID tokens is warned about, not refused.
    /// The `IdP JWKS unavailable` line is bounded per issuer: one warn line per issuer and
    /// minute, so a second provider's outage in the same minute writes its own, and the next
    /// line of an issuer says how many of its lines were left out.
    #[test]
    fn jwks_unavailable_lines_are_bounded_per_issuer() {
        let limit = attenuo_core::log_limit::LogLimit::new(std::time::Duration::from_secs(60));
        let t0 = std::time::Instant::now();
        let at = |s: u64| t0 + std::time::Duration::from_secs(s);
        let ((), text) = logged(|| {
            jwks_unavailable_line(&limit, at(0), "https://a.example", "down");
            jwks_unavailable_line(&limit, at(1), "https://a.example", "down");
            jwks_unavailable_line(&limit, at(2), "https://b.example", "down");
            jwks_unavailable_line(&limit, at(3), "https://b.example", "down");
            jwks_unavailable_line(&limit, at(60), "https://a.example", "down");
        });
        let warned: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("WARN") && l.contains("IdP JWKS unavailable"))
            .collect();
        assert_eq!(warned.len(), 3, "{text}");
        assert!(warned[0].contains("a.example") && warned[0].contains("suppressed=0"));
        assert!(warned[1].contains("b.example"), "{}", warned[1]);
        assert!(
            warned[2].contains("a.example") && warned[2].contains("suppressed=1"),
            "{}",
            warned[2]
        );
    }

    /// What `f` logs, as text.
    fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
        #[derive(Clone, Default)]
        struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let w = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .finish();
        // As in `wag_tests`: a dispatcher that lives as long as the process keeps tracing's
        // cached interest in this test's events.
        static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
        let out = tracing::subscriber::with_default(sub, f);
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        (out, text)
    }

    /// An RSA key that no token can be verified with is named in the log when the set is read.
    #[test]
    fn a_short_rsa_key_of_a_set_is_warned_about() {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let key = |kid: &str, top: u8| {
            let mut n = [0x7f; 256];
            n[0] = top;
            json!({"kty": "RSA", "kid": kid, "n": b64.encode(n), "e": "AQAB"})
        };
        let set = json!({"keys": [key("bits-2047", 0x7f), key("bits-2048", 0x80)]});
        let (keys, log) = logged(|| jwks::parse_jwks(&set, "https://idp.example"));
        assert_eq!(keys.len(), 2);
        assert!(
            log.contains("fewer than 2048 bits") && log.contains("bits-2047"),
            "{log}"
        );
        assert!(!log.contains("bits-2048"), "{log}");
    }

    /// An entry that copies `email` into the user's attributes without `email_verified` (as
    /// the default `attribute_claims` does) is warned about at start, once, naming the issuer
    /// and not changing what is copied. With `email_verified` copied too, or without `email`,
    /// there is no warning.
    #[test]
    fn copying_email_without_email_verified_is_warned_about_at_start() {
        let parse = |extra: &str| {
            toml::from_str::<IdpConfig>(&format!("issuer = \"https://idp.example\"\n{extra}"))
                .unwrap()
        };
        let default = parse("");
        assert!(default.attribute_claims.iter().any(|c| c == "email"));
        let warning = unverified_email_warning(&default).expect("the default is warned about");
        assert!(
            warning.contains("https://idp.example")
                && warning.contains("copies `email` but not `email_verified`"),
            "{warning}"
        );
        for quiet in [
            r#"attribute_claims = ["email", "email_verified"]"#,
            r#"attribute_claims = ["groups", "amr"]"#,
            "attribute_claims = []",
        ] {
            assert_eq!(unverified_email_warning(&parse(quiet)), None, "{quiet}");
        }
        let (built, text) =
            logged(|| IdpRegistry::from_config(std::slice::from_ref(&default), "me"));
        built.unwrap();
        assert_eq!(
            text.matches("copies `email` but not `email_verified`")
                .count(),
            1,
            "{text}"
        );
        let (built, text) = logged(|| {
            IdpRegistry::from_config(
                &[parse(r#"attribute_claims = ["email", "email_verified"]"#)],
                "me",
            )
        });
        built.unwrap();
        assert!(!text.contains("email_verified"), "{text}");
    }

    #[test]
    fn credentials_are_checked_at_start_sr122() {
        let parse = |extra: &str| {
            toml::from_str::<IdpConfig>(&format!("issuer = \"https://idp.example\"\n{extra}"))
        };
        let default = parse("").unwrap();
        assert_eq!(
            default.credentials,
            [IdpCredential::IdToken, IdpCredential::IdJag]
        );
        assert_eq!(
            parse(r#"credentials = ["id-jag"]"#).unwrap().credentials,
            [IdpCredential::IdJag]
        );
        assert_eq!(
            parse(r#"credentials = ["id_token"]"#).unwrap().credentials,
            [IdpCredential::IdToken]
        );
        for bad in [
            r#"credentials = ["id_jag"]"#,
            r#"credentials = ["id-token"]"#,
            r#"credentials = ["ID-JAG"]"#,
            r#"credentials = "id-jag""#,
        ] {
            let err = parse(bad).expect_err(bad).to_string();
            assert!(err.contains("credentials"), "{bad}: {err}");
        }
        IdpRegistry::from_config(std::slice::from_ref(&default), "me").unwrap();
        let empty = IdpConfig {
            credentials: vec![],
            ..default.clone()
        };
        let err = IdpRegistry::from_config(&[empty], "me")
            .err()
            .expect("an empty credentials list must be refused")
            .to_string();
        assert!(
            err.contains("https://idp.example") && err.contains("credentials is empty"),
            "{err}"
        );

        // The warning: only with a ceiling, and only while ID tokens are accepted.
        let ceiling: IdJagCeilingConfig =
            toml::from_str(r#"scopes = { "s" = ["github:*"] }"#).unwrap();
        let with = |credentials: &[IdpCredential], ceiling: Option<IdJagCeilingConfig>| IdpConfig {
            credentials: credentials.to_vec(),
            id_jag_ceiling: ceiling,
            ..default.clone()
        };
        let both = [IdpCredential::IdToken, IdpCredential::IdJag];
        let warning = ceiling_bypass_warning(&with(&both, Some(ceiling.clone())))
            .expect("a ceiling with ID tokens accepted is warned about");
        assert!(
            warning.contains("https://idp.example")
                && warning.contains("does not apply to ID tokens")
                && warning.contains(r#"credentials = ["id-jag"]"#),
            "{warning}"
        );
        assert!(
            ceiling_bypass_warning(&with(&[IdpCredential::IdToken], Some(ceiling.clone())))
                .is_some()
        );
        assert_eq!(
            ceiling_bypass_warning(&with(&[IdpCredential::IdJag], Some(ceiling.clone()))),
            None
        );
        assert_eq!(ceiling_bypass_warning(&with(&both, None)), None);
        // A warning, not a refusal: such an entry starts, as it did before the key existed.
        IdpRegistry::from_config(&[with(&both, Some(ceiling))], "me").unwrap();
    }

    /// S-8: the JWKS (or, without `jwks_url`, the issuer used for discovery) is https, or plain
    /// http on a loopback host.
    #[test]
    fn key_sources_must_be_https_or_loopback_http_s8() {
        let idp = |issuer: &str, jwks_url: Option<&str>| IdpConfig {
            issuer: issuer.into(),
            audience: String::new(),
            jwks_url: jwks_url.map(str::to_owned),
            allowed_algs: vec!["RS256".into()],
            attribute_claims: vec![],
            jwks_ttl_seconds: 300,
            clock_skew_seconds: 60,
            tenant: None,
            ca_pem_path: None,
            client_ids: Default::default(),
            id_jag_ceiling: None,
            credentials: crate::config::DEFAULT_IDP_CREDENTIALS.to_vec(),
            id_token_required_claims: Vec::new(),
            user_key_claim: None,
        };
        for ok in [
            idp("https://idp.example", None),
            idp("https://idp.example", Some("https://keys.idp.example/jwks")),
            idp("http://127.0.0.1:9000", None),
            idp("https://idp.example", Some("http://localhost:9000/jwks")),
        ] {
            IdpRegistry::from_config(std::slice::from_ref(&ok), "me").unwrap();
        }
        for (bad, named) in [
            (idp("http://idp.example", None), "issuer"),
            (
                idp("https://idp.example", Some("http://idp.example/jwks")),
                "jwks_url",
            ),
            (idp("idp", None), "issuer"),
            (
                idp("https://u:s3cret@idp.example", None),
                "\"https://***@idp.example/\": carries user info",
            ),
            (
                idp(
                    "https://idp.example",
                    Some("https://u:s3cret@idp.example/jwks"),
                ),
                "jwks_url \"https://***@idp.example/jwks\": carries user info",
            ),
        ] {
            let err = IdpRegistry::from_config(std::slice::from_ref(&bad), "me")
                .err()
                .expect("must refuse")
                .to_string();
            assert!(err.contains(named), "{err}");
            assert!(!err.contains("s3cret"), "{err}");
        }
        // Nor do the warnings of the entry, which come before the refusal.
        let mut warned = idp("https://u:s3cret@idp.example", None);
        warned.audience = "a".into();
        warned.attribute_claims = vec!["email".into()];
        warned.id_jag_ceiling = Some(serde_json::from_value(json!({})).unwrap());
        let (_, log) = logged(|| IdpRegistry::from_config(std::slice::from_ref(&warned), "me"));
        assert_eq!(log.matches("https://***@idp.example/").count(), 3, "{log}");
        assert!(!log.contains("s3cret"), "{log}");
        // An issuer that is not fetched is a name, compared with `iss`.
        let named = idp(
            "https://u:s3cret@idp.example",
            Some("https://idp.example/jwks"),
        );
        let (built, log) = logged(|| IdpRegistry::from_config(std::slice::from_ref(&named), "me"));
        built.unwrap();
        assert!(
            log.contains("trusted IdP") && !log.contains("s3cret"),
            "{log}"
        );
    }

    /// R3 of the Workload Authorization Grant design (ADR-0042): a WAG is never an ID token,
    /// for hop 0 or for an approval, from an issuer in `[[idps]]`: refused for its `typ`
    /// before the issuer is looked up or a key fetched.
    #[tokio::test]
    async fn a_workload_authorization_grant_is_never_an_id_token() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let enc = |v: Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(&v).unwrap());
        let now = OffsetDateTime::from_unix_timestamp(1_000_000).unwrap();
        let cfg = IdpConfig {
            issuer: "https://idp.example".into(),
            audience: String::new(),
            // Never fetched: the refusal comes first.
            jwks_url: Some("https://idp.example/jwks".into()),
            allowed_algs: vec!["EdDSA".into()],
            attribute_claims: vec![],
            jwks_ttl_seconds: 300,
            clock_skew_seconds: 60,
            tenant: None,
            ca_pem_path: None,
            client_ids: Default::default(),
            id_jag_ceiling: None,
            credentials: crate::config::DEFAULT_IDP_CREDENTIALS.to_vec(),
            id_token_required_claims: Vec::new(),
            user_key_claim: None,
        };
        let reg = IdpRegistry::from_config(&[cfg], "https://attenuo.example").unwrap();
        for typ in [wag::WAG_TYP, "application/oauth-wag+jwt"] {
            let token = format!(
                "{}.{}.{}",
                enc(json!({"alg": "EdDSA", "kid": "k1", "typ": typ})),
                enc(
                    json!({"iss": "https://idp.example", "sub": "alice", "aud": "planner",
                           "iat": 999_990, "exp": 1_000_100, "jti": "j"})
                ),
                enc(json!("sig")),
            );
            let intake = reg
                .verify(&token, CredentialKind::IdToken, "planner", now)
                .await
                .unwrap_err();
            assert_eq!(intake.description(), "typ_mismatch", "{typ}");
            let approval = reg
                .verify_approval(&token, None, "planner", now)
                .await
                .unwrap_err();
            assert_eq!(approval.description(), "typ_mismatch", "{typ}");
        }
    }

    /// RFC 7515 section 4.1.11: an ID token or ID-JAG with `crit` is `malformed_token`, for
    /// hop 0 and for an approval, before the issuer is looked up. Without `crit` the same
    /// token goes on to that lookup (its issuer is not trusted here).
    #[tokio::test]
    async fn a_credential_with_crit_is_refused_before_the_issuer() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let enc = |v: Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(&v).unwrap());
        let now = OffsetDateTime::from_unix_timestamp(1_000_000).unwrap();
        let reg = IdpRegistry::from_config(&[], "https://attenuo.example").unwrap();
        let token = |typ: &str, crit: Option<Value>| {
            let mut header = json!({"alg": "EdDSA", "kid": "k1", "typ": typ});
            if let Some(c) = crit {
                header["crit"] = c;
            }
            format!(
                "{}.{}.{}",
                enc(header),
                enc(
                    json!({"iss": "https://idp.example", "sub": "alice", "aud": "planner",
                           "iat": 999_990, "exp": 1_000_100, "jti": "j"})
                ),
                enc(json!("sig")),
            )
        };
        for (kind, typ) in [
            (CredentialKind::IdToken, "JWT"),
            (CredentialKind::IdJag, ID_JAG_TYP),
        ] {
            let plain = token(typ, None);
            let e = reg.verify(&plain, kind, "planner", now).await.unwrap_err();
            assert_eq!(e.description(), "untrusted_issuer", "{kind:?}");
            for crit in [json!(["exp"]), json!([]), json!("exp")] {
                let t = token(typ, Some(crit.clone()));
                let e = reg.verify(&t, kind, "planner", now).await.unwrap_err();
                assert_eq!(e.description(), "malformed_token", "{kind:?} {crit}");
                if kind == CredentialKind::IdToken {
                    let e = reg
                        .verify_approval(&t, None, "planner", now)
                        .await
                        .unwrap_err();
                    assert_eq!(e.description(), "malformed_token", "{crit}");
                }
            }
        }
    }

    /// The `sub` rules every hop-0 credential follows.
    #[test]
    fn the_subject_rules() {
        use attenuo_token::subject::MAX_SUBJECT_BYTES;
        for ok in [
            "alice".to_string(),
            "a".repeat(MAX_SUBJECT_BYTES),
            "248289761001".into(),
            "user one@example.com".into(),
            "é".repeat(MAX_SUBJECT_BYTES / 2),
        ] {
            assert_eq!(check_subject(&ok), Ok(()), "{ok:?}");
        }
        for (bad, rule) in [
            (String::new(), "empty"),
            ("a".repeat(MAX_SUBJECT_BYTES + 1), "longer than 255 bytes"),
            ("é".repeat(128), "longer than 255 bytes"),
            ("a\nb".into(), "holds a control character"),
            ("a\u{0}".into(), "holds a control character"),
            ("a\u{1b}[31m".into(), "holds a control character"),
            ("a\u{85}".into(), "holds a control character"),
            (
                "alice\u{202e}".into(),
                "holds an invisible formatting character",
            ),
            (
                "a\u{200b}b".into(),
                "holds an invisible formatting character",
            ),
            (
                "a\u{2028}b".into(),
                "holds an invisible formatting character",
            ),
            (" alice".into(), "starts or ends with white space"),
            ("alice\u{3000}".into(), "starts or ends with white space"),
        ] {
            assert_eq!(check_subject(&bad), Err(rule), "{bad:?}");
        }
        let e = ApiError::from(IntakeError::SubjectInvalid("holds a control character"));
        assert_eq!(
            (
                e.status,
                e.code.as_str(),
                e.stable_code(),
                e.detail.as_str()
            ),
            (
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "invalid_subject",
                "the credential's sub is not usable: holds a control character"
            )
        );
    }

    #[test]
    fn peek_rejects_garbage() {
        assert_eq!(peek("a.b").unwrap_err().description(), "malformed_token");
        assert_eq!(peek("!.!.!").unwrap_err().description(), "malformed_token");
    }

    /// The exact bytes of the keys: markers stored by a build before tenants keep counting.
    #[test]
    fn the_keys_of_a_credential_name_its_tenant_or_its_signing_input() {
        use attenuo_core::TenantId;
        let v = |kind, claims: Value| VerifiedAssertion {
            kind,
            issuer: "https://idp".into(),
            subject: "alice".into(),
            claims: claims.as_object().unwrap().clone(),
            attribute_claims: vec![],
            expires_at: 1_000,
            clock_skew_seconds: 60,
            key: KeyDigest::of(&jsonwebtoken::DecodingKey::from_ed_der(&[1; 32])),
        };
        let (default, acme) = (TenantId::default_tenant(), TenantId::parse("acme").unwrap());
        let at = |tenant, tenancy| UsedAt { tenant, tenancy };
        // SHA-256 of `h.p`.
        let digest = "51d8565d6e5e78f1d0ca89a5b420e30f5b1c6bb75f5453abe42f6c448fac999b";
        let digest_key = format!("idp-sha256\n{digest}");
        let acmes_digest_key = format!("tenant-idp-sha256\n[\"acme\",\"{digest}\"]");
        let first_key = "idp\nhttps://idp\nj1";
        let acmes_key = "tenant-idp\n[\"acme\",\"https://idp\",\"j1\"]";

        // The entry's own marker is kept for its skew, the one every tenant looks at for the
        // longest that an entry may have.
        let marker = |key: &str, until: i64| (key.to_owned(), until);
        let (first, acmes) = (marker(first_key, 1_060), marker(acmes_key, 1_060));

        let id_token = v(CredentialKind::IdToken, json!({"jti": "j1"}));
        let shared = id_token.markers("h.p.s", at(&default, true)).remove(1);
        assert!(shared.0.starts_with("idp-signed\n"), "{shared:?}");
        assert_eq!(shared.1, 1_600);
        assert_eq!(
            id_token.markers("h.p.s", at(&default, false)),
            std::slice::from_ref(&first)
        );
        assert_eq!(
            id_token.markers("h.p.s", at(&default, true)),
            [first.clone(), shared.clone()]
        );
        assert_eq!(
            id_token.markers(" h.p.another-signature ", at(&acme, true)),
            [acmes.clone(), shared.clone()]
        );
        let id_jag = v(CredentialKind::IdJag, json!({"jti": "j1"}));
        assert_eq!(id_jag.markers("h.p.s", at(&default, true)), [first]);
        assert_eq!(
            id_jag.markers("h.p.s", at(&acme, true)),
            std::slice::from_ref(&acmes)
        );
        // SR-29: without a `jti`, what the signature covers and nothing else.
        for claims in [json!({}), json!({"jti": ""})] {
            let no_jti = v(CredentialKind::IdToken, claims);
            for (tenant, tenancy, own) in [
                (&default, false, &digest_key),
                (&default, true, &digest_key),
                (&acme, true, &acmes_digest_key),
            ] {
                let mut all = vec![marker(own, 1_060), shared.clone()];
                all.truncate(if tenancy { 2 } else { 1 });
                for jws in ["h.p.sig-one", "h.p.sig-two"] {
                    assert_eq!(no_jti.markers(jws, at(tenant, tenancy)), all);
                }
                let others = no_jti.markers("h.q.s", at(tenant, tenancy));
                for (other, same) in others.iter().zip(&all) {
                    assert_ne!(other, same);
                }
            }
        }
        // Another key that verified the same text: the tenant's own marker is the same, the one
        // every tenant looks at is not.
        let mut by_another = id_token;
        by_another.key = KeyDigest::of(&jsonwebtoken::DecodingKey::from_ed_der(&[2; 32]));
        let markers = by_another.markers("h.p.s", at(&acme, true));
        assert_eq!(markers[0], acmes);
        assert_ne!(markers[1], shared);
    }
}

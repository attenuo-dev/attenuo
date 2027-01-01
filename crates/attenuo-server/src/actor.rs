//! Actor authentication with an RFC 8693 `actor_token`: a workload-identity JWT (a SPIFFE
//! JWT-SVID, or any JWT from an issuer with a JWKS) that proves which agent is calling
//! `POST /token`, for an exchange (hop n to n+1) or for hop 0 (IdP intake,
//! [`crate::idp::intake`]).
//!
//! Trusted issuers are the `[[actor_trust]]` entries ([`ActorTrustConfig`]). Keys come from
//! the entry's `jwks_url`, or for a SPIFFE trust domain from its bundle endpoint
//! (`spiffe_bundle_url`, which serves a JWKS whose JWT-SVID keys have `use` = `jwt-svid`).
//! Neither is discovered: the URL is configured explicitly. Keys are cached and refreshed by
//! the same [`JwksCache`] the `[[idps]]` use (refetch once on an unknown `kid`, fail closed).
//!
//! # Verification ([`ActorTrustRegistry::verify`])
//!
//! 1. Header and payload decode. A header with `crit` is refused (RFC 7515 section 4.1.11:
//!    this server understands no extension). A header `typ` that is not a string, or that names
//!    another kind of token ([`crate::idp::names_another_kind`]), is refused, so nothing attenuo
//!    signs (a delegation token, an approval token, a DPoP proof, a client assertion), no
//!    ID-JAG, no access token and no Workload Authorization Grant can double as an actor token.
//! 2. The entry is chosen from the unverified `iss` and `sub`: an entry with `issuer` needs the
//!    same `iss`; an entry with `spiffe_trust_domain` needs `sub` to be a SPIFFE ID in that
//!    trust domain. No match is refused before any network call. Then the header `typ` must be
//!    absent, `JWT` or `JOSE`, or one of the entry's `token_types`, which a SPIFFE entry cannot
//!    have (JWT-SVID section 2.3). Any other is refused, also before any network call.
//! 3. `alg` must be one of the entry's `allowed_algs` (asymmetric only); the key is looked up by
//!    `kid`.
//! 4. Signature; then `iss` (when the entry names one), `aud` (string or array containing the
//!    entry's `audience`), `exp` (required), `nbf` and `iat` (optional, not in the future), all
//!    with `clock_skew_seconds` of leeway; `sub` (required, a valid SPIFFE ID for a trust
//!    domain entry).
//! 5. `sub` is mapped to an agent id by `subject_to_agent`.
//!
//! The caller then checks that the agent equals the request's `actor`, uses the token once
//! ([`VerifiedActor::markers`]) and caps the new token's expiry at the actor token's `exp`.
//!
//! Every rejection is `400 invalid_request` (RFC 8693 §2.2.2) with a stable `error_description`
//! sub-code starting `actor_token_`, except `jwks_unavailable` (`503 temporarily_unavailable`).

use std::str::FromStr;
use std::time::Duration;

use attenuo_token::jose::typ_is;
use axum::http::StatusCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{Algorithm, Validation};
use serde_json::{Map, Value};
use time::OffsetDateTime;

use crate::config::{ActorTrustConfig, SubjectToAgent};
use crate::error::ApiError;
use crate::idp::jwks::{JwksCache, JwksError};
use crate::idp::{numeric_date, optional_numeric_date, NotANumericDate};
use crate::replay::{KeyDigest, Marker, UsedAt};

/// RFC 8693 §3 token type the `actor_token_type` must name.
pub(crate) const ACTOR_TOKEN_TYPE: &str = attenuo_token::JWT_TOKEN_TYPE_URN;

/// The header `typ` values every entry takes, as it takes a token with none: they say that the
/// token is a JWT, or a compact JWS, and not which kind.
const PLAIN_TYPES: [&str; 2] = ["JWT", "JOSE"];

/// Timeout for JWKS requests.
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// A rejected actor token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ActorTokenError {
    #[error("actor_token is not a well-formed JWT: {0}")]
    Malformed(String),
    #[error("actor_token header typ is not accepted: {0}")]
    TypMismatch(String),
    #[error("actor_token issuer {0} is not a trusted [[actor_trust]] entry")]
    UntrustedIssuer(String),
    #[error("algorithm `{0}` is not allowed for this [[actor_trust]] entry")]
    UnsupportedAlg(String),
    #[error("actor_token has no kid and the issuer has several keys")]
    MissingKid,
    #[error("no key with this kid at the actor token's issuer")]
    UnknownKid,
    #[error("actor_token signature verification failed: {0}")]
    BadSignature(String),
    #[error("actor_token aud does not contain `{0}`")]
    AudienceMismatch(String),
    #[error("actor_token expired")]
    Expired,
    #[error("actor_token is not valid yet (iat or nbf in the future)")]
    NotYetValid,
    #[error("actor_token claim `{0}` is missing or has the wrong type")]
    MissingClaim(&'static str),
    #[error("actor_token sub `{0}` is not a SPIFFE ID in the trust domain")]
    InvalidSpiffeId(String),
    #[error("actor_token sub `{0}` does not map to an agent")]
    UnmappedSubject(String),
    /// The keys of the `[[actor_trust]]` entry `trust` (its issuer, or `spiffe://` and its
    /// trust domain) cannot be fetched.
    #[error("cannot fetch the actor token issuer's keys: {detail}")]
    JwksUnavailable { trust: String, detail: String },
}

impl ActorTokenError {
    /// The stable `error_description` sub-code.
    pub fn description(&self) -> &'static str {
        match self {
            ActorTokenError::Malformed(_) => "actor_token_malformed",
            ActorTokenError::TypMismatch(_) => "actor_token_typ_mismatch",
            ActorTokenError::UntrustedIssuer(_) => "actor_token_untrusted_issuer",
            ActorTokenError::UnsupportedAlg(_) => "actor_token_unsupported_alg",
            ActorTokenError::MissingKid => "actor_token_missing_kid",
            ActorTokenError::UnknownKid => "actor_token_unknown_kid",
            ActorTokenError::BadSignature(_) => "actor_token_bad_signature",
            ActorTokenError::AudienceMismatch(_) => "actor_token_audience_mismatch",
            ActorTokenError::Expired => "actor_token_expired",
            ActorTokenError::NotYetValid => "actor_token_not_yet_valid",
            ActorTokenError::MissingClaim(_) => "actor_token_missing_claim",
            ActorTokenError::InvalidSpiffeId(_) => "actor_token_invalid_spiffe_id",
            ActorTokenError::UnmappedSubject(_) => "actor_token_unmapped_subject",
            ActorTokenError::JwksUnavailable { .. } => "jwks_unavailable",
        }
    }
}

/// The window of the `actor token issuer JWKS unavailable` line.
static JWKS_LOG: attenuo_core::log_limit::LogLimit =
    attenuo_core::log_limit::LogLimit::new(Duration::from_secs(60));

/// Log that the keys of the `[[actor_trust]]` entry `trust` could not be fetched, for one
/// request: at the caller's pace while the issuer is down, so a `warn` line per entry and
/// minute (with `suppressed`, the lines left out since), and the rest at `debug`. Each entry
/// has its own window. The entries are those of the configuration, so the keys are few.
fn jwks_unavailable_line(
    limit: &attenuo_core::log_limit::LogLimit,
    now: std::time::Instant,
    trust: &str,
    detail: &str,
) {
    match limit.allow_at(trust, now) {
        Some(suppressed) => tracing::warn!(
            trust = ?trust,
            detail = ?detail,
            suppressed,
            "actor token issuer JWKS unavailable"
        ),
        None => tracing::debug!(
            trust = ?trust,
            detail = ?detail,
            "actor token issuer JWKS unavailable"
        ),
    }
}

impl From<ActorTokenError> for ApiError {
    fn from(e: ActorTokenError) -> Self {
        let d = e.description();
        match e {
            // The fetch error names the JWKS URL and the transport failure: log it, do not
            // return it (SR-17).
            ActorTokenError::JwksUnavailable { trust, detail } => {
                jwks_unavailable_line(&JWKS_LOG, std::time::Instant::now(), &trust, &detail);
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    "the actor token issuer's keys cannot be fetched; try again later",
                )
            }
            // The verifier's text names the expected audience, the issuer, the SPIFFE id and
            // the signature library's complaint: log it at debug level and return only the
            // stable sub-code, as `detail` and `error_description` (SR-17).
            _ => {
                tracing::debug!(reason = d, detail = ?e.to_string(), "actor token refused");
                ApiError::bad_request("invalid_request", d)
            }
        }
        .with_description(d)
    }
}

impl ActorTokenError {
    /// The refusal for `e`, an error fetching or choosing a key of the entry `trust`
    /// ([`VerifiedActor::trust`]).
    fn from_keys(e: JwksError, trust: &str) -> Self {
        match e {
            JwksError::Unavailable(detail) => ActorTokenError::JwksUnavailable {
                trust: trust.to_owned(),
                detail,
            },
            JwksError::UnknownKid => ActorTokenError::UnknownKid,
            JwksError::MissingKid => ActorTokenError::MissingKid,
            JwksError::AlgMismatch { .. } => ActorTokenError::UnsupportedAlg(e.to_string()),
        }
    }
}

/// An actor token whose signature and claims have been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedActor {
    /// The attenuo agent id `sub` maps to.
    pub agent: String,
    /// `sub` as in the token (for SPIFFE, the SPIFFE ID).
    pub subject: String,
    /// The entry that vouched for it: its `issuer`, or `spiffe://<trust domain>`.
    pub trust: String,
    /// `exp`, unix seconds.
    pub expires_at: i64,
    /// The entry's `clock_skew_seconds`.
    pub clock_skew_seconds: u64,
    /// `jti`, when present and non-empty.
    pub jti: Option<String>,
    /// The key that verified the signature.
    pub(crate) key: KeyDigest,
}

impl VerifiedActor {
    /// The markers with which the token is used once at `at`, all recorded together
    /// (`crate::replay`): it may be valid at two tenants, so it has a second one with tenancy
    /// on.
    pub(crate) fn markers(&self, token: &str, at: UsedAt<'_>) -> Vec<Marker> {
        let used = crate::replay::Credential {
            kind: "actor",
            issuer: &self.trust,
            jti: self.jti.as_deref(),
            jws: token,
            key: self.key,
            expires_at: self.expires_at,
            clock_skew_seconds: self.clock_skew_seconds,
        };
        used.markers_at(at)
    }
}

struct Entry {
    config: ActorTrustConfig,
    /// Lowercased trust domain, for SPIFFE entries.
    trust_domain: Option<String>,
    /// [`VerifiedActor::trust`] for this entry.
    label: String,
    algs: Vec<Algorithm>,
    jwks: JwksCache,
}

impl Entry {
    /// Could this entry have issued a token with these unverified claims?
    fn matches(&self, iss: Option<&str>, sub: Option<&str>) -> bool {
        if let Some(want) = &self.config.issuer {
            if iss != Some(want.as_str()) {
                return false;
            }
        }
        if let Some(td) = &self.trust_domain {
            if !sub.and_then(parse_spiffe_id).is_some_and(|(t, _)| t == *td) {
                return false;
            }
        }
        true
    }

    /// Does this entry take a token with the header `typ` `typ`?
    fn takes_type(&self, typ: &str) -> bool {
        let listed = self.config.token_types.iter().flatten();
        PLAIN_TYPES
            .iter()
            .copied()
            .chain(listed.map(String::as_str))
            .any(|t| typ_is(typ, t))
    }
}

/// The configured `[[actor_trust]]` entries, each with its key cache.
pub struct ActorTrustRegistry {
    entries: Vec<Entry>,
    /// The `[[wag_issuers]]` `subject_prefix`es: an agent id under one is named only by that
    /// entry's Workload Authorization Grants, never by an actor token.
    reserved: Vec<String>,
}

impl ActorTrustRegistry {
    /// The tenant each entry's key cache fetches under (`None`: the platform's), in order.
    pub(crate) fn bound_to(&self) -> Vec<Option<&str>> {
        self.entries.iter().map(|e| e.jwks.bound_to()).collect()
    }

    /// Validate the entries and build their key caches. Logs each entry.
    pub fn from_config(entries: &[ActorTrustConfig]) -> anyhow::Result<Self> {
        Self::load(entries, false)
    }

    /// [`from_config`](Self::from_config), which logs nothing when `quiet`.
    pub(crate) fn load(entries: &[ActorTrustConfig], quiet: bool) -> anyhow::Result<Self> {
        // One client for every entry without `ca_pem_path`; an entry with one gets its own
        // (`build_entry`), so its extra roots are trusted for its fetches and no other.
        let client = crate::idp::jwks::fetch_client(FETCH_TIMEOUT, &[])?;
        let mut out: Vec<Entry> = Vec::with_capacity(entries.len());
        let mut listed = std::collections::BTreeSet::new();
        for cfg in entries {
            let entry = build_entry(cfg, &client)?;
            let shown = crate::idp::jwks::url_for_log(&entry.label);
            if !listed.insert((entry.config.issuer.clone(), entry.trust_domain.clone())) {
                anyhow::bail!("[[actor_trust]] `{shown}` is listed twice");
            }
            if !quiet {
                tracing::info!(trust = %shown, algs = ?cfg.allowed_algs, "trusted actor token issuer");
            }
            out.push(entry);
        }
        Ok(Self {
            entries: out,
            reserved: Vec::new(),
        })
    }

    /// These entries, refusing an actor token whose agent id starts with one of `prefixes`
    /// (the `[[wag_issuers]]` `subject_prefix`es) as `actor_token_unmapped_subject`. A `sub`
    /// or `spiffe_path` mapping can make any agent id, which no check at start can list.
    pub(crate) fn with_reserved_prefixes(mut self, prefixes: Vec<String>) -> Self {
        self.reserved = prefixes;
        self
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Verify `token` as an actor token at `now`. See the module docs for the order.
    pub async fn verify(
        &self,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<VerifiedActor, ActorTokenError> {
        let (header, payload) = peek(token)?;
        attenuo_token::jose::check_crit(&header)
            .map_err(|why| ActorTokenError::Malformed(why.into()))?;
        let typ = match header.get("typ") {
            None => None,
            Some(Value::String(typ)) if crate::idp::names_another_kind(typ, None) => {
                return Err(ActorTokenError::TypMismatch(format!(
                    "`{typ}` names another kind of token"
                )));
            }
            Some(Value::String(typ)) => Some(typ.as_str()),
            Some(_) => return Err(ActorTokenError::TypMismatch("it is not a string".into())),
        };
        let iss = payload.get("iss").and_then(Value::as_str);
        let sub = payload.get("sub").and_then(Value::as_str);
        let entry = self
            .entries
            .iter()
            .find(|e| e.matches(iss, sub))
            .ok_or_else(|| {
                ActorTokenError::UntrustedIssuer(match (iss, sub) {
                    (Some(i), _) => format!("`{i}`"),
                    (None, Some(s)) => format!("(no iss; sub `{s}`)"),
                    (None, None) => "(no iss, no sub)".into(),
                })
            })?;
        if let Some(typ) = typ.filter(|t| !entry.takes_type(t)) {
            return Err(ActorTokenError::TypMismatch(format!(
                "`{typ}` is neither `JWT`, `JOSE` nor one of the entry's token_types"
            )));
        }

        let alg_name = header.get("alg").and_then(Value::as_str).unwrap_or("");
        let alg = Algorithm::from_str(alg_name)
            .ok()
            .filter(|a| entry.algs.contains(a))
            .ok_or_else(|| ActorTokenError::UnsupportedAlg(alg_name.to_owned()))?;
        let kid = header.get("kid").and_then(Value::as_str);
        let key = entry
            .jwks
            .key_for(kid, alg)
            .await
            .map_err(|e| ActorTokenError::from_keys(e, &entry.label))?;

        let mut validation = Validation::new(alg);
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();
        let claims = jsonwebtoken::decode::<Map<String, Value>>(token, &key, &validation)
            .map_err(|e| match e.kind() {
                jsonwebtoken::errors::ErrorKind::InvalidSignature => {
                    ActorTokenError::BadSignature("signature does not match".into())
                }
                _ => ActorTokenError::BadSignature(e.to_string()),
            })?
            .claims;

        let (subject, expires_at) = check_claims(&claims, entry, now)?;
        let agent = map_subject(&entry.config.subject_to_agent, &subject)?;
        if self.reserved.iter().any(|p| agent.starts_with(p.as_str())) {
            tracing::warn!(
                trust = %entry.label,
                agent = ?agent,
                "actor token refused: its agent id is under the subject_prefix of a \
                 [[wag_issuers]] entry"
            );
            return Err(ActorTokenError::UnmappedSubject(subject));
        }
        Ok(VerifiedActor {
            agent,
            subject,
            trust: entry.label.clone(),
            expires_at,
            clock_skew_seconds: entry.config.clock_skew_seconds,
            jti: claims
                .get("jti")
                .and_then(Value::as_str)
                .filter(|j| !j.is_empty())
                .map(str::to_owned),
            key: KeyDigest::of(&key),
        })
    }
}

fn build_entry(
    cfg: &ActorTrustConfig,
    client: &crate::idp::jwks::FetchClient,
) -> anyhow::Result<Entry> {
    let nonempty = |o: &Option<String>| o.as_deref().is_some_and(|s| !s.is_empty());
    let label = match (&cfg.issuer, &cfg.spiffe_trust_domain) {
        (_, Some(td)) => format!("spiffe://{}", td.to_ascii_lowercase()),
        (Some(i), None) => i.clone(),
        (None, None) => "(unnamed)".into(),
    };
    let shown = crate::idp::jwks::url_for_log(&label);
    let fail = |msg: &str| anyhow::anyhow!("[[actor_trust]] `{shown}`: {msg}");
    if cfg.audience.is_empty() {
        return Err(fail("audience must not be empty"));
    }
    if cfg.issuer.as_deref() == Some("") {
        return Err(fail("issuer must not be empty"));
    }
    let url = match (
        nonempty(&cfg.jwks_url),
        nonempty(&cfg.spiffe_trust_domain),
        nonempty(&cfg.spiffe_bundle_url),
    ) {
        (true, false, false) => {
            if cfg.issuer.is_none() {
                return Err(fail("jwks_url needs issuer"));
            }
            cfg.jwks_url.clone().unwrap_or_default()
        }
        (false, true, true) => cfg.spiffe_bundle_url.clone().unwrap_or_default(),
        (false, true, false) => return Err(fail(
            "spiffe_trust_domain needs spiffe_bundle_url (the bundle endpoint is never discovered)",
        )),
        (false, false, true) => return Err(fail("spiffe_bundle_url needs spiffe_trust_domain")),
        _ => {
            return Err(fail(
                "set exactly one of jwks_url, or spiffe_trust_domain with spiffe_bundle_url",
            ))
        }
    };
    crate::idp::jwks::check_fetch_url(&url).map_err(|e| {
        fail(&format!(
            "key URL {:?}: {e}",
            crate::idp::jwks::url_for_log(&url)
        ))
    })?;
    let trust_domain = match &cfg.spiffe_trust_domain {
        Some(td) => {
            let td = td.to_ascii_lowercase();
            if !valid_trust_domain(&td) {
                return Err(fail("spiffe_trust_domain is not a valid trust domain name"));
            }
            Some(td)
        }
        None => None,
    };
    match &cfg.subject_to_agent {
        SubjectToAgent::SpiffePath if trust_domain.is_none() => {
            return Err(fail(
                "subject_to_agent = \"spiffe_path\" needs spiffe_trust_domain",
            ))
        }
        SubjectToAgent::Map(m) if m.is_empty() => {
            return Err(fail("subject_to_agent table is empty"))
        }
        SubjectToAgent::Map(m) if m.values().any(String::is_empty) => {
            return Err(fail("subject_to_agent maps a subject to an empty agent id"))
        }
        _ => {}
    }
    if let Some(types) = &cfg.token_types {
        if trust_domain.is_some() {
            return Err(fail(
                "token_types cannot be set with spiffe_trust_domain: the header typ of a \
                 JWT-SVID is JWT, JOSE or absent",
            ));
        }
        check_token_types(types).map_err(|e| fail(&format!("token_types {e}")))?;
    }
    if cfg.allowed_algs.is_empty() {
        return Err(fail("allowed_algs is empty"));
    }
    let algs = cfg
        .allowed_algs
        .iter()
        .map(|a| parse_asymmetric_alg(a))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| fail(&e))?;
    if cfg.jwks_ttl_seconds == 0 {
        return Err(fail("jwks_ttl_seconds must be positive"));
    }
    let client = crate::idp::jwks::entry_client(client, cfg.ca_pem_path.as_deref(), FETCH_TIMEOUT)
        .map_err(|e| fail(&e))?;
    let jwks = JwksCache::new(
        client,
        label.clone(),
        Some(url),
        Duration::from_secs(cfg.jwks_ttl_seconds),
    );
    Ok(Entry {
        config: cfg.clone(),
        trust_domain,
        label,
        algs,
        jwks,
    })
}

/// The rules of an entry's `token_types`: a non-empty list of media type names without
/// `application/`, each once, none of them [`PLAIN_TYPES`] and none another kind of token
/// ([`crate::idp::names_another_kind`]).
fn check_token_types(types: &[String]) -> Result<(), String> {
    if types.is_empty() {
        return Err("is empty: leave it out to accept only JWT, JOSE or no typ".into());
    }
    for (i, typ) in types.iter().enumerate() {
        if crate::idp::names_another_kind(typ, None) {
            return Err(format!(
                "holds {typ:?}, which names a kind of token that is never an actor token"
            ));
        }
        if PLAIN_TYPES.iter().any(|t| typ_is(typ, t)) {
            return Err(format!(
                "holds {typ:?}, which every entry accepts: leave it out"
            ));
        }
        if !is_media_subtype(typ) {
            return Err(format!(
                "holds {typ:?}, which is not a media type name without `application/`, such as \
                 `example+jwt`"
            ));
        }
        if types[..i].iter().any(|t| typ_is(typ, t)) {
            return Err(format!("holds {typ:?} twice (letter case does not count)"));
        }
    }
    Ok(())
}

/// Is `name` the name of a media subtype (RFC 6838 section 4.2)?
fn is_media_subtype(name: &str) -> bool {
    name.len() <= 127
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
}

/// Only asymmetric JWS algorithms: an HMAC "key" in a public JWKS would let anyone mint tokens.
fn parse_asymmetric_alg(name: &str) -> Result<Algorithm, String> {
    match Algorithm::from_str(name) {
        Err(_) => Err(format!("unknown algorithm `{name}`")),
        Ok(Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512) => {
            Err(format!("symmetric algorithm `{name}` is not allowed"))
        }
        Ok(a) => Ok(a),
    }
}

type JsonObject = Map<String, Value>;

/// Decode header and payload without verifying anything.
fn peek(token: &str) -> Result<(JsonObject, JsonObject), ActorTokenError> {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ActorTokenError::Malformed(
            "expected three dot-separated parts".into(),
        ));
    };
    let part = |s: &str, what: &str| -> Result<JsonObject, ActorTokenError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|e| ActorTokenError::Malformed(format!("{what}: {e}")))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| ActorTokenError::Malformed(format!("{what}: {e}")))
    };
    Ok((part(h, "header")?, part(p, "payload")?))
}

/// Check `iss`, `aud`, `exp`, `nbf`, `iat` and `sub`; return `sub` and `exp`.
fn check_claims(
    claims: &JsonObject,
    entry: &Entry,
    now: OffsetDateTime,
) -> Result<(String, i64), ActorTokenError> {
    let cfg = &entry.config;
    if let Some(want) = &cfg.issuer {
        if claims.get("iss").and_then(Value::as_str) != Some(want.as_str()) {
            return Err(ActorTokenError::UntrustedIssuer(
                claims
                    .get("iss")
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "(none)".into()),
            ));
        }
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(a)) => *a == cfg.audience,
        Some(Value::Array(list)) => list.iter().any(|a| a.as_str() == Some(&cfg.audience)),
        _ => false,
    };
    if !aud_ok {
        return Err(ActorTokenError::AudienceMismatch(cfg.audience.clone()));
    }
    let now = now.unix_timestamp();
    let skew = i64::try_from(cfg.clock_skew_seconds).unwrap_or(i64::MAX);
    let exp = numeric_date(claims, "exp").ok_or(ActorTokenError::MissingClaim("exp"))?;
    if now >= exp.saturating_add(skew) {
        return Err(ActorTokenError::Expired);
    }
    for name in ["nbf", "iat"] {
        let at = optional_numeric_date(claims, name)
            .map_err(|NotANumericDate| ActorTokenError::MissingClaim(name))?;
        if at.is_some_and(|t| t > now.saturating_add(skew)) {
            return Err(ActorTokenError::NotYetValid);
        }
    }
    let sub = match claims.get("sub").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => s.to_owned(),
        _ => return Err(ActorTokenError::MissingClaim("sub")),
    };
    if let Some(td) = &entry.trust_domain {
        match parse_spiffe_id(&sub) {
            Some((t, _)) if t == *td => {}
            _ => return Err(ActorTokenError::InvalidSpiffeId(sub)),
        }
    }
    Ok((sub, exp))
}

/// The agent id for `sub`.
fn map_subject(mapping: &SubjectToAgent, sub: &str) -> Result<String, ActorTokenError> {
    match mapping {
        SubjectToAgent::Sub => Ok(sub.to_owned()),
        SubjectToAgent::SpiffePath => parse_spiffe_id(sub)
            .map(|(_, path)| path.trim_start_matches('/').to_owned())
            .ok_or_else(|| ActorTokenError::InvalidSpiffeId(sub.to_owned())),
        SubjectToAgent::Map(m) => m
            .get(sub)
            .cloned()
            .ok_or_else(|| ActorTokenError::UnmappedSubject(sub.to_owned())),
    }
}

fn valid_trust_domain(td: &str) -> bool {
    !td.is_empty()
        && td
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-._".contains(&b))
}

/// Split a SPIFFE ID of a workload into (trust domain, path) per the SPIFFE ID spec: scheme
/// `spiffe`, lowercase trust domain of `[a-z0-9.-_]`, a non-empty path of `/`-separated
/// segments of `[a-zA-Z0-9.-_]` that are neither empty, `.` nor `..`; no query, fragment,
/// port or user info.
pub(crate) fn parse_spiffe_id(id: &str) -> Option<(String, String)> {
    let rest = id.strip_prefix("spiffe://")?;
    let (td, path) = rest.split_once('/')?;
    if !valid_trust_domain(td) {
        return None;
    }
    for seg in path.split('/') {
        let ok = !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b));
        if !ok {
            return None;
        }
    }
    Some((td.to_owned(), format!("/{path}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// The `actor token issuer JWKS unavailable` line is bounded per `[[actor_trust]]` entry:
    /// one warn line per entry and minute, a second entry's outage in the same minute writes
    /// its own, and the next line of an entry says how many of its lines were left out.
    #[test]
    fn jwks_unavailable_lines_are_bounded_per_trust_entry() {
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
        // A dispatcher that lives as long as the process keeps tracing's cached interest in
        // this test's events.
        static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));

        let limit = attenuo_core::log_limit::LogLimit::new(Duration::from_secs(60));
        let t0 = std::time::Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        tracing::subscriber::with_default(sub, || {
            super::jwks_unavailable_line(&limit, at(0), "ci-a", "down");
            super::jwks_unavailable_line(&limit, at(1), "ci-a", "down");
            super::jwks_unavailable_line(&limit, at(2), "ci-b", "down");
            super::jwks_unavailable_line(&limit, at(3), "ci-b", "down");
            super::jwks_unavailable_line(&limit, at(60), "ci-a", "down");
        });
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let warned: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("WARN") && l.contains("actor token issuer JWKS unavailable"))
            .collect();
        assert_eq!(warned.len(), 3, "{text}");
        assert!(warned[0].contains("ci-a") && warned[0].contains("suppressed=0"));
        assert!(warned[1].contains("ci-b"), "{}", warned[1]);
        assert!(
            warned[2].contains("ci-a") && warned[2].contains("suppressed=1"),
            "{}",
            warned[2]
        );
    }

    fn spiffe_cfg() -> ActorTrustConfig {
        ActorTrustConfig {
            issuer: None,
            jwks_url: None,
            spiffe_trust_domain: Some("example.org".into()),
            spiffe_bundle_url: Some("https://spire.example.org/bundle".into()),
            ca_pem_path: None,
            audience: "attenuo".into(),
            subject_to_agent: SubjectToAgent::SpiffePath,
            allowed_algs: vec!["ES256".into(), "RS256".into()],
            jwks_ttl_seconds: 300,
            clock_skew_seconds: 60,
            token_types: None,
        }
    }

    fn entry(cfg: ActorTrustConfig) -> Entry {
        build_entry(
            &cfg,
            &crate::idp::jwks::fetch_client(FETCH_TIMEOUT, &[]).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn spiffe_ids_are_parsed_strictly() {
        assert_eq!(
            parse_spiffe_id("spiffe://example.org/ns/agents/sa/coder").unwrap(),
            ("example.org".into(), "/ns/agents/sa/coder".into())
        );
        for bad in [
            "spiffe://example.org",
            "spiffe://example.org/",
            "spiffe://Example.org/a",
            "spiffe://example.org//a",
            "spiffe://example.org/a/../b",
            "spiffe://example.org/a?x=1",
            "spiffe://example.org:443/a",
            "spiffe://u@example.org/a",
            "https://example.org/a",
        ] {
            assert!(parse_spiffe_id(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn subjects_map_to_agents() {
        let id = "spiffe://example.org/ns/agents/sa/coder";
        assert_eq!(map_subject(&SubjectToAgent::Sub, id).unwrap(), id);
        assert_eq!(
            map_subject(&SubjectToAgent::SpiffePath, id).unwrap(),
            "ns/agents/sa/coder"
        );
        let table = SubjectToAgent::Map(BTreeMap::from([(id.into(), "coder".into())]));
        assert_eq!(map_subject(&table, id).unwrap(), "coder");
        assert_eq!(
            map_subject(&table, "spiffe://example.org/other")
                .unwrap_err()
                .description(),
            "actor_token_unmapped_subject"
        );
    }

    #[test]
    fn entries_are_validated() {
        let ok = |c: ActorTrustConfig| ActorTrustRegistry::from_config(&[c]).is_ok();
        assert!(ok(spiffe_cfg()));
        assert!(!ok(ActorTrustConfig {
            spiffe_bundle_url: None,
            ..spiffe_cfg()
        }));
        assert!(!ok(ActorTrustConfig {
            jwks_url: Some("https://x/jwks".into()),
            ..spiffe_cfg()
        }));
        assert!(!ok(ActorTrustConfig {
            allowed_algs: vec!["HS256".into()],
            ..spiffe_cfg()
        }));
        assert!(!ok(ActorTrustConfig {
            audience: String::new(),
            ..spiffe_cfg()
        }));
        assert!(!ok(ActorTrustConfig {
            spiffe_trust_domain: Some("bad domain".into()),
            ..spiffe_cfg()
        }));
        let generic = ActorTrustConfig {
            issuer: Some("https://wl.example".into()),
            jwks_url: Some("https://wl.example/jwks".into()),
            spiffe_trust_domain: None,
            spiffe_bundle_url: None,
            subject_to_agent: SubjectToAgent::Sub,
            ..spiffe_cfg()
        };
        assert!(ok(generic.clone()));
        assert!(!ok(ActorTrustConfig {
            issuer: None,
            ..generic.clone()
        }));
        assert!(!ok(ActorTrustConfig {
            subject_to_agent: SubjectToAgent::SpiffePath,
            ..generic.clone()
        }));
        assert!(ActorTrustRegistry::from_config(&[generic.clone(), generic]).is_err());
    }

    /// S-8: key URLs are https, or plain http on a loopback host (local development).
    #[test]
    fn key_urls_must_be_https_or_loopback_http_s8() {
        let generic = |url: &str| ActorTrustConfig {
            issuer: Some("https://wl.example".into()),
            jwks_url: Some(url.into()),
            spiffe_trust_domain: None,
            spiffe_bundle_url: None,
            subject_to_agent: SubjectToAgent::Sub,
            ..spiffe_cfg()
        };
        let spiffe = |url: &str| ActorTrustConfig {
            spiffe_bundle_url: Some(url.into()),
            ..spiffe_cfg()
        };
        for ok in [
            "https://wl.example/jwks",
            "http://127.0.0.1:9/jwks",
            "http://localhost/b",
        ] {
            ActorTrustRegistry::from_config(&[generic(ok)]).unwrap();
            ActorTrustRegistry::from_config(&[spiffe(ok)]).unwrap();
        }
        for bad in [
            "http://wl.example/jwks",
            "http://10.0.0.5:8081/bundle",
            "ftp://x/y",
        ] {
            for cfg in [generic(bad), spiffe(bad)] {
                let err = ActorTrustRegistry::from_config(&[cfg])
                    .err()
                    .expect("must refuse")
                    .to_string();
                assert!(err.contains("must be https://"), "{bad}: {err}");
                assert!(err.contains(bad), "{bad}: {err}");
            }
        }
        for cfg in [generic, spiffe].map(|c: fn(&str) -> _| c("https://u:s3cret@wl.example/k")) {
            let err = ActorTrustRegistry::from_config(&[cfg]).err().unwrap();
            let want = "key URL \"https://***@wl.example/k\": carries user info";
            assert!(err.to_string().contains(want), "{err}");
        }
    }

    /// RFC 7515 section 4.1.11: an actor token with `crit` is `actor_token_malformed`, before
    /// the entry is chosen. Without `crit` the same token goes on to that choice (it matches
    /// no entry here).
    #[tokio::test]
    async fn an_actor_token_with_crit_is_refused_first() {
        let enc = |v: Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(&v).unwrap());
        let reg = ActorTrustRegistry::from_config(&[spiffe_cfg()]).unwrap();
        let now = OffsetDateTime::from_unix_timestamp(1_000_000).unwrap();
        let token = |crit: Option<Value>| {
            let mut header = serde_json::json!({"alg": "ES256", "kid": "k1", "typ": "JWT"});
            if let Some(c) = crit {
                header["crit"] = c;
            }
            format!(
                "{}.{}.{}",
                enc(header),
                enc(
                    serde_json::json!({"sub": "spiffe://evil.org/a", "aud": "attenuo",
                                       "exp": 1_000_100})
                ),
                enc(serde_json::json!("sig")),
            )
        };
        let e = reg.verify(&token(None), now).await.unwrap_err();
        assert_eq!(e.description(), "actor_token_untrusted_issuer");
        for crit in [
            serde_json::json!(["exp"]),
            serde_json::json!([]),
            serde_json::json!("exp"),
        ] {
            let e = reg
                .verify(&token(Some(crit.clone())), now)
                .await
                .unwrap_err();
            assert_eq!(e.description(), "actor_token_malformed", "{crit}");
        }
    }

    /// A token of another kind is refused on its `typ`, before the entry is chosen: attenuo's
    /// own token, and the statement it signs for a token broker (ADR-0046).
    #[tokio::test]
    async fn a_token_of_another_kind_is_refused_on_its_typ() {
        let enc = |v: Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(&v).unwrap());
        let reg = ActorTrustRegistry::from_config(&[spiffe_cfg()]).unwrap();
        let now = OffsetDateTime::from_unix_timestamp(1_000_000).unwrap();
        for (typ, want) in [
            ("JWT", "actor_token_untrusted_issuer"),
            ("attenuo+jwt", "actor_token_typ_mismatch"),
            ("attenuo-user+jwt", "actor_token_typ_mismatch"),
            ("application/Attenuo-User+JWT", "actor_token_typ_mismatch"),
        ] {
            let token = format!(
                "{}.{}.{}",
                enc(serde_json::json!({"alg": "ES256", "kid": "k1", "typ": typ})),
                enc(
                    serde_json::json!({"sub": "spiffe://evil.org/a", "aud": "attenuo",
                                       "exp": 1_000_100})
                ),
                enc(serde_json::json!("sig")),
            );
            let e = reg.verify(&token, now).await.unwrap_err();
            assert_eq!(e.description(), want, "{typ}");
        }
    }

    #[test]
    fn entry_selection_uses_issuer_and_trust_domain() {
        let e = entry(spiffe_cfg());
        assert!(e.matches(None, Some("spiffe://example.org/a")));
        assert!(e.matches(Some("anything"), Some("spiffe://example.org/a")));
        assert!(!e.matches(None, Some("spiffe://evil.org/a")));
        assert!(!e.matches(None, None));
        let pinned = entry(ActorTrustConfig {
            issuer: Some("https://spire.example.org".into()),
            ..spiffe_cfg()
        });
        assert!(!pinned.matches(None, Some("spiffe://example.org/a")));
        assert!(pinned.matches(
            Some("https://spire.example.org"),
            Some("spiffe://example.org/a")
        ));
    }

    #[test]
    fn claim_checks_have_stable_codes() {
        let e = entry(spiffe_cfg());
        let now = OffsetDateTime::from_unix_timestamp(1_000_000).unwrap();
        let base = serde_json::json!({
            "sub": "spiffe://example.org/agents/coder", "aud": ["x", "attenuo"],
            "exp": 1_000_100, "iat": 999_990,
        });
        let check = |patch: &[(&str, Value)], drop: Option<&str>| {
            let mut c = base.as_object().unwrap().clone();
            for (k, v) in patch {
                c.insert((*k).into(), v.clone());
            }
            if let Some(k) = drop {
                c.remove(k);
            }
            check_claims(&c, &e, now)
        };
        assert_eq!(
            check(&[], None).unwrap(),
            ("spiffe://example.org/agents/coder".into(), 1_000_100)
        );
        let code = |r: Result<(String, i64), ActorTokenError>| r.unwrap_err().description();
        assert_eq!(
            code(check(&[("aud", "nope".into())], None)),
            "actor_token_audience_mismatch"
        );
        assert_eq!(
            code(check(&[("exp", 999_900.into())], None)),
            "actor_token_expired"
        );
        assert_eq!(code(check(&[], Some("exp"))), "actor_token_missing_claim");
        assert_eq!(
            code(check(&[("nbf", 1_000_500.into())], None)),
            "actor_token_not_yet_valid"
        );
        assert_eq!(
            code(check(
                &[("sub", "spiffe://evil.org/agents/coder".into())],
                None
            )),
            "actor_token_invalid_spiffe_id"
        );
        assert_eq!(code(check(&[], Some("sub"))), "actor_token_missing_claim");
        // Within the skew is still fine.
        assert!(check(&[("exp", 999_970.into())], None).is_ok());
        // `nbf` and `iat` are optional. One that is present must be a number.
        for name in ["nbf", "iat"] {
            for bad in crate::idp::not_numeric_dates() {
                assert_eq!(
                    check(&[(name, bad.clone())], None),
                    Err(ActorTokenError::MissingClaim(name)),
                    "{name} {bad}"
                );
            }
            assert!(check(&[], Some(name)).is_ok(), "{name}");
            assert!(check(&[(name, 999_000.into())], None).is_ok(), "{name}");
            assert!(check(&[(name, 1_000_060.into())], None).is_ok(), "{name}");
            assert_eq!(
                code(check(&[(name, 1_000_061.into())], None)),
                "actor_token_not_yet_valid",
                "{name}"
            );
        }
    }

    #[test]
    fn the_keys_of_an_actor_token_name_its_tenant_or_its_signing_input() {
        let v = |jti: Option<&str>| VerifiedActor {
            agent: "coder".into(),
            subject: "s".into(),
            trust: "spiffe://example.org".into(),
            expires_at: 10,
            clock_skew_seconds: 5,
            jti: jti.map(Into::into),
            key: KeyDigest::of(&jsonwebtoken::DecodingKey::from_ed_der(&[1; 32])),
        };
        use attenuo_core::TenantId;
        let (default, acme) = (TenantId::default_tenant(), TenantId::parse("acme").unwrap());
        let at = |tenant, tenancy| UsedAt { tenant, tenancy };
        // SHA-256 of `h.p`.
        let digest = "51d8565d6e5e78f1d0ca89a5b420e30f5b1c6bb75f5453abe42f6c448fac999b";
        let no_jti = format!("actor-sha256\n{digest}");
        let acmes_no_jti = format!("tenant-actor-sha256\n[\"acme\",\"{digest}\"]");
        let marker = |key: &str, until: i64| (key.to_owned(), until);
        let first = marker("actor\nspiffe://example.org\nj", 15);
        let acmes = "tenant-actor\n[\"acme\",\"spiffe://example.org\",\"j\"]";
        let token = v(Some("j"));
        let shared = token.markers("h.p.s", at(&default, true)).remove(1);
        assert!(shared.0.starts_with("actor-signed\n"), "{shared:?}");
        assert_eq!(shared.1, 610);
        assert_eq!(
            token.markers("h.p.s", at(&default, false)),
            std::slice::from_ref(&first)
        );
        assert_eq!(
            token.markers("h.p.s", at(&default, true)),
            [first, shared.clone()]
        );
        assert_eq!(
            token.markers("h.p.another-signature", at(&acme, true)),
            [marker(acmes, 15), shared.clone()]
        );
        for (tenant, tenancy, own) in [
            (&default, false, &no_jti),
            (&default, true, &no_jti),
            (&acme, true, &acmes_no_jti),
        ] {
            let at = at(tenant, tenancy);
            let mut all = vec![marker(own, 15), shared.clone()];
            all.truncate(if tenancy { 2 } else { 1 });
            assert_eq!(v(None).markers("h.p.s1", at), all);
            assert_eq!(v(None).markers("h.p.s2", at), all);
            for (other, same) in v(None).markers("h.q.s", at).iter().zip(&all) {
                assert_ne!(other, same);
            }
        }
    }
}

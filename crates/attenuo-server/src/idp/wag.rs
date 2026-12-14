//! Workload Authorization Grant (WAG) intake: the verifier and the claim mapping
//! (experimental, [ADR-0042](../../docs/decisions/0042-workload-authorization-grant-intake.md),
//! [design](../../docs/design/wag-intake.md)).
//!
//! A WAG is a JWT a Workload Identity Provider (WIP) signs for one of its agents. The agent
//! sends it to `POST /token` as an RFC 7523 JWT bearer assertion
//! (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `assertion=<WAG>`), the grant
//! type an ID-JAG uses too. The request flow is in [`super::intake`]; everything that reads
//! the draft's names is here.
//!
//! **The draft.** Every value taken from draft-carleton-workload-authz-grant-02 is one of the
//! constants below, each naming its section, so a correction for a later revision is a change
//! of one line. They were checked against the draft's full text (design page, section 1).
//!
//! **Off unless configured.** With no `[[wag_issuers]]` entry nothing here runs: a JWT bearer
//! assertion goes to the ID-JAG verifier as before, whatever its `typ`
//! ([`WagRegistry::takes`]).
//!
//! # Verification
//!
//! 1. [`WagRegistry::takes`]: with at least one entry, an assertion whose header `typ` is
//!    [`WAG_TYP`] is a WAG; anything else goes to the ID-JAG path. This only routes.
//! 2. [`WagRegistry::find`]: the unverified `iss` (exact, byte for byte) and, for an issuer
//!    shared by several entries, the entry's tenant claim select one entry, or
//!    `untrusted_issuer`, `missing_claim` or `tenant_mismatch`, before any network call.
//! 3. [`refuse_unread_claims`]: a `cnf` claim, of any value, is `wag_cnf_unsupported`; a
//!    `scope` claim, of any value, is `wag_scope_unsupported` (no scope map yet).
//! 4. [`WagRegistry::verify`]: `typ` again (exact media type, `typ_mismatch`); `alg` in the
//!    entry's `allowed_algs` (asymmetric only); the key by `kid`, only from the entry's `jwks`
//!    or `jwks_url` (never from the header's `jku`, `jwk`, `x5u` or `x5c`, which are not
//!    read); the signature; `sub` text rules (`wag_subject_invalid`); `iss`, `aud` (this
//!    server's issuer, as a single string), `exp`, `iat`, `nbf` with the entry's clock skew;
//!    `exp` after `iat` (`wag_lifetime_invalid`) and `exp - iat` at most
//!    `max_assertion_lifetime_seconds` (`wag_lifetime_too_long`); `jti` required.
//!
//! `nickname` is never read.

use std::str::FromStr;
use std::time::Duration;

use attenuo_core::{CapabilitySet, OriginatingUser};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Map, Value};
use time::OffsetDateTime;

use super::jwks::{self, CachedKey, JwksCache, JwksError};
use super::{check_claims, numeric_date, parse_asymmetric_alg, peek, typ_is, IntakeError};
use crate::config::{capability_set, Config, SubjectToAgent, WagClientAuth, WagIssuerConfig};

// ---------------------------------------------------------------------------------------------
// The draft's values: draft-carleton-workload-authz-grant-02. Each is one line to correct.
// ---------------------------------------------------------------------------------------------

/// The `profile` value of an entry that follows draft-carleton-workload-authz-grant-02.
pub(crate) const PROFILE_DRAFT_02: &str = "draft-carleton-workload-authz-grant-02";
/// The profiles this server implements; an entry naming any other refuses to start.
pub(crate) const PROFILES: &[&str] = &[PROFILE_DRAFT_02];
/// The header `typ` of a WAG (draft -02 §5.1; media type registered in §11).
pub(crate) const WAG_TYP: &str = "oauth-wag+jwt";
/// The grant profile a server lists in `authorization_grant_profiles_supported` (draft -02
/// §8, registered in §11). Not served yet: the RFC 8414 metadata document
/// (`crate::routes::discovery`) will list it in the change that adds WAG metadata (design
/// page, section 11, PR 2). Kept here so that every draft value stays in one place.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const GRANT_PROFILE: &str = "urn:ietf:params:oauth:grant-profile:wag";
// The claims a WAG must carry (draft -02 §5.1) are `iss`, `sub`, `aud`, `exp`, `iat` and
// `jti`: the first five are the ones `super::check_claims` requires of every hop-0 credential;
// `sub` and `jti` are read by name below. `aud` is a single value (§5.1).
/// The WAG's `sub`: the agent, unique within its provider (draft -02 §4, §5.1).
const CLAIM_SUB: &str = "sub";
/// The WAG's `jti` (draft -02 §5.1). The draft does not require single use (§9, an open
/// issue); attenuo does.
const CLAIM_JTI: &str = "jti";
/// The WAG's optional `scope` (draft -02 §5.1): space-separated scopes the server may grant a
/// subset of. Not read yet: a WAG that carries one is refused (`wag_scope_unsupported`) until
/// an entry can map scopes to capabilities.
const CLAIM_SCOPE: &str = "scope";
/// The WAG's optional display name (draft -02 §5.1), which must never decide anything (§10).
/// Never read; named only so that `attribute_claims` can refuse it.
pub(crate) const CLAIM_NICKNAME: &str = "nickname";

// ---------------------------------------------------------------------------------------------
// attenuo's own rules (not from the draft).
// ---------------------------------------------------------------------------------------------

/// A `cnf` claim: the draft defines none, so a WAG that carries one is refused rather than
/// read as a bearer WAG, and a later binding is never dropped silently.
const CLAIM_CNF: &str = "cnf";
/// The audit record's `credential` and the log line's `credential` of a WAG intake.
pub(crate) const CREDENTIAL: &str = "wag";
/// The most bytes a WAG's `sub` may have.
pub(crate) const MAX_SUB_BYTES: usize = 255;
/// The most bytes of `subject_prefix` + `sub`, the agent id and originating subject a WAG
/// names. attenuo has no other limit on agent ids; this is the WAG path's own.
pub(crate) const MAX_PRINCIPAL_BYTES: usize = 255;
/// The most bytes an entry's `subject_prefix` may have, so that a `sub` of a useful length
/// still fits in [`MAX_PRINCIPAL_BYTES`].
pub(crate) const MAX_PREFIX_BYTES: usize = 128;
/// The highest `max_assertion_lifetime_seconds` an entry may set.
pub(crate) const MAX_ASSERTION_LIFETIME_CAP: u64 = 3600;
/// Claims `attribute_claims` may not name: the ones the verifier reads, the WAG's `scope`,
/// the derived `mfa`, and `nickname` (draft -02 §10).
const NOT_ATTRIBUTES: &[&str] = &[
    CLAIM_NICKNAME,
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    CLAIM_SCOPE,
    super::claims::MFA_ATTRIBUTE,
];
/// Timeout for JWKS requests, as for `[[idps]]`.
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Where an entry's keys come from.
enum Keys {
    /// `jwks`, read at start.
    Inline(Vec<CachedKey>),
    /// `jwks_url`, through the key cache `[[idps]]` use.
    Fetched(JwksCache),
}

impl Keys {
    async fn key_for(&self, kid: Option<&str>, alg: Algorithm) -> Result<DecodingKey, JwksError> {
        match self {
            Keys::Inline(keys) => jwks::select(keys, kid, alg)?.ok_or(JwksError::UnknownKid),
            Keys::Fetched(cache) => cache.key_for(kid, alg).await,
        }
    }
}

/// One checked `[[wag_issuers]]` entry.
pub(crate) struct WagEntry {
    pub(crate) config: WagIssuerConfig,
    algs: Vec<Algorithm>,
    keys: Keys,
    /// `capabilities`, parsed.
    pub(crate) ceiling: CapabilitySet,
}

impl WagEntry {
    /// How refusals at start name the entry.
    fn label(&self) -> String {
        label(&self.config)
    }
}

fn label(cfg: &WagIssuerConfig) -> String {
    match &cfg.tenant_value {
        Some(t) => format!(
            "[[wag_issuers]] `{}` (tenant {})",
            cfg.issuer.escape_debug(),
            t.escape_debug()
        ),
        None => format!("[[wag_issuers]] `{}`", cfg.issuer.escape_debug()),
    }
}

/// The checked `[[wag_issuers]]`.
pub(crate) struct WagRegistry {
    entries: Vec<WagEntry>,
    /// `[issuer] issuer` (a tenant's own under tenancy): the only `aud` a WAG may carry.
    our_issuer: String,
}

/// A WAG whose signature and claims have been checked.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct VerifiedWag {
    /// `iss`.
    pub(crate) issuer: String,
    /// `sub`, as the WAG has it.
    pub(crate) sub: String,
    /// `subject_prefix` + `sub`: the root agent id and the originating subject.
    pub(crate) principal: String,
    /// `exp`, unix seconds.
    pub(crate) expires_at: i64,
    /// The whole verified payload.
    claims: Map<String, Value>,
    /// The key the WAG is used once under: the entry and `jti`.
    pub(crate) replay_key: String,
    /// Until when the replay marker must live: `exp` plus the entry's clock skew.
    pub(crate) replay_until: i64,
}

impl WagRegistry {
    /// Check `config.wag_issuers` against the rest of `config` and build each entry's keys.
    /// `config.issuer.issuer` is the `aud` every WAG must carry.
    ///
    /// # Errors
    ///
    /// On any rule of the config reference's `[[wag_issuers]]` section, naming the entry.
    pub(crate) fn from_config(config: &Config) -> anyhow::Result<Self> {
        let list = &config.wag_issuers;
        let mut entries: Vec<WagEntry> = Vec::with_capacity(list.len());
        if list.is_empty() {
            return Ok(Self {
                entries,
                our_issuer: config.issuer.issuer.clone(),
            });
        }
        let shared = jwks::fetch_client(FETCH_TIMEOUT, &[])?;
        for cfg in list {
            check_entry(cfg, config)?;
            let name = label(cfg);
            let algs = cfg
                .allowed_algs
                .iter()
                .map(|a| parse_asymmetric_alg(a))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| anyhow::anyhow!("{name}: allowed_algs: {e}"))?;
            let keys = match (&cfg.jwks, &cfg.jwks_url) {
                (Some(text), None) => Keys::Inline(
                    crate::clientauth::inline_signing_keys(text)
                        .map_err(|e| anyhow::anyhow!("{name}: jwks: {e}"))?,
                ),
                (None, Some(url)) => {
                    jwks::check_fetch_url(url)
                        .map_err(|e| anyhow::anyhow!("{name}: jwks_url {url:?}: {e}"))?;
                    let client =
                        jwks::entry_client(&shared, cfg.ca_pem_path.as_deref(), FETCH_TIMEOUT)
                            .map_err(|e| anyhow::anyhow!("{name}: {e}"))?;
                    // As for `[[agents]] jwks_url`: in `client_auth = "none"` anyone may send
                    // a WAG, so a made-up `kid` must not cost the WIP's real keys. A failed
                    // refetch for an unknown `kid` keeps the keys still within their TTL, and
                    // a failed fetch holds the next one back.
                    Keys::Fetched(JwksCache::with_parser(
                        client,
                        cfg.issuer.clone(),
                        Some(url.clone()),
                        Duration::from_secs(cfg.jwks_ttl_seconds),
                        jwks::FailurePolicy {
                            backoff: crate::clientauth::CLIENT_JWKS_FAILURE_BACKOFF,
                            keep_fresh_keys: true,
                            warn: false,
                        },
                        |doc, issuer| Ok(jwks::parse_jwks(doc, issuer)),
                    ))
                }
                _ => anyhow::bail!("{name}: set exactly one of jwks and jwks_url"),
            };
            let ceiling = ceiling_of(cfg).map_err(|e| anyhow::anyhow!("{name}: {e}"))?;
            if let Some(other) = entries.iter().find(|e| overlaps(&e.config, cfg)) {
                anyhow::bail!(
                    "{name} and {}: an assertion could match both entries. Entries with one \
                     issuer must all set tenant_claim, with the same claim name, and each a \
                     different tenant_value",
                    other.label()
                );
            }
            if let Some(other) = entries.iter().find(|e| {
                e.config.subject_prefix.starts_with(&cfg.subject_prefix)
                    || cfg.subject_prefix.starts_with(&e.config.subject_prefix)
            }) {
                anyhow::bail!(
                    "{name}: subject_prefix {:?} and the subject_prefix {:?} of {} overlap \
                     (one starts with the other): one WIP could name an agent in the other's \
                     space",
                    cfg.subject_prefix,
                    other.config.subject_prefix,
                    other.label()
                );
            }
            tracing::warn!(
                entry = %name,
                profile = %cfg.profile,
                "[[wag_issuers]] is experimental: it may change in any release (ADR-0042)"
            );
            if config.idps.iter().any(|i| i.issuer == cfg.issuer) {
                tracing::info!(
                    entry = %name,
                    "this issuer is also an [[idps]] entry; the header typ keeps its WAGs and \
                     its ID tokens or ID-JAGs apart"
                );
            }
            entries.push(WagEntry {
                config: cfg.clone(),
                algs,
                keys,
                ceiling,
            });
        }
        Ok(Self {
            entries,
            our_issuer: config.issuer.issuer.clone(),
        })
    }

    /// The tenant each entry's key cache fetches under (`None`: the platform's), for the
    /// entries with `jwks_url`.
    pub(crate) fn bound_to(&self) -> Vec<Option<&str>> {
        self.entries
            .iter()
            .filter_map(|e| match &e.keys {
                Keys::Fetched(cache) => Some(cache.bound_to()),
                Keys::Inline(_) => None,
            })
            .collect()
    }

    /// Whether every entry has `client_auth = "platform"`: then the client is authenticated
    /// before the WAG names an entry, so a caller without the platform's credentials learns
    /// nothing about which issuers are trusted.
    pub(crate) fn all_platform(&self) -> bool {
        !self.entries.is_empty()
            && self
                .entries
                .iter()
                .all(|e| e.config.client_auth == WagClientAuth::Platform)
    }

    /// The `subject_prefix` of each entry: agent ids under one of them are the WAG path's
    /// alone (`crate::actor::ActorTrustRegistry` refuses an actor token that maps to one).
    pub(crate) fn prefixes(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|e| e.config.subject_prefix.clone())
            .collect()
    }

    /// Does this JWT bearer `assertion` go to the WAG path? Only with at least one entry, and
    /// only when its header `typ` is [`WAG_TYP`]. This only routes: [`Self::verify`] checks
    /// `typ` again, and the ID-JAG verifier refuses any `typ` but its own.
    pub(crate) fn takes(&self, assertion: &str) -> bool {
        !self.entries.is_empty()
            && peek(assertion)
                .ok()
                .and_then(|(header, _)| {
                    header.get("typ").and_then(Value::as_str).map(str::to_owned)
                })
                .is_some_and(|t| typ_is(&t, WAG_TYP))
    }

    /// The entry `assertion` names, from its unverified `iss` (exact) and, for a shared
    /// issuer, its tenant claim. No network call.
    ///
    /// # Errors
    ///
    /// `malformed_token`; `missing_claim` (no `iss`, or no tenant claim for a shared issuer);
    /// `untrusted_issuer`; `tenant_mismatch` (the tenant claim names no entry, or is not a
    /// string).
    pub(crate) fn find(&self, assertion: &str) -> Result<&WagEntry, IntakeError> {
        let (_, payload) = peek(assertion)?;
        let iss = payload
            .get("iss")
            .and_then(Value::as_str)
            .ok_or(IntakeError::MissingClaim("iss"))?;
        let mut candidates = self.entries.iter().filter(|e| e.config.issuer == iss);
        let first = candidates
            .next()
            .ok_or_else(|| IntakeError::WagUntrustedIssuer(iss.to_owned()))?;
        // All entries of one issuer name the same claim (checked at start).
        let Some(claim) = &first.config.tenant_claim else {
            return Ok(first);
        };
        match payload.get(claim.as_str()) {
            None => Err(IntakeError::MissingClaim("the entry's tenant_claim")),
            Some(Value::String(value)) => std::iter::once(first)
                .chain(candidates)
                .find(|e| e.config.tenant_value.as_deref() == Some(value.as_str()))
                .ok_or_else(|| IntakeError::TenantMismatch(Some(value.clone()))),
            Some(_) => Err(IntakeError::TenantMismatch(None)),
        }
    }

    /// Verify `assertion` as a WAG of `entry` at `now` (steps in the module docs).
    ///
    /// # Errors
    ///
    /// The intake codes of the module docs.
    pub(crate) async fn verify(
        &self,
        entry: &WagEntry,
        assertion: &str,
        now: OffsetDateTime,
    ) -> Result<VerifiedWag, IntakeError> {
        let (header, _) = peek(assertion)?;
        let typ = header.get("typ").and_then(Value::as_str);
        if !typ.is_some_and(|t| typ_is(t, WAG_TYP)) {
            return Err(IntakeError::TypMismatch(typ.map(str::to_owned)));
        }
        let cfg = &entry.config;
        let alg_name = header.get("alg").and_then(Value::as_str).unwrap_or("");
        let alg = Algorithm::from_str(alg_name)
            .ok()
            .filter(|a| entry.algs.contains(a))
            .ok_or_else(|| IntakeError::UnsupportedAlg(alg_name.to_owned()))?;
        // The key only from the entry: `jku`, `jwk`, `x5u` and `x5c` are not read.
        let kid = header.get("kid").and_then(Value::as_str);
        let key = entry.keys.key_for(kid, alg).await?;
        let mut validation = Validation::new(alg);
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();
        let claims = jsonwebtoken::decode::<Map<String, Value>>(assertion, &key, &validation)
            .map_err(|e| match e.kind() {
                jsonwebtoken::errors::ErrorKind::InvalidSignature => {
                    IntakeError::BadSignature("signature does not match".into())
                }
                _ => IntakeError::BadSignature(e.to_string()),
            })?
            .claims;
        // Before the common checks, which would call an empty `sub` a missing one.
        if let Some(Value::String(sub)) = claims.get(CLAIM_SUB) {
            check_sub(sub, &cfg.subject_prefix)?;
        }
        let sub = check_claims(
            &claims,
            &cfg.issuer,
            &self.our_issuer,
            now,
            cfg.clock_skew_seconds,
        )?;
        // `aud` is a single value (draft -02 §5.1): this server's issuer as a string, which
        // `check_claims` compared. An array, even of one element, is refused.
        if !matches!(claims.get("aud"), Some(Value::String(_))) {
            return Err(IntakeError::AudienceMismatch(self.our_issuer.clone()));
        }
        // `check_claims` required both.
        let exp = numeric_date(&claims, "exp").ok_or(IntakeError::MissingClaim("exp"))?;
        let iat = numeric_date(&claims, "iat").ok_or(IntakeError::MissingClaim("iat"))?;
        if exp <= iat {
            return Err(IntakeError::WagLifetimeInvalid);
        }
        let lifetime = exp.saturating_sub(iat);
        if lifetime > i64::try_from(cfg.max_assertion_lifetime_seconds).unwrap_or(i64::MAX) {
            return Err(IntakeError::WagLifetimeTooLong {
                lifetime,
                max: cfg.max_assertion_lifetime_seconds,
            });
        }
        let jti = match claims.get(CLAIM_JTI) {
            Some(Value::String(j)) if !j.is_empty() => j.clone(),
            _ => return Err(IntakeError::MissingClaim("jti")),
        };
        let skew = i64::try_from(cfg.clock_skew_seconds).unwrap_or(i64::MAX);
        Ok(VerifiedWag {
            issuer: cfg.issuer.clone(),
            principal: format!("{}{sub}", cfg.subject_prefix),
            replay_key: replay_key(cfg, &jti),
            replay_until: exp.saturating_add(skew),
            sub,
            expires_at: exp,
            claims,
        })
    }
}

/// Refuse a WAG with a claim this server cannot honour yet, of any value (even `null`), from
/// its unverified payload: before anything is used up, and again after the signature check
/// would change nothing. A `cnf` claim (the draft defines no binding, and one must never be
/// dropped), and a `scope` claim (no entry can map scopes to capabilities yet, and the
/// grant's own limit must never be ignored).
///
/// # Errors
///
/// `wag_cnf_unsupported`, `wag_scope_unsupported`, or `malformed_token` when the payload does
/// not decode.
pub(crate) fn refuse_unread_claims(assertion: &str) -> Result<(), IntakeError> {
    let (_, payload) = peek(assertion)?;
    if payload.contains_key(CLAIM_CNF) {
        return Err(IntakeError::WagCnfUnsupported);
    }
    if payload.contains_key(CLAIM_SCOPE) {
        return Err(IntakeError::WagScopeUnsupported);
    }
    Ok(())
}

/// The originating user of a verified WAG: the workload. `subject` = the principal, `issuer`
/// = `iss`, `authenticated_at` = `iat`, `attributes` = the entry's `attribute_claims` that are
/// present and not null, plus `mfa = false`. `nickname` is never copied (refused at start).
///
/// # Errors
///
/// `missing_claim` when `iat` is not a time this server can represent.
pub(crate) fn originating_user(
    entry: &WagEntry,
    wag: &VerifiedWag,
) -> Result<OriginatingUser, IntakeError> {
    let iat = numeric_date(&wag.claims, "iat").ok_or(IntakeError::MissingClaim("iat"))?;
    let authenticated_at =
        OffsetDateTime::from_unix_timestamp(iat).map_err(|_| IntakeError::MissingClaim("iat"))?;
    let mut attributes: std::collections::BTreeMap<String, Value> = entry
        .config
        .attribute_claims
        .iter()
        .filter_map(|name| {
            wag.claims
                .get(name)
                .filter(|v| !v.is_null())
                .map(|v| (name.clone(), v.clone()))
        })
        .collect();
    attributes.insert(super::claims::MFA_ATTRIBUTE.into(), Value::Bool(false));
    Ok(OriginatingUser {
        subject: wag.principal.clone(),
        issuer: wag.issuer.clone(),
        authenticated_at,
        attributes,
    })
}

/// The `wag` member of the audit record's arguments: the profile, the raw `sub`, and the
/// tenant value when the entry has one.
pub(crate) fn audit_member(entry: &WagEntry, wag: &VerifiedWag) -> Value {
    let mut out = serde_json::json!({
        "profile": entry.config.profile,
        "sub": wag.sub,
    });
    if let Some(t) = &entry.config.tenant_value {
        out["tenant"] = t.clone().into();
    }
    out
}

/// The replay key of a WAG: the entry (its issuer and tenant value, neither of which holds a
/// newline) and `jti`, in a namespace of its own.
fn replay_key(cfg: &WagIssuerConfig, jti: &str) -> String {
    format!(
        "wag\n{}\n{}\n{jti}",
        cfg.issuer,
        cfg.tenant_value.as_deref().unwrap_or("")
    )
}

/// The `sub` rules: not empty, at most [`MAX_SUB_BYTES`] bytes and, with `prefix`, at most
/// [`MAX_PRINCIPAL_BYTES`]; no control character, no invisible formatting character
/// (bidirectional controls, zero-width characters, line and paragraph separators, and the
/// rest of `crate::tenancy::access`'s list), and no white space at either end, so that an
/// agent id reads as what it is in logs, records and policies.
fn check_sub(sub: &str, prefix: &str) -> Result<(), IntakeError> {
    if sub.is_empty() {
        return Err(IntakeError::WagSubjectInvalid("empty"));
    }
    if sub.len() > MAX_SUB_BYTES || prefix.len() + sub.len() > MAX_PRINCIPAL_BYTES {
        return Err(IntakeError::WagSubjectInvalid(
            "longer than 255 bytes with the entry's subject_prefix",
        ));
    }
    if sub.chars().any(char::is_control) {
        return Err(IntakeError::WagSubjectInvalid("holds a control character"));
    }
    if sub.chars().any(crate::tenancy::access::is_invisible) {
        return Err(IntakeError::WagSubjectInvalid(
            "holds an invisible formatting character",
        ));
    }
    if sub.trim() != sub {
        return Err(IntakeError::WagSubjectInvalid(
            "starts or ends with white space",
        ));
    }
    Ok(())
}

/// Could one assertion match both entries? Only entries of one issuer can; they must all
/// name the same tenant claim and each a different value.
fn overlaps(a: &WagIssuerConfig, b: &WagIssuerConfig) -> bool {
    if a.issuer != b.issuer {
        return false;
    }
    match (&a.tenant_claim, &b.tenant_claim) {
        (Some(ca), Some(cb)) => ca != cb || a.tenant_value == b.tenant_value,
        _ => true,
    }
}

/// `capabilities`, parsed and checked as a `[[root_grants]]` entry's are.
fn ceiling_of(cfg: &WagIssuerConfig) -> Result<CapabilitySet, String> {
    if cfg.capabilities.is_empty() {
        return Err("capabilities is empty; list what a token from this entry may carry".into());
    }
    let caps = capability_set(&cfg.capabilities).map_err(|e| format!("capabilities: {e}"))?;
    caps.validate_size()
        .map_err(|e| format!("capabilities: {e}"))?;
    for cap in caps.iter() {
        cap.validate().map_err(|e| format!("capabilities: {e}"))?;
        if cap.server != "*" {
            crate::config::check_server_name(&cap.server)
                .map_err(|e| format!("capabilities: {e}"))?;
        }
        cap.validate_limits().map_err(|e| {
            format!("capabilities: {e}; no token may carry it, so every intake would fail")
        })?;
    }
    Ok(caps)
}

/// The checks of one entry that need no other entry (overlaps are checked by the caller).
fn check_entry(cfg: &WagIssuerConfig, config: &Config) -> anyhow::Result<()> {
    let name = label(cfg);
    if !PROFILES.contains(&cfg.profile.as_str()) {
        anyhow::bail!(
            "{name}: profile {:?} is not one this server implements ({})",
            cfg.profile,
            PROFILES.join(", ")
        );
    }
    check_issuer(&cfg.issuer).map_err(|e| anyhow::anyhow!("{name}: issuer: {e}"))?;
    if cfg.allowed_algs.is_empty() {
        anyhow::bail!("{name}: allowed_algs is empty");
    }
    if cfg.ca_pem_path.is_some() && cfg.jwks_url.is_none() {
        anyhow::bail!("{name}: ca_pem_path is only for the fetches of jwks_url");
    }
    match (cfg.client_auth, &cfg.platform_client) {
        (WagClientAuth::None, None) => {}
        (WagClientAuth::None, Some(_)) => {
            anyhow::bail!("{name}: platform_client is set, but client_auth is \"none\"")
        }
        (WagClientAuth::Platform, None) => {
            anyhow::bail!("{name}: client_auth = \"platform\" needs platform_client")
        }
        (WagClientAuth::Platform, Some(p)) => {
            if !config.agents.iter().any(|a| a.id == *p) {
                anyhow::bail!(
                    "{name}: platform_client `{}` is not an [[agents]] id",
                    p.escape_debug()
                );
            }
            // The platform client authenticates with its client credentials, which `[token]
            // actor_auth = "actor_token"` refuses for every other request: the two together
            // would open a way in that setting closes.
            if config.token.actor_auth == crate::config::ActorAuth::ActorToken {
                anyhow::bail!(
                    "{name}: client_auth = \"platform\" authenticates the platform with client \
                     credentials, which [token] actor_auth = \"actor_token\" refuses; use \
                     client_auth = \"none\", or another actor_auth"
                );
            }
        }
    }
    match (&cfg.tenant_claim, &cfg.tenant_value) {
        (None, None) => {}
        (Some(claim), Some(value)) => {
            if !crate::config::claim_name_ok(claim) {
                anyhow::bail!(
                    "{name}: tenant_claim must be a name of 1 to 128 bytes with no control \
                     character"
                );
            }
            if value.is_empty() || value.chars().any(char::is_control) {
                anyhow::bail!("{name}: tenant_value must not be empty or hold a control character");
            }
        }
        _ => anyhow::bail!("{name}: set tenant_claim and tenant_value together, or neither"),
    }
    check_prefix(&cfg.subject_prefix)
        .map_err(|e| anyhow::anyhow!("{name}: subject_prefix: {e}"))?;
    let prefix = cfg.subject_prefix.as_str();
    // Agent ids of other kinds under this prefix (`[[agents]]` is checked with the agents
    // list, at start and at each reload: `crate::clientauth::ClientRules`).
    for (i, g) in config.root_grants.iter().enumerate() {
        if g.agent.starts_with(prefix) {
            anyhow::bail!(
                "{name}: subject_prefix {prefix:?} is the start of the agent of [[root_grants]] \
                 entry {i}"
            );
        }
    }
    for t in &config.actor_trust {
        match &t.subject_to_agent {
            SubjectToAgent::Map(m) => {
                if let Some(agent) = m.values().find(|a| a.starts_with(prefix)) {
                    anyhow::bail!(
                        "{name}: subject_prefix {prefix:?} is the start of the agent `{}` an \
                         [[actor_trust]] subject_to_agent maps to",
                        agent.escape_debug()
                    );
                }
            }
            // The agent ids of a SPIFFE entry start with its trust domain's ID. Other agent ids
            // these modes make cannot be listed here; `crate::actor::ActorTrustRegistry`
            // refuses an actor token whose agent id falls under a prefix.
            SubjectToAgent::Sub | SubjectToAgent::SpiffePath => {
                if let Some(td) = &t.spiffe_trust_domain {
                    let ids = format!("spiffe://{td}/");
                    if ids.starts_with(prefix) || prefix.starts_with(&ids) {
                        anyhow::bail!(
                            "{name}: subject_prefix {prefix:?} overlaps {ids:?}, where the agent \
                             ids of the [[actor_trust]] entry of trust domain `{}` start",
                            td.escape_debug()
                        );
                    }
                }
            }
        }
    }
    if let Some(c) = cfg
        .attribute_claims
        .iter()
        .find(|c| NOT_ATTRIBUTES.contains(&c.as_str()))
    {
        anyhow::bail!(
            "{name}: attribute_claims may not name `{}` ({})",
            c.escape_debug(),
            if c == CLAIM_NICKNAME {
                "it is for display only and must never decide anything"
            } else {
                "the verifier reads it, or the server derives it"
            }
        );
    }
    if !(1..=MAX_ASSERTION_LIFETIME_CAP).contains(&cfg.max_assertion_lifetime_seconds) {
        anyhow::bail!(
            "{name}: max_assertion_lifetime_seconds must be between 1 and \
             {MAX_ASSERTION_LIFETIME_CAP}"
        );
    }
    if cfg.max_token_ttl_seconds == 0 {
        anyhow::bail!("{name}: max_token_ttl_seconds must be positive");
    }
    if cfg.jwks_ttl_seconds == 0 {
        anyhow::bail!("{name}: jwks_ttl_seconds must be positive");
    }
    Ok(())
}

/// `issuer`: an `https` URL (plain `http` only on a loopback host), with a host, no query, no
/// fragment, and no control character (which a URL parser would drop silently).
fn check_issuer(issuer: &str) -> Result<(), String> {
    if issuer.chars().any(char::is_control) {
        return Err("holds a control character".into());
    }
    jwks::check_fetch_url(issuer)?;
    let url = reqwest::Url::parse(issuer).map_err(|e| format!("not a URL ({e})"))?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err("must have no query and no fragment".into());
    }
    Ok(())
}

/// `subject_prefix`: not empty, at most [`MAX_PREFIX_BYTES`] bytes, no control or invisible
/// formatting character, not under the reserved
/// `urn:attenuo:`, and no prefix that a WAG's `sub` could complete into a reserved subject
/// or the reserved agent id `attenuo`.
fn check_prefix(prefix: &str) -> Result<(), String> {
    use crate::routes::{AUDIT_SERVER, RESERVED_SUBJECT_PREFIX};
    if prefix.is_empty() {
        return Err("must not be empty".into());
    }
    if prefix.len() > MAX_PREFIX_BYTES {
        return Err(format!("is longer than {MAX_PREFIX_BYTES} bytes"));
    }
    if prefix.chars().any(char::is_control) {
        return Err("holds a control character".into());
    }
    if prefix.chars().any(crate::tenancy::access::is_invisible) {
        return Err("holds an invisible formatting character".into());
    }
    if prefix.starts_with(RESERVED_SUBJECT_PREFIX) || RESERVED_SUBJECT_PREFIX.starts_with(prefix) {
        return Err(format!(
            "subjects under {RESERVED_SUBJECT_PREFIX:?} are reserved for the server's own \
             records"
        ));
    }
    if AUDIT_SERVER.starts_with(prefix) {
        return Err(format!(
            "a sub could complete it into the reserved agent id `{AUDIT_SERVER}`"
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "wag_tests.rs"]
mod tests;

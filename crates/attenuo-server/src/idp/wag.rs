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
//!    `scope` claim is `wag_scope_unsupported` for an entry without `[wag_issuers.scopes]`,
//!    and, for an entry with one, `wag_scope_invalid` unless it is a string of scopes
//!    separated by single spaces, and `wag_scope_unmapped` when it names a scope the map does
//!    not hold ([`granted_scopes`]).
//! 4. [`WagRegistry::verify`]: `typ` again (exact media type, `typ_mismatch`); `alg` in the
//!    entry's `allowed_algs` (asymmetric only); the key by `kid`, only from the entry's `jwks`
//!    or `jwks_url` (never from the header's `jku`, `jwk`, `x5u` or `x5c`, which are not
//!    read); the signature; `sub` text rules (`wag_subject_invalid`); `iss`, `aud` (this
//!    server's issuer, as a single string), `exp`, `iat`, `nbf` with the entry's clock skew;
//!    `exp` after `iat` (`wag_lifetime_invalid`) and `exp - iat` at most
//!    `max_assertion_lifetime_seconds` (`wag_lifetime_too_long`); `jti` required.
//!
//! `nickname` is never read.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};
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
/// §8, registered in §11): the RFC 8414 metadata document (`crate::discovery`) lists it, with
/// the JWT bearer grant in `grant_types_supported`, when at least one entry is set.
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
/// subset of. Read through the entry's `[wag_issuers.scopes]` ([`granted_scopes`]); a WAG that
/// carries one to an entry without that map is refused (`wag_scope_unsupported`).
const CLAIM_SCOPE: &str = "scope";
/// The separator of the scopes in the `scope` claim (draft -02 §5.1, "space separated", as
/// RFC 6749 §3.3): one space, never another white space character.
const SCOPE_SEPARATOR: char = ' ';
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
/// The most `[[wag_issuers]]` entries a server takes. Each entry holds an even part of half
/// the replay store's markers and of `[limits] rate_limit_max_keys`: past this many, an
/// entry's part of the markers would fall under [`MIN_ENTRY_MARKERS`].
pub(crate) const MAX_ENTRIES: usize = 32;
/// The fewest replay markers one entry is meant to hold with tenancy off: half the replay
/// store's capacity divided among [`MAX_ENTRIES`] entries is above it. With tenancy on the
/// entries' half comes from the default tenant's reserve, and many entries can leave each
/// less: the server warns at start.
pub(crate) const MIN_ENTRY_MARKERS: usize = 1_000;
const _: () =
    assert!(crate::replay::DEFAULT_REPLAY_CAPACITY / 2 / MAX_ENTRIES >= MIN_ENTRY_MARKERS);
/// Under this many keys in an entry's own table of `[limits] token_requests_per_minute`, the
/// server warns at start: a few workloads inside their minute fill it.
pub(crate) const MIN_ENTRY_WORKLOAD_KEYS: usize = 100;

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
    /// `[limits] token_requests_per_minute` for this entry's workloads: a table of the entry's
    /// own, apart from the `[[agents]]` table and from the other entries', of
    /// `rate_limit_max_keys` divided among the entries (at least one key). `None` when the
    /// limit is off.
    pub(crate) workloads: Option<crate::limits::RateLimiter>,
    /// The live replay markers this entry's grants hold, and the most they may hold.
    pub(crate) markers: Arc<MarkerShare>,
    /// `[wag_issuers.scopes]`, checked: what each scope of a WAG's `scope` claim stands for.
    /// `None` without the table.
    scopes: Option<BTreeMap<String, CapabilitySet>>,
    /// `requests_per_minute`: one key, the whole entry, counted once a WAG verifies and before
    /// its workload. `None` when it is 0.
    pub(crate) bucket: Option<crate::limits::RateLimiter>,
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
        let count = list.len();
        if count > MAX_ENTRIES {
            anyhow::bail!(
                "[[wag_issuers]] has {count} entries, more than {MAX_ENTRIES}: each entry holds \
                 an even part of the replay markers and of [limits] rate_limit_max_keys, and \
                 past {MAX_ENTRIES} entries a part is too small to be of use"
            );
        }
        let tenancy_on = config.tenancy.as_ref().is_some_and(|t| t.enabled);
        let share = marker_share(count, tenancy_on);
        if share < MIN_ENTRY_MARKERS {
            // With tenancy on the entries' half comes from the default tenant's reserve, which
            // is smaller than the whole store: many entries leave each a small part.
            tracing::warn!(
                entries = count,
                share,
                "[[wag_issuers]] has so many entries that each holds a small part of the replay \
                 markers: an entry at its part refuses its grants (replay_cache_full) until \
                 some expire; use fewer entries, or shorter max_assertion_lifetime_seconds"
            );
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
            let scopes = match &cfg.scopes {
                None => None,
                Some(map) if map.is_empty() => anyhow::bail!(
                    "{name}: [wag_issuers.scopes] maps no scope; map at least one, or leave the \
                     table out (a WAG with a scope claim is then refused)"
                ),
                Some(map) => Some(
                    super::ceiling::scope_map("[wag_issuers.scopes]", map)
                        .map_err(|e| anyhow::anyhow!("{name}: {e}"))?,
                ),
            };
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
            let workloads = workload_table(&config.limits, count);
            if workloads.is_some() && workload_keys(&config.limits, count) < MIN_ENTRY_WORKLOAD_KEYS
            {
                tracing::warn!(
                    entry = %name,
                    keys = workload_keys(&config.limits, count),
                    "[limits] rate_limit_max_keys divided among the [[wag_issuers]] entries \
                     leaves this entry's table of workloads few keys: a few workloads inside \
                     their minute refuse the entry's new ones (raise rate_limit_max_keys)"
                );
            }
            entries.push(WagEntry {
                config: cfg.clone(),
                algs,
                keys,
                ceiling,
                workloads,
                markers: Arc::new(MarkerShare::new(share)),
                scopes,
                bucket: (cfg.requests_per_minute > 0).then(|| {
                    crate::limits::RateLimiter::new(
                        cfg.requests_per_minute,
                        crate::limits::RATE_WINDOW,
                        1,
                    )
                }),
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
    /// before the WAG names an entry, and refused unless it is the `platform_client` of some
    /// entry, so a caller that is not a platform (without credentials, or an `[[agents]]`
    /// client that is no entry's platform) learns nothing about which issuers are trusted.
    pub(crate) fn all_platform(&self) -> bool {
        !self.entries.is_empty()
            && self
                .entries
                .iter()
                .all(|e| e.config.client_auth == WagClientAuth::Platform)
    }

    /// Whether `client` is the `platform_client` of some entry.
    pub(crate) fn is_platform_client(&self, client: &str) -> bool {
        self.entries
            .iter()
            .any(|e| e.config.platform_client.as_deref() == Some(client))
    }

    /// The `issuer` of each entry, in order.
    pub(crate) fn issuers(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|e| e.config.issuer.as_str())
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

/// Refuse, from its unverified payload, a WAG with a claim `entry` cannot honour: before
/// anything is used up, and again after the signature check would change nothing. A `cnf`
/// claim of any value, even `null` (the draft defines no binding, and one must never be
/// dropped), and a `scope` claim [`granted_scopes`] refuses (the grant's own limit must never
/// be ignored).
///
/// # Errors
///
/// `wag_cnf_unsupported`; the refusals of [`granted_scopes`]; `malformed_token` when the
/// payload does not decode.
pub(crate) fn refuse_unread_claims(entry: &WagEntry, assertion: &str) -> Result<(), IntakeError> {
    let (_, payload) = peek(assertion)?;
    if payload.contains_key(CLAIM_CNF) {
        return Err(IntakeError::WagCnfUnsupported);
    }
    granted_scopes(entry, &payload).map(|_| ())
}

/// The scopes a WAG's `scope` claim names and the capabilities they stand for under `entry`'s
/// `[wag_issuers.scopes]`; `None` when the WAG has no `scope` claim. Every scope must be
/// mapped: a WAG whose claim names one that is not is refused whole, never narrowed to the
/// scopes that are, so the platform learns that its grant was not read as it meant it.
///
/// # Errors
///
/// `wag_scope_unsupported`: the entry has no scope map (any value of the claim, even
/// `null`). `wag_scope_invalid`: the claim is not a string of scopes separated by single
/// spaces (not a string, empty, or with an empty scope). `wag_scope_unmapped`: a scope the map
/// does not hold.
pub(crate) fn granted_scopes(
    entry: &WagEntry,
    claims: &Map<String, Value>,
) -> Result<Option<(Vec<String>, CapabilitySet)>, IntakeError> {
    let Some(value) = claims.get(CLAIM_SCOPE) else {
        return Ok(None);
    };
    let Some(map) = &entry.scopes else {
        return Err(IntakeError::WagScopeUnsupported);
    };
    let text = value.as_str().ok_or(IntakeError::WagScopeInvalid)?;
    // Repeated scopes are read once, so a long claim of one scope costs one lookup.
    let mut names = std::collections::BTreeSet::new();
    for scope in text.split(SCOPE_SEPARATOR) {
        if scope.is_empty() {
            return Err(IntakeError::WagScopeInvalid);
        }
        names.insert(scope);
    }
    let mut named = CapabilitySet::new();
    for scope in &names {
        let set = map.get(*scope).ok_or(IntakeError::WagScopeUnmapped)?;
        for cap in set.iter() {
            named.insert(cap.clone());
        }
    }
    Ok(Some((
        names.into_iter().map(str::to_owned).collect(),
        named,
    )))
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

/// The `wag` member of the audit record's arguments: the profile, the raw `sub`, the tenant
/// value when the entry has one, and the scopes of the WAG's `scope` claim that narrowed the
/// ceiling when it has one (each a key of the entry's `[wag_issuers.scopes]`, sorted).
pub(crate) fn audit_member(
    entry: &WagEntry,
    wag: &VerifiedWag,
    scopes: Option<&[String]>,
) -> Value {
    let mut out = serde_json::json!({
        "profile": entry.config.profile,
        "sub": wag.sub,
    });
    if let Some(t) = &entry.config.tenant_value {
        out["tenant"] = t.clone().into();
    }
    if let Some(names) = scopes {
        out["scopes"] = names.into();
    }
    out
}

/// The scopes and capabilities of a verified WAG's `scope` claim ([`granted_scopes`] on its
/// verified payload).
///
/// # Errors
///
/// As [`granted_scopes`].
pub(crate) fn verified_scopes(
    entry: &WagEntry,
    wag: &VerifiedWag,
) -> Result<Option<(Vec<String>, CapabilitySet)>, IntakeError> {
    granted_scopes(entry, &wag.claims)
}

/// The keys of the table [`WagEntry::workloads`] of one of `count` entries.
fn workload_keys(limits: &crate::config::LimitsSection, count: usize) -> usize {
    (usize::try_from(limits.rate_limit_max_keys).unwrap_or(usize::MAX) / count.max(1)).max(1)
}

/// The table [`WagEntry::workloads`] of one of `count` entries.
fn workload_table(
    limits: &crate::config::LimitsSection,
    count: usize,
) -> Option<crate::limits::RateLimiter> {
    (limits.token_requests_per_minute > 0).then(|| {
        crate::limits::RateLimiter::new(
            limits.token_requests_per_minute,
            crate::limits::RATE_WINDOW,
            workload_keys(limits, count),
        )
    })
}

/// The most live replay markers one of `count` entries may hold: the entries together hold at
/// most half of the markers the default tenant may hold, each an even part of that half (at
/// least one), so the other half stays for client assertions, actor tokens, the `[[idps]]`
/// credentials and the other entries. The default tenant may hold the whole replay store with
/// tenancy off, and with tenancy on only the reserve the other tenants cannot take
/// ([`crate::config::tenants_total`]): the entries' half is taken from that reserve, never
/// from the part the tenants may fill.
pub(crate) fn marker_share(count: usize, tenancy_on: bool) -> usize {
    let whole = crate::replay::DEFAULT_REPLAY_CAPACITY;
    let reserve = if tenancy_on {
        whole.saturating_sub(
            usize::try_from(crate::config::tenants_total(whole as u64)).unwrap_or(whole),
        )
    } else {
        whole
    };
    (reserve / 2 / count.max(1)).max(1)
}

/// The live replay markers of one entry's grants, counted by this process: a grant is
/// recorded only while the entry holds fewer than its share ([`marker_share`]). The count
/// starts at zero when the process starts; the markers of grants used before are not read
/// back from the store.
pub(crate) struct MarkerShare {
    cap: std::sync::atomic::AtomicUsize,
    live: Mutex<MarkerCount>,
    /// Tests: run at the start of each [`MarkerShare::take`], with no lock held.
    #[cfg(test)]
    hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

#[derive(Default)]
struct MarkerCount {
    /// How many markers end at each instant (unix seconds).
    by_end: BTreeMap<i64, usize>,
    held: usize,
}

impl MarkerCount {
    fn expire(&mut self, now: i64) {
        let live = self.by_end.split_off(&now.saturating_add(1));
        let gone: usize = self.by_end.values().sum();
        self.held = self.held.saturating_sub(gone);
        self.by_end = live;
    }
}

impl MarkerShare {
    fn new(cap: usize) -> Self {
        Self {
            cap: std::sync::atomic::AtomicUsize::new(cap.max(1)),
            live: Mutex::new(MarkerCount::default()),
            #[cfg(test)]
            hook: Mutex::new(None),
        }
    }

    /// Tests: run `hook` at the start of each [`MarkerShare::take`].
    #[cfg(test)]
    pub(crate) fn set_hook(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.hook.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(hook));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MarkerCount> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The most live markers the entry may hold.
    pub(crate) fn cap(&self) -> usize {
        self.cap.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Tests: hold at most `cap` markers from now on.
    #[cfg(test)]
    pub(crate) fn set_cap(&self, cap: usize) {
        self.cap
            .store(cap.max(1), std::sync::atomic::Ordering::Release);
    }

    /// The live markers held at `now` (unix seconds).
    #[cfg(test)]
    pub(crate) fn held(&self, now: i64) -> usize {
        let mut c = self.lock();
        c.expire(now);
        c.held
    }

    /// A place for one marker that lives until `until`, or `None` when the entry holds its
    /// share at `now`. The place is given back when the returned value is dropped without
    /// [`MarkerPlace::keep`].
    pub(crate) fn take(self: &Arc<Self>, until: i64, now: i64) -> Option<MarkerPlace> {
        #[cfg(test)]
        {
            let hook = self
                .hook
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        let mut c = self.lock();
        c.expire(now);
        if c.held >= self.cap() {
            return None;
        }
        c.held += 1;
        *c.by_end.entry(until).or_default() += 1;
        Some(MarkerPlace {
            share: Arc::clone(self),
            until,
            kept: false,
        })
    }
}

/// One place of a [`MarkerShare`], held while the marker is written.
pub(crate) struct MarkerPlace {
    share: Arc<MarkerShare>,
    until: i64,
    kept: bool,
}

impl MarkerPlace {
    /// The marker was recorded: the place stays taken until the marker expires.
    pub(crate) fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for MarkerPlace {
    fn drop(&mut self) {
        if self.kept {
            return;
        }
        let mut c = self.share.lock();
        if let Some(n) = c.by_end.get_mut(&self.until) {
            *n -= 1;
            if *n == 0 {
                c.by_end.remove(&self.until);
            }
            c.held = c.held.saturating_sub(1);
        }
    }
}

/// The agent id `assertion` names for `entry` (`subject_prefix` + its `sub`), read before its
/// signature is checked: for refusals that need no more than that. `None` without a string
/// `sub`.
pub(crate) fn named_principal(entry: &WagEntry, assertion: &str) -> Option<String> {
    let (_, payload) = peek(assertion).ok()?;
    let sub = payload.get(CLAIM_SUB)?.as_str()?;
    Some(format!("{}{sub}", entry.config.subject_prefix))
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
            // In `sub` mode the agent ids of a SPIFFE entry are its SPIFFE IDs, which start
            // with its trust domain's ID. In `spiffe_path` mode they are the IDs' paths alone,
            // which could be anything, as could a `sub`-mode id of an entry without a trust
            // domain: those cannot be listed here, and `crate::actor::ActorTrustRegistry`
            // refuses an actor token whose agent id falls under a prefix.
            SubjectToAgent::SpiffePath => {}
            SubjectToAgent::Sub => {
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
    if cfg.requests_per_minute > crate::config::MAX_LIMITS_COUNT {
        anyhow::bail!(
            "{name}: requests_per_minute must be at most {}",
            crate::config::MAX_LIMITS_COUNT
        );
    }
    // With `[token] dpop = "off"` a proof on a request binds nothing, so no request could
    // meet the entry's rule.
    if cfg.require_dpop && config.token.dpop == crate::config::DpopMode::Off {
        anyhow::bail!(
            "{name}: require_dpop = true needs DPoP, which [token] dpop = \"off\" turns off"
        );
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
    // Case-insensitive, as `crate::routes::is_reserved_subject` is at request time.
    let lower = prefix.to_ascii_lowercase();
    if lower.starts_with(RESERVED_SUBJECT_PREFIX) || RESERVED_SUBJECT_PREFIX.starts_with(&lower) {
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

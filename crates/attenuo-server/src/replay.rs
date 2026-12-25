//! One-time use of the credentials `POST /token` and `POST /approvals/{id}` consume.
//!
//! - **IdP intake.** An OIDC ID token or ID-JAG mints at most one root token. The key is the
//!   credential's (`iss`, `jti`), or the SHA-256 of its signing input when it carries no
//!   `jti`; which keys it has with tenancy on is said below. The entry lives until the
//!   credential's `exp` plus the IdP's clock skew, the last instant it could be accepted.
//! - **Exchange.** A parent token delegates to a given actor at most once. The key is the
//!   parent's `jti` and the actor, and the entry lives until the parent's `exp`. A parent can
//!   still delegate to any number of different agents; re-delegating to the same agent needs a
//!   new parent token. Renewal (`POST /token/renew`) is the way to keep a child alive.
//! - **Actor token.** An `actor_token` authenticates one request: an exchange, or a hop-0
//!   intake (where it is recorded together with the IdP credential, so a request refused for
//!   one does not use up the other). The key is the
//!   `[[actor_trust]]` entry and the token's `jti`, or the SHA-256 of its signing input when it
//!   has none; the entry lives until its `exp` plus the entry's clock skew.
//! - **Approval ID token.** An approver's ID token decides one approval
//!   (`routes/approvals.rs`), keyed and timed like an intake credential.
//!
//! A replay is `400 invalid_grant` with `error_description` `replayed`. The markers live in
//! the lease store ([`attenuo_audit::ReplayStore`]): with a database file they are rows of its
//! `used_credentials` table, so a credential redeemed before a restart stays redeemed; with
//! `sqlite_path = ":memory:"` they go with the process, like everything else in it. The
//! store's `INSERT` is the decision itself, in one transaction for every key of the request,
//! and nothing is cached in front of it. A store fault refuses the request with `503
//! temporarily_unavailable` (`replay_store_unavailable`): a credential whose use cannot be
//! recorded is not accepted. The store is bounded: each call deletes a batch of expired
//! markers, and when it is still full the request is refused with `503
//! temporarily_unavailable` (`replay_cache_full`) rather than forgetting a marker that might
//! be replayed. Filling it takes [`DEFAULT_REPLAY_CAPACITY`] live credentials from
//! authenticated agents.
//!
//! **Which tenant a marker is of** (ADR-0039 section 7). The keys are of the whole store, and
//! those of a tenant other than the default name it, so what one tenant's issuers write into a
//! `jti` never uses up a credential of another tenant. The default tenant's keys are those from
//! before there were tenants.
//!
//! - A client assertion (`clientauth::UsedAssertion::replay_key`), an ID-JAG and a workload
//!   authorization grant are valid at one tenant only, whose issuer URL is their audience: one
//!   marker, with the tenant in its key. (Only the default tenant takes grants yet.)
//! - An ID token and an actor token can be valid at two tenants that trust the same issuer.
//!   With tenancy on, one leaves two markers: the tenant's own, and one of the key that verified
//!   it and its signing input, which is the same at every tenant that trusts the same key. So
//!   the same token is used once in the whole store. The key is part of it because each tenant
//!   says itself where the keys of an issuer are: what a tenant's own key signed never uses up a
//!   token that another key signed, whatever the text. Both are written in one transaction, once
//!   the credential was verified at this tenant; when either is there already, neither is
//!   written and the request is a replay. Both count against the share of the tenant whose
//!   request it is.
//!
//! A token that a server without tenancy accepted left its first marker only. When tenancy is
//! turned on while the token is still valid, it is a replay at the default tenant, and another
//! tenant that accepts it can take it once more.
//!
//! The marker that is the same at every tenant is kept until the token's `exp` plus 10 minutes,
//! or plus the `clock_skew_seconds` of the entry that took it when that is longer, because the
//! entry of another tenant may allow more skew. Only an approver's ID token is taken after its
//! `exp` at all: `POST /token` issues nothing for a credential that has ended. A tenant that
//! allows more skew than both can take such a token once more in the time between.
//!
//! **Each tenant's share** (ADR-0039 section 8, "Replay markers"; plan PR 11). With tenancy on,
//! each tenant other than the default also has a share of the capacity (`[tenancy]
//! replay_capacity`): the live markers it recorded are counted here, in memory, and one more that
//! would take it past its share (by default an even part of the tenants' total,
//! `TenantCaps::in_force`), or take the tenants together past what they may use together
//! ([`crate::config::tenants_total`]: the capacity less a reserve of one eighth), is refused
//! `replay_cache_full` before the store is written, so the reserve stays for the default tenant
//! however many tenants are at their shares. Before that refusal the store is asked, read only,
//! whether the credential is already recorded: a replay at a full share is still answered as a
//! replay. A place is taken before the store's write and given back by a guard when the write does
//! not record it (a replay, a full store, a fault, a panic), so the count never stays held and
//! never goes below zero. It falls as the markers expire. A tenant removed or disabled keeps its
//! count until its markers have expired, so a tenant served again within that time cannot record a
//! second share; then its count is dropped. A request still in flight for a tenant no longer served
//! adds nothing to that count. The default tenant has no share: it draws on the whole capacity as
//! before.
//!
//! The count is per process, and is read again from the store when the process starts and
//! when it takes over as leader, before it serves a request of the tenant
//! ([`ReplayCache::seed_from_store`]), and when a share is made later (a tenant served for the
//! first time, or again once its count was dropped): such a share is not counted until the
//! store has been read for it, and a request of its tenant reads the store first and is
//! refused when it cannot (fail closed). `used_credentials` keeps the tenant whose
//! request recorded each marker (schema 16), so the markers a tenant recorded before a
//! restart, a takeover or a reload still count against its share, until they expire. A marker
//! recorded before schema 16 is the default tenant's, which has no share.
//!
//! DPoP proofs have their own cache in memory (`crate::dpop`), not this one: see there.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use attenuo_audit::{ReplayOutcome, ReplayStore};
use attenuo_core::TenantId;
use axum::http::StatusCode;
use time::OffsetDateTime;

use crate::error::ApiError;

/// Where a credential is used up: at `tenant`, on a server with tenancy on or not.
#[derive(Debug, Clone, Copy)]
pub(crate) struct UsedAt<'a> {
    /// The tenant whose route the request came to.
    pub(crate) tenant: &'a TenantId,
    /// Whether the server serves other tenants than the default (`[tenancy]`).
    pub(crate) tenancy: bool,
}

/// The SHA-256 of a public key, which tells it from every other key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyDigest([u8; 32]);

impl KeyDigest {
    /// Of the numbers of the key and not of how a JWKS writes them: an RSA modulus or exponent
    /// with zero bytes in front is the same number.
    pub(crate) fn of(key: &jsonwebtoken::DecodingKey) -> Self {
        use jsonwebtoken::DecodingKeyKind;
        use sha2::{Digest, Sha256};
        let hash = Sha256::new();
        let hash = match key.kind() {
            DecodingKeyKind::RsaModulusExponent { n, e } => {
                let number =
                    |b: &[u8]| -> Vec<u8> { b.iter().copied().skip_while(|b| *b == 0).collect() };
                let (n, e) = (number(n), number(e));
                hash.chain_update(b"rsa\n")
                    .chain_update((n.len() as u64).to_be_bytes())
                    .chain_update(n)
                    .chain_update(e)
            }
            // The point of an EC key, or the 32 bytes of an Ed25519 key.
            DecodingKeyKind::SecretOrDer(bytes) => {
                hash.chain_update(b"point\n").chain_update(bytes)
            }
        };
        Self(hash.finalize().into())
    }
}

/// What tells one credential of an issuer from another, for its single-use markers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Credential<'a> {
    /// The namespace of its keys: `idp` or `actor`.
    pub(crate) kind: &'static str,
    /// Who vouched for it, as the entry that accepted it names them.
    pub(crate) issuer: &'a str,
    /// Its `jti`, when it has one that is not empty.
    pub(crate) jti: Option<&'a str>,
    /// The credential as it was sent.
    pub(crate) jws: &'a str,
    /// The key that verified it.
    pub(crate) key: KeyDigest,
    /// Its `exp`, unix seconds.
    pub(crate) expires_at: i64,
    /// The `clock_skew_seconds` of the entry that accepted it.
    pub(crate) clock_skew_seconds: u64,
}

/// A marker to be written: its key, and until when it is kept.
pub(crate) type Marker = (String, i64);

/// How long after a credential's `exp` the marker that every tenant looks at is kept, at least.
/// The entry of another tenant may accept the credential for longer than the one that took it,
/// by its own `clock_skew_seconds`. As much as the longest skew a client assertion can have.
const SHARED_MARKER_SKEW_SECONDS: u64 = 600;

impl Credential<'_> {
    /// The key of a credential that is valid at one tenant only: its audience is that tenant's
    /// issuer URL. The issuer and the `jti`, or without a `jti` the SHA-256 of the signing
    /// input; and the tenant's name when it is not the default.
    fn key_at(&self, tenant: &TenantId) -> String {
        let (kind, issuer) = (self.kind, self.issuer);
        match self.jti {
            // As before there were tenants, so that markers stored then keep counting.
            Some(jti) if tenant.is_default() => format!("{kind}\n{issuer}\n{jti}"),
            None if tenant.is_default() => format!("{kind}-sha256\n{}", self.digest(&[])),
            Some(jti) => {
                let of_tenant = serde_json::json!([tenant.as_str(), issuer, jti]);
                format!("tenant-{kind}\n{of_tenant}")
            }
            None => {
                let of_tenant = serde_json::json!([tenant.as_str(), self.digest(&[])]);
                format!("tenant-{kind}-sha256\n{of_tenant}")
            }
        }
    }

    /// The keys of a credential that more than one tenant may accept: its audience is a client
    /// id, or whatever an entry says, and two tenants may trust its issuer. With tenancy on it
    /// has two: [`Credential::key_at`], so that a `jti` is one tenant's own, and the SHA-256 of
    /// the key that verified it and its signing input, the same at every tenant that trusts this
    /// key, so that this very credential is used once in the whole store. Without tenancy the
    /// first says it all.
    pub(crate) fn markers_at(&self, at: UsedAt<'_>) -> Vec<Marker> {
        let own = (self.key_at(at.tenant), self.until(0));
        if !at.tenancy {
            return vec![own];
        }
        let signed = format!("{}-signed\n{}", self.kind, self.digest(&self.key.0));
        vec![own, (signed, self.until(SHARED_MARKER_SKEW_SECONDS))]
    }

    /// The marker of a credential that is valid at one tenant only ([`Credential::key_at`]).
    pub(crate) fn marker_at(&self, tenant: &TenantId) -> Marker {
        (self.key_at(tenant), self.until(0))
    }

    /// `exp` plus the entry's clock skew, the last instant the entry could accept the
    /// credential, or plus `least` when that is more.
    fn until(&self, least: u64) -> i64 {
        let skew = i64::try_from(self.clock_skew_seconds.max(least)).unwrap_or(i64::MAX);
        self.expires_at.saturating_add(skew)
    }

    /// The SHA-256, in hex, of `before` and the credential's JWS signing input, the text
    /// `header.payload` as it was received.
    ///
    /// Not of the whole credential: ECDSA signatures are malleable (`(r, s)` and `(r, n - s)`
    /// both verify), so a hash over the signature would let one ES256/ES384 credential be
    /// re-encoded into a "new" one and redeemed twice (SR-29). The signing input is exactly
    /// what the signature covers, so it cannot change without failing verification.
    fn digest(&self, before: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let jws = self.jws.trim();
        let signing_input = jws
            .rsplit_once('.')
            .map_or(jws, |(input, _signature)| input);
        let digest = Sha256::new()
            .chain_update(before)
            .chain_update(signing_input.as_bytes());
        hex::encode(digest.finalize())
    }
}

/// `markers` as [`ReplayCache::use_all_once`] takes them.
pub(crate) fn as_keys(markers: &[Marker]) -> Vec<(&str, i64)> {
    markers
        .iter()
        .map(|(k, until)| (k.as_str(), *until))
        .collect()
}

/// The bound on this module's warn and error lines: each comes once per credential while a
/// store or a share is full or failing, at the callers' pace, so a line a minute per kind (and
/// tenant), with the count left out, and the rest at debug.
static LOG: attenuo_core::log_limit::LogLimit =
    attenuo_core::log_limit::LogLimit::new(std::time::Duration::from_secs(60));

/// Default number of markers held.
pub(crate) const DEFAULT_REPLAY_CAPACITY: usize = 100_000;

/// Why [`ReplayCache::use_once`] refused a credential. Callers decide on the variant, never on
/// the answer's text or sub-code; `From<ReplayRefusal> for ApiError` is the answer each one
/// gets when the caller sends it as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayRefusal {
    /// The key was already used and has not expired: `400 invalid_grant` / `replayed`.
    Replayed,
    /// The store is full of live markers: `503 temporarily_unavailable` /
    /// `replay_cache_full` (logged).
    Full,
    /// The marker could not be written: `503 temporarily_unavailable` /
    /// `replay_store_unavailable` (logged, with the store's error).
    Unavailable,
}

impl From<ReplayRefusal> for ApiError {
    fn from(r: ReplayRefusal) -> Self {
        match r {
            ReplayRefusal::Replayed => ApiError::bad_request(
                "invalid_grant",
                "this credential was already used; present a fresh one",
            )
            .with_description("replayed"),
            ReplayRefusal::Full => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "too many credentials in flight; retry later",
            )
            .with_description("replay_cache_full"),
            ReplayRefusal::Unavailable => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "the server cannot record the use of this credential; retry later",
            )
            .with_description("replay_store_unavailable"),
        }
    }
}

/// The replay cache: single use of credentials, over the lease store's markers.
pub struct ReplayCache {
    store: Arc<dyn ReplayStore>,
    capacity: usize,
    /// The live markers all tenants other than the default may hold together
    /// ([`crate::config::tenants_total`] of the capacity), so tenants at their shares leave
    /// the rest to the default tenant.
    tenants_total: usize,
    /// The share of each tenant other than the default, by name (see the module docs): the
    /// tenants served now, and those no longer served whose markers have not all expired.
    shares: Mutex<BTreeMap<String, Share>>,
    /// Where a refusal for a share is counted.
    metrics: Option<Arc<crate::metrics::Metrics>>,
    /// Whether a tenant is served now ([`ReplayCache::watch_served`]): a served tenant whose
    /// share is not set yet gets one of a default size. Unset, none is made.
    served: std::sync::OnceLock<crate::tenant::ServedCheck>,
    /// The cap of the share a served tenant with none gets ([`ReplayCache::set_default_share`]);
    /// 0 until the platform sets it.
    default_share: std::sync::atomic::AtomicUsize,
}

/// One tenant's share of the markers.
#[derive(Debug)]
struct Share {
    /// The most live markers the tenant may hold.
    cap: usize,
    /// Whether the tenant is served now; a share no longer served is dropped once empty.
    served: bool,
    /// The live markers it holds (and places taken for writes in progress), by expiry.
    by_expiry: BTreeMap<i64, usize>,
    /// The sum of `by_expiry`.
    held: usize,
    /// How many times the count was read again from the store ([`Share::seed`]): a place
    /// taken before that is no longer in `by_expiry`, so its write neither gives it back nor
    /// leaves it out (see [`Taken`]).
    generation: u64,
    /// Whether the count was read from the store at least once. A share made while the
    /// server runs is not, until a request of its tenant (or a takeover) reads the store for
    /// it: no place is taken in it before, so no request is counted from zero.
    seeded: bool,
}

impl Share {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            served: true,
            by_expiry: BTreeMap::new(),
            held: 0,
            generation: 0,
            seeded: false,
        }
    }

    /// Count the share again from `markers`, the live markers the store holds for its tenant
    /// (by expiry) at `now`, in place of what it counted.
    fn seed(&mut self, markers: Vec<(i64, usize)>, now: i64) {
        self.by_expiry = BTreeMap::new();
        self.held = 0;
        for (exp, n) in markers.into_iter().filter(|(exp, _)| *exp > now) {
            *self.by_expiry.entry(exp).or_insert(0) += n;
            self.held = self.held.saturating_add(n);
        }
        self.generation = self.generation.wrapping_add(1);
        self.seeded = true;
    }

    /// Count a marker expiring at `exp`.
    fn count(&mut self, exp: i64) {
        *self.by_expiry.entry(exp).or_insert(0) += 1;
        self.held += 1;
    }

    /// Forget the markers that expired at or before `now`: the store would let their keys be
    /// used again.
    fn expire(&mut self, now: i64) {
        let live = self.by_expiry.split_off(&now.saturating_add(1));
        let gone: usize = self.by_expiry.values().sum();
        self.by_expiry = live;
        self.held = self.held.saturating_sub(gone);
    }

    /// Give back one place taken for a marker expiring at `exp`, if it is still counted.
    fn give_back(&mut self, exp: i64) {
        if let Some(n) = self.by_expiry.get_mut(&exp) {
            *n -= 1;
            self.held -= 1;
            if *n == 0 {
                self.by_expiry.remove(&exp);
            }
        }
    }
}

/// The places a write took in a tenant's share; given back when dropped unless the write
/// recorded its markers.
///
/// A share counted again from the store meanwhile (its `generation` moved on) no longer holds
/// these places: a write that did not record gives nothing back, which would take a place from
/// a marker the store holds; a write that recorded counts its markers again
/// ([`Taken::recorded`]), which the store's read may have missed. The read may also have seen
/// them (a write that committed just before it): then they count twice, an over-count that is
/// refused on the side of safety and ends as they expire.
struct Taken<'a> {
    cache: &'a ReplayCache,
    tenant: &'a str,
    expiries: Vec<i64>,
    generation: u64,
    recorded: bool,
}

impl Taken<'_> {
    /// The write recorded its markers: the places stay taken.
    fn recorded(&mut self) {
        self.recorded = true;
        let mut shares = self.cache.lock_shares();
        if let Some(share) = shares.get_mut(self.tenant) {
            if share.generation != self.generation {
                for exp in &self.expiries {
                    share.count(*exp);
                }
            }
        }
    }
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        if self.recorded {
            return;
        }
        let mut shares = self.cache.lock_shares();
        // A share dropped, or counted again from the store, meanwhile has nothing of this
        // write's to give back.
        if let Some(share) = shares.get_mut(self.tenant) {
            if share.generation == self.generation {
                for exp in &self.expiries {
                    share.give_back(*exp);
                }
            }
        }
    }
}

/// Whether `e` is a tenant's share of the store refusing a call (a flood of that tenant),
/// not a fault of the store.
fn is_share_refusal(e: &attenuo_audit::AuditError) -> bool {
    matches!(e, attenuo_audit::AuditError::Overloaded(why) if attenuo_audit::is_tenant_share(why))
}

impl ReplayCache {
    pub fn new(store: Arc<dyn ReplayStore>, capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            store,
            capacity,
            tenants_total: usize::try_from(crate::config::tenants_total(capacity as u64))
                .unwrap_or(usize::MAX),
            shares: Mutex::new(BTreeMap::new()),
            metrics: None,
            served: std::sync::OnceLock::new(),
            default_share: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Set the cap of the share a tenant served before its own share is set gets: the default
    /// share in force for one more tenant than those served now
    /// ([`crate::config::TenantCaps::in_force`]).
    pub(crate) fn set_default_share(&self, cap: u64) {
        self.default_share.store(
            usize::try_from(cap).unwrap_or(usize::MAX).max(1),
            std::sync::atomic::Ordering::Release,
        );
    }

    /// Ask `served` whether a tenant is served, so one served before its share was set (a
    /// tenants reload between its swap and its call to `serve_shares`) is held to a default
    /// share, never to none. Set once, when the server's state is made.
    pub(crate) fn watch_served(&self, served: crate::tenant::ServedCheck) {
        let _ = self.served.set(served);
    }

    /// Tests: the cap of the share a tenant served before its own share is set gets.
    #[cfg(test)]
    pub(crate) fn default_share(&self) -> usize {
        self.default_share
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Count the refusals for a tenant's share in `metrics`.
    pub(crate) fn with_metrics(mut self, metrics: Arc<crate::metrics::Metrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    fn lock_shares(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Share>> {
        self.shares.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Put in force the shares of `served`, each tenant other than the default the registry
    /// serves now with its `replay_capacity`: a tenant served before keeps its count with the
    /// new cap. A tenant no longer served keeps its share, not served, until its markers have
    /// expired at `now` or later (see the module docs); one with none left is dropped. Never
    /// called by a request.
    pub(crate) fn serve_shares(&self, served: &[(String, usize)], now: OffsetDateTime) {
        let at = now.unix_timestamp();
        let mut shares = self.lock_shares();
        for share in shares.values_mut() {
            share.served = false;
        }
        // A tenant served for the first time since the start (added, or enabled again after
        // its count was dropped) gets a share not yet counted: the first request of the
        // tenant (or a takeover) reads the markers it recorded before ([`ReplayCache::take`]).
        for (name, cap) in served {
            let share = shares
                .entry(name.clone())
                .or_insert_with(|| Share::new(*cap));
            share.cap = (*cap).max(1);
            share.served = true;
        }
        Self::drop_spent(&mut shares, at);
    }

    /// Drop each share no longer served whose markers have all expired at `now`.
    fn drop_spent(shares: &mut BTreeMap<String, Share>, now: i64) {
        shares.retain(|_, s| {
            if !s.served {
                s.expire(now);
            }
            s.served || s.held > 0
        });
    }

    /// Take places in `tenant`'s share for `keys` at `now`, when the tenant has a share.
    ///
    /// # Errors
    ///
    /// [`ReplayRefusal::Full`] when the tenant's share, or the tenants' total, has no room
    /// for `keys`; [`ReplayRefusal::Replayed`] instead when one of `keys` is already used, so
    /// a replay is answered as a replay whatever the share holds (a read of the store, made
    /// only then); [`ReplayRefusal::Unavailable`] when that read fails.
    fn take<'a>(
        &'a self,
        tenant: &'a TenantId,
        keys: &[(&str, i64)],
        now: i64,
    ) -> Result<Option<Taken<'a>>, ReplayRefusal> {
        if tenant.is_default() {
            return Ok(None);
        }
        let served_now = || {
            self.served
                .get()
                .is_some_and(|served| served(tenant.as_str()))
        };
        // A share not yet counted (made while the server runs, or a served tenant with no
        // share yet) is counted from the store before a place is taken in it, read with no
        // lock of the shares held: the markers its tenant recorded before count, as they do
        // for a share counted at start. A read that fails refuses the credential (fail
        // closed). No place is taken in a share before it is counted, so no write of its
        // tenant runs between the read and the count; a share counted meanwhile by another
        // request keeps that count.
        let mut seeded = None;
        let mut shares = loop {
            let shares = self.lock_shares();
            let unseeded = match shares.get(tenant.as_str()) {
                Some(share) => !share.seeded && (share.served || served_now()),
                None => served_now(),
            };
            if !unseeded || seeded.is_some() {
                break shares;
            }
            drop(shares);
            match self.store.live_markers_of(tenant, now) {
                Ok(markers) => seeded = Some(markers),
                Err(e) => {
                    match LOG.allow(&format!("seed\0{tenant}")) {
                        Some(suppressed) => tracing::error!(
                            tenant = %tenant,
                            error = %e,
                            suppressed,
                            "could not read a tenant's replay markers; refusing its credential"
                        ),
                        None => tracing::debug!(
                            tenant = %tenant,
                            error = %e,
                            "could not read a tenant's replay markers; refusing its credential"
                        ),
                    }
                    return Err(ReplayRefusal::Unavailable);
                }
            }
        };
        Self::drop_spent(&mut shares, now);
        match shares.get_mut(tenant.as_str()) {
            // A tenant removed while requests still ran and served again before its share is
            // set: the share kept, with its count and its cap, is its share again.
            Some(share) if !share.served && served_now() => share.served = true,
            Some(_) => {}
            None if served_now() => {
                let cap = match self
                    .default_share
                    .load(std::sync::atomic::Ordering::Acquire)
                {
                    0 => {
                        let others = shares.values().filter(|s| s.served).count();
                        let total = self.tenants_total as u64;
                        usize::try_from(crate::config::share_part(false, total, total, others + 1))
                            .unwrap_or(usize::MAX)
                    }
                    cap => cap,
                };
                shares.insert(tenant.as_str().to_owned(), Share::new(cap));
            }
            None => {}
        }
        match (shares.get_mut(tenant.as_str()), seeded) {
            (Some(share), Some(markers)) if !share.seeded => share.seed(markers, now),
            // Served (again) only after the look above: read for it now.
            (Some(share), None) if share.served && !share.seeded => {
                drop(shares);
                return self.take(tenant, keys, now);
            }
            _ => {}
        }
        if !shares.get(tenant.as_str()).is_some_and(|s| s.served) {
            // A tenant no longer served (a request still in flight when a reload removed or
            // disabled it) adds nothing to its kept count, so the count never outlives its
            // markers.
            return Ok(None);
        }
        let mut together = 0usize;
        for share in shares.values_mut() {
            share.expire(now);
            together = together.saturating_add(share.held);
        }
        let share = shares
            .get_mut(tenant.as_str())
            .expect("checked above under the same lock");
        let own_full = share.held.saturating_add(keys.len()) > share.cap;
        let total_full = together.saturating_add(keys.len()) > self.tenants_total;
        if own_full || total_full {
            let cap = share.cap;
            drop(shares);
            // A credential used before is a replay, whatever the share holds.
            let at = OffsetDateTime::from_unix_timestamp(now).unwrap_or(OffsetDateTime::UNIX_EPOCH);
            self.refuse_used(tenant, keys, at)?;
            match LOG.allow(&format!("share\0{tenant}")) {
                Some(suppressed) => tracing::warn!(
                    tenant = %tenant,
                    share = cap,
                    tenants_total = self.tenants_total,
                    own_share_full = own_full,
                    suppressed,
                    "the tenant holds its share of replay markers, or the tenants together hold \
                     theirs; refusing its credential"
                ),
                None => tracing::debug!(
                    tenant = %tenant,
                    own_share_full = own_full,
                    "replay markers share full; refusing the credential"
                ),
            }
            if let Some(m) = &self.metrics {
                m.tenant_replay_full(tenant.as_str());
            }
            return Err(ReplayRefusal::Full);
        }
        let expiries: Vec<i64> = keys.iter().map(|(_, exp)| *exp).collect();
        for exp in &expiries {
            share.count(*exp);
        }
        Ok(Some(Taken {
            cache: self,
            tenant: tenant.as_str(),
            expiries,
            generation: share.generation,
            recorded: false,
        }))
    }

    /// The live markers counted in `tenant`'s share at `now`; `None` when it has none.
    #[cfg(test)]
    pub(crate) fn share_held(&self, tenant: &str, now: OffsetDateTime) -> Option<usize> {
        let mut shares = self.lock_shares();
        let share = shares.get_mut(tenant)?;
        share.expire(now.unix_timestamp());
        Some(share.held)
    }

    /// The live markers all tenants other than the default may hold together.
    pub(crate) fn tenants_total(&self) -> usize {
        self.tenants_total
    }

    /// The tenants that have a share.
    #[cfg(test)]
    pub(crate) fn tenants_with_shares(&self) -> Vec<String> {
        self.lock_shares().keys().cloned().collect()
    }

    /// Record `key` as used until `expires_at`. Fails if it was already used and has not
    /// expired, if the store is full of live markers, or if it cannot be written. Check and
    /// insert are one step, so two concurrent requests with the same key cannot both pass.
    /// Runs a store write: call it on the blocking pool.
    ///
    /// # Errors
    ///
    /// The [`ReplayRefusal`]; a caller that refuses a replay in its own words matches on
    /// [`ReplayRefusal::Replayed`], and `?` sends any other as its [`ApiError`].
    pub fn use_once(
        &self,
        tenant: &TenantId,
        key: &str,
        expires_at: i64,
        now: OffsetDateTime,
    ) -> Result<(), ReplayRefusal> {
        self.use_all_once(tenant, &[(key, expires_at)], now)
    }

    /// [`ReplayCache::use_once`] for several keys at once: either every key is recorded, or
    /// none is (so a request refused for one credential does not use up the others).
    /// `tenant` is the tenant of the request, as the server resolved it: a tenant other than
    /// the default is held to its share first (see the module docs).
    ///
    /// # Errors
    ///
    /// As [`ReplayCache::use_once`]; [`ReplayRefusal::Full`] too when `tenant` holds its
    /// share.
    pub fn use_all_once(
        &self,
        tenant: &TenantId,
        keys: &[(&str, i64)],
        now: OffsetDateTime,
    ) -> Result<(), ReplayRefusal> {
        let mut taken = self.take(tenant, keys, now.unix_timestamp())?;
        let out = self.record(tenant, keys, now);
        if let (Ok(()), Some(t)) = (&out, taken.as_mut()) {
            t.recorded();
        }
        out
    }

    /// The store's write of `keys`.
    fn record(
        &self,
        tenant: &TenantId,
        keys: &[(&str, i64)],
        now: OffsetDateTime,
    ) -> Result<(), ReplayRefusal> {
        match self
            .store
            .use_all_once_for(tenant, keys, now.unix_timestamp(), self.capacity)
        {
            Ok(ReplayOutcome::Recorded) => Ok(()),
            Ok(ReplayOutcome::Replayed) => Err(ReplayRefusal::Replayed),
            Ok(ReplayOutcome::Full) => {
                match LOG.allow("full") {
                    Some(suppressed) => tracing::error!(
                        capacity = self.capacity,
                        suppressed,
                        "replay cache full of live entries; refusing issuance"
                    ),
                    None => tracing::debug!(
                        capacity = self.capacity,
                        "replay cache full of live entries; refusing issuance"
                    ),
                }
                Err(ReplayRefusal::Full)
            }
            Err(e) if is_share_refusal(&e) => {
                // A tenant at its share of the store's connections: counted, and logged at the
                // level of the other share refusals, so a flood does not fill the error log.
                tracing::debug!(
                    tenant = %tenant,
                    error = %e,
                    "single-use credential refused: the tenant's share of the store is in use"
                );
                Err(ReplayRefusal::Unavailable)
            }
            Err(e) => {
                match LOG.allow("record") {
                    Some(suppressed) => tracing::error!(
                        error = %e,
                        suppressed,
                        "could not record a single-use credential; refusing it"
                    ),
                    None => tracing::debug!(
                        error = %e,
                        "could not record a single-use credential; refusing it"
                    ),
                }
                Err(ReplayRefusal::Unavailable)
            }
        }
    }

    /// Whether `key` is used (a live marker) at `now`, without recording it. Runs a store read:
    /// call it on the blocking pool.
    ///
    /// # Errors
    ///
    /// [`ReplayRefusal::Unavailable`] when the store cannot be read (logged): fail closed.
    pub fn is_used(
        &self,
        tenant: &TenantId,
        key: &str,
        now: OffsetDateTime,
    ) -> Result<bool, ReplayRefusal> {
        self.store
            .is_used_for(tenant, key, now.unix_timestamp())
            .map_err(|e| {
                if is_share_refusal(&e) {
                    tracing::debug!(
                        tenant = %tenant,
                        error = %e,
                        "single-use credential markers not read: the tenant's share of the \
                         store is in use"
                    );
                } else {
                    match LOG.allow("read") {
                        Some(suppressed) => tracing::error!(
                            error = %e,
                            suppressed,
                            "could not read the single-use credential markers"
                        ),
                        None => tracing::debug!(
                            error = %e,
                            "could not read the single-use credential markers"
                        ),
                    }
                }
                ReplayRefusal::Unavailable
            })
    }

    /// Refuse `keys` as a replay when one of them is used at `now`, recording nothing: for a
    /// request refused for another reason before it records its keys (a tenant at its quota),
    /// so that a replay is still answered as a replay. Runs a store read per key: call it on
    /// the blocking pool.
    ///
    /// # Errors
    ///
    /// [`ReplayRefusal::Replayed`] for a used key; [`ReplayRefusal::Unavailable`] when the
    /// store cannot be read.
    pub fn refuse_used(
        &self,
        tenant: &TenantId,
        keys: &[(&str, i64)],
        now: OffsetDateTime,
    ) -> Result<(), ReplayRefusal> {
        for (key, _) in keys {
            if self.is_used(tenant, key, now)? {
                return Err(ReplayRefusal::Replayed);
            }
        }
        Ok(())
    }

    /// Count each tenant's share again from the store: the live markers its requests
    /// recorded (`ReplayStore::live_markers_of_each`, the `tenant` of `used_credentials`, schema
    /// 16), in place of what this process counted. For the moments no request of a tenant
    /// runs: the start, once the tenants are served (`AppState::install_tenancy`), and a
    /// takeover, before the node serves its term. So after a restart or a takeover a tenant's
    /// markers recorded before still count against its share, until they expire. The store is
    /// read with no lock of the shares held; each count read replaces the count of its share
    /// ([`Share::seed`]), and a write in flight meanwhile is counted as [`Taken`] says. A
    /// share made later (a tenant served anew, or served before its share was set) is counted
    /// from the store when it is made.
    ///
    /// # Errors
    ///
    /// The store could not be read, and no share is counted again: on Postgres, a node that
    /// does not lead.
    pub(crate) fn seed_from_store(
        &self,
        now: OffsetDateTime,
    ) -> Result<(), attenuo_audit::AuditError> {
        let at = now.unix_timestamp();
        let tenants: Vec<TenantId> = self
            .lock_shares()
            .keys()
            .filter_map(|name| TenantId::parse(name).ok())
            .collect();
        if tenants.is_empty() {
            return Ok(());
        }
        let read = self.store.live_markers_of_each(&tenants, at)?;
        let mut shares = self.lock_shares();
        for (tenant, markers) in tenants.iter().zip(read) {
            if let Some(share) = shares.get_mut(tenant.as_str()) {
                share.seed(markers, at);
            }
        }
        Ok(())
    }

    /// How many markers the store holds (live, or expired and not yet deleted); 0 when it
    /// cannot be read.
    pub fn len(&self) -> usize {
        self.store.replay_markers().unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use attenuo_audit::{MemoryLeaseStore, SqliteLeaseStore};

    use super::*;

    fn dt() -> TenantId {
        TenantId::default_tenant()
    }

    fn caches(capacity: usize) -> Vec<ReplayCache> {
        vec![
            ReplayCache::new(Arc::new(MemoryLeaseStore::new()), capacity),
            ReplayCache::new(
                Arc::new(SqliteLeaseStore::open_in_memory().unwrap()),
                capacity,
            ),
        ]
    }

    /// The digest is of the key itself: the same for another way to write it in a JWKS, another
    /// for every other key.
    #[test]
    fn a_key_digest_is_of_the_key_and_not_of_how_it_is_written() {
        use jsonwebtoken::DecodingKey;
        let rsa = |n: &[u8], e: &[u8]| KeyDigest::of(&DecodingKey::from_rsa_raw_components(n, e));
        let key = rsa(&[200, 7, 0, 9], &[1, 0, 1]);
        assert_eq!(rsa(&[0, 200, 7, 0, 9], &[1, 0, 1]), key);
        assert_eq!(rsa(&[200, 7, 0, 9], &[0, 0, 1, 0, 1]), key);
        let others = [
            key,
            rsa(&[200, 7, 0], &[9, 1, 0, 1]),
            rsa(&[200, 7, 9], &[1, 0, 1]),
            rsa(&[200, 7, 0, 9], &[3]),
            rsa(&[200, 7, 0, 9, 1], &[1]),
            KeyDigest::of(&DecodingKey::from_ed_der(&[1; 32])),
            KeyDigest::of(&DecodingKey::from_ed_der(&[2; 32])),
            KeyDigest::of(&DecodingKey::from_ec_der(&[1; 65])),
            KeyDigest::of(&DecodingKey::from_ec_der(&[1; 97])),
        ];
        for (i, one) in others.iter().enumerate() {
            for (j, other) in others.iter().enumerate() {
                assert_eq!(one == other, i == j, "{i} and {j}");
            }
        }
    }

    #[test]
    fn second_use_is_refused_until_expiry() {
        for c in caches(10) {
            let t = OffsetDateTime::from_unix_timestamp(1_000).unwrap();
            c.use_once(&dt(), "a", 1_100, t).unwrap();
            assert_eq!(
                c.use_once(&dt(), "a", 1_100, t),
                Err(ReplayRefusal::Replayed)
            );
            c.use_once(&dt(), "b", 1_100, t).unwrap();
            // Once the credential has expired it cannot be accepted anyway, so the key is free.
            let later = OffsetDateTime::from_unix_timestamp(1_100).unwrap();
            c.use_once(&dt(), "a", 1_200, later).unwrap();
        }
    }

    #[test]
    fn full_cache_drops_expired_entries_then_fails_closed() {
        for c in caches(2) {
            let t = OffsetDateTime::from_unix_timestamp(1_000).unwrap();
            c.use_once(&dt(), "a", 1_010, t).unwrap();
            c.use_once(&dt(), "b", 1_100, t).unwrap();
            assert_eq!(c.use_once(&dt(), "c", 1_100, t), Err(ReplayRefusal::Full));
            // `a` expires; its slot is reused.
            let later = OffsetDateTime::from_unix_timestamp(1_050).unwrap();
            c.use_once(&dt(), "c", 1_100, later).unwrap();
            assert_eq!(c.len(), 2);
            assert_eq!(
                c.use_once(&dt(), "b", 1_100, later),
                Err(ReplayRefusal::Replayed)
            );
        }
    }

    #[test]
    fn several_keys_are_used_together_or_not_at_all() {
        for c in caches(3) {
            let t = OffsetDateTime::from_unix_timestamp(1_000).unwrap();
            c.use_once(&dt(), "used", 1_100, t).unwrap();
            // One key replayed: the other is not recorded.
            assert_eq!(
                c.use_all_once(&dt(), &[("fresh", 1_100), ("used", 1_100)], t),
                Err(ReplayRefusal::Replayed)
            );
            assert_eq!(c.len(), 1);
            // The same key twice in one call is a replay.
            assert_eq!(
                c.use_all_once(&dt(), &[("dup", 1_100), ("dup", 1_100)], t),
                Err(ReplayRefusal::Replayed)
            );
            // Two keys that do not both fit: neither is recorded.
            c.use_once(&dt(), "b", 1_100, t).unwrap();
            assert_eq!(
                c.use_all_once(&dt(), &[("x", 1_100), ("y", 1_100)], t),
                Err(ReplayRefusal::Full)
            );
            assert_eq!(c.len(), 2);
            c.use_all_once(&dt(), &[("x", 1_100)], t).unwrap();
            assert_eq!(c.len(), 3);
        }
    }

    /// Each outcome as the client receives it, whole: the callers (`crate::clientauth`, the
    /// exchange, intake, approvals) send these unchanged or map a replay to their own refusal.
    #[test]
    fn refusals_are_pinned() {
        for c in caches(1) {
            let t = OffsetDateTime::from_unix_timestamp(1_000).unwrap();
            c.use_once(&dt(), "a", 1_100, t).unwrap();
            assert_eq!(
                ApiError::from(c.use_once(&dt(), "a", 1_100, t).unwrap_err()),
                ApiError {
                    status: StatusCode::BAD_REQUEST,
                    code: "invalid_grant".into(),
                    detail: "this credential was already used; present a fresh one".into(),
                    description: Some("replayed"),
                    code_only: false,
                    decision_id: None,
                    retry_after: None,
                    extra: None,
                    failed_client: Default::default(),
                }
            );
            assert_eq!(
                ApiError::from(c.use_once(&dt(), "b", 1_100, t).unwrap_err()),
                ApiError {
                    status: StatusCode::SERVICE_UNAVAILABLE,
                    code: "temporarily_unavailable".into(),
                    detail: "too many credentials in flight; retry later".into(),
                    description: Some("replay_cache_full"),
                    code_only: false,
                    decision_id: None,
                    retry_after: None,
                    extra: None,
                    failed_client: Default::default(),
                }
            );
        }
    }

    /// A marker that cannot be written refuses the credential (fail closed) with a 503 the
    /// client may retry, and the code is in the table.
    #[test]
    fn a_store_fault_refuses_the_credential() {
        let store = Arc::new(SqliteLeaseStore::open_in_memory().unwrap());
        store
            .with_connection(|c| Ok(c.execute_batch("DROP TABLE used_credentials")?))
            .unwrap();
        let c = ReplayCache::new(store, 10);
        let t = OffsetDateTime::from_unix_timestamp(1_000).unwrap();
        let e = ApiError::from(c.use_once(&dt(), "a", 1_100, t).unwrap_err());
        assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(e.code, "temporarily_unavailable");
        assert_eq!(e.description, Some("replay_store_unavailable"));
        e.debug_check();
    }

    fn tenant(name: &str) -> TenantId {
        TenantId::parse(name).unwrap()
    }

    fn at(unix: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(unix).unwrap()
    }

    /// Plan PR 11 ("A fills its replay capacity: B's intake works"): a tenant that holds its
    /// share is refused `replay_cache_full` alone; another tenant and the default record
    /// theirs. Once A's markers expire, A records again.
    #[test]
    fn a_tenant_at_its_share_is_refused_alone() {
        for c in caches(10) {
            let (a, b) = (tenant("alpha"), tenant("beta"));
            c.serve_shares(&[("alpha".into(), 2), ("beta".into(), 2)], at(1_000));
            c.use_once(&a, "a1", 1_100, at(1_000)).unwrap();
            c.use_once(&a, "a2", 1_200, at(1_000)).unwrap();
            assert_eq!(
                c.use_once(&a, "a3", 1_200, at(1_000)),
                Err(ReplayRefusal::Full)
            );
            assert_eq!(c.len(), 2, "the refusal wrote nothing");
            c.use_once(&b, "b1", 1_100, at(1_000)).unwrap();
            c.use_once(&dt(), "d1", 1_100, at(1_000)).unwrap();
            // Two keys that do not both fit in A's share: neither is recorded.
            assert_eq!(c.share_held("alpha", at(1_100)), Some(1));
            assert_eq!(
                c.use_all_once(&a, &[("a4", 1_300), ("a5", 1_300)], at(1_100)),
                Err(ReplayRefusal::Full)
            );
            c.use_once(&a, "a4", 1_300, at(1_100)).unwrap();
            assert_eq!(c.share_held("alpha", at(1_100)), Some(2));
        }
    }

    /// Two tenants at their shares together are held to the tenants' total (the capacity
    /// less one eighth), so the default tenant still records its credentials.
    #[test]
    fn two_tenants_at_their_shares_leave_the_default_tenant_room() {
        for c in caches(16) {
            let (a, b) = (tenant("alpha"), tenant("beta"));
            c.serve_shares(&[("alpha".into(), 8), ("beta".into(), 8)], at(1_000));
            for i in 0..8 {
                c.use_once(&a, &format!("a{i}"), 1_100, at(1_000)).unwrap();
            }
            for i in 0..6 {
                c.use_once(&b, &format!("b{i}"), 1_100, at(1_000)).unwrap();
            }
            assert_eq!(
                c.use_once(&b, "b6", 1_100, at(1_000)),
                Err(ReplayRefusal::Full),
                "the tenants hold 14 of 16 together"
            );
            c.use_once(&dt(), "d1", 1_100, at(1_000)).unwrap();
            c.use_once(&dt(), "d2", 1_100, at(1_000)).unwrap();
        }
    }

    /// A credential used before is answered as a replay also when its tenant is at its share
    /// (or the tenants at their total): the refusal for the share does not hide it.
    #[test]
    fn a_replay_at_the_share_is_answered_as_a_replay() {
        for c in caches(10) {
            let a = tenant("alpha");
            c.serve_shares(&[("alpha".into(), 1)], at(1_000));
            c.use_once(&a, "a1", 1_100, at(1_000)).unwrap();
            assert_eq!(
                c.use_once(&a, "a1", 1_100, at(1_000)),
                Err(ReplayRefusal::Replayed)
            );
            assert_eq!(
                c.use_all_once(&a, &[("fresh", 1_100), ("a1", 1_100)], at(1_000)),
                Err(ReplayRefusal::Replayed)
            );
            assert_eq!(
                c.use_once(&a, "a2", 1_100, at(1_000)),
                Err(ReplayRefusal::Full)
            );
            assert_eq!(c.share_held("alpha", at(1_000)), Some(1));
        }
    }

    /// A tenant served before its share was set (a tenants reload between its swap and its
    /// call to `serve_shares`) is held to a share of a default size, an even part of the
    /// tenants' total, never to none; a tenant not served gets none made.
    #[test]
    fn a_tenant_served_before_its_share_gets_a_default_one() {
        for c in caches(16) {
            c.watch_served(Arc::new(|name: &str| name == "alpha"));
            let (a, b) = (tenant("alpha"), tenant("beta"));
            // The tenants' total of 16 is 14, and alpha is the only tenant: a share of 14.
            for i in 0..14 {
                c.use_once(&a, &format!("a{i}"), 1_100, at(1_000)).unwrap();
            }
            assert_eq!(
                c.use_once(&a, "a14", 1_100, at(1_000)),
                Err(ReplayRefusal::Full)
            );
            assert_eq!(c.share_held("alpha", at(1_000)), Some(14));
            c.use_once(&b, "b", 1_100, at(1_000)).unwrap();
            assert_eq!(c.share_held("beta", at(1_000)), None);
        }
    }

    /// A tenant removed while its markers still count, and served again before its share is
    /// set, is held to the share it kept (its count and its cap), not left to the store's
    /// capacity alone; a tenant with no share gets the default the platform set.
    #[test]
    fn a_tenant_served_again_before_its_share_is_set_keeps_its_share() {
        for c in caches(100) {
            let a = tenant("alpha");
            c.serve_shares(&[("alpha".into(), 2)], at(1_000));
            c.use_once(&a, "a0", 1_100, at(1_000)).unwrap();
            c.use_once(&a, "a1", 1_100, at(1_000)).unwrap();
            // Removed: the share is kept, not served, while its markers live.
            c.serve_shares(&[], at(1_000));
            c.watch_served(Arc::new(|name: &str| name == "alpha" || name == "beta"));
            assert_eq!(
                c.use_once(&a, "a2", 1_100, at(1_000)),
                Err(ReplayRefusal::Full),
                "served again: held to the share it kept"
            );
            assert_eq!(c.share_held("alpha", at(1_000)), Some(2));
            c.set_default_share(3);
            let b = tenant("beta");
            for i in 0..3 {
                c.use_once(&b, &format!("b{i}"), 1_100, at(1_000)).unwrap();
            }
            assert_eq!(
                c.use_once(&b, "b3", 1_100, at(1_000)),
                Err(ReplayRefusal::Full),
                "the default the platform set"
            );
        }
    }

    /// A write the store does not record (a replay, a full store) gives its place back; so
    /// does a write that panics. The count never goes below zero.
    #[test]
    fn a_write_that_records_nothing_gives_its_place_back() {
        for c in caches(2) {
            let a = tenant("alpha");
            c.serve_shares(&[("alpha".into(), 5)], at(1_000));
            c.use_once(&a, "x", 1_100, at(1_000)).unwrap();
            assert_eq!(
                c.use_once(&a, "x", 1_100, at(1_000)),
                Err(ReplayRefusal::Replayed)
            );
            assert_eq!(c.share_held("alpha", at(1_000)), Some(1));
            // The whole capacity is used: the store refuses, and A's place comes back.
            c.use_once(&dt(), "d", 1_100, at(1_000)).unwrap();
            assert_eq!(
                c.use_once(&a, "y", 1_100, at(1_000)),
                Err(ReplayRefusal::Full)
            );
            assert_eq!(c.share_held("alpha", at(1_000)), Some(1));
            assert_eq!(c.share_held("alpha", at(1_100)), Some(0));
        }
        let c = ReplayCache::new(Arc::new(Panicking), 10);
        let a = tenant("alpha");
        c.serve_shares(&[("alpha".into(), 1)], at(1_000));
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            c.use_once(&a, "p", 1_100, at(1_000))
        }));
        assert!(r.is_err());
        assert_eq!(c.share_held("alpha", at(1_000)), Some(0));
    }

    /// A share is made by the tenants reload only: a request naming a tenant with no share
    /// makes none. A tenant no longer served keeps its count until its markers expire (so one
    /// served again at once is still held to it), and is dropped after.
    #[test]
    fn shares_follow_the_tenants_served_and_outlive_their_markers_only() {
        let c = caches(10).remove(0);
        let (a, ghost) = (tenant("alpha"), tenant("ghost"));
        c.use_once(&ghost, "g", 1_100, at(1_000)).unwrap();
        assert_eq!(c.share_held("ghost", at(1_000)), None);
        c.serve_shares(&[("alpha".into(), 1)], at(1_000));
        c.use_once(&a, "a1", 1_100, at(1_000)).unwrap();
        c.serve_shares(&[], at(1_000));
        assert_eq!(c.share_held("alpha", at(1_000)), Some(1), "kept while live");
        // A request still in flight for alpha after it was removed: nothing is added to
        // the kept count, so it does not outlive the markers it had.
        c.use_once(&a, "late", 1_500, at(1_000)).unwrap();
        assert_eq!(c.share_held("alpha", at(1_000)), Some(1));
        c.serve_shares(&[("alpha".into(), 1)], at(1_050));
        assert_eq!(
            c.use_once(&a, "a2", 1_200, at(1_050)),
            Err(ReplayRefusal::Full),
            "served again within the window: still held to its share"
        );
        c.serve_shares(&[], at(1_100));
        assert_eq!(c.share_held("alpha", at(1_100)), None, "dropped once spent");
        assert!(c.lock_shares().is_empty());
    }

    /// A store whose write panics.
    struct Panicking;

    impl ReplayStore for Panicking {
        fn use_all_once(
            &self,
            _: &[(&str, i64)],
            _: i64,
            _: usize,
        ) -> Result<ReplayOutcome, attenuo_audit::AuditError> {
            panic!("a store that panics");
        }

        fn replay_markers(&self) -> Result<usize, attenuo_audit::AuditError> {
            Ok(0)
        }

        fn is_used(&self, _: &str, _: i64) -> Result<bool, attenuo_audit::AuditError> {
            Ok(false)
        }
    }

    /// The stores of [`caches`], each with three live markers `acme` recorded and one of
    /// another tenant, at `t`, expiring at `exp`.
    fn stores_with_markers(t: i64, exp: i64) -> Vec<Arc<dyn ReplayStore>> {
        let stores: Vec<Arc<dyn ReplayStore>> = vec![
            Arc::new(MemoryLeaseStore::new()),
            Arc::new(SqliteLeaseStore::open_in_memory().unwrap()),
        ];
        let acme = TenantId::parse("acme").unwrap();
        let other = TenantId::parse("other").unwrap();
        for s in &stores {
            s.use_all_once_for(&acme, &[("m1", exp), ("m2", exp), ("m3", exp)], t, 100)
                .unwrap();
            s.use_all_once_for(&other, &[("o1", exp)], t, 100).unwrap();
        }
        stores
    }

    /// A share made after the start counts what its tenant recorded before, from the store,
    /// before its first place is taken: one set by a reload for a tenant served anew (held to
    /// its share from the first request: with a share of 3, the 3 markers recorded before
    /// leave no room), and one made for a tenant served before its share was set.
    #[test]
    fn a_share_made_after_the_start_counts_the_markers_recorded_before() {
        let (t, exp) = (1_000, 2_000);
        let now = OffsetDateTime::from_unix_timestamp(t).unwrap();
        let acme = TenantId::parse("acme").unwrap();
        for store in stores_with_markers(t, exp) {
            let c = ReplayCache::new(Arc::clone(&store), 100);
            c.serve_shares(&[("acme".into(), 10)], now);
            c.use_all_once(&acme, &[("fresh", exp)], now).unwrap();
            assert_eq!(c.share_held("acme", now), Some(4));
            let c = ReplayCache::new(Arc::clone(&store), 100);
            c.serve_shares(&[("acme".into(), 4)], now);
            assert_eq!(
                c.use_all_once(&acme, &[("more", exp)], now),
                Err(ReplayRefusal::Full),
                "counted from the store, not from zero"
            );
            let c = ReplayCache::new(store, 100);
            c.watch_served(Arc::new(|_: &str| true));
            c.use_all_once(&acme, &[("other", exp)], now).unwrap();
            assert_eq!(c.share_held("acme", now), Some(5));
        }
    }

    /// A store over another whose read of a tenant's markers fails while `fail` is set, and
    /// runs `during` (once) in the middle of a read that succeeds.
    struct Gated {
        inner: Arc<dyn ReplayStore>,
        fail: std::sync::atomic::AtomicBool,
        during: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        reads: std::sync::atomic::AtomicUsize,
    }

    impl ReplayStore for Gated {
        fn use_all_once(
            &self,
            keys: &[(&str, i64)],
            now: i64,
            capacity: usize,
        ) -> Result<ReplayOutcome, attenuo_audit::AuditError> {
            self.inner.use_all_once(keys, now, capacity)
        }

        fn use_all_once_for(
            &self,
            tenant: &TenantId,
            keys: &[(&str, i64)],
            now: i64,
            capacity: usize,
        ) -> Result<ReplayOutcome, attenuo_audit::AuditError> {
            self.inner.use_all_once_for(tenant, keys, now, capacity)
        }

        fn replay_markers(&self) -> Result<usize, attenuo_audit::AuditError> {
            self.inner.replay_markers()
        }

        fn is_used(&self, key: &str, now: i64) -> Result<bool, attenuo_audit::AuditError> {
            self.inner.is_used(key, now)
        }

        fn live_markers_of(
            &self,
            tenant: &TenantId,
            now: i64,
        ) -> Result<Vec<(i64, usize)>, attenuo_audit::AuditError> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(attenuo_audit::AuditError::Storage("unreadable".into()));
            }
            let read = self.inner.live_markers_of(tenant, now);
            let during = self.during.lock().unwrap().take();
            if let Some(f) = during {
                f();
            }
            read
        }
    }

    fn gated(store: Arc<dyn ReplayStore>) -> Arc<Gated> {
        Arc::new(Gated {
            inner: store,
            fail: std::sync::atomic::AtomicBool::new(false),
            during: Mutex::new(None),
            reads: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// At the start the shares are set, then counted from the store once each: setting them
    /// reads nothing (so a node that does not lead logs nothing per tenant), and the count
    /// reads each tenant's markers once; a request after that reads none.
    #[test]
    fn the_start_reads_each_share_once() {
        let (t, exp) = (1_000, 2_000);
        let now = OffsetDateTime::from_unix_timestamp(t).unwrap();
        let acme = TenantId::parse("acme").unwrap();
        for store in stores_with_markers(t, exp) {
            let g = gated(store);
            let c = ReplayCache::new(Arc::clone(&g) as Arc<dyn ReplayStore>, 100);
            c.serve_shares(&[("acme".into(), 10), ("other".into(), 10)], now);
            assert_eq!(g.reads.load(std::sync::atomic::Ordering::SeqCst), 0);
            c.seed_from_store(now).unwrap();
            assert_eq!(g.reads.load(std::sync::atomic::Ordering::SeqCst), 2);
            c.use_all_once(&acme, &[("fresh", exp)], now).unwrap();
            assert_eq!(g.reads.load(std::sync::atomic::Ordering::SeqCst), 2);
            assert_eq!(c.share_held("acme", now), Some(4));
        }
    }

    /// A share made while the server runs whose markers cannot be read refuses its tenant's
    /// credentials (fail closed), never counts them from zero, and is counted once the store
    /// answers.
    #[test]
    fn a_share_whose_markers_cannot_be_read_refuses_until_they_are() {
        let (t, exp) = (1_000, 2_000);
        let now = OffsetDateTime::from_unix_timestamp(t).unwrap();
        let acme = TenantId::parse("acme").unwrap();
        for store in stores_with_markers(t, exp) {
            let g = gated(store);
            g.fail.store(true, std::sync::atomic::Ordering::SeqCst);
            let c = ReplayCache::new(Arc::clone(&g) as Arc<dyn ReplayStore>, 100);
            c.serve_shares(&[("acme".into(), 10)], now);
            assert_eq!(
                c.use_all_once(&acme, &[("fresh", exp)], now),
                Err(ReplayRefusal::Unavailable)
            );
            assert!(
                !g.is_used("fresh", t).unwrap(),
                "nothing recorded while the count is unknown"
            );
            g.fail.store(false, std::sync::atomic::Ordering::SeqCst);
            c.use_all_once(&acme, &[("fresh", exp)], now).unwrap();
            assert_eq!(c.share_held("acme", now), Some(4));
        }
    }

    /// A request of the tenant that runs while another reads a new share's markers from the
    /// store is not lost from the count: the share is counted once, by the first read to
    /// finish, and every place taken after that is counted on top.
    #[test]
    fn a_write_while_a_new_share_is_read_is_counted() {
        let (t, exp) = (1_000, 2_000);
        let now = OffsetDateTime::from_unix_timestamp(t).unwrap();
        let acme = TenantId::parse("acme").unwrap();
        for store in stores_with_markers(t, exp) {
            let g = gated(store);
            let c = Arc::new(ReplayCache::new(
                Arc::clone(&g) as Arc<dyn ReplayStore>,
                100,
            ));
            c.serve_shares(&[("acme".into(), 10)], now);
            let inner = Arc::clone(&c);
            let a = acme.clone();
            *g.during.lock().unwrap() = Some(Box::new(move || {
                inner.use_all_once(&a, &[("between", exp)], now).unwrap();
            }));
            c.use_all_once(&acme, &[("first", exp)], now).unwrap();
            assert_eq!(
                c.share_held("acme", now),
                Some(5),
                "3 before, and both requests"
            );
        }
    }

    /// A write in flight while its share is counted again from the store: one that records
    /// nothing gives nothing back (its place is not in the new count), and one that records
    /// counts its marker in the new count.
    #[test]
    fn a_write_in_flight_across_a_new_count_keeps_the_count_whole() {
        let (t, exp) = (1_000, 2_000);
        let now = OffsetDateTime::from_unix_timestamp(t).unwrap();
        let acme = TenantId::parse("acme").unwrap();
        for store in stores_with_markers(t, exp) {
            let c = ReplayCache::new(Arc::clone(&store), 100);
            c.serve_shares(&[("acme".into(), 10)], now);
            let refused = c.take(&acme, &[("gone", exp)], t).unwrap();
            c.seed_from_store(now).unwrap();
            drop(refused);
            assert_eq!(c.share_held("acme", now), Some(3), "nothing given back");
            let mut kept = c.take(&acme, &[("kept", exp)], t).unwrap().unwrap();
            c.seed_from_store(now).unwrap();
            store
                .use_all_once_for(&acme, &[("kept", exp)], t, 100)
                .unwrap();
            kept.recorded();
            drop(kept);
            assert_eq!(c.share_held("acme", now), Some(4), "the marker counted");
        }
    }
}

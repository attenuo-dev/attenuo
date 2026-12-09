//! The per-tenant cache of unwrapped keys.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::clock::{Clock, ClockReading};
use ring::digest;

use crate::wrapper::{
    KeyPurpose, KeyWrapper, WrapContext, WrapError, WrapErrorKind, Wrapped, KEY_LEN,
};

/// An unwrapped key held by the cache. Its heap buffer is zeroed when the last holder drops
/// it; it prints as `[redacted]` and is read only through [`UnwrappedKey::expose`]. Copies a
/// holder makes from [`UnwrappedKey::expose`] (key objects built from it) are the holder's
/// to zero.
pub struct UnwrappedKey(Box<Zeroizing<[u8; KEY_LEN]>>);

impl UnwrappedKey {
    fn from_bytes(bytes: &Zeroizing<[u8; KEY_LEN]>) -> Self {
        let mut boxed = Box::new(Zeroizing::new([0u8; KEY_LEN]));
        boxed.copy_from_slice(&bytes[..]);
        Self(boxed)
    }

    /// The key's bytes, to build the key object that uses them.
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for UnwrappedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnwrappedKey([redacted])")
    }
}

/// Why a [`CacheConfig`] was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CacheConfigError {
    /// `cache_seconds` is outside 30 seconds to one hour.
    #[error("cache_seconds must be from {min} to {max}", min = CacheConfig::MIN_SECONDS, max = CacheConfig::MAX_SECONDS)]
    CacheSeconds,
    /// `max_unavailable_seconds` is outside 30 seconds to one hour, or shorter than
    /// `cache_seconds`.
    #[error(
        "max_unavailable_seconds must be from {min} to {max}, and at least cache_seconds",
        min = CacheConfig::MIN_SECONDS,
        max = CacheConfig::MAX_SECONDS
    )]
    MaxUnavailableSeconds,
    /// `max_cached_keys` is zero.
    #[error("max_cached_keys must be at least 1")]
    MaxCachedKeys,
}

/// The cache's bounds (ADR-0040 section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheConfig {
    cache_for: Duration,
    max_unavailable: Duration,
    max_cached_keys: usize,
}

impl Default for CacheConfig {
    /// `cache_seconds = 300`, `max_unavailable_seconds = 900`, `max_cached_keys = 1024`.
    fn default() -> Self {
        Self {
            cache_for: Duration::from_secs(300),
            max_unavailable: Duration::from_secs(900),
            max_cached_keys: 1024,
        }
    }
}

impl CacheConfig {
    /// The shortest `cache_seconds` and `max_unavailable_seconds`.
    pub const MIN_SECONDS: u64 = 30;
    /// The longest `cache_seconds` and `max_unavailable_seconds`.
    pub const MAX_SECONDS: u64 = 3600;

    /// A key is used without a call for `cache_seconds` after its last good call. While the
    /// key service cannot be used or refuses attenuo's credential, it is kept for at most
    /// `max_unavailable_seconds` after that call. The cache holds at most
    /// `max_cached_keys` keys per tenant, dropping that tenant's least recently used.
    ///
    /// # Errors
    ///
    /// A [`CacheConfigError`] for a time outside 30 to 3600 seconds,
    /// `max_unavailable_seconds` below `cache_seconds`, or no room for a key.
    pub fn new(
        cache_seconds: u64,
        max_unavailable_seconds: u64,
        max_cached_keys: usize,
    ) -> Result<Self, CacheConfigError> {
        let range = Self::MIN_SECONDS..=Self::MAX_SECONDS;
        if !range.contains(&cache_seconds) {
            return Err(CacheConfigError::CacheSeconds);
        }
        if !range.contains(&max_unavailable_seconds) || max_unavailable_seconds < cache_seconds {
            return Err(CacheConfigError::MaxUnavailableSeconds);
        }
        if max_cached_keys == 0 {
            return Err(CacheConfigError::MaxCachedKeys);
        }
        Ok(Self {
            cache_for: Duration::from_secs(cache_seconds),
            max_unavailable: Duration::from_secs(max_unavailable_seconds),
            max_cached_keys,
        })
    }

    /// How long a key is used without a call.
    pub fn cache_for(&self) -> Duration {
        self.cache_for
    }

    /// How long a key is kept while the key service cannot be used.
    pub fn max_unavailable(&self) -> Duration {
        self.max_unavailable
    }

    /// The most keys held for one tenant.
    pub fn max_cached_keys(&self) -> usize {
        self.max_cached_keys
    }
}

/// A key of the cache: what a caller gets from [`KeyCache::unwrap`]. It names the tenant
/// and the tenant's generation when it was given out.
///
/// The cache's bounds hold for what the cache gives out, not for copies kept elsewhere. A
/// holder that keeps a handle, or a key object built from it, across requests must check
/// [`KeyCache::is_current`] before each use and drop both when it says no: the tenant's
/// keys were withdrawn, forgotten or past their bound since the handle was given out.
#[derive(Clone)]
pub struct KeyHandle {
    key: Arc<UnwrappedKey>,
    tenant: String,
    generation: u64,
}

impl KeyHandle {
    /// The key's bytes.
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        self.key.expose()
    }

    /// The key itself, shared with the cache while the cache holds it.
    pub fn key(&self) -> &Arc<UnwrappedKey> {
        &self.key
    }

    /// The tenant the key belongs to.
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    /// The tenant's generation when the handle was given out.
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

impl fmt::Debug for KeyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyHandle")
            .field("tenant", &self.tenant)
            .field("generation", &self.generation)
            .field("key", &format_args!("[redacted]"))
            .finish()
    }
}

type EntryKey = (String, KeyPurpose);

struct Entry {
    key: Arc<UnwrappedKey>,
    /// SHA-256 of the backend, KEK reference and version and wrapped bytes the key came
    /// from, so that another wrapped key under the same id is a miss.
    source: [u8; 32],
    /// When the last good call that gave this key started.
    good_at: ClockReading,
    /// Order of last use, for dropping the least recently used.
    used: u64,
}

struct TenantState {
    keys: HashMap<EntryKey, Entry>,
    /// Changed each time keys of the tenant are dropped (a withdrawal, a forget, a bound
    /// reached), to a value never used before: handles given out earlier stop being current,
    /// and a call that started before the drop does not put its key back.
    generation: u64,
    /// The kind of the last failed call, until a call succeeds.
    failing: Option<WrapErrorKind>,
    /// Calls to the backend under way for this tenant.
    in_flight: usize,
}

#[derive(Default)]
struct Inner {
    tenants: HashMap<String, TenantState>,
    uses: u64,
    generations: u64,
}

fn next(counter: &mut u64) -> u64 {
    *counter += 1;
    *counter
}

impl Inner {
    /// The tenant's state, made with a fresh generation if it has none.
    fn tenant(&mut self, tenant: &str) -> &mut TenantState {
        let generations = &mut self.generations;
        self.tenants
            .entry(tenant.to_owned())
            .or_insert_with(|| TenantState {
                keys: HashMap::new(),
                generation: next(generations),
                failing: None,
                in_flight: 0,
            })
    }

    /// Drop every key of `tenant` and move it to a new generation.
    fn drop_tenant(&mut self, tenant: &str) -> usize {
        let g = next(&mut self.generations);
        let st = self.tenant(tenant);
        let n = st.keys.len();
        st.keys.clear();
        st.generation = g;
        n
    }

    /// Drop `tenant`'s keys that reached `bound`; a new generation if any did.
    fn sweep_tenant(&mut self, tenant: &str, now: &ClockReading, bound: Duration) -> usize {
        let g = next(&mut self.generations);
        let Some(st) = self.tenants.get_mut(tenant) else {
            return 0;
        };
        let before = st.keys.len();
        st.keys.retain(|_, e| now.since(&e.good_at) < bound);
        let n = before - st.keys.len();
        if n > 0 {
            st.generation = g;
        }
        n
    }

    /// Forget a tenant's state when it holds nothing: no key, no failure, no call under way.
    fn prune(&mut self, tenant: &str) {
        if self
            .tenants
            .get(tenant)
            .is_some_and(|s| s.keys.is_empty() && s.failing.is_none() && s.in_flight == 0)
        {
            self.tenants.remove(tenant);
        }
    }
}

/// SHA-256 of what a key was unwrapped from.
fn source_digest(wrapper: &dyn KeyWrapper, wrapped: &Wrapped) -> [u8; 32] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    for part in [wrapper.backend().as_bytes(), wrapper.key_ref().as_bytes()] {
        ctx.update(&(part.len() as u64).to_be_bytes());
        ctx.update(part);
    }
    ctx.update(&wrapped.kek_version().to_be_bytes());
    ctx.update(wrapped.as_bytes());
    ctx.finish()
        .as_ref()
        .try_into()
        .expect("SHA-256 gives 32 bytes")
}

/// Unwrapped keys, per tenant (ADR-0040 section 3).
///
/// - A key unwrapped by a good call is used without another call for `cache_seconds`. A
///   hit must match the tenant, the key id, the purpose and the wrapped key it came from
///   (backend, KEK reference and version, bytes): another wrapped key under the same id is
///   a miss.
/// - After that, the next [`KeyCache::unwrap`] calls the backend again. A good call replaces
///   the key and starts the time again from when the call started.
/// - A key-class error drops every key of that tenant at once, and no other tenant's.
/// - A service- or credential-class error keeps the key, and returns it, until
///   `max_unavailable_seconds` after its last good call; then the key is dropped and the
///   error returned.
/// - Both times are measured by [`ClockReading::since`]: on the boot clock, which counts a
///   suspend, and on the wall clock, so that a wall clock moved by more than a bound ends it.
/// - At most `max_cached_keys` keys are held per tenant; the tenant's least recently used
///   goes first, so one tenant's reads never push out another's keys.
///
/// **The bounds hold only for keys the cache gives out.** A caller that keeps a
/// [`KeyHandle`], or anything derived from its key, across requests must check
/// [`KeyCache::is_current`] before each use. Without that check a withdrawn key stays usable
/// in the caller's hands for as long as the caller keeps it.
///
/// The backend is called without the cache's lock held, so a slow key service holds up only
/// the calls that need it. Several requests that find the same key due at once each call
/// the backend. Keys are zeroed when the last holder drops them.
pub struct KeyCache {
    config: CacheConfig,
    clock: Arc<dyn Clock>,
    inner: Mutex<Inner>,
}

impl fmt::Debug for KeyCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyCache")
            .field("config", &self.config)
            .field("keys", &self.len())
            .finish()
    }
}

/// What to log once the lock is released.
enum Log {
    Withdrawn { dropped: usize },
    Kept,
}

impl KeyCache {
    /// An empty cache with `config`, measuring on `clock`.
    pub fn new(config: CacheConfig, clock: Arc<dyn Clock>) -> Self {
        Self {
            config,
            clock,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// The bounds.
    pub fn config(&self) -> &CacheConfig {
        &self.config
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The key of `ctx`, from the cache or unwrapped from `wrapped` by `wrapper`.
    ///
    /// # Errors
    ///
    /// The backend's [`WrapError`] when the key is not in the cache (or was cached from
    /// another wrapped key), or is past `cache_seconds` and the call failed with a key-class
    /// error, or with another error and the key is past `max_unavailable_seconds` too.
    pub fn unwrap(
        &self,
        wrapper: &dyn KeyWrapper,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<KeyHandle, WrapError> {
        let tenant = ctx.tenant();
        let id: EntryKey = (ctx.key_id().to_owned(), ctx.purpose());
        let source = source_digest(wrapper, wrapped);
        let handle = |key: &Arc<UnwrappedKey>, generation: u64| KeyHandle {
            key: Arc::clone(key),
            tenant: tenant.to_owned(),
            generation,
        };
        let started = self.clock.now();
        let generation = {
            let mut guard = self.lock();
            let inner = &mut *guard;
            inner.sweep_tenant(tenant, &started, self.config.max_unavailable);
            let used = next(&mut inner.uses);
            let st = inner.tenant(tenant);
            if let Some(e) = st.keys.get_mut(&id) {
                if e.source == source && started.since(&e.good_at) < self.config.cache_for {
                    e.used = used;
                    return Ok(handle(&e.key, st.generation));
                }
            }
            st.in_flight += 1;
            st.generation
        };

        let result = wrapper.unwrap(wrapped, ctx, deadline);

        let now = self.clock.now();
        let mut log = None;
        let out = {
            let mut guard = self.lock();
            let inner = &mut *guard;
            inner.tenant(tenant).in_flight -= 1;
            let out = match result {
                Ok(bytes) => {
                    let key = Arc::new(UnwrappedKey::from_bytes(&bytes));
                    let used = next(&mut inner.uses);
                    let st = inner.tenant(tenant);
                    if st.generation == generation {
                        st.failing = None;
                        st.keys.insert(
                            id,
                            Entry {
                                key: Arc::clone(&key),
                                source,
                                good_at: started,
                                used,
                            },
                        );
                        self.evict(st);
                    }
                    Ok(handle(&key, generation))
                }
                Err(e) if e.class().withdraws_keys() => {
                    let dropped = inner.drop_tenant(tenant);
                    inner.tenant(tenant).failing = Some(e.kind());
                    log = Some((Log::Withdrawn { dropped }, e.kind()));
                    Err(e)
                }
                Err(e) => {
                    inner.sweep_tenant(tenant, &now, self.config.max_unavailable);
                    let used = next(&mut inner.uses);
                    let st = inner.tenant(tenant);
                    st.failing = Some(e.kind());
                    let generation = st.generation;
                    match st.keys.get_mut(&id) {
                        Some(entry) if entry.source == source => {
                            entry.used = used;
                            log = Some((Log::Kept, e.kind()));
                            Ok(handle(&entry.key, generation))
                        }
                        _ => Err(e),
                    }
                }
            };
            inner.prune(tenant);
            out
        };
        match log {
            Some((Log::Withdrawn { dropped }, kind)) => tracing::warn!(
                tenant,
                backend = wrapper.backend(),
                key_ref = wrapper.key_ref(),
                kind = kind.as_str(),
                dropped,
                "the tenant's key was refused; its cached keys are dropped"
            ),
            Some((Log::Kept, kind)) => tracing::warn!(
                tenant,
                backend = wrapper.backend(),
                key_ref = wrapper.key_ref(),
                kind = kind.as_str(),
                "the key service cannot be used; a cached key is used within \
                 max_unavailable_seconds"
            ),
            None => {}
        }
        out
    }

    /// Drop the tenant's least recently used keys above `max_cached_keys`.
    fn evict(&self, st: &mut TenantState) {
        while st.keys.len() > self.config.max_cached_keys {
            let oldest = st
                .keys
                .iter()
                .min_by_key(|(_, e)| e.used)
                .map(|(k, _)| k.clone())
                .expect("not empty");
            st.keys.remove(&oldest);
        }
    }

    /// Whether `handle` may still be used: its tenant's keys have not been withdrawn,
    /// forgotten or dropped at their bound since it was given out. Drops keys past
    /// `max_unavailable_seconds` first. It makes no call and does not refresh: a caller asks
    /// [`KeyCache::unwrap`] again at least once per request.
    pub fn is_current(&self, handle: &KeyHandle) -> bool {
        let now = self.clock.now();
        let mut inner = self.lock();
        inner.sweep_tenant(&handle.tenant, &now, self.config.max_unavailable);
        let current = inner
            .tenants
            .get(&handle.tenant)
            .is_some_and(|s| s.generation == handle.generation);
        inner.prune(&handle.tenant);
        current
    }

    /// Drop every key past `max_unavailable_seconds`, without a call. Returns how many were
    /// dropped. [`KeyCache::unwrap`] does this for the tenant it serves; a server runs this
    /// on a timer so that a key no request asks for again does not stay in memory.
    pub fn sweep(&self) -> usize {
        let now = self.clock.now();
        let mut inner = self.lock();
        let tenants: Vec<String> = inner.tenants.keys().cloned().collect();
        let mut n = 0;
        for t in &tenants {
            n += inner.sweep_tenant(t, &now, self.config.max_unavailable);
            inner.prune(t);
        }
        n
    }

    /// Drop every key of `tenant` now. Returns how many were dropped.
    pub fn forget_tenant(&self, tenant: &str) -> usize {
        let mut inner = self.lock();
        let n = inner.drop_tenant(tenant);
        inner.prune(tenant);
        n
    }

    /// How many keys of `tenant` are held.
    pub fn cached_keys(&self, tenant: &str) -> usize {
        self.lock().tenants.get(tenant).map_or(0, |s| s.keys.len())
    }

    /// How many tenants the cache has state for (keys, a failure or a call under way).
    pub fn tenants(&self) -> usize {
        self.lock().tenants.len()
    }

    /// How many keys are held in all.
    pub fn len(&self) -> usize {
        self.lock().tenants.values().map(|s| s.keys.len()).sum()
    }

    /// Whether no key is held.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The kind of `tenant`'s last failed call, until a call for it succeeds.
    pub fn failing(&self, tenant: &str) -> Option<WrapErrorKind> {
        self.lock().tenants.get(tenant).and_then(|s| s.failing)
    }
}

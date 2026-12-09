//! The per-tenant cache of unwrapped keys.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::clock::{Clock, ClockReading};
use crate::wrapper::{
    KeyPurpose, KeyWrapper, WrapContext, WrapError, WrapErrorKind, Wrapped, KEY_LEN,
};

/// An unwrapped key held by the cache. Zeroed when the last holder drops it; printed as
/// `[redacted]`; read only through [`UnwrappedKey::expose`].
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
    /// `max_cached_keys` keys, dropping the least recently used.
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

    /// The most keys held.
    pub fn max_cached_keys(&self) -> usize {
        self.max_cached_keys
    }
}

type EntryKey = (String, String, KeyPurpose);

struct Entry {
    key: Arc<UnwrappedKey>,
    /// When the last good call that gave this key started.
    good_at: ClockReading,
    /// Order of last use, for dropping the least recently used.
    used: u64,
}

#[derive(Default)]
struct TenantState {
    /// Bumped each time the tenant's keys are dropped, so that a call that started before
    /// the drop does not put a key back.
    generation: u64,
    /// The kind of the last failed call, until a call succeeds.
    failing: Option<WrapErrorKind>,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<EntryKey, Entry>,
    tenants: HashMap<String, TenantState>,
    uses: u64,
}

impl Inner {
    fn tenant(&mut self, tenant: &str) -> &mut TenantState {
        self.tenants.entry(tenant.to_owned()).or_default()
    }

    fn drop_tenant(&mut self, tenant: &str) -> usize {
        let before = self.entries.len();
        self.entries.retain(|(t, _, _), _| t != tenant);
        self.tenant(tenant).generation += 1;
        before - self.entries.len()
    }

    fn sweep(&mut self, now: &ClockReading, bound: Duration) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, e| now.since(&e.good_at) < bound);
        before - self.entries.len()
    }

    fn next_use(&mut self) -> u64 {
        self.uses += 1;
        self.uses
    }
}

/// Unwrapped keys, per tenant (ADR-0040 section 3).
///
/// - A key unwrapped by a good call is used without another call for `cache_seconds`.
/// - After that, the next [`KeyCache::unwrap`] calls the backend again. A good call replaces
///   the key and starts the time again.
/// - A key-class error drops every key of that tenant at once, and no other tenant's.
/// - A service- or credential-class error keeps the key, and returns it, until
///   `max_unavailable_seconds` after its last good call; then the key is dropped and the
///   error returned.
/// - Both times are measured by [`ClockReading::since`]: on the boot clock, which counts a
///   suspend, and on the wall clock, so that a wall clock moved by more than a bound ends it.
/// - At most `max_cached_keys` keys are held; the least recently used goes first.
///
/// The backend is called without the cache's lock held, so a slow key service holds up only
/// the calls that need it. Keys are zeroed when the last holder drops them.
pub struct KeyCache {
    config: CacheConfig,
    clock: Arc<dyn Clock>,
    inner: Mutex<Inner>,
}

impl fmt::Debug for KeyCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyCache")
            .field("config", &self.config)
            .field("keys", &self.lock().entries.len())
            .finish()
    }
}

impl KeyCache {
    /// An empty cache with `config`, measuring on `clock`. Marks the process not dumpable
    /// ([`crate::process`]).
    pub fn new(config: CacheConfig, clock: Arc<dyn Clock>) -> Self {
        crate::process::protect();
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
    /// The backend's [`WrapError`] when the key is not in the cache, or is past
    /// `cache_seconds` and the call failed with a key-class error, or with another error
    /// and the key is past `max_unavailable_seconds` too.
    pub fn unwrap(
        &self,
        wrapper: &dyn KeyWrapper,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Arc<UnwrappedKey>, WrapError> {
        let id: EntryKey = (
            ctx.tenant().to_owned(),
            ctx.key_id().to_owned(),
            ctx.purpose(),
        );
        let started = self.clock.now();
        let generation = {
            let mut inner = self.lock();
            inner.sweep(&started, self.config.max_unavailable);
            let fresh = inner
                .entries
                .get(&id)
                .is_some_and(|e| started.since(&e.good_at) < self.config.cache_for);
            if fresh {
                let used = inner.next_use();
                let e = inner.entries.get_mut(&id).expect("present");
                e.used = used;
                return Ok(Arc::clone(&e.key));
            }
            inner.tenant(ctx.tenant()).generation
        };

        let result = wrapper.unwrap(wrapped, ctx, deadline);

        let now = self.clock.now();
        let mut inner = self.lock();
        match result {
            Ok(bytes) => {
                let key = Arc::new(UnwrappedKey::from_bytes(&bytes));
                let used = inner.next_use();
                let state = inner.tenant(ctx.tenant());
                state.failing = None;
                if state.generation == generation {
                    inner.entries.insert(
                        id,
                        Entry {
                            key: Arc::clone(&key),
                            good_at: started,
                            used,
                        },
                    );
                    self.evict(&mut inner);
                }
                Ok(key)
            }
            Err(e) if e.class().withdraws_keys() => {
                inner.tenant(ctx.tenant()).failing = Some(e.kind());
                let dropped = inner.drop_tenant(ctx.tenant());
                tracing::warn!(
                    tenant = ctx.tenant(),
                    backend = wrapper.backend(),
                    key_ref = wrapper.key_ref(),
                    kind = e.kind().as_str(),
                    dropped,
                    "the tenant's key was refused; its cached keys are dropped"
                );
                Err(e)
            }
            Err(e) => {
                inner.tenant(ctx.tenant()).failing = Some(e.kind());
                inner.sweep(&now, self.config.max_unavailable);
                let used = inner.next_use();
                if let Some(entry) = inner.entries.get_mut(&id) {
                    entry.used = used;
                    tracing::warn!(
                        tenant = ctx.tenant(),
                        backend = wrapper.backend(),
                        key_ref = wrapper.key_ref(),
                        kind = e.kind().as_str(),
                        "the key service cannot be used; a cached key is used within \
                         max_unavailable_seconds"
                    );
                    return Ok(Arc::clone(&entry.key));
                }
                Err(e)
            }
        }
    }

    fn evict(&self, inner: &mut Inner) {
        while inner.entries.len() > self.config.max_cached_keys {
            let oldest = inner
                .entries
                .iter()
                .min_by_key(|(_, e)| e.used)
                .map(|(k, _)| k.clone())
                .expect("not empty");
            inner.entries.remove(&oldest);
        }
    }

    /// Drop every key past `max_unavailable_seconds`, without a call. Returns how many were
    /// dropped. [`KeyCache::unwrap`] does this too; a server runs it on a timer so that a
    /// key no request asks for again does not stay in memory.
    pub fn sweep(&self) -> usize {
        let now = self.clock.now();
        self.lock().sweep(&now, self.config.max_unavailable)
    }

    /// Drop every key of `tenant` now. Returns how many were dropped.
    pub fn forget_tenant(&self, tenant: &str) -> usize {
        self.lock().drop_tenant(tenant)
    }

    /// How many keys of `tenant` are held.
    pub fn cached_keys(&self, tenant: &str) -> usize {
        self.lock()
            .entries
            .keys()
            .filter(|(t, _, _)| t == tenant)
            .count()
    }

    /// How many keys are held in all.
    pub fn len(&self) -> usize {
        self.lock().entries.len()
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

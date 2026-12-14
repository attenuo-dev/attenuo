//! The per-tenant cache of unwrapped keys.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::clock::{Clock, ClockReading};
use ring::digest;
use subtle::ConstantTimeEq;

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

/// A key of the cache: what a caller gets from [`KeyCache::unwrap`].
///
/// The cache's bounds hold for what the cache gives out, not for copies kept elsewhere. A
/// caller that keeps a handle across requests uses the key through [`KeyCache::with_key`],
/// which runs only while the handle is current, or checks [`KeyCache::is_current`] before
/// each use and drops the handle, and anything built from its key, when it says no.
/// [`KeyHandle::expose`] is for immediate use in the request that got the handle.
#[derive(Clone)]
pub struct KeyHandle {
    key: Arc<UnwrappedKey>,
    cache: u64,
    tenant: String,
    id: EntryKey,
    generation: u64,
    serial: u64,
}

impl KeyHandle {
    /// The key's bytes, for immediate use in the same request. To use a key kept across
    /// requests, use [`KeyCache::with_key`].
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
}

impl fmt::Debug for KeyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyHandle")
            .field("tenant", &self.tenant)
            .field("key_id", &self.id.0)
            .field("serial", &self.serial)
            .field("key", &format_args!("[redacted]"))
            .finish()
    }
}

type EntryKey = (String, KeyPurpose);

/// The most wrapped keys one cached key is known by: its row before and after rewraps.
const MAX_SOURCES: usize = 4;

struct Entry {
    key: Arc<UnwrappedKey>,
    /// SHA-256 of the backend, KEK reference and version and wrapped bytes of each wrapped
    /// key this key is known to come from, newest last; another wrapped key is a miss.
    sources: Vec<[u8; 32]>,
    /// Given when the key enters the cache, never reused; kept while the same key is
    /// refreshed. A handle names it, so a handle to a key that was dropped, replaced or
    /// pushed out is not current.
    serial: u64,
    /// When the last good call that gave this key started.
    good_at: ClockReading,
    /// Order of last use, for dropping the least recently used.
    used: u64,
}

impl Entry {
    fn knows(&self, source: &[u8; 32]) -> bool {
        self.sources.iter().any(|s| s == source)
    }

    fn add_source(&mut self, source: [u8; 32]) {
        if !self.knows(&source) {
            if self.sources.len() == MAX_SOURCES {
                self.sources.remove(0);
            }
            self.sources.push(source);
        }
    }
}

struct TenantState {
    keys: HashMap<EntryKey, Entry>,
    /// Changed when the tenant's keys are withdrawn (a key-class error) or forgotten, to a
    /// value never used before, so that a call that started before does not put its key
    /// back.
    generation: u64,
    /// The kind of the last failed call, until a call succeeds or the tenant is forgotten.
    failing: Option<WrapErrorKind>,
    /// Calls to the backend under way for this tenant.
    in_flight: usize,
}

#[derive(Default)]
struct Inner {
    tenants: HashMap<String, TenantState>,
    uses: u64,
    /// The source of generations and serials: every value is used once.
    counter: u64,
}

fn next(counter: &mut u64) -> u64 {
    *counter += 1;
    *counter
}

impl Inner {
    /// The tenant's state, made with a fresh generation if it has none.
    fn tenant(&mut self, tenant: &str) -> &mut TenantState {
        let counter = &mut self.counter;
        self.tenants
            .entry(tenant.to_owned())
            .or_insert_with(|| TenantState {
                keys: HashMap::new(),
                generation: next(counter),
                failing: None,
                in_flight: 0,
            })
    }

    /// Drop every key of `tenant` and move it to a new generation.
    fn drop_tenant(&mut self, tenant: &str) -> usize {
        let g = next(&mut self.counter);
        let st = self.tenant(tenant);
        let n = st.keys.len();
        st.keys.clear();
        st.generation = g;
        n
    }

    /// Drop `tenant`'s keys that reached `bound`.
    fn sweep_tenant(&mut self, tenant: &str, now: &ClockReading, bound: Duration) -> usize {
        let Some(st) = self.tenants.get_mut(tenant) else {
            return 0;
        };
        let before = st.keys.len();
        st.keys.retain(|_, e| now.since(&e.good_at) < bound);
        before - st.keys.len()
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

/// Ids of caches, so that a handle of one cache is never current in another.
static CACHE_IDS: AtomicU64 = AtomicU64::new(0);

/// Unwrapped keys, per tenant (ADR-0040 section 3).
///
/// - A key unwrapped by a good call is used without another call for `cache_seconds`. A
///   hit must match the tenant, the key id, the purpose and one of the wrapped keys it is
///   known to come from (backend, KEK reference and version, bytes). Another wrapped key is
///   a miss; if its call gives the same key bytes, the entry learns the new wrapped key and
///   keeps its handles current. [`KeyCache::adopt`] teaches it a rewrapped key without a
///   call.
/// - After that, the next [`KeyCache::unwrap`] calls the backend again. A good call
///   refreshes the key and starts the time again from when the call started.
/// - A key-class error drops every key of that tenant at once, and no other tenant's.
/// - A service- or credential-class error keeps the key, and returns it, until
///   `max_unavailable_seconds` after its last good call; then the key is dropped and the
///   error returned.
/// - Both times are measured by [`ClockReading::since`]: on the boot clock, which counts a
///   suspend, and on the wall clock, so that a wall clock moved by more than a bound ends it.
/// - At most `max_cached_keys` keys are held per tenant; the tenant's least recently used
///   goes first, so one tenant's reads never push out another's keys.
///
/// **The bounds hold only for keys the cache gives out.** A [`KeyHandle`] is current while
/// its own key is still in the cache, inside its bound, and its tenant has not been withdrawn
/// or forgotten since. A caller that keeps a handle, or anything derived from its key,
/// across requests uses it through [`KeyCache::with_key`] or checks [`KeyCache::is_current`]
/// before each use. Without that a withdrawn key stays usable in the caller's hands for as
/// long as the caller keeps it.
///
/// The backend is called without the cache's lock held, so a slow key service holds up only
/// the calls that need it. Several requests that find the same key due at once each call
/// the backend. Keys are zeroed when the last holder drops them.
pub struct KeyCache {
    id: u64,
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

/// Takes back a call's place in `in_flight` if the backend panics.
struct InFlight<'a> {
    cache: &'a KeyCache,
    tenant: &'a str,
    armed: bool,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut inner = self.cache.lock();
            if let Some(st) = inner.tenants.get_mut(self.tenant) {
                st.in_flight = st.in_flight.saturating_sub(1);
            }
            inner.prune(self.tenant);
        }
    }
}

impl KeyCache {
    /// An empty cache with `config`, measuring on `clock`.
    pub fn new(config: CacheConfig, clock: Arc<dyn Clock>) -> Self {
        Self {
            id: CACHE_IDS.fetch_add(1, Ordering::Relaxed) + 1,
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

    fn handle(&self, tenant: &str, id: &EntryKey, generation: u64, e: &Entry) -> KeyHandle {
        KeyHandle {
            key: Arc::clone(&e.key),
            cache: self.id,
            tenant: tenant.to_owned(),
            id: id.clone(),
            generation,
            serial: e.serial,
        }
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
        let started = self.clock.now();
        let generation = {
            let mut guard = self.lock();
            let inner = &mut *guard;
            inner.sweep_tenant(tenant, &started, self.config.max_unavailable);
            let used = next(&mut inner.uses);
            let st = inner.tenant(tenant);
            let generation = st.generation;
            if let Some(e) = st.keys.get_mut(&id) {
                if e.knows(&source) && started.since(&e.good_at) < self.config.cache_for {
                    e.used = used;
                    return Ok(self.handle(tenant, &id, generation, e));
                }
            }
            st.in_flight += 1;
            generation
        };

        let mut in_flight = InFlight {
            cache: self,
            tenant,
            armed: true,
        };
        let result = wrapper.unwrap(wrapped, ctx, deadline);
        in_flight.armed = false;

        let now = self.clock.now();
        let mut log = None;
        let out = {
            let mut guard = self.lock();
            let inner = &mut *guard;
            {
                let st = inner.tenant(tenant);
                st.in_flight = st.in_flight.saturating_sub(1);
            }
            let out = match result {
                Ok(bytes) => {
                    let used = next(&mut inner.uses);
                    let serial = next(&mut inner.counter);
                    let st = inner.tenant(tenant);
                    if st.generation == generation {
                        st.failing = None;
                        let same = st
                            .keys
                            .get(&id)
                            .is_some_and(|e| bool::from(e.key.expose()[..].ct_eq(&bytes[..])));
                        if same {
                            // The same key: refresh it, and know it by this wrapped key too.
                            let e = st.keys.get_mut(&id).expect("present");
                            e.add_source(source);
                            e.good_at = started;
                            e.used = used;
                        } else {
                            st.keys.insert(
                                id.clone(),
                                Entry {
                                    key: Arc::new(UnwrappedKey::from_bytes(&bytes)),
                                    sources: vec![source],
                                    serial,
                                    good_at: started,
                                    used,
                                },
                            );
                            self.evict(st);
                        }
                        let e = st.keys.get(&id).expect("just stored");
                        Ok(self.handle(tenant, &id, generation, e))
                    } else {
                        // A call from before a withdrawal or a forget: the caller gets its
                        // key, in a handle that is not current, and the cache keeps nothing.
                        Ok(KeyHandle {
                            key: Arc::new(UnwrappedKey::from_bytes(&bytes)),
                            cache: self.id,
                            tenant: tenant.to_owned(),
                            id: id.clone(),
                            generation,
                            serial,
                        })
                    }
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
                        Some(entry) if entry.knows(&source) => {
                            entry.used = used;
                            log = Some((Log::Kept, e.kind()));
                            Ok(self.handle(tenant, &id, generation, entry))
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

    /// After `old` was rewrapped into `new` by `wrapper` for `ctx`: if the cache holds the
    /// key of `old`, it is known by `new` too, so a lookup with the new row is a hit (and,
    /// during an outage, still served within the bound). Returns whether a key was found.
    /// A node that is not told finds the new row a miss and makes one call; during an
    /// outage it refuses the new row until the key service answers.
    pub fn adopt(
        &self,
        ctx: &WrapContext,
        old: &Wrapped,
        new: &Wrapped,
        wrapper: &dyn KeyWrapper,
    ) -> bool {
        let old = source_digest(wrapper, old);
        let new = source_digest(wrapper, new);
        let id: EntryKey = (ctx.key_id().to_owned(), ctx.purpose());
        let mut inner = self.lock();
        match inner
            .tenants
            .get_mut(ctx.tenant())
            .and_then(|st| st.keys.get_mut(&id))
        {
            Some(e) if e.knows(&old) => {
                e.add_source(new);
                true
            }
            _ => false,
        }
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

    /// Whether `handle` is current, with the lock held.
    fn current_in(&self, inner: &mut Inner, handle: &KeyHandle, now: &ClockReading) -> bool {
        if handle.cache != self.id {
            return false;
        }
        inner.sweep_tenant(&handle.tenant, now, self.config.max_unavailable);
        let current = inner.tenants.get(&handle.tenant).is_some_and(|s| {
            s.generation == handle.generation
                && s.keys
                    .get(&handle.id)
                    .is_some_and(|e| e.serial == handle.serial)
        });
        inner.prune(&handle.tenant);
        current
    }

    /// Whether `handle` may still be used: it comes from this cache, its own key is still
    /// held (not dropped at its bound, replaced by another key under the same id, or pushed
    /// out), and its tenant's keys have not been withdrawn or forgotten since it was given
    /// out. It makes no call and does not refresh: a caller asks [`KeyCache::unwrap`] again
    /// at least once per request.
    pub fn is_current(&self, handle: &KeyHandle) -> bool {
        let now = self.clock.now();
        let mut inner = self.lock();
        self.current_in(&mut inner, handle, &now)
    }

    /// When the backend last gave back the key of `handle` (the start of that call), if the
    /// handle is current; `None` otherwise. While the backend cannot be reached the cache
    /// keeps the key up to `max_unavailable_seconds` after this time. It makes no call.
    pub fn answered_at(&self, handle: &KeyHandle) -> Option<ClockReading> {
        let now = self.clock.now();
        let mut inner = self.lock();
        if !self.current_in(&mut inner, handle, &now) {
            return None;
        }
        inner
            .tenants
            .get(&handle.tenant)
            .and_then(|s| s.keys.get(&handle.id))
            .map(|e| e.good_at)
    }

    /// Run `f` on the key of `handle` if, and only if, the handle is current
    /// ([`KeyCache::is_current`]); `None` otherwise. This is how a caller uses a key it kept
    /// across requests. `f` runs with the cache's lock held, which every other use of the
    /// cache waits for: keep it short (build a key object, seal or open one value), never do
    /// I/O in it, and it must not call this cache.
    pub fn with_key<R>(
        &self,
        handle: &KeyHandle,
        f: impl FnOnce(&[u8; KEY_LEN]) -> R,
    ) -> Option<R> {
        let now = self.clock.now();
        let mut inner = self.lock();
        if self.current_in(&mut inner, handle, &now) {
            Some(f(handle.key.expose()))
        } else {
            None
        }
    }

    /// Run `f` if, and only if, every handle of `handles` is current, all checked under one
    /// hold of the cache's lock, so that none of them can be withdrawn, reach its bound or be
    /// pushed out between the check and `f`; `None` otherwise, and `None` for an empty list.
    /// This is how a caller uses two kept keys together (a DEK and the index key a record is
    /// sealed with) through key objects built from them, which is why `f` is given no key
    /// bytes. Like [`KeyCache::with_key`], `f` runs with the lock held: keep it short (an
    /// encryption, not I/O), and it must not call this cache.
    pub fn with_current<R>(&self, handles: &[&KeyHandle], f: impl FnOnce() -> R) -> Option<R> {
        if handles.is_empty() {
            return None;
        }
        let now = self.clock.now();
        let mut inner = self.lock();
        if handles.iter().all(|h| self.current_in(&mut inner, h, &now)) {
            Some(f())
        } else {
            None
        }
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

    /// Drop every key of `tenant` now and clear its failing state. Returns how many keys
    /// were dropped.
    pub fn forget_tenant(&self, tenant: &str) -> usize {
        let mut inner = self.lock();
        let n = inner.drop_tenant(tenant);
        inner.tenant(tenant).failing = None;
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

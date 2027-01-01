//! The per-tenant cache of unwrapped keys.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::blocking::blocking;
use crate::clock::{Clock, ClockReading};
use aws_lc_rs::digest;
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

/// Says that a key is its holder's own ([`KeyCache::own`]): while the value lives, the cache
/// pushes out the tenant's other keys before it. It holds no key.
#[derive(Debug)]
#[must_use = "the key is its holder's own only while this value lives"]
pub struct OwnKey(Arc<()>);

/// How long the key service is left alone, for a tenant after it could not be used or refused
/// attenuo's credential, and for one wrapped key after an answer that was not valid. Measured
/// as the other times of the cache are ([`ClockReading::since`]). It is far below the shortest
/// `cache_seconds`, so what it adds is only how soon after an outage the next call is made.
pub const RETRY_PAUSE: Duration = Duration::from_secs(5);

/// Requests that begin together have deadlines this close to each other. One that waited until its
/// own is not to begin a call just before the call it waited for is given up.
const MOMENT: Duration = Duration::from_millis(250);

type EntryKey = (String, KeyPurpose);

/// One wrapped key of a tenant: the key it is for and the digest of its row
/// ([`source_digest`]). Calls are made, joined and paused per row.
type RowKey = (EntryKey, [u8; 32]);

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
    /// The next use asks the key service, whatever `good_at` says ([`KeyCache::mark_due`]).
    asked_for: bool,
    /// Order of last use, for dropping the least recently used.
    used: u64,
}

impl Entry {
    /// Whether the key service is asked for this key at its next use.
    fn due(&self, now: &ClockReading, cache_for: Duration) -> bool {
        self.asked_for || now.since(&self.good_at) >= cache_for
    }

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

/// What a call under way came to, for the requests that wait for it.
#[derive(Clone)]
enum Outcome {
    Good(KeyHandle),
    Failed(WrapError),
    /// A key-class error of a key read from its row ([`Purpose::Row`]): the tenant's other keys
    /// are still there.
    RowRefused(WrapError),
    /// The request that made the call panicked: nothing is known.
    Abandoned,
}

/// One call under way, which other requests for the same row wait for instead of making their
/// own.
struct Flight {
    /// The deadline of the request that makes the call. A call still under way after it is
    /// not joined any more.
    deadline: Instant,
    outcome: Mutex<Option<Outcome>>,
    done: Condvar,
    /// Set by a test: the deadlines of the call and of those that wait for it have passed.
    #[cfg(feature = "testing")]
    time_is_up: std::sync::atomic::AtomicBool,
}

impl Flight {
    fn new(deadline: Instant) -> Arc<Self> {
        Arc::new(Self {
            deadline,
            outcome: Mutex::new(None),
            done: Condvar::new(),
            #[cfg(feature = "testing")]
            time_is_up: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn finish(&self, outcome: Outcome) {
        *self.outcome.lock().unwrap_or_else(PoisonError::into_inner) = Some(outcome);
        self.done.notify_all();
    }

    /// Wait until the call ends, `None` at `deadline`. Called without the cache's lock.
    fn wait(&self, deadline: Instant) -> Option<Outcome> {
        blocking(|| self.wait_here(deadline))
    }

    fn wait_here(&self, deadline: Instant) -> Option<Outcome> {
        let mut outcome = self.outcome.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if outcome.is_some() {
                return outcome.clone();
            }
            if self.told_time_is_up() {
                return None;
            }
            let left = deadline.checked_duration_since(Instant::now())?;
            if left.is_zero() {
                return None;
            }
            outcome = self
                .done
                .wait_timeout(outcome, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    fn overdue(&self) -> bool {
        self.told_time_is_up() || Instant::now() >= self.deadline
    }

    #[cfg(feature = "testing")]
    fn told_time_is_up(&self) -> bool {
        self.time_is_up.load(Ordering::SeqCst)
    }

    #[cfg(not(feature = "testing"))]
    #[allow(clippy::unused_self)]
    fn told_time_is_up(&self) -> bool {
        false
    }
}

/// The key service is not called: it failed with `error` at `at`.
struct Pause {
    at: ClockReading,
    error: WrapError,
    /// The one call let through after [`RETRY_PAUSE`]. Until it ends the pause goes on for
    /// every other request.
    probe: Option<Arc<Flight>>,
}

impl Pause {
    fn new(at: ClockReading, error: WrapError) -> Self {
        Self {
            at,
            error,
            probe: None,
        }
    }

    fn open(&self, now: &ClockReading) -> bool {
        now.since(&self.at) < RETRY_PAUSE || self.probe.as_ref().is_some_and(|f| !f.overdue())
    }

    /// The error of a use that made no call.
    fn refusal(&self) -> WrapError {
        WrapError::new(
            self.error.kind(),
            format!(
                "{} (this use made no call: after a failure the key service is asked again at \
                 most every {} s)",
                self.error.detail(),
                RETRY_PAUSE.as_secs()
            ),
        )
    }
}

/// What a call that ended was to its tenant ([`TenantState::landed`]).
struct Landed {
    /// Still the call for its row: not given up, and none was made since.
    current: bool,
    /// The one call let through after the tenant's pause, which still stands.
    probe: bool,
}

struct TenantState {
    keys: HashMap<EntryKey, Entry>,
    /// Changed when the tenant's keys are withdrawn (a key-class error) or forgotten, to a
    /// value never used before, so that a call that started before does not put its key
    /// back.
    generation: u64,
    /// The kind of the last failed call, until a call succeeds or the tenant is forgotten. A
    /// call that had no time, was given up, or began before the tenant was forgotten sets none.
    failing: Option<WrapErrorKind>,
    /// Requests of this tenant that make a call or wait for one.
    under_way: usize,
    /// The calls under way that a request may join: only calls of this generation.
    flights: HashMap<RowKey, Arc<Flight>>,
    /// Set by a failure that says nothing about a row (the service cannot be reached, or
    /// refused attenuo's credential): no row of the tenant is asked for.
    pause: Option<Pause>,
    /// The keys that are somebody's own ([`KeyCache::own`]), by the [`OwnKey`] values that say
    /// so. It names keys, held or not, and an entry counts only while one of its values lives.
    own: HashMap<EntryKey, Vec<Weak<()>>>,
    /// Rows the service gave no valid answer for. Only the row is paused, so one broken row
    /// cannot keep the tenant's other keys from being refreshed.
    bad_rows: HashMap<RowKey, Pause>,
}

impl TenantState {
    /// Why no call may be made for `row` now, if so.
    fn paused(&self, row: &RowKey, now: &ClockReading) -> Option<WrapError> {
        self.pause
            .as_ref()
            .filter(|p| p.open(now))
            .or_else(|| self.bad_rows.get(row).filter(|p| p.open(now)))
            .map(Pause::refusal)
    }

    /// Drop from `own` what no value stands for any more.
    fn drop_old_marks(&mut self) {
        self.own.retain(|_, marks| {
            marks.retain(|m| m.strong_count() > 0);
            !marks.is_empty()
        });
    }

    /// Pause after `error`, of a call for `row` that ended at `now`. `probe`: it was the one
    /// call let through after the tenant's pause.
    fn pause_after(
        &mut self,
        row: &RowKey,
        now: ClockReading,
        error: &WrapError,
        most: usize,
        probe: bool,
    ) {
        if error.kind() != WrapErrorKind::BadResponse {
            self.pause = Some(Pause::new(now, error.clone()));
            return;
        }
        // The key service did answer, so the other rows may ask. Only for the probe: any other
        // call began before the pause that stands now, which another call's failure set.
        if probe {
            self.pause = None;
        }
        if self.bad_rows.len() >= most && !self.bad_rows.contains_key(row) {
            let oldest = self
                .bad_rows
                .iter()
                .max_by_key(|(_, p)| now.since(&p.at))
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                self.bad_rows.remove(&k);
            }
        }
        self.bad_rows
            .insert(row.clone(), Pause::new(now, error.clone()));
    }

    /// The key service gave a good answer: the tenant's pause ends. Calls past their deadline
    /// were given up; what one of them comes to later is older than this answer, so none of
    /// them is current any more.
    fn answered(&mut self) {
        self.pause = None;
        self.flights.retain(|_, f| !f.overdue());
    }

    /// The call `flight` for `row` ended.
    fn landed(&mut self, row: &RowKey, flight: &Arc<Flight>) -> Landed {
        let is_it = |f: &Arc<Flight>| Arc::ptr_eq(f, flight);
        let probe = self
            .pause
            .as_mut()
            .is_some_and(|p| p.probe.take_if(|f| is_it(f)).is_some());
        let current = self.flights.get(row).is_some_and(is_it);
        if current {
            self.flights.remove(row);
        }
        Landed { current, probe }
    }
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
                under_way: 0,
                flights: HashMap::new(),
                pause: None,
                own: HashMap::new(),
                bad_rows: HashMap::new(),
            })
    }

    /// Drop every key of `tenant` and move it to a new generation. Calls under way are not
    /// joined any more, and no pause is left. Which keys are somebody's own is for their holders
    /// to say.
    fn drop_tenant(&mut self, tenant: &str) -> usize {
        let g = next(&mut self.counter);
        let st = self.tenant(tenant);
        let n = st.keys.len();
        st.keys.clear();
        st.flights.clear();
        st.pause = None;
        st.bad_rows.clear();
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
        st.bad_rows.retain(|_, p| p.open(now));
        before - st.keys.len()
    }

    /// Forget a tenant's state when it holds nothing: no key, no failure, no request under
    /// way, no paused row, no key that is somebody's own. (The tenant's own pause goes with its
    /// failure.)
    fn prune(&mut self, tenant: &str) {
        if self.tenants.get_mut(tenant).is_some_and(|s| {
            s.drop_old_marks();
            s.keys.is_empty()
                && s.failing.is_none()
                && s.under_way == 0
                && s.bad_rows.is_empty()
                && s.own.is_empty()
        }) {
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

/// The error of a request whose deadline passed while it waited for another's call.
fn too_late() -> WrapError {
    WrapError::new(
        WrapErrorKind::Timeout,
        "the deadline passed while another use's call to the key service was under way",
    )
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
/// - A key-class error drops every key of that tenant at once, and no other tenant's, also when
///   it comes from a call that was given up or that began before the tenant was forgotten. Only
///   for a key read from its row, which may be damaged by itself, does the caller judge first
///   what the refusal means ([`KeyCache::unwrap_row`]).
/// - A service- or credential-class error keeps the key, and returns it, until
///   `max_unavailable_seconds` after its last good call; then the key is dropped and the
///   error returned.
/// - Both times are measured by [`ClockReading::since`]: on the boot clock, which counts a
///   suspend, and on the wall clock, so that a wall clock moved by more than a bound ends it.
/// - After such an error the key service is left alone for [`RETRY_PAUSE`]: a use in that time
///   makes no call and gets the kept key, or the error at once when there is none, also for a
///   key that was never cached. Then one call is let through; the others still make none until
///   it ends. An error about the service or the credential pauses the tenant, an answer that
///   is not valid only the row it was for. A good call, a key-class error, any answer to the
///   one call let through, [`KeyCache::service_answered`] and [`KeyCache::forget_tenant`] end
///   the tenant's pause.
/// - One call is made per wrapped key however many requests find it due at once. The others
///   wait for its answer, without the cache's lock and at most until their own deadline, and
///   take it: its key, a key-class error as a withdrawal, any other error as their own call's.
///   If the calling request panics, one of them calls instead. A call still under way after
///   its own deadline is not joined, and once the key service gave another good answer, or
///   another call was made for its row, its failure says nothing about the tenant any more,
///   unless it is a key-class error.
/// - At most `max_cached_keys` keys are held per tenant; the tenant's least recently used
///   goes first, so one tenant's reads never push out another's keys. A key that is its
///   holder's own ([`KeyCache::own`]) goes only when no other key is left to drop.
///
/// **The bounds hold only for keys the cache gives out.** A [`KeyHandle`] is current while
/// its own key is still in the cache, inside its bound, and its tenant has not been withdrawn
/// or forgotten since. A caller that keeps a handle, or anything derived from its key,
/// across requests uses it through [`KeyCache::with_key`] or checks [`KeyCache::is_current`]
/// before each use. Without that a withdrawn key stays usable in the caller's hands for as
/// long as the caller keeps it.
///
/// The backend is called without the cache's lock held, so a slow key service holds up only
/// the requests that need it. Keys are zeroed when the last holder drops them.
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

/// A request's place in `under_way`, taken back when it ends, a panic included.
struct UnderWay<'a> {
    cache: &'a KeyCache,
    tenant: &'a str,
}

impl Drop for UnderWay<'_> {
    fn drop(&mut self) {
        let mut inner = self.cache.lock();
        if let Some(st) = inner.tenants.get_mut(self.tenant) {
            st.under_way = st.under_way.saturating_sub(1);
        }
        inner.prune(self.tenant);
    }
}

/// The call a request makes. If the backend panics, the requests that wait for it are told.
struct Leading<'a> {
    cache: &'a KeyCache,
    tenant: &'a str,
    row: &'a RowKey,
    flight: Arc<Flight>,
    ended: bool,
}

impl Drop for Leading<'_> {
    fn drop(&mut self) {
        if !self.ended {
            if let Some(st) = self.cache.lock().tenants.get_mut(self.tenant) {
                st.landed(self.row, &self.flight);
            }
            self.flight.finish(Outcome::Abandoned);
        }
    }
}

/// What a request is for ([`KeyCache::unwrap`] and its two variants).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// A key to use.
    Use,
    /// A key read from its row: a refusal drops that key alone ([`KeyCache::unwrap_row`]).
    Row,
    /// Whether the key service gives a key back now ([`KeyCache::confirm`]).
    Confirm,
    /// The same, by a call of this request's own ([`KeyCache::unwrap_anew`]).
    Anew,
}

impl Purpose {
    /// Whether a key the cache holds is given in place of an answer: while it is not due, and
    /// when the key service cannot be used.
    fn takes_what_is_held(self) -> bool {
        matches!(self, Self::Use | Self::Row)
    }

    /// Whether the caller finds out what the refusal of its key means for the tenant.
    fn judges_a_refusal(self) -> bool {
        matches!(self, Self::Row | Self::Anew)
    }
}

/// What a request does next.
enum Step {
    Done(Result<KeyHandle, WrapError>),
    /// Make the call.
    Lead {
        flight: Arc<Flight>,
        generation: u64,
        started: ClockReading,
    },
    /// Wait for the call another request makes.
    Join {
        flight: Arc<Flight>,
        generation: u64,
    },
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

    /// The key of `ctx`, from the cache or unwrapped from `wrapped` by `wrapper`. It may wait
    /// for a call another request makes for the same wrapped key, until `deadline`.
    ///
    /// # Errors
    ///
    /// The backend's [`WrapError`] when the key is not in the cache (or was cached from
    /// another wrapped key), or is past `cache_seconds` and the call failed with a key-class
    /// error, or with another error and the key is past `max_unavailable_seconds` too. While
    /// the key service is left alone after a failure ([`RETRY_PAUSE`]), that failure's kind
    /// with no call made; [`WrapErrorKind::Timeout`] when the call another request makes does
    /// not end by `deadline`.
    pub fn unwrap(
        &self,
        wrapper: &dyn KeyWrapper,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<KeyHandle, WrapError> {
        self.unwrap_for(Purpose::Use, wrapper, wrapped, ctx, deadline)
    }

    /// [`KeyCache::unwrap`] of a key read from its row, which may be damaged: a key-class error
    /// drops that key alone, and none of the tenant's others. The error does not say by itself
    /// whether the tenant's key was withdrawn, so the caller finds that out at once, asking for
    /// a key it knows to be good ([`KeyCache::confirm`]), and calls [`KeyCache::withdraw`] when
    /// it was, or when that cannot be told.
    ///
    /// # Errors
    ///
    /// As [`KeyCache::unwrap`].
    pub fn unwrap_row(
        &self,
        wrapper: &dyn KeyWrapper,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<KeyHandle, WrapError> {
        self.unwrap_for(Purpose::Row, wrapper, wrapped, ctx, deadline)
    }

    /// Ask the key service for a key also when the cache holds it and it is not due: whether the
    /// key service gives it back now. A key-class error drops every key of the tenant, as in
    /// [`KeyCache::unwrap`].
    ///
    /// # Errors
    ///
    /// As [`KeyCache::unwrap`], and any error of the service or the credential, also while the
    /// cache keeps the key through it.
    pub fn confirm(
        &self,
        wrapper: &dyn KeyWrapper,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<KeyHandle, WrapError> {
        self.unwrap_for(Purpose::Confirm, wrapper, wrapped, ctx, deadline)
    }

    /// As [`KeyCache::confirm`], by a call that this request makes now: that of another request is
    /// not joined. The answer refreshes a key that is cached, and one that is not stays so: its
    /// handle is not current. For a caller who asks what the key service has, not for the key. A
    /// key-class error drops that key alone and is the caller's to judge, as in
    /// [`KeyCache::unwrap_row`].
    ///
    /// # Errors
    ///
    /// The backend's [`WrapError`]. While the key service is left alone after a failure
    /// ([`RETRY_PAUSE`]), that failure's kind with no call made.
    pub fn unwrap_anew(
        &self,
        wrapper: &dyn KeyWrapper,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<KeyHandle, WrapError> {
        self.unwrap_for(Purpose::Anew, wrapper, wrapped, ctx, deadline)
    }

    /// Have the next use of the key of `handle` ask the key service, although the key is not due
    /// by its age. Until it answers, the key is used within `max_unavailable_seconds` of its last
    /// good answer, as before. Nothing happens for a handle that is not current.
    pub fn mark_due(&self, handle: &KeyHandle) {
        let now = self.clock.now();
        let mut inner = self.lock();
        if self.current_in(&mut inner, handle, &now) {
            if let Some(e) = inner.tenant(&handle.tenant).keys.get_mut(&handle.id) {
                e.asked_for = true;
            }
        }
    }

    /// Whether [`KeyCache::unwrap`] would answer for this wrapped key now with no call to the
    /// key service: with a key that is not due, or during a pause.
    pub fn answers_without_a_call(
        &self,
        wrapper: &dyn KeyWrapper,
        wrapped: &Wrapped,
        ctx: &WrapContext,
    ) -> bool {
        let row: RowKey = (
            (ctx.key_id().to_owned(), ctx.purpose()),
            source_digest(wrapper, wrapped),
        );
        let now = self.clock.now();
        let guard = self.lock();
        let Some(st) = guard.tenants.get(ctx.tenant()) else {
            return false;
        };
        let fresh = |e: &Entry| e.knows(&row.1) && !e.due(&now, self.config.cache_for);
        st.keys.get(&row.0).is_some_and(fresh) || st.paused(&row, &now).is_some()
    }

    /// What [`KeyCache::unwrap`] would answer for this wrapped key now, when it needs no call to
    /// the key service for that: the key that is not due, or during a pause what the pause leaves.
    /// `None` when it would make a call or wait for one, and nothing was asked then. For a caller
    /// that has something to do before a call.
    pub fn answer_without_a_call(
        &self,
        wrapper: &dyn KeyWrapper,
        wrapped: &Wrapped,
        ctx: &WrapContext,
    ) -> Option<Result<KeyHandle, WrapError>> {
        let tenant = ctx.tenant();
        let row: RowKey = (
            (ctx.key_id().to_owned(), ctx.purpose()),
            source_digest(wrapper, wrapped),
        );
        let now = self.clock.now();
        let mut guard = self.lock();
        let inner = &mut *guard;
        inner.sweep_tenant(tenant, &now, self.config.max_unavailable);
        let used = next(&mut inner.uses);
        let st = inner.tenants.get_mut(tenant)?;
        let generation = st.generation;
        let paused = st.paused(&row, &now);
        let under_way = st.flights.get(&row).is_some_and(|f| !f.overdue());
        match st.keys.get_mut(&row.0).filter(|e| e.knows(&row.1)) {
            Some(e) if !e.due(&now, self.config.cache_for) || paused.is_some() => {
                e.used = used;
                Some(Ok(self.handle(tenant, &row.0, generation, e)))
            }
            _ if under_way => None,
            _ => paused.map(Err),
        }
    }

    /// The key of `ctx` as [`KeyCache::unwrap`] gives it once a call failed with `error`, but
    /// with no call made: for a caller that knows that the key service cannot be used now. `error`
    /// is one of the service or the credential, not of the key.
    ///
    /// # Errors
    ///
    /// `error`, when the cache does not hold the key for this wrapped key, or its last good
    /// answer is more than `max_unavailable_seconds` old.
    pub fn held_through(
        &self,
        error: WrapError,
        wrapper: &dyn KeyWrapper,
        wrapped: &Wrapped,
        ctx: &WrapContext,
    ) -> Result<KeyHandle, WrapError> {
        let row: RowKey = (
            (ctx.key_id().to_owned(), ctx.purpose()),
            source_digest(wrapper, wrapped),
        );
        self.kept_or(ctx.tenant(), &row, error)
    }

    /// The tenant's key was withdrawn, as a caller of [`KeyCache::unwrap_row`] found out from a
    /// refusal of `kind`: drop every key of `tenant`, as a key-class error does. A caller that
    /// finds the same again and again, once for each row it reads, is logged at the first time:
    /// when a key is dropped, or the tenant's last failure was another one.
    pub fn withdraw(&self, tenant: &str, kind: WrapErrorKind) {
        let dropped = {
            let mut inner = self.lock();
            let dropped = inner.drop_tenant(tenant);
            let before = inner.tenant(tenant).failing.replace(kind);
            if dropped == 0 && before == Some(kind) {
                return;
            }
            dropped
        };
        tracing::warn!(
            tenant,
            kind = kind.as_str(),
            dropped,
            "the tenant's key was refused; its cached keys are dropped"
        );
    }

    fn unwrap_for(
        &self,
        purpose: Purpose,
        wrapper: &dyn KeyWrapper,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<KeyHandle, WrapError> {
        let tenant = ctx.tenant();
        let kept_or = |row: &RowKey, e: WrapError| {
            if purpose.takes_what_is_held() {
                self.kept_or(tenant, row, e)
            } else {
                Err(e)
            }
        };
        let row: RowKey = (
            (ctx.key_id().to_owned(), ctx.purpose()),
            source_digest(wrapper, wrapped),
        );
        // The generation this request first waited in, if it did.
        let mut waited_in = None;
        let mut under_way = None;
        loop {
            let count = under_way.is_none();
            match self.step(purpose, tenant, &row, deadline, waited_in, count) {
                Step::Done(out) => return out,
                Step::Lead {
                    flight,
                    generation,
                    started,
                } => {
                    let _under_way = under_way.take().unwrap_or_else(|| UnderWay {
                        cache: self,
                        tenant,
                    });
                    let mut leading = Leading {
                        cache: self,
                        tenant,
                        row: &row,
                        flight,
                        ended: false,
                    };
                    let in_time = Instant::now() < deadline;
                    let result = wrapper.unwrap(wrapped, ctx, deadline);
                    let out = self.settle(
                        purpose, wrapper, tenant, &row, &leading, generation, started, in_time,
                        result,
                    );
                    leading.ended = true;
                    leading.flight.finish(match &out {
                        // A key that was only asked about is not kept: those who wait for it ask
                        // themselves.
                        Ok(h) if purpose == Purpose::Anew && !self.is_current(h) => {
                            Outcome::Abandoned
                        }
                        Ok(h) => Outcome::Good(h.clone()),
                        Err(e) if e.class().withdraws_keys() && purpose.judges_a_refusal() => {
                            Outcome::RowRefused(e.clone())
                        }
                        Err(e) => Outcome::Failed(e.clone()),
                    });
                    return out;
                }
                Step::Join { flight, generation } => {
                    under_way.get_or_insert_with(|| UnderWay {
                        cache: self,
                        tenant,
                    });
                    match flight.wait(deadline) {
                        Some(Outcome::Good(handle)) => return Ok(handle),
                        Some(Outcome::Failed(e)) if e.class().withdraws_keys() => return Err(e),
                        Some(Outcome::Failed(e)) => return kept_or(&row, e),
                        Some(Outcome::RowRefused(e)) => {
                            if !purpose.judges_a_refusal() {
                                self.withdraw(tenant, e.kind());
                            }
                            return Err(e);
                        }
                        // The request that made the call panicked, or only asked: go round
                        // again, and make the call if no other request does.
                        Some(Outcome::Abandoned) => waited_in = Some(generation),
                        None => {
                            self.waited_in_vain(tenant, &row, &flight);
                            return kept_or(&row, too_late());
                        }
                    }
                }
            }
        }
    }

    /// Decide, under one hold of the lock, what a request for `row` does. A request that
    /// makes a call or waits is counted in `under_way` if it is not yet (`count`).
    fn step(
        &self,
        purpose: Purpose,
        tenant: &str,
        row: &RowKey,
        deadline: Instant,
        waited_in: Option<u64>,
        count: bool,
    ) -> Step {
        let now = self.clock.now();
        let mut guard = self.lock();
        let inner = &mut *guard;
        inner.sweep_tenant(tenant, &now, self.config.max_unavailable);
        let used = next(&mut inner.uses);
        let st = inner.tenant(tenant);
        let generation = st.generation;
        if waited_in.is_some_and(|g| g != generation) {
            // The tenant's keys were withdrawn or forgotten while it waited: a request from
            // before does not ask for a key to put back.
            return Step::Done(Err(WrapError::new(
                WrapErrorKind::Unavailable,
                "the tenant's keys were dropped while this use waited for a call that failed",
            )));
        }
        let paused = st.paused(row, &now);
        let held = st.keys.get_mut(&row.0).filter(|e| e.knows(&row.1));
        if let Some(e) = held.filter(|_| purpose.takes_what_is_held()) {
            if !e.due(&now, self.config.cache_for) || paused.is_some() {
                e.used = used;
                return Step::Done(Ok(self.handle(tenant, &row.0, generation, e)));
            }
        }
        let flight = st.flights.get(row).filter(|f| !f.overdue()).cloned();
        if let Some(flight) = flight.filter(|_| purpose != Purpose::Anew) {
            st.under_way += usize::from(count);
            return Step::Join { flight, generation };
        }
        if let Some(e) = paused {
            return Step::Done(Err(e));
        }
        if waited_in.is_some() && Instant::now() >= deadline {
            return Step::Done(Err(too_late()));
        }
        let flight = Flight::new(deadline);
        st.flights.insert(row.clone(), Arc::clone(&flight));
        if let Some(p) = &mut st.pause {
            p.probe = Some(Arc::clone(&flight));
        }
        st.under_way += usize::from(count);
        Step::Lead {
            flight,
            generation,
            started: now,
        }
    }

    /// Take in the answer of the call `leading` made, and give the caller's own answer.
    #[allow(clippy::too_many_arguments)]
    fn settle(
        &self,
        purpose: Purpose,
        wrapper: &dyn KeyWrapper,
        tenant: &str,
        row: &RowKey,
        leading: &Leading<'_>,
        generation: u64,
        started: ClockReading,
        in_time: bool,
        result: Result<Zeroizing<[u8; KEY_LEN]>, WrapError>,
    ) -> Result<KeyHandle, WrapError> {
        let id = &row.0;
        let now = self.clock.now();
        let mut log = None;
        let out = {
            let mut guard = self.lock();
            let inner = &mut *guard;
            let landed = inner.tenant(tenant).landed(row, &leading.flight);
            match result {
                Ok(bytes) => {
                    let used = next(&mut inner.uses);
                    let serial = next(&mut inner.counter);
                    let st = inner.tenant(tenant);
                    if st.generation == generation {
                        st.failing = None;
                        st.answered();
                        st.bad_rows.remove(row);
                    }
                    let keep = purpose != Purpose::Anew || st.keys.contains_key(id);
                    if st.generation == generation && keep {
                        let same = st
                            .keys
                            .get(id)
                            .is_some_and(|e| bool::from(e.key.expose()[..].ct_eq(&bytes[..])));
                        if same {
                            // The same key: refresh it, and know it by this wrapped key too.
                            // A call that ended after a later one does not set the time back.
                            let e = st.keys.get_mut(id).expect("present");
                            e.add_source(row.1);
                            if started.boot >= e.good_at.boot {
                                e.good_at = started;
                                e.asked_for = false;
                            }
                            e.used = used;
                        } else {
                            st.keys.insert(
                                id.clone(),
                                Entry {
                                    key: Arc::new(UnwrappedKey::from_bytes(&bytes)),
                                    sources: vec![row.1],
                                    serial,
                                    good_at: started,
                                    asked_for: false,
                                    used,
                                },
                            );
                            self.evict(st, id);
                        }
                        let e = st.keys.get(id).expect("just stored");
                        Ok(self.handle(tenant, id, generation, e))
                    } else {
                        // A call from before a withdrawal or a forget, or one that only asks:
                        // the caller gets its key, in a handle that is not current, and the
                        // cache keeps nothing.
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
                Err(e) if e.class().withdraws_keys() && purpose.judges_a_refusal() => {
                    // The key service answered, and what it says is for the caller to judge.
                    let st = inner.tenant(tenant);
                    st.answered();
                    if st.keys.get(id).is_some_and(|e| e.knows(&row.1)) {
                        st.keys.remove(id);
                    }
                    Err(e)
                }
                Err(e) if e.class().withdraws_keys() => {
                    // A call given up counts here, and so does one from before a withdrawal or a
                    // forget: keys are dropped rather too often than too late.
                    let known = inner.tenant(tenant).generation == generation;
                    let dropped = inner.drop_tenant(tenant);
                    if known {
                        // Not for the tenant as it is since a forget.
                        inner.tenant(tenant).failing = Some(e.kind());
                    }
                    log = Some((Log::Withdrawn { dropped }, e.kind()));
                    Err(e)
                }
                Err(e) => {
                    let st = inner.tenant(tenant);
                    // A call given up already says nothing: its failure may be older than another
                    // call's good answer.
                    // Nor does one that never had time.
                    if st.generation == generation && landed.current && in_time {
                        // An answer that is not valid for a key read from its row is of that row.
                        if purpose != Purpose::Row || e.kind() != WrapErrorKind::BadResponse {
                            st.failing = Some(e.kind());
                        }
                        let most = self.config.max_cached_keys;
                        st.pause_after(row, now, &e, most, landed.probe);
                    }
                    let kind = e.kind();
                    let kept = if purpose.takes_what_is_held() {
                        self.kept_in(inner, tenant, row, &now, e)
                    } else {
                        Err(e)
                    };
                    if kept.is_ok() {
                        log = Some((Log::Kept, kind));
                    }
                    kept
                }
            }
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

    /// The key of `row` if the cache holds it within `max_unavailable_seconds`, or `error`.
    fn kept_in(
        &self,
        inner: &mut Inner,
        tenant: &str,
        row: &RowKey,
        now: &ClockReading,
        error: WrapError,
    ) -> Result<KeyHandle, WrapError> {
        inner.sweep_tenant(tenant, now, self.config.max_unavailable);
        let used = next(&mut inner.uses);
        let st = inner.tenant(tenant);
        let generation = st.generation;
        match st.keys.get_mut(&row.0) {
            Some(e) if e.knows(&row.1) => {
                e.used = used;
                Ok(self.handle(tenant, &row.0, generation, e))
            }
            _ => Err(error),
        }
    }

    /// [`KeyCache::kept_in`], for a request that waited.
    fn kept_or(
        &self,
        tenant: &str,
        row: &RowKey,
        error: WrapError,
    ) -> Result<KeyHandle, WrapError> {
        let now = self.clock.now();
        self.kept_in(&mut self.lock(), tenant, row, &now, error)
    }

    /// A request waited for `flight` until its own deadline. If the call is past its own
    /// deadline too, or will be in a moment ([`MOMENT`]), that is a timeout of the service: the
    /// backend does not come back.
    fn waited_in_vain(&self, tenant: &str, row: &RowKey, flight: &Arc<Flight>) {
        let now = self.clock.now();
        let mut inner = self.lock();
        let st = inner.tenant(tenant);
        let ours = st.flights.get(row).is_some_and(|f| Arc::ptr_eq(f, flight));
        if ours && (flight.overdue() || flight.deadline <= Instant::now() + MOMENT) {
            st.failing = Some(WrapErrorKind::Timeout);
            st.pause_after(row, now, &too_late(), self.config.max_cached_keys, false);
        }
    }

    /// The key service answered for `tenant` in a call the cache did not make (a wrap): the
    /// pause after a failure ends, so that the next unwrap makes a call.
    pub fn service_answered(&self, tenant: &str) {
        if let Some(st) = self.lock().tenants.get_mut(tenant) {
            st.answered();
        }
    }

    /// How many requests of `tenant` make a call or wait for one. Tests only.
    #[cfg(feature = "testing")]
    pub fn under_way(&self, tenant: &str) -> usize {
        self.lock().tenants.get(tenant).map_or(0, |s| s.under_way)
    }

    /// The deadlines of `tenant`'s calls under way, and of the requests that wait for them, pass
    /// now. Tests only, so that none of them has to sleep until a deadline.
    #[cfg(feature = "testing")]
    pub fn deadlines_pass(&self, tenant: &str) {
        if let Some(st) = self.lock().tenants.get(tenant) {
            for f in st.flights.values() {
                // Under the lock a waiting request checks the flag with, so that none misses it.
                let _held = f.outcome.lock().unwrap_or_else(PoisonError::into_inner);
                f.time_is_up.store(true, Ordering::SeqCst);
                f.done.notify_all();
            }
        }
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

    /// The key of `handle` is its holder's own: for as long as the value given back lives, the
    /// tenant's other keys are pushed out before it, however long ago it was used. That is all it
    /// changes. The bound on the number of keys holds as before: when every key over it is
    /// somebody's own, the least recently used of those goes. So does every bound on time, and a
    /// key-class error or a [`KeyCache::forget_tenant`] drops the key like any other. When it
    /// comes back under the same id, it is its holder's own again.
    pub fn own(&self, handle: &KeyHandle) -> OwnKey {
        let own = OwnKey(Arc::new(()));
        if handle.cache == self.id {
            let mut inner = self.lock();
            let st = inner.tenant(&handle.tenant);
            st.drop_old_marks();
            let marks = st.own.entry(handle.id.clone()).or_default();
            marks.push(Arc::downgrade(&own.0));
        }
        own
    }

    /// Drop the tenant's keys above `max_cached_keys`, the least recently used first: of those
    /// that are nobody's own, then of the others, and never `new`, the key just stored.
    fn evict(&self, st: &mut TenantState, new: &EntryKey) {
        if st.keys.len() <= self.config.max_cached_keys {
            return;
        }
        st.drop_old_marks();
        while st.keys.len() > self.config.max_cached_keys {
            let oldest = st
                .keys
                .iter()
                .min_by_key(|(k, e)| (*k == new, st.own.contains_key(*k), e.used))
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

    /// How many tenants the cache has state for (keys, a failure, a request under way or a key
    /// that is somebody's own).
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

    /// How much longer the key service is left alone for `tenant` after a failure
    /// ([`RETRY_PAUSE`]), or for a row of it that it gave no valid answer for: for a caller that has
    /// work of its own to do before it asks for a key. After a failure it is zero from then on
    /// until the pause ends, as with a call that ends well. `None` when nothing is left alone.
    pub fn pause_left(&self, tenant: &str) -> Option<Duration> {
        let now = self.clock.now();
        let left = |p: &Pause| RETRY_PAUSE.saturating_sub(now.since(&p.at));
        let inner = self.lock();
        let st = inner.tenants.get(tenant)?;
        let rows = st.bad_rows.values().map(left).filter(|l| !l.is_zero());
        st.pause.iter().map(left).chain(rows).max()
    }

    /// The kind of `tenant`'s last failed call, until a call for it succeeds.
    pub fn failing(&self, tenant: &str) -> Option<WrapErrorKind> {
        self.lock().tenants.get(tenant).and_then(|s| s.failing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A call is overdue from its deadline on, and nobody waits past their own.
    #[test]
    fn a_deadline_is_a_time() {
        let now = Instant::now();
        assert!(Flight::new(now).overdue());
        let call = Flight::new(now + Duration::from_secs(3600));
        assert!(!call.overdue());
        assert!(call.wait(now).is_none());
        call.finish(Outcome::Abandoned);
        assert!(call.wait(now).is_some(), "an answer that is there is taken");
    }
}
